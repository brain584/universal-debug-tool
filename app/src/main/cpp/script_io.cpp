// Lua 脚本文件读写实现（见 script_io.h 的说明）。
//
// 两层策略：
//   1) 先按 App 自己的权限直接 open/read/write —— /sdcard、App 私有目录、下载目录都走这里；
//   2) 直接失败（EACCES/EPERM/EROFS 等）再通过 su 提权执行 ——
//      读用 base64 走 stdout，写用 stdin 管道 `cat > path`，全程二进制安全。
//
// 注意：本文件里的 root 调用统一走 SuBridge.h 的 SuRun/SuSpawnCommand，
// 不要自己拼 "su -c '...'"（KernelSU 在 App 命名空间里看不到裸 su 文件）。

#include "script_io.h"

#include <jni.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "SuBridge.h"

namespace ScriptIo {
namespace {

const char kBase64Chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string ShellQuote(const std::string& value) {
    std::string out = "'";
    for (char c : value) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += '\'';
    return out;
}

bool ParseU64(const std::string& text, uint64_t& out) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    unsigned long long value = strtoull(text.c_str(), &end, 10);
    if (errno || !end || *end) return false;
    out = static_cast<uint64_t>(value);
    return true;
}

std::string Trim(const std::string& text) {
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && (text[begin] == ' ' || text[begin] == '\n' ||
                           text[begin] == '\r' || text[begin] == '\t')) ++begin;
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\n' ||
                           text[end - 1] == '\r' || text[end - 1] == '\t')) --end;
    return text.substr(begin, end - begin);
}

bool ReadDirect(const std::string& path, uint64_t offset, size_t size,
                std::string& out, bool& truncated, std::string& err) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        err = strerror(errno);
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0) {
        err = strerror(errno);
        close(fd);
        return false;
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        err = "是目录";
        return false;
    }
    const bool regular = S_ISREG(st.st_mode);
    const uint64_t fileSize = regular ? static_cast<uint64_t>(st.st_size) : 0;
    if (regular && offset >= fileSize) {
        out.clear();
        truncated = false;
        close(fd);
        return true;
    }
    std::string data(size, '\0');
    size_t got = 0;
    while (got < size) {
        const ssize_t n = pread(fd, &data[got], size - got,
                                static_cast<off_t>(offset + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            err = strerror(errno);
            close(fd);
            return false;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    data.resize(got);
    out.swap(data);
    truncated = regular && (offset + got < fileSize);
    return true;
}

bool ReadViaRoot(const std::string& path, uint64_t offset, size_t size,
                 std::string& out, bool& truncated, std::string& err) {
    const std::string quoted = ShellQuote(path);
    const std::string cmd =
        "stat -c %s " + quoted + " 2>/dev/null; echo '@@'; " +
        "tail -c +" + std::to_string(offset + 1) + " " + quoted +
        " 2>/dev/null | head -c " + std::to_string(size) + " | base64 2>/dev/null";
    const std::string raw = SuRun(cmd);
    const size_t sep = raw.find("@@");
    if (sep == std::string::npos) {
        err = "读取失败（无权限，root 也不可用）";
        return false;
    }
    const std::string head = Trim(raw.substr(0, sep));
    if (head.empty()) {
        err = "读取失败（文件不存在，或 root 也无法访问）";
        return false;
    }
    std::string decoded;
    if (!Base64Decode(raw.substr(sep + 2), decoded)) {
        err = "读取失败（root base64 解码失败）";
        return false;
    }
    uint64_t fileSize = 0;
    const bool haveSize = ParseU64(head, fileSize);
    if (haveSize && offset < fileSize && decoded.empty()) {
        // stat 说还有内容却读不出来：目录、/proc 特殊文件或 SELinux 拒绝。
        err = "读取失败（可能是目录或 root 无法读取该路径）";
        return false;
    }
    out.swap(decoded);
    truncated = haveSize && (offset + out.size() < fileSize);
    return true;
}

bool WriteDirect(const std::string& path, const std::string& data, bool append,
                 size_t& written, std::string& err) {
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC;
    flags |= append ? O_APPEND : O_TRUNC;
    const int fd = open(path.c_str(), flags, 0666);
    if (fd < 0) {
        err = strerror(errno);
        return false;
    }
    size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = write(fd, data.data() + done, data.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = strerror(errno);
            close(fd);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    if (close(fd) != 0) {
        err = strerror(errno);
        return false;
    }
    written = done;
    return true;
}

// fork + 管道：把 data 喂给 `su -c '<cmd>'` 的 stdin，stdout 收集为诊断文本。
bool RunRootWithInput(const std::string& shellCmd, const std::string& data,
                      std::string& out, int& status) {
    int inPipe[2] = {-1, -1};
    int outPipe[2] = {-1, -1};
    if (pipe(inPipe) != 0 || pipe(outPipe) != 0) return false;

    // 子进程提前退出时写管道会触发 SIGPIPE，不能让 App 进程被默认处理杀掉。
    struct sigaction oldAction {};
    struct sigaction ignore {};
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &ignore, &oldAction);

    const pid_t pid = fork();
    if (pid == 0) {
        dup2(inPipe[0], STDIN_FILENO);
        dup2(outPipe[1], STDOUT_FILENO);
        close(inPipe[0]);
        close(inPipe[1]);
        close(outPipe[0]);
        close(outPipe[1]);
        const std::string full = SuSpawnCommand(shellCmd);
        execl("/system/bin/sh", "sh", "-c", full.c_str(), nullptr);
        _exit(127);
    }
    close(inPipe[0]);
    close(outPipe[1]);
    if (pid < 0) {
        close(inPipe[1]);
        close(outPipe[0]);
        sigaction(SIGPIPE, &oldAction, nullptr);
        return false;
    }
    size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = write(inPipe[1], data.data() + done, data.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;   // 子进程已退出（如路径不可写），由退出码给结论
        }
        done += static_cast<size_t>(n);
    }
    close(inPipe[1]);
    char buf[4096];
    ssize_t n;
    while ((n = read(outPipe[0], buf, sizeof(buf))) > 0) {
        if (out.size() < 8192) out.append(buf, static_cast<size_t>(n));
    }
    close(outPipe[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    status = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    sigaction(SIGPIPE, &oldAction, nullptr);
    return true;
}

bool WriteViaRoot(const std::string& path, const std::string& data, bool append,
                  size_t& written, std::string& err) {
    const std::string cmd = "cat " + std::string(append ? ">> " : "> ") + ShellQuote(path);
    std::string out;
    int status = -1;
    if (!RunRootWithInput(cmd, data, out, status)) {
        err = "写入失败（无法启动 root shell）";
        return false;
    }
    if (status != 0) {
        const std::string detail = Trim(out);
        err = "写入失败（App 无权限，root 写入返回 " + std::to_string(status) +
              (detail.empty() ? "" : "：" + detail.substr(0, 200)) + "）";
        return false;
    }
    written = data.size();
    return true;
}

}  // namespace

std::string Base64Encode(const std::string& raw) {
    std::string out;
    out.reserve((raw.size() + 2) / 3 * 4);
    size_t i = 0;
    while (i + 2 < raw.size()) {
        const uint32_t v = (uint32_t(uint8_t(raw[i])) << 16) |
                           (uint32_t(uint8_t(raw[i + 1])) << 8) |
                           uint32_t(uint8_t(raw[i + 2]));
        out += kBase64Chars[(v >> 18) & 63];
        out += kBase64Chars[(v >> 12) & 63];
        out += kBase64Chars[(v >> 6) & 63];
        out += kBase64Chars[v & 63];
        i += 3;
    }
    if (i + 1 == raw.size()) {
        const uint32_t v = uint32_t(uint8_t(raw[i])) << 16;
        out += kBase64Chars[(v >> 18) & 63];
        out += kBase64Chars[(v >> 12) & 63];
        out += "==";
    } else if (i + 2 == raw.size()) {
        const uint32_t v = (uint32_t(uint8_t(raw[i])) << 16) |
                           (uint32_t(uint8_t(raw[i + 1])) << 8);
        out += kBase64Chars[(v >> 18) & 63];
        out += kBase64Chars[(v >> 12) & 63];
        out += kBase64Chars[(v >> 6) & 63];
        out += '=';
    }
    return out;
}

bool Base64Decode(const std::string& text, std::string& out) {
    int table[256];
    memset(table, -1, sizeof(table));
    for (int i = 0; i < 64; ++i) table[uint8_t(kBase64Chars[i])] = i;
    out.clear();
    out.reserve(text.size() / 4 * 3 + 3);
    uint32_t acc = 0;
    int bits = 0;
    for (char ch : text) {
        if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t') continue;
        if (ch == '=') break;
        const int value = table[uint8_t(ch)];
        if (value < 0) return false;
        acc = (acc << 6) | uint32_t(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += char((acc >> bits) & 0xFF);
        }
    }
    return true;
}

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += char(c);
                }
        }
    }
    return out;
}

bool ReadFile(const std::string& path, uint64_t offset, size_t size,
              std::string& out, bool& truncated, std::string& err) {
    out.clear();
    truncated = false;
    err.clear();
    if (path.empty()) {
        err = "路径为空";
        return false;
    }
    if (size == 0) size = kDefaultRead;
    if (size > kMaxTransfer) size = kMaxTransfer;

    std::string directErr;
    if (ReadDirect(path, offset, size, out, truncated, directErr)) return true;

    std::string rootErr;
    if (ReadViaRoot(path, offset, size, out, truncated, rootErr)) return true;

    err = "无法读取 " + path + "：" + directErr + "；" + rootErr;
    return false;
}

bool WriteFile(const std::string& path, const std::string& data, bool append,
               size_t& written, std::string& err) {
    written = 0;
    err.clear();
    if (path.empty()) {
        err = "路径为空";
        return false;
    }
    if (data.size() > kMaxTransfer) {
        err = "单次写入超过 512 KiB，请用 append 分段写";
        return false;
    }
    std::string directErr;
    if (WriteDirect(path, data, append, written, directErr)) return true;

    std::string rootErr;
    if (WriteViaRoot(path, data, append, written, rootErr)) return true;

    err = "无法写入 " + path + "：" + directErr + "；" + rootErr;
    return false;
}

bool Exists(const std::string& path) {
    if (path.empty()) return false;
    if (access(path.c_str(), F_OK) == 0) return true;
    const std::string result = SuRun("test -e " + ShellQuote(path) +
                                     " && echo 1 || echo 0 2>/dev/null");
    return Trim(result) == "1";
}

std::string ReadFileReplyJson(const std::string& path, uint64_t offset, size_t size) {
    std::string data;
    bool truncated = false;
    std::string err;
    if (!ReadFile(path, offset, size, data, truncated, err)) {
        return "{\"ok\":false,\"err\":\"" + JsonEscape(err) + "\"}";
    }
    return "{\"ok\":true,\"size\":" + std::to_string(data.size()) +
           ",\"truncated\":" + (truncated ? "true" : "false") +
           ",\"data\":\"" + Base64Encode(data) + "\"}";
}

std::string WriteFileReply(const std::string& path, const std::string& data, bool append) {
    size_t written = 0;
    std::string err;
    if (!WriteFile(path, data, append, written, err)) {
        return "{\"ok\":false,\"err\":\"" + JsonEscape(err) + "\"}";
    }
    return "{\"ok\":true,\"written\":" + std::to_string(written) + "}";
}

}  // namespace ScriptIo

// ── JNI：给 Kotlin（agent 请求处理）用 ─────────────────────────────────

namespace {

std::string JniToStd(JNIEnv* env, jstring value) {
    if (!value) return {};
    const char* chars = env->GetStringUTFChars(value, nullptr);
    if (!chars) return {};
    std::string out(chars);
    env->ReleaseStringUTFChars(value, chars);
    return out;
}

jstring StdToJni(JNIEnv* env, const std::string& value) {
    return env->NewStringUTF(value.c_str());
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fileReadJson(JNIEnv* env, jobject,
                                                       jstring path, jlong offset,
                                                       jint size) {
    const std::string nativePath = JniToStd(env, path);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return StdToJni(env, "{\"ok\":false,\"err\":\"路径编码失败\"}");
    }
    const uint64_t safeOffset = offset < 0 ? 0 : static_cast<uint64_t>(offset);
    size_t safeSize = size <= 0 ? ScriptIo::kDefaultRead : static_cast<size_t>(size);
    if (safeSize > ScriptIo::kMaxTransfer) safeSize = ScriptIo::kMaxTransfer;
    return StdToJni(env, ScriptIo::ReadFileReplyJson(nativePath, safeOffset, safeSize));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fileWriteJson(JNIEnv* env, jobject,
                                                        jstring path, jbyteArray data,
                                                        jboolean append) {
    const std::string nativePath = JniToStd(env, path);
    std::string bytes;
    if (data) {
        const jsize length = env->GetArrayLength(data);
        bytes.resize(static_cast<size_t>(length));
        if (length > 0) {
            env->GetByteArrayRegion(data, 0, length,
                                    reinterpret_cast<jbyte*>(&bytes[0]));
        }
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return StdToJni(env, "{\"ok\":false,\"err\":\"数据编码失败\"}");
    }
    return StdToJni(env, ScriptIo::WriteFileReply(nativePath, bytes, append == JNI_TRUE));
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fileExists(JNIEnv* env, jobject, jstring path) {
    const std::string nativePath = JniToStd(env, path);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return JNI_FALSE;
    }
    return ScriptIo::Exists(nativePath) ? JNI_TRUE : JNI_FALSE;
}
