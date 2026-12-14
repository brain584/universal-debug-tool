// 原生悬浮窗（Android View 版）的 JNI 桥接层。
// 复用 native-lib.cpp 的 su 读写/注入器与 memsearch 搜索引擎，
// 与 ImGui 界面（main_ui.cpp）完全独立，互不共享状态。

#include <jni.h>
#include <dirent.h>
#include <cstdio>
#include <android/log.h>
#include <condition_variable>
#include <map>
#include <set>
#include <memory>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <ucontext.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "MemSu.hpp"
#include "Search.hpp"
// 注意：MemToolTypes.h 的 RANGE_* 宏会破坏 ProcMap.hpp 的枚举，
// 必须在 memsearch 头之后包含（历史已知坑）。
#include "MemToolTypes.h"

// native-lib.cpp 提供的全局函数（非 static）。
extern std::string RunSuCommand(const std::string& cmd);
extern std::string RunInjector(const std::string& pkg);
extern std::string RunInjectorPid(int pid);
extern std::string RunInjectorArgs(const std::string& args);
extern std::string RunZeroPtraceInject(int pid, const std::string& pkg_hint);
extern std::string ReadRemoteMaps(int pid);
extern std::string GetInjectorPath();
// native-lib.cpp：拼出 "<inj> <args> <通道参数> -l <agent>"（不含 su 包装）
extern std::string BuildInjectorInner(const std::string& args);
extern std::string SuSpawnCommand(const std::string& cmd);

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ATraceEngine", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "ATraceEngine", __VA_ARGS__)

// SO 通道：ImGui 侧同一加密 socket 客户端实现（悬浮窗脚本页复用）。
#include "socket/socket.h"
static SocketClient g_ov_socket;

// 目标进程/引擎进程随时可能消失，写它们的管道会返回 EPIPE，内核同时发 SIGPIPE。
// SIGPIPE 的默认动作是**终止进程**——这就是"目标一死 App 跟着死"的根因
// （实测：杀目标后 ATrace 的 MCP 端口直接 ECONNREFUSED）。整库忽略掉。

// ── 崩溃取证 ────────────────────────────────────────────────────────────────
// 目标进程一死 App 就跟着死，但 logcat 拿不到。这里把关键步骤和崩溃信号
// 直接写进 /sdcard/rbwork/atrace_trace.log，事后能读到现场。
static int g_traceFd = -2;   // -2 = 未初始化, -1 = 打不开

static void TraceOpen() {
    if (g_traceFd != -2) return;
    g_traceFd = open("/storage/emulated/0/rbwork/atrace_trace.log",
                     O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
}

static void TraceLog(const char* fmt, ...) {
    TraceOpen();
    if (g_traceFd < 0) return;
    // 只在崩溃/关键事件时写，平时不产生流量；这里再兜一个截断
    static size_t written = 0;
    if (written == 0) {
        struct stat st{};
        if (fstat(g_traceFd, &st) == 0) written = (size_t)st.st_size;
    }
    if (written > 256u * 1024u) { ftruncate(g_traceFd, 0); written = 0; }
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "[%d] ", (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof(buf) - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    (void)write(g_traceFd, buf, (size_t)n);
}

static void CrashHandler(int sig, siginfo_t* si, void* uc) {
    char msg[256];
    snprintf(msg, sizeof(msg), "!!! SIGNAL %d (%s) addr=%p",
             sig, strsignal(sig), si ? si->si_addr : nullptr);
    TraceLog("%s", msg);
    // 把关键寄存器也写出来（arm64: ucontext_t）
    if (uc) {
        auto* u = (ucontext_t*)uc;
        TraceLog("pc=%llx sp=%llx lr=%llx",
                 (unsigned long long)u->uc_mcontext.pc,
                 (unsigned long long)u->uc_mcontext.sp,
                 (unsigned long long)u->uc_mcontext.regs[30]);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void InstallCrashHandlers() {
    static bool done = false;
    if (done) return;
    done = true;
    struct sigaction sa{};
    sa.sa_sigaction = CrashHandler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    for (int sig : {SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE, SIGSYS, SIGTRAP})
        sigaction(sig, &sa, nullptr);
    TraceLog("crash handlers installed");
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    signal(SIGPIPE, SIG_IGN);
    InstallCrashHandlers();
    return JNI_VERSION_1_6;
}

// ─────────────────────────────────────────────────────────────────────────────
//  内存引擎客户端（GG 同款架构）
//    App --pipe--> su -c "<injector> --engine <pid>" --process_vm_readv--> 目标
//  目标进程里**什么都没有**：搜索/读内存全在 root 子进程里完成。
// ─────────────────────────────────────────────────────────────────────────────
namespace {
std::mutex g_engMu;
int        g_engChild = -1;
int        g_engW = -1;
int        g_engR = -1;
pid_t      g_engTarget = -1;

void EngineKillLocked() {
    if (g_engW >= 0) { close(g_engW); g_engW = -1; }
    if (g_engR >= 0) { close(g_engR); g_engR = -1; }
    if (g_engChild > 0) {
        kill(g_engChild, SIGKILL);
        int st = 0;
        waitpid(g_engChild, &st, WNOHANG);
        g_engChild = -1;
    }
    g_engTarget = -1;
}

bool EngineSpawnLocked(pid_t target) {
    EngineKillLocked();

    std::string inj = GetInjectorPath();
    if (inj.empty()) return false;
    std::string cmd = SuSpawnCommand(inj + " --engine " + std::to_string(target));

    int toChild[2], fromChild[2];
    if (pipe(toChild) != 0 || pipe(fromChild) != 0) return false;
    pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) {
        dup2(toChild[0], STDIN_FILENO);
        dup2(fromChild[1], STDOUT_FILENO);
        close(toChild[0]); close(toChild[1]);
        close(fromChild[0]); close(fromChild[1]);
        execl("/system/bin/sh", "sh", "-c", cmd.c_str(), (char*)nullptr);
        _exit(127);
    }
    close(toChild[0]);
    close(fromChild[1]);
    g_engChild = (int)child;
    g_engW = toChild[1];
    g_engR = fromChild[0];
    g_engTarget = target;

    // 等第一行握手
    std::string hello;
    char c = 0;
    struct pollfd pfd{ g_engR, POLLIN, 0 };
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < deadline) {
        int pr = poll(&pfd, 1, 200);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            if (read(g_engR, &c, 1) == 1) {
                if (c == '\n') break;
                hello.push_back(c);
            }
        }
    }
    if (hello.rfind("OK", 0) != 0) {
        LOGI("engine handshake failed: %s", hello.c_str());
        EngineKillLocked();
        return false;
    }
    return true;
}

// 发一条命令，收它的完整回复（含 HIT/MAP 行，直到 OK/ERR/COUNT/STATUS/HEX 终止行）
std::string EngineExecLocked(const std::string& cmd, int timeoutMs = 120000) {
    if (g_engW < 0 || g_engR < 0) return "ERR engine not running";
    // 取证打点已关闭：TraceLog("engine exec: %s", cmd.c_str());
    std::string line = cmd + "\n";
    errno = 0;
    ssize_t wr = write(g_engW, line.data(), line.size());
    if (wr != (ssize_t)line.size()) {
        // 管道对端（su → injector --engine）跟着目标进程一起没了。
        // 收掉 fd 并把引擎标记为未运行，下次 EnsureEngine 会重开。
        LOGW("engine write failed (errno=%d), mark dead", errno);
        EngineKillLocked();
        return "ERR engine gone";
    }

    std::string out, cur;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{ g_engR, POLLIN, 0 };
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            EngineKillLocked();
            return "ERR engine gone";
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            // 引擎进程已退出：read 会返回 0，直接收掉，别在这里死等超时
            EngineKillLocked();
            return "ERR engine gone";
        }
        char buf[4096];
        ssize_t n = read(g_engR, buf, sizeof(buf));
        if (n <= 0) {
            LOGW("engine read end (n=%zd)", n);
            EngineKillLocked();
            return "ERR engine gone";
        }
        for (ssize_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') {
                out += cur;
                out += '\n';
                bool terminal = (cur.rfind("OK", 0) == 0) || (cur.rfind("ERR", 0) == 0) ||
                                (cur.rfind("COUNT", 0) == 0) || (cur.rfind("STATUS", 0) == 0) ||
                                (cur.rfind("HEX", 0) == 0);
                cur.clear();
                if (terminal) return out;
            } else {
                cur.push_back(buf[i]);
            }
        }
    }
    return out.empty() ? "ERR timeout" : out;
}

// 确保有一个连到 pid 的引擎在跑
bool EnsureEngine(int pid) {
    std::lock_guard<std::mutex> lk(g_engMu);
    if (g_engChild > 0 && g_engTarget == (pid_t)pid) return true;
    return EngineSpawnLocked((pid_t)pid);
}

std::string EngineExec(const std::string& cmd, int timeoutMs = 120000) {
    std::lock_guard<std::mutex> lk(g_engMu);
    return EngineExecLocked(cmd, timeoutMs);
}

bool EngineAlive() {
    std::lock_guard<std::mutex> lk(g_engMu);
    return g_engChild > 0;
}

// 把 App 侧的 (type, value, areas) 翻译成引擎命令。
// value 支持 "100" / "0x64" / "10~20"；areas 是 Areas 常量数组（0 = 全部）。
static bool BuildSearchCmd(const char* verb, int type, const std::string& value,
                           const std::vector<int>& areas, std::string* out) {
    std::string v = value;
    size_t t = v.find_first_not_of(" \t");
    if (t != std::string::npos) v = v.substr(t);
    bool isRange = v.find('~') != std::string::npos;
    std::string a = isRange ? v.substr(0, v.find('~')) : v;
    std::string b = isRange ? v.substr(v.find('~') + 1) : v;

    auto fmt = [&](const std::string& s, bool isFloat) -> std::string {
        if (isFloat) return std::to_string(strtod(s.c_str(), nullptr));
        errno = 0;
        long long iv = strtoll(s.c_str(), nullptr, 0);
        return std::to_string(iv);
    };
    bool isFloat = (type == 16 || type == 64);   // FLOAT / DOUBLE
    std::string v1 = fmt(a, isFloat);
    std::string v2 = fmt(isRange ? b : a, isFloat);

    uint64_t mask = 0;
    bool all = false;
    for (int x : areas) {
        if (x == 0) { all = true; break; }
        mask |= (uint64_t)(int64_t)x;
    }
    if (all) mask = 0;

    char buf[256];
    if (strcmp(verb, "search") == 0)
        snprintf(buf, sizeof(buf), "search %d %d %s %s %llx",
                 type, isRange ? 1 : 0, v1.c_str(), v2.c_str(),
                 (unsigned long long)mask);
    else
        snprintf(buf, sizeof(buf), "refine %d %d %s %s",
                 type, isRange ? 1 : 0, v1.c_str(), v2.c_str());
    *out = buf;
    return true;
}

static int AreasToEngineMask(const std::vector<int>& areas) { (void)areas; return 0; }

}  // namespace

extern bool ReadRemoteBytes(int pid, uintptr_t addr, void* buf, size_t n);
extern bool ReadRemoteChunk(int pid, uintptr_t addr, void* buf, size_t n);
extern bool ReadRemotePages(int pid, const std::vector<uintptr_t>& pages,
                            std::vector<uint8_t>& out);
extern bool WriteRemoteBytes(int pid, uintptr_t addr, const uint8_t* bytes, size_t len);

#define OLOG(...) __android_log_print(ANDROID_LOG_INFO, "ATraceBridge", __VA_ARGS__)

namespace {

struct Hit {
    uintptr_t addr = 0;
    uint64_t raw = 0;
};

std::mutex g_mux;
std::vector<Hit> g_hits;
std::string g_status = "就绪";
std::atomic<bool> g_running{false};
int g_pid = 0;
int g_type = TYPE_DWORD;

constexpr size_t kMaxExact = 200000;
constexpr size_t kMaxFuzzy = 1000000;
constexpr size_t kChunk = 256 * 1024;

// 搜索值解析（支持 100 / 0x64 / 10~20），与 ImGui 侧语义一致。
bool ParseNum(const std::string& s, bool isFloat, int64_t& iv, double& dv) {
    const char* p = s.c_str();
    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p) return false;
    if (isFloat) {
        char* e = nullptr;
        dv = strtod(p, &e);
        return e && !*e;
    }
    bool hex = p[0] == '0' && (p[1] == 'x' || p[1] == 'X');
    char* e = nullptr;
    iv = strtoll(p, &e, hex ? 16 : 10);
    return e && !*e;
}

bool ParseTarget(const std::string& str, int type, int64_t& iv, double& dv,
                 bool& isRange, int64_t& imin, int64_t& imax,
                 double& dmin, double& dmax) {
    if (str.empty()) return false;
    bool isFloat = (type == TYPE_FLOAT || type == TYPE_DOUBLE);
    size_t tilde = str.find('~');
    if (tilde != std::string::npos) {
        isRange = true;
        auto trim = [](std::string s) {
            size_t b = s.find_first_not_of(" \t");
            if (b == std::string::npos) return std::string();
            return s.substr(b, s.find_last_not_of(" \t") - b + 1);
        };
        return ParseNum(trim(str.substr(0, tilde)), isFloat, imin, dmin) &&
               ParseNum(trim(str.substr(tilde + 1)), isFloat, imax, dmax);
    }
    isRange = false;
    return ParseNum(str, isFloat, iv, dv);
}

void SetStatus(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_mux);
    g_status = s;
}

// 按类型掩码过滤区域 id；掩码 0 = 全部。
uint32_t AreasToMask(const std::vector<int>& areas) {
    uint32_t mask = 0;
    for (int a : areas) {
        if (a == RANGE_ALL) return 0;
        mask |= (a == RANGE_OTHER) ? (1u << 31) : (uint32_t)a;
    }
    return mask;
}

// 批量读取命中地址的当前值（一次 su 取回涉及的全部页面）。
bool ReadHitValues(int pid, const std::vector<Hit>& hits, int type,
                   std::vector<uint8_t>& values) {
    int stride = MemTypeSize(type);
    std::vector<uintptr_t> pv;
    pv.reserve(hits.size() * 2);
    for (const auto& h : hits) {
        uintptr_t pg = h.addr & ~(uintptr_t)4095;
        pv.push_back(pg);
        if (((h.addr & 4095) + (uintptr_t)stride) > 4096)
            pv.push_back(pg + 4096);
    }
    std::sort(pv.begin(), pv.end());
    pv.erase(std::unique(pv.begin(), pv.end()), pv.end());
    if (pv.empty()) return false;
    if (!ReadRemotePages(pid, pv, values)) return false;
    // 重新排布为与 hits 对齐的值数组。
    std::vector<uint8_t> packed(hits.size() * (size_t)stride);
    for (size_t i = 0; i < hits.size(); ++i) {
        uintptr_t pg = hits[i].addr & ~(uintptr_t)4095;
        size_t pi = (size_t)(std::lower_bound(pv.begin(), pv.end(), pg) -
                             pv.begin());
        size_t off = (size_t)(hits[i].addr & 4095);
        uint8_t* dst = packed.data() + i * (size_t)stride;
        if (off + (size_t)stride <= 4096) {
            memcpy(dst, values.data() + pi * 4096 + off, (size_t)stride);
        } else {
            size_t first = 4096 - off;
            memcpy(dst, values.data() + pi * 4096 + off, first);
            memcpy(dst + first, values.data() + (pi + 1) * 4096,
                   (size_t)stride - first);
        }
    }
    values.swap(packed);
    return true;
}

// JNI 的 NewStringUTF 要求 **Modified UTF-8**；传入非法字节会直接让 ART
// abort（"JNI DETECTED ERROR: input is not valid Modified UTF-8"）。
// 这里统一做消毒：非法/不完整的多字节序列用一个 '?' 替换，保证永不 abort。
static std::string SanitizeUtf8(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        unsigned char c = (unsigned char)in[i];
        size_t n = 0;
        if (c < 0x80) n = 1;
        else if ((c & 0xE0) == 0xC0) n = 2;
        else if ((c & 0xF0) == 0xE0) n = 3;
        else if ((c & 0xF8) == 0xF0) n = 4;
        bool ok = (n > 0) && (i + n <= in.size());
        // Modified UTF-8（JNI 要求的）不支持 4 字节序列（emoji 等），
        // 会被 CheckJNI 判为非法 → 整段替换成一个 '?'，避免 abort。
        if (ok && n == 4) {
            out.push_back('?');
            i += 4;
            continue;
        }
        if (ok && n > 1) {
            for (size_t k = 1; k < n; ++k) {
                if (((unsigned char)in[i + k] & 0xC0) != 0x80) { ok = false; break; }
            }
        }
        // 排除 0x00（NewStringUTF 遇到内嵌 NUL 会被截断）
        if (ok && n == 1 && c == 0x00) ok = false;
        if (ok) {
            out.append(in, i, n);
            i += n;
        } else {
            out.push_back('?');
            i += 1;
        }
    }
    return out;
}

jstring ToJString(JNIEnv* env, const std::string& s) {
    return env->NewStringUTF(SanitizeUtf8(s).c_str());
}

// 按类型把当前值 cur 与目标值 target 做"相等"判定。
// 注意不能统一按 int64 比较：宽度不同时 target 只填了低 sizeof(T) 字节，
// 高位可能为 0，直接比 int64 会漏判。
template <typename T>
bool HitEq(uint64_t cur, int64_t target) {
    T c;
    memcpy(&c, &cur, sizeof(T));
    return c == (T)target;
}

// 改善的并发度与分块大小。
//
// 两个必须遵守的约束（都踩过坑）：
//  1) 内存有界。ReadRemotePages 为涉及到的每一页分配 4096 字节，而命中
//     地址通常分散（一页一个）。若一次性对所有命中构造页表，20 万条
//     命中就是 ~800MB 缓冲，会抛 std::bad_alloc；异常逃出 detached
//     线程即 std::terminate（SIGABRT 闪退）。因此按小块处理。
//  2) 远程读取串行。读取走 popen("su -c ...")，在 Android 上多线程
//     并发 fork 出 su 进程不安全（也是闪退来源）。所以「读」用全局锁
//     串行，「比较」才并行——远程 I/O 本来就是瓶颈，并行读没有收益。
constexpr int    kRefineThreads = 4;
constexpr size_t kRefineChunk   = 4096;   // 每块命中数（页缓冲 ≈16MB）

// 把 [begin, end) 这段命中涉及的页读回来（串行调用）。
// values 按 values(pageIdx * 4096 + offsetInPage)。
bool ReadRefinePages(int pid, const std::vector<Hit>& hits, size_t begin,
                     size_t end, int stride, std::vector<uintptr_t>& pages,
                     std::vector<uint8_t>& values) {
    pages.clear();
    pages.reserve((end - begin) * 2);
    for (size_t i = begin; i < end; ++i) {
        uintptr_t pg = hits[i].addr & ~(uintptr_t)4095;
        pages.push_back(pg);
        // 值跨越页边界时把下一页也带上。
        if (((hits[i].addr & 4095) + (uintptr_t)stride) > 4096)
            pages.push_back(pg + 4096);
    }
    std::sort(pages.begin(), pages.end());
    pages.erase(std::unique(pages.begin(), pages.end()), pages.end());
    if (pages.empty()) return true;
    return ReadRemotePages(pid, pages, values);
}

// 纯 CPU 比较：在已读回的 pages/values 上把 [begin, end) 中当前值等于
// target 的命中追加到 out。不下线程、不做 I/O，可安全并行。
void CompareRefineChunk(const std::vector<Hit>& hits, size_t begin, size_t end,
                        int type, int64_t target,
                        const std::vector<uintptr_t>& pages,
                        const std::vector<uint8_t>& values,
                        std::vector<Hit>& out) {
    const int stride = MemTypeSize(type);
    for (size_t i = begin; i < end; ++i) {
        uintptr_t pg = hits[i].addr & ~(uintptr_t)4095;
        size_t pi = (size_t)(std::lower_bound(pages.begin(), pages.end(), pg) -
                             pages.begin());
        size_t off = (size_t)(hits[i].addr & 4095);
        uint64_t cur = 0;
        uint8_t* dst = (uint8_t*)&cur;
        if (off + (size_t)stride <= 4096) {
            memcpy(dst, values.data() + pi * 4096 + off, (size_t)stride);
        } else {
            size_t first = 4096 - off;
            memcpy(dst, values.data() + pi * 4096 + off, first);
            memcpy(dst + first, values.data() + (pi + 1) * 4096,
                   (size_t)stride - first);
        }
        bool eq = false;
        switch (type) {
        case TYPE_BYTE:   eq = HitEq<int8_t>(cur, target);   break;
        case TYPE_WORD:   eq = HitEq<int16_t>(cur, target);  break;
        case TYPE_DWORD:  eq = HitEq<int32_t>(cur, target);  break;
        case TYPE_QWORD:  eq = HitEq<int64_t>(cur, target);  break;
        case TYPE_FLOAT:  eq = HitEq<float>(cur, target);    break;
        case TYPE_DOUBLE: eq = HitEq<double>(cur, target);   break;
        default:          eq = HitEq<int32_t>(cur, target);  break;
        }
        if (eq) {
            Hit h = hits[i];
            h.raw = cur;   // 保存最新值，供下一轮改善比较
            out.push_back(h);
        }
    }
}

} // namespace

extern "C" {

// ── 进程 / 注入 / 系统 ─────────────────────────────────────────────

// su 扫描 /proc：仅用 shell 内建命令（与 ImGui 侧 ScanRooted 同一
// 脚本，mksh 兼容——不能用 bash 的 read -d），输出 "pid|uid|cmdline" 行。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_scanProcesses(JNIEnv* env, jobject) {
    std::string script =
        "for d in /proc/[0-9]*; do pid=${d##*/}; "
        "read -r cmd < \"$d/cmdline\" 2>/dev/null; uid=; "
        "while IFS= read -r line; do case \"$line\" in "
        "Uid:*) set -- $line; uid=$2; break;; esac; "
        "done < \"$d/status\" 2>/dev/null; "
        "[ -n \"$cmd\" ] && echo \"$pid|$uid|$cmd\"; done";
    return ToJString(env, RunSuCommand(script));
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_injectPkg(JNIEnv* env, jobject,
                                                    jstring pkg) {
    const char* p = pkg ? env->GetStringUTFChars(pkg, nullptr) : "";
    std::string out = RunInjector(p ? p : "");
    if (p) env->ReleaseStringUTFChars(pkg, p);
    return ToJString(env, out);
}

// 一条 su 里完成「force-stop → am start → 等 pid → 立刻注入」。
// 目的：把注入时刻往前推。分开做时 force-stop / am start / 每次 pidof / 注入器
// 各要起一次 su（每次 100~200ms），实测总耗时 1.3~1.5s，注入正好落在目标基线之后；
// 合成一条后中间没有任何 su 往返。
// 按包名解析"主进程" pid。
// 不能直接用 pidof：toybox 的 pidof 比的是 comm（/proc/pid/comm，内核截断到 15 字符），
// com.example.crc_test 这种长包名永远匹配不到；而扫 cmdline 又会同时命中
// 反作弊 fork 出来的**同名子进程**（同 cmdline、同 uid，ppid 指向主进程）。
// 这里按 cmdline 精确匹配后，优先选 "ppid 不在候选集合里" 的那个（= 父进程是 zygote），
// 再按 oom_score_adj（越小越前台）排序。
static bool ReadPpidStart(pid_t pid, int* ppid, unsigned long long* start) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE* f = fopen(path, "re");
    if (!f) return false;
    char buf[1024] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return false;
    const char* rp = strrchr(buf, ')');
    if (!rp) return false;
    long long vals[24] = {0};
    int field = 0;
    const char* p2 = rp + 1;
    while (*p2 && field < 23) {
        while (*p2 == ' ') p2++;
        if (!*p2) break;
        if (field == 0) { p2++; field = 1; continue; }
        vals[field++] = strtoll(p2, (char**)&p2, 10);
    }
    if (field < 20) return false;
    if (ppid) *ppid = (int)vals[1];
    if (start) *start = (unsigned long long)vals[19];
    return true;
}

static bool IsZygoteProc(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE* f = fopen(path, "re");
    if (!f) return false;
    char comm[64] = {0};
    bool ok = fgets(comm, sizeof(comm) - 1, f) != nullptr &&
              strncmp(comm, "zygote", 6) == 0;
    fclose(f);
    return ok;
}

// 按包名选"主进程"（与注入器 Utils::getProcessPid 同一套规则）：
//   1) cmdline == pkg；
//   2) 优先 ppid 是 zygote（看门狗的 ppid 是主进程）；
//   3) 否则 starttime 最小（主进程比看门狗先存在）。
static int ResolveAppPidImpl(const std::string& pkg) {
    if (pkg.empty()) return 0;
    struct Cand { int pid; bool zy; unsigned long long start; };
    std::vector<Cand> cands;
    DIR* d = opendir("/proc");
    if (!d) return 0;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        int pid = atoi(e->d_name);
        if (pid <= 0) continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
        FILE* f = fopen(path, "re");
        if (!f) continue;
        char buf[512] = {0};
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        if (n == 0) continue;
        if (pkg != buf) continue;
        int ppid = 0;
        unsigned long long st = 0;
        if (!ReadPpidStart((pid_t)pid, &ppid, &st)) continue;
        cands.push_back({pid, ppid > 0 && IsZygoteProc(ppid), st});
    }
    closedir(d);
    if (cands.empty()) return 0;

    int best = 0;
    unsigned long long bestStart = ~0ULL;
    for (auto& c : cands) {
        if (!c.zy) continue;
        if (c.start < bestStart) { bestStart = c.start; best = c.pid; }
    }
    if (best > 0) return best;
    for (auto& c : cands) {
        if (c.start < bestStart) { bestStart = c.start; best = c.pid; }
    }
    return best;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_resolveAppPid(JNIEnv* env, jobject, jstring pkg) {
    const char* p = pkg ? env->GetStringUTFChars(pkg, nullptr) : "";
    std::string s = p ? p : "";
    if (p) env->ReleaseStringUTFChars(pkg, p);
    return ResolveAppPidImpl(s);
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_launchAndInjectFast(
        JNIEnv* env, jobject, jstring pkg, jstring comp, jstring flags) {
    const char* p = pkg ? env->GetStringUTFChars(pkg, nullptr) : "";
    const char* c = comp ? env->GetStringUTFChars(comp, nullptr) : "";
    const char* f = flags ? env->GetStringUTFChars(flags, nullptr) : "";
    std::string P = p ? p : "", C = c ? c : "", F = f ? f : "";
    if (p) env->ReleaseStringUTFChars(pkg, p);
    if (c) env->ReleaseStringUTFChars(comp, c);
    if (f) env->ReleaseStringUTFChars(flags, f);

    if (C.empty()) return ToJString(env, "ERR no component");
    // 必须复用 RunInjectorArgs 的同一套参数：-l <agent> + --key-file/--client-uid。
    // 之前自己拼 "injector -p pkg -w" 少了这些，注入器直接打 usage 退出，
    // 所以每一轮快路径都失败、失败原因还完全一样（外部实测三次一模一样）。
    std::string inner = BuildInjectorInner("-p " + P + " -w -t 8000 " + F);
    if (inner.rfind("错误", 0) == 0) return ToJString(env, inner);

    // 一条 su 走完：force-stop → am start → **注入器自己** watch 进程出现并立刻注入。
    // 上一版在这里自己写 shell 轮询 pidof，嵌套引号在 su -c '...' 里被打散，
    // 直接语法错误 → 立刻回退，等于白跑一趟（实测多花 3.5s）。
    // 用注入器自带的 -w（logcat/inotify 监听进程启动）就没有 shell 循环，最稳也最快。
    std::string script =
        "am force-stop " + P + " >/dev/null 2>&1; "
        "am start -n " + C + " >/dev/null 2>&1; "
        "echo FAST_BEGIN; "
        "exec " + inner;
    std::string out = RunSuCommand(script);
    // 快路径问诊：命令与结果都落盘（/sdcard/rbwork/atrace_pid.log）
    {
        FILE* lf = fopen("/storage/emulated/0/rbwork/atrace_pid.log", "ae");
        if (lf) {
            fprintf(lf, "[fast] pkg=%s ok=%d\n  cmd=%s\n  out=%s\n",
                    P.c_str(),
                    (out.find("Injection successful") != std::string::npos) ? 1 : 0,
                    inner.c_str(), out.substr(0, 600).c_str());
            fclose(lf);
        }
    }
    return ToJString(env, out);
}


JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_injectPid(JNIEnv* env, jobject,
                                                    jint pid) {
    return ToJString(env, RunInjectorPid(pid));
}

// extraArgs 由 Kotlin 侧按 -m/-H/-S/-C/-D/-n 拼好，直接追加给注入器。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_injectPidArgs(JNIEnv* env, jobject,
                                                        jint pid, jstring extra) {
    const char* a = extra ? env->GetStringUTFChars(extra, nullptr) : "";
    std::string args = "-i " + std::to_string((int)pid);
    if (a && *a) { args += " "; args += a; }
    if (a) env->ReleaseStringUTFChars(extra, a);
    return ToJString(env, RunInjectorArgs(args));
}

// 零 ptrace 注入（data-only GOT 劫持）：不建立 ptrace 关系。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_injectPkgZero(JNIEnv* env, jobject,
                                                        jstring pkg) {
    const char* p = pkg ? env->GetStringUTFChars(pkg, nullptr) : "";
    std::string ps = p ? p : "";
    if (p) env->ReleaseStringUTFChars(pkg, p);
    return ToJString(env, RunZeroPtraceInject(-1, ps));
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_injectPidZero(JNIEnv* env, jobject,
                                                        jint pid) {
    return ToJString(env, RunZeroPtraceInject((int)pid, ""));
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_killProcess(JNIEnv* env, jobject,
                                                      jint pid) {
    return ToJString(env, RunSuCommand("kill -9 " + std::to_string(pid)));
}

// 目标进程是否仍存活。使用 kill(pid, 0)：普通应用对其他 uid 的进程
// 会得到 EPERM（表示进程存在），仅 ESRCH 表示已退出；无需 su。
JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_procAlive(JNIEnv*, jobject,
                                                    jint pid) {
    if (pid <= 0) return JNI_FALSE;
    // 僵尸进程的 /proc/<pid> 还在、kill(pid,0) 也返回 0，但它已经死了。
    // 必须看 /proc/<pid>/stat 的状态字符（Z/X 视为已退出），否则界面会一直
    // 认为目标还活着、进程列表里也一直挂着已死的进程。
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE* f = fopen(path, "r");
    if (f) {
        char buf[512];
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[n] = 0;
        // comm 里可能有空格和括号，状态字符在**最后一个** ')' 之后
        const char* p = strrchr(buf, ')');
        if (p && p[1] == ' ' && p[2]) {
            const char st = p[2];
            return (st == 'Z' || st == 'X' || st == 'x') ? JNI_FALSE : JNI_TRUE;
        }
        return JNI_TRUE;
    }
    if (kill((pid_t)pid, 0) == 0) return JNI_TRUE;
    return errno == EPERM ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_suCmd(JNIEnv* env, jobject,
                                                jstring cmd) {
    const char* c = cmd ? env->GetStringUTFChars(cmd, nullptr) : "";
    std::string out = RunSuCommand(c ? c : "");
    if (c) env->ReleaseStringUTFChars(cmd, c);
    return ToJString(env, out);
}

// ── SO 通道（agent 加密 socket，与 ImGui 侧同一实现）──────────────

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketSetTarget(JNIEnv* env,
                                                          jobject,
                                                          jstring pkg) {
    const char* p = pkg ? env->GetStringUTFChars(pkg, nullptr) : "";
    g_ov_socket.SetTargetPackage(p ? p : "");
    if (p) env->ReleaseStringUTFChars(pkg, p);
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketConnect(JNIEnv*, jobject) {
    g_ov_socket.ConnectAsync();
}

// Kotlin 侧打点（tick 里每一步都写一行，崩了就能看到最后停在哪）
extern "C" JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_trace(JNIEnv* env, jobject, jstring msg) {
    const char* c = msg ? env->GetStringUTFChars(msg, nullptr) : nullptr;
    // 取证打点已关闭：TraceLog("ui: %s", c ? c : "");
    if (c) env->ReleaseStringUTFChars(msg, c);
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketDisconnect(JNIEnv*, jobject) {
    g_ov_socket.Disconnect();
}

JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketIsConnected(JNIEnv*, jobject) {
    return g_ov_socket.IsConnected() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketStatus(JNIEnv* env, jobject) {
    return ToJString(env, g_ov_socket.StatusText());
}

// ─────────────────────────────────────────────────────────────────────────────
//  脚本执行：lua 命令立即回执 id，结果用 "LUADONE <id>" 帧异步回来。
//  这样脚本卡在菜单里时，**别的脚本照样能跑**（多线程 lua）。
// ─────────────────────────────────────────────────────────────────────────────
}  // extern "C"

static void CallUiBridgeImpl(const char* method, const std::string& arg);

namespace {
struct LuaWaiter {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    bool paused = false;
    std::string out;
};
std::mutex g_lwMu;
std::map<int, std::shared_ptr<LuaWaiter>> g_lw;
std::map<int, std::string> g_lwEarly;      // 先到结果（脚本秒结束时）
std::set<int>              g_lwPausedEarly; // 先到"暂停"帧
std::map<int, std::string> g_luaOut;       // 每个 id 的累计实时输出

void OnLuaDone(int id, const std::string& out) {
    std::shared_ptr<LuaWaiter> w;
    {
        std::lock_guard<std::mutex> lk(g_lwMu);
        auto it = g_lw.find(id);
        if (it != g_lw.end()) w = it->second;
        else {
            g_lwEarly[id] = out;
            if (g_lwEarly.size() > 32) g_lwEarly.erase(g_lwEarly.begin());
        }
    }
    if (w) {
        std::lock_guard<std::mutex> lk(w->m);
        w->out = out;
        w->done = true;
        w->cv.notify_all();
    }
}

// 脚本进入/退出"等用户"状态：暂停时**立刻**把控制权交回调用方，
// 不然 MCP 的 run_lua 会一直挂着等菜单被点。
void OnLuaPause(int id, bool paused) {
    std::shared_ptr<LuaWaiter> w;
    {
        std::lock_guard<std::mutex> lk(g_lwMu);
        if (!paused) return;
        auto it = g_lw.find(id);
        if (it != g_lw.end()) w = it->second;
        else g_lwPausedEarly.insert(id);
    }
    if (w) {
        std::lock_guard<std::mutex> lk(w->m);
        w->paused = true;
        w->cv.notify_all();
    }
}

void OnLuaOut(int id, const std::string& text) {
    {
        std::lock_guard<std::mutex> lk(g_lwMu);
        std::string& acc = g_luaOut[id];
        if (acc.size() < 200000) { acc += text; acc += '\n'; }
    }
    CallUiBridgeImpl("onLuaOutput", text);
}
}  // namespace

extern "C" {

// 执行 Lua 脚本并返回响应（超时 20s）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketSendLua(JNIEnv* env, jobject,
                                                        jstring script) {
    const char* s = script ? env->GetStringUTFChars(script, nullptr) : "";
    std::string resp = g_ov_socket.SendCommand(
        std::string("lua ") + (s ? s : ""), 8000);
    if (s) env->ReleaseStringUTFChars(script, s);

    int id = 0;
    if (sscanf(resp.c_str(), "OK started %d", &id) != 1) {
        // 忙 / 未连接 / 其它错误：原样返回
        return ToJString(env, resp);
    }
    auto w = std::make_shared<LuaWaiter>();
    bool pausedAlready = false;
    {
        std::lock_guard<std::mutex> lk(g_lwMu);
        auto e = g_lwEarly.find(id);
        if (e != g_lwEarly.end()) {
            std::string o = e->second;
            g_lwEarly.erase(e);
            return ToJString(env, o);
        }
        if (g_lwPausedEarly.erase(id) > 0) pausedAlready = true;
        else g_lw[id] = w;
    }
    std::string out;
    if (pausedAlready) {
        std::lock_guard<std::mutex> lk(g_lwMu);
        out = g_luaOut[id];
    } else {
        std::unique_lock<std::mutex> lk(w->m);
        if (!w->cv.wait_for(lk, std::chrono::hours(1),
                            [&] { return w->done || w->paused; })) {
            w->out = "错误: 脚本执行超时";
        }
        if (w->paused) {
            std::lock_guard<std::mutex> lk2(g_lwMu);
            out = g_luaOut[id];
            if (!out.empty() && out.back() == '\n') out.pop_back();
            out += "\n[脚本仍在后台运行：正在等待悬浮窗菜单/输入框选择；选完会继续执行]";
        } else {
            out = w->out;
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_lwMu);
        g_lw.erase(id);
        g_luaOut.erase(id);
        g_lwPausedEarly.erase(id);
    }
    return ToJString(env, out);
}

// ── 悬浮窗 UI 请求：agent 侧 luaMenu/prompt 推上来的请求转给 Kotlin ──
static JavaVM* g_uiVm = nullptr;
static jclass  g_uiCls = nullptr;      // UiBridge 的全局引用
static jmethodID g_uiMid = nullptr;

static void UiRequestToJava(const std::string& msg) {
    if (!g_uiVm || !g_uiCls || !g_uiMid) return;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (g_uiVm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (g_uiVm->AttachCurrentThread(&env, nullptr) != JNI_OK) return;
        attached = true;
    }
    // 注意：附加到 ART 的原生线程用 FindClass 找不到 App 自己的类，
    // 所以类引用和 methodID 都在 Java 线程里（setUiCallback）缓存好。
    jstring js = env->NewStringUTF(msg.c_str());
    if (js) {
        env->CallStaticVoidMethod(g_uiCls, g_uiMid, js);
        env->DeleteLocalRef(js);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) g_uiVm->DetachCurrentThread();
}

// 通用的 UiBridge 静态方法调用（onLuaOutput 等）。
static void CallUiBridgeImpl(const char* method, const std::string& arg) {
    if (!g_uiVm || !g_uiCls) return;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (g_uiVm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (g_uiVm->AttachCurrentThread(&env, nullptr) != JNI_OK) return;
        attached = true;
    }
    jmethodID mid = env->GetStaticMethodID(g_uiCls, method, "(Ljava/lang/String;)V");
    if (mid) {
        jstring js = env->NewStringUTF(arg.c_str());
        if (js) {
            env->CallStaticVoidMethod(g_uiCls, mid, js);
            env->DeleteLocalRef(js);
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) g_uiVm->DetachCurrentThread();
}

// 通用：调用 UiBridge 的静态 String->String 方法（本地 Lua 的绘制 / 屏幕信息用）。
// 与 CallUiBridgeImpl 的区别：需要返回结果，所以不能是 void 方法。
// 注意：本文件从 560 行起整体在 extern "C" 块里；这个函数返回 std::string，
// 必须用 C++ 链接（否则 locallua.cpp 里的声明会对不上），所以先临时收掉 C 块。
}  // extern "C"（下面这个 helper 用 C++ 链接）
std::string CallUiBridgeString(const char* method, const std::string& arg) {
    if (!g_uiVm || !g_uiCls) return "ERR 悬浮窗未就绪（先开启 ATrace 悬浮窗）";
    JNIEnv* env = nullptr;
    bool attached = false;
    if (g_uiVm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (g_uiVm->AttachCurrentThread(&env, nullptr) != JNI_OK)
            return "ERR 悬浮窗未就绪（先开启 ATrace 悬浮窗）";
        attached = true;
    }
    std::string result = "ERR 悬浮窗未就绪（先开启 ATrace 悬浮窗）";
    jmethodID mid = env->GetStaticMethodID(g_uiCls, method,
                                           "(Ljava/lang/String;)Ljava/lang/String;");
    if (mid) {
        jstring js = env->NewStringUTF(arg.c_str());
        if (js) {
            jobject out = env->CallStaticObjectMethod(g_uiCls, mid, js);
            env->DeleteLocalRef(js);
            if (out) {
                const char* chars = env->GetStringUTFChars(static_cast<jstring>(out), nullptr);
                if (chars) {
                    result = chars;
                    env->ReleaseStringUTFChars(static_cast<jstring>(out), chars);
                }
                env->DeleteLocalRef(out);
            }
        }
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        result = "ERR 悬浮窗调用失败";
    }
    if (attached) g_uiVm->DetachCurrentThread();
    return result;
}
extern "C" {

extern "C" JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_setUiCallback(JNIEnv* env, jobject) {
    env->GetJavaVM(&g_uiVm);
    if (!g_uiCls) {
        jclass c = env->FindClass("com/Alive/Trace/overlay/UiBridge");
        if (c) {
            g_uiCls = reinterpret_cast<jclass>(env->NewGlobalRef(c));
            g_uiMid = env->GetStaticMethodID(g_uiCls, "onUiRequest",
                                             "(Ljava/lang/String;)V");
            env->DeleteLocalRef(c);
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    g_ov_socket.SetUiRequestHandler([](const std::string& msg) {
        UiRequestToJava(msg);
    });
    // 实时日志：脚本还在跑的时候每行 print/log 都推一次
    g_ov_socket.SetLuaOutputHandler([](int id, const std::string& line) {
        OnLuaOut(id, line);
    });
    g_ov_socket.SetLuaPauseHandler([](int id, bool paused) {
        OnLuaPause(id, paused);
    });
    g_ov_socket.SetLuaDoneHandler([](int id, const std::string& out) {
        OnLuaDone(id, out);
    });
}

// 模块列表（不需要注入 agent：引擎直接读 /proc/<pid>/maps）
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineModules(JNIEnv* env, jobject, jint pid) {
    if (pid <= 0) return ToJString(env, "");
    std::string r;
    {
        std::lock_guard<std::mutex> lock(g_engMu);
        if ((g_engChild <= 0 || g_engTarget != static_cast<pid_t>(pid)) &&
            !EngineSpawnLocked(static_cast<pid_t>(pid))) {
            return ToJString(env, "");
        }
        r = EngineExecLocked("modules", 20000);
    }
    std::string out;
    size_t pos = 0;
    char line[1200];
    while (pos < r.size()) {
        size_t e = r.find('\n', pos);
        if (e == std::string::npos) e = r.size();
        std::string ln = r.substr(pos, e - pos);
        pos = e + 1;
        unsigned long long a = 0;
        char path[1024] = {0};
        if (sscanf(ln.c_str(), "MOD 0x%llx %1023[^\n]", &a, path) == 2) {
            snprintf(line, sizeof(line), "0x%llx %s\n", a, path);
            out += line;
        }
    }
    return ToJString(env, out);
}

// ── agent socket 管理：列出持有者 / 杀掉 / 通用命令 ──
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineAgents(JNIEnv* env, jobject) {
    if (!EngineAlive()) return ToJString(env, "");
    return ToJString(env, EngineExec("agents", 20000));
}

JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_killPid(JNIEnv*, jobject, jint pid) {
    if (pid <= 0) return JNI_FALSE;
    // 直接 root shell kill：杀进程**不需要**注入、不需要引擎。
    // 之前只走引擎（EngineAlive 且绑定同一个 pid 才行），未注入时必然失败，
    // 对外就表现为"需要 root"（用户实测）。
    {
        std::string r = RunSuCommand("kill -9 " + std::to_string((int)pid) + " 2>&1");
        if (::kill((pid_t)pid, 0) != 0 && errno == ESRCH) return JNI_TRUE;
        (void)r;
    }
    std::string r;
    if (EngineAlive()) {
        char cmd[48];
        snprintf(cmd, sizeof(cmd), "killpid %d", (int)pid);
        r = EngineExec(cmd, 8000);
        return r.rfind("OK", 0) == 0 ? JNI_TRUE : JNI_FALSE;
    }
    return ::kill((pid_t)pid, SIGKILL) == 0 ? JNI_TRUE : JNI_FALSE;
}

// 通用 socket 命令（"killtask 0" 之类），同步拿响应。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketCmd(JNIEnv* env, jobject, jstring cmd) {
    const char* c = cmd ? env->GetStringUTFChars(cmd, nullptr) : "";
    std::string r = c ? g_ov_socket.SendCommand(std::string(c), 8000) : "ERR cmd";
    if (c) env->ReleaseStringUTFChars(cmd, c);
    return ToJString(env, r);
}

// ── 引擎直控（给 UI 显示状态 / 手动重启用）──
extern "C" JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineStart(JNIEnv*, jobject, jint pid) {
    return EnsureEngine(pid) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineRunning(JNIEnv*, jobject) {
    return EngineAlive() ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineStop(JNIEnv*, jobject) {
    std::lock_guard<std::mutex> lk(g_engMu);
    EngineKillLocked();
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_engineExec(JNIEnv* env, jobject, jstring cmd) {
    const char* c = cmd ? env->GetStringUTFChars(cmd, nullptr) : "";
    std::string r = c ? EngineExec(std::string(c), 120000) : "ERR no cmd";
    if (c) env->ReleaseStringUTFChars(cmd, c);
    return ToJString(env, r);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketSendRaw(JNIEnv* env, jobject,
                                                        jstring cmd) {
    const char* c = cmd ? env->GetStringUTFChars(cmd, nullptr) : "";
    bool ok = c ? g_ov_socket.SendRaw(c) : false;
    if (c) env->ReleaseStringUTFChars(cmd, c);
    return ok ? JNI_TRUE : JNI_FALSE;
}

// 远程分配内存页：注入器 --alloc 模式，返回 "0x<地址>" 或错误文本。
extern "C" JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_allocRemote(JNIEnv* env, jobject,
                                                      jint pid, jlong size,
                                                      jstring prot) {
    const char* p = prot ? env->GetStringUTFChars(prot, nullptr) : "rw";
    std::string args = "-i " + std::to_string(pid) + " --alloc " +
                       std::to_string((unsigned long long)size) +
                       " --prot " + (p ? p : "rw");
    if (p) env->ReleaseStringUTFChars(prot, p);
    std::string out = RunInjectorArgs(args);
    // 提取 "ALLOC 0x..." 的地址部分。
    size_t pos = out.find("ALLOC 0x");
    if (pos != std::string::npos) {
        std::string addr = out.substr(pos + 6);
        while (!addr.empty() && (addr.back() == '\n' || addr.back() == '\r'))
            addr.pop_back();
        return ToJString(env, addr);
    }
    return ToJString(env, "ERR:" + out);
}

// ── 内存读写 ────────────────────────────────────────────────────────

JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memWrite(JNIEnv* env, jobject,
                                                   jint pid, jlong addr,
                                                   jbyteArray data) {
    if (!data) return JNI_FALSE;
    const jsize len = env->GetArrayLength(data);
    if (len <= 0) return JNI_FALSE;
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    env->GetByteArrayRegion(data, 0, len, reinterpret_cast<jbyte*>(buf.data()));
    if (env->ExceptionCheck()) return JNI_FALSE;
    return WriteRemoteBytes(pid, static_cast<uintptr_t>(addr), buf.data(), buf.size())
        ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memRead(JNIEnv* env, jobject,
                                                  jint pid, jlong addr,
                                                  jint len) {
    if (pid <= 0 || len <= 0) return nullptr;
    if (len <= 0x40000 && EnsureEngine(pid)) {
        char cmd[64];
        // 一律用 read：rpage 走引擎的窗口缓存，跨到预取窗口外时会返回**整页 0**
        //（用户实测：从断点卡片跳到 0x75000000 后翻页，数值全 0 但反汇编正常）。
        // read 只是多一次 process_vm_readv，稳定优先。
        snprintf(cmd, sizeof(cmd), "read %llx %d", (unsigned long long)addr, len);
        std::string r;
        {
            std::lock_guard<std::mutex> lock(g_engMu);
            if (g_engChild > 0 && g_engTarget == static_cast<pid_t>(pid)) {
                r = EngineExecLocked(cmd, 20000);
            }
        }
        size_t sp = r.find(' ');
        if (sp != std::string::npos && r.rfind("HEX", 0) == 0) {
            size_t sp2 = r.find(' ', sp + 1);
            if (sp2 != std::string::npos) {
                std::string hex = r.substr(sp2 + 1);
                while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r')) hex.pop_back();
                std::vector<uint8_t> bytes;
                bytes.reserve(hex.size() / 2);
                for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                    auto hv = [](char c) -> int {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return 0;
                    };
                    bytes.push_back((uint8_t)((hv(hex[i]) << 4) | hv(hex[i + 1])));
                }
                if (!bytes.empty()) {
                    jbyteArray arr = env->NewByteArray((jsize)bytes.size());
                    env->SetByteArrayRegion(arr, 0, (jsize)bytes.size(),
                                            reinterpret_cast<const jbyte*>(bytes.data()));
                    return arr;
                }
            }
        }
    }
    std::vector<uint8_t> buf((size_t)len, 0);
    if (!ReadRemoteBytes(pid, (uintptr_t)addr, buf.data(), (size_t)len))
        return nullptr;
    jbyteArray arr = env->NewByteArray(len);
    env->SetByteArrayRegion(arr, 0, len,
                            reinterpret_cast<const jbyte*>(buf.data()));
    return arr;
}

// 目标进程 maps 中第一块可读区域起点，供内存页默认定位。
JNIEXPORT jlong JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memFirstAddress(JNIEnv*, jobject,
                                                          jint pid) {
    std::string maps = ReadRemoteMaps(pid);
    if (maps.empty()) return 0;
    size_t pos = 0;
    while (pos < maps.size()) {
        size_t e = maps.find('\n', pos);
        if (e == std::string::npos) e = maps.size();
        std::string line = maps.substr(pos, e - pos);
        pos = e + 1;
        if (line.size() < 20) continue;
        unsigned long long a = 0, b = 0;
        if (sscanf(line.c_str(), "%llx-%llx", &a, &b) != 2 || b <= a)
            continue;
        // 权限段形如 "r-xp"，仅取可读区域。
        if (line.find(" r") == std::string::npos) continue;
        return (jlong)a;
    }
    return 0;
}

// ── 搜索状态 ────────────────────────────────────────────────────────

JNIEXPORT jint JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchCount(JNIEnv*, jobject) {
    if (EngineAlive()) {
        std::string r = EngineExec("count", 8000);
        int n = 0;
        if (sscanf(r.c_str(), "COUNT %d", &n) == 1) return n;
    }
    std::lock_guard<std::mutex> lk(g_mux);
    return (jint)g_hits.size();
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchStatus(JNIEnv* env, jobject) {
    if (EngineAlive()) {
        std::string r = EngineExec("status", 8000);
        int run = 0, cnt = 0, pct = 0;
        char text[256] = {0};
        if (sscanf(r.c_str(), "STATUS %d %d %d %255[^\n]", &run, &cnt, &pct, text) >= 3)
            return ToJString(env, text);
    }
    std::lock_guard<std::mutex> lk(g_mux);
    return ToJString(env, g_status);
}

// 搜索进度百分比（0..100）。走引擎的 STATUS 行第三个字段。
JNIEXPORT jint JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchProgress(JNIEnv*, jobject) {
    if (EngineAlive()) {
        std::string r = EngineExec("status", 8000);
        int run = 0, cnt = 0, pct = 0;
        if (sscanf(r.c_str(), "STATUS %d %d %d", &run, &cnt, &pct) >= 3) return pct;
    }
    return 0;
}

// 取消当前搜索（引擎扫到一半会停，已找到的保留）。
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchCancel(JNIEnv*, jobject) {
    if (EngineAlive()) EngineExec("cancel", 8000);
}

JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchRunning(JNIEnv*, jobject) {
    if (EngineAlive()) {
        std::string r = EngineExec("status", 8000);
        int run = 0;
        if (sscanf(r.c_str(), "STATUS %d", &run) == 1) return run ? JNI_TRUE : JNI_FALSE;
    }
    return g_running ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchReset(JNIEnv*, jobject) {
    if (EngineAlive()) EngineExec("reset", 8000);
    std::lock_guard<std::mutex> lk(g_mux);
    g_hits.clear();
    g_status = "就绪";
}

// 取一页结果："addr|rawhex" 行，同时刷新为当前内存值。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchPage(JNIEnv* env, jobject,
                                                     jint offset, jint count) {
    if (EngineAlive()) {
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "page %d %d", offset, count);
        std::string r = EngineExec(cmd, 20000);
        std::string out;
        size_t pos = 0;
        while (pos < r.size()) {
            size_t e = r.find('\n', pos);
            if (e == std::string::npos) e = r.size();
            std::string ln = r.substr(pos, e - pos);
            pos = e + 1;
            unsigned long long a = 0, v = 0;
            if (sscanf(ln.c_str(), "HIT %llx %llx", &a, &v) == 2) {
                char line[64];
                snprintf(line, sizeof(line), "%llx|%016llx", a, v);
                out += line;
                out += '\n';
            }
        }
        return ToJString(env, out);
    }
    std::vector<Hit> slice;
    int type;
    int pid;
    {
        std::lock_guard<std::mutex> lk(g_mux);
        if (offset < 0 || (size_t)offset >= g_hits.size()) return ToJString(env, "");
        size_t end = std::min(g_hits.size(), (size_t)(offset + count));
        slice.assign(g_hits.begin() + offset, g_hits.begin() + end);
        type = g_type;
        pid = g_pid;
    }
    if (slice.empty()) return ToJString(env, "");
    std::vector<uint8_t> vals;
    if (ReadHitValues(pid, slice, type, vals)) {
        std::lock_guard<std::mutex> lk(g_mux);
        int stride = MemTypeSize(type);
        for (size_t i = 0; i < slice.size(); ++i) {
            uint64_t v = 0;
            memcpy(&v, vals.data() + i * (size_t)stride,
                   (size_t)stride);
            slice[i].raw = v;
        }
        // 回写当前值到全局结果（供后续过滤使用最新值）。
        size_t base = (size_t)offset;
        for (size_t i = 0; i < slice.size() && base + i < g_hits.size(); ++i)
            g_hits[base + i].raw = slice[i].raw;
    }
    std::string out;
    char line[64];
    for (const auto& h : slice) {
        snprintf(line, sizeof(line), "%llx|%016llx",
                 (unsigned long long)h.addr, (unsigned long long)h.raw);
        out += line;
        out += '\n';
    }
    return ToJString(env, out);
}

// ── 精确搜索 ────────────────────────────────────────────────────────

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchStart(
    JNIEnv* env, jobject, jint pid, jint type, jstring value,
    jintArray areas) {
    // GG 同款路径：root 引擎在目标外批量读，不注入任何东西
    {
        std::string vstr;
        if (value) {
            const char* vs0 = env->GetStringUTFChars(value, nullptr);
            if (vs0) { vstr = vs0; env->ReleaseStringUTFChars(value, vs0); }
        }
        jsize na0 = areas ? env->GetArrayLength(areas) : 0;
        std::vector<int> av0(na0);
        if (areas) env->GetIntArrayRegion(areas, 0, na0, (jint*)av0.data());
        if (EnsureEngine(pid)) {
            std::string cmd;
            BuildSearchCmd("search", type, vstr, av0, &cmd);
            LOGI("engine: %s", cmd.c_str());
            EngineExec(cmd, 8000);
            return;
        }
        LOGI("engine 启动失败，回退旧搜索（su+dd）");
    }
    if (g_running.exchange(true)) return;
    const char* vs = value ? env->GetStringUTFChars(value, nullptr) : "";
    std::string valueStr = vs ? vs : "";
    if (vs) env->ReleaseStringUTFChars(value, vs);

    jsize na = areas ? env->GetArrayLength(areas) : 0;
    std::vector<int> areaV(na);
    if (areas)
        env->GetIntArrayRegion(areas, 0, na, reinterpret_cast<jint*>(areaV.data()));

    g_pid = pid;
    g_type = type;
    SetStatus("搜索中...");
    std::thread([pid, type, valueStr, areaV] {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> hits;
        hits.reserve(8192);

        int64_t iv = 0, imin = 0, imax = 0;
        double dv = 0, dmin = 0, dmax = 0;
        bool isRange = false;
        if (!ParseTarget(valueStr, type, iv, dv, isRange, imin, imax,
                         dmin, dmax)) {
            SetStatus("搜索值格式错误 (支持 100 / 0x64 / 10~20)");
            g_running.store(false);
            return;
        }
        bool isFloat = (type == TYPE_FLOAT || type == TYPE_DOUBLE);
        try {
            MemSu mem(pid);
            SearchEngine engine(mem);
            SearchParams params;
            params.memTypeMask = AreasToMask(areaV);
            params.maxResults = kMaxExact;
            params.align = true;
            params.parallel = true;
            params.numThreads = 4;
            bool capped = false;
            auto collect = [&](uintptr_t addr, uint64_t raw) {
                if (hits.size() >= kMaxExact) { capped = true; return; }
                hits.push_back({addr, raw});
            };
            auto runSearch = [&](auto* tag) {
                using T = std::decay_t<decltype(*tag)>;
                if (isRange) {
                    long double lo = isFloat ? (long double)dmin
                                             : (long double)imin;
                    long double hi = isFloat ? (long double)dmax
                                             : (long double)imax;
                    if (lo < (long double)std::numeric_limits<T>::lowest() ||
                        hi > (long double)std::numeric_limits<T>::max())
                        return;
                    auto rs = engine.searchRange<T>(params, (T)lo, (T)hi);
                    for (const auto& r : rs.results()) {
                        if (capped) break;
                        uint64_t raw = 0;
                        memcpy(&raw, &r.value, sizeof(T));
                        collect(r.address, raw);
                    }
                } else {
                    long double v = isFloat ? (long double)dv : (long double)iv;
                    auto rs = engine.search<T>(params, (T)v);
                    for (const auto& r : rs.results()) {
                        if (capped) break;
                        uint64_t raw = 0;
                        memcpy(&raw, &r.value, sizeof(T));
                        collect(r.address, raw);
                    }
                }
            };
            switch (type) {
            case TYPE_BYTE:   runSearch((int8_t*)nullptr);  break;
            case TYPE_WORD:   runSearch((int16_t*)nullptr); break;
            case TYPE_DWORD:  runSearch((int32_t*)nullptr); break;
            case TYPE_QWORD:  runSearch((int64_t*)nullptr); break;
            case TYPE_FLOAT:  runSearch((float*)nullptr);   break;
            case TYPE_DOUBLE: runSearch((double*)nullptr);  break;
            }
            double sec = std::chrono::duration<double>(
                             std::chrono::steady_clock::now() - t0).count();
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "精确搜索完成: %zu 个结果%s (耗时 %.1fs)",
                     hits.size(), capped ? " (已达上限)" : "", sec);
            std::lock_guard<std::mutex> lk(g_mux);
            g_hits = std::move(hits);
            g_status = msg;
        } catch (const std::exception& ex) {
            SetStatus(std::string("搜索异常: ") + ex.what());
        }
        g_running.store(false);
    }).detach();
}

// ── 模糊搜索 ────────────────────────────────────────────────────────

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fuzzyStart(JNIEnv* env, jobject,
                                                     jint pid, jint type,
                                                     jintArray areas) {
    // GG 模型：引擎把每页存成快照，之后改善只跟快照比
    {
        jsize na0 = areas ? env->GetArrayLength(areas) : 0;
        std::vector<int> av0(na0);
        if (areas) env->GetIntArrayRegion(areas, 0, na0, (jint*)av0.data());
        if (EnsureEngine(pid)) {
            uint64_t mask = 0;
            bool all = false;
            for (int x : av0) { if (x == 0) { all = true; break; } mask |= (uint64_t)(int64_t)x; }
            if (all) mask = 0;
            char cmd[96];
            snprintf(cmd, sizeof(cmd), "fuzzy init %d %llx", type, (unsigned long long)mask);
            EngineExec(cmd, 8000);
            return;
        }
    }
    if (g_running.exchange(true)) return;
    jsize na = areas ? env->GetArrayLength(areas) : 0;
    std::vector<int> areaV(na);
    if (areas)
        env->GetIntArrayRegion(areas, 0, na, reinterpret_cast<jint*>(areaV.data()));
    g_pid = pid;
    g_type = type;
    SetStatus("模糊搜索初始化中...");
    std::thread([pid, type, areaV] {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> hits;
        hits.reserve(100000);
        std::string maps = ReadRemoteMaps(pid);
        if (maps.empty()) {
            SetStatus("maps 读取为空 (需要 root？目标已退出？)");
            g_running.store(false);
            return;
        }
        int stride = MemTypeSize(type);
        std::vector<uint8_t> buf(kChunk);
        bool capped = false;
        size_t pos = 0;
        while (pos < maps.size()) {
            size_t e = maps.find('\n', pos);
            if (e == std::string::npos) e = maps.size();
            std::string line = maps.substr(pos, e - pos);
            pos = e + 1;
            if (line.size() < 20) continue;
            unsigned long long a = 0, b = 0;
            if (sscanf(line.c_str(), "%llx-%llx", &a, &b) != 2 || b <= a)
                continue;
            bool ok = false;
            for (int aid : areaV)
                if (BCMAPSFLAG(line.c_str(), aid)) { ok = true; break; }
            if (!ok) continue;
            uintptr_t start = (a + 4095) & ~(uintptr_t)4095;
            uintptr_t end = b & ~(uintptr_t)4095;
            for (uintptr_t addr = start; addr < end && !capped;
                 addr += kChunk) {
                size_t want = (size_t)std::min<uintptr_t>(kChunk, end - addr);
                if (!ReadRemoteChunk(pid, addr, buf.data(), want)) continue;
                for (size_t i = 0; i + (size_t)stride <= want;
                     i += (size_t)stride) {
                    uint64_t v = 0;
                    memcpy(&v, buf.data() + i, (size_t)stride);
                    hits.push_back({addr + i, v});
                    if (hits.size() >= kMaxFuzzy) { capped = true; break; }
                }
            }
        }
        double sec = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - t0).count();
        char msg[160];
        snprintf(msg, sizeof(msg), "模糊搜索初始化完成: %zu 个地址%s (耗时 %.1fs)",
                 hits.size(), capped ? " (已达上限)" : "", sec);
        std::lock_guard<std::mutex> lk(g_mux);
        g_hits = std::move(hits);
        g_status = msg;
        g_running.store(false);
    }).detach();
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fuzzyDump(JNIEnv*, jobject) {
    if (EngineAlive()) EngineExec("fuzzy dump", 5000);
}

// 模糊快照是否就绪：初始化会清空结果集，不能用"结果数>0"判断。
JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fuzzyReady(JNIEnv*, jobject) {
    if (!EngineAlive()) return JNI_FALSE;
    std::string r = EngineExec("fuzzyready", 5000);
    return r.rfind("OK 1", 0) == 0 ? JNI_TRUE : JNI_FALSE;
}

// op: 0=未变化 1=已变化 2=变大 3=变小
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_fuzzyFilter(JNIEnv*, jobject,
                                                      jint op) {
    if (EngineAlive()) {
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "fuzzy filter %d", (int)op);
        EngineExec(cmd, 8000);
        return;
    }
    if (g_running.exchange(true)) return;
    SetStatus("过滤中...");
    std::thread([op] {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> hits;
        int pid;
        int type;
        {
            std::lock_guard<std::mutex> lk(g_mux);
            hits = g_hits;
            pid = g_pid;
            type = g_type;
        }
        if (hits.empty()) {
            SetStatus("请先初始化模糊搜索");
            g_running.store(false);
            return;
        }
        std::vector<uint8_t> vals;
        if (!ReadHitValues(pid, hits, type, vals)) {
            SetStatus("读取当前值失败 (目标已退出？)");
            g_running.store(false);
            return;
        }
        int stride = MemTypeSize(type);
        bool isFloat = (type == TYPE_FLOAT || type == TYPE_DOUBLE);
        std::vector<Hit> kept;
        kept.reserve(hits.size() / 2);
        for (size_t i = 0; i < hits.size(); ++i) {
            uint64_t cur = 0;
            memcpy(&cur, vals.data() + i * (size_t)stride, (size_t)stride);
            uint64_t old = hits[i].raw;
            bool keep = false;
            if (isFloat) {
                float cf, of;
                memcpy(&cf, &cur, 4);
                memcpy(&of, &old, 4);
                keep = op == 0 ? cf == of
                     : op == 1 ? cf != of
                     : op == 2 ? cf > of
                               : cf < of;
            } else {
                switch (stride) {
                case 1: { int8_t c = (int8_t)cur, o = (int8_t)old;
                          keep = op == 0 ? c == o : op == 1 ? c != o
                               : op == 2 ? c > o : c < o; break; }
                case 2: { int16_t c = (int16_t)cur, o = (int16_t)old;
                          keep = op == 0 ? c == o : op == 1 ? c != o
                               : op == 2 ? c > o : c < o; break; }
                case 4: { int32_t c = (int32_t)cur, o = (int32_t)old;
                          keep = op == 0 ? c == o : op == 1 ? c != o
                               : op == 2 ? c > o : c < o; break; }
                default:{ int64_t c = (int64_t)cur, o = (int64_t)old;
                          keep = op == 0 ? c == o : op == 1 ? c != o
                               : op == 2 ? c > o : c < o; break; }
                }
            }
            if (keep) {
                hits[i].raw = cur;  // 保存最新值，供下一轮比较
                kept.push_back(hits[i]);
            }
        }
        double sec = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - t0).count();
        char msg[160];
        snprintf(msg, sizeof(msg), "过滤完成: %zu / %zu (耗时 %.1fs)",
                 kept.size(), hits.size(), sec);
        std::lock_guard<std::mutex> lk(g_mux);
        g_hits = std::move(kept);
        g_status = msg;
        g_running.store(false);
    }).detach();
}

// 精确改善：在现有结果中保留当前值等于搜索值的地址。
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_searchRefine(JNIEnv* env, jobject,
                                                       jint type,
                                                       jstring value) {
    if (EngineAlive()) {
        std::string vstr;
        if (value) {
            const char* vs0 = env->GetStringUTFChars(value, nullptr);
            if (vs0) { vstr = vs0; env->ReleaseStringUTFChars(value, vs0); }
        }
        int aid = 0;
        if (sscanf("ignore", "%d", &aid) != 1) { /* 占位，保持结构简单 */ }
        std::vector<int> av;
        std::string cmd;
        BuildSearchCmd("refine", type, vstr, av, &cmd);
        EngineExec(cmd, 8000);
        return;
    }
    if (g_running.exchange(true)) return;
    const char* vs = value ? env->GetStringUTFChars(value, nullptr) : "";
    std::string valueStr = vs ? vs : "";
    if (vs) env->ReleaseStringUTFChars(value, vs);
    SetStatus("改善中...");
    std::thread([type, valueStr] {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> hits;
        int pid;
        {
            std::lock_guard<std::mutex> lk(g_mux);
            hits = g_hits;
            pid = g_pid;
        }
        if (hits.empty()) {
            SetStatus("没有可改善的结果");
            g_running.store(false);
            return;
        }
        int64_t iv = 0, imin = 0, imax = 0;
        double dv = 0, dmin = 0, dmax = 0;
        bool isRange = false;
        if (!ParseTarget(valueStr, type, iv, dv, isRange, imin, imax,
                         dmin, dmax) || isRange) {
            SetStatus("改善值格式错误");
            g_running.store(false);
            return;
        }
        const bool isFloat = (type == TYPE_FLOAT || type == TYPE_DOUBLE);
        // 改善目标值：按类型取整型/浮点两个解析结果中对应的那个。
        const int64_t target = isFloat ? (int64_t)dv : iv;
        const int stride = MemTypeSize(type);

        // 原子取块 + 多线程比较；远程读取用全局锁串行化。
        // 「读」走 popen("su -c ...")，Android 上并发 fork su 不安全；
        // 而远程 I/O 本来就是瓶颈，并发读没有收益只有风险。所以读串行、
        // 比较并行（比较是纯 CPU，且每块只持有自己那几页，内存有界）。
        const size_t total = hits.size();
        const size_t nchunks = (total + kRefineChunk - 1) / kRefineChunk;
        size_t nthreads = (size_t)kRefineThreads;
        if (nthreads > nchunks) nthreads = nchunks;
        if (nthreads == 0) nthreads = 1;

        std::vector<std::vector<Hit>> parts(nchunks);
        std::atomic<size_t> nextChunk{0};
        std::atomic<bool> readFailed{false};
        static std::mutex suMutex;   // 串行化本模块所有 su/popen 读取

        std::vector<std::thread> workers;
        workers.reserve(nthreads);
        for (size_t t = 0; t < nthreads; ++t) {
            workers.emplace_back([&] {
                // detached 线程里逃出异常 = std::terminate（闪退），全部消化。
                try {
                    for (;;) {
                        size_t c = nextChunk.fetch_add(1);
                        if (c >= nchunks) break;
                        const size_t begin = c * kRefineChunk;
                        const size_t end = std::min(total, begin + kRefineChunk);
                        std::vector<uintptr_t> pages;
                        std::vector<uint8_t> values;
                        bool ok;
                        {
                            // 只有这一个临界区碰 su；不持锁做比较。
                            std::lock_guard<std::mutex> lk(suMutex);
                            ok = ReadRefinePages(pid, hits, begin, end, stride,
                                                 pages, values);
                        }
                        if (!ok) { readFailed.store(true); continue; }
                        parts[c].reserve(end - begin);
                        CompareRefineChunk(hits, begin, end, type, target,
                                           pages, values, parts[c]);
                    }
                } catch (const std::exception& ex) {
                    OLOG("refine worker exception: %s", ex.what());
                    readFailed.store(true);
                } catch (...) {
                    OLOG("refine worker unknown exception");
                    readFailed.store(true);
                }
            });
        }
        for (auto& w : workers) w.join();

        // 按分块顺序合并，保持结果顺序与串行版一致。
        std::vector<Hit> kept;
        kept.reserve(total);
        for (auto& p : parts)
            for (auto& h : p) kept.push_back(h);
        double sec = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - t0).count();
        char msg[192];
        if (readFailed.load() && kept.empty()) {
            snprintf(msg, sizeof(msg),
                     "改善失败: 读取目标内存出错 (目标已退出？)");
        } else {
            snprintf(msg, sizeof(msg),
                     "改善完成: %zu / %zu (耗时 %.1fs)",
                     kept.size(), total, sec);
        }
        std::lock_guard<std::mutex> lk(g_mux);
        g_hits = std::move(kept);
        g_status = msg;
        g_running.store(false);
    }).detach();
}

} // extern "C"

// ── 内存页行渲染复用（与 ImGui 侧 MemLoadCont 相同逻辑）──────────
#include "Disasm.h"
#include "AsmWrite.h"
#include "bp/BpService.h"
extern BpService g_bp;

namespace {

struct MemRegionSimple {
    uintptr_t   start = 0;
    uintptr_t   end = 0;
    std::string type;
    std::string path;   // maps 行末尾的路径/模块名（可能为空）
};

// 把 ClassifyMemType 的长名映射为 ImGui/主流工具使用的短代号。
std::string ShortMemType(const std::string& t) {
    if (t == "cpp heap")   return "Ch";
    if (t == "cpp alloc")  return "Ca";
    if (t == "bss")        return "Cb";
    if (t == "anonymous")  return "A";
    if (t == "stack")      return "S";
    if (t == "ashmem")     return "As";
    if (t == "video")      return "V";
    if (t == "bad")        return "B";
    if (t == "code system")return "Xs";
    if (t == "java")       return "J";
    if (t == "cpp data")   return "Cd";
    if (t == "code app")   return "Xa";
    return "O";
}

// 取 maps 路径的模块基名（去掉目录与末尾空格）。
std::string ModuleBaseName(const std::string& path) {
    size_t b = path.find_last_of('/');
    std::string name = (b == std::string::npos) ? path : path.substr(b + 1);
    while (!name.empty() && (name.back() == ' ' || name.back() == '\r'))
        name.pop_back();
    return name;
}

// 解码某行地址处的第一条 ARM64 指令；带 LDR(literal) 的 PC 相对改写，
// 与 ImGui 侧 DisasmFirstLine 完全一致。
// 反汇编宽松解码开关（选项页控制；0=严格按架构规范）
static int g_disasmLenient = 0;

std::string DisasmFirstLineArm64(const uint8_t* bytes, size_t n,
                                 bool allowLenient = false,
                                 bool* wasLenient = nullptr) {
    std::vector<udt_disasm::Insn> insns;
    if (!udt_disasm::DisassembleSparse(udt_disasm::Arch::Arm64, bytes, n, 0,
                                       insns, allowLenient) || insns.empty())
        return "";
    if (wasLenient) *wasLenient = insns[0].lenient;
    std::string s = insns[0].mnemonic;
    if (!insns[0].op_str.empty()) s += " " + insns[0].op_str;
    if (insns[0].size >= 4) {
        uint32_t w = (uint32_t)insns[0].bytes[0] |
                     ((uint32_t)insns[0].bytes[1] << 8) |
                     ((uint32_t)insns[0].bytes[2] << 16) |
                     ((uint32_t)insns[0].bytes[3] << 24);
        uint32_t fam = w & 0x3F000000u;
        if (fam == 0x18000000u || fam == 0x1C000000u) {
            int64_t imm19 = (int64_t)(w >> 5) & 0x7FFFF;
            if (imm19 & 0x40000) imm19 -= 0x80000;
            int64_t off = imm19 * 4;
            size_t comma = insns[0].op_str.find(',');
            if (comma != std::string::npos) {
                std::string first = insns[0].op_str.substr(0, comma);
                size_t b = first.find_first_not_of(" \t");
                if (b != std::string::npos) {
                    first = first.substr(
                        b, first.find_last_not_of(" \t") - b + 1);
                    char buf[48];
                    if (off < 0)
                        snprintf(buf, sizeof(buf), "[pc, #-0x%llx]",
                                 (unsigned long long)(-off));
                    else
                        snprintf(buf, sizeof(buf), "[pc, #0x%llx]",
                                 (unsigned long long)off);
                    s = insns[0].mnemonic + " " + first + ", " + buf;
                }
            }
        }
    }
    return s;
}

std::vector<MemRegionSimple> ParseMemRegions(int pid) {
    std::vector<MemRegionSimple> out;
    std::string maps = ReadRemoteMaps(pid);
    size_t pos = 0;
    while (pos < maps.size()) {
        size_t e = maps.find('\n', pos);
        if (e == std::string::npos) e = maps.size();
        std::string line = maps.substr(pos, e - pos);
        pos = e + 1;
        if (line.size() < 20) continue;
        unsigned long long a = 0, b = 0, off = 0, ino = 0;
        char perms[8] = {0};
        char dev[32] = {0};
        char path[512] = {0};
        int n = sscanf(line.c_str(),
                       "%llx-%llx %7s %llx %31s %llu %511[^\n]",
                       &a, &b, perms, &off, dev, &ino, path);
        if (n < 6) continue;
        MemRegionSimple r;
        r.start = (uintptr_t)a;
        r.end = (uintptr_t)b;
        r.type = ClassifyMemType(perms, n >= 7 ? path : "");
        r.path = n >= 7 ? path : "";
        out.push_back(std::move(r));
    }
    return out;
}

// 带 TTL 的 maps 缓存：断点命中解析 PC 所属区域/模块时避免每次
// 都 fork su 读取 maps。
std::vector<MemRegionSimple> CachedMemRegions(int pid) {
    static std::mutex    mtx;
    static int           cached_pid = 0;
    static int64_t       cached_at  = 0;
    static std::vector<MemRegionSimple> cached;
    std::lock_guard<std::mutex> lk(mtx);
    int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    if (pid != cached_pid || now - cached_at > 3000 || cached.empty()) {
        cached = ParseMemRegions(pid);
        cached_pid = pid;
        cached_at = now;
    }
    return cached;
}

} // namespace

extern "C" {

// ── 硬件断点服务（复用 ImGui 侧 g_bp 单例，两端共享状态）──────────
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpStart(JNIEnv*, jobject, jint pid) {
    try {
        g_bp.Start(pid);
    } catch (const std::exception& ex) {
        OLOG("bpStart exception: %s", ex.what());
        g_bp.ReportError(std::string("错误: 启动异常 ") + ex.what());
    }
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpStop(JNIEnv*, jobject) {
    try {
        g_bp.Stop();
    } catch (const std::exception& ex) {
        OLOG("bpStop exception: %s", ex.what());
    }
}

JNIEXPORT jboolean JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpIsRunning(JNIEnv*, jobject) {
    try {
        return g_bp.IsRunning() ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpStatus(JNIEnv* env, jobject) {
    try {
        return ToJString(env, g_bp.Status());
    } catch (...) {
        return ToJString(env, "状态读取异常");
    }
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpSet(JNIEnv* env, jobject, jlong addr,
                                                jstring type, jint len) {
    try {
        const char* t = type ? env->GetStringUTFChars(type, nullptr) : "x";
        char line[96];
        snprintf(line, sizeof(line), "set %llx %s %d",
                 (unsigned long long)addr, t ? t : "x", len);
        if (t) env->ReleaseStringUTFChars(type, t);
        g_bp.Send(line);
    } catch (const std::exception& ex) {
        OLOG("bpSet exception: %s", ex.what());
    }
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpSetChecked(JNIEnv* env, jobject, jlong addr,
                                                     jstring type, jint len) {
    const char* text = type ? env->GetStringUTFChars(type, nullptr) : nullptr;
    const std::string name = text ? text : "";
    if (text) env->ReleaseStringUTFChars(type, text);
    return ToJString(env, g_bp.SetChecked(uintptr_t(addr), name, len));
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpCondition(JNIEnv* env, jobject, jlong addr,
                                                    jstring condition) {
    const char* text = condition ? env->GetStringUTFChars(condition, nullptr) : nullptr;
    const std::string value = text ? text : "";
    if (text) env->ReleaseStringUTFChars(condition, text);
    return ToJString(env, g_bp.ConfigureCondition(uintptr_t(addr), value));
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpConfig(JNIEnv* env, jobject, jlong addr) {
    return ToJString(env, g_bp.QueryConfig(uintptr_t(addr)));
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpClear(JNIEnv*, jobject, jlong addr) {
    char line[64];
    snprintf(line, sizeof(line), "clear %llx", (unsigned long long)addr);
    g_bp.Send(line);
    // 立刻丢掉该地址的累计命中与旧命中记录：否则界面上看起来还在"继续记录"，
    // bp_hits 也会把清除前的旧行混进来（外部实测踩到）。
    g_bp.ForgetAddr((uintptr_t)addr);
}

// 只结束断点、**保留**已命中的历史（悬浮断点按钮用）。
// bpClear 会把该地址的命中计数/记录一起丢掉（那是"清除"的语义），
// 但用户点小按钮只是想结束这个断点，历史要留着。
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpClearKeepHits(JNIEnv*, jobject, jlong addr) {
    char line[64];
    snprintf(line, sizeof(line), "clear %llx", (unsigned long long)addr);
    g_bp.Send(line);
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpClearHits(JNIEnv*, jobject) {
    g_bp.ClearHits();
}

// 清除全部断点（服务端 clearall 命令）。
JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpClearAll(JNIEnv*, jobject) {
    g_bp.Send("clearall");
    g_bp.ClearHits();   // 计数/命中记录一起清，避免"清完还在涨"的错觉
}

// 每个断点的累计命中数（"addr|type|len|count"），给悬浮窗小按钮实时刷新用。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpCounts(JNIEnv* env, jobject) {
    return ToJString(env, g_bp.CountsText());
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpCapture(JNIEnv* env, jobject, jlong addr,
        jstring reg, jlong offset, jint size, jstring condition) {
    const char* text = reg ? env->GetStringUTFChars(reg, nullptr) : nullptr;
    const std::string name = text ? text : "";
    if (text) env->ReleaseStringUTFChars(reg, text);
    const char* condText = condition ? env->GetStringUTFChars(condition, nullptr) : nullptr;
    const std::string cond = condText ? condText : "";
    if (condText) env->ReleaseStringUTFChars(condition, condText);
    return ToJString(env, g_bp.ConfigureCapture(uintptr_t(addr), name, int64_t(offset), size, cond));
}

JNIEXPORT jint JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_connectedAgentPid(JNIEnv*, jobject) {
    return g_ov_socket.IsConnected() ? g_ov_socket.AgentPid() : -1;
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpCaptureLogs(JNIEnv* env, jobject, jint pid,
                                                        jint max, jint skip) {
    return ToJString(env, g_bp.CaptureLogs(pid, max, skip));
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpClearCaptureLogs(JNIEnv*, jobject, jint pid) {
    g_bp.ClearCaptureLogs(pid);
}

// 最近一条 OK/ERR/INFO 响应（断点服务的确认行，供 MCP/电脑端判断命令是否生效）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpLastLine(JNIEnv* env, jobject) {
    try {
        return ToJString(env, g_bp.LastLine());
    } catch (...) {
        return ToJString(env, "");
    }
}

// 断点服务当前绑定的目标 pid（未运行为 0）。
JNIEXPORT jint JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpTargetPid(JNIEnv*, jobject) {
    try {
        return (jint)g_bp.TargetPid();
    } catch (...) {
        return 0;
    }
}

// 最近命中记录。每行固定 12 段，以 '|' 分隔（BpPage.kt / MCP bp_hits 依赖，
// 不要改顺序/段数）：
//   pc|tid|addr|disasm|sp|stack|regs|counter|region|module|bpt|blen
// 字段语义（P0-5 统一后）：
//   pc   = 真实命中指令地址（执行断点 = 断点地址；读写监视点 = 访问指令地址）
//   addr = 断点地址（下断时给的地址，perf_event_attr.bp_addr）
//   disasm 基于 pc 处的真实内存反汇编（不是 addr —— 读写监视点的 addr
//          是数据地址，用 addr 反汇编必然得到"假指令"）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpHits(JNIEnv* env, jobject,
                                                 jint maxN) {
    try {
        auto hits = g_bp.Hits();
        // 服务停了也用它：命中记录里的模块名不能因为 stop 就消失
        int tpid = g_bp.TargetPid();
        if (tpid <= 0) tpid = g_bp.LastTargetPid();
        std::vector<MemRegionSimple> regions;
        if (tpid > 0) regions = CachedMemRegions(tpid);
        std::string out;
        int n = 0;
        for (auto it = hits.rbegin(); it != hits.rend() && n < maxN; ++it, ++n) {
            std::string stack;
            for (size_t k = 0; k < it->stack.size(); ++k) {
                if (k) stack += '>';
                char sb[24];
                snprintf(sb, sizeof(sb), "0x%llx",
                         (unsigned long long)it->stack[k]);
                stack += sb;
            }
            std::string regs;
            for (size_t k = 0; k < it->regs.size(); ++k) {
                if (k) regs += ',';
                char rb[48];
                snprintf(rb, sizeof(rb), "%s=0x%llx",
                         it->regs[k].name.c_str(),
                         (unsigned long long)it->regs[k].value);
                regs += rb;
            }
            // 区域/模块以「命中指令地址」为准；pc 缺失（旧 agent/采样异常）时
            // 退回断点地址，至少能显示下断位置所属的模块。
            const uint64_t lookup = it->pc ? it->pc : it->addr;
            std::string region, module;
            for (const auto& r : regions) {
                if (lookup >= r.start && lookup < r.end) {
                    region = ShortMemType(r.type);
                    module = ModuleBaseName(r.path);
                    break;
                }
            }
            std::string lr_mod, lr_off;
            {
                uint64_t lr_val = 0;
                for (const auto& rg : it->regs)
                    if (rg.name == "lr") { lr_val = rg.value; break; }
                if (lr_val) {
                    for (const auto& r : regions) {
                        if (lr_val >= r.start && lr_val < r.end) {
                            lr_mod = ModuleBaseName(r.path);
                            char ob[24];
                            snprintf(ob, sizeof(ob), "0x%llx",
                                     (unsigned long long)(lr_val - r.start));
                            lr_off = ob;
                            break;
                        }
                    }
                }
            }
            char line[4096];
            snprintf(line, sizeof(line),
                     "%llx|%d|%llx|%s|%llx|%s|%s|%d|%s|%s|%d|%d|%s|%s",
                     (unsigned long long)it->pc, it->tid,
                     (unsigned long long)it->addr,
                     it->disasm.c_str(),
                     (unsigned long long)it->sp,
                     stack.c_str(), regs.c_str(),
                     it->counter, region.c_str(), module.c_str(),
                     it->bp_type, it->bp_len,
                     lr_mod.c_str(), lr_off.c_str());
            out += line;
            out += '\n';
        }
        return ToJString(env, out);
    } catch (const std::exception& ex) {
        OLOG("bpHits exception: %s", ex.what());
        return ToJString(env, "");
    }
}

// 返回 agent 的 "java_stack <tid> <max>" 原始响应：一行一帧
// className|method|file|line|native；失败时返回 "ERR ..."
//（例如该 tid 是纯 native 线程，未被 ART Attach）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_bpJavaStack(JNIEnv* env, jobject,
                                                      jint tid, jint maxDepth) {
    try {
        int md = (int)maxDepth;
        if (md <= 0 || md > 128) md = 24;
        std::string cmd = "java_stack " + std::to_string((int)tid) + " " + std::to_string(md);
        std::string r = g_ov_socket.SendCommand(cmd, 3000);
        return ToJString(env, r);
    } catch (const std::exception& ex) {
        OLOG("bpJavaStack exception: %s", ex.what());
        return ToJString(env, "");
    }
}

// agent 的 lua 日志（分配等脚本通过 print 回传结果）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketLuaLogs(JNIEnv* env, jobject) {
    return ToJString(env, g_ov_socket.SendCommand("lua_logs 0", 2000));
}

// agent 自身信息：返回 "agent pid=<N> socket=@<name>"。
// App 重启后 OState 可能丢失，但 agent 永远知道自己在哪个进程里，
// 所以电脑端/MCP 用它来确定目标 pid（断点等工具需要）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketAgentInfo(JNIEnv* env, jobject) {
    return ToJString(env, g_ov_socket.SendCommand("info", 2000));
}

// agent 运行状态摘要（pid/pkg/base/hooks/hits/uptime），供 MCP 与 UI 显示。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketAgentStatus(JNIEnv* env, jobject) {
    return ToJString(env, g_ov_socket.SendCommand("status", 3000));
}



// 目标进程内 mmap（agent 侧 alloc 命令），返回 "ALLOC 0x..." 或错误。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketAlloc(JNIEnv* env, jobject,
                                                      jlong size,
                                                      jstring prot) {
    const char* p = prot ? env->GetStringUTFChars(prot, nullptr) : "rw";
    int bits = 0;
    for (const char* c = p ? p : ""; *c; ++c) {
        if (*c == 'r') bits |= 1;
        else if (*c == 'w') bits |= 2;
        else if (*c == 'x') bits |= 4;
    }
    if (p) env->ReleaseStringUTFChars(prot, p);
    if (bits == 0) bits = 3;
    std::string cmd = "alloc " + std::to_string((unsigned long long)size) +
                      " " + std::to_string(bits);
    return ToJString(env, g_ov_socket.SendCommand(cmd, 10000));
}

// 目标进程已加载库列表（agent 侧 modules 命令）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_socketModules(JNIEnv* env, jobject) {
    return ToJString(env, g_ov_socket.SendCommand("modules", 5000));
}

// ── 反汇编 / 汇编写入（capstone + asmjit，复用 ImGui 侧封装）──────

// bytes → "助记符 操作数"（单条，失败返回空）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memDisasm(JNIEnv* env, jobject,
                                                    jbyteArray bytes) {
    jsize n = env->GetArrayLength(bytes);
    if (n < 4) return ToJString(env, "");
    std::vector<uint8_t> buf((size_t)n);
    env->GetByteArrayRegion(bytes, 0, n,
                            reinterpret_cast<jbyte*>(buf.data()));
    return ToJString(env, DisasmFirstLineArm64(buf.data(), buf.size()));
}

// 批量反汇编：同一段字节一次性交给 capstone（每行 "addr|bytes|text"）。
// MCP mem_page 用它做"一次读取 + 一次反汇编"，避免逐行远程读的开销。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memDisasmBlock(JNIEnv* env, jobject,
                                                         jlong base, jbyteArray bytes) {
    if (!bytes) return ToJString(env, "");
    jsize n = env->GetArrayLength(bytes);
    if (n < 4) return ToJString(env, "");
    std::vector<uint8_t> buf((size_t)n);
    env->GetByteArrayRegion(bytes, 0, n, reinterpret_cast<jbyte*>(buf.data()));

    std::vector<udt_disasm::Insn> insns;
    if (!udt_disasm::DisassembleSparse(udt_disasm::Arch::Arm64, buf.data(), buf.size(),
                                       (uint64_t)base, insns,
                                       g_disasmLenient != 0)) {
        // 反汇编失败（capstone 句柄/解码）：打日志，调用方会回退到逐行反汇编
        LOGI("memDisasmBlock FAILED base=0x%llx n=%d",
             (unsigned long long)base, (int)n);
        return ToJString(env, "");
    }
    std::string out;
    char line[512];
    for (const auto& it : insns) {
        std::string text = it.mnemonic;
        if (!it.op_str.empty()) { text += ' '; text += it.op_str; }
        snprintf(line, sizeof(line), "%llx|%s|%s|%d\n",
                 (unsigned long long)it.addr,
                 udt_disasm::BytesToHex(it.bytes, it.size).c_str(),
                 text.c_str(),
                 it.lenient ? 1 : 0);
        out += line;
    }
    return ToJString(env, out);
}

JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_setDisasmLenient(JNIEnv*, jobject, jboolean on) {
    g_disasmLenient = on ? 1 : 0;
}

// 内存页整页读取（复用 ImGui MemLoadCont 的逐行逻辑）：
// 每行输出 "addr|ok|hex8|disasm|type"。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memPage(JNIEnv* env, jobject,
                                                  jint pid, jlong base,
                                                  jint rows) {
    if (rows <= 0 || rows > 256) return ToJString(env, "");
    if (EnsureEngine(pid)) {
        // 一次性读 (rows*4 + 8) 字节，再本地拆行 + 反汇编
        int need = rows * 4 + 8;
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "read %llx %d", (unsigned long long)base, need);
        std::string r = EngineExec(cmd, 20000);
        std::vector<uint8_t> data;
        size_t sp1 = r.find(' ');
        size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : r.find(' ', sp1 + 1);
        if (r.rfind("HEX", 0) == 0 && sp2 != std::string::npos) {
            std::string hex = r.substr(sp2 + 1);
            while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r')) hex.pop_back();
            auto hv = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return 0;
            };
            data.reserve(hex.size() / 2);
            for (size_t i = 0; i + 1 < hex.size(); i += 2)
                data.push_back((uint8_t)((hv(hex[i]) << 4) | hv(hex[i + 1])));
        }
        auto regions = ParseMemRegions(pid);
        std::string out;
        for (int i = 0; i < rows; ++i) {
            uintptr_t a = (uintptr_t)base + (uintptr_t)i * 4;
            size_t off = (size_t)i * 4;
            bool ok = data.size() >= off + 4;
            uint8_t b[16] = {0};
            if (ok) {
                size_t avail = data.size() - off;
                size_t cp = avail < sizeof(b) ? avail : sizeof(b);
                memcpy(b, data.data() + off, cp);
            }
            bool lnBad = false;
            std::string disasm = ok
                ? DisasmFirstLineArm64(b, sizeof(b), g_disasmLenient != 0, &lnBad) : "";
            std::string type = "other";
            for (const auto& rg : regions) {
                if (a >= rg.start && a < rg.end) { type = rg.type; break; }
            }
            char line[1024];
            snprintf(line, sizeof(line), "%llx|%d|%08X|%s|%s|%d\n",
                     (unsigned long long)a, ok ? 1 : 0,
                     ok ? (unsigned int)(b[0] | (b[1] << 8) | (b[2] << 16) | ((uint32_t)b[3] << 24)) : 0u,
                     disasm.c_str(), type.c_str(), lnBad ? 1 : 0);
            out += line;
        }
        return ToJString(env, out);
    }
    auto regions = ParseMemRegions(pid);
    std::string out;
    for (int i = 0; i < rows; ++i) {
        uintptr_t a = (uintptr_t)base + (uintptr_t)i * 4;
        uint8_t b[16] = {0};
        bool ok = ReadRemoteBytes(pid, a, b, sizeof(b));
        if (!ok) {
            // 行尾跨到不可读页时退化为只读 4 字节（值 + 单条指令仍可显示）。
            ok = ReadRemoteBytes(pid, a, b, 4);
        }
        bool lnBad = false;
        std::string disasm = ok
            ? DisasmFirstLineArm64(b, sizeof(b), g_disasmLenient != 0, &lnBad) : "";
        std::string type = "other";
        for (const auto& r : regions) {
            if (a >= r.start && a < r.end) { type = r.type; break; }
        }
        char line[1024];
        snprintf(line, sizeof(line), "%llx|%d|%08X|%s|%s|%d\n",
                 (unsigned long long)a, ok ? 1 : 0,
                 ok ? (unsigned int)(b[0] | (b[1] << 8) |
                         (b[2] << 16) | ((uint32_t)b[3] << 24)) : 0u,
                 disasm.c_str(), type.c_str(), lnBad ? 1 : 0);
        out += line;
    }
    return ToJString(env, out);
}

// cd/ca/java/xa 这类区域类型（旧版 memPage 每行带的第 5 段）。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_memRegions(JNIEnv* env, jobject, jint pid) {
    // 引擎在跑：直接问引擎要 maps（类型名用同一套 ClassifyMemType 换算），
    // 避免每次翻页都 fork 一次 su 读 /proc/<pid>/maps。
    std::string r;
    {
        std::lock_guard<std::mutex> lock(g_engMu);
        if (g_engChild > 0 && g_engTarget == static_cast<pid_t>(pid)) {
            r = EngineExecLocked("maps", 20000);
        }
    }
    if (!r.empty()) {
        std::string out;
        size_t pos = 0;
        char line[512];
        while (pos < r.size()) {
            size_t e = r.find('\n', pos);
            if (e == std::string::npos) e = r.size();
            std::string ln = r.substr(pos, e - pos);
            pos = e + 1;
            unsigned long long a = 0, b = 0;
            char perms[8] = {0}, path[384] = {0};
            if (sscanf(ln.c_str(), "MAP %llx-%llx %7s %383[^\n]", &a, &b, perms, path) >= 3) {
                std::string p = (path[0] == '-' && path[1] == 0) ? "" : std::string(path);
                std::string t = ClassifyMemType(perms, p);
                snprintf(line, sizeof(line), "%llx|%llx|%s|%s\n", a, b, t.c_str(),
                         p.c_str());
                out += line;
            }
        }
        if (!out.empty()) return ToJString(env, out);
    }
    auto regions = ParseMemRegions(pid);
    std::string out;
    char line[256];
    for (const auto& r : regions) {
        snprintf(line, sizeof(line), "%llx|%llx|%s|%s\n",
                 (unsigned long long)r.start, (unsigned long long)r.end,
                 r.type.c_str(), r.path.c_str());
        out += line;
    }
    return ToJString(env, out);
}

// 只编码汇编，供共用的可撤销写入流程使用。
JNIEXPORT jbyteArray JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_asmBytes(JNIEnv* env, jobject, jstring text) {
    if (!text) return nullptr;
    const char* raw = env->GetStringUTFChars(text, nullptr);
    if (!raw) return nullptr;
    const std::string instruction(raw);
    env->ReleaseStringUTFChars(text, raw);
    std::vector<uint8_t> bytes;
    std::string error;
    if (!udt_asm::Assemble(instruction.c_str(), bytes, error) || bytes.empty()) return nullptr;
    const auto size = static_cast<jsize>(bytes.size());
    jbyteArray result = env->NewByteArray(size);
    if (result) env->SetByteArrayRegion(result, 0, size,
                                       reinterpret_cast<const jbyte*>(bytes.data()));
    return result;
}

// 文本汇编 → 写入目标地址（~A8 语法，与 ImGui 侧一致）。
// 只做汇编、不写内存：给 UI 校验"这条指令能不能汇编"用。
JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_asmAssemble(JNIEnv* env, jobject, jstring text) {
    const char* t = text ? env->GetStringUTFChars(text, nullptr) : "";
    std::string asmText = t ? t : "";
    if (text && t) env->ReleaseStringUTFChars(text, t);
    std::vector<uint8_t> bytes;
    std::string err;
    if (!udt_asm::Assemble(asmText.c_str(), bytes, err))
        return ToJString(env, "错误: " + err);
    char msg[64];
    snprintf(msg, sizeof(msg), "OK %zu 字节", bytes.size());
    return ToJString(env, msg);
}

JNIEXPORT jstring JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_asmWrite(JNIEnv* env, jobject,
                                                   jint pid, jlong addr,
                                                   jstring text) {
    const char* t = text ? env->GetStringUTFChars(text, nullptr) : "";
    std::string asmText = t ? t : "";
    if (text && t) env->ReleaseStringUTFChars(text, t);
    std::vector<uint8_t> bytes;
    std::string err;
    if (!udt_asm::Assemble(asmText.c_str(), bytes, err))
        return ToJString(env, "错误: " + err);
    if (!WriteRemoteBytes(pid, static_cast<uintptr_t>(addr), bytes.data(), bytes.size()))
        return ToJString(env, "错误: 写入失败 (目标不可写?)");
    char msg[64];
    snprintf(msg, sizeof(msg), "OK %zu 字节", bytes.size());
    return ToJString(env, msg);
}

} // extern "C"
