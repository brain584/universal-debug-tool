// root 硬件断点服务（injector --bp）的 ImGui 侧客户端。

#include "bp/BpService.h"

#include <android/log.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <sstream>

#include "Disasm.h"

#define TAG "BpService"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)

// 由 native-lib.cpp（同一共享库）提供：解压出的注入器
// 可执行文件路径。
extern std::string GetInjectorPath();
extern bool ReadRemoteBytes(int pid, uintptr_t addr, void* buf, size_t n);
// 统一的 su 入口（见 SuBridge.h）：断点服务同样要在 root 下起 injector。
#include "SuBridge.h"

namespace {

// "HIT addr=0x.. tid=.. pc=0x.. x0=0x.. x1=0x.. ... sp=0x.. pc=0x.."
static bool ParseHex64(const std::string& s, uint64_t& out) {
    const char* p = s.c_str();
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    if (*p == '\0') return false;
    uint64_t v = 0;
    for (; *p; ++p) {
        int d;
        if (*p >= '0' && *p <= '9')      d = *p - '0';
        else if (*p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
        else return false;
        v = (v << 4) | (uint64_t)d;
    }
    out = v;
    return true;
}

static bool ParseHitLine(const std::string& line, BpHit& hit) {
    std::istringstream ss(line);
    std::string tok;
    if (!(ss >> tok) || tok != "HIT") return false;
    bool seen_pc = false;   // 开头的 "pc=.." 是元数据，末尾的才是寄存器
    while (ss >> tok) {
        size_t eq = tok.find('=');
        if (eq == std::string::npos) continue;
        std::string key = tok.substr(0, eq);
        uint64_t v = 0;
        if (key == "addr") {
            if (!ParseHex64(tok.substr(eq + 1), v)) continue;
            hit.addr = (uintptr_t)v;
        } else if (key == "tid") {
            hit.tid = atoi(tok.c_str() + eq + 1);
        } else if (key == "bpt") {
            hit.bp_type = atoi(tok.c_str() + eq + 1);
        } else if (key == "blen") {
            hit.bp_len = atoi(tok.c_str() + eq + 1);
        } else if (key == "pc") {
            // P0-5：HIT 行首的 `pc=` 是「真实命中指令地址」元数据；寄存器
            // dump 里的 pc 是同一值的重复（旧 agent 会再打一遍）。只认第一次
            // 出现，避免寄存器 pc 覆盖元数据（历史上最容易被误读成命中地址）。
            if (!ParseHex64(tok.substr(eq + 1), v)) continue;
            if (!seen_pc) {
                hit.pc = v;
                seen_pc = true;
            } else {
                BpHitReg r;
                r.name = key;
                r.value = v;
                hit.regs.push_back(std::move(r));
            }
        } else if (key == "stack") {
            // "stack=0x<sp>>0x..>0x.."：第一项是起始地址
            // (sp)，其余是 sp、sp+8 ... 处的 8 字节数据
            std::string sv = tok.substr(eq + 1);
            size_t start = 0;
            while (start <= sv.size()) {
                size_t sep = sv.find('>', start);
                std::string part = (sep == std::string::npos)
                                       ? sv.substr(start)
                                       : sv.substr(start, sep - start);
                uint64_t sv2 = 0;
                if (ParseHex64(part, sv2)) {
                    if (hit.sp == 0 && hit.stack.empty())
                        hit.sp = sv2;              // 第一项 = 起始地址
                    else
                        hit.stack.push_back(sv2);  // sp、sp+8 ... 处的 8 字节数据
                }
                if (sep == std::string::npos) break;
                start = sep + 1;
            }
        } else {
            if (!ParseHex64(tok.substr(eq + 1), v)) continue;
            BpHitReg r;
            r.name = key;
            r.value = v;
            hit.regs.push_back(std::move(r));
        }
    }
    // 字段语义（P0-5 统一后）：
    //   addr = 断点地址（下断时给的地址，perf_event_attr.bp_addr）
    //   pc   = 真实命中指令地址（执行断点 = addr；读写监视点 = 访问指令地址）
    //   反汇编一律基于 pc，绝不能用 addr。
    // 旧版 injector 的样本里 PC 可能为 0（部分内核采样缺失）：执行断点
    // （bpt==4）用断点地址兜底，否则 BpService 会因 pc==0 跳过反汇编，
    // UI 里只剩下一个无法定位指令的 addr。读写监视点不能这样兜底 ——
    // addr 是数据地址，不是指令地址。
    if (hit.pc == 0 && hit.addr != 0 && hit.bp_type == 4) {
        hit.pc = hit.addr;
        LOGW("HIT pc=0，按执行断点语义用 addr=0x%llx 兜底",
             (unsigned long long)hit.addr);
    }
    return hit.addr != 0 || !hit.regs.empty();
}

} // 匿名命名空间

BpService g_bp;

BpService::~BpService() {
    Stop();
}

bool BpService::IsRunning() const {
    return m_running.load();
}

int BpService::TargetPid() const {
    return m_pid.load();
}

void BpService::Start(int pid) {
    if (m_running.load()) return;
    Stop();   // 回收之前的工作线程（如果有）
    if (!Spawn(pid)) {
        SetStatus("错误: 无法启动断点服务（su 失败？）");
        return;
    }
    { std::lock_guard<std::mutex> lock(m_mu); m_captureRings.clear(); m_captureBytes = 0; m_captureEvictedRecords = 0; m_perfLost = 0; }
    m_pid.store(pid);
    m_lastPid.store(pid);
    m_running.store(true);
    SetStatus("启动中...");
    m_thread = std::thread(&BpService::ReadLoop, this);
    LOGI("breakpoint service start pid=%d", pid);
}

bool BpService::Spawn(int pid) {
    std::string inj = GetInjectorPath();
    if (inj.empty()) {
        SetStatus("错误: injector 路径未设置");
        return false;
    }

    // 命令形式与**原始实现逐字一致**（用户指出的先前实现）：
    //     su -c '<injector> --bp <pid>' 2>/dev/null
    // 注意用 SuSpawnCommand 而不是 SuWrap：
    //   SuWrap 内部会再套 `/system/bin/sh -c`，而这里下面自己已经
    //   `execl("/system/bin/sh","-c",...)`，两层一叠变成 sh→sh→su→sh，
    //   引号被吃、`--bp` 被当成命令名 → 子进程秒退 → 断点显示"未启动"。
    // ⚠️ 也不能合并 stderr：本服务与子进程之间是走 stdout 的文本协议。
    std::string cmd = SuSpawnCommand(std::string(inj) + " --bp " + std::to_string(pid) +
                                     " --parent " + std::to_string(getpid()));

    int to_child[2], from_child[2];
    if (pipe(to_child) != 0 || pipe(from_child) != 0) return false;

    pid_t child = fork();
    if (child < 0) {
        close(to_child[0]); close(to_child[1]);
        close(from_child[0]); close(from_child[1]);
        return false;
    }
    if (child == 0) {
        // 独立进程组：停止时可以整组干掉（sh → su → injector），
        // 否则只杀掉 sh，injector 会残留并且继续往旧管道写命中。
        setpgid(0, 0);
        dup2(to_child[0], STDIN_FILENO);
        dup2(from_child[1], STDOUT_FILENO);
        close(to_child[0]); close(to_child[1]);
        close(from_child[0]); close(from_child[1]);
        execl("/system/bin/sh", "sh", "-c", cmd.c_str(), (char*)nullptr);
        _exit(127);
    }
    setpgid(child, child);   // 父进程也设一次，消除竞态

    close(to_child[0]);
    close(from_child[1]);
    m_child = (int)child;
    m_write_fd = to_child[1];
    m_read_fd = from_child[0];
    return true;
}

void BpService::Stop() {
    if (m_thread.joinable()) {
        m_running.store(false);
        // 1) 先礼貌退出：服务端收到 quit 会关掉所有 perf_event，之后不再产生命中
        if (m_write_fd >= 0) {
            const char q[] = "quit\n";
            (void)!write(m_write_fd, q, sizeof(q) - 1);
            ::usleep(50 * 1000);
        }
        if (m_child > 0) {
            kill(m_child, SIGTERM);
            kill(-m_child, SIGTERM);   // 整组（sh/su/injector）
        }
        if (m_write_fd >= 0) close(m_write_fd);   // 子进程 stdin 到达 EOF
        m_write_fd = -1;
        m_thread.join();
        if (m_child > 0) {
            kill(-m_child, SIGKILL);   // 收尾：确保没有残留进程继续记命中
            int st = 0;
            waitpid(m_child, &st, WNOHANG);   // 如果子进程已退出则回收
        }
    }
    if (m_read_fd >= 0) close(m_read_fd);
    m_read_fd = -1;
    m_child = -1;
    m_pid.store(0);
    SetStatus("已停止");
}

void BpService::Send(const std::string& line) {
    if (!m_running.load() || m_write_fd < 0) return;
    std::string s = line;
    s += '\n';
    const char* p = s.data();
    size_t left = s.size();
    while (left > 0) {
        ssize_t w = write(m_write_fd, p, left);
        if (w <= 0) break;
        p += w;
        left -= (size_t)w;
    }
}

void BpService::ReportError(const std::string& s) {
    SetStatus(s);
}

void BpService::ReadLoop() {
    // 给子进程一点启动时间；如果它立即退出（例如 `su`
    // 失败），报告具体原因而不是笼统的 "stopped"。
    usleep(150 * 1000);
    int wstatus = 0;
    pid_t wres = m_child > 0 ? waitpid(m_child, &wstatus, WNOHANG) : -1;
    if (wres == m_child) {
        SetStatus("错误: 断点服务未启动（su 失败或无 root 权限）");
        m_running.store(false);
        return;
    }

    // 64 KiB reads with a short poll interval: a hot breakpoint can emit
    // tens of KiB per second, and the old 4 KiB/300 ms loop could never
    // drain it, leaving the root service blocked on write.
    char buf[65536];
    std::string pending;
    while (m_running.load()) {
        struct pollfd pfd;
        pfd.fd = m_read_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, 20);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        // A pipe can report POLLIN and POLLHUP together. Drain the final
        // complete capture lines before treating the service as disconnected.
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;
            continue;
        }

        ssize_t n = read(m_read_fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        buf[n] = '\0';
        pending.append(buf, (size_t)n);

        size_t nl;
        while ((nl = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, nl);
            pending.erase(0, nl + 1);
            if (line.empty()) continue;
            if (line.rfind("CAPTURE ", 0) != 0) LOGI("bp line: %s", line.c_str());

            if (line.rfind("CAPACK ", 0) == 0) {
                std::istringstream response(line.substr(7));
                uint64_t token = 0; response >> token;
                std::string text; std::getline(response >> std::ws, text);
                {
                    std::lock_guard<std::mutex> lock(m_captureReplyMu);
                    m_captureReplyToken = token;
                    m_captureReply = text;
                }
                m_captureReplyCv.notify_all();
            } else if (line.rfind("CAPDROP ", 0) == 0) {
                unsigned long long address = 0, count = 0;
                if (sscanf(line.c_str() + 8, "%llx %llu", &address, &count) == 2) {
                    std::lock_guard<std::mutex> lock(m_mu);
                    m_captureRateDropped += count;
                }
            } else if (line.rfind("CAPLOST ", 0) == 0) {
                std::istringstream message(line.substr(8));
                uint64_t address = 0, count = 0;
                if (message >> address >> count) {
                    std::lock_guard<std::mutex> lock(m_mu);
                    m_perfLost += count;
                }
            } else if (line.rfind("CAPTURE ", 0) == 0) {
                uint64_t address = 0;
                const auto start = line.find(" bp=0x");
                if (start != std::string::npos && ParseHex64(line.substr(start + 4,
                        line.find(' ', start + 4) - start - 4), address)) {
                    std::lock_guard<std::mutex> lock(m_mu);
                    if (!m_captureRings.count(address) && m_captureRings.size() >= 16) {
                        auto oldest = m_captureRings.begin();
                        for (auto it = m_captureRings.begin(); it != m_captureRings.end(); ++it) {
                            if (it->second.lines.empty()) { oldest = it; break; }
                            if (!oldest->second.lines.empty() &&
                                strtoull(it->second.lines.back().c_str() + 12, nullptr, 10) <
                                strtoull(oldest->second.lines.back().c_str() + 12, nullptr, 10)) oldest = it;
                        }
                        for (const auto& old : oldest->second.lines) m_captureBytes -= old.size() + 1;
                        m_captureEvictedRecords += oldest->second.lines.size() + oldest->second.overwritten;
                        m_captureRings.erase(oldest);
                    }
                    {
                        auto& ring = m_captureRings[address];
                        ring.pid = m_pid.load();
                        ring.lines.push_back(line);
                        m_captureBytes += line.size() + 1;
                        if (ring.lines.size() > 4096) {
                            m_captureBytes -= ring.lines.front().size() + 1;
                            ring.lines.pop_front(); ++ring.overwritten;
                        }
                        // Keep UIREQ / logAll responses below the encrypted socket's 1 MiB cap.
                        while (m_captureBytes > 8 * 1024 * 1024) {
                            auto oldest = m_captureRings.end();
                            uint64_t sequence = UINT64_MAX;
                            for (auto it = m_captureRings.begin(); it != m_captureRings.end(); ++it) {
                                if (it->second.lines.empty()) continue;
                                const auto n = strtoull(it->second.lines.front().c_str() + 12, nullptr, 10);
                                if (n < sequence) { sequence = n; oldest = it; }
                            }
                            if (oldest == m_captureRings.end()) break;
                            auto& evicted = oldest->second;
                            m_captureBytes -= evicted.lines.front().size() + 1;
                            evicted.lines.pop_front(); ++evicted.overwritten;
                        }
                    }
                }
            } else if (line.rfind("HIT ", 0) == 0) {
                BpHit hit;
                if (ParseHitLine(line, hit)) {
                    // 反汇编**始终以 hit.pc 为基准**（真实命中指令地址；
                    // 执行断点 = 断点地址，读写监视点 = 访问指令地址）。
                    // 绝不能用 hit.addr：读写监视点的 addr 是数据地址，
                    // 用数据地址反汇编就会得到"ldr w8,[x8]"这类假指令
                    //（P0-5 现象：addr 处实际是 cmp，而 disasm 却是另一条）。
                    // 在互斥锁外执行：远程读取耗时，
                    // 不能阻塞渲染线程上的 Hits()/Status()。
                    int pid = m_pid.load();
                    if (pid > 0 && hit.pc != 0) {
                        uint8_t bytes[16] = {0};
                        if (ReadRemoteBytes(pid, (uintptr_t)hit.pc, bytes,
                                            sizeof(bytes))) {
                            std::vector<udt_disasm::Insn> insns;
                            if (udt_disasm::Disassemble(
                                    udt_disasm::Arch::Arm64, bytes,
                                    sizeof(bytes), hit.pc, 1, insns) &&
                                !insns.empty()) {
                                hit.disasm = insns[0].mnemonic;
                                if (!insns[0].op_str.empty()) {
                                    hit.disasm += " ";
                                    hit.disasm += insns[0].op_str;
                                }
                            }
                        }
                    }
                    {
                        std::lock_guard<std::mutex> lk(m_mu);
                        auto key = std::make_tuple(hit.addr, hit.bp_type,
                                                   hit.bp_len);
                        hit.counter = ++m_counts[key];
                        auto& ring = m_hitRings[key];
                        ring.push_back(std::move(hit));
                        if (ring.size() > 40) ring.pop_front();
                    }
                }
            } else if (line.rfind("ERR ", 0) == 0) {
                SetStatus("错误: " + line.substr(4));
                SetLastLine(line);
            } else if (line.rfind("INFO breakpoint service started", 0) == 0) {
                SetStatus("运行中 (pid=" + std::to_string(m_pid.load()) + ")");
                SetLastLine(line);
            } else if (line.rfind("OK ", 0) == 0) {
                SetLastLine(line);
            }
        }
    }

    if (m_running.load()) {
        SetStatus("已停止 (断点服务进程退出)");
    }
    m_running.store(false);
}

void BpService::ForgetAddr(uintptr_t addr) {
    std::lock_guard<std::mutex> lk(m_mu);
    for (auto it = m_counts.begin(); it != m_counts.end();) {
        if ((uintptr_t)std::get<0>(it->first) == addr) it = m_counts.erase(it);
        else ++it;
    }
    for (auto it = m_hitRings.begin(); it != m_hitRings.end();) {
        if ((uintptr_t)std::get<0>(it->first) == addr) it = m_hitRings.erase(it);
        else ++it;
    }
    auto capture = m_captureRings.find(addr);
    if (capture != m_captureRings.end()) {
        for (const auto& line : capture->second.lines) m_captureBytes -= line.size() + 1;
        m_captureRings.erase(capture);
    }
}

void BpService::ClearHits() {
    // 命中环形与「每个断点小环」一起清（下面原有代码继续清 m_hits 的历史字段）

    std::lock_guard<std::mutex> lk(m_mu);
    m_hitRings.clear();
    m_counts.clear();
    m_captureRings.clear();
    m_captureBytes = 0;
    m_captureEvictedRecords = 0;
    m_perfLost = 0;
    m_captureRateDropped = 0;
}

std::vector<BpHit> BpService::Hits() const {
    std::vector<BpHit> out;
    std::lock_guard<std::mutex> lk(m_mu);
    // 合并各断点的环形（组内保持时间顺序）
    size_t total = 0;
    for (const auto& kv : m_hitRings) total += kv.second.size();
    out.reserve(total);
    for (const auto& kv : m_hitRings)
        for (const BpHit& h : kv.second) out.push_back(h);
    return out;
}

std::string BpService::CountsText() const {
    std::lock_guard<std::mutex> lk(m_mu);
    std::string out;
    char line[96];
    for (const auto& kv : m_counts) {
        const uintptr_t addr = std::get<0>(kv.first);
        const int type = std::get<1>(kv.first);
        const int len  = std::get<2>(kv.first);
        const char* t = (type == 1) ? "r" : (type == 2) ? "w" : (type == 3) ? "rw" : "x";
        snprintf(line, sizeof(line), "%llx|%s|%d|%d\n",
                 (unsigned long long)addr, t, len, kv.second);
        out += line;
    }
    return out;
}

int BpService::LastTargetPid() const { return m_lastPid.load(); }

std::string BpService::Status() const {
    std::lock_guard<std::mutex> lk(m_mu);
    return m_status;
}

std::string BpService::LastLine() const {
    std::lock_guard<std::mutex> lk(m_mu);
    return m_last_line;
}

void BpService::SetStatus(const std::string& s) {
    std::lock_guard<std::mutex> lk(m_mu);
    m_status = s;
}

void BpService::SetLastLine(const std::string& s) {
    std::lock_guard<std::mutex> lk(m_mu);
    m_last_line = s;
}

static bool ValidConditionText(const std::string& text);

std::string BpService::ConfigureCapture(uintptr_t addr, const std::string& reg, int64_t offset,
                                       int size, const std::string& condition) {
    if (!ValidConditionText(condition)) return "ERR condition must be <=256 bytes without whitespace";
    if (!addr || size < 0 || size > 1024) return "ERR capture size must be 0..1024 and address must be nonzero";
    if (reg.empty() || reg.size() > 4 || reg.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789") != std::string::npos)
        return "ERR invalid register";
    std::unique_lock<std::mutex> command(m_captureCommandMu);
    if (!IsRunning()) return "ERR breakpoint service not running; start it first";
    std::unique_lock<std::mutex> reply(m_captureReplyMu);
    const auto token = ++m_captureToken;
    m_captureReplyToken = 0;
    std::string text;
    char head[160];
    snprintf(head, sizeof(head), "capture %llx %s %lld %d %llu",
        (unsigned long long)addr, reg.c_str(), (long long)offset, size, (unsigned long long)token);
    text = head;
    if (!condition.empty()) { text += ' '; text += condition; }
    Send(text);
    if (!m_captureReplyCv.wait_for(reply, std::chrono::milliseconds(2500),
            [&] { return m_captureReplyToken == token; })) return "ERR capture configuration timed out";
    return m_captureReply;
}

std::string BpService::ConfigRequest(const std::string& verb, uintptr_t addr, const std::string& args) {
    if (!addr) return "ERR address must be nonzero";
    std::unique_lock<std::mutex> command(m_captureCommandMu);
    if (!IsRunning()) return "ERR breakpoint service not running; start it first";
    std::unique_lock<std::mutex> reply(m_captureReplyMu);
    const auto token = ++m_captureToken;
    m_captureReplyToken = 0;
    char head[160];
    snprintf(head, sizeof(head), "%s %llx %llu", verb.c_str(),
             (unsigned long long)addr, (unsigned long long)token);
    Send(std::string(head) + (args.empty() ? "" : " " + args));
    if (!m_captureReplyCv.wait_for(reply, std::chrono::milliseconds(2500),
            [&] { return m_captureReplyToken == token; })) return "ERR configuration timed out; query state before retry";
    return m_captureReply;
}

static bool ValidConditionText(const std::string& text) {
    return text.size() <= 256 && text.find_first_of(" \t\r\n") == std::string::npos &&
           text.find('\0') == std::string::npos;
}

std::string BpService::ConfigureCondition(uintptr_t addr, const std::string& condition) {
    if (!ValidConditionText(condition)) return "ERR condition must be <=256 bytes without whitespace";
    if (condition == "-") return "ERR use empty string to clear condition";
    return ConfigRequest("condition", addr, condition.empty() ? "-" : condition);
}

std::string BpService::QueryConfig(uintptr_t addr) { return ConfigRequest("config", addr, ""); }

std::string BpService::SetChecked(uintptr_t addr, const std::string& type, int len) {
    if (type != "x" && type != "r" && type != "w" && type != "rw") return "ERR invalid breakpoint type";
    if (len != 1 && len != 2 && len != 4 && len != 8) return "ERR length must be 1/2/4/8";
    return ConfigRequest("setchecked", addr, type + " " + std::to_string(len));
}

std::string BpService::CaptureLogs(int targetPid, int max, int skip) const {
    std::lock_guard<std::mutex> lock(m_mu);
    std::string result;
    if ((m_captureEvictedRecords || m_perfLost || m_captureRateDropped) &&
        (targetPid <= 0 || targetPid == m_lastPid.load())) {
        result = "BP_CAPTURE evicted_records=" + std::to_string(m_captureEvictedRecords) +
                 " perf_lost=" + std::to_string(m_perfLost) +
                 " rate_dropped=" + std::to_string(m_captureRateDropped) + "\n";
    }
    struct Row { uint64_t seq; const std::string* line; };
    std::vector<Row> rows;
    for (const auto& item : m_captureRings) {
        const auto& ring = item.second;
        if (targetPid > 0 && ring.pid != targetPid) continue;
        char header[160];
        snprintf(header, sizeof(header),
            "BP_CAPTURE pid=%d bp=0x%llx kept=%zu overwritten=%llu capacity=4096 total_budget=8388608\n",
            ring.pid, (unsigned long long)item.first, ring.lines.size(),
            (unsigned long long)ring.overwritten);
        result += header;
        for (const auto& line : ring.lines) {
            const auto p = line.find("seq=");
            rows.push_back(Row{p == std::string::npos ? 0 : strtoull(line.c_str() + p + 4, nullptr, 10), &line});
        }
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.seq < b.seq; });
    const int clampedMax = max <= 0 ? 200 : std::min(max, 4096);
    const int clampedSkip = std::max(skip, 0);
    const int end = std::max(0, int(rows.size()) - clampedSkip);
    const int begin = std::max(0, end - clampedMax);
    int first = end;
    size_t bytes = result.size();
    for (int i = end - 1; i >= begin; --i) {
        const auto& line = *rows[size_t(i)].line;
        if (bytes + line.size() + 1 > 768 * 1024) break;
        bytes += line.size() + 1;
        first = i;
    }
    for (int i = first; i < end; ++i) { result += *rows[size_t(i)].line; result += '\n'; }
    if (first > begin) result += "BP_CAPTURE truncated, use bpLogs(max, skip) to page\n";
    return result;
}

void BpService::ClearCaptureLogs(int targetPid) {
    std::lock_guard<std::mutex> lock(m_mu);
    if (targetPid <= 0 || targetPid == m_lastPid.load()) {
        m_captureEvictedRecords = 0;
        m_perfLost = 0;
        m_captureRateDropped = 0;
    }
    for (auto it = m_captureRings.begin(); it != m_captureRings.end();) {
        if (targetPid <= 0 || it->second.pid == targetPid) {
            for (const auto& line : it->second.lines) m_captureBytes -= line.size() + 1;
            it = m_captureRings.erase(it);
        }
        else ++it;
    }
}
