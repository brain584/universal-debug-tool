// 硬件断点 / 监视点服务。
//
// Linux perf_event_open 硬件
// 断点接口（PERF_TYPE_BREAKPOINT）的独立实现。内核编程 CPU
// 调试寄存器，每次命中记录 perf 样本，目标
// 进程永远不会被停止或 ptrace，除非设置了
// perf_event_attr 的 "sigtrap" 位（Linux >= 5.13）才会收到 SIGTRAP——我们从不
// 设置它。目标的新线程通过周期性重扫捕获。

#include "BreakpointService.h"

#include <android/log.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <limits>
#include <sys/uio.h>

namespace {

// ---------------------------------------------------------------------------
// perf_event_open ABI 常量（公开的 uapi 事实，保留在本地
// 使本文件不依赖 NDK 内核头文件）。
// ---------------------------------------------------------------------------

#ifndef __NR_perf_event_open
#if defined(__aarch64__)
#define __NR_perf_event_open 241
#elif defined(__x86_64__)
#define __NR_perf_event_open 298
#endif
#endif

enum {
    kPerfTypeBreakpoint = 5,
    kHwBreakpointR      = 1,
    kHwBreakpointW      = 2,
    kHwBreakpointRW     = 3,
    kHwBreakpointX      = 4,
};

enum {
    kPerfSampleTid      = 1U << 1,
    kPerfSampleTime     = 1U << 2,
    kPerfSampleRegsUser = 1U << 12,
    kPerfSampleRegsIntr = 1U << 18,
};

enum {
    kPerfRecordSample = 9,
    kPerfRecordLost   = 2,
};

constexpr uint64_t kPerfFlagFdCloexec = 1ULL << 3;

// perf_event_attr 的标志位域（位位置来自 man 手册）。
constexpr uint64_t kAttrExcludeKernel = 1ULL << 5;
constexpr uint64_t kAttrUseClockid = 1ULL << 25;

// 我们只需要到 sample_regs_user 的字段，因此声明所有
// Android 内核都认识的大小（4.1+，到 __reserved_3 共 120 字节）。
// 避免在结构体早于 sig_data/config3（5.13+）的内核上出现 E2BIG。
constexpr uint32_t kPerfAttrSizeCompat = 120;

#if defined(__aarch64__)
// perf 寄存器编号：x0..x30、sp、pc -> 位 0..32。
constexpr uint64_t kSampleRegsMask = (1ULL << 33) - 1;
constexpr int      kPcRegIndex     = 32;
constexpr int      kSpRegIndex     = 31;
constexpr int      kFpRegIndex     = 29;  // x29 = 帧指针
constexpr int      kLrRegIndex     = 30;  // x30 = 链接寄存器
#elif defined(__x86_64__)
// perf 寄存器编号：ax..cx8、r8..r15、ip、flags -> 位 0..18。
constexpr uint64_t kSampleRegsMask = (1ULL << 19) - 1;
constexpr int      kPcRegIndex     = 8;
constexpr int      kSpRegIndex     = 7;
constexpr int      kFpRegIndex     = -1;
constexpr int      kLrRegIndex     = -1;
#else
constexpr uint64_t kSampleRegsMask = 0;
constexpr int      kPcRegIndex     = -1;
constexpr int      kSpRegIndex     = -1;
constexpr int      kFpRegIndex     = -1;
constexpr int      kLrRegIndex     = -1;
#endif

// struct perf_event_attr（到 sig_data 共 128 字节）。
struct PerfEventAttr {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    union {
        uint64_t sample_period;
        uint64_t sample_freq;
    };
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    union {
        uint32_t wakeup_events;
        uint32_t wakeup_watermark;
    };
    uint32_t bp_type;
    union {
        uint64_t bp_addr;
        uint64_t config1;
    };
    union {
        uint64_t bp_len;
        uint64_t config2;
    };
    uint64_t branch_sample_type;
    uint64_t sample_regs_user;
    uint32_t sample_stack_user;
    int32_t  clockid;
    uint64_t sample_regs_intr;
    uint32_t aux_watermark;
    uint16_t sample_max_stack;
    uint16_t __reserved_2;
    uint32_t aux_sample_size;
    uint32_t __reserved_3;
    uint64_t sig_data;
};
static_assert(sizeof(PerfEventAttr) == 128, "perf_event_attr size");

// struct perf_event_mmap_page（环形缓冲区的控制页）。
struct PerfMmapPage {
    uint32_t version;
    uint32_t compat_version;
    uint32_t lock;
    uint32_t index;
    int64_t  offset;
    uint64_t time_enabled;
    uint64_t time_running;
    uint64_t capabilities;
    uint16_t pmc_width;
    uint16_t time_shift;
    uint32_t time_mult;
    uint64_t time_offset;
    uint64_t time_zero;
    uint32_t size;
    uint32_t __reserved_1;
    uint64_t time_cycles;
    uint64_t time_mask;
    uint8_t  __reserved[116 * 8];
    uint64_t data_head;
    uint64_t data_tail;
    uint64_t data_offset;
    uint64_t data_size;
    uint64_t aux_head;
    uint64_t aux_tail;
    uint64_t aux_offset;
    uint64_t aux_size;
};

struct PerfRecordHeader {
    uint32_t type;
    uint16_t misc;
    uint16_t size;
};

// ---------------------------------------------------------------------------
// 服务状态
// ---------------------------------------------------------------------------

struct ActiveBp {
    uint64_t addr;
    int      type;
    int      len;
};

struct BpEvent {
    int       tid       = 0;
    int       fd        = -1;
    void*     map       = nullptr;
    size_t    map_len   = 0;
    uint64_t  data_off  = 0;
    uint64_t  data_size = 0;
    bool monotonic_clock = true;
    uint64_t  addr      = 0;
    int       type      = 0;
    int       len       = 0;
};

pid_t                 g_target = 0;
bool                  g_quit   = false;
std::vector<ActiveBp> g_active;
std::vector<BpEvent>  g_events;

const int kRegCount = [] {
    uint64_t v = kSampleRegsMask;
    int c = 0;
    while (v) { v &= v - 1; ++c; }
    return c;
}();

struct CondAtom {
    enum Kind { Count, Reg, Mem } kind = Count;
    int reg = -1;
    int64_t off = 0;
    int len = 4;
    uint64_t mod = 0;
    std::string op;
    uint64_t rhs = 0;
};

struct CaptureConfig {
    int reg; int64_t offset; size_t size;
    std::vector<CondAtom> cond;
    std::string cond_text;
    uint64_t hits = 0;
    uint64_t window_ns = 0;
    uint32_t window_count = 0;
    uint64_t rate_dropped = 0;
};
struct HitCondition {
    std::vector<CondAtom> cond;
    std::string text;
    uint64_t observed = 0; // decoded perf samples since last condition configuration
    uint64_t matched = 0;  // before output rate limiting
};
std::map<uint64_t, HitCondition> g_conditions;
std::map<uint64_t, CaptureConfig> g_captures;
uint64_t g_captureSequence = 0;

struct RateWindow { uint64_t start_ns = 0; uint32_t count = 0; uint64_t dropped = 0; };
std::map<uint64_t, RateWindow> g_hitRates;

// ---------------------------------------------------------------------------
// 小工具函数
// ---------------------------------------------------------------------------

static const char* TypeName(int type) {
    switch (type) {
        case kHwBreakpointR:  return "r";
        case kHwBreakpointW:  return "w";
        case kHwBreakpointRW: return "rw";
        default:              return "x";
    }
}

static bool ParseHex(const std::string& s, uint64_t& out) {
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
        if (v > (UINT64_MAX >> 4)) return false;
        v = (v << 4) | (uint64_t)d;
    }
    out = v;
    return true;
}

static uint64_t MonotonicNs() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return uint64_t(ts.tv_sec) * 1000000000ULL + uint64_t(ts.tv_nsec);
}

static const char* RegName(int i);

static int RegIndexByName(const std::string& name) {
    for (int i = 0; i < kRegCount; ++i) if (name == RegName(i)) return i;
#if defined(__aarch64__)
    if (name == "x29") return 29;
    if (name == "x30") return 30;
#endif
    return -1;
}

static bool ParseUnsigned(const std::string& text, uint64_t& out) {
    if (text.empty() || text[0] == '-') return false;
    char* end = nullptr;
    errno = 0;
    const uint64_t value = strtoull(text.c_str(), &end, 0);
    if (errno || !end || *end) return false;
    out = value;
    return true;
}

static bool ReadTargetBytes(uint64_t addr, void* dst, size_t n) {
    iovec local{dst, n}, remote{reinterpret_cast<void*>(addr), n};
    ssize_t got;
    do { got = syscall(SYS_process_vm_readv, g_target, &local, 1, &remote, 1, 0); }
    while (got < 0 && errno == EINTR);
    if (got == (ssize_t)n) return true;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", int(g_target));
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    do { got = pread(fd, dst, n, off_t(addr)); } while (got < 0 && errno == EINTR);
    close(fd);
    return got == (ssize_t)n;
}

static bool CompareValue(uint64_t lhs, const std::string& op, uint64_t rhs) {
    if (op == "==") return lhs == rhs;
    if (op == "!=") return lhs != rhs;
    if (op == ">=") return lhs >= rhs;
    if (op == "<=") return lhs <= rhs;
    if (op == ">")  return lhs > rhs;
    if (op == "<")  return lhs < rhs;
    return false;
}

// Condition syntax (no spaces):
//   count>=512 | count%64==0 | x0>=0x1000 | mem:x1+0x18:4==0x7f454c46
// Atoms combine with && (also ';' or ',' for AND).
static bool ParseCondition(const std::string& text, std::vector<CondAtom>& out,
                          std::string& err) {
    out.clear();
    size_t start = 0;
    while (start <= text.size()) {
        size_t end = start;
        while (end + 1 < text.size() && text.compare(end, 2, "&&") && text[end] != ';' &&
               text[end] != ',') ++end;
        if (end + 1 < text.size() && text.compare(end, 2, "&&") == 0) {
            // end points at '&&'
        } else if (end < text.size() && (text[end] == ';' || text[end] == ',')) {
            // end points at separator
        } else {
            end = text.size();
        }
        std::string atom = text.substr(start, end - start);
        if (atom.empty()) { err = "empty condition atom"; return false; }
        size_t opPos = std::string::npos;
        for (size_t i = 0; i < atom.size(); ++i) {
            if (atom[i] == '=' || atom[i] == '!' || atom[i] == '<' || atom[i] == '>') {
                opPos = i; break;
            }
        }
        if (opPos == std::string::npos) { err = "condition atom needs an operator: " + atom; return false; }
        std::string op = atom.substr(opPos, 2);
        if (op != "==" && op != "!=" && op != ">=" && op != "<=") op = atom.substr(opPos, 1);
        if (op != "==" && op != "!=" && op != ">=" && op != "<=" && op != ">" && op != "<") {
            err = "bad operator in: " + atom; return false;
        }
        const std::string lhs = atom.substr(0, opPos);
        std::string rhsText = atom.substr(opPos + op.size());
        if (rhsText.empty()) { err = "missing value in: " + atom; return false; }
        CondAtom a;
        a.op = op;
        if (lhs == "count" || lhs.rfind("count%", 0) == 0) {
            if (!ParseUnsigned(rhsText, a.rhs)) { err = "bad count value: " + rhsText; return false; }
            a.kind = CondAtom::Count;
            if (lhs != "count") {
                if (!ParseUnsigned(lhs.substr(6), a.mod) || !a.mod) {
                    err = "bad count modulo: " + lhs; return false;
                }
            }
        } else if (lhs.rfind("mem:", 0) == 0) {
            const std::string spec = lhs.substr(4);
            const size_t colon = spec.rfind(':');
            if (colon == std::string::npos) { err = "bad mem spec: " + lhs; return false; }
            std::string range = spec.substr(0, colon);
            uint64_t length = 0;
            if (!ParseUnsigned(spec.substr(colon + 1), length)) { err = "invalid mem length"; return false; }
            const int len = length <= 8 ? int(length) : 0;
            if (len != 1 && len != 2 && len != 4 && len != 8) { err = "mem length must be 1/2/4/8"; return false; }
            size_t sign = range.find_last_of("+-");
            std::string regName = sign == std::string::npos ? range : range.substr(0, sign);
            if (sign != std::string::npos) {
                uint64_t offAbs = 0;
                if (!ParseUnsigned(range.substr(sign + 1), offAbs) || offAbs > uint64_t(INT64_MAX)) { err = "bad mem offset"; return false; }
                a.off = range[sign] == '-' ? -int64_t(offAbs) : int64_t(offAbs);
            }
            a.reg = RegIndexByName(regName);
            if (a.reg < 0) { err = "bad mem register: " + regName; return false; }
            if (!ParseUnsigned(rhsText, a.rhs)) { err = "bad value: " + rhsText; return false; }
            a.kind = CondAtom::Mem; a.len = len;
        } else {
            a.reg = RegIndexByName(lhs);
            if (a.reg < 0) { err = "bad register: " + lhs; return false; }
            if (!ParseUnsigned(rhsText, a.rhs)) { err = "bad value: " + rhsText; return false; }
            a.kind = CondAtom::Reg;
        }
        out.push_back(std::move(a));
        start = end + ((end + 1 < text.size() && text[end] == '&') ? 2 : 1);
    }
    return true;
}

static bool EvalAtoms(const std::vector<CondAtom>& atoms, uint64_t count,
                      const std::vector<uint64_t>& regs, bool validRegs) {
    for (const auto& atom : atoms) {
        uint64_t lhs = 0;
        if (atom.kind == CondAtom::Count) {
            lhs = atom.mod ? count % atom.mod : count;
        } else {
            if (!validRegs || atom.reg < 0 || size_t(atom.reg) >= regs.size()) return false;
            uint64_t base = regs[size_t(atom.reg)];
            if (atom.kind == CondAtom::Reg) {
                lhs = base; // compare raw register bits; only memory addresses strip TBI
            } else {
#if defined(__aarch64__)
                base &= 0x00ffffffffffffffULL;
#endif
                const uint64_t magnitude = atom.off < 0
                    ? uint64_t(-(atom.off + 1)) + 1 : uint64_t(atom.off);
                if ((atom.off < 0 && base < magnitude) ||
                    (atom.off >= 0 && base > std::numeric_limits<uint64_t>::max() - magnitude)) return false;
                const uint64_t addr = atom.off < 0 ? base - magnitude : base + magnitude;
                unsigned char buf[8] = {0};
                if (!ReadTargetBytes(addr, buf, size_t(atom.len))) return false;
                for (int i = 0; i < atom.len; ++i) lhs |= uint64_t(buf[i]) << (8 * i);
            }
        }
        if (!CompareValue(lhs, atom.op, atom.rhs)) return false;
    }
    return true;
}

// Bound the service output pipe. A hot breakpoint must not flood the App with
// captures faster than it can consume; excess hits only increment a counter.
static bool RateAllow(std::map<uint64_t, RateWindow>& windows, uint64_t addr,
                      uint32_t perSecond) {
    auto& w = windows[addr];
    const uint64_t now = MonotonicNs();
    if (w.start_ns == 0 || now - w.start_ns >= 1000000000ULL) {
        w.start_ns = now;
        w.count = 0;
    }
    if (w.count >= perSecond) {
        ++w.dropped;
        return false;
    }
    ++w.count;
    return true;
}

static int ParseType(const std::string& s) {
    if (s == "x")  return kHwBreakpointX;
    if (s == "r")  return kHwBreakpointR;
    if (s == "w")  return kHwBreakpointW;
    if (s == "rw") return kHwBreakpointRW;
    return -1;
}

static int ParseLen(const std::string& s) {
    int v = atoi(s.c_str());
    switch (v) {
        case 1: case 2: case 4: case 8: return v;
        default: return -1;
    }
}

static std::vector<std::string> SplitWords(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream ss(s);
    std::string w;
    while (ss >> w) out.push_back(w);
    return out;
}

static bool ProcessExists(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d", pid);
    return access(path, F_OK) == 0;
}

static std::vector<pid_t> ListThreads(pid_t pid) {
    std::vector<pid_t> tids;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR* d = opendir(path);
    if (!d) return tids;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        char* end = nullptr;
        long t = strtol(e->d_name, &end, 10);
        if (end && *end == '\0' && t > 0) tids.push_back((pid_t)t);
    }
    closedir(d);
    return tids;
}

static long PerfEventOpenSyscall(PerfEventAttr* attr, pid_t pid, int cpu,
                                 int group_fd, uint64_t flags) {
    return syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

// ---------------------------------------------------------------------------
// 每线程 perf 事件管理
// ---------------------------------------------------------------------------

static int OpenBpEvent(pid_t tid, const ActiveBp& bp, BpEvent& out) {
    PerfEventAttr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type             = kPerfTypeBreakpoint;
    attr.size             = kPerfAttrSizeCompat;
    attr.sample_period    = 1;
    // 同时请求 REGS_USER 与 REGS_INTR：某些内核上硬件断点的
    // REGS_USER 会取到不全的寄存器（部分为 0），REGS_INTR 才是
    // 异常发生瞬间的完整寄存器。解析时优先取非零更多的那个。
    attr.sample_type      = kPerfSampleTid | kPerfSampleTime | kPerfSampleRegsUser |
                            kPerfSampleRegsIntr;
    attr.flags            = kAttrExcludeKernel | kAttrUseClockid;   // 仅用户空间命中
    attr.clockid          = CLOCK_MONOTONIC;
    attr.wakeup_events    = 1;
    attr.bp_type          = (uint32_t)bp.type;
    attr.bp_addr          = bp.addr;
    attr.bp_len           = (uint64_t)bp.len;
    attr.sample_regs_user = kSampleRegsMask;
    attr.sample_regs_intr = kSampleRegsMask;

    long fd = PerfEventOpenSyscall(&attr, tid, -1, -1, kPerfFlagFdCloexec);
    if (fd < 0 && errno == EINVAL) {
        attr.flags &= ~kAttrUseClockid;
        attr.clockid = 0;
        fd = PerfEventOpenSyscall(&attr, tid, -1, -1, kPerfFlagFdCloexec);
    }
    if (fd < 0) return -1;
    out.monotonic_clock = (attr.flags & kAttrUseClockid) != 0;

    long page_size = sysconf(_SC_PAGESIZE);
    // 1 个控制页 + 16 个数据页（2 的幂），热点断点
    // 不会在轮询间隔内溢出环形缓冲区。
    size_t map_len = (size_t)page_size * 17;
    void* m = mmap(nullptr, map_len, PROT_READ | PROT_WRITE, MAP_SHARED,
                   (int)fd, 0);
    if (m == MAP_FAILED) {
        close((int)fd);
        return -1;
    }

    PerfMmapPage* page = (PerfMmapPage*)m;
    if (page->data_offset != 0 && page->data_size != 0) {
        out.data_off  = page->data_offset;
        out.data_size = page->data_size;
    } else {
        out.data_off  = (uint64_t)page_size;
        out.data_size = map_len - (size_t)page_size;
    }
    if (out.data_size == 0) {
        munmap(m, map_len);
        close((int)fd);
        errno = EINVAL;
        return -1;
    }

    out.tid      = tid;
    out.fd       = (int)fd;
    out.map      = m;
    out.map_len  = map_len;
    out.addr     = bp.addr;
    out.type     = bp.type;
    out.len      = bp.len;
    return 0;
}

static void CloseEvent(BpEvent& ev) {
    if (ev.fd >= 0) close(ev.fd);
    if (ev.map) munmap(ev.map, ev.map_len);
    ev = BpEvent();
}

static int ClearBreakpoint(uint64_t addr) {
    g_captures.erase(addr);
    g_conditions.erase(addr);
    g_hitRates.erase(addr);
    int closed = 0;
    for (auto it = g_events.begin(); it != g_events.end();) {
        if (it->addr == addr) {
            CloseEvent(*it);
            it = g_events.erase(it);
            ++closed;
        } else {
            ++it;
        }
    }
    g_active.erase(std::remove_if(g_active.begin(), g_active.end(),
                                  [addr](const ActiveBp& b) {
                                      return b.addr == addr;
                                  }),
                   g_active.end());
    return closed;
}

static bool SetBreakpoint(uint64_t addr, int type, int len, std::string& err,
                          std::string* details = nullptr) {
    if (type == kHwBreakpointX) len = (int)sizeof(long);
    const auto saved = g_captures.find(addr);
    const bool configured = saved != g_captures.end();
    const CaptureConfig capture = configured ? saved->second : CaptureConfig{};
    const auto filterIt = g_conditions.find(addr);
    const HitCondition filter = filterIt != g_conditions.end() ? filterIt->second : HitCondition{};
    ClearBreakpoint(addr);
    if (configured) g_captures[addr] = capture;
    g_conditions[addr] = filter;

    ActiveBp bp{addr, type, len};
    std::vector<pid_t> tids = ListThreads(g_target);
    int ok = 0, fail = 0;
    for (pid_t t : tids) {
        BpEvent ev;
        if (OpenBpEvent(t, bp, ev) == 0) {
            g_events.push_back(ev);
            ++ok;
        } else {
            ++fail;
        }
    }
    if (details) *details = "threads=" + std::to_string(ok) + " failed=" + std::to_string(fail);
    if (ok == 0) {
        g_conditions.erase(addr);
        g_captures.erase(addr);
        char buf[256];
        snprintf(buf, sizeof(buf), "set 0x%llx %s: perf_event_open failed: %s",
                 (unsigned long long)addr, TypeName(type), strerror(errno));
        err = buf;
        return false;
    }
    g_active.push_back(bp);
    printf("OK set 0x%llx %s len=%d threads=%d failed=%d\n",
           (unsigned long long)addr, TypeName(type), len, ok, fail);
    fflush(stdout);
    return true;
}

// ---------------------------------------------------------------------------
// 环形缓冲区解析
// ---------------------------------------------------------------------------

static void RingRead(const uint8_t* base, uint64_t size, uint64_t off,
                     void* dst, size_t n) {
    uint64_t idx = off % size;
    size_t first = (size_t)(size - idx);
    if (first > n) first = n;
    memcpy(dst, base + idx, first);
    if (first < n) memcpy((uint8_t*)dst + first, base, n - first);
}

static const char* RegName(int i) {
#if defined(__aarch64__)
    if (i == 29) return "fp";   // x29 = 帧指针
    if (i == 30) return "lr";   // x30 = 链接寄存器
    if (i >= 0 && i <= 30) {
        static char b[8];
        snprintf(b, sizeof(b), "x%d", i);
        return b;
    }
    if (i == 31) return "sp";
    if (i == 32) return "pc";
#elif defined(__x86_64__)
    static const char* kNames[] = {
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip", "flags",
        "cx8", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    };
    if (i >= 0 && i < (int)(sizeof(kNames) / sizeof(kNames[0])))
        return kNames[i];
#endif
    return "?";
}

// 与主流调试工具一致：只输出 PC 与 LR（调用方返回地址）两条。
// 注意断点命中在函数入口时 prologue 尚未执行，x29 仍是调用方
// 的帧指针，沿帧指针链展开会得到错误的上层地址，因此这里
// 不展开整条链，直接用 x30 寄存器作为调用方返回地址。
static void ReadStack(uint64_t sp, uint64_t fp, uint64_t lr, uint64_t pc,
                      std::vector<uint64_t>& out) {
    (void)sp;  // sp 仅用于 GUI 展示堆栈起始地址
    out.push_back(pc);  // 第一帧：断点处的 PC
    if (lr >= 0x1000) {  // 第二帧：调用方返回地址
        out.push_back(lr);
        return;
    }
    // LR 无效时的兜底：从当前帧保存区读一次返回地址
    if (fp < 0x1000 || (fp & 7) != 0) return;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)g_target);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    uint64_t saved_lr = 0;
    if (pread(fd, &saved_lr, sizeof(saved_lr), (off_t)(fp + 8)) ==
            (ssize_t)sizeof(saved_lr) && saved_lr >= 0x1000)
        out.push_back(saved_lr);
    close(fd);
}

// 该地址是否落在目标进程的可执行映射里。
// 用途：判断 perf 采样到的 PC 是否可信（P0-5）。每次命中查一次 maps，
// 断点命中不是高频路径，开销可接受。
static bool IsExecutableAddress(uint64_t addr) {
    if (addr == 0) return false;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)g_target);
    FILE* f = fopen(path, "r");
    if (!f) return false;
    char line[512];
    bool exec = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) != 3) continue;
        if (addr >= s && addr < e) {
            exec = (perms[2] == 'x');
            break;
        }
    }
    fclose(f);
    return exec;
}

static void EmitCapture(const BpEvent& ev, uint32_t tid, uint64_t timestamp, uint64_t pc,
                        const std::vector<uint64_t>& regs, bool validRegs) {
    auto config = g_captures.find(ev.addr);
    if (config == g_captures.end()) return;
    auto& c = config->second;
    ++c.hits;
    if (!c.cond.empty() && !EvalAtoms(c.cond, c.hits, regs, validRegs)) return;
    // 200 captures/second/breakpoint: bursty targets (e.g. login) can fire
    // dozens of hits per second, and 20/s dropped them before the interesting one.
    // 200 * ~1.4KB ≈ 280KB/s is still well below the App's 64KiB read every 20ms.
    if (c.window_ns == 0 || MonotonicNs() - c.window_ns >= 1000000000ULL) {
        c.window_ns = MonotonicNs();
        c.window_count = 0;
        if (c.rate_dropped) {
            printf("CAPDROP 0x%llx %llu\n", (unsigned long long)ev.addr,
                   (unsigned long long)c.rate_dropped);
            c.rate_dropped = 0;
        }
    }
    if (c.window_count >= 200) {
        ++c.rate_dropped;
        return;
    }
    ++c.window_count;
    const bool haveReg = validRegs && c.reg >= 0 && static_cast<size_t>(c.reg) < regs.size();
    const uint64_t raw = haveReg ? regs[c.reg] : 0;
    uint64_t address = raw;
#if defined(__aarch64__)
    address &= 0x00ffffffffffffffULL;
#endif
    const uint64_t magnitude = c.offset < 0 ? uint64_t(-(c.offset + 1)) + 1 : uint64_t(c.offset);
    std::string status = "ok";
    int error = 0;
    if (!haveReg) status = "missing_regs";
    else if ((c.offset < 0 && address < magnitude) ||
             (c.offset >= 0 && address > std::numeric_limits<uint64_t>::max() - magnitude)) status = "overflow";
    else address = c.offset < 0 ? address - magnitude : address + magnitude;
    if (status == "ok" && (address > uint64_t(std::numeric_limits<int64_t>::max()) - c.size)) status = "overflow";
    std::vector<unsigned char> bytes(c.size);
    ssize_t read = -1;
    if (status == "ok") {
        iovec local{bytes.data(), bytes.size()}, remote{reinterpret_cast<void*>(address), bytes.size()};
        do {
            read = syscall(SYS_process_vm_readv, g_target, &local, 1, &remote, 1, 0);
        } while (read < 0 && errno == EINTR);
        if (read <= 0) {
            char path[64];
            snprintf(path, sizeof(path), "/proc/%d/mem", int(g_target));
            const int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                do { read = pread(fd, bytes.data(), bytes.size(), off_t(address)); }
                while (read < 0 && errno == EINTR);
                error = read < 0 ? errno : 0;
                close(fd);
            } else error = errno;
        }
        if (read < 0) status = "read_error";
        else if (size_t(read) != c.size) status = "short_read";
    }
    timespec copied{}; clock_gettime(CLOCK_MONOTONIC, &copied);
    std::ostringstream line;
    line << "CAPTURE seq=" << ++g_captureSequence << " time_ns=" << timestamp
         << " clock=" << (ev.monotonic_clock ? "monotonic" : "perf_default")
         << " copied_ns=" << uint64_t(copied.tv_sec) * 1000000000ULL + copied.tv_nsec
         << " pid=" << g_target << " tid=" << tid << " bp=0x" << std::hex << ev.addr
         << " pc=0x" << pc
         << std::dec << " type=" << TypeName(ev.type) << " len=" << ev.len
         << " reg=" << RegName(c.reg) << " raw=0x" << std::hex << raw
         << " offset=" << std::dec << c.offset << " address=0x" << std::hex << address
         << " requested=" << std::dec << c.size << " actual=" << (read > 0 ? read : 0)
         << " status=" << status << " errno=" << error << " data=";
    static const char hex[] = "0123456789abcdef";
    if (read > 0) for (ssize_t i = 0; i < read; ++i) line << hex[bytes[i] >> 4] << hex[bytes[i] & 15];
    else line << '-';
    line << " regs=";
    if (!validRegs) line << '-';
    else for (size_t i = 0; i < regs.size(); ++i) {
        if (i) line << ',';
        line << RegName(int(i)) << ":0x" << std::hex << regs[i];
    }
    printf("%s\n", line.str().c_str());
    fflush(stdout);
}

static bool CaptureCommand(const std::vector<std::string>& words) {
    if (words.size() < 6 || words.size() > 7) { printf("ERR capture args\n"); return true; }
    uint64_t address = 0;
    const std::string token = words[5];
    const auto reply = [&](const std::string& message) {
        printf("CAPACK %s %s\n", token.c_str(), message.c_str()); fflush(stdout);
    };
    if (!ParseHex(words[1], address) || !address) { reply("ERR invalid address"); return true; }
    char* end = nullptr; errno = 0;
    const auto offset = strtoll(words[3].c_str(), &end, 10);
    if (errno || !end || *end) { reply("ERR invalid offset"); return true; }
    const auto size = strtol(words[4].c_str(), &end, 10);
    if (errno || !end || *end || size < 0 || size > 1024) { reply("ERR capture size must be 0..1024"); return true; }
    if (!size) { g_captures.erase(address); reply("OK capture disabled"); return true; }
    const int reg = RegIndexByName(words[2]);
    if (reg < 0) { reply("ERR invalid register"); return true; }
    std::vector<CondAtom> cond;
    std::string condText;
    if (words.size() == 7) {
        condText = words[6];
        std::string condErr;
        if (!ParseCondition(condText, cond, condErr)) { reply("ERR " + condErr); return true; }
    }
    if (!g_captures.count(address) && g_captures.size() >= 16) { reply("ERR too many capture configs"); return true; }
    auto& cfg = g_captures[address];
    cfg.reg = reg;
    cfg.offset = offset;
    cfg.size = size_t(size);
    cfg.cond = std::move(cond);
    cfg.cond_text = condText;
    cfg.hits = 0;
    cfg.window_ns = 0;
    cfg.window_count = 0;
    cfg.rate_dropped = 0;
    reply(condText.empty() ? "OK capture configured"
                           : "OK capture configured cond=" + condText);
    return true;
}

static bool ConfigCommand(const std::vector<std::string>& w) {
    const std::string token = w.size() > 2 ? w[2] : "0";
    const auto reply = [&](const std::string& s) {
        printf("CAPACK %s %s\n", token.c_str(), s.c_str()); fflush(stdout);
    };
    uint64_t addr = 0;
    if (w.size() < 3 || !ParseHex(w[1], addr) || !addr) { reply("ERR invalid address/args"); return true; }
    if (w[0] == "condition") {
        if (w.size() != 4) { reply("ERR condition args"); return true; }
        HitCondition next;
        if (w[3] != "-") {
            std::string error;
            if (!ParseCondition(w[3], next.cond, error)) { reply("ERR " + error); return true; }
            next.text = w[3];
        }
        if (!g_conditions.count(addr) && g_conditions.size() >= 16) { reply("ERR too many condition configs"); return true; }
        g_conditions[addr] = std::move(next);
        g_hitRates.erase(addr);
        reply("OK condition=" + (w[3] == "-" ? std::string("none") : w[3]) + " observed=0 matched=0");
    } else if (w[0] == "config") {
        if (w.size() != 3) { reply("ERR config args"); return true; }
        std::ostringstream s;
        const auto f = g_conditions.find(addr);
        const bool active = std::any_of(g_active.begin(), g_active.end(), [addr](const ActiveBp& bp) { return bp.addr == addr; });
        s << "OK addr=0x" << std::hex << addr << std::dec << " active=" << active;
        s << " condition=" << (f == g_conditions.end() || f->second.text.empty() ? "none" : f->second.text);
        s << " observed=" << (f == g_conditions.end() ? 0 : f->second.observed)
          << " matched=" << (f == g_conditions.end() ? 0 : f->second.matched);
        const auto rate = g_hitRates.find(addr);
        s << " hit_rate_dropped=" << (rate == g_hitRates.end() ? 0 : rate->second.dropped);
        const auto c = g_captures.find(addr);
        if (c == g_captures.end()) s << " capture_size=0";
        else s << " capture_reg=" << RegName(c->second.reg) << " capture_offset=" << c->second.offset
               << " capture_size=" << c->second.size << " capture_condition="
               << (c->second.cond_text.empty() ? "none" : c->second.cond_text)
               << " capture_seen=" << c->second.hits;
        s << " count_scope=consumed_perf_samples_since_condition_config";
        reply(s.str());
    } else if (w[0] == "setchecked") {
        if (w.size() != 5) { reply("ERR setchecked args"); return true; }
        const int type = ParseType(w[3]);
        const int len = ParseLen(w[4]);
        if (type < 0 || len < 0) { reply("ERR invalid type/length"); return true; }
        std::string error, details;
        if (!SetBreakpoint(addr, type, len, error, &details)) reply("ERR " + error + " " + details);
        else reply("OK breakpoint installed " + details);
    }
    return true;
}

// ── 命中记录字段语义（P0-5 修复后的唯一权威定义）─────────────────────
//   addr = 断点地址（perf_event_attr.bp_addr，= 用户/UI/API 下断时给的地址）
//   pc   = 真实命中指令地址：
//            · 执行断点(x, kHwBreakpointX)：恒等于 addr —— 硬件执行断点按
//              「指令地址」匹配，命中即该地址上的指令；
//            · 读/写/读写监视点(r/w/rw)：访问该数据地址的那条指令地址。
//   旧实现直接把 perf 采样的 PC 原样写进 `pc=`，部分内核上 REGS_USER/INTR
//   的 PC 会取到 0 或别的寄存器值，导致下游「用 pc 反汇编」得到的指令与
//   addr 对不上（现象：addr 是一条 cmp，disasm 却是 ldr/其它指令）。
//   现在：x 断点强制用 addr 作为 pc；r/w 断点对采样 PC 做可执行映射校验，
//   不可信时置 0（下游跳过反汇编），绝不把数据地址当指令地址。
static void EmitHit(const BpEvent& ev, uint32_t tid,
                    const std::vector<uint64_t>& regs, uint64_t timestamp, bool validRegs) {
    auto& filter = g_conditions[ev.addr];
    ++filter.observed;
    if (!EvalAtoms(filter.cond, filter.observed, regs, validRegs)) return;
    ++filter.matched;
    uint64_t sampledPc = (kPcRegIndex >= 0 && kPcRegIndex < (int)regs.size())
                             ? regs[kPcRegIndex] : 0;
    uint64_t sp = (kSpRegIndex >= 0 && kSpRegIndex < (int)regs.size())
                      ? regs[kSpRegIndex] : 0;
    uint64_t fp = (kFpRegIndex >= 0 && kFpRegIndex < (int)regs.size())
                      ? regs[kFpRegIndex] : 0;
    uint64_t lr = (kLrRegIndex >= 0 && kLrRegIndex < (int)regs.size())
                      ? regs[kLrRegIndex] : 0;

    uint64_t pc = sampledPc;
    if (ev.type == kHwBreakpointX) {
        if (sampledPc != ev.addr) {
            __android_log_print(
                ANDROID_LOG_WARN, "ATraceBP",
                "x-hit: sampled_pc=0x%llx != bp_addr=0x%llx；"
                "按语义采用 bp_addr 作为命中指令地址",
                (unsigned long long)sampledPc, (unsigned long long)ev.addr);
        }
        pc = ev.addr;
    } else if (pc != 0 && !IsExecutableAddress(pc)) {
        __android_log_print(
            ANDROID_LOG_WARN, "ATraceBP",
            "watch-hit: sampled_pc=0x%llx 不在任何可执行映射（采样异常）；"
            "pc 置 0，addr=0x%llx 不变",
            (unsigned long long)pc, (unsigned long long)ev.addr);
        pc = 0;
    }

    EmitCapture(ev, tid, timestamp, pc, regs, validRegs);
    if (!RateAllow(g_hitRates, ev.addr, 50)) return;

    std::vector<uint64_t> stack;
    ReadStack(sp, fp, lr, pc, stack);

    // 堆栈字段格式：stack=0x<sp>>0x[sp]>0x[sp+8]>...（imgui 侧
    // 把 '>' 分隔符渲染为 '→'，每个条目都可点击）。
    char line[2048];
    int pos = snprintf(line, sizeof(line),
                       "HIT addr=0x%llx tid=%u pc=0x%llx bpt=%d blen=%d",
                       (unsigned long long)ev.addr, tid,
                       (unsigned long long)pc, ev.type, ev.len);
    // 寄存器 dump 里**不再重复输出 pc**：它已经作为本行元数据出现，旧实现
    // 会在 x0..x30 之后再打一个 "pc="，解析方必须靠"第一次出现的 pc 才是
    // 元数据"来区分（BpService 的 seen_pc 变通），很容易被误当成命中地址。
    for (int i = 0; i < (int)regs.size() &&
                    pos < (int)sizeof(line) - 96; ++i) {
        if (i == kPcRegIndex) continue;
        pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
                        " %s=0x%llx", RegName(i),
                        (unsigned long long)regs[i]);
    }
    pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
                    " stack=0x%llx", (unsigned long long)sp);
    for (size_t i = 0; i < stack.size() &&
                     pos < (int)sizeof(line) - 32; ++i) {
        pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
                        ">0x%llx", (unsigned long long)stack[i]);
    }
    printf("%s\n", line);
    fflush(stdout);
    // 同时写入 logcat（tag=ATraceBP），方便定位寄存器采样异常。
    __android_log_print(ANDROID_LOG_INFO, "ATraceBP", "%s", line);
}

static void DrainEvent(BpEvent& ev) {
    PerfMmapPage* page = (PerfMmapPage*)ev.map;
    uint64_t head = __atomic_load_n(&page->data_head, __ATOMIC_ACQUIRE);
    uint64_t tail = __atomic_load_n(&page->data_tail, __ATOMIC_RELAXED);
    if (tail > head) tail = head;   // 内核重置了环形缓冲区
    if (head - tail > ev.data_size) {
        // Record alignment is no longer known after overwrite; discard the corrupt span.
        __atomic_store_n(&page->data_tail, head, __ATOMIC_RELEASE);
        printf("INFO perf_overrun tid=%d dropped_bytes=%llu\n", ev.tid,
            (unsigned long long)(head - tail));
        return;
    }
    const uint8_t* base = (const uint8_t*)page + ev.data_off;

    while (tail + sizeof(PerfRecordHeader) <= head) {
        PerfRecordHeader hdr;
        RingRead(base, ev.data_size, tail, &hdr, sizeof(hdr));
        if (hdr.size < sizeof(PerfRecordHeader)) break;
        if (tail + hdr.size > head) break;

        if (hdr.type == kPerfRecordSample) {
            // 记录布局（按 sample_type 位序）：
            //   header(8) + pid(4) + tid(4)
            //   + time_ns(8) + [REGS_USER: abi(8) + regs(N*8)]
            //   + [REGS_INTR: abi(8) + regs(N*8)]   （内核写入时才有）
            // 每段开头的 abi 必须是 PERF_SAMPLE_REGS_ABI_64 == 2；不是就说明
            // 布局假设不成立，宁可丢弃该组寄存器也不能把它当 PC/寄存器用
            //（P0-5：错位的样本正是这样产出「addr 与 disasm 对不上」的记录）。
            constexpr uint64_t kAbi64 = 2;
            const size_t regBytes = (size_t)kRegCount * 8;
            const size_t minimum = 32; // header + tid + time + user ABI
            if (hdr.size >= minimum) {
                uint32_t tid = 0;
                uint64_t timestamp = 0;
                RingRead(base, ev.data_size, tail + 12, &tid, 4);
                RingRead(base, ev.data_size, tail + 16, &timestamp, 8);
                size_t cursor = 24;
                std::vector<uint64_t> regs(size_t(kRegCount), 0);
                bool valid = false;
                size_t nonzero = 0;
                // ABI_NONE contributes only its ABI word, no register payload.
                // The INTR section therefore starts earlier if USER is absent.
                for (int section = 0; section < 2; ++section) {
                    if (cursor + 8 > hdr.size) break;
                    uint64_t abi = 0;
                    RingRead(base, ev.data_size, tail + cursor, &abi, 8);
                    cursor += 8;
                    if (abi == 0) continue;
                    if (abi != kAbi64 || cursor + regBytes > hdr.size) break;
                    std::vector<uint64_t> sample(size_t(kRegCount), 0);
                    RingRead(base, ev.data_size, tail + cursor, sample.data(), regBytes);
                    cursor += regBytes;
                    size_t populated = 0;
                    for (auto value : sample) if (value) ++populated;
                    if (!valid || populated > nonzero) {
                        regs = std::move(sample);
                        nonzero = populated;
                    }
                    valid = true;
                }
                EmitHit(ev, tid, regs, timestamp, valid);
            } else {
                __android_log_print(
                    ANDROID_LOG_ERROR, "ATraceBP",
                    "sample 记录过短 size=%u < minimum=%zu：无法解析寄存器",
                    (unsigned)hdr.size, minimum);
            }
        }
        if (hdr.type == kPerfRecordLost && hdr.size >= 24 && g_captures.count(ev.addr)) {
            uint64_t lost = 0;
            RingRead(base, ev.data_size, tail + 16, &lost, sizeof(lost));
            printf("CAPLOST %llu %llu\n", (unsigned long long)ev.addr, (unsigned long long)lost);
        }
        tail += hdr.size;
    }
    __atomic_store_n(&page->data_tail, tail, __ATOMIC_RELEASE);
}

// ---------------------------------------------------------------------------
// 线程重扫 + 命令处理
// ---------------------------------------------------------------------------

static void RescanThreads() {
    std::vector<pid_t> tids = ListThreads(g_target);

    // 丢弃线程已不存在的命中事件。
    for (auto it = g_events.begin(); it != g_events.end();) {
        bool alive = std::find(tids.begin(), tids.end(), it->tid) != tids.end();
        if (!alive) {
            CloseEvent(*it);
            it = g_events.erase(it);
        } else {
            ++it;
        }
    }

    // 把活动断点附加到上次扫描后出现
    //（或之前打开失败）的线程。
    for (pid_t t : tids) {
        for (const ActiveBp& bp : g_active) {
            bool has = std::any_of(g_events.begin(), g_events.end(),
                                   [t, &bp](const BpEvent& e) {
                                       return e.tid == t && e.addr == bp.addr;
                                   });
            if (has) continue;
            BpEvent ev;
            if (OpenBpEvent(t, bp, ev) == 0) g_events.push_back(ev);
        }
    }
}

static bool HandleStdin() {
    char line[512];
    if (!fgets(line, sizeof(line), stdin)) return false;   // EOF
    std::vector<std::string> w = SplitWords(line);
    if (w.empty()) return true;
    const std::string& cmd = w[0];
    if (cmd == "capture") return CaptureCommand(w);
    if (cmd == "condition" || cmd == "config" || cmd == "setchecked") return ConfigCommand(w);

    if (cmd == "ping") {
        printf("OK ping\n");
        fflush(stdout);
        return true;
    }
    if (cmd == "quit" || cmd == "stop") {
        g_quit = true;
        printf("OK bye\n");
        fflush(stdout);
        return true;
    }
    if (cmd == "clearall") {
        g_captures.clear();
        g_conditions.clear();
        g_hitRates.clear();
        // 而 ClearBreakpoint 内部会 erase g_active → 迭代器失效（UB），
        // 表现为 removed 数量重复计算/偶尔崩溃。先拷贝地址再清。
        std::vector<uint64_t> addrs;
        addrs.reserve(g_active.size());
        for (const ActiveBp& bp : g_active) addrs.push_back(bp.addr);
        int closed = 0;
        for (uint64_t a : addrs) closed += ClearBreakpoint(a);
        printf("OK clearall removed=%d\n", closed);
        fflush(stdout);
        return true;
    }
    if (cmd == "list") {
        printf("OK list count=%zu\n", g_active.size());
        for (const ActiveBp& bp : g_active)
            printf("bp 0x%llx %s len=%d\n",
                   (unsigned long long)bp.addr, TypeName(bp.type), bp.len);
        fflush(stdout);
        return true;
    }
    if (cmd == "set") {
        if (w.size() < 3) {
            printf("ERR usage: set <hexaddr> <x|r|w|rw> [1|2|4|8]\n");
            fflush(stdout);
            return true;
        }
        uint64_t addr = 0;
        if (!ParseHex(w[1], addr)) {
            printf("ERR bad address: %s\n", w[1].c_str());
            fflush(stdout);
            return true;
        }
        int type = ParseType(w[2]);
        if (type < 0) {
            printf("ERR bad type: %s\n", w[2].c_str());
            fflush(stdout);
            return true;
        }
        int len = 8;
        if (type != kHwBreakpointX) {
            if (w.size() < 4 || (len = ParseLen(w[3])) < 0) {
                printf("ERR len (1/2/4/8) required for %s\n", w[2].c_str());
                fflush(stdout);
                return true;
            }
        }
        std::string err;
        if (!SetBreakpoint(addr, type, len, err))
            printf("ERR %s\n", err.c_str());
        fflush(stdout);
        return true;
    }
    if (cmd == "clear") {
        if (w.size() < 2) {
            printf("ERR usage: clear <hexaddr>\n");
            fflush(stdout);
            return true;
        }
        uint64_t addr = 0;
        if (!ParseHex(w[1], addr)) {
            printf("ERR bad address: %s\n", w[1].c_str());
            fflush(stdout);
            return true;
        }
        int closed = ClearBreakpoint(addr);
        printf("OK clear 0x%llx removed=%d\n",
               (unsigned long long)addr, closed);
        fflush(stdout);
        return true;
    }

    printf("ERR unknown command: %s\n", cmd.c_str());
    fflush(stdout);
    return true;
}

} // 匿名命名空间

// ---------------------------------------------------------------------------
// 入口点
// ---------------------------------------------------------------------------

int RunBreakpointService(pid_t targetPid) {
    // poll observes the fd, not bytes prefetched into FILE's private buffer.
    // Keep batched commands from stranding their second ACK until another write.
    setvbuf(stdin, nullptr, _IONBF, 0);
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    if (geteuid() != 0) {
        printf("ERR not running as root (euid=%d)\n", (int)geteuid());
        fflush(stdout);
        return 1;
    }
    if (!ProcessExists(targetPid)) {
        printf("ERR target pid %d not found\n", (int)targetPid);
        fflush(stdout);
        return 1;
    }

    g_target = targetPid;
    printf("INFO breakpoint service started pid=%d arch=%s\n",
           (int)targetPid,
#if defined(__aarch64__)
           "arm64"
#elif defined(__x86_64__)
           "x86_64"
#else
           "unknown"
#endif
    );
    fflush(stdout);

    time_t last_scan = 0;
    while (!g_quit) {
        if (!ProcessExists(g_target)) {
            printf("ERR target process %d exited\n", (int)g_target);
            fflush(stdout);
            break;
        }

        time_t now = time(nullptr);
        if (now - last_scan >= 2) {
            RescanThreads();
            last_scan = now;
        }

        std::vector<pollfd> pfds;
        pfds.reserve(g_events.size() + 1);
        pfds.push_back({STDIN_FILENO, POLLIN, 0});
        for (const BpEvent& ev : g_events)
            pfds.push_back({ev.fd, POLLIN, 0});

        int rc = poll(pfds.data(), (nfds_t)pfds.size(), 500);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        // 先排空命中事件（不修改状态），再处理 stdin（可能
        // 修改 g_events；下一轮循环会重建 pfds）。
        std::vector<size_t> dead;
        for (size_t i = 1; i < pfds.size(); ++i) {
            size_t idx = i - 1;
            if (idx >= g_events.size()) break;
            if (pfds[i].revents & POLLIN)
                DrainEvent(g_events[idx]);
            if (pfds[i].revents & (POLLHUP | POLLERR))
                dead.push_back(idx);
        }
        for (auto it = dead.rbegin(); it != dead.rend(); ++it) {
            if (*it < g_events.size()) {
                CloseEvent(g_events[*it]);
                g_events.erase(g_events.begin() + (ptrdiff_t)*it);
            }
        }

        if (pfds[0].revents & POLLIN) {
            if (!HandleStdin()) break;
        } else if (pfds[0].revents & (POLLHUP | POLLERR)) {
            break;   // imgui 侧关闭了管道
        }
    }

    for (BpEvent& ev : g_events) CloseEvent(ev);
    g_events.clear();
    g_active.clear();
    return 0;
}
