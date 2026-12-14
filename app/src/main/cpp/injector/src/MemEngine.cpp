// ============================================================================
//  MemEngine —— GG 同款内存引擎（root 守护进程，不注入目标）
//
//  架构对照（GG 101.1 逆向）：
//    GG：App --FIFO--> root daemon(lib5.so) --process_vm_readv--> 目标
//    这里：App --pipe--> injector --engine <pid> --process_vm_readv--> 目标
//
//  速度来源（与 GG 一致）：
//    1) process_vm_readv 批量读（单次上限 24MB，短读自动跳过空洞）
//    2) /proc/<pid>/pagemap 剪枝：present(63) + exclusive(56)，PFN 可用时去重
//    3) 只比较读回来的部分，按类型编译期特化比较循环
//    4) 命中 24 字节存内存池，容量增长 cap + cap/2 + 0xBE
//    5) 不可读段回退逐页 4100 字节（4096 + 4）
// ============================================================================
#include "MemEngine.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <dirent.h>
#include <algorithm>
#include <fcntl.h>
#include <signal.h>
#include <sys/uio.h>
#include <unistd.h>

namespace {

enum : uint32_t {
    T_BYTE = 1, T_WORD = 2, T_DWORD = 4, T_FLOAT = 16,
    T_QWORD = 32, T_DOUBLE = 64, T_ASCII = 100, T_UTF16 = 101,
};

// 与 App 的 Areas 位值一致
enum : uint64_t {
    A_CHEAP = 1, A_JHEAP = 2, A_CALLOC = 4, A_CDATA = 8, A_CBSS = 16,
    A_ANON = 32, A_STACK = 64, A_JAVA = 65536, A_CODE_APP = 16384,
    A_CODE_SYS = 32768, A_ASHMEM = 524288, A_VIDEO = 1048576, A_BAD = 131072,
    A_OTHER = 0xFFFFFFFFFFE00000ull,
};

struct Hit {
    uint64_t addr;
    uint64_t value;
    uint32_t type;
    uint32_t aux;
};
static_assert(sizeof(Hit) == 24, "Hit 必须是 24 字节（与 GG 一致）");

struct Region {
    uint64_t start = 0, end = 0;
    std::string perms;
    std::string path;
};

pid_t g_pid = 0;
int g_memFd = -1;

// 真实页大小（Android 15+ 有 16KB 页的机型）。pagemap 的索引步长必须用它，
// 否则每个 4KB 槽读到的是**别的页**的项，于是大量页被误判成"不独占"而整片跳过
// —— 这就是"搜得到但少了很多"的根因之一。
long g_pageSize = 4096;

// 剪枝级别：
//   0 = 不剪枝（所有可读页都扫）
//   1 = 只跳过"从未触碰"的页（present=0）           ← 默认
//   2 = 额外跳过非独占页（present && exclusive）    ← GG 文档的口径，但会漏掉
//       与 zygote 共享的 COW 页 / 文件映射，实测容易少结果
// 默认 0（不剪枝）：present=0 的页里有大量**被 zram 换出**的真实数据，
// 跳过它们会明显少结果（微信实测：2.55M vs GG 3M）。整段读时内核会把这些页
// 换回来，短读语义照样能处理真正的空洞。
//   prune 1 = 只跳过从未触碰的页    prune 2 = 额外要求独占（更快，但会漏）
int g_prune = 0;

// 统计（诊断用）
std::atomic<uint64_t> g_scannedBytes{0};
std::atomic<uint64_t> g_skippedPages{0};
std::atomic<uint64_t> g_fallbackPages{0};
std::atomic<uint64_t> g_totalBytes{0};
std::atomic<uint64_t> g_readFail{0};

// 目标进程还在不在（pid 可能因为 App 被自己的反作弊杀掉而失效，
// 这时所有读都会失败，扫描会"很快结束但 0 结果"——必须先识别出来）
uint64_t g_startTime = 0;

uint64_t ReadStartTime() {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/stat", (int)g_pid);
    FILE* f = fopen(p, "re");
    if (!f) return 0;
    char buf[2048];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return 0;
    buf[n] = 0;
    // stat: pid (comm) state ppid ... —— comm 里有空格，先跳过右括号
    char* rp = strrchr(buf, ')');
    if (!rp) return 0;
    // 从 ')' 之后数第 20 个字段 = starttime（字段 22）
    char* q = rp + 1;
    int field = 2;
    char* tok = strtok(q, " ");
    while (tok) {
        ++field;
        if (field == 22) return strtoull(tok, nullptr, 10);
        tok = strtok(nullptr, " ");
    }
    return 0;
}

bool TargetAlive() {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/", (int)g_pid);
    return access(p, F_OK) == 0;
}
std::atomic<bool>     g_cancel{false};

// ── 模糊搜索（GG 模型）：初始化时每页存一份快照，反映射时代只跟快照比 ──
struct SnapPage {
    uint64_t addr = 0;
    std::vector<uint8_t> data;
};
std::mutex          g_fuzzyMu;
std::vector<SnapPage> g_fuzzy;
bool                g_fuzzyReady = false;
constexpr size_t    kFuzzyCap = 1200u * 1024 * 1024;   // 快照上限（约 1.2GB）

// ── 内存页窗口缓存（GG 的"跳转预取"）──
// 一次跳转预取 3 × 24MB（左邻 / 当前 / 右邻），之后翻页/滚动都从这里取，
// 不再碰目标内存；跳到窗口外才重新预取。
struct PageCache {
    std::vector<uint8_t> buf;
    uint64_t base = 0;
    size_t   len  = 0;
};
PageCache g_cache;
constexpr size_t kPre = 24u * 1024 * 1024;

std::mutex g_mu;
std::vector<Hit> g_hits;
std::atomic<bool> g_running{false};
std::string g_status = "空闲";
int g_type = 0;

// ── 读 ────────────────────────────────────────────────────────────────────
ssize_t ReadRemote(void* dst, uint64_t addr, size_t len) {
    struct iovec local{ dst, len };
    struct iovec remote{ reinterpret_cast<void*>(addr), len };
    return process_vm_readv(g_pid, &local, 1, &remote, 1, 0);
}

// 回退：读 /proc/<pid>/mem 的 4100 字节
size_t ReadPageFallback(uint8_t* buf, uint64_t addr) {
    if (g_memFd < 0) return 0;
    ssize_t n = pread(g_memFd, buf, 4100, (off_t)addr);
    return n > 0 ? (size_t)n : 0;
}

// ── maps / 分类 ───────────────────────────────────────────────────────────
bool ReadMaps(std::vector<Region>& out) {
    out.clear();
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/maps", (int)g_pid);
    FILE* f = fopen(p, "re");
    if (!f) return false;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0, off = 0, ino = 0;
        char perms[8] = {0}, dev[16] = {0};
        int pathStart = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %15s %llu %n", &s, &e, perms,
                   &off, dev, &ino, &pathStart) != 6 || pathStart <= 0) {
            continue;
        }
        Region r;
        r.start = s;
        r.end = e;
        r.perms = perms;
        r.path = line + pathStart;
        while (!r.path.empty() && (r.path.back() == '\n' || r.path.back() == '\r')) {
            r.path.pop_back();
        }
        out.push_back(std::move(r));
    }
    fclose(f);
    return true;
}

// 分类规则**逐字节照抄** backend/jni/src/ui/MemToolTypes.h 的 BCMAPSFLAG
// （那是 GG / AlguiMemTool 的原始规则）。这样"内存页里显示 cd"的区域，
// 在"搜索范围选 Cd"时一定能被扫到——两边必须是同一套判定。
#define RANGE_ALL 0
#define RANGE_JAVA_HEAP 2
#define RANGE_C_HEAP 1
#define RANGE_C_ALLOC 4
#define RANGE_C_DATA 8
#define RANGE_C_BSS 16
#define RANGE_ANONYMOUS 32
#define RANGE_JAVA 65536
#define RANGE_STACK 64
#define RANGE_ASHMEM 524288
#define RANGE_VIDEO 1048576
#define RANGE_OTHER (-2080896)
#define RANGE_B_BAD 131072
#define RANGE_CODE_APP 16384
#define RANGE_CODE_SYSTEM 32768

static bool MapFlag(const char* l, int id) {
    switch (id) {
        case RANGE_JAVA_HEAP:
            return strstr(l, "rw") && strstr(l, "dalvik-");
        case RANGE_C_HEAP:
            return strstr(l, "rw") && strstr(l, "[heap]");
        case RANGE_C_ALLOC:
            return strstr(l, "rw") &&
                   (strstr(l, "[anon:libc_malloc]") || strstr(l, "[anon:scudo"));
        case RANGE_C_DATA:
            return strstr(l, " r") && !strstr(l, "xp") &&
                   (strstr(l, "/data/app/") || strstr(l, "/data/data/") ||
                    strstr(l, "/data/user/"));
        case RANGE_C_BSS:
            return strstr(l, "rw") && strstr(l, "[anon:.bss]");
        case RANGE_ANONYMOUS:
            return strstr(l, "rw") && !strchr(l, '[') && !strchr(l, '/');
        case RANGE_JAVA:
            return strstr(l, "rw") && strstr(l, "dalvik-");
        case RANGE_STACK:
            return strstr(l, "rw") && strstr(l, "[stack");
        case RANGE_ASHMEM:
            return strstr(l, "rw") && !strstr(l, "xp") &&
                   strstr(l, "/dev/ashmem/") && !strstr(l, "dalvik");
        case RANGE_VIDEO:
            return strstr(l, "rw") && strstr(l, "/dev/mali");
        case RANGE_B_BAD:
            return strstr(l, " r") && (strstr(l, "kgsl-3d0") || strstr(l, ".ttf"));
        case RANGE_CODE_APP:
            return strstr(l, " r") && strstr(l, "xp") &&
                   (strstr(l, "/data/app/") || strstr(l, "/data/data/") ||
                    strstr(l, "/data/user/"));
        case RANGE_CODE_SYSTEM:
            return strstr(l, " r") && strstr(l, "xp") &&
                   (strstr(l, "/system") || strstr(l, "/vendor") ||
                    strstr(l, "/apex") || strstr(l, "/memfd") || strstr(l, "[vdso"));
        default:
            return false;
    }
}

int ClassifyId(const Region& r) {
    char line[1200];
    snprintf(line, sizeof(line), "0-0 %s 00000000 00:00 0 %s",
             r.perms.c_str(), r.path.c_str());
    // 顺序与 BCMAPSFLAG 的判定链一致：先命中的类别说了算
    static const int kOrder[] = {
        RANGE_JAVA_HEAP, RANGE_C_HEAP, RANGE_C_ALLOC, RANGE_C_DATA, RANGE_C_BSS,
        RANGE_ANONYMOUS, RANGE_JAVA, RANGE_STACK, RANGE_ASHMEM, RANGE_VIDEO,
        RANGE_B_BAD, RANGE_CODE_APP, RANGE_CODE_SYSTEM,
    };
    for (int id : kOrder) {
        if (MapFlag(line, id)) return id;
    }
    // 其它：命令行里 rw 且不属于上面任何一类
    if (strstr(line, "rw")) return RANGE_OTHER;
    return RANGE_OTHER;
}

bool RegionWanted(const Region& r, uint64_t mask) {
    if (r.perms.empty() || r.perms[0] != 'r') return false;
    if (mask == 0) return true;
    int id = ClassifyId(r);
    return (mask & (uint64_t)(int64_t)id) != 0;
}

// ── pagemap ───────────────────────────────────────────────────────────────
class PageMap {
public:
    explicit PageMap(pid_t pid) {
        char p[64];
        snprintf(p, sizeof(p), "/proc/%d/pagemap", (int)pid);
        fd_ = open(p, O_RDONLY | O_CLOEXEC);
    }
    ~PageMap() { if (fd_ >= 0) close(fd_); }
    bool ok() const { return fd_ >= 0; }
    bool Entry(uint64_t addr, uint64_t* e) const {
        if (fd_ < 0) return false;
        uint64_t idx = addr / (uint64_t)g_pageSize;
        return pread(fd_, e, 8, (off_t)(idx * 8)) == 8;
    }
private:
    int fd_ = -1;
};

inline bool PagePresent(uint64_t e)   { return (e >> 63) & 1; }
inline bool PageExclusive(uint64_t e) { return (e >> 56) & 1; }
inline uint64_t PagePfn(uint64_t e)   { return e & ((1ull << 55) - 1); }

// ── 比较内核（按类型特化）────────────────────────────────────────────────
struct Target {
    int type = 0;
    int mode = 0;          // 0 精确 / 1 范围
    int64_t i1 = 0, i2 = 0;
    double d1 = 0, d2 = 0;
};

size_t TypeSize(int t) {
    switch (t) {
        case T_BYTE: return 1;
        case T_WORD: return 2;
        case T_DWORD: case T_FLOAT: return 4;
        case T_QWORD: case T_DOUBLE: return 8;
        default: return 4;
    }
}

template <typename T>
void ScanTyped(const uint8_t* base, size_t n, uint64_t va,
               T v1, T v2, int mode, int type, std::vector<Hit>& out) {
    if (n < sizeof(T)) return;
    const size_t cnt = n / sizeof(T);
    const T* p = reinterpret_cast<const T*>(base);
    for (size_t i = 0; i < cnt; ++i) {
        bool hit = (mode == 0) ? (p[i] == v1) : (p[i] >= v1 && p[i] <= v2);
        if (!hit) continue;
        Hit h;
        h.addr = va + i * sizeof(T);
        uint64_t raw = 0;
        memcpy(&raw, &p[i], sizeof(T));
        h.value = raw;
        h.type = (uint32_t)type;
        h.aux = 0;
        out.push_back(h);
        if ((out.size() & 0xFFF) == 0) out.reserve(out.size() + out.size() / 2 + 0xBE);
    }
}

void CompareChunk(const uint8_t* base, size_t n, uint64_t va,
                  const Target& tg, std::vector<Hit>& out) {
    switch (tg.type) {
        case T_BYTE:   ScanTyped<int8_t>(base, n, va, (int8_t)tg.i1, (int8_t)tg.i2, tg.mode, tg.type, out); break;
        case T_WORD:   ScanTyped<int16_t>(base, n, va, (int16_t)tg.i1, (int16_t)tg.i2, tg.mode, tg.type, out); break;
        case T_DWORD:  ScanTyped<int32_t>(base, n, va, (int32_t)tg.i1, (int32_t)tg.i2, tg.mode, tg.type, out); break;
        case T_QWORD:  ScanTyped<int64_t>(base, n, va, tg.i1, tg.i2, tg.mode, tg.type, out); break;
        case T_FLOAT:  ScanTyped<float>(base, n, va, (float)tg.d1, (float)tg.d2, tg.mode, tg.type, out); break;
        case T_DOUBLE: ScanTyped<double>(base, n, va, tg.d1, tg.d2, tg.mode, tg.type, out); break;
        default: break;
    }
}

// ── 主扫描 ────────────────────────────────────────────────────────────────
void ScanAll(const Target& tg, uint64_t mask, std::vector<Hit>& out) {
    std::vector<Region> maps;
    if (!ReadMaps(maps)) return;
    {
        uint64_t total = 0;
        for (const auto& r : maps) {
            if (!RegionWanted(r, mask)) continue;
            total += (r.end - r.start);
        }
        g_totalBytes.store(total);
    }
    PageMap pm(g_pid);

    constexpr size_t kBatch = 24u * 1024 * 1024;    // 与 GG 单次上限一致
    const size_t tsize = TypeSize(tg.type);
    std::vector<uint8_t> buf(kBatch + 8);

    for (const auto& r : maps) {
        if (!RegionWanted(r, mask)) continue;
        uint64_t cur = r.start;
        while (cur < r.end) {
            if (!g_running.load() || g_cancel.load()) return;
            const uint64_t ps = (uint64_t)g_pageSize;
            // 1) pagemap 找一段连续可用页（present && exclusive）
            uint64_t runStart = 0, runEnd = 0;
            bool inRun = false;
            uint64_t p = cur;
            while (p < r.end && (p - cur) < kBatch) {
                uint64_t e = 0;
                bool keep = true;
                if (pm.ok() && pm.Entry(p, &e)) {
                    keep = (g_prune == 0) ? true
                           : (PagePresent(e) &&
                              (g_prune < 2 || PageExclusive(e)));
                }
                if (keep) {
                    if (!inRun) { runStart = p; inRun = true; }
                    runEnd = p + ps;
                } else {
                    if (inRun) break;
                    g_skippedPages.fetch_add(1);
                }
                p += ps;
            }
            if (!inRun) { cur = p + ps; continue; }

            size_t want = (size_t)(runEnd - runStart);
            if (want > kBatch) want = kBatch;

            // 2) 批量读（短读 = 空洞，和 GG 一样）
            ssize_t n = ReadRemote(buf.data(), runStart, want);
            if (n > 0) {
                CompareChunk(buf.data(), (size_t)n, runStart, tg, out);
                g_scannedBytes.fetch_add((uint64_t)n);
                // 关键：只推进**已经读到的**部分（按页向上取整），
                // 否则一次短读会把后面整段（最多 24MB）白白跳掉 —— 这是少结果的第二个根因。
                size_t adv = ((size_t)n + (size_t)ps - 1) / (size_t)ps * (size_t)ps;
                if (adv == 0) adv = (size_t)ps;
                cur = runStart + adv;
            } else {
                // 3) 回退：逐页读（4096 + 4）
                uint64_t okPages = 0;
                for (uint64_t q = runStart; q < runEnd; q += ps) {
                    size_t got = ReadPageFallback(buf.data(), q);
                    g_fallbackPages.fetch_add(1);
                    if (got < tsize) continue;
                    ++okPages;
                    CompareChunk(buf.data(), got, q, tg, out);
                }
                if (okPages == 0) g_readFail.fetch_add(1);
                cur = runEnd;
            }
        }
    }
}

// ── 命令实现 ──────────────────────────────────────────────────────────────

// 模糊搜索：初始化（把可扫页整页存快照）
void DoFuzzyDump();

void DoFuzzyInit(int type, uint64_t mask) {
    if (!TargetAlive() || (g_startTime != 0 && ReadStartTime() != g_startTime)) {
        printf("ERR target gone\n"); fflush(stdout);
        return;
    }
    if (g_running.exchange(true)) { printf("ERR busy\n"); fflush(stdout); return; }
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_hits.clear();
        g_type = type;
        g_status = "模糊初始化中...";
    }
    g_scannedBytes.store(0);
    g_totalBytes.store(0);
    g_cancel.store(false);
    printf("OK started\n"); fflush(stdout);

    std::thread([type, mask]() {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Region> maps;
        ReadMaps(maps);
        uint64_t total = 0;
        for (const auto& r : maps) if (RegionWanted(r, mask)) total += (r.end - r.start);
        g_totalBytes.store(total);

        PageMap pm(g_pid);
        const uint64_t ps = (uint64_t)g_pageSize;
        std::vector<SnapPage> snaps;
        size_t bytes = 0;
        bool capped = false;

        for (const auto& r : maps) {
            if (capped) break;
            if (!RegionWanted(r, mask)) continue;
            uint64_t cur = r.start;
            while (cur < r.end) {
                if (!g_running.load() || g_cancel.load()) { g_running.store(false); return; }
                // 找一段连续可扫页
                uint64_t runStart = 0, runEnd = 0;
                bool inRun = false;
                uint64_t p2 = cur;
                while (p2 < r.end && (p2 - cur) < kPre) {
                    uint64_t e = 0;
                    bool keep = true;
                    if (pm.ok() && pm.Entry(p2, &e))
                        keep = (g_prune == 0) ? true
                               : (PagePresent(e) && (g_prune < 2 || PageExclusive(e)));
                    if (keep) {
                        if (!inRun) { runStart = p2; inRun = true; }
                        runEnd = p2 + ps;
                    } else if (inRun) break;
                    p2 += ps;
                }
                if (!inRun) { cur = p2 + ps; continue; }

                size_t want = (size_t)(runEnd - runStart);
                std::vector<uint8_t> buf(want + 8);
                ssize_t n = ReadRemote(buf.data(), runStart, want);
                if (n > 0) {
                    g_scannedBytes.fetch_add((uint64_t)n);
                    size_t pages = ((size_t)n + (size_t)ps - 1) / (size_t)ps;
                    for (size_t i = 0; i < pages; ++i) {
                        if (bytes + ps > kFuzzyCap) { capped = true; break; }
                        SnapPage sp;
                        sp.addr = runStart + i * ps;
                        sp.data.assign((size_t)ps, 0);
                        size_t off = i * ps;
                        size_t avail = (size_t)n > off ? (size_t)n - off : 0;
                        if (avail > ps) avail = ps;
                        if (avail) memcpy(sp.data.data(), buf.data() + off, avail);
                        snaps.push_back(std::move(sp));
                        bytes += ps;
                    }
                    size_t adv = ((size_t)n + (size_t)ps - 1) / (size_t)ps * (size_t)ps;
                    cur = runStart + (adv ? adv : (size_t)ps);
                } else {
                    cur = runEnd;
                }
            }
        }

        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        {
            std::lock_guard<std::mutex> lk(g_fuzzyMu);
            g_fuzzy.swap(snaps);
            g_fuzzyReady = !g_fuzzy.empty();
            std::lock_guard<std::mutex> lk2(g_mu);
            g_hits.clear();
            char b[256];
            snprintf(b, sizeof(b), "模糊初始化完成: %zu 页 / %.1f MB (耗时 %lldms)%s",
                     g_fuzzy.size(), bytes / 1048576.0, (long long)ms,
                     capped ? "（已到快照上限）" : "");
            g_status = b;
        }
        g_running.store(false);
        // 初始化完直接把快照落成结果集：用户不必先点一次"无变化"才看到地址。
        if (g_fuzzyReady) DoFuzzyDump();
    }).detach();
}

// 模糊改善：跟快照比（op: 0 无变化 / 1 有变化 / 2 变大 / 3 变小），并更新快照
void DoFuzzyFilter(int type, int op) {
    if (g_running.exchange(true)) { printf("ERR busy\n"); fflush(stdout); return; }
    printf("OK started\n"); fflush(stdout);
    std::thread([type, op]() {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> hits;
        size_t pages = 0;
        {
            std::lock_guard<std::mutex> lk(g_fuzzyMu);
            if (!g_fuzzyReady || g_fuzzy.empty()) {
                std::lock_guard<std::mutex> lk2(g_mu);
                g_status = "请先初始化模糊搜索";
                g_running.store(false);
                return;
            }
            pages = g_fuzzy.size();
            g_totalBytes.store(pages * (uint64_t)g_pageSize);
            g_scannedBytes.store(0);

            const size_t tsz = TypeSize(type);
            std::vector<uint8_t> cur((size_t)g_pageSize);
            size_t done = 0;
            for (auto& sp : g_fuzzy) {
                if (!g_running.load()) break;
                ssize_t n = ReadRemote(cur.data(), sp.addr, (size_t)g_pageSize);
                if (n <= 0) { ++done; continue; }
                g_scannedBytes.fetch_add((uint64_t)n);
                size_t cnt = ((size_t)n) / tsz;
                for (size_t i = 0; i < cnt; ++i) {
                    const uint8_t* a = cur.data() + i * tsz;
                    const uint8_t* b = sp.data.data() + i * tsz;
                    bool keep = false;
                    switch (tsz) {
                        case 1: {
                            int8_t x, y; memcpy(&x, a, 1); memcpy(&y, b, 1);
                            keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            break;
                        }
                        case 2: {
                            int16_t x, y; memcpy(&x, a, 2); memcpy(&y, b, 2);
                            keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            break;
                        }
                        case 4: {
                            if (type == T_FLOAT) {
                                float x, y; memcpy(&x, a, 4); memcpy(&y, b, 4);
                                keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            } else {
                                int32_t x, y; memcpy(&x, a, 4); memcpy(&y, b, 4);
                                keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            }
                            break;
                        }
                        case 8: {
                            if (type == T_DOUBLE) {
                                double x, y; memcpy(&x, a, 8); memcpy(&y, b, 8);
                                keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            } else {
                                int64_t x, y; memcpy(&x, a, 8); memcpy(&y, b, 8);
                                keep = (op == 0) ? (x == y) : (op == 1) ? (x != y) : (op == 2) ? (x > y) : (x < y);
                            }
                            break;
                        }
                        default: break;
                    }
                    if (keep) {
                        Hit h;
                        h.addr = sp.addr + i * tsz;
                        h.value = 0;
                        memcpy(&h.value, a, tsz);
                        h.type = (uint32_t)type;
                        h.aux = 0;
                        hits.push_back(h);
                    }
                }
                // 快照更新成当前值，下一次改善跟这次比
                memcpy(sp.data.data(), cur.data(), (size_t)n);
                ++done;
            }
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        {
            std::lock_guard<std::mutex> lk(g_mu);
            g_hits.swap(hits);
            g_type = type;
            char b[256];
            snprintf(b, sizeof(b), "过滤完成: %zu 个结果 (耗时 %lldms, %zu 页)",
                     g_hits.size(), (long long)ms, pages);
            g_status = b;
        }
        g_running.store(false);
    }).detach();
}

// 初始化/过滤之后立刻能看到地址：把快照整体落成结果集（不再重扫内存）。
// 注意：调用方负责 g_running；这里按页产出，不做比较，几十 MB 快照也只要几十 ms。
void DoFuzzyDump() {
    auto t0 = std::chrono::steady_clock::now();
    std::vector<Hit> hits;
    size_t pages = 0;
    int type = 0;
    size_t tsz = 0;
    {
        std::lock_guard<std::mutex> lk(g_fuzzyMu);
        if (!g_fuzzyReady || g_fuzzy.empty()) {
            std::lock_guard<std::mutex> lk2(g_mu);
            g_status = "模糊快照为空，请先初始化";
            g_running.store(false);
            return;
        }
        type = g_type;
        tsz = TypeSize(type);
        pages = g_fuzzy.size();
        // 结果上限沿用全局限制，避免一次 dump 把 UI 撑爆
        const size_t cap = 200000;
        for (auto& sp : g_fuzzy) {
            size_t cnt = sp.data.size() / tsz;
            for (size_t i = 0; i < cnt; ++i) {
                if (hits.size() >= cap) break;
                Hit h{};
                h.addr = sp.addr + i * tsz;
                h.type = (uint32_t)type;
                h.aux = 0;
                memcpy(&h.value, sp.data.data() + i * tsz, tsz);
                hits.push_back(h);
            }
            if (hits.size() >= cap) break;
        }
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_hits.swap(hits);
        g_type = type;
        char b[256];
        snprintf(b, sizeof(b), "模糊初始化完成: %zu 个结果 (耗时 %lldms, %zu 页)",
                 g_hits.size(), (long long)ms, pages);
        g_status = b;
    }
    g_running.store(false);
}

std::string FormatHit(const Hit& h) {
    // 一律输出「地址|原始位(hex)」，浮点也按位给，App 端按类型格式化
    char line[96];
    snprintf(line, sizeof(line), "HIT %llx %llx",
             (unsigned long long)h.addr, (unsigned long long)h.value);
    return line;
}

void SetStatus(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_mu);
    g_status = s;
}

void DoFirstSearch(const Target& tg, uint64_t mask) {
    if (!TargetAlive() || (g_startTime != 0 && ReadStartTime() != g_startTime)) {
        printf("ERR target gone\n");
        fflush(stdout);
        return;
    }
    if (g_running.exchange(true)) {
        printf("ERR busy\n"); fflush(stdout);
        return;
    }
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_hits.clear();
        g_type = tg.type;
        g_status = "搜索中...";
    }
    g_scannedBytes.store(0);
    g_skippedPages.store(0);
    g_fallbackPages.store(0);
    g_totalBytes.store(0);
    g_cancel.store(false);
    printf("OK started\n"); fflush(stdout);
    std::thread([tg, mask]() {
        auto t0 = std::chrono::steady_clock::now();
        std::vector<Hit> out;
        out.reserve(8192);
        ScanAll(tg, mask, out);
        bool retried = false;
        if (out.empty() && g_prune > 0 && !g_cancel.load()) {
            // 0 结果时兜底：关掉 pagemap 剪枝再扫一遍。
            // pagemap 在部分机型/匿名大页上会误判，GG 是直接整段读、很少被这个坑到。
            int oldPrune = g_prune;
            g_prune = 0;
            out.clear();
            ScanAll(tg, mask, out);
            g_prune = oldPrune;
            retried = true;
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        {
            std::lock_guard<std::mutex> lk(g_mu);
            g_hits.swap(out);
            if (g_scannedBytes.load() == 0 && g_readFail.load() > 0) {
                char e[160];
                snprintf(e, sizeof(e),
                         "搜索失败: 读不到目标内存（pid=%d 可能已退出或权限不足）",
                         (int)g_pid);
                g_status = e;
                g_running.store(false);
                return;
            }
            char b[256];
            snprintf(b, sizeof(b),
                     "搜索完成: %zu 个结果 (耗时 %lldms, 扫描 %.1f MB, 跳过 %llu 页, 回退 %llu 页, 剪枝=%d)",
                     g_hits.size(), (long long)ms,
                     (double)g_scannedBytes.load() / 1048576.0,
                     (unsigned long long)g_skippedPages.load(),
                     (unsigned long long)g_fallbackPages.load(), g_prune);
            if (retried) g_status += "（0 结果已用无剪枝重试）";
            g_status = b;
        }
        g_running.store(false);
    }).detach();
}

void DoRefine(const Target& tg) {
    if (g_running.exchange(true)) {
        printf("ERR busy\n"); fflush(stdout);
        return;
    }
    printf("OK started\n"); fflush(stdout);
    std::thread([tg]() {
        std::vector<Hit> keep;
        {
            std::lock_guard<std::mutex> lk(g_mu);
            keep.reserve(g_hits.size());
            const size_t tsize = TypeSize(tg.type);
            uint8_t buf[8];
            for (const auto& h : g_hits) {
                ssize_t n = ReadRemote(buf, h.addr, tsize);
                if (n != (ssize_t)tsize) continue;
                bool hit = false;
                switch (tg.type) {
                    case T_BYTE: { int8_t v; memcpy(&v, buf, 1);
                        hit = tg.mode ? (v >= (int8_t)tg.i1 && v <= (int8_t)tg.i2) : (v == (int8_t)tg.i1); break; }
                    case T_WORD: { int16_t v; memcpy(&v, buf, 2);
                        hit = tg.mode ? (v >= (int16_t)tg.i1 && v <= (int16_t)tg.i2) : (v == (int16_t)tg.i1); break; }
                    case T_DWORD: { int32_t v; memcpy(&v, buf, 4);
                        hit = tg.mode ? (v >= (int32_t)tg.i1 && v <= (int32_t)tg.i2) : (v == (int32_t)tg.i1); break; }
                    case T_QWORD: { int64_t v; memcpy(&v, buf, 8);
                        hit = tg.mode ? (v >= tg.i1 && v <= tg.i2) : (v == tg.i1); break; }
                    case T_FLOAT: { float v; memcpy(&v, buf, 4);
                        hit = tg.mode ? (v >= (float)tg.d1 && v <= (float)tg.d2) : (v == (float)tg.d1); break; }
                    case T_DOUBLE: { double v; memcpy(&v, buf, 8);
                        hit = tg.mode ? (v >= tg.d1 && v <= tg.d2) : (v == tg.d1); break; }
                    default: break;
                }
                if (hit) {
                    // 改善顺手把命中记录里的值换成**当前值**，
                    // 否则列表里一直显示第一次搜索时的旧值
                    Hit h2 = h;
                    uint64_t raw = 0;
                    memcpy(&raw, buf, tsize);
                    h2.value = raw;
                    keep.push_back(h2);
                }
            }
            g_hits.swap(keep);
            char b[128];
            snprintf(b, sizeof(b), "改善完成: %zu 个结果", g_hits.size());
            g_status = b;
        }
        g_running.store(false);
    }).detach();
}

bool ParseTarget(int type, int mode, const char* v1, const char* v2, Target* out) {
    out->type = type;
    out->mode = mode;
    switch (type) {
        case T_BYTE: case T_WORD: case T_DWORD: case T_QWORD:
            out->i1 = strtoll(v1 ? v1 : "0", nullptr, 0);
            out->i2 = strtoll(v2 ? v2 : "0", nullptr, 0);
            return true;
        case T_FLOAT: case T_DOUBLE:
            out->d1 = strtod(v1 ? v1 : "0", nullptr);
            out->d2 = strtod(v2 ? v2 : "0", nullptr);
            return true;
        default:
            return false;
    }
}


// 把 [addr, addr+0x2000) 从窗口缓存里给出去；不在缓存里就先预取。
bool ServePage(uint64_t addr, std::string* hex) {
    const uint64_t PAGE = (uint64_t)g_pageSize == 0 ? 0x2000 : 0x2000;
    if (!(addr >= g_cache.base && addr + PAGE <= g_cache.base + g_cache.len)) {
        // 预取：以 addr 为基准，左 24MB + 右 48MB（对齐到页）
        uint64_t start = (addr > kPre) ? (addr - kPre) : 0;
        uint64_t end = addr + 2 * kPre;
        start &= ~(uint64_t)0xFFF;
        size_t len = (size_t)(end - start);
        g_cache.buf.assign(len, 0);
        g_cache.base = start;
        g_cache.len = len;
        // 分块读，读不到的部分保持 0（和 GG 的"不可读显示 0"一致）
        for (size_t off = 0; off < len; off += kPre) {
            size_t chunk = len - off;
            if (chunk > kPre) chunk = kPre;
            ssize_t n = ReadRemote(g_cache.buf.data() + off, start + off, chunk);
            (void)n;   // 短读=空洞，剩下的就是 0
        }
    }
    size_t off = (size_t)(addr - g_cache.base);
    static const char* H = "0123456789abcdef";
    hex->clear();
    hex->resize((size_t)PAGE * 2);
    for (size_t i = 0; i < (size_t)PAGE; ++i) {
        uint8_t b = (off + i < g_cache.len) ? g_cache.buf[off + i] : 0;
        (*hex)[i * 2] = H[b >> 4];
        (*hex)[i * 2 + 1] = H[b & 15];
    }
    return true;
}


// ── 列出"持有 agent socket 的进程" ──────────────────────────────
// 抽象 socket 名固定为 udt_debug_chan；名字不落文件系统，所以按
// /proc/net/unix 找到 inode，再扫 /proc/<pid>/fd 找持有者。
std::string ListAgents() {
    const char* kName = "udt_debug_chan";
    std::string inode;
    {
        FILE* f = fopen("/proc/net/unix", "re");
        if (!f) return "ERR /proc/net/unix";
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (!strstr(line, kName)) continue;
            // 字段：Num RefCount Protocol Flags Type St Inode Path
            unsigned long long ino = 0;
            if (sscanf(line, "%*s %*s %*s %*s %*s %*s %llu", &ino) == 1 && ino) {
                inode = std::to_string(ino);
                break;
            }
        }
        fclose(f);
    }
    std::string out;
    int n = 0;
    if (inode.empty()) return "OK 0\n";
    std::string want = "socket:[" + inode + "]";
    DIR* d = opendir("/proc");
    if (!d) return "ERR /proc";
    struct dirent* de;
    while ((de = readdir(d)) != nullptr) {
        int pid = atoi(de->d_name);
        if (pid <= 0) continue;
        char fdd[64];
        snprintf(fdd, sizeof(fdd), "/proc/%d/fd", pid);
        DIR* fd = opendir(fdd);
        if (!fd) continue;
        struct dirent* fe;
        bool hit = false;
        while ((fe = readdir(fd)) != nullptr) {
            if (fe->d_name[0] == '.') continue;
            char p2[512], tgt[512];
            snprintf(p2, sizeof(p2), "%s/%s", fdd, fe->d_name);
            ssize_t r = readlink(p2, tgt, sizeof(tgt) - 1);
            if (r <= 0) continue;
            tgt[r] = 0;
            if (want == tgt) { hit = true; break; }
        }
        closedir(fd);
        if (!hit) continue;
        // 进程名
        char nm[256] = {0};
        char cp[64];
        snprintf(cp, sizeof(cp), "/proc/%d/cmdline", pid);
        FILE* cf = fopen(cp, "re");
        if (cf) {
            size_t got = fread(nm, 1, sizeof(nm) - 1, cf);
            fclose(cf);
            if (got) {
                for (size_t i = 0; i < got; ++i) if (nm[i] == 0) { nm[i] = 0; break; }
            } else {
                snprintf(nm, sizeof(nm), "pid-%d", pid);
            }
        } else {
            snprintf(nm, sizeof(nm), "pid-%d", pid);
        }
        char line[512];
        snprintf(line, sizeof(line), "AGENT %d %s\n", pid, nm[0] ? nm : "?");
        out += line;
        ++n;
    }
    closedir(d);
    char tail[32];
    snprintf(tail, sizeof(tail), "OK %d\n", n);
    out += tail;
    return out;
}

std::string HexDump(uint64_t addr, int len) {
    if (len <= 0) return "";
    if (len > 0x40000) len = 0x40000;
    std::vector<uint8_t> buf((size_t)len);
    ssize_t n = ReadRemote(buf.data(), addr, (size_t)len);
    if (n <= 0) {
        // 单次读取最多请求 len 字节，避免短读回退写出缓冲区。
        if (g_memFd < 0) return "";
        do {
            n = pread(g_memFd, buf.data(), buf.size(), static_cast<off_t>(addr));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return "";
    }
    static const char* H = "0123456789abcdef";
    std::string out;
    out.resize((size_t)n * 2);
    for (ssize_t i = 0; i < n; ++i) {
        out[(size_t)i * 2] = H[buf[(size_t)i] >> 4];
        out[(size_t)i * 2 + 1] = H[buf[(size_t)i] & 15];
    }
    return out;
}

}  // namespace

int RunMemEngine(pid_t targetPid) {
    g_pid = targetPid;
    {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps <= 0) ps = 4096;
        g_pageSize = ps;
        g_startTime = ReadStartTime();
    }
    if (g_pid <= 0) {
        printf("ERR pid\n");
        return 1;
    }
    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/mem", (int)g_pid);
    g_memFd = open(mp, O_RDONLY | O_CLOEXEC);
    printf("OK engine pid=%d memfd=%d page=%ld\n", (int)g_pid, g_memFd, g_pageSize);
    fflush(stdout);

    char* line = nullptr;
    size_t cap = 0;
    while (true) {
        ssize_t n = getline(&line, &cap, stdin);
        if (n <= 0) break;
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (n == 0) continue;

        if (!strcmp(line, "quit")) { printf("OK bye\n"); fflush(stdout); break; }
        if (!strncmp(line, "search ", 7)) {
            int type = 0, mode = 0;
            char v1[64] = {0}, v2[64] = {0};
            unsigned long long mask = 0;
            if (sscanf(line + 7, "%d %d %63s %63s %llx", &type, &mode, v1, v2, &mask) < 4) {
                printf("ERR search args\n"); fflush(stdout); continue;
            }
            Target tg;
            if (!ParseTarget(type, mode, v1, v2, &tg)) {
                printf("ERR type\n"); fflush(stdout); continue;
            }
            DoFirstSearch(tg, mask);
            continue;
        }
        if (!strncmp(line, "refine ", 7)) {
            int type = 0, mode = 0;
            char v1[64] = {0}, v2[64] = {0};
            if (sscanf(line + 7, "%d %d %63s %63s", &type, &mode, v1, v2) < 3) {
                printf("ERR refine args\n"); fflush(stdout); continue;
            }
            Target tg;
            if (!ParseTarget(type, mode, v1, v2, &tg)) {
                printf("ERR type\n"); fflush(stdout); continue;
            }
            DoRefine(tg);
            continue;
        }
        if (!strncmp(line, "fuzzy init ", 11)) {
            int type = 0;
            unsigned long long mask = 0;
            if (sscanf(line + 11, "%d %llx", &type, &mask) < 1) {
                printf("ERR fuzzy args\n"); fflush(stdout); continue;
            }
            DoFuzzyInit(type, mask);
            continue;
        }
        if (!strncmp(line, "fuzzyready", 10)) {
            // 注意：这里不能去拿 g_fuzzyMu —— DoFuzzyFilter 在整轮扫描期间一直持锁，
            // 任何加锁的查询都会被卡到超时（用户实测"模糊后再精确搜索卡死"）。
            // 只读一个 bool，用原子读即可。
            printf("OK %d\n", g_fuzzyReady ? 1 : 0);
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "fuzzy dump", 10)) {
            if (g_running.exchange(true)) { printf("ERR busy\n"); fflush(stdout); continue; }
            printf("OK started\n"); fflush(stdout);
            DoFuzzyDump();
            continue;
        }
        if (!strncmp(line, "fuzzy filter ", 13)) {
            int op = 0;
            if (sscanf(line + 13, "%d", &op) != 1) {
                printf("ERR fuzzy filter args\n"); fflush(stdout); continue;
            }
            int type = g_type;
            {
                std::lock_guard<std::mutex> lk(g_mu);
                if (type == 0) type = g_type;
            }
            DoFuzzyFilter(type, op);
            continue;
        }
        if (!strcmp(line, "count")) {
            std::lock_guard<std::mutex> lk(g_mu);
            printf("COUNT %zu\n", g_hits.size());
            fflush(stdout);
            continue;
        }
        if (!strcmp(line, "status")) {
            std::lock_guard<std::mutex> lk(g_mu);
            uint64_t tot = g_totalBytes.load();
            int pct = 0;
            if (tot > 0) {
                pct = (int)((g_scannedBytes.load() * 100) / tot);
                if (pct > 100) pct = 100;
            }
            if (!g_running.load() && pct < 100) pct = 100;
            printf("STATUS %d %zu %d %s\n", g_running.load() ? 1 : 0,
                   g_hits.size(), pct, g_status.c_str());
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "page ", 5)) {
            int off = 0, cnt = 20;
            sscanf(line + 5, "%d %d", &off, &cnt);
            if (off < 0) off = 0;
            if (cnt <= 0) cnt = 20;
            if (cnt > 5000) cnt = 5000;
            std::lock_guard<std::mutex> lk(g_mu);
            int written = 0;
            const size_t tsz = TypeSize(g_type);
            for (int i = 0; i < cnt; ++i) {
                size_t idx = (size_t)off + (size_t)i;
                if (idx >= g_hits.size()) break;
                // 取结果时重读当前值（GG 也是这么刷新的），读不到就用存的值
                uint8_t tmp[8];
                if (tsz > 0 && tsz <= sizeof(tmp) &&
                    ReadRemote(tmp, g_hits[idx].addr, tsz) == (ssize_t)tsz) {
                    uint64_t raw = 0;
                    memcpy(&raw, tmp, tsz);
                    g_hits[idx].value = raw;
                }
                std::string s = FormatHit(g_hits[idx]);
                printf("%s\n", s.c_str());
                ++written;
            }
            printf("OK %d\n", written);
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "rpage ", 6)) {
            unsigned long long addr = 0;
            if (sscanf(line + 6, "%llx", &addr) != 1) {
                printf("ERR rpage args\n"); fflush(stdout); continue;
            }
            std::string hex;
            ServePage(addr, &hex);
            printf("HEX %zu %s\n", hex.size() / 2, hex.c_str());
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "prefetch ", 9)) {
            unsigned long long addr = 0;
            if (sscanf(line + 9, "%llx", &addr) != 1) {
                printf("ERR prefetch args\n"); fflush(stdout); continue;
            }
            std::string hex;
            ServePage(addr, &hex);
            printf("OK prefetch %llx %zu\n", addr, g_cache.len);
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "read ", 5)) {
            unsigned long long addr = 0;
            int len = 0;
            if (sscanf(line + 5, "%llx %d", &addr, &len) < 2) {
                printf("ERR read args\n"); fflush(stdout); continue;
            }
            std::string hex = HexDump(addr, len);
            printf("HEX %zu %s\n", hex.size() / 2, hex.c_str());
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "prune ", 6)) {
            int lv = atoi(line + 6);
            if (lv >= 0 && lv <= 2) g_prune = lv;
            printf("OK prune %d\n", g_prune);
            fflush(stdout);
            continue;
        }
        if (!strcmp(line, "cancel")) {
            g_cancel.store(true);
            printf("OK cancel\n"); fflush(stdout);
            continue;
        }
        if (!strcmp(line, "modules")) {
            std::vector<Region> maps;
            ReadMaps(maps);
            // 同一个 so 在 maps 里有多段，按路径去重、取最小 start 作为基址
            std::vector<std::pair<uint64_t, std::string>> mods;
            for (const auto& r : maps) {
                if (r.path.empty() || r.path[0] != '/') continue;
                bool found = false;
                for (auto& m : mods) {
                    if (m.second == r.path) {
                        if (r.start < m.first) m.first = r.start;
                        found = true;
                        break;
                    }
                }
                if (!found) mods.emplace_back(r.start, r.path);
            }
            std::sort(mods.begin(), mods.end(),
                      [](const auto& a, const auto& b) { return a.first < b.first; });
            for (const auto& m : mods)
                printf("MOD 0x%llx %s\n", (unsigned long long)m.first, m.second.c_str());
            printf("OK %zu\n", mods.size());
            fflush(stdout);
            continue;
        }
        if (!strcmp(line, "agents")) {
            std::string r = ListAgents();
            fputs(r.c_str(), stdout);
            fflush(stdout);
            continue;
        }
        if (!strncmp(line, "killpid ", 8)) {
            int pid = atoi(line + 8);
            if (pid <= 0) { printf("ERR pid\n"); fflush(stdout); continue; }
            if (::kill((pid_t)pid, SIGKILL) == 0) printf("OK killed\n");
            else printf("ERR %s\n", strerror(errno));
            fflush(stdout);
            continue;
        }
        if (!strcmp(line, "reset")) {
            std::lock_guard<std::mutex> lk(g_mu);
            g_hits.clear();
            g_status = "空闲";
            printf("OK reset\n"); fflush(stdout);
            continue;
        }
        if (!strcmp(line, "maps")) {
            std::vector<Region> maps;
            ReadMaps(maps);
            for (const auto& r : maps) {
                printf("MAP %llx-%llx %s %s\n", (unsigned long long)r.start,
                       (unsigned long long)r.end, r.perms.c_str(),
                       r.path.empty() ? "-" : r.path.c_str());
            }
            printf("OK %zu\n", maps.size());
            fflush(stdout);
            continue;
        }
        if (!strcmp(line, "ping")) { printf("OK pong\n"); fflush(stdout); continue; }
        printf("ERR unknown\n");
        fflush(stdout);
    }
    free(line);
    if (g_memFd >= 0) close(g_memFd);
    return 0;
}
