#include "Utils.h"
#include <fstream>
#include <cstdarg>
#include <cstring>
#include <dirent.h>
#include <unistd.h>
#include <random>
 
#include <link.h>
#include <dlfcn.h>

namespace Utils {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return {};
    
    auto size = file.tellg();
    file.seekg(0);
    
    std::vector<uint8_t> data(size);
    file.read(reinterpret_cast<char*>(data.data()), size);
    return data;
}

bool writeFile(const std::string& path, const void* data, size_t size) {
    std::ofstream file(path, std::ios::binary);
    if (!file) return false;
    file.write(static_cast<const char*>(data), size);
    return file.good();
}

// 读 /proc/<pid>/stat 里的 ppid 与 starttime（字段 4 和 22）。
// comm 里可能有空格和括号，所以从**最后一个 ')'** 之后开始数 token：
//   token0=state(3) token1=ppid(4) ... token19=starttime(22)
static bool ReadStatFields(pid_t pid, int* ppid, unsigned long long* starttime) {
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
    // 跳过 ") "，然后逐个 token
    char state = 0;
    int field = 0;
    long long vals[24] = {0};
    const char* p = rp + 1;
    while (*p && field < 23) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (field == 0) { state = *p++; field = 1; continue; }
        vals[field++] = strtoll(p, (char**)&p, 10);
    }
    if (field < 20) return false;
    if (ppid) *ppid = (int)vals[1];
    if (starttime) *starttime = (unsigned long long)vals[19];
    return true;
}

// 判断某个 pid 是不是 zygote。
// 注意：某些内核/KernelSU 环境下读别的进程 /proc/<pid>/comm 会失败，
// 所以 comm 读不到时退回读它的 cmdline（zygote64 / zygote / app_process64 ...）。
static std::string ReadProcCommOrCmdline(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE* f = fopen(path, "re");
    if (f) {
        char comm[96] = {0};
        if (fgets(comm, sizeof(comm) - 1, f)) {
            fclose(f);
            std::string s(comm);
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
            if (!s.empty()) return s;
        } else {
            fclose(f);
        }
    }
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    f = fopen(path, "re");
    if (!f) return "";
    char buf[256] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return "";
    std::string s(buf);
    size_t slash = s.find_last_of('/');
    if (slash != std::string::npos) s = s.substr(slash + 1);
    return s;
}

static std::string ReadProcFileFirstToken(pid_t pid, const char* leaf) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/%s", pid, leaf);
    FILE* f = fopen(path, "re");
    if (!f) return "";
    char buf[256] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return "";
    return std::string(buf);
}

// 判断父进程是不是 zygote。
// 注意：不同 ROM 上 zygote 的 comm 可能是 "zygote64"、"zygote"，甚至就是 "main"
//（实测 MIUI/HyperOS 就是 "main"），所以必须同时看 cmdline：
//     /system/bin/app_process64 ... zygote
static bool IsZygote(pid_t pid) {
    std::string comm = ReadProcFileFirstToken(pid, "comm");
    std::string cmd  = ReadProcFileFirstToken(pid, "cmdline");
    auto hit = [](const std::string& s) {
        return s.find("zygote") != std::string::npos ||
               s.find("app_process") != std::string::npos;
    };
    return hit(comm) || hit(cmd);
}

// 选"主进程"，而不是同名的看门狗子进程 / usap 池进程。
// 规则（按可靠性）：
//   1) cmdline 精确匹配包名；
//   2) 优先 ppid 是 zygote 的那个（主进程的父进程必然是 zygote）；
//   3) 否则取 starttime 最小的（主进程先于看门狗存在）；
//   4) 排除 comm == usap64 的池进程。
pid_t getProcessPid(const std::string& processName) {
    DIR* dir = opendir("/proc");
    if (!dir) return -1;

    struct Cand { pid_t pid; int ppid; bool zygoteParent; unsigned long long start; };
    std::vector<Cand> cands;

    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        char* end = nullptr;
        long pid = strtol(entry->d_name, &end, 10);
        if (!end || *end != '\0' || pid <= 0) continue;

        char cmdlinePath[64];
        snprintf(cmdlinePath, sizeof(cmdlinePath), "/proc/%ld/cmdline", pid);
        FILE* cf = fopen(cmdlinePath, "re");
        if (!cf) continue;
        char name[512] = {0};
        size_t rn = fread(name, 1, sizeof(name) - 1, cf);
        fclose(cf);
        if (rn == 0) continue;
        if (processName != name) continue;          // 第一段就是包名才要

        char commPath[64];
        snprintf(commPath, sizeof(commPath), "/proc/%ld/comm", pid);
        FILE* mf = fopen(commPath, "re");
        if (mf) {
            char comm[64] = {0};
            if (fgets(comm, sizeof(comm) - 1, mf)) {
                if (strncmp(comm, "usap64", 6) == 0) { fclose(mf); continue; }
            }
            fclose(mf);
        }

        int ppid = 0;
        unsigned long long start = 0;
        if (!ReadStatFields((pid_t)pid, &ppid, &start)) continue;
        cands.push_back({(pid_t)pid, ppid, ppid > 0 && IsZygote(ppid), start});
    }
    closedir(dir);

    // ── 问诊日志：把候选和最终选择写到磁盘（App 侧可直接读）──
    {
        FILE* lf = fopen("/storage/emulated/0/rbwork/atrace_pid.log", "ae");
        if (lf) {
            fprintf(lf, "[resolve] pkg=%s n=%zu\n", processName.c_str(), cands.size());
            for (auto& c : cands)
                fprintf(lf, "  pid=%d ppid=%d comm=%s cmd=%s zygote=%d start=%llu\n",
                        (int)c.pid, c.ppid,
                        ReadProcFileFirstToken(c.ppid, "comm").c_str(),
                        ReadProcFileFirstToken(c.ppid, "cmdline").c_str(),
                        (int)c.zygoteParent, c.start);
            fclose(lf);
        }
    }
    if (cands.empty()) return -1;

    // 1) ppid 是 zygote 的优先；同组里取 starttime 最小
    int best = -1;
    unsigned long long bestStart = ~0ULL;
    for (auto& c : cands) {
        if (!c.zygoteParent) continue;
        if (c.start < bestStart) { bestStart = c.start; best = c.pid; }
    }
    if (best <= 0) {
        // 2) 没有 zygote 父亲（比如 double-fork 到 init）→ 直接取 starttime 最小
        for (auto& c : cands) {
            if (c.start < bestStart) { bestStart = c.start; best = c.pid; }
        }
    }
    {
        FILE* lf = fopen("/storage/emulated/0/rbwork/atrace_pid.log", "ae");
        if (lf) { fprintf(lf, "  => chosen pid=%d\n", best); fclose(lf); }
    }
    return best;
}

std::vector<MapEntry> parseMaps(pid_t pid) {
    std::vector<MapEntry> maps;
    std::string path = format("/proc/%d/maps", pid);
    std::ifstream file(path);
    
    std::string line;
    while (std::getline(file, line)) {
        MapEntry entry{};
        char perms[5] = {0};
        char pathBuf[512] = {0};
        
        int n = sscanf(line.c_str(), "%lx-%lx %4s %lx %*s %*s %511[^\n]",
                       &entry.start, &entry.end, perms, &entry.offset, pathBuf);
        
        if (n >= 4) {
            entry.prot = 0;
            if (perms[0] == 'r') entry.prot |= 0x1;
            if (perms[1] == 'w') entry.prot |= 0x2;
            if (perms[2] == 'x') entry.prot |= 0x4;
            entry.path = pathBuf;
            
            // 去除路径前的空格
            size_t start = entry.path.find_first_not_of(' ');
            if (start != std::string::npos) {
                entry.path = entry.path.substr(start);
            }
            
            maps.push_back(entry);
        }
    }
    
    return maps;
}

MapEntry findMapByName(pid_t pid, const std::string& name) {
    // 尝试多次读取 maps，以防 dlopen 后映射尚未立即出现在 /proc/[pid]/maps
    const int maxAttempts = 25;
    const useconds_t sleepUs = 10000; // 10ms
    // 提取 basename 以便匹配路径中可能只包含文件名的情况
    std::string baseName;
    size_t pos = name.find_last_of('/');
    if (pos != std::string::npos && pos + 1 < name.size()) {
        baseName = name.substr(pos + 1);
    }

    for (int attempt = 0; attempt < maxAttempts; ++attempt) {
        auto maps = parseMaps(pid);

        // 优先查找 offset=0 的段（ELF header 所在位置）
        for (const auto& map : maps) {
            if ((map.path.find(name) != std::string::npos || (!baseName.empty() && map.path.find(baseName) != std::string::npos))
                 && map.offset == 0) {
                return map;
            }
        }

        // 如果没有 offset=0 的段，返回第一个可读段
        for (const auto& map : maps) {
            if ((map.path.find(name) != std::string::npos || (!baseName.empty() && map.path.find(baseName) != std::string::npos))
                 && map.isReadable()) {
                return map;
            }
        }

        // 最后返回第一个匹配的
        for (const auto& map : maps) {
            if (map.path.find(name) != std::string::npos || (!baseName.empty() && map.path.find(baseName) != std::string::npos)) {
                return map;
            }
        }

        // 等待短暂时间再重试
        usleep(sleepUs);
    }

    return {};
}

// 使用 dl_iterate_phdr 解析当前进程已加载的 so 映射（仅限当前进程）
static int dl_phdr_callback(struct dl_phdr_info* info, size_t size, void* data) {
    (void)size;
    if (!info || !data) return 0;
    auto maps = static_cast<std::vector<MapEntry>*>(data);

    std::string path = info->dlpi_name ? info->dlpi_name : "";
    // if (path.empty()) {
    //     // 对于主程序，dlpi_name 可能为空，尝试使用 /proc/self/exe
    //     char exePath[512] = {0};
    //     ssize_t len = readlink("/proc/self/exe", exePath, sizeof(exePath) - 1);
    //     if (len > 0) {
    //         exePath[len] = '\0';
    //         path = exePath;
    //     }
    // }

    for (int i = 0; i < static_cast<int>(info->dlpi_phnum); ++i) {
        const Elf_Phdr& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;

        MapEntry entry{};
        entry.start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
        entry.end = entry.start + ph.p_memsz;
        entry.offset = static_cast<size_t>(ph.p_offset);
        entry.prot = 0;
        if (ph.p_flags & PF_R) entry.prot |= 0x1;
        if (ph.p_flags & PF_W) entry.prot |= 0x2;
        if (ph.p_flags & PF_X) entry.prot |= 0x4;
        entry.path = path;

        maps->push_back(entry);
    }

    return 0;
}

std::vector<MapEntry> parseMapsWithDl() {
    std::vector<MapEntry> maps;
    dl_iterate_phdr(dl_phdr_callback, &maps);
    return maps;
}

std::string format(const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    return buf;
}

std::string getErrorString(int err) {
    return strerror(err);
}

bool fileExists(const std::string& path) {
    return access(path.c_str(), F_OK) == 0;
}

std::string randomString(size_t length) {
    static const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, sizeof(charset) - 2);
    
    std::string result;
    result.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        result += charset[dis(gen)];
    }
    return result;
}

} // namespace Utils
