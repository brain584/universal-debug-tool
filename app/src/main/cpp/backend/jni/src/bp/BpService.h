#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

// 断点命中网格中显示的一个寄存器。
struct BpHitReg {
    std::string name;
    uint64_t    value = 0;
};

// 从 root 断点服务解析出的一条 "HIT ..." 记录。
struct BpHit {
    uintptr_t addr = 0;
    int       tid  = 0;
    int       counter = 0;              // 收到的匹配HIT输出序号（非全部CPU触发，受过滤/限速/丢样影响）
    int       bp_type = 0;              // 断点类型 x/r/w/rw（按 HW_BREAKPOINT_*）
    int       bp_len  = 0;              // 断点长度（字节）
    uint64_t  pc   = 0;
    uint64_t  sp   = 0;                 // 堆栈起始地址（sp）
    std::vector<uint64_t> stack;        // sp、sp+8、sp+16 ... 处的 8 字节数据
    std::string disasm;   // pc 处的 ARM64 指令（尽力而为）
    std::vector<BpHitReg> regs;
};

// root 硬件断点服务的客户端。
//
// 启动注入器可执行文件（在 `su` 下运行 `injector --bp <pid>`）
// 并通过管道与它通信：
//   - Send() 向子进程 stdin 写入行命令；
//   - 读取线程从子进程 stdout 消费 "OK/ERR/INFO" 响应和 "HIT ..." 事件
//     。
//
// 子进程完全由应用控制（私有管道），
// 因此该通道无需 socket 或密钥交换。
class BpService {
public:
    BpService() = default;
    ~BpService();

    void Start(int targetPid);
    void Stop();

    bool IsRunning() const;
    int  TargetPid() const;
    /** 上一次绑定的目标 pid：Stop() 之后仍保留，供命中记录回显模块名用
     *  （否则服务一停 region/module 就查不到，卡片上模块名会消失）。 */
    int  LastTargetPid() const;

    void Send(const std::string& line);   // 即发即忘的命令
    void ReportError(const std::string& s);

    std::string Status() const;           // 供 UI 显示的服务状态
    std::string LastLine() const;         // 最近一条 OK/ERR/INFO 响应
    std::vector<BpHit> Hits() const;      // 最近的命中记录（旧的在前面）
    // 每个断点的累计命中数："addr|type|len|count"（type: 1=r 2=w 3=rw 4=x）
    // 悬浮窗的断点小按钮靠它实时刷新，不再依赖"断点页是否打开"。
    std::string CountsText() const;
    void ClearHits();
    /** 清除某个地址的累计命中数与环形记录（bp_clear 必须一起清，否则
     *  界面上看还在"继续记录"，bp_hits 也会混进清除前的旧记录）。 */
    void ForgetAddr(uintptr_t addr);

    // 64 snapshots per breakpoint, at most 16 breakpoint rings. Non-destructive reads.
    std::string ConfigureCapture(uintptr_t addr, const std::string& reg, int64_t offset, int size,
                                 const std::string& condition = "");
    // Token-correlated replies: no optimistic success based on LastLine().
    std::string ConfigureCondition(uintptr_t addr, const std::string& condition);
    std::string QueryConfig(uintptr_t addr);
    std::string SetChecked(uintptr_t addr, const std::string& type, int len);
    std::string CaptureLogs(int targetPid = 0, int max = 200, int skip = 0) const;
    void ClearCaptureLogs(int targetPid = 0);

private:
    std::string ConfigRequest(const std::string& verb, uintptr_t addr, const std::string& args);
    bool Spawn(int pid);
    void ReadLoop();
    void SetStatus(const std::string& s);
    void SetLastLine(const std::string& s);

    struct CaptureRing {
        int pid = 0;
        uint64_t overwritten = 0;
        std::deque<std::string> lines;
    };
    std::map<uintptr_t, CaptureRing> m_captureRings;
    std::mutex m_captureCommandMu;
    std::mutex m_captureReplyMu;
    std::condition_variable m_captureReplyCv;
    size_t m_captureBytes = 0;
    uint64_t m_captureEvictedRecords = 0;
    uint64_t m_perfLost = 0;
    uint64_t m_captureRateDropped = 0;
    uint64_t m_captureToken = 0;
    std::string m_captureReply;
    uint64_t m_captureReplyToken = 0;

    std::thread       m_thread;
    std::atomic<bool> m_running{false};
    std::atomic<int>  m_pid{0};
    std::atomic<int>  m_lastPid{0};

    int m_child = -1;
    int m_read_fd = -1;
    int m_write_fd = -1;

    mutable std::mutex m_mu;
    std::string m_status;
    std::string m_last_line;
    // 每个断点各自一条小环形（40 条）：超高频断点不会再把它自己的记录塞满整个缓冲区，
    // 别的断点也能各留几条（用户实测：get_position 一开，其它断点全被挤没）。
    std::map<std::tuple<uintptr_t, int, int>, std::deque<BpHit>> m_hitRings;
    // (addr, type, len) -> 命中次数：只有完全相同的断点才累计。
    std::map<std::tuple<uintptr_t, int, int>, int> m_counts;
};

// imgui UI（main_ui.cpp）使用的全局单例，
// 与渲染器一起停止（native-lib.cpp 可在销毁时调用 Stop）。
extern BpService g_bp;
