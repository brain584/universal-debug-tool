#pragma once

#include <sys/types.h>

// 内存引擎服务（GG 同款架构）：以 root 运行，**不注入目标进程**，
// 用 process_vm_readv 直接批量读目标内存，自己完成扫描与命中存储。
//
// 由 App 通过 su 启动：
//     injector --engine <pid>
//
// 与 App 之间是 stdin/stdout 的行协议：
//   stdin:
//     search <type> <mode> <v1> <v2> <mask>   首次搜索（mode: 0 精确 / 1 范围）
//     refine <type> <mode> <v1> <v2>          在现有命中里改善
//     count                                   -> COUNT <n>
//     status                                  -> STATUS <running> <count> <text>
//     page <offset> <count>                   -> HIT <addr> <value> ... + OK <n>
//     read <addr> <len>                       -> HEX <hex>（len 上限 0x40000）
//     reset                                   -> OK
//     maps                                    -> MAP <start>-<end> <perms> <path> + OK
//     quit
//   stdout: 上面的 OK / ERR / COUNT / STATUS / HIT / HEX / MAP
//
// 为什么这么设计：GG 的快来自「root 守护进程 + process_vm_readv 批量读 +
// pagemap 剪枝」，目标进程里什么都没有。本服务完全对齐这套结构。
int RunMemEngine(pid_t targetPid);
