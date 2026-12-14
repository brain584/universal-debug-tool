// Lua 脚本文件读写：App 进程侧实现（本地 Lua 直接调用，agent Lua 经 socket 桥接）。
//
// 为什么不在目标进程里直接读写：
//   · agent 跑在被注入进程的 uid 里，只能访问该 App 自己的目录；
//     /sdcard、别的应用数据、/data/local/tmp 基本都写不了（"抓到东西也拿不出来"）。
//   · App 进程有存储权限，并且能通过 su 拿到 root：先直连，失败再走 root，
//     覆盖"注入后把数据落到 /sdcard/Download"这种最常见的用法。
//
// 单次上限 512 KiB（agent socket 单包上限 1 MiB，base64 后约 700 KiB）。
// 需要更大文件时用 offset 分段读 / append 追加写。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace ScriptIo {

constexpr size_t kMaxTransfer = 512 * 1024;   // 单次读/写上限（原始字节）
constexpr size_t kDefaultRead = 512 * 1024;

/** 读文件。成功返回 true；truncated 表示文件比本次读到的更长。 */
bool ReadFile(const std::string& path, uint64_t offset, size_t size,
              std::string& out, bool& truncated, std::string& err);

/** 写/追加文件。成功返回 true，written 为写入字节数。 */
bool WriteFile(const std::string& path, const std::string& data, bool append,
               size_t& written, std::string& err);

bool Exists(const std::string& path);

/** base64（agent 侧解析用；给 Kotlin 的 JNI 回复也用它） */
std::string Base64Encode(const std::string& raw);
bool Base64Decode(const std::string& text, std::string& out);

/** JSON 字符串转义（不含首尾引号）。 */
std::string JsonEscape(const std::string& text);

/** JNI 实现用的组合入口：返回 JSON。 */
std::string ReadFileReplyJson(const std::string& path, uint64_t offset, size_t size);
std::string WriteFileReply(const std::string& path, const std::string& data, bool append);

}  // namespace ScriptIo
