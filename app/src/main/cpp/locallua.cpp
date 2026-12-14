#include <jni.h>
#include <algorithm>
#include <chrono>
#include <deque>
#include <mutex>
#include <thread>
#include <ctime>
#include <string>
#include <vector>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <string_view>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "luajit.h"
}

#include "LuaApiCatalog.h"
#ifndef ATRACE_LUA_HOST_TEST
#include "backend/jni/src/bp/BpService.h"
// Lua 文件读写（App 侧实现，直连 + root 回退）。
#include "script_io.h"
// 实现在 overlay_bridge.cpp：调用 UiBridge 的 String->String 静态方法。
extern std::string CallUiBridgeString(const char* method, const std::string& arg);
#endif

namespace {

struct LogPool {
    std::mutex mutex;
    std::deque<std::string> lines;
    int sequence = 0;
};

using Clock = std::chrono::steady_clock;
struct McpLuaLimits {
    lua_Alloc allocator = nullptr;
    void* allocatorContext = nullptr;
    size_t bytes = 0;
    int instructionTicks = 0;
    bool expired = false;
    Clock::duration uiRemaining = std::chrono::seconds(45);
    Clock::time_point deadline = Clock::time_point::max();
    LogPool logs;
};

LogPool g_localLogs;
std::mutex g_mcpRunMutex;
thread_local McpLuaLimits* g_mcpLimits = nullptr;
thread_local std::string g_out;
thread_local bool g_outputTruncated = false;
constexpr size_t kMaxOutput = 512 * 1024;

LogPool& CurrentLogs() {
    return g_mcpLimits ? g_mcpLimits->logs : g_localLogs;
}

// ── 本地绘制批量提交 ──────────────────────────────────────────────
// 与 agent 侧一致：一帧内的 draw* 先攒成 JSON，msleep / 等菜单 / 脚本结束 /
// drawFlush 时一次 JNI 提交。避免每条图元一次 JNI + 一次 JSON 解析
// （本地数据驱动绘制时这是主要开销之一）。
struct LocalDrawBatch {
    std::string items;
    size_t bytes = 0;
    int count = 0;
};
thread_local LocalDrawBatch g_localDraw;

void ResetLocalDraw() {
    g_localDraw.items.clear();
    g_localDraw.bytes = 0;
    g_localDraw.count = 0;
}

std::string FlushLocalDraw() {
#ifdef ATRACE_LUA_HOST_TEST
    ResetLocalDraw();
    return "OK";
#else
    if (g_localDraw.count == 0) return "OK";
    std::string json = "[";
    json += g_localDraw.items;
    json += "]";
    ResetLocalDraw();
    return CallUiBridgeString("onScriptDrawBatch", json);
#endif
}

std::string QueueDrawCommand(const std::string& item) {
    if (g_localDraw.count > 0) g_localDraw.items += ',';
    g_localDraw.items += item;
    g_localDraw.bytes += item.size();
    ++g_localDraw.count;
    if (g_localDraw.count >= 96 || g_localDraw.bytes >= 32 * 1024) {
        return FlushLocalDraw();
    }
    return "OK";
}

void* McpAllocate(void* context, void* ptr, size_t before, size_t after) {
    auto& limits = *static_cast<McpLuaLimits*>(context);
    if (!ptr) before = 0;
    constexpr size_t kMaxMemory = 16 * 1024 * 1024;
    if (after > before && (limits.bytes >= kMaxMemory ||
                          after - before > kMaxMemory - limits.bytes)) {
        return nullptr;
    }
    void* result = limits.allocator(limits.allocatorContext, ptr, before, after);
    if (result || !after) limits.bytes = limits.bytes - before + after;
    return result;
}

int CheckMcpBudget(lua_State* L) {
    auto& limits = *g_mcpLimits;
    if (limits.expired || Clock::now() >= limits.deadline) {
        limits.expired = true;
        return luaL_error(L, "MCP 本地 Lua 执行超限");
    }
    return 0;
}

void McpInstructionHook(lua_State* L, lua_Debug*) {
    if (++g_mcpLimits->instructionTicks >= 2000) g_mcpLimits->expired = true;
    CheckMcpBudget(L);
}

std::string NowStr() {
    time_t t = time(nullptr);
    struct tm tmv;
    localtime_r(&t, &tmv);
    char b[16];
    snprintf(b, sizeof(b), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return b;
}

void Out(const std::string& s) {
    if (g_outputTruncated) return;
    if (s.size() >= kMaxOutput - g_out.size()) {
        g_out += "\n…（本次输出过长，后续输出已截断）\n";
        g_outputTruncated = true;
        return;
    }
    g_out += s;
    g_out += '\n';
}

// 用标准 tostring 转换（支持 LuaJIT cdata），转换失败时保留错误文本。
char kToString;
std::string ToStr(lua_State* L, int index) {
    if (index < 0) index += lua_gettop(L) + 1;
    lua_pushlightuserdata(L, &kToString);
    lua_rawget(L, LUA_REGISTRYINDEX);
    lua_pushvalue(L, index);
    const int status = lua_pcall(L, 1, 1, 0);
    size_t length = 0;
    const char* text = lua_tolstring(L, -1, &length);
    std::string result = text ? std::string(text, length) : "无法转换为文本";
    lua_pop(L, 1);
    return status == 0 ? result : "转换输出失败：" + result;
}

std::string JoinArgs(lua_State* L) {
    const int n = lua_gettop(L);
    std::string s;
    for (int i = 1; i <= n; ++i) {
        if (i > 1) s += '\t';
        s += ToStr(L, i);
        if (s.size() >= kMaxOutput) break;
    }
    return s;
}

int l_print(lua_State* L) {
    Out(JoinArgs(L));
    return 0;
}

int l_log(lua_State* L) {
    auto& pool = CurrentLogs();
    if (lua_gettop(L) >= 1 && lua_isnil(L, 1)) {
        const auto wanted = luaL_optinteger(L, 2, 0);
        std::string line;
        {
            std::lock_guard<std::mutex> lock(pool.mutex);
            const int first = pool.sequence - static_cast<int>(pool.lines.size()) + 1;
            if (!pool.lines.empty() && wanted >= first && wanted <= pool.sequence) {
                line = pool.lines[static_cast<size_t>(wanted - first)];
            }
        }
        if (line.empty()) {
            Out("[log] 没有第" + std::to_string(wanted) + "条日志");
            lua_pushnil(L);
        } else {
            Out(line);
            lua_pushlstring(L, line.data(), line.size());
        }
        return 1;
    }
    std::string line = "[" + NowStr() + "]" + JoinArgs(L);
    if (g_mcpLimits && line.size() > 4096) line = line.substr(0, 4096) + "…";
    {
        std::lock_guard<std::mutex> lock(pool.mutex);
        line += " 第" + std::to_string(++pool.sequence) + "条日志";
        pool.lines.push_back(line);
        if (pool.lines.size() > (g_mcpLimits ? 100u : 3000u)) pool.lines.pop_front();
    }
    Out(line);
    lua_pushlstring(L, line.data(), line.size());
    return 1;
}

#ifndef ATRACE_LUA_HOST_TEST
std::string LocalCaptureLogs(bool clear) {
    if (clear) { g_bp.ClearCaptureLogs(); return ""; }
    return g_bp.CaptureLogs();
}
#else
std::string LocalCaptureLogs(bool) { return ""; }
#endif

int l_logAll(lua_State* L) {
    auto& pool = CurrentLogs();
    std::string all;
    {
        std::lock_guard<std::mutex> lock(pool.mutex);
        for (const auto& line : pool.lines) {
            if (!all.empty()) all += '\n';
            all += line;
        }
    }
    const auto captures = LocalCaptureLogs(false);
    if (!captures.empty()) {
        for (size_t start = 0; start < captures.size();) {
            const auto end = captures.find('\n', start);
            Out(captures.substr(start, end - start));
            if (end == std::string::npos) break;
            start = end + 1;
        }
    }
    if (!all.empty()) Out(all);
    if (!captures.empty()) {
        if (!all.empty()) all.push_back('\n');
        all += captures;
    }
    lua_pushlstring(L, all.data(), all.size());
    return 1;
}

size_t ClearLogs(LogPool& pool) {
    std::lock_guard<std::mutex> lock(pool.mutex);
    const size_t count = pool.lines.size();
    pool.lines.clear();
    pool.sequence = 0;
    return count;
}

int l_clear(lua_State* L) {
    LocalCaptureLogs(true);
    lua_pushinteger(L, static_cast<lua_Integer>(ClearLogs(CurrentLogs())));
    return 1;
}

int l_api(lua_State* L) { return LuaApiCatalog::Api(L, false, Out, g_mcpLimits != nullptr); }
int l_help(lua_State* L) { return LuaApiCatalog::Help(L, false, Out, g_mcpLimits != nullptr); }

int l_capabilities(lua_State* L) {
    lua_newtable(L);
    LuaApiCatalog::SetText(L, "mode", "local");
    LuaApiCatalog::SetText(L, "arch", "arm64-v8a");
    LuaApiCatalog::SetFlag(L, "injected", false);
    LuaApiCatalog::SetFlag(L, "restricted", g_mcpLimits != nullptr);
    const auto& docs = LuaApiCatalog::ApiDocs();
    lua_pushinteger(L, static_cast<lua_Integer>(docs.size()));
    lua_setfield(L, -2, "api_count");
    const auto available = std::count_if(docs.begin(), docs.end(), [](const auto& doc) {
        return LuaApiCatalog::Available(doc.name, false, g_mcpLimits != nullptr);
    });
    lua_pushinteger(L, static_cast<lua_Integer>(available));
    lua_setfield(L, -2, "available_api_count");
    LuaApiCatalog::PushNotes(L, false, g_mcpLimits != nullptr);
    lua_setfield(L, -2, "limitations");
    return 1;
}

int l_msleep(lua_State* L) {
    // 帧循环写 drawClear()+draw*+msleep(16)：睡之前把这一帧一次性提交。
    FlushLocalDraw();
    const auto ms = std::clamp<lua_Integer>(luaL_checkinteger(L, 1), 0, 60000);
    const auto duration = std::chrono::milliseconds(ms);
    if (g_mcpLimits) {
        if (duration >= g_mcpLimits->deadline - Clock::now()) {
            g_mcpLimits->expired = true;
            return CheckMcpBudget(L);
        }
    }
    std::this_thread::sleep_for(duration);
    if (g_mcpLimits) return CheckMcpBudget(L);
    return 0;
}

int l_missing(lua_State* L) {
    return luaL_error(L, "[本地模式] %s 需要先注入目标进程并连接 SO 通道",
                      lua_tostring(L, lua_upvalueindex(1)));
}

enum class UiKind { Menu, MultiMenu, Prompt };
using UiReply = std::vector<std::string>;
using UiRequest = UiReply (*)(void*, UiKind, const std::string&, int,
                              const std::vector<std::string>&, int, bool);
struct LocalUiHost {
    UiRequest request;
    void* context;
};
thread_local const LocalUiHost* g_uiHost = nullptr;

std::string UiText(lua_State* L, int table, int index, const char* fallback = "") {
    if (!lua_istable(L, table)) return fallback;
    lua_rawgeti(L, table, index);
    size_t size = 0;
    const char* text = lua_tolstring(L, -1, &size);
    std::string result = text ? std::string(text, std::min<size_t>(size, 4096)) : fallback;
    lua_pop(L, 1);
    return result;
}

int l_ui(lua_State* L) {
    const auto kind = static_cast<UiKind>(lua_tointeger(L, lua_upvalueindex(1)));
    luaL_checktype(L, 1, LUA_TTABLE);
    const size_t count = lua_objlen(L, 1);
    if (!count || count > (kind == UiKind::Prompt ? 24u : 100u)) {
        return luaL_argerror(L, 1, "选项或字段数量超出范围");
    }
    const int titleIndex = kind == UiKind::Menu ? 3 : 2;
    size_t titleSize = 0;
    const char* title = kind == UiKind::Prompt ? nullptr : lua_tolstring(L, titleIndex, &titleSize);
    const auto requested = kind == UiKind::Menu ? lua_tointeger(L, 2) : 0;
    const int selected = requested > 0 && static_cast<size_t>(requested) <= count
        ? static_cast<int>(requested) : 0;
    const bool fromMcp = g_mcpLimits != nullptr;
    if (fromMcp) CheckMcpBudget(L);
    int timeout = 45000;
    if (fromMcp) {
        timeout = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(g_mcpLimits->uiRemaining).count());
        if (timeout <= 0) return luaL_error(L, "MCP 本地 Lua 交互等待超限");
    }
    if (!g_uiHost) {
        Out("悬浮窗不可用，请开启 ATrace 悬浮窗并授予权限");
        lua_pushnil(L);
        return 1;
    }
    bool stopped = false;
    {
        std::vector<std::string> items;
        for (int i = 1; i <= static_cast<int>(count); ++i) {
            items.push_back(UiText(L, 1, i));
            if (kind == UiKind::Prompt) {
                items.push_back(UiText(L, 2, i));
                items.push_back(UiText(L, 3, i, "text"));
            }
        }
        const auto start = Clock::now();
        FlushLocalDraw();   // 等用户选择前，先把这一帧画出来
        const auto reply = g_uiHost->request(g_uiHost->context, kind,
            title ? std::string(title, std::min<size_t>(titleSize, 4096)) : std::string(),
            selected, items, timeout, fromMcp);
        if (fromMcp) {
            const auto elapsed = Clock::now() - start;
            g_mcpLimits->uiRemaining -= elapsed;
            g_mcpLimits->deadline += elapsed;
        }
        if (reply.empty() || reply[0] != "ok") {
            stopped = !reply.empty() && reply[0] == "stopped";
            if (reply.empty() || reply[0] == "unavailable") Out("悬浮窗不可用，请开启 ATrace 悬浮窗并授予权限");
            lua_pushnil(L);
        } else if (kind == UiKind::Menu) {
            const int choice = reply.size() > 1 ? std::atoi(reply[1].c_str()) : 0;
            if (choice > 0 && static_cast<size_t>(choice) <= count) lua_pushinteger(L, choice);
            else lua_pushnil(L);
        } else {
            lua_newtable(L);
            for (size_t i = 1; i < reply.size() && i <= count; ++i) {
                if (kind == UiKind::Prompt) {
                    lua_pushlstring(L, reply[i].data(), reply[i].size());
                    lua_rawseti(L, -2, static_cast<int>(i));
                } else {
                    const int choice = std::atoi(reply[i].c_str());
                    if (choice > 0 && static_cast<size_t>(choice) <= count) {
                        lua_pushboolean(L, true);
                        lua_rawseti(L, -2, choice);
                    }
                }
            }
        }
    }
    if (stopped) return luaL_error(L, "脚本已被用户强制结束");
    return 1;
}

int l_callSync(lua_State* L) {
    const int args = lua_gettop(L);
    if (!lua_isfunction(L, 1)) {
        lua_pushnil(L);
        lua_pushliteral(L, "callSync 第一个参数必须是函数");
        return 2;
    }
    const int status = lua_pcall(L, args - 1, LUA_MULTRET, 0);
    if (g_mcpLimits) CheckMcpBudget(L);
    if (status == 0) return lua_gettop(L);
    if (!lua_isstring(L, -1)) {
        lua_pop(L, 1);
        lua_pushliteral(L, "未知错误");
    } else {
        lua_tostring(L, -1);
    }
    lua_pushnil(L);
    lua_insert(L, -2);
    return 2;
}

int l_kill(lua_State* L) {
    const std::string_view type(luaL_checkstring(L, 1));
    if (type == "script") return luaL_error(L, "脚本已被 kill(\"script\") 结束");
    if (type == "task" || type == "pid") {
        return luaL_error(L, "[本地模式] kill(%s) 需要先注入目标进程并连接 SO 通道", type.data());
    }
    return luaL_argerror(L, 1, "type 只能是 task / script / pid");
}

int l_loadText(lua_State* L) {
    size_t size = 0;
    const char* source = luaL_checklstring(L, 1, &size);
    const char* name = luaL_optstring(L, 2, "=(loadstring)");
    if (luaL_loadbufferx(L, source, size, name, "t") == 0) return 1;
    lua_pushnil(L);
    lua_insert(L, -2);
    return 2;
}

int l_bpCapture(lua_State* L) {
    uint64_t address = 0;
    if (lua_type(L, 1) == LUA_TSTRING) {
        char* end = nullptr;
        const char* value = lua_tostring(L, 1);
        errno = 0; address = strtoull(value, &end, 16);
        luaL_argcheck(L, !errno && end && !*end && value[0] != '-', 1, "invalid address");
    } else address = uint64_t(luaL_checkinteger(L, 1));
    const char* reg = luaL_checkstring(L, 2);
    const auto offset = luaL_checkinteger(L, 3);
    const auto size = luaL_checkinteger(L, 4);
    const char* condition = luaL_optstring(L, 5, "");
    luaL_argcheck(L, size >= 0 && size <= 1024, 4, "size must be 0..1024");
#ifndef ATRACE_LUA_HOST_TEST
    const auto result = g_bp.ConfigureCapture(address, reg, int64_t(offset), int(size), condition);
#else
    (void)address; (void)reg; (void)offset;
    const std::string result = "ERR breakpoint service not running; start it first";
#endif
    lua_pushboolean(L, result.rfind("OK", 0) == 0);
    lua_pushlstring(L, result.data(), result.size());
    return 2;
}

int l_bpLogs(lua_State* L) {
    const int max = int(luaL_optinteger(L, 1, 200));
    const int skip = int(luaL_optinteger(L, 2, 0));
#ifndef ATRACE_LUA_HOST_TEST
    const std::string text = g_bp.CaptureLogs(0, max, skip);
#else
    const std::string text;
#endif
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}

// ── 脚本绘制：本地 Lua 直接调 App 悬浮层（agent 侧走 socket 批量转发）─────

std::string EscapeJson(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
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

bool ParseHexColor(const std::string& text, uint32_t& out) {
    std::string t;
    for (char c : text) {
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') t += c;
    }
    if (!t.empty() && t[0] == '#') t.erase(0, 1);
    if (t.size() == 3) {
        t = std::string(2, t[0]) + std::string(2, t[1]) + std::string(2, t[2]);
    }
    if (t.size() != 6 && t.size() != 8) return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long value = strtoul(t.c_str(), &end, 16);
    if (errno || !end || *end) return false;
    out = t.size() == 6 ? (0xFF000000u | uint32_t(value)) : uint32_t(value);
    return true;
}

// 颜色参数：number(0xAARRGGBB) 或 "#RRGGBB"/"#AARRGGBB"；缺省半透明红。
bool LuaColor(lua_State* L, int index, std::string& out) {
    uint32_t argb = 0xFFFF4444u;
    if (!lua_isnoneornil(L, index)) {
        if (lua_type(L, index) == LUA_TNUMBER) {
            const lua_Number number = lua_tonumber(L, index);
            argb = uint32_t(int64_t(number));
        } else {
            const char* text = lua_tostring(L, index);
            if (!text || !ParseHexColor(text, argb)) return false;
        }
    }
    char buf[16];
    snprintf(buf, sizeof(buf), "#%08x", argb);
    out = buf;
    return true;
}

int PushDrawReply(lua_State* L, const std::string& result) {
    if (result.rfind("OK", 0) == 0) {
        lua_pushboolean(L, 1);
        return 1;
    }
    lua_pushnil(L);
    lua_pushlstring(L, result.data(), result.size());
    return 2;
}

int l_drawText(lua_State* L) {
    const double x = luaL_checknumber(L, 1);
    const double y = luaL_checknumber(L, 2);
    size_t length = 0;
    const char* text = luaL_checklstring(L, 3, &length);
    if (length > 2048) return luaL_error(L, "drawText 文本超过 2048 字节");
    const double size = luaL_optnumber(L, 4, 0);
    std::string color;
    if (!LuaColor(L, 5, color)) return luaL_argerror(L, 5, "颜色需为 0xAARRGGBB 或 \"#AARRGGBB\"");
    char head[256];
    snprintf(head, sizeof(head),
             "{\"op\":\"text\",\"x\":%.2f,\"y\":%.2f,\"size\":%.2f,\"color\":\"%s\",\"text\":\"",
             x, y, size, color.c_str());
    std::string json = head;
    json += EscapeJson(std::string(text, length));
    json += "\"}";
    return PushDrawReply(L, QueueDrawCommand(json));
}

int l_drawLine(lua_State* L) {
    const double x1 = luaL_checknumber(L, 1);
    const double y1 = luaL_checknumber(L, 2);
    const double x2 = luaL_checknumber(L, 3);
    const double y2 = luaL_checknumber(L, 4);
    const double width = luaL_optnumber(L, 5, 0);
    std::string color;
    if (!LuaColor(L, 6, color)) return luaL_argerror(L, 6, "颜色需为 0xAARRGGBB 或 \"#AARRGGBB\"");
    char buf[256];
    snprintf(buf, sizeof(buf),
             "{\"op\":\"line\",\"x1\":%.2f,\"y1\":%.2f,\"x2\":%.2f,\"y2\":%.2f,"
             "\"width\":%.2f,\"color\":\"%s\"}",
             x1, y1, x2, y2, width, color.c_str());
    return PushDrawReply(L, QueueDrawCommand(buf));
}

int l_drawBox(lua_State* L) {
    const double x = luaL_checknumber(L, 1);
    const double y = luaL_checknumber(L, 2);
    const double w = luaL_checknumber(L, 3);
    const double h = luaL_checknumber(L, 4);
    std::string color;
    if (!LuaColor(L, 5, color)) return luaL_argerror(L, 5, "颜色需为 0xAARRGGBB 或 \"#AARRGGBB\"");
    const bool filled = lua_toboolean(L, 6) != 0;
    const double width = luaL_optnumber(L, 7, 0);
    char buf[288];
    snprintf(buf, sizeof(buf),
             "{\"op\":\"box\",\"x\":%.2f,\"y\":%.2f,\"w\":%.2f,\"h\":%.2f,"
             "\"color\":\"%s\",\"filled\":%s,\"width\":%.2f}",
             x, y, w, h, color.c_str(), filled ? "true" : "false", width);
    return PushDrawReply(L, QueueDrawCommand(buf));
}

int l_drawCircle(lua_State* L) {
    const double cx = luaL_checknumber(L, 1);
    const double cy = luaL_checknumber(L, 2);
    const double r = luaL_checknumber(L, 3);
    std::string color;
    if (!LuaColor(L, 4, color)) return luaL_argerror(L, 4, "颜色需为 0xAARRGGBB 或 \"#AARRGGBB\"");
    const bool filled = lua_toboolean(L, 5) != 0;
    const double width = luaL_optnumber(L, 6, 0);
    char buf[288];
    snprintf(buf, sizeof(buf),
             "{\"op\":\"circle\",\"cx\":%.2f,\"cy\":%.2f,\"r\":%.2f,"
             "\"color\":\"%s\",\"filled\":%s,\"width\":%.2f}",
             cx, cy, r, color.c_str(), filled ? "true" : "false", width);
    return PushDrawReply(L, QueueDrawCommand(buf));
}

int l_drawPoint(lua_State* L) {
    const double x = luaL_checknumber(L, 1);
    const double y = luaL_checknumber(L, 2);
    const double size = luaL_optnumber(L, 3, 0);
    std::string color;
    if (!LuaColor(L, 4, color)) return luaL_argerror(L, 4, "颜色需为 0xAARRGGBB 或 \"#AARRGGBB\"");
    char buf[224];
    snprintf(buf, sizeof(buf),
             "{\"op\":\"point\",\"x\":%.2f,\"y\":%.2f,\"size\":%.2f,\"color\":\"%s\"}",
             x, y, size, color.c_str());
    return PushDrawReply(L, QueueDrawCommand(buf));
}

int l_drawClear(lua_State* L) {
    (void)L;
    // 只入队：和本帧后续图元一起提交（msleep/脚本结束/drawFlush 时 flush）。
    return PushDrawReply(L, QueueDrawCommand("{\"op\":\"clear\"}"));
}

int l_drawFlush(lua_State* L) {
    (void)L;
    return PushDrawReply(L, FlushLocalDraw());
}

int l_drawScreen(lua_State* L) {
#ifndef ATRACE_LUA_HOST_TEST
    FlushLocalDraw();
    const std::string reply = CallUiBridgeString("onScriptDrawInfo", "");
    int width = 0, height = 0;
    double density = 1.0;
    if (sscanf(reply.c_str(), "OK %d %d %lf", &width, &height, &density) == 3) {
        lua_pushinteger(L, width);
        lua_pushinteger(L, height);
        lua_pushnumber(L, density);
        return 3;
    }
    lua_pushnil(L);
    lua_pushlstring(L, reply.data(), reply.size());
    return 2;
#else
    (void)L;
    lua_pushnil(L);
    lua_pushliteral(L, "host test");
    return 2;
#endif
}

// ── 文件读写：本地直接调用 App 侧实现（直连 + root 回退）──────────────
int l_readFile(lua_State* L) {
#ifdef ATRACE_LUA_HOST_TEST
    lua_pushnil(L);
    lua_pushliteral(L, "host test 不支持文件读写");
    return 2;
#else
    if (g_mcpLimits) return luaL_error(L, "MCP 本地模式不允许文件读写（可用 ffi 自行实现，或连上 agent 用）");
    const char* path = luaL_checkstring(L, 1);
    const lua_Integer offset = luaL_optinteger(L, 2, 0);
    const lua_Integer size = luaL_optinteger(L, 3, static_cast<lua_Integer>(ScriptIo::kDefaultRead));
    if (offset < 0) return luaL_argerror(L, 2, "offset 不能为负");
    std::string data, err;
    bool truncated = false;
    if (!ScriptIo::ReadFile(path, static_cast<uint64_t>(offset),
                            static_cast<size_t>(size > 0 ? size : 0),
                            data, truncated, err)) {
        lua_pushnil(L);
        lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    lua_pushlstring(L, data.data(), data.size());
    lua_pushnil(L);
    lua_pushboolean(L, truncated);
    return 3;
#endif
}

int l_writeFile(lua_State* L) {
#ifdef ATRACE_LUA_HOST_TEST
    lua_pushnil(L);
    lua_pushliteral(L, "host test 不支持文件读写");
    return 2;
#else
    if (g_mcpLimits) return luaL_error(L, "MCP 本地模式不允许文件读写（可用 ffi 自行实现，或连上 agent 用）");
    const char* path = luaL_checkstring(L, 1);
    size_t length = 0;
    const char* data = luaL_checklstring(L, 2, &length);
    const bool append = lua_toboolean(L, 3) != 0;
    size_t written = 0;
    std::string err;
    if (!ScriptIo::WriteFile(path, std::string(data, length), append, written, err)) {
        lua_pushnil(L);
        lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    lua_pushboolean(L, 1);
    lua_pushinteger(L, static_cast<lua_Integer>(written));
    return 2;
#endif
}

int l_fileExists(lua_State* L) {
#ifdef ATRACE_LUA_HOST_TEST
    lua_pushboolean(L, 0);
    return 1;
#else
    if (g_mcpLimits) return luaL_error(L, "MCP 本地模式不允许文件读写（可用 ffi 自行实现，或连上 agent 用）");
    const char* path = luaL_checkstring(L, 1);
    lua_pushboolean(L, ScriptIo::Exists(path) ? 1 : 0);
    return 1;
#endif
}

std::string RunLocal(const std::string& src, bool restricted = false,
                     const LocalUiHost* ui = nullptr) {
    std::unique_lock<std::mutex> mcpRunLock(g_mcpRunMutex, std::defer_lock);
    if (restricted && !mcpRunLock.try_lock()) return "ERR: MCP 本地 Lua 正在执行";
    struct LimitsScope {
        McpLuaLimits limits;
        LimitsScope(bool enabled, const LocalUiHost* ui) {
            if (enabled) g_mcpLimits = &limits;
            g_uiHost = ui;
        }
        ~LimitsScope() { g_mcpLimits = nullptr; g_uiHost = nullptr; }
    } scope(restricted, ui);
    ResetLocalDraw();   // 清掉同一线程上一次脚本可能残留的绘制命令
    // The Android GC64 build requires allocations in its supported address range.
    // Start with LuaJIT's allocator and forward its calls when applying the quota.
    lua_State* L = luaL_newstate();
    if (!L) return "ERR: 无法创建 Lua 状态（LuaJIT 原生分配器）";
    struct StateCloser {
        lua_State* state;
        McpLuaLimits& limits;
        void close() {
            if (!state) return;
            if (limits.allocator) {
                // lua_close recognizes the native allocator and releases its arena.
                lua_setallocf(state, limits.allocator, limits.allocatorContext);
            }
            lua_close(state);
            state = nullptr;
        }
        ~StateCloser() { close(); }
    } closer{L, scope.limits};
    luaL_openlibs(L);

    lua_register(L, "print", l_print);
    lua_register(L, "log", l_log);
    lua_register(L, "logAll", l_logAll);
    lua_register(L, "clearLogBuffer", l_clear);

    lua_register(L, "api", l_api);
    lua_register(L, "help", l_help);
    lua_register(L, "capabilities", l_capabilities);
    lua_register(L, "msleep", l_msleep);
    lua_register(L, "callSync", l_callSync);
    lua_register(L, "bpCapture", l_bpCapture);
    lua_register(L, "bpLogs", l_bpLogs);
    // 绘制（App 悬浮层；需要开启悬浮窗）
    lua_register(L, "drawText", l_drawText);
    lua_register(L, "drawLine", l_drawLine);
    lua_register(L, "drawBox", l_drawBox);
    lua_register(L, "drawCircle", l_drawCircle);
    lua_register(L, "drawPoint", l_drawPoint);
    lua_register(L, "drawClear", l_drawClear);
    lua_register(L, "drawFlush", l_drawFlush);
    lua_register(L, "drawScreen", l_drawScreen);
    // 文件读写（App 权限直连，失败自动走 root）
    lua_register(L, "readFile", l_readFile);
    lua_register(L, "writeFile", l_writeFile);
    lua_register(L, "fileExists", l_fileExists);
    lua_register(L, "kill", l_kill);
    constexpr const char* uiNames[] = {"luaMenu", "luaMultiMenu", "prompt"};
    for (int i = 0; i < 3; ++i) {
        lua_pushinteger(L, i);
        lua_pushcclosure(L, l_ui, 1);
        lua_setglobal(L, uiNames[i]);
    }
    lua_pushlightuserdata(L, &kToString);
    lua_getglobal(L, "tostring");
    lua_rawset(L, LUA_REGISTRYINDEX);
    for (const auto& doc : LuaApiCatalog::ApiDocs()) {
        if (!LuaApiCatalog::RequiresInjection(doc.name)) continue;
        lua_pushstring(L, doc.name);
        lua_pushcclosure(L, l_missing, 1);
        lua_setglobal(L, doc.name);
    }

    LuaApiCatalog::RegisterAliases(L);

    g_out.clear();
    g_outputTruncated = false;
    const char* helpers = R"LUA(
        local ffi = require("ffi")
        _G.ffi = ffi
        local render, output = tostring, print
        function u64(v)
            local tv = type(v)
            if tv == "string" then
                local h = v:gsub("^%s*0[xX]", ""):gsub("%s*$", "")
                if #h > 8 then
                    local hi = tonumber(h:sub(1, #h - 8), 16) or 0
                    local lo = tonumber(h:sub(-8), 16) or 0
                    return ffi.cast("uint64_t", hi) * ffi.cast("uint64_t", 0x100000000LL) +
                           ffi.cast("uint64_t", lo)
                end
                return ffi.cast("uint64_t", tonumber(h, 16) or 0)
            end
            return ffi.cast("uint64_t", v)
        end

        function hexOf(x)
            local c = u64(x)
            local hi = tonumber(c / 0x100000000ULL)
            local lo = tonumber(c - ffi.cast("uint64_t", hi) * ffi.cast("uint64_t", 0x100000000LL))
            if hi == 0 then return string.format("0x%x", lo) end
            return string.format("0x%x%08x", hi, lo)
        end

        local uint64, intPtr = u64, ffi.cast
        function untag(x)
            local untagged = uint64(x) % 0x100000000000000ULL
            return hexOf(untagged)
        end

        function ptrOf(x)
            return intPtr("void*", uint64(x))
        end

        function dump(value, maxDepth)
            local depthLimit = math.max(1, math.min(6, maxDepth or 2))
            local lines = 0
            local seen = {}
            local function emit(line)
                if lines >= 400 then return end
                output(line)
                lines = lines + 1
            end
            local function visit(item, depth, prefix)
                if lines >= 400 then return end
                if type(item) ~= "table" or depth >= depthLimit or seen[item] then
                    emit(prefix .. render(item))
                    return
                end
                seen[item] = true
                emit(prefix .. "{")
                local count = 0
                for key, field in pairs(item) do
                    count = count + 1
                    if count > 64 or lines >= 400 then break end
                    visit(field, depth + 1, string.rep("  ", depth + 1) .. render(key) .. " = ")
                end
                emit(string.rep("  ", depth) .. "}")
                seen[item] = nil
            end
            visit(value, 0, "")
            return lines
        end
    )LUA";
    if (luaL_dostring(L, helpers) != 0) {
        const std::string error = ToStr(L, -1);
        return "ERR: 本地 Lua 初始化失败：" + error;
    }

    if (restricted) {
        luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF);
        const char* restrictLibraries = R"LUA(
            local check, pack, unpack = ..., function(...) return { n = select('#', ...), ... } end, unpack
            local function checked(fn)
                return function(...)
                    local result = pack(fn(...))
                    check()
                    return unpack(result, 1, result.n)
                end
            end
            pcall, xpcall = checked(pcall), checked(xpcall)
            coroutine.resume = checked(coroutine.resume)
            local modules = { coroutine = coroutine, string = string, table = table, math = math, bit = bit, ffi = ffi }
            os = { clock = os.clock, date = os.date, difftime = os.difftime, time = os.time }
            modules.os = os
            require = function(name)
                local module = modules[name]
                if module == nil then error('MCP 本地模式无法加载模块 ' .. tostring(name), 2) end
                return module
            end
            -- FFI 在 MCP 本地模式可用（用户选择）；文件 IO、系统命令和动态加载仍关闭。
            -- 注意 ffi.load/ffi.C 本身可以绕过这些限制。
            io, package, debug, jit = nil, nil, nil, nil
            dofile, loadfile, load, loadstring, loadlib, newproxy = nil, nil, nil, nil, nil, nil
        )LUA";
        if (luaL_loadstring(L, restrictLibraries) != 0) {
            return "ERR: MCP 本地 Lua 初始化失败";
        }
        lua_pushcfunction(L, CheckMcpBudget);
        if (lua_pcall(L, 1, 0, 0) != 0) {
            return "ERR: MCP 本地 Lua 初始化失败";
        }
        lua_register(L, "loadstring", l_loadText);
        auto& limits = scope.limits;
        limits.allocator = lua_getallocf(L, &limits.allocatorContext);
        limits.bytes = static_cast<size_t>(lua_gc(L, LUA_GCCOUNT, 0)) * 1024 +
                       static_cast<size_t>(lua_gc(L, LUA_GCCOUNTB, 0));
        lua_setallocf(L, McpAllocate, &limits);
        limits.deadline = Clock::now() + std::chrono::seconds(2);
        lua_sethook(L, McpInstructionHook, LUA_MASKCOUNT, 1000);
    }

    int rc = luaL_loadbufferx(L, src.data(), src.size(), "@local", restricted ? "t" : nullptr);
    if (rc != 0) {
        const char* err = lua_tostring(L, -1);
        g_out = "ERR: " + std::string(err ? err : "编译失败");
        return g_out;
    }
    rc = lua_pcall(L, 0, LUA_MULTRET, 0);
    if (restricted && Clock::now() >= scope.limits.deadline) scope.limits.expired = true;
    // 脚本结束（正常返回/报错/超限）都把本帧绘制一次性提交，避免残留在缓冲区。
    {
        const std::string drawFlush = FlushLocalDraw();
        if (!drawFlush.empty() && drawFlush.rfind("OK", 0) != 0) {
            g_out.insert(0, "ERR: 绘制提交失败: " + drawFlush + "\n");
        }
    }
    if (rc != 0 || scope.limits.expired) {
        // 将错误放在开头，供 MCP 标记 isError，也保留此前输出。
        const char* error = scope.limits.expired ? "MCP 本地 Lua 执行超限" :
            (lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : nullptr);
        const auto detail = restricted ? std::string(error ? error : "运行失败") : ToStr(L, -1);
        g_out.insert(0, "ERR: " + detail.substr(0, 4096) + "\n");
        return g_out;
    }
    // 返回值也打印出来
    const int nret = lua_gettop(L);
    for (int i = 1; i <= nret && !g_outputTruncated && !scope.limits.expired; ++i) {
        if (!lua_checkstack(L, 4)) break;
        Out("=> " + ToStr(L, i));
    }
    if (restricted && scope.limits.expired) g_out.insert(0, "ERR: MCP 本地 Lua 执行超限\n");
    closer.close();
    return g_out.empty() ? "(无输出)" : g_out;
}

jbyteArray ToJavaBytes(JNIEnv* env, const std::string& value) {
    auto result = env->NewByteArray(static_cast<jsize>(value.size()));
    if (result && !value.empty()) {
        env->SetByteArrayRegion(result, 0, static_cast<jsize>(value.size()),
            reinterpret_cast<const jbyte*>(value.data()));
    }
    return result;
}

UiReply RequestAndroidUi(void* context, UiKind kind, const std::string& title, int selected,
                         const std::vector<std::string>& items, int timeout, bool fromMcp) {
    auto* env = static_cast<JNIEnv*>(context);
    if (env->PushLocalFrame(12) != JNI_OK) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return {"unavailable"};
    }
    UiReply reply;
    jclass bridge = env->FindClass("com/Alive/Trace/overlay/UiBridge");
    jmethodID await = bridge ? env->GetStaticMethodID(bridge, "awaitLocalLuaUi", "(I[BI[[BIZ)[[B") : nullptr;
    if (await) {
        jclass bytes = env->FindClass("[B");
        auto array = bytes ? env->NewObjectArray(static_cast<jsize>(items.size()), bytes, nullptr) : nullptr;
        auto heading = array ? ToJavaBytes(env, title) : nullptr;
        if (heading) {
            for (size_t i = 0; i < items.size() && !env->ExceptionCheck(); ++i) {
                auto field = ToJavaBytes(env, items[i]);
                if (!field || env->ExceptionCheck()) break;
                env->SetObjectArrayElement(array, static_cast<jsize>(i), field);
                env->DeleteLocalRef(field);
            }
            if (!env->ExceptionCheck()) {
                auto values = static_cast<jobjectArray>(env->CallStaticObjectMethod(bridge, await,
                    static_cast<jint>(kind), heading, static_cast<jint>(selected), array,
                    static_cast<jint>(timeout), static_cast<jboolean>(fromMcp)));
                if (values && !env->ExceptionCheck()) {
                    const auto length = env->GetArrayLength(values);
                    for (jsize i = 0; i < length && !env->ExceptionCheck(); ++i) {
                        auto field = static_cast<jbyteArray>(env->GetObjectArrayElement(values, i));
                        if (!field) break;
                        std::string text(static_cast<size_t>(env->GetArrayLength(field)), '\0');
                        if (!text.empty()) env->GetByteArrayRegion(field, 0, static_cast<jsize>(text.size()),
                            reinterpret_cast<jbyte*>(text.data()));
                        env->DeleteLocalRef(field);
                        reply.push_back(std::move(text));
                    }
                }
            }
        }
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        reply.clear();
    }
    env->PopLocalFrame(nullptr);
    return reply.empty() ? UiReply{"unavailable"} : reply;
}

}  // namespace

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_runLuaLocalBytes(JNIEnv* env, jobject, jbyteArray script, jboolean restricted) {
    const auto length = env->GetArrayLength(script);
    std::string source(static_cast<size_t>(length), '\0');
    if (length) env->GetByteArrayRegion(script, 0, length, reinterpret_cast<jbyte*>(source.data()));
    if (env->ExceptionCheck()) return nullptr;
    const LocalUiHost ui{RequestAndroidUi, env};
    const std::string out = RunLocal(source, restricted == JNI_TRUE, &ui);
    const auto outLength = static_cast<jsize>(out.size());
    jbyteArray result = env->NewByteArray(outLength);
    if (result) env->SetByteArrayRegion(result, 0, outLength, reinterpret_cast<const jbyte*>(out.data()));
    return result;
}

extern "C" JNIEXPORT void JNICALL
Java_com_Alive_Trace_overlay_NativeBridge_clearLocalLogs(JNIEnv*, jobject) {
    ClearLogs(g_localLogs);
}
