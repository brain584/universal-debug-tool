#pragma once

#include <cstring>
#include <string>
#include <utility>
#include <vector>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
}

namespace LuaApiCatalog {

struct LuaApiDoc {
    const char* name;
    const char* sig;
    const char* ret;
    const char* desc;
    const char* example;
};

inline const std::vector<LuaApiDoc>& ApiDocs() {
    static const std::vector<LuaApiDoc> kDocs = {
        {"print", "print(...)", "无返回值",
         "输出到调试日志（电脑端脚本模式/手机日志都能看到）",
         "print(string.format(\"sum=%d\", 2 + 3))"},
        {"log", "log(text...) -> string | log(nil, n) -> string|nil", "string",
         "写日志：**进日志池**并打印一次，格式固定为 `[时间戳]文本 第x条日志`。"
         "第一个参数传 nil 时进入查询模式：log(nil, 8) 按日志编号查询第 8 条（已被淘汰或不存在时返回 nil）。"
         "与 print 的区别：print 只打印一次、不进日志池。",
         "log(\"开始处理\"); log(nil, 1)"},
        {"bpCapture", "bpCapture(bpAddr, reg, offset, size[, condition]) -> ok, message", "boolean,string",
         "配置 root 硬件断点的命中采样：从命中寄存器加偏移读 size 字节，size=1..1024，0 关闭。"
         "condition 可选，只在该条件成立时采样，用于过滤高频缓冲调用。"
         "语法：count>=512、count%64==0、x0>=0x1000、mem:x1+0x18:4==0x7f454c46；"
         "多个原子用 && 或 ; 连接（全部成立才采样）。"
         "通过 bpLogs()/logAll() 读取；每个断点保留 4096 条并报告覆盖数。",
         "print(bpCapture(\"0x12345678\", \"x0\", 0x20, 64, \"count>=512\")); bpLogs(50)"},
        {"bpLogs", "bpLogs([max[, skip]]) -> string", "string",
         "读取断点采样记录。max 默认 200、上限 4096；skip 跳过最新的 N 条用于分页。"
         "记录按 seq 从旧到新，单次响应约 768 KiB 内。无记录时返回空串。",
         "print(bpLogs(100)); print(bpLogs(100, 100))"},
        {"drawText", "drawText(x, y, text[, size[, color]]) -> true | nil,err", "boolean",
         "在屏幕上画一行文字。(x,y) 是文字左上角，单位是屏幕像素。"
         "size 缺省按 14dp 换算，color 支持 0xAARRGGBB / \"#RRGGBB\" / \"#AARRGGBB\"，缺省半透明红。"
         "**需要开启 ATrace 悬浮窗并授予悬浮权限**；本地和注入模式都会先攒批："
         "msleep()/等菜单/脚本结束/drawFlush() 时一次性提交（本地模式每帧一次 JNI）。",
         "drawText(60, 200, \"HP: 100\", 14, 0xFF00FF00)"},
        {"drawLine", "drawLine(x1, y1, x2, y2[, width[, color]]) -> true | nil,err", "boolean",
         "画直线，(x1,y1)-(x2,y2) 为屏幕像素坐标；width 缺省 2dp。",
         "drawLine(60, 300, 600, 300, 2, 0xFFFF0000)"},
        {"drawBox", "drawBox(x, y, w, h[, color[, filled[, width]]]) -> true | nil,err", "boolean",
         "画矩形：filled=true 为实心，否则空心线框（width 为线宽，缺省 2dp）。"
         "常用于 ESP / 目标高亮：drawBox(x, y, w, h, 0xFF00FF00, false)",
         "drawBox(100, 400, 200, 80, 0xFF00FF00)"},
        {"drawCircle", "drawCircle(cx, cy, r[, color[, filled[, width]]]) -> true | nil,err", "boolean",
         "画圆（drawCicle 是兼容别名）。filled=true 实心，否则空心线框。",
         "drawCircle(360, 700, 40, 0xFFFFFF00, false, 2)"},
        {"drawPoint", "drawPoint(x, y[, size[, color]]) -> true | nil,err", "boolean",
         "画一个实心圆点（默认直径 4dp），适合标坐标/命中点。",
         "drawPoint(520, 330, 6, 0xFFFF00FF)"},
        {"drawClear", "drawClear() -> true", "boolean",
         "清空本脚本画的所有图元。animate 循环的标准写法："
         "while true do drawClear(); ...; msleep(16) end。",
         "drawClear(); drawBox(10,10,100,50); msleep(16)"},
        {"drawFlush", "drawFlush() -> true", "boolean",
         "把当前攒着的绘制命令立即提交（本地/注入模式都可用）。"
         "两种模式都会在 msleep()/等菜单/脚本结束时自动提交；"
         "只有画完不睡、又要马上显示时才需要手动调它。",
         "drawClear(); drawText(10, 10, \"hello\"); drawFlush()"},
        {"drawScreen", "drawScreen() -> width, height, density", "number,number,number",
         "读取屏幕尺寸和 dpi 比例（像素坐标，可直接用于 draw* 的参数）。",
         "local w, h, d = drawScreen(); drawBox(w/2-50, h/2-30, 100, 60)"},
        {"readFile", "readFile(path[, offset[, size]]) -> data, nil, truncated | nil,err", "string",
         "读取任意路径的文件。App 先按自己的权限直连，失败再走 root；"
         "本地和注入模式都可用（注入模式由 App 代为读取，不受目标进程权限限制）。"
         "单次最多 512 KiB，大文件用 offset 分段读；truncated=true 表示后面还有数据。"
         "MCP 本地模式禁止文件读写。",
         "local d, _, more = readFile(\"/sdcard/Download/a.bin\", 0, 4096)"},
        {"writeFile", "writeFile(path, data[, append]) -> true, bytes | nil,err", "boolean",
         "写文件（append=true 追加，覆盖时自动创建）。App 无权限写时自动走 root，"
         "所以注入后也能把抓到的数据落到 /sdcard/Download 等位置。"
         "单次最多 512 KiB，大文件用 append 分段写；返回实际写入字节数。",
         "writeFile(\"/sdcard/Download/dump.bin\", data); writeFile(\"/sdcard/Download/log.txt\", \"x\\n\", true)"},
        {"fileExists", "fileExists(path) -> boolean", "boolean",
         "判断路径是否存在（App 权限失败时走 root 的 test -e）。",
         "if fileExists(\"/sdcard/Download/dump.bin\") then print(\"有\") end"},
        {"logAll", "logAll() -> string", "string",
         "输出脚本日志池和硬件断点内存快照，并返回同样的文本。非破坏性读取。",
         "local text = logAll()"},
        {"clearLogBuffer", "clearLogBuffer() -> number", "number",
         "清空脚本日志池和断点采样环形记录，返回清掉的脚本日志条数，保留采样配置。",
         "clearLogBuffer()"},
        {"luaMenu", "luaMenu(options: table[, default[, title]]) -> number|nil", "number",
         "弹出一个可收缩的悬浮小方块菜单（单选）。用户点第 N 项时返回 N；关闭方块返回 nil。"
         "**会阻塞当前脚本线程**，直到用户选完或关掉；等待期间 hook 回调照常工作。"
         "本地也可使用，需要开启 ATrace 悬浮窗并授予权限。",
         "local m = luaMenu({\"功能1\",\"功能2\",\"退出\"}, nil, \"主菜单\"); if m == 1 then ... end"},
        {"luaMultiMenu", "luaMultiMenu(options: table[, title]) -> table|nil", "table",
         "多选悬浮菜单：返回 {[1]=true,[3]=true} 这种表（选中项为 true）；关闭返回 nil。"
         "等待用户确定或取消，可在本地使用，需要悬浮窗。",
         "local t = luaMultiMenu({\"无敌\",\"秒杀\",\"加速\"}); if t and t[1] then ... end"},
        {"prompt", "prompt(names: table[, defaults[, types]]) -> table|nil", "table",
         "输入框（与 GG 的 gg.prompt 同形参）。names 为字段名数组。defaults 和 types 可省略，缺项默认使用空字符串和 text。"
         "types 支持 text/number；确认返回 {值1,值2,...}（都是字符串），取消返回 nil。"
         "等待用户确认或取消，可在本地使用，需要悬浮窗。",
         "local r = prompt({\"数量\"}, {\"3\"}, {\"number\"}); if r then print(r[1]) end"},
        {"kill", "kill(type: string, target) -> boolean[,msg]", "boolean",
         "通用终止接口。type=\"task\" 取消排队中的主线程任务（target 为 call() 返回的 id，0=全部）；"
         "type=\"script\" 以 Lua 错误结束当前脚本，本地可用。task 和 pid 需要注入并连接。",
         "kill(\"script\")"},
        {"getBase", "getBase(name: string) -> number", "number",
         "返回已加载模块的基址（number）；name 可写短名或全路径。"
         "模块未加载/名字不对时返回 **0 且不缓存**（旧版会缓存 0）；"
         "可用 clearBase(name) 清缓存后重查",
         "local b = getBase(\"libtutorial.so\")"},
        {"hookCpu", "hookCpu(addr: number, fn: function(regs, addr)) -> nil", "nil",
         "在函数入口插入回调（DobbyInstrument）。回调第 1 个参数是寄存器上下文，"
         "用 regsOf(regs) 读、setReg(regs, \"x0\", v) 写；第 2 个参数是函数地址。"
         "原函数照常执行。**注意：回调运行在目标线程里，只写一行 call(runner)；"
         "ffi.cast/循环/字符串拼接等会分配内存的操作放到 runner 里，否则容易闪退**",
         "hookCpu(addr, function(regs, a) local r = regsOf(regs); print(r.x0) end)"},
        {"hookFunc", "hookFunc(addr, fn: function|replaceAddr) -> handle", "handle",
         "两种模式（返回的都是 handle 表，不是裸指针）："
         "① hookFunc(addr, function(regs, addr)) = instrument（入口回调，原函数照常执行）；"
         "只能观察/改寄存器，**不能改返回值**；"
         "② hookFunc(addr, 原生地址) = replace（整体替换，可以改返回值）。"
         "原生地址**可以直接用 ffi.cast 从 Lua 函数生成，不需要 NDK**："
         "local cb = ffi.cast(\"int(*)(void)\", function() return 1 end)；"
         "**必须把 cb 挂到全局防 GC**（_G.keep = cb），再传 tonumber(ffi.cast(\"uintptr_t\", cb))。"
         "handle 字段：h.addr / h.orig(**Dobby trampoline，不是原函数入口；ffi.cast 后乱调会崩**，"
         "h:remove() / h:hits()（**仅 instrument 计数；replace 恒 0**，因为替换桩里没有计数点） / "
         "h:call_original(...)。h.orig 的同义字段是 h.trampoline",
         "local h = hookFunc(addr, function(regs, a) print(\"hit\") end); print(h:hits())"},
        {"removeHook", "removeHook(addr: number) -> boolean", "boolean",
         "卸载指定地址的 hook（hookFunc 的 h:remove() 等价）", "removeHook(addr)"},
        {"removeAllHook", "removeAllHook() -> boolean", "boolean",
         "卸载所有 Lua 层 hook。**不会卸载主线程泵**"
         "（eglSwapBuffers/ALooper hook 是 call() 的机制，仍然工作）", "removeAllHook()"},
        {"callStats", "callStats() -> table", "table",
         "返回 { pending, done, last_err }（call() 投递任务的状态）", "print(callStats().pending)"},
        {"callDone", "callDone(id) -> true|false,err|nil,reason", "boolean",
         "查询 call() 任务是否完成及结果；未完成返回 nil,\"pending\"，未知 id 返回 nil,\"unknown id\"",
         "local id = call(function() end); print(callDone(id))"},
        {"callSync", "callSync(fn, ...) -> ... | nil,err", "any",
         "在当前脚本线程立即执行 Lua 函数并返回结果，失败返回 nil, err。"
         "执行期间使用当前线程。call() 可将任务排队交给 agent 的任务泵。",
         "local v = callSync(function(a) return a * 2 end, 21)"},
        {"call", "call(fn) -> number", "number",
         "把 fn 排队到 **eglSwapBuffers 渲染线程 / ALooper 主线程** 执行；"
         "两者都没有动静（静默 300ms）时由**独立兜底线程**执行——"
         "**兜底线程不是主线程**，不要在里面碰 JNI/UI（会崩）。"
         "异步返回任务 ID。callDone 可查询成功状态或失败原因，Lua 函数的返回值不会保留。"
         "任务先进入队列，待任务泵处理。"
         "普通脚本执行期间持有 Lua 锁，任务泵需要等待该锁释放。"
         "在同一个脚本中用 while 或 msleep 等待会阻塞队列处理。"
         "通常在后续脚本中查询任务状态。",
         "call(function() pcall(function() print(\"on pump\") end) end)"},
        {"msleep", "msleep(ms)", "无返回值", "休眠指定毫秒，参数限制在 0–60000。", "msleep(100)"},
        {"readByte", "readByte(addr) -> number", "number", "读 1 字节", ""},
        {"readDword", "readDword(addr) -> number", "number", "读 4 字节（小端 uint32）",
         "print(readDword(0x70B8D02D70))"},
        {"readQword", "readQword(addr) -> number|string", "number|string",
         "读 8 字节。<=2^53 返回 number，超过返回 \"0x...\" 字符串（避免 double 截断）；"
         "精确读取用 readQwordHex", ""},
        {"readFloat", "readFloat(addr) -> number", "number", "读 float", ""},
        {"readDouble", "readDouble(addr) -> number", "number", "读 double", ""},
        {"readPtr", "readPtr(addr) -> number|nil,err", "number",
         "读指针（8 字节）并**始终返回 number**（类型统一，可直接算术/string.format/拼接）。"
         "返回值会先剥掉 arm64 TBI 高位 tag（0xb4xxxx... → 0x0079xxxx...），"
         "常见堆/对象指针剥完 tag 后都 <=2^53 因而不丢精度；极端值每脚本只提示一次。"
         "需要带 tag 的原始位串用 readPtrHex()，需要 cdata 精确值用 u64(readPtrHex())。", ""},
        {"readPtrHex", "readPtrHex(addr) -> string", "string",
         "精确读 8 字节指针，返回 \"0x...\" 字符串（64 位不丢精度）。"
         "注意：**返回的是带 TBI tag 的原始值**（如 0xb400007733f4cdb0）；"
         "readDword/writeDword 等地址入口会自动剥离 tag，无需手动处理",
         "local p = readPtrHex(0xb400007971cde630)"},
        {"readQwordHex", "readQwordHex(addr) -> string", "string",
         "精确读 8 字节整数，返回 \"0x...\" 字符串", ""},
        {"readInt32", "readInt32(addr) -> number", "number",
         "读**有符号** 32 位整数（readDword 是无符号；写 -88880 后 readDword 会得到 4294878416）",
         "print(readInt32(addr))"},
        {"readInt64", "readInt64(addr) -> number|string", "number|string",
         "读**有符号** 64 位整数；超过 2^53 返回 \"0x...\" 原始位串（需要无符号用 readQwordHex）", ""},
        {"readBytes", "readBytes(addr, len) -> string", "string",
         "读一段内存为字符串；len 上限 65536（超过返回 nil,原因，不静默截断）", ""},
        {"readString", "readString(addr, maxlen?) -> string", "string",
         "读 C 字符串；maxlen 上限 65536（超过返回 nil,原因）", ""},
        {"hexOf", "hexOf(x) -> string", "string",
         "把 number / 字符串 / lightuserdata / cdata 统一格式化成 \"0x...\"",
         "print(hexOf(42))"},
        {"ptrOf", "ptrOf(x) -> cdata<void*>", "cdata",
         "把 \"0x...\" 转成 cdata<void*>，可直接 ffi.cast / 解引用",
         "local p = ptrOf(\"0xb400007971cde630\")"},
        {"untag", "untag(x) -> string", "string",
         "去掉 arm64 TBI 高位 tag，返回 \"0x...\"（readPtrHex 返回的是**带 tag 原始值**；"
         "read/write/hook 等地址入口已自动剥离 tag，一般不需要手动调用）",
         "print(untag(\"0xb400007733f4cdb0\")) --> 0x7733f4cdb0"},
        {"u64", "u64(x: string|number) -> cdata<uint64_t>", "cdata",
         "把 \"0x...\" 转成 64 位精确整数（cdata），超过 2^53 也不丢精度；"
         "可直接用于 ffi.cast(\"void*\", u64(\"0x...\"))",
         "print(u64(\"0x1000000000000000\"))"},
        {"whoami", "whoami() -> string", "string",
         "一行摘要：pid/pkg/base/hooks/instance（多进程并存时确认\"我连的是谁\"）",
         "print(whoami())"},
        {"hooks", "hooks() -> array", "array",
         "列出所有已安装 hook：{addr, mode(\"instrument\"/\"replace\"), hits, trampoline}；"
         "数组部分 = 列表（#h == 数量），另有 count 字段。replace 的 hits 恒 0",
         "for _, h in ipairs(hooks()) do print(hexOf(h.addr), h.mode, h.hits) end"},
        {"hookList", "hookList() -> array", "array", "hooks() 的别名", ""},
        {"selfInfo", "selfInfo() -> table", "table",
         "返回 { pid, pkg, agent_base, hooks, hookcpu, hookFunc, hits, uptime_ms, instance_id }。"
         "getpid() 在 namespace 里可能查不到进程时用它",
         "local si = selfInfo(); print(si.pid, si.pkg, si.instance_id)"},
        {"writeByte", "writeByte(addr, v) -> boolean", "boolean",
         "写 1 字节；返回是否成功（未映射/不可写返回 false,原因）", ""},
        {"writeDword", "writeDword(addr, v) -> boolean", "boolean",
         "写 4 字节（小端）；返回是否成功", "local ok = writeDword(addr, 1000)"},
        {"writeQword", "writeQword(addr, v) -> boolean", "boolean",
         "写 8 字节（v 可为 \"0x...\" 字符串）；返回是否成功", ""},
        {"writeFloat", "writeFloat(addr, v) -> boolean", "boolean",
         "写 float；返回是否成功", ""},
        {"writeDouble", "writeDouble(addr, v) -> boolean", "boolean",
         "写 double；返回是否成功", ""},
        {"writePtr", "writePtr(addr, ptr) -> boolean", "boolean",
         "写指针（地址/字符串/cdata 均可）；返回是否成功", ""},
        {"writeBytes", "writeBytes(addr, s) -> boolean", "boolean",
         "写一段字节串；返回是否成功", ""},
        {"writeString", "writeString(addr, s [, with_nul]) -> boolean", "boolean",
         "写字符串；**默认不追加 NUL**（需要 NUL 终止传 true）；返回是否成功", ""},
        {"clearBase", "clearBase([name]) -> boolean", "boolean",
         "清空模块基址缓存（模块重载后 getBase 拿不到新基址时用）", "clearBase()"},
        {"moduleInfo", "moduleInfo(name) -> table | nil,err", "table | nil,err",
         "返回 { name, path, base, size, segments=[{name,perms,label,start,stop,prot,exec}] }；"
         "name/perms 形如 \"r-x\"，label = text/data/rodata；"
         "（每段也有 \"end\" 字段，但 end 是 Lua 保留字，要用 s[\"end\"]；建议用 stop）"
         "segments 可直接作为 scan 的安全边界", "local mi = moduleInfo(\"libtutorial.so\"); print(mi.base, mi.size)"},
        {"symbols", "symbols(name, pattern?) -> array", "array",
         "解析 .dynsym，返回**数组**（#r == 实际条数，每条 {name,offset,addr,size,type}）；"
         "另有 count / truncated / symbols 字段（旧写法 r.symbols 仍可用）。"
         "pattern 为名字子串过滤。最多返回 4000 条",
         "for _, s in ipairs(symbols(\"libtutorial.so\", \"Step\").symbols) do print(s.name, hexOf(s.addr)) end"},
        {"scan", "scan(name, hex, mask?) -> array", "array",
         "在模块可读段内做带掩码的**内存字节序**扫描，返回**数组**（#r == 命中数，元素是地址）；"
         "另有 count / addrs / truncated 字段（旧写法 r.addrs 仍可用）。"
         "hex 支持 \"90 00 ?? 08\"，mask 用 FF=匹配 00=通配；"
         "注意按内存原始字节序：小端机上 32 位指令 0x90000008 的字节是 08 00 00 90；"
         "最多 4096 个命中",
         "for _, a in ipairs(scan(\"libtutorial.so\", \"08 00 00 90\")) do print(hexOf(a)) end"},
        {"regsOf", "regsOf(regs) -> table", "table",
         "把 hook 回调的寄存器上下文转成表：{x0..x28, sp, fp, lr}。"
         "**没有 pc/pstate**（Dobby 的 RegisterContext 不含）；"
         "要知道函数地址用回调第 2 个参数", ""},
        {"setReg", "setReg(regs, name, value)", "nil",
         "修改回调里的寄存器（name = x0..x28 / sp / fp / lr）", ""},
        {"api", "api([name]) -> table", "table",
         "返回本引擎的 API 说明表（含 sig/ret/desc/example）；传 name 只返回那一项",
         "for _, f in ipairs(api().functions) do print(f.name, f.sig) end"},
        {"help", "help([nameOrGroup])", "无返回值", "输出分组索引，或显示指定函数 / 分组的详细说明。", "help(\"logging\")"},
        {"capabilities", "capabilities() -> table", "table",
         "**能力自检**：一次输出架构/版本/api 数量/进程/ART 状态/各类 hook 可用性/数组与 ffi 限制/断点实现方式，"
         "另附 limitations 数组。比翻文档更快知道它到底会什么。",
         "local c = capabilities(); for k, v in pairs(c) do print(k, v) end"},
        {"artHook", "artHook(class: string, method: string [, signature: string], fn) -> number|nil,err", "number",
         "hook 一个 **Java/ART 方法**（LSPlant，运行期替换，不改 dex）。"
         "回调 fn(ctx) 在调用该方法的 Java 线程上执行；ctx = {id, this=接收者对象或 nil, args={实际参数}, "
         "signature=\"完整方法描述符\"（如 \"(Ljava/lang/String;)V\"）, retType=\"返回类型描述符\"（如 V/I/Ljava/lang/String;）}。"
         "参数按类型自动转换：数字/Bool/String 直接是 Lua 值，其它对象是 userdata（tostring 会调 Java toString）。"
         "**返回非 nil 就作为 Java 返回值**（按方法返回类型自动装箱）；返回 nil 表示透传：自动调用原方法并把结果返回。"
         "signature 可省略（同名唯一时）；重载请传 JNI 描述符，如 \"(Ljava/lang/String;)V\"。"
         "注意：回调里不要做重活（会卡住正在调用该方法的 Java 线程）；同一个 run_lua 执行期间 Lua 锁被占用，回调会被延后。",
         "local id = artHook(\"java.lang.StringBuilder\", \"append\", \"(Ljava/lang/String;)Ljava/lang/StringBuilder;\", function(ctx) print(\"append:\", tostring(ctx.args[1])) end)"},
        {"artUnhook", "artUnhook(id: number) -> boolean[,err]", "boolean",
         "卸载 artHook 装上的 Java hook（LSPlant UnHook）。", "artUnhook(id)"},
        {"artHooks", "artHooks() -> array", "array",
         "列出当前所有 Java hook：{id, class, method, signature, mode}。", "for _, h in ipairs(artHooks()) do print(h.id, h.class, h.method) end"},
        {"artVmState", "artVmState() -> string", "string",
         "ART/JavaVM 诊断：init/vm/vmSource/currentThreadAttached/lastError；artHook 初始化失败时先看它。", "print(artVmState())"},
        {"artStatus", "artStatus() -> string", "string",
         "返回 ART hook 引擎状态（是否已初始化 LSPlant）。", "print(artStatus())"},
        {"javaNew", "javaNew(class: string, signature: string, ...) -> userdata|nil,err", "userdata",
         "构造一个 Java 对象（返回 userdata，可用 :call / :getField / :setField / tostring）。"
         "signature 是构造方法描述符，如 \"()V\" / \"(I)V\" / \"(Ljava/lang/String;)V\"。"
         "对象参数也可直接传别的 userdata / string / number；生命周期由 Lua GC 管理（__gc 释放 global ref）。",
         "local ai = javaNew(\"java.util.concurrent.atomic.AtomicInteger\", \"(I)V\", 42); print(ai:call(\"get\", \"()I\"))"},
        {"readPtrNum", "readPtrNum(addr) -> number|nil,err", "number",
         "**与 readPtr 等价**（保留仅为兼容旧脚本）：恒返回 number、自动剥 TBI tag。", "local p = readPtrNum(addr)"},
        {"readU8", "readU8(addr) -> number", "number", "读 1 字节无符号（0..255）；readByte 的同义。", "print(readU8(addr))"},
        {"readI8", "readI8(addr) -> number", "number", "读 1 字节有符号（-128..127）。", "print(readI8(addr))"},
        {"readU16", "readU16(addr) -> number", "number", "读 2 字节无符号（小端）。", "print(readU16(addr))"},
        {"readI16", "readI16(addr) -> number", "number", "读 2 字节有符号（小端）。", "print(readI16(addr))"},
        {"readU32", "readU32(addr) -> number", "number", "读 4 字节无符号（= readDword）。", "print(readU32(addr))"},
        {"readI32", "readI32(addr) -> number", "number", "读 4 字节有符号（= readInt32）。", "print(readI32(addr))"},
        {"readU64", "readU64(addr) -> number|string", "number|string", "读 8 字节无符号；超 2^53 返回十六进制字符串（= readQword）。", "print(readU64(addr))"},
        {"readI64", "readI64(addr) -> number|string", "number|string", "读 8 字节有符号；超 2^53 返回原始位串（= readInt64）。", "print(readI64(addr))"},
        {"readU64Num", "readU64Num(addr) -> number", "number", "读 8 字节无符号，**恒返回 number**（>2^53 有精度损失，每脚本提示一次）。", "print(readU64Num(addr))"},
        {"readI64Num", "readI64Num(addr) -> number", "number", "读 8 字节有符号，**恒返回 number**（>2^53 有精度损失，每脚本提示一次）。", "print(readI64Num(addr))"},
        {"verify", "verify(addr, hex[, mask]) -> true | false, offset, reason", "boolean",
         "校验一段内存是否仍是期望字节（支持 ?? 通配）。用于确认 writeBytes 补丁在目标重启后是否还有效。",
         "print(verify(addr, \"08000090\"))"},
        {"maps", "maps() -> array", "array",
         "返回 /proc/self/maps 解析结果：{start, stop, size, perms, path, read, write, exec}。",
         "for _, m in ipairs(maps()) do if m.exec and m.path:find(\"libtutorial\") then print(hexOf(m.start)) end end"},
        {"scanRange", "scanRange(start, stop, hex[, mask]) -> array", "array",
         "在**任意可读区间**（堆/匿名段也行）按字节模式扫描；掩码 FF=匹配 00=通配，?? 也可；最多 4096 命中。"
         "返回数组 + addrs/count/truncated。", "for _, a in ipairs(scanRange(m.start, m.stop, \"08000090\")) do print(hexOf(a)) end"},
        {"symbol", "symbol(name[, module]) -> number|nil,err", "number",
         "按名字查符号地址：先 dlsym 全局导出，再遍历已加载模块的 .dynsym；传 module 可限定模块。",
         "print(hexOf(symbol(\"SSL_write\")))"},
        {"dumpToFile", "dumpToFile(addr, len, path) -> true,bytes|nil,err", "boolean",
         "把目标内存 dump 到文件（脱壳/抓包/导出样本）；path 需要目标进程可写。", "dumpToFile(addr, 0x1000, \"/data/local/tmp/dump.bin\")"},
        {"dump", "dump(value[, depth]) -> lines", "number",
         "结构化打印 Lua 值（table 递归、userdata 走 __tostring）到日志，depth 默认 2。", "dump({a=1,b={c=2}})"},
        {"javaFields", "javaFields(obj[, includeSuper]) -> array", "array",
         "列出一个 Java 对象的字段：{name, descriptor, value}；includeSuper=true 沿父类链。",
         "for _, f in ipairs(javaFields(obj, true)) do print(f.name, f.descriptor, f.value) end"},
        {"javaCallStatic", "javaCallStatic(class, method, signature, ...) -> value", "any",
         "调用静态 Java 方法（class 用完整类名；signature 必填）。配合 javaNew/数组 API 解枚举。",
         "print(javaCallStatic(\"java.lang.Class\", \"forName\", \"(Ljava/lang/String;)Ljava/lang/Class;\", \"java.lang.String\"))"},
        {"artHookAll", "artHookAll(class, namePattern, fn) -> table|nil,err", "table",
         "**批量 hook** 类里所有匹配 Lua 模式的方法（含同名重载）："
         "返回 {[i]={id,method,signature}, count=N, errors={…}}，可对每项 artUnhook(id)。"
         "namePattern 用 Lua 模式：精确 \"^append$\"、前缀 \"^get\"、全部 \".*\"；native/abstract 自动跳过。",
         "local r = artHookAll(\"java.util.ArrayList\", \"^add$\", function(ctx) return nil end); print(r.count)"},
        {"javaDump", "javaDump(obj[, maxDepth]) -> string", "string",
         "**对象图 dump**：递归打印字段（含父类、静态字段），带深度/节点预算和环检测；"
         "maxDepth 默认 1、上限 4。部分系统类型只显示文本摘要。",
         "print(javaDump(javaNew(\"java.util.ArrayList\", \"()V\")))"},
        {"javaFindClass", "javaFindClass(name) -> userdata|nil,err", "userdata",
         "**用应用 ClassLoader 查类**（Class.forName(name,false,appLoader)），能查到 App 自己的类；"
         "失败给明确错误（不是静默 nil）。内部类用 $ 分隔。拿到 Class 后可配合 javaCallStatic/javaNew。"
         "对比：javaCallStatic(\"java.lang.Class\",\"forName\",...) 只走 boot ClassLoader，查应用类必失败。",
         "local c = javaFindClass(\"com.example.Foo\"); print(tostring(c))"},
        {"javaString", "javaString(s) -> userdata(java.lang.String)", "userdata",
         "把 Lua string 包成 **Java String 对象**（可继续 :call）。"
         "因为 PushJavaValue 会把 String 自动转回 Lua string，所以想对字符串调 Java 方法必须显式包一层。",
         "print(javaString(\"hello\"):call(\"getBytes\", \"()[B\"))"},
        {"javaBox", "javaBox(v[, type]) -> userdata", "userdata",
         "把 Lua number/boolean 包成**包装类对象**（Integer/Long/Double/Boolean…）；type 可显式给 I/J/F/D/Z/B/S/C。"
         "用于 javaCallStatic/反射参数需要对象类型的场景。",
         "print(javaBox(42, \"J\"):call(\"longValue\", \"()J\"))"},
        {"javaValue", "javaValue(v) -> value", "any",
         "把 Java 对象 userdata 还原成 Lua 原生值（String/包装类→string/number；其它→toString 文本）；"
         "非 userdata 原样返回。与 javaString/javaBox 互逆。",
         "print(javaValue(javaBox(7)))"},
        {"javaGetStatic", "javaGetStatic(class, name, signature) -> value|nil,err", "any",
         "**读静态字段**（getField 对 static 字段会失败；本函数据此补上）。signature 必填（如 \"I\" / \"Ljava/lang/String;\"）。",
         "print(javaGetStatic(\"android.os.Build$VERSION\", \"SDK_INT\", \"I\"))"},
        {"javaSetStatic", "javaSetStatic(class, name, signature, value) -> true|nil,err", "boolean",
         "**写静态字段**（signature 必填；value 按 signature 转换）。",
         "print(javaSetStatic(\"com.example.Foo\", \"FLAG\", \"I\", 1))"},
        {"javaStackTrace", "javaStackTrace([maxDepth]) -> array|nil,err", "array",
         "**回溯当前线程的 Java 调用栈**（Thread.currentThread().getStackTrace()）："
         "每条 = {className, method, file, line, native, text}，返回表另附 count / text。"
         "maxDepth 默认 64、上限 256。在 artHook 回调里调用最有意义（看是谁调了被 hook 的方法）；"
         "run_lua 的脚本线程可能不是 Java 线程（栈可能为空）——需要原生栈时用 nativeBacktrace。",
         "local st = javaStackTrace(20); for _, f in ipairs(st) do print(f.className, f.method, f.file, f.line) end"},
        {"javaThreadStack", "javaThreadStack([tid][, maxDepth]) -> array|nil,err", "array",
         "**回溯任意 Java 线程的栈**（Thread.getAllStackTraces()；Android 上 Thread.getId() == Linux tid）。"
         "硬件断点命中行里的 tid 可直接传进来，补出「这条原生断点属于哪个 Java 调用链」。"
         "tid 省略/0 = 当前线程；纯 native 线程（未被 ART Attach）返回 nil,err。"
         "注意：会短暂挂起 ART 线程列表，别在热路径/高频轮询里调。",
         "local st = javaThreadStack(5149, 16); for _, f in ipairs(st) do print(f.className, f.method, f.line) end"},
        {"nativeBacktrace", "nativeBacktrace([maxDepth]) -> array|nil,err", "array",
         "**回溯当前原生（C/C++/汇编）调用栈**，每条 = {addr, module, offset, symbol, src}；"
         "src = fp（帧指针链）/ cb-lr（回调捕获的目标侧返回地址）/ unwind（.eh_frame 兜底）。"
         "**⚠ 只能在普通脚本里调**：它会为每帧建 Lua 表（= 分配），在 hook 回调里调用会崩目标——"
         "回调里请用 nativeBacktraceInto(buf)（不建表），抓到地址后再用 nativeFrame(addr) 符号化。"
         "限制：LuaJIT 汇编帧没有展开信息，普通脚本里通常只有 3 帧左右且都是 agent 自身。",
         "for i, f in ipairs(nativeBacktrace(16)) do print(i, f.module, '+0x' .. string.format('%x', f.offset), f.symbol) end"},
        {"nativeBacktraceInto", "nativeBacktraceInto(buf[, maxDepth]) -> count|nil,err", "number",
         "**回调里唯一推荐的原生栈入口**：只把返回地址写进你预分配的内存（buf[i] = 第 i 帧 uint64），"
         "**不建 Lua 表、不分配**，所以能在 hookAfter/hookCpu 回调里安全用。"
         "buf 至少 maxDepth*8 字节、必须可写（在进回调前用 ffi.new(\"uint64_t[64]\") 分配最稳）。"
         "抓完后在回调外/下个脚本用 nativeFrame(addr) 做符号化。",
         "local buf = ffi.new(\"uint64_t[64]\"); local n = nativeBacktraceInto(buf, 64); for i = 0, n - 1 do local f = nativeFrame(tonumber(buf[i])); print(i, f.module, f.symbol) end"},
        {"nativeFrame", "nativeFrame(addr) -> {addr, module, offset, symbol}|nil,err", "table",
         "把单个地址用 dladdr 解析成 {addr, module, offset, symbol}（普通脚本里调，可以分配）。"
         "配合 nativeBacktraceInto 使用。", "local f = nativeFrame(0x789bd6189c); print(f.module, f.symbol)"},
        {"codeAlloc", "codeAlloc([bytes]) -> addr | nil,err", "number",
         "申请一页 RW 内存（默认 4KB）用来放**手写机器码桩**。配合 codeWrite/codeSeal 使用："
         "桩里不要进 Lua、不要分配，这样热函数被调用几千次/秒也不会拖慢目标。", "local p = codeAlloc(4096)"},
        {"codeWrite", "codeWrite(addr, {u32...} | string) -> bytes", "number",
         "往 codeAlloc 的页里写机器码：传 u32 数组按字写，传字符串按字节写。"
         "已 codeSeal 的页会自动临时改回 RW 写完再封回去，方便回填 literal。",
         "codeWrite(p, {0xD2800000, 0xF9400000})"},
        {"codeSeal", "codeSeal(addr[, len]) -> true | false,err", "boolean",
         "刷新指令缓存并把页 mprotect 成 RX。**必须**在 hookFunc 之前调用，"
         "因为 hookFunc 只接受可执行映射里的替换地址。", "assert(codeSeal(p, 4096))"},
        {"codeFree", "codeFree(addr) -> boolean", "boolean",
         "释放 codeAlloc 申请的页（桩仍在用时不要调）。", "codeFree(p)"},
        {"nativeCall", "nativeCall(addr, a1[, a2 ... a8]) -> number|\"0x...\"|nil,err", "number|string",
         "按 C ABI 直接调用地址 addr 处的原生函数（最多 8 个整数/指针参数），返回 x0 的 uint64。"
         "参数规则：number 按整数传；string **传字符串首地址**（不是解析成数字）；"
         "lightuserdata/cdata 传指针；boolean→1/0；nil→0。"
         "返回值 ≤2^53 返回 number，超过返回 \"0x...\" 字符串（用 u64()/hexOf() 继续处理）。"
         "适合 il2cpp_* 这类只吃指针/整数的 C API（不需要 ffi.cdef/new）。"
         "**限制/风险**：不支持 float/double 参数与返回值、不支持 9 个以上参数、不处理 C++ 异常；"
         "地址写错会直接把目标进程打崩；会真的执行目标代码，只对可信地址使用。"
         "需要先注入并连接（本地模式不可用）；不建议在 hook 回调里调用。",
         "local fn = getBase(\"libil2cpp.so\") + 0x112233; print(nativeCall(fn, 0, 1))"},
        {"hookDefer", "hookDefer([on]) -> defer, dropped, queued", "boolean,number,number",
         "hook 回调的派发模式（默认 true = 延迟派发）：目标线程上只把函数入口的寄存器快照"
         "写进无锁环形队列就返回，**不进 Lua VM、不取锁**；真正的 Lua 回调由 agent 泵线程"
         "（20ms 一次）或下一次脚本执行前回放。好处是游戏线程不会被 Lua 卡住，回调里也不会"
         "在错误的线程上碰 read*/call/regsOf。代价：回调是异步的（约下一 tick 才看到），"
         "且回调里 setReg 改的是快照、不影响真实寄存器。"
         "传 false 恢复同步模式（回调仍在目标线程执行 Lua，2ms 内抢不到 VM 锁就丢弃本次命中）。",
         "local d, dropped, queued = hookDefer()  -- 查询；hookDefer(false) 需要同步改参数时用"},

        {"hookAfter", "hookAfter(addr, fn) -> id|nil,err", "number",
         "**函数返回后**回调（arm64 跳板）：fn(ctx) 里 ctx.args[1..8] 是进入时的 x0..x7（含 this/指针参数），"
         "ctx.ret 是返回的 x0；return 一个 number 可改返回值。限制：≤8 个整数/指针参数、无栈参数、无 sret 大结构、浮点参数不支持。"
         "适合 SSL_read 之后抄 buffer。", "local id = hookAfter(addr, function(c) print(\"ret\", c.ret, \"buf\", c.args[2]) end)"},
        {"removeAfter", "removeAfter(id) -> boolean", "boolean", "卸载 hookAfter。", "removeAfter(id)"},
        {"afterHooks", "afterHooks() -> array", "array", "列出 hookAfter：{id, target}。", "for _, h in ipairs(afterHooks()) do print(h.id, hexOf(h.target)) end"},

    };
    return kDocs;
}

inline const std::vector<std::pair<std::string, std::vector<std::string>>>& ApiGroups() {
    static const std::vector<std::pair<std::string, std::vector<std::string>>> k = {
        {"diagnostics", {"api","help","capabilities","whoami","selfInfo"}},
        {"logging", {"print","log","logAll","clearLogBuffer","bpCapture","bpLogs"}},
        {"utils", {"dump","msleep","hexOf","u64","untag","ptrOf"}},
        {"ui", {"luaMenu","luaMultiMenu","prompt"}},
        {"draw", {
            "drawText","drawLine","drawBox","drawCircle","drawPoint",
            "drawClear","drawFlush","drawScreen"}},
        {"files", {"readFile","writeFile","fileExists"}},
        {"memory", {
            "readByte","readDword","readQword","readFloat","readDouble","readPtr",
            "readPtrHex","readPtrNum","readQwordHex","readInt32","readInt64",
            "readBytes","readString","writeByte","writeDword","writeQword","writeFloat",
            "writeDouble","writePtr","writeBytes","writeString","verify","dumpToFile",

            "readU8","readI8","readU16","readI16","readU32","readI32",
            "readU64","readI64","readU64Num","readI64Num"}},
        {"modules", {
            "getBase","clearBase","moduleInfo","symbols","scan","scanRange","maps","symbol"}},
        {"hooks", {
            "hookCpu","hookFunc","hookDefer","codeAlloc","codeWrite","codeSeal","codeFree","nativeCall",
            "removeHook","removeAllHook","hooks","hookList",
            "hookAfter","removeAfter","afterHooks","regsOf","setReg"}},
        {"java", {
            "javaFindClass","javaNew","javaFields","javaCallStatic",
            "artHook","artHookAll","artUnhook","artHooks","artStatus","artVmState",
            "javaString","javaBox","javaValue","javaGetStatic","javaSetStatic",
            "javaDump"}},
        {"stacks", {
            "javaStackTrace","javaThreadStack","nativeBacktrace","nativeBacktraceInto","nativeFrame"}},
        {"tasks", {"call","callStats","callDone","callSync","kill"}},
    };
    return k;
}

inline const std::vector<std::pair<std::string, std::string>>& UserdataMethods() {
    // Java 对象（userdata）上的方法：用冒号调用，例如 obj:call("getName","()Ljava/lang/String;")
    static const std::vector<std::pair<std::string, std::string>> k = {
        {"obj:call(method, signature, ...)", "调用实例方法（signature 必填，JNI 描述符）"},
        {"obj:getField(name, signature)", "读实例字段（signature 必填，如 \"I\" / \"Ljava/lang/String;\"）"},
        {"obj:setField(name, signature, value)", "写实例字段（signature 必填）"},
        {"obj:className()", "返回类名"},
        {"obj:isArray()", "是否 Java 数组"},
        {"obj:len()", "数组长度（非数组返回 nil, err）"},
        {"obj:length()", "obj:len() 的别名"},
        {"obj:fields([includeSuper])", "枚举字段，等同于 javaFields(obj, includeSuper)"},
        {"obj:toString()", "调用 Java toString()"},
        {"obj:get(i)", "数组取元素（0 起，失败返回 nil, err）"},
        {"obj[i]", "数组下标（0 起，越界返回 nil）。长度建议用 obj:len()。"},
        {"tostring(obj)", "调用 Java toString()"},
    };
    return k;
}

// One compatibility map for discovery and both runtime registrations. Keep the
// historical globals callable, but recommend canonical names in new scripts.
inline const std::vector<std::pair<std::string, std::string>>& ApiAliases() {
    static const std::vector<std::pair<std::string, std::string>> aliases = {
        {"drawCicle", "drawCircle"}, {"hookList", "hooks"},
        {"readPtrNum", "readPtr"}, {"readU8", "readByte"},
        {"readU32", "readDword"}, {"readI32", "readInt32"},
        {"readU64", "readQword"}, {"readI64", "readInt64"},
        {"hookCPU", "hookCpu"}, {"hookfunc", "hookFunc"},
        {"removehook", "removeHook"}, {"remove_all_hook", "removeAllHook"},
    };
    return aliases;
}

inline const char* CanonicalName(const char* name) {
    for (const auto& alias : ApiAliases()) if (alias.first == name) return alias.second.c_str();
    return name;
}

inline void RegisterAliases(lua_State* L) {
    for (const auto& alias : ApiAliases()) {
        lua_getglobal(L, alias.second.c_str());
        lua_setglobal(L, alias.first.c_str());
    }
}

inline bool RequiresInjection(const char* name) {
    name = CanonicalName(name);
    static const char* common[] = {
        "api", "help", "capabilities", "print", "log", "logAll", "clearLogBuffer",
        "dump", "msleep", "hexOf", "u64", "untag", "ptrOf",
        "luaMenu", "luaMultiMenu", "prompt", "callSync", "kill", "bpCapture", "bpLogs",
        "drawText", "drawLine", "drawBox", "drawCircle", "drawCicle", "drawPoint",
        "drawClear", "drawFlush", "drawScreen",
        "readFile", "writeFile", "fileExists"
    };
    for (const char* item : common) if (std::strcmp(name, item) == 0) return false;
    return true;
}

inline bool Available(const char* name, bool agent, bool restricted) {
    name = CanonicalName(name);
    bool known = false;
    for (const auto& doc : ApiDocs()) if (std::strcmp(doc.name, name) == 0) { known = true; break; }
    if (!known) return false;
    // MCP 本地模式禁止文件读写（安全限制，见 locallua.cpp 的 l_readFile）。
    if (!agent && restricted) {
        if (std::strcmp(name, "readFile") == 0 || std::strcmp(name, "writeFile") == 0 ||
            std::strcmp(name, "fileExists") == 0) return false;
    }
    return agent || !RequiresInjection(name);
}

inline const LuaApiDoc* Find(const std::string& name) {
    // Preserve existing alias-specific signatures; otherwise resolve via the map.
    for (const auto& doc : ApiDocs()) if (name == doc.name) return &doc;
    const char* canonical = CanonicalName(name.c_str());
    for (const auto& doc : ApiDocs()) if (std::strcmp(canonical, doc.name) == 0) return &doc;
    return nullptr;
}

inline const char* Group(const char* name) {
    name = CanonicalName(name);
    for (const auto& group : ApiGroups()) {
        for (const auto& item : group.second) if (item == name) return group.first.c_str();
    }
    return "other";
}

inline void SetText(lua_State* L, const char* key, const char* text) {
    lua_pushstring(L, text);
    lua_setfield(L, -2, key);
}

inline void SetFlag(lua_State* L, const char* key, bool value) {
    lua_pushboolean(L, value);
    lua_setfield(L, -2, key);
}

inline std::string Field(lua_State* L, const char* key) {
    lua_getfield(L, 1, key);
    const char* text = lua_tostring(L, -1);
    std::string value = text ? text : "";
    lua_pop(L, 1);
    return value;
}

inline bool Flag(lua_State* L, const char* key) {
    lua_getfield(L, 1, key);
    const bool value = lua_toboolean(L, -1);
    lua_pop(L, 1);
    return value;
}

inline std::string Signature(const std::string& sig, const std::string& ret) {
    return sig.find("->") == std::string::npos ? sig + " -> " + ret : sig;
}

inline int EntryToString(lua_State* L) {
    std::string line = "[" + Field(L, "group") + "] " + Signature(Field(L, "sig"), Field(L, "ret"));
    if (!Flag(L, "available")) {
        line += Flag(L, "requires_injection") ? "（需注入）" : "（当前模式不可用）";
    }
    line += "  " + Field(L, "desc");
    lua_pushlstring(L, line.data(), line.size());
    return 1;
}

inline void SetToString(lua_State* L, lua_CFunction fn) {
    lua_newtable(L);
    lua_pushcfunction(L, fn);
    lua_setfield(L, -2, "__tostring");
    lua_setmetatable(L, -2);
}

inline void PushEntry(lua_State* L, const LuaApiDoc& doc, bool agent, bool restricted) {
    lua_newtable(L);
    SetText(L, "name", doc.name);
    SetText(L, "canonical_name", CanonicalName(doc.name));
    lua_newtable(L);
    int aliasIndex = 0;
    for (const auto& alias : ApiAliases()) {
        if (alias.second != CanonicalName(doc.name)) continue;
        lua_pushstring(L, alias.first.c_str());
        lua_rawseti(L, -2, ++aliasIndex);
    }
    lua_setfield(L, -2, "aliases");
    SetText(L, "sig", doc.sig);
    SetText(L, "ret", doc.ret);
    SetText(L, "desc", doc.desc);
    SetText(L, "example", doc.example);
    SetText(L, "group", Group(doc.name));
    const bool requiresInjection = RequiresInjection(doc.name);
    SetFlag(L, "requires_injection", requiresInjection);
    SetFlag(L, "available", Available(doc.name, agent, restricted));
    SetToString(L, EntryToString);
}

inline const char* Mode(bool agent) { return agent ? "agent" : "local"; }

inline int CatalogToString(lua_State* L) {
    std::string line = "ATrace Lua API [" + Field(L, "mode") + "]";
    lua_pushlstring(L, line.data(), line.size());
    return 1;
}

inline constexpr const char* kStandardLibraries[] = {
    "base", "coroutine", "string", "table", "math", "io", "os", "package", "debug", "bit", "ffi", "jit"
};

inline constexpr const char* kMcpLibraries[] = {
    "base", "coroutine", "string", "table", "math", "bit", "os（时间）", "ffi"
};

inline const char* kMcpNotes[] = {
    "MCP 本地 Lua 支持普通计算、表、字符串、协程、文本 loadstring 和悬浮窗交互。",
    "MCP 本地模式限制文件 IO、系统命令和动态加载，但可用 FFI；日志仅在本次调用保留。",
    "MCP 本地模式不能调用 readFile/writeFile/fileExists；连接 agent 后由目标进程脚本执行。",
    "执行受时间、指令数和内存限制。目标 API 需要注入并连接 SO 通道。"
};

inline const char* kLocalNotes[] = {
    "本地脚本在 ATrace App 进程中运行，使用 App 的文件访问权限。FFI 也在 App 进程内执行。",
    "本地每次执行使用独立 Lua 状态，日志池在两次执行之间保留。",
    "draw* 画在 App 的悬浮层上（需要开启悬浮窗并授予悬浮权限）；"
    "readFile/writeFile 直连失败会自动走 root。",
    "目标 API 需要先注入目标进程并连接 SO 通道。"
};

inline void PushNotes(lua_State* L, bool agent, bool restricted = false) {
    lua_newtable(L);
    if (!agent) {
        int index = 0;
        for (const auto* note : (restricted ? kMcpNotes : kLocalNotes)) {
            lua_pushstring(L, note);
            lua_rawseti(L, -2, ++index);
        }
        return;
    }
    static const char* notes[] = {
        "这是 LuaJIT：ffi / bit / io / os / package 都可用；"
        "ffi.load(\"libxxx.so\") 能直接调用系统库（不需要编译扩展）",
        "hookCpu/hookFunc 的回调运行在目标线程：只读寄存器/读内存；"
        "ffi、循环、字符串拼接都会分配内存，一律用 call(function() ... end) 投递执行",
        "回调拿到的是 regs（x0-x28/sp/fp/lr），**没有 pc**；要知道函数地址用回调第 2 个参数",
        "read*/write* 会先查 /proc/self/maps：地址检查失败时，读取返回 nil,原因，写入返回 false,原因；"
        "地址参数支持 number / \"0x...\" / lightuserdata / cdata",
        "arm64 堆指针带 TBI tag（高 8 位，如 0xb4...）；read/write/hook 的地址入口"
        "会自动剥离 tag，readPtrHex 返回原始带 tag 值（需要时用 untag()）",
        "Lua 状态在目标进程内**持久**：_G 跨 run_lua 保留；只有重新注入/新 agent 才重置",
        "call() 异步并返回任务 ID，使用 callDone(id) 查询结果。兜底执行线程与目标主线程不同。",
        "普通脚本执行期间持有 Lua 锁，悬浮菜单等待时会暂时释放。"
        "用后续脚本调用 callDone/callStats 查询任务状态。",
        "msleep() 在脚本/回调里会一直持锁，会拖住泵；不要用它轮询 call 结果",
        "scan()/symbols() 返回的是**数组**（#r 就是命中数），另有 count/addrs(symbols) 字段；"
        "scan 按**内存原始字节序**匹配（小端机上 32 位指令要倒着写）",
        "hooks()/hookList() 可列出所有 hook（addr/mode/hits/trampoline）；"
        "replace 模式的 hits 恒 0（仅 instrument 计数）",
        "removeAllHook() 只卸 Lua 层 hook，不会卸 call() 的主线程泵",
        "日志最多保留最近 3000 条（绝对序号不倒退）；API 清单用 api() / help() 查",
        "**回调里 ffi.C.* 也会被硬报错拦住**（LuaJIT 的 ffi.C 成员以前拦不住、调用会直接崩；"
        "已修）。唯一逃生舱是 _G.__atrace_ffi_raw（后果自负）；"
        "回调里要做重活请用 call() 投递。callSync() 立即执行，留在当前线程和回调上下文。",
        "**nativeBacktrace() 会建 Lua 表 = 分配，只能在普通脚本里调**；hook 回调里必须用 "
        "nativeBacktraceInto(预分配 buf)（不建表），再用 nativeFrame(addr) 符号化",
        "draw* 由 App 的悬浮层渲染：命令先攒批，msleep()/脚本结束/drawFlush() 时一次性发过去；"
        "hook 回调里不能调用绘制。drawScreen() 可拿屏幕像素尺寸。",
        "readFile/writeFile 由 App 进程代为执行（App 有存储权限，必要时自动用 root），"
        "所以注入后也能读任意路径、把数据写到 /sdcard/Download；单次上限 512 KiB。",
        "nativeCall 会真的跳进目标地址执行：只支持 ≤8 个整数/指针参数、无 float/double、不处理异常；"
        "地址写错会崩目标。il2cpp_* 这类 C API 用它，普通内存读写优先用 read*/write*。",
    };
    int index = 0;
    for (const auto* note : notes) {
        lua_pushstring(L, note);
        lua_rawseti(L, -2, ++index);
    }
}

using Output = void (*)(const std::string&);

inline void ShowEntry(const LuaApiDoc& doc, bool agent, Output out, bool restricted) {
    std::string signature = Signature(doc.sig, doc.ret);
    if (!agent && RequiresInjection(doc.name)) signature += "（需注入）";
    else if (!Available(doc.name, agent, restricted)) signature += "（当前模式不可用）";
    out(signature);
    std::string aliases;
    for (const auto& alias : ApiAliases()) {
        if (alias.second != CanonicalName(doc.name)) continue;
        aliases += (aliases.empty() ? "兼容别名：" : " / ") + alias.first;
    }
    if (!aliases.empty()) out(aliases);
    out(doc.desc);
    if (*doc.example) out(doc.example);
}

inline void ShowIndex(bool agent, Output out, bool restricted = false) {
    out(std::string("ATrace Lua API · ") + (agent ? "目标进程" : restricted ? "MCP 本地" : "本地"));
    std::string libraries = "标准 LuaJIT 库";
    if (restricted) {
        for (const auto* name : kMcpLibraries) libraries += std::string("  ") + name;
    } else {
        for (const auto* name : kStandardLibraries) libraries += std::string("  ") + name;
    }
    out(libraries);
    for (const auto& group : ApiGroups()) {
        std::string line = group.first + " ·";
        for (const auto& name : group.second) {
            line += " " + name;
            if (!agent && RequiresInjection(name.c_str())) line += "*";
            else if (!Available(name.c_str(), agent, restricted)) line += "!";
        }
        out(line);
    }
    if (!agent) out("* 需要先注入目标进程并连接 SO 通道");
    if (!agent && restricted) out("! MCP 本地模式安全限制，当前不可用");
    out("help('logging') 查分组 · help('print') 查函数 · help('userdata') 查 Java 对象方法");
}

inline int Api(lua_State* L, bool agent, Output out, bool restricted = false) {
    const bool quiet = lua_toboolean(L, 2);
    if (!lua_isnoneornil(L, 1)) {
        const char* name = luaL_checkstring(L, 1);
        const auto* doc = Find(name);
        if (!doc) return luaL_error(L, "api: 没有名为 '%s' 的接口（用 help() 查看分组）", name);
        if (!quiet) ShowEntry(*doc, agent, out, restricted);
        PushEntry(L, *doc, agent, restricted);
        return 1;
    }
    if (!quiet) ShowIndex(agent, out, restricted);
    lua_newtable(L);
    SetText(L, "mode", Mode(agent));
    SetText(L, "engine", agent ? "ATrace LuaJIT (Dobby)" : "ATrace LuaJIT (local)");
    SetFlag(L, "restricted", restricted);
    lua_newtable(L);
    for (const auto& alias : ApiAliases()) SetText(L, alias.first.c_str(), alias.second.c_str());
    lua_setfield(L, -2, "aliases");
    PushNotes(L, agent, restricted);
    lua_setfield(L, -2, "notes");

    lua_newtable(L);
    int index = 0;
    for (const auto& doc : ApiDocs()) {
        PushEntry(L, doc, agent, restricted);
        lua_rawseti(L, -2, ++index);
    }
    lua_setfield(L, -2, "functions");

    lua_newtable(L);
    for (const auto& group : ApiGroups()) {
        lua_newtable(L);
        index = 0;
        for (const auto& name : group.second) {
            lua_pushstring(L, name.c_str());
            lua_rawseti(L, -2, ++index);
        }
        lua_setfield(L, -2, group.first.c_str());
    }
    lua_setfield(L, -2, "groups");

    lua_newtable(L);
    index = 0;
    const auto pushLibraries = [&](const auto& libraries) {
        for (const auto* name : libraries) {
            lua_pushstring(L, name);
            lua_rawseti(L, -2, ++index);
        }
    };
    if (restricted) pushLibraries(kMcpLibraries);
    else pushLibraries(kStandardLibraries);
    lua_setfield(L, -2, "libraries");

    lua_newtable(L);
    index = 0;
    for (const auto& method : UserdataMethods()) {
        lua_newtable(L);
        SetText(L, "sig", method.first.c_str());
        SetText(L, "desc", method.second.c_str());
        SetFlag(L, "requires_injection", true);
        SetFlag(L, "available", agent);
        lua_rawseti(L, -2, ++index);
    }
    lua_setfield(L, -2, "userdata_methods");
    SetToString(L, CatalogToString);
    return 1;
}

inline int Help(lua_State* L, bool agent, Output out, bool restricted = false) {
    if (lua_isnoneornil(L, 1)) {
        ShowIndex(agent, out, restricted);
        if (!agent) for (const auto* note : (restricted ? kMcpNotes : kLocalNotes)) out(note);
        return 0;
    }
    const char* query = luaL_checkstring(L, 1);
    if (const auto* doc = Find(query)) {
        ShowEntry(*doc, agent, out, restricted);
        return 0;
    }
    for (const auto& group : ApiGroups()) {
        if (group.first != query) continue;
        for (const auto& name : group.second) {
            if (const auto* doc = Find(name)) ShowEntry(*doc, agent, out, restricted);
        }
        return 0;
    }
    if (std::strcmp(query, "userdata") == 0) {
        out("Java 对象方法（需注入）");
        for (const auto& method : UserdataMethods()) out(method.first + "  " + method.second);
        return 0;
    }
    return luaL_error(L, "help: 未找到 '%s'（用 help() 查看分组）", query);
}

}  // namespace LuaApiCatalog
