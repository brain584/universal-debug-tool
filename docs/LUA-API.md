# ATrace Lua 脚本与 API

## 本地运行与目标进程运行

| 入口 | 执行位置 | 可用能力 |
| --- | --- | --- |
| 手机悬浮窗「脚本」页直接执行或选择脚本文件，SO 通道未连接 | ATrace App 进程，每次执行独立 Lua 状态 | LuaJIT 标准库、输出与日志、Lua 工具、帮助与模式查询 |
| 手机「脚本」页，SO 通道已连接 | agent 所在的目标进程，Lua 状态跨执行保留 | LuaJIT 标准库和全部 ATrace API |
| 电脑脚本桥、SO 已连接时的 MCP `run_lua`、注入后自动执行 | agent 所在的目标进程 | 需要注入并连上 agent。见 [MCP 使用说明](MCP.md) |
| MCP `run_lua`，SO 通道未连接 | ATrace App 进程，每次执行独立 Lua 状态 | 普通 Lua、基础库、FFI 和帮助。文件 IO、系统命令和外部模块加载受限 |

三个入口都使用 LuaJIT（Lua 5.1 语法）。以下标准库说明适用于手机脚本页与目标进程模式。`string`、`table`、`math`、`coroutine`、`io`、`os`、`package`、`debug`、`bit`、`jit` 和 `require("ffi")` 均可用。文件访问和 FFI 以当前运行进程的权限与地址空间为准。只运行信任的脚本。

本地脚本调用模块、目标内存、Hook、Java/ART 等目标接口时，会抛出带函数名的 Lua 错误，提示先注入并连接 SO 通道。可用 `pcall` 捕获。拼错或未定义的全局名按 Lua 规则返回 `nil`。`luaMenu`、`luaMultiMenu` 和 `prompt` 在本地和目标模式都可用，需要开启 ATrace 悬浮窗。

## 在脚本里查接口

| 命令 | 用途 |
| --- | --- |
| `help()` | 显示当前运行模式、标准库和可用于查询的英文分组名 |
| `help("logging")` | 查看一整组的签名、用途和示例 |
| `help("getBase")` | 查看单个接口及其注入要求 |
| `help("userdata")` | 查看 Java userdata 的方法 |
| `api()` | 在输出区显示分组目录，同时返回结构化表，包含 `mode`、`restricted`、`engine`、`libraries`、`groups`、`functions`、`notes` 和 `userdata_methods` |
| `api("getBase")` | 显示并返回单项说明，包含 `name`、`sig`、`ret`、`desc`、`example`、`group`、`requires_injection` 和 `available` |
| `api(nil, true)` / `api("getBase", true)` | 只返回表，适合在脚本里处理结果 |
| `capabilities()` | 查看运行模式和引擎能力，`api_count` 是目录条数，`available_api_count` 是当前模式可用条数 |

`available` 表示接口在当前执行模式中可调用。目标侧 ART 初始化、参数有效性和权限由各接口单独检查；未知接口不视为可用，受限本地模式的文件接口不可用。

### 规范名与兼容别名

本地与 agent 共用目录和别名注册表，不必为不同入口记忆不同的函数拼写。推荐使用目录中的规范名；旧脚本名字（例如 `hookfunc`、`hookCPU`、`removehook`、`remove_all_hook`、`drawCicle`）继续兼容。`help("别名")` 和 `api("别名", true)` 可直接查询对应接口，返回项的 `canonical_name` 指向规范名，`aliases` 列出兼容名；`api(nil, true).aliases` 提供别名映射。旧目录字段仍保留，不要以固定条数判断版本能力，按 `available` / `canonical_name` 判断。

帮助目录用 `*` 标示需要注入的接口，用 `!` 标示受限模式不可用的接口。`tools/lua_api_probe.lua` 是无固定地址、不会安装 hook 的一致性探针，可分别在脚本页本地、MCP 本地和 agent 模式运行。它只验证目录/别名与安全查询，不能替代真机调试功能验收。

## 1. 通用工具

三种运行环境都可用 `print`、`log`、`logAll`、`clearLogBuffer`、`dump`、`msleep`、`hexOf`、`u64`、`untag` 和 `callSync`。`ptrOf` 在三种运行环境都可用（依赖 FFI）。MCP 本地的 `loadstring` 只接受 Lua 文本。脚本页的本地日志池在两次执行之间保留最近 3000 条，注入成功或调用 `clearLogBuffer()` 时清空。MCP 的本地日志仅在本次执行内保留。`print` 和 `help` 的输出不进这个日志池。

```lua
local data = {3, 1, 2}
table.sort(data)
print(table.concat(data, ", "))
print(api(nil, true).mode)
help("logging")
print(#data, hexOf(42))
```

下文的目标进程调试接口需先注入并连接 SO 通道。`whoami()`、`selfInfo()`、`artStatus()` 和 `artVmState()` 可查看实际目标及其 ART 状态。

## 2. 模块 / 符号 / 扫描

```lua
getBase(name) -> number                  -- 模块基址（未加载返回 0）
clearBase([name]) -> boolean
moduleInfo(name) -> table | nil, err               -- {name,path,base,size,segments=[...]}
symbols(name[, pattern]) -> array        -- {name, offset, addr, size, type}
symbol(name[, module]) -> number | nil, err         -- 注意：name 在前、module 在后
scan(name, hex[, mask]) -> array         -- 模块段内字节扫描
scanRange(start, stop, hex[, mask])      -- 任意可读区间扫描
maps() -> array                          -- {start, stop, size, perms, path, ...}
```

```lua
local base = moduleInfo("libc.so").base
print(string.format("0x%x", symbol("getpid", "libc.so")))

-- AOB 扫描（小端：指令 0x90000008 的字节是 08 00 00 90）
for _, a in ipairs(scan("libtutorial.so", "08 00 00 90")) do print(hexOf(a)) end

-- 扫堆
for _, r in ipairs(maps()) do
  if tostring(r.path):find("dalvik") then
    local hits = scanRange(r.start, r.stop, "c0 03 5f d6")   -- ret
    if #hits > 0 then print(#hits, "hits in", r.path) end
  end
end
```

> `scan` 会跳过 >64MB 的段；`scanRange` 稀疏 ~855MB/s、带掩码 ~1.6GB/s，
> 全零高密度场景会降到 ~17MB/s。

## 3. 内存读

```lua
readU8/I8/U16/I16/U32/I32(addr) -> number
readU64/I64(addr) -> number|"0x..."       -- 超 2^53 给字符串
readU64Num/I64Num(addr) -> number         -- 恒 number（可能丢精度）
readQwordHex(addr) -> "0x..."             -- 精确位串
readPtr/readPtrNum(addr) -> number        -- 自动剥 TBI tag
readPtrHex(addr) -> "0x..."               -- 带 tag 原值
readFloat/readDouble(addr) -> number
readBytes(addr, len) -> string            -- len ≤ 65536
readString(addr[, maxlen]) -> string
hexOf(x) / ptrOf(x) / u64(x) / untag(x)
```

```lua
local p = readPtrNum(base + 0x650d8)
print(readI32(p))
print(hexOf(p), untag(readPtrHex(p)))
```

## 4. 内存写 / 校验 / 导出

```lua
writeByte/Dword/Qword/Float/Double(addr, v) -> boolean
writePtr(addr, ptr) -> boolean
writeBytes(addr, s) -> boolean
writeString(addr, s[, with_nul]) -> boolean
verify(addr, hex[, mask]) -> true | false, offset, reason
dumpToFile(addr, len, path) -> true, bytes | nil, err
```

```lua
writeDword(ptr, 8888)
print(verify(ptr, "b8 22 00 00"))
dumpToFile(moduleInfo("libc.so").base, 4096, "/data/data/<pkg>/files/head.bin")
```

## 5. 原生 hook

```lua
hookFunc(addr, fn) -> handle            -- instrument：原函数照常执行
hookFunc(addr, nativeAddr) -> handle    -- replace：整体替换
   handle = { addr, orig, trampoline, mode, :remove(), :hits(), :call_original(...) }
hookCpu(addr, fn) -> nil                -- 同 instrument（老写法）
removeHook(addr) / removeAllHook() / hooks()
hookAfter(addr, fn) -> id               -- 返回后回调：ctx.args[1..8], ctx.ret
afterHooks() / removeAfter(id)
regsOf(regs) -> {x0..x28, sp, fp, lr}
setReg(regs, name, value)
```

```lua
-- 观察调用次数
local h = hookFunc(base + m["openat"], function(regs, a)
  _G.n = (_G.n or 0) + 1
end)
print(h:hits()); h:remove()

-- 改返回值：直接挂现成 gadget（mov w0,wzr; ret），别造 RWX 页
local zero = scan("libc.so", "e0 03 1f 2a c0 03 5f d6")[1]
hookFunc(base + m["ptrace"], zero)

-- 看/改返回值
local id = hookAfter(base + m["getpid"], function(ctx)
  print("ret =", ctx.ret)
  return 12898
end)
removeAfter(id)
```

**铁律**：
- 回调里不能 `ffi.*` / 建表 / 拼字符串（会硬报错或崩溃）
- 不能从 Lua 调被 hook 的函数（重入必崩）
- replace 桩必须是原生地址，`hits()` 恒 0
- `hookAfter` 与 `hookFunc` 不能挂同一 target
- 高热函数别挂 Lua 回调

### nativeCall(addr, a1[, a2 ... a8])

按 C ABI 直接调用任意原生函数，返回 x0 的 uint64。适合 `il2cpp_*` 这类只吃指针/整数的 C API（不需要 `ffi.cdef`/`ffi.new`，也避免 ffi 在回调上下文里的限制）：

```lua
local class = nativeCall(classFromName, 0)          -- il2cpp_class_from_name(image, ns, name)
local obj   = nativeCall(objectNew, class)          -- il2cpp_object_new(class)
print(hexOf(obj))
```

参数规则：

| Lua 类型 | 传参 |
|---|---|
| number | 按 uint64 整数传（负数会符号扩展） |
| string | **传字符串首地址**（`"0x1234"` 不会解析成数字；要传数值地址请用 number/`ptrOf`） |
| lightuserdata / cdata | 传指针 |
| boolean | 1 / 0 |
| nil | 0 |

返回值：≤ 2^53 返回 number；超过返回 `"0x..."` 字符串（用 `u64()` / `hexOf()` 继续处理）。

限制与风险：

- 最多 8 个参数；**不支持 float/double 参数或返回值**、不支持结构体返回/9 个以上参数/变参；
- 不处理 C++ 异常，也不等异步回调；
- **会真的跳到该地址执行**：地址必须可信，写错会直接把目标进程打崩；
- 不要在 hook 回调里调用（回调上下文重入原生代码容易破坏现场），需要时用 `call()` 投递；
- 需要先注入并连接 agent；本地模式不可用（`help()` 里带 `*`）。

## 6. 栈回溯

```lua
nativeBacktrace([maxDepth]) -> array        -- {addr, module, offset, symbol}
nativeBacktraceInto(buf, max) -> count      -- 只填 PC，回调内使用（buf 必须预先分配）
nativeFrame(addr) -> {addr, module, offset, symbol}
javaStackTrace([maxDepth]) -> array         -- 当前 Java 线程栈
javaThreadStack([tid][, maxDepth]) -> array -- 任意 Java 线程（可传断点命中的 tid）
```

```lua
_G.BUF = ffi.new("uint64_t[64]")
hookFunc(addr, function(regs, a)
  if _G.N < 0 then _G.N = nativeBacktraceInto(_G.BUF, 64) end
end)

for i = 0, _G.N - 1 do
  local f = nativeFrame(tonumber(_G.BUF[i]))
  print(f.module, string.format("+0x%x", f.offset), f.symbol)
end

for _, fr in ipairs(javaStackTrace(12)) do print(fr.text) end
```

> `nativeBacktraceInto` 收集地址，符号解析由 `nativeFrame` 完成。采集仍可能走 `_Unwind_Backtrace` 兜底，回调中应避免依赖展开路径。

## 7. ART / Java hook

```lua
artHook(class, method[, signature], fn) -> id | nil, err
   ctx = { id, this, args, signature }
   return nil  = 透传（调原方法）
   return 值   = 覆盖返回值（void 方法返回任意非 nil = 跳过原方法）
artHookAll(class, namePattern, fn)
artUnhook(id) -> boolean
artHooks() -> array
```

```lua
-- 拦截检测线程
artHook("com.example.crc_test.MainActivity$detectRunnable$1", "run", function(ctx)
  return true
end)

-- 拿对象
artHook("...MainActivity", "onResume", "()V", function(ctx)
  _G.ACT = ctx.this
  return nil
end)

local res = artHookAll("...MainActivity", "^on", function(ctx) return nil end)
```

> `artHook` 只能挂**本类声明**的方法；继承来的方法会 `method not found`。

## 8. Java 对象 / 类 / 值

```lua
javaFindClass(name) -> userdata | nil, err
javaNew(class, sig, ...) -> userdata | nil, err
javaCallStatic(class, method, sig, ...) -> value
javaGetStatic(class, name, sig) -> value | nil, err
javaSetStatic(class, name, sig, value) -> true | nil, err
javaFields(obj[, includeSuper]) -> array
javaDump(obj[, maxDepth]) -> string       -- 递归 + 环检测，默认深度 1，上限 4
javaString(s) / javaBox(v) / javaValue(v)
obj:call(name, sig, ...) / obj:getField / obj:setField / obj:className() / obj[i] / obj:len()
```

```lua
local cls = javaFindClass("me.hd.ggtutorial.ui.activity.MainActivity")
print(javaGetStatic("android.os.Build$VERSION", "SDK_INT", "I"))
javaSetStatic("me.hd.ggtutorial.BuildConfig", "DEBUG", "Z", true)

local hm = javaNew("java.util.HashMap", "()V")
hm:call("put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", "k1", "v1")
print(javaDump(hm, 2))
print(#javaFields(hm, true))

print(javaString("hello"):call("length", "()I"))
print(javaValue(javaBox(42)))
```

> Java 数组从 **0** 开始。`arr:len()` 或 `arr:length()` 获取长度。`arr[i]` 越界返回 `nil`，`arr:get(i)` 越界返回 `nil, err`。

## 9. 目标任务

```lua
call(fn) -> id            -- 排队到目标主线程（eglSwapBuffers / ALooper），兜底线程非主线程
callDone(id) -> true | false, err | nil, "pending"/"unknown id"
callStats() -> {pending, done, last_err}
callSync(fn, ...) -> ... | nil,err -- 在当前脚本线程立即执行 Lua 函数

```

```lua
call(function() _G.NBT = nativeBacktrace(10) end)   -- run_lua 期间持锁，下个脚本再读结果
local v = callSync(function(a) return a * 2 end, 21)  -- 42
```

`callSync` 立即执行 Lua 函数，并使用当前线程。如果在回调里调用，仍处于原回调上下文。本地也可调用。`call`、`callDone` 和 `callStats` 依赖目标任务队列。

## 10. 日志（print / log / logAll / clearLogBuffer）

```lua
print(...)                 -> nil      -- 只打印一次，**不进**日志池
log(text...)               -> string   -- 打印一次 + 进日志池，返回格式化后的整行
log(nil, n)                -> string|nil -- 查询模式：输出第 n 条日志
logAll()                   -> string   -- 输出脚本日志和断点快照，返回同样的文本
clearLogBuffer()           -> number   -- 清空脚本日志和断点快照，返回脚本日志条数
```

日志池格式固定：`[时间戳]文本 第x条日志`，例如
`[14:03:27]生命值已锁定 第3条日志`。

```lua
log("脚本启动")            -- [14:03:27]脚本启动 第1条日志
log("进入主菜单")          -- [14:03:28]进入主菜单 第2条日志
log(nil, 1)               -- 输出第 1 条
logAll()                  -- 全量回看，也返回文本
clearLogBuffer()          -- 清空，编号从 1 重新开始
```

> agent 会将输出实时推给脚本页，并随执行结果返回。本地模式在脚本执行结束后显示输出，也会显示脚本的 `return` 值。两种模式都可用 `print` 显示值。

### 硬件断点命中采样

启动断点服务后，用 `bpCapture(addr, reg, offset, size[, condition])` 配置采样。可在下断前配置，也可修改已有断点的配置。ARM64 支持 `x0`–`x30`、`fp`、`lr`、`sp`、`pc`。偏移可为负值。长度为 1–1024 字节，设为 0 时停采。

`condition` 可选，只在条件成立时采样，用来过滤高频缓冲调用。原子之间用 `&&` 或 `;` 连接，全部成立才采样：

| 条件 | 含义 |
| --- | --- |
| `count>=512` | 该断点第 512 次命中起 |
| `count%64==0` | 每 64 次命中采一次 |
| `x0>=0x1000` | 寄存器比较（`== != >= <= > <`） |
| `mem:x1+0x18:4==0x7f454c46` | 读 `[x1+0x18]` 的 4 字节小端值比较 |
| `count>=512&&x0==1` | 组合条件 |

```lua
-- 只在这个函数第 512 次调用后、且 x0 非零时采样
print(bpCapture("0x12345678", "x0", 0x20, 64, "count>=512&&x0!=0"))
```

命中后执行 `logAll()` 或 `bpLogs()`。每条 `CAPTURE` 包含 PID、TID、断点地址 `bp`、命中 PC、命中时间 `time_ns`、读取结束时间 `copied_ns`、寄存器快照 `regs`、请求长度 `requested`、实际长度 `actual`、读取状态 `status` 和十六进制字节串 `data`。

`bpLogs([max[, skip]])` 分页读取，按 seq 从旧到新，`max` 默认 200、上限 4096，`skip` 跳过最新 N 条。每个地址最多保留 4096 条，最多 16 个地址，总预算 8 MiB。每个断点每秒最多记录 200 条，超出计入 `rate_dropped`。`logAll()` 返回最近约 200 条；更大范围用 `bpLogs`。`clearLogBuffer()` 清空记录并保留采样配置。App 本地脚本直接读取断点服务的记录；连接 agent 时只返回该 agent 所在 PID 的记录。


## 11. 悬浮菜单 / 输入框（阻塞式）

```lua
luaMenu(options[, default[, title]])        -> number|nil   -- 单选，返回 1..N
luaMultiMenu(options[, title])              -> table|nil    -- 多选，{[1]=true,[3]=true}
prompt(names[, defaults[, types]])          -> table|nil    -- 输入框，GG gg.prompt 同形参
```

`luaMenu` 和 `luaMultiMenu` 显示可拖动的小方块，点开后可选择。`prompt` 直接显示输入框。等待期间只阻塞脚本线程。

```lua
local choice = luaMenu({"继续", "取消"}, 1, "请选择")
local selected = luaMultiMenu({"选项一", "选项二"}, "多选")
local values = prompt({"名称", "数量"}, {"苹果", "3"}, {"text", "number"})
if values then print(values[1], values[2]) end
```

启动 ATrace 悬浮窗并授予权限后，本地可直接调用这三个接口。取消或超时返回 `nil`。本地每次交互最多等待 45 秒。MCP 本地脚本的多次交互共用这 45 秒，等待用户操作的时间从脚本执行预算中扣除。关闭悬浮窗会取消等待中的本地交互。

## 12. 终止（kill）

```lua
kill(type, target) -> boolean[, msg]
```

- `kill("task", id)`（需连接 agent）：取消**排队中的主线程任务**（`call()` 返回的 id；`0` = 全部）。返回 `true, 取消条数`
- `kill("script")`：结束当前脚本（本地和目标模式均以 Lua 错误结束）
- `kill("pid", pid)`（需连接 agent）：杀进程（本进程会直接退出；杀别的进程需要对应权限，一般用 MCP/悬浮窗的 `kill` 走 root 引擎）

```lua
local id = call(function() ... end)
kill("task", id)        -- 只取消这一个
kill("task", 0)         -- 清空队列
```

## 13. 脚本绘制（悬浮层）

```lua
drawText(x, y, text[, size[, color]])             -> true|nil,err
drawLine(x1, y1, x2, y2[, width[, color]])        -> true|nil,err
drawBox(x, y, w, h[, color[, filled[, width]]])   -> true|nil,err
drawCircle(cx, cy, r[, color[, filled[, width]]]) -> true|nil,err   -- drawCicle 是兼容别名
drawPoint(x, y[, size[, color]])                  -> true|nil,err
drawClear()                                       -> true
drawFlush()                                       -> true
drawScreen()                                      -> w, h, density
```

- 坐标单位是**屏幕像素**（先用 `drawScreen()` 取宽高），文字 `(x,y)` 是左上角。
- 颜色支持 `0xAARRGGBB` 数字或 `"#RRGGBB"` / `"#AARRGGBB"` 字符串；缺省半透明红。
- 需要在 ATrace 里开启悬浮窗并授予悬浮权限。绘图层全屏透明、画在目标上面，**不拦截触摸**。
- 本地模式与注入模式的命令都会先攒批：`msleep()` / 等菜单 / 脚本结束 / `drawFlush()` 时一次性提交（本地模式是每帧一次批量 JNI）。动画循环请写成 `drawClear()` + 绘制 + `msleep(16)`；不睡又要立刻显示时，画完调一次 `drawFlush()`。
- `hook` 回调里不能调用绘制接口（会报错），需要的话用 `call()` 投递。

```lua
local w, h, d = drawScreen()
while true do
  drawClear()
  drawText(20, 40, "screen " .. w .. "x" .. h, 14 * d, 0xFFFFFFFF)
  drawBox(w/2 - 100, h/2 - 60, 200, 120, 0xFF00FF00)
  msleep(16)
end
```

## 14. 文件读写（注入后也能落盘）

```lua
readFile(path[, offset[, size]])   -> data, nil, truncated | nil,err
writeFile(path, data[, append])    -> true, bytes | nil,err
fileExists(path)                   -> boolean
```

- **由 App 进程执行**：App 先按自己的存储权限直连，失败再自动走 root。所以注入到目标进程后，也能读任意路径、把抓到的数据写进 `/sdcard/Download`（目标进程本身没有这些权限）。
- 单次最多 512 KiB；大文件用 `offset` 分段读、`append` 分段写。
- 本地脚本同样可用（App 权限 + root 回退）；MCP 本地模式禁止文件读写（安全限制），连接 agent 后由目标进程脚本执行。
- 路径建议写绝对路径。

```lua
-- 注入脚本里把抓到的数据落盘
local body = readString(ptr, 4096)   -- 从目标内存读
if body then
  writeFile("/sdcard/Download/atrace_capture.bin", body)
end
```

## 15. 完整实战模板

```lua
-- ① 自检
dump(capabilities(), 1)

-- ② 找类
local cls = javaFindClass("com.example.crc_test.MainActivity$detectRunnable$1")

-- ③ 干掉检测线程
artHook("com.example.crc_test.MainActivity$detectRunnable$1", "run", function(ctx)
  return true
end)

-- ④ 拿对象看状态
artHook("me.hd.ggtutorial.ui.activity.MainActivity", "onResume", "()V", function(ctx)
  if not _G.ACT then
    _G.ACT = ctx.this
    _G.SNAP = javaDump(ctx.this, 1)
  end
  return nil
end)
```

## hookDefer（hook 回调的派发模式）

```lua
local defer, dropped, queued = hookDefer()      -- 查询当前模式
hookDefer(false)                                 -- 关闭延迟派发（回到同步）
hookDefer(true)                                  -- 重新开启（默认）
```

**默认 `true`（延迟派发）**

- 目标线程（游戏线程/渲染线程）上**只做一件事**：把函数入口的寄存器快照写进
  无锁环形队列（4096 条），立刻返回，不进 Lua VM、不取锁；
- 真正的 Lua 回调由 agent 的泵线程（20 ms 一次）或下一次 `run_lua` 开始时回放；
- 好处：游戏线程不会被 Lua 卡住；回调也不再在"错误的线程 + 错误的上下文"里
  调用 `read*/call/regsOf`；
- 代价：回调是**异步**的（这一帧抓到的参数，大约下一 tick 才在 Lua 里看到），
  并且回调里用 `setReg` 改寄存器**不会**影响真实寄存器。

**`hookDefer(false)`（同步）**

回调仍在目标线程执行，但**拿不到 VM 锁（2 ms）就丢弃这次命中**并计数，
不再无限阻塞游戏线程。只有"必须在回调里改参数、且要求立刻生效"时才需要关掉。

队列满了或抢锁失败都会计入返回的第 2 个值（丢弃数），第 3 个值是当前积压。
