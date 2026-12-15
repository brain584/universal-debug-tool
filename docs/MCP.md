# MCP 使用说明（手机端 / 电脑端）

ATrace 的 MCP 有两条通道。`run_lua` 根据 SO 通道状态选择目标进程或 App 内的 Lua 运行环境。

| 通道 | 端点 | 给谁用 |
| --- | --- | --- |
| 手机本地 MCP | `http://127.0.0.1:28472/mcp`（Streamable HTTP）<br>`http://127.0.0.1:28472/sse`（旧 SSE） | 手机上的 AI App（它们连不了电脑程序） |
| 电脑 stdio 代理 | `tools/atrace_mcp.py` → 经 `adb forward tcp:28471` 转发到 App 的 adb 桥 | 电脑上的 AI 客户端（Claude Desktop / Cursor 等） |

两条 MCP 通道共用手机端目录与实现。参数以运行中的 `inputSchema` 为准，电脑离线缓存可用 `python tools/test_mcp_catalog.py --update-cache` 从手机端源码同步。

## 与手机页面的能力复用

不再提供通用 MCP 工具列表或 JSON 参数执行器。用户直接使用对应页面：

| 能力 | 手机入口与共享实现 |
| --- | --- |
| 搜索 / 改善 / 模糊搜索 | 搜索页，与 MCP 共用 native 搜索引擎和同一结果集；一端新搜索会覆盖另一端结果 |
| 内存 / 模块 | 内存页使用同一 root 内存引擎；UI 额外保留撤回、保存等交互 |
| 注入 / 拉起 | 选项页注入框，与 MCP 共用注入和连接收尾；提供重启、组件、等待时间及高级注入开关。成功后统一尝试连接，旧自动连接开关已替换为说明，可在 SO 通道手动断开 |
| 自动脚本 | 脚本页「注入后脚本」管理固定 autorun；注入框可用路径覆盖或单次跳过；注入失败不运行、成功且连接后只运行一次 |
| Java Hook | 脚本页「Java Hook」安装、按 ID 卸载、查看列表和日志，与 MCP 调用同一 typed 操作层 |
| IL2CPP | 脚本页「IL2CPP」提供类/方法/字段查询、静态字段、调用、对象和字符串操作；仍需用户自行提供外部 Lua 库 |
| 停止 / 取消 | 脚本页「停止 / 任务」提供脚本停止和任务取消，控制请求使用独立后台通道 |
| 硬件断点 | 断点页配置、清除、命中查看及高级设置，MCP 使用同一断点服务；不使用 ptrace 暂停目标 |

这些页面无需开启 MCP 网络通道；目标连接、root 和权限要求仍按操作本身执行。写入、替换、终止、强停重启等会实际改变目标，确认前请核对参数。

## 连接条件

1. 手机 App「选项」页打开 **「MCP 工具通道」**（监听 `127.0.0.1:28471` 与 `28472`）；
2. 电脑端：`adb forward tcp:28471 tcp:28471`（`tools/*.bat` 会自动执行）；
3. 目标进程的 Lua API 需要注入并连接 agent，可通过 `agent_status` 查询连接状态。
4. 注入、断点和目标内存读写等操作需要 root。本地普通 Lua 可以直接执行。

## 一、手机端怎么用

1. 打开 ATrace → 选项页勾选「MCP 工具通道」，状态显示 `监听中 127.0.0.1:28471`；
2. 手机 AI App 里选择「导入 MCP 服务器 JSON」，使用选项页复制的 JSON，或将仓库 `tools/` 中以下样例自行复制到手机后导入：
   - Streamable HTTP：`mcp_local_http.json`（或 `mcp_local_streamable.json`）
   - 旧 SSE：`mcp_local_sse.json`
   （App 面板里也有「复制手机 MCP 导入 JSON」可直接粘贴）
3. 连接成功后 `tools/list` 应看到 **34 个工具**；若报
   `Server's protocol version is not supported`，请升级到 v1.2.0+（服务端已回显客户端协议版本）。

## 二、电脑端怎么用（stdio MCP 代理）

`tools/atrace_mcp.py` 是一个 stdio JSON-RPC 服务，推荐配置（仓库根目录启动）：

```json
{
  "mcpServers": {
    "atrace": {
      "command": "python",
      "args": ["tools/atrace_mcp.py", "--port", "28471"]
    }
  }
}
```

也可把 `args[0]` 换成脚本绝对路径；`tools/mcp_servers.json`、`tools/mcp_servers_typed.json` 是两份现成配置。

可行性自检（不需要 MCP 客户端）：

```bat
python tools\atrace_mcp.py --selftest                :: 手机在线时
python tools\atrace_mcp.py --mode local --selftest   :: 仅电脑诊断，不执行手机工具
```

`auto` 模式离线时 `tools/list` 会使用 `tools/mcp_tools_cache.json` 缓存的手机工具目录，调用时明确提示「手机未连接」，后续请求重新尝试连接。`local` 模式仅暴露电脑诊断 `local_info`，不列出手机工具。传输异常不会自动重放调用，避免重复写入或注入。

## 三、电脑写脚本，手机执行

三种方式，按顺手程度选：

### 1) MCP 工具 `run_lua`（AI 客户端里最常用）

在 AI 客户端里调用 `tools/call`：

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call",
 "params":{"name":"run_lua","arguments":{"script":"print(dump(capabilities(),1))"}}}
```

未连接 agent 时，`run_lua` 在 App 内执行普通 Lua，返回打印内容和 `return` 值。可运行 `print(1 + 2)`、`api()` 或 `help("logging")`。本地 MCP 支持基础语言、表、字符串、数学、位运算、时间函数、协程和只接受 Lua 文本的 `loadstring`。启动 ATrace 悬浮窗后，`prompt`、`luaMenu`、`luaMultiMenu` 可直接在手机上交互。FFI 可用；文件 IO、系统命令和外部模块加载受限，并设有内存及执行预算。已连接时，`run_lua` 在目标进程执行并返回本次输出。

### 2) `tools/atrace_lua.bat`（电脑 cmd 直接写/跑脚本）

**只需要运行这个 .bat**（会自动探测 adb/Python、自动 `adb forward`）：

```bat
tools\atrace_lua.bat                 :: 交互模式：e=IDE 编辑并执行 / t=cmd 逐行写 / r=跑草稿
tools\atrace_lua.bat demo.lua        :: 直接把本地 .lua 推到手机执行（也可把 .lua 拖到 .bat 上）
```

手机不需要开悬浮窗，App 在后台运行即可。

### 3) 手机 App 的「脚本」页

可以直接执行编辑器内容或选择脚本文件。已连接 SO 通道时在目标进程执行，未连接时在 ATrace App 进程运行。见 [Lua 脚本与 API](LUA-API.md)。

## 四、34 个工具一览

| 分组 | 工具 |
| --- | --- |
| 环境 / 进程 | `agent_status`、`list_processes`、`list_modules` |
| 注入 | `inject_pid`、`launch_and_inject`、`get_autorun`、`set_autorun` |
| 内存 | `mem_read`、`mem_write`、`mem_page` |
| 搜索 | `search_start`、`search_status`、`search_page`、`search_refine`、`search_reset`、`fuzzy_start`、`fuzzy_filter` |
| 脚本 / Java | `run_lua`、`il2cpp`、`art_hook`、`art_unhook`、`art_hooks`、`agent_logs` |
| 终止 | `kill`（type=task/script/pid；pid 走 root 引擎，可杀卡死的 agent） |
| 硬件断点 | `bp_status`、`bp_start`、`bp_stop`、`bp_set`、`bp_clear`、`bp_clear_all`、`bp_clear_hits`、`bp_hits`、`bp_java_stack`、`bp_wait` |

### `il2cpp` 工具

`il2cpp` 是 IL2CPP 反射脚本的调用封装：先 `readFile(lib)` 加载用户提供的 `il2cpp.lua`，再执行 `cmd`。**仓库不内置该外部脚本**，使用前须自行放置兼容脚本并通过 `lib` 指定路径；默认路径只是历史开发环境的值。需要已注入并连接 SO 通道（`nativeCall` 不可用于本地模式）。

```json
{"name":"il2cpp","arguments":{"cmd":"find","class":"Player"}}
```

| `cmd` | 作用 | 主要参数 |
| --- | --- | --- |
| `init` | 找 `il2cpp_*` 符号并打印 domain/assembly 列表 | — |
| `find` | 按短名或「命名空间.类名」查类 | `class` |
| `methods` / `fields` | 列方法 / 字段（含 methodPtr / offset） | `class` |
| `getstatic` / `setstatic` | 读 / 写静态字段 | `class`、`field`、`value`（set） |
| `invoke` | 调用方法 | `class`、`method`、`args`（Lua 字面量列表）、`argc`（可选重载数量） |
| `new` | `il2cpp_object_new` 建对象 | `class` |
| `string` | 建 C# string 并回读校验 | `text` |
| `eval` | 在已 `init` 的 `M` 库上执行自定义 Lua | `script` |

脚本库路径默认 `/storage/emulated/0/rbwork/il2cpp.lua`(il2cpp解析脚本请自行编写，本项目不提供任何可以直接攻击的脚本)，可用 `lib` 参数覆盖；`eval` 里可直接用 `M`（库对象）、`H()`（十六进制格式化）和普通的 Lua API。

### 无 ptrace 的条件命中过滤

断点页「条件与采样（高级）」和 MCP `bp_set` 的 `condition` 使用同一服务。条件在 HIT / CAPTURE 记录前判断，**不暂停目标线程，不引入 ptrace**。例如：

```json
{"name":"bp_set","arguments":{"addr":"0x12345678","type":"x","len":4,"condition":"count%64==0&&x0==1"}}
```

- 支持 `==` / `!=` / `>=` / `<=` / `>` / `<`；计数 `count`、`count%N`、ARM64 寄存器、`mem:x1+0x18:4` 内存值，条件用 `&&` 连接，不含空格。内存长度为 1/2/4/8 字节，小端无符号比较。
- `condition` 空串清除条件；省略时 MCP 保留该地址已有条件。断点页添加时使用其高级设置中的条件。按地址管理，修改条件会重置该配置的 observed/matched。
- `count` / `observed` 是配置以来服务**已消费的 perf 样本**，不代表实际全部 CPU 触发数，可能丢样。`matched` 在条件通过后、HIT 限速前累计；内存条件是服务读取时的非冻结快照，不能保证命中瞬间值。
- `bp_status` 可带 `addr`（地址表达式）只读查询该断点条件、采样配置、observed/matched/输出限速丢弃数，无需重新安装。
- 配置与安装使用服务 token ACK；超时不代表服务未执行，请先查询，不要盲目重复提交。条件、采样、安装是多步操作，后一步失败不会回滚前一步；错误会明确提示部分应用。重装会移除旧断点，安装失败可能不再保留旧配置。返回 `threads=N failed=M` 表示线程安装覆盖情况，部分线程失败、perf 内核丢样和输出限速仍是固有限制。

### 命中采样

启动对应目标的断点服务后，`bp_set` 可同时配置采样。以下参数以自有测试进程的执行断点为例。

```json
{"addr":"0x12345678","type":"x","len":4,"capture_reg":"x0","capture_offset":"0x20","capture_size":64,"capture_condition":"count>=512"}
```

`capture_condition` 用于过滤高频缓冲调用，语法见 [Lua API 文档](LUA-API.md#硬件断点命中采样)。等待命中后用 `run_lua` 执行 `bpLogs(100)` 或 `logAll()`；`bpLogs(max, skip)` 可分页读取最近 4096 条。`bp_clear_hits` 清空命中和快照，保留断点与采样配置。


## 五、常见问题

| 现象 | 处理 |
| --- | --- |
| `Server's protocol version is not supported` | 升级到 v1.2.0+（服务端回显客户端协议版本） |
| `手机未连接，工具 xxx 暂不可用` | 插 USB、开「MCP 工具通道」、`adb forward tcp:28471 tcp:28471` |
| 工具调用都报 agent 未连接 | 先 `inject_pid` 注入并确认 `agent_status` 已连接 |
| 电脑端看不到工具（只有 1 个） | 老版本回退逻辑；v1.2.0+ 会读 `mcp_tools_cache.json` 缓存 |
| 手机 AI App 连不上 28472 | 确认 ATrace 在后台运行、MCP 通道已开、App 未被系统冻结 |
