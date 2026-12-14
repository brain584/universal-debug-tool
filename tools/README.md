# ATrace 电脑端工具

电脑端工具只负责编辑、协议转发与配置；设备操作实际在 Android 上执行。当前版本为 **1.2.1**。完整工具清单、参数与手机接入见 [MCP 使用说明](../docs/MCP.md)，Lua 接口见 [Lua API](../docs/LUA-API.md)。

## 入口与前置条件

| 文件 | 用途 |
| --- | --- |
| `atrace_lua.bat` / `atrace_lua.py` | 电脑编辑、上传并执行目标进程 Lua |
| `atrace_mcp.py` | stdio MCP 代理，动态转发手机工具 |
| `atrace_mcp_test.bat` | MCP 握手、工具目录和调用自检 |
| `mcp_verify.py` | 指定测试地址的读写回读验证（会修改内存，仅用于授权测试进程） |
| `pc_config.py` | 共享 adb/Python/端口/IDE 配置与探测 |
| `mcp_tools_cache.json` | 手机断开时使用的工具目录缓存，不是电脑本地调试实现 |
| `mcp_local_*.json` | 手机 AI 客户端连接 HTTP/SSE 的配置样例 |

- 电脑安装 Python 3 与 adb；`adb devices` 应能看到手机。
- 手机运行 ATrace，并在「选项」开启相应的电脑脚本或 MCP 通道。
- `adb forward tcp:28471 tcp:28471`；批处理入口会尝试自动设置。
- 目标脚本桥需要注入并连接 agent；MCP `run_lua` 未连接 agent 时可在 **手机 App 内**执行受限 Lua。目标内存、注入和断点等仍需要设备 root，电脑本身无需 root。
- 手机用户直接使用搜索、内存、断点、选项与脚本等对应页面；Java Hook、IL2CPP、注入后脚本和停止/任务已整合进脚本页，复用 MCP 的实际操作实现，而不是通用工具目录。无需电脑、AI 客户端或开启网络通道。

## 电脑写 Lua，手机执行

```bat
tools\atrace_lua.bat                 :: 交互模式
tools\atrace_lua.bat demo.lua        :: 上传执行（也可拖拽 .lua 到 .bat）
python tools\atrace_lua.py demo.lua --edit
```

交互命令：`e` 用 IDE 编辑，`t` 逐行输入（单独一行 `.` 结束），`r` 执行手机草稿，`v` 看草稿，`p <文件>` / `g <文件>` 上传/下载，`m` / `m all` 查询模块，`l` 拉日志，`cfg` 看配置，`info` 看连接，`q` 退出。具体支持参数以 `--help` 为准。

上传会覆盖手机脚本草稿 `last.lua`，客户端会先备份到 `tools/script_backups/`（保留最近 20 份）。`{{AGENT}}` 与 `{{MODULES}}` 仅在电脑上传前展开，手机编辑器不自动替换；无法解析时拒绝上传。不要硬编码每次注入都可能变化的 memfd 模块名。

Lua 查询：`help()` 查组、`help("getBase")` 查单项、`api(nil, true)` 返回结构化目录。目标模式可用 `maps()`、`moduleInfo()`、`symbols()` 等模块接口，并非只有 `getBase()`。

## MCP 连接

### 电脑 stdio

在仓库根目录启动客户端，或将脚本参数改为绝对路径：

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

`--mode phone` 只连接手机；`--mode auto` 优先连接手机，断开时用缓存目录，后续请求会重新尝试连接；`--mode local` 仅暴露电脑端 `local_info`，**不列出或模拟执行手机工具**。auto 离线时手机工具调用会明确报未连接，不自动重放可能有副作用的调用。

```bat
python tools\atrace_mcp.py --selftest
python tools\atrace_mcp.py --mode local --selftest
python tools\mcp_verify.py --mcp tools\atrace_mcp.py --pid <授权测试pid> --addr <测试地址> --value 1000
```

离线自检只证明代理协议和缓存可读，不能证明设备工具执行正常。

### 手机 HTTP / SSE

打开「MCP 工具通道」，连接 `http://127.0.0.1:28472/mcp`（Streamable HTTP）或 `http://127.0.0.1:28472/sse`（旧 SSE）。可从选项页复制导入 JSON，或使用本目录的配置样例。不要把 28471 的自定义 adb 桥当作 HTTP MCP 端点；配置文件若要在手机文件选择器中导入，需自行复制到手机。

## 环境与常见问题

配置优先读取自动生成的 `pc_config.ini`；失效路径会重新探测。可用 `python tools/atrace_lua.py --show-config` 查看，`--reset-config` 重置。

| 现象 | 检查 |
| --- | --- |
| 连不上 28471 | 手机 App 是否运行、相应通道是否开启、adb 与 forward 是否正常 |
| 目标接口报未连接 | 注入并连接正确的目标；目标重启后须重新注入 |
| 手机 AI 连不上 28472 | MCP 开关、App 是否被系统冻结、客户端传输类型 |
| 离线仍列出工具但无法调用 | 这是缓存目录，不代表手机在线 |
| `getBase("libagent.so")` 返回 0 | agent 可能以 memfd 加载，用模块查询或电脑占位符 |
| `.bat` 乱码/不是内部命令 | 批处理须保持 ASCII + CRLF；中文提示放 Python 中 |

桥随 App 进程存活，未实现常驻前台服务。不要 hook `malloc`、`clock_gettime`、锁函数等工具运行时依赖的高频函数；只在自有或授权测试进程执行内存写入、终止进程与 hook。
