package com.Alive.Trace.overlay

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 *
 * ## 它是什么
 * 手机侧真正"干活"的那一层：把 ATrace 已有能力包成**可被电脑调用**的工具。
 * 电脑端的 stdio MCP 服务（`tools/atrace_mcp.py`）把 MCP 协议的
 * `tools/list` / `tools/call` 映射到本类的 `TOOL_LIST` / `TOOL_CALL` 两个命令上，
 * 于是「电脑的 AI/编辑器能调用手机工具」不需要另开端口，也不需要在电脑上装 Android SDK。
 *
 * ## 与「手机本地 MCP」的关系
 * 用户要求：USB 连着 → 电脑 MCP 调手机工具；没连 USB → 可以走本地。
 * 本类同时供手机工具界面与桥接调用；无需 USB 即可从手机界面执行。
 * 电脑代理的 `--mode local` 只提供 local_info；auto 离线展示缓存，后续请求重连。
 *
 * ## 为什么用 org.json
 * Android 自带 `org.json`，不用为了一个 JSON 解析引入第三方依赖，
 * 也不会和项目现有依赖冲突。
 */
object McpTools {
    private const val MAX_LOCAL_LUA_CHARS = 256 * 1024

    // UI、手机桥与 MCP 代理共享目录；只构建一次，不向调用方暴露可变 JSON 对象。
    private val catalogJson: String by lazy { buildCatalogJson() }
    private val requiredArguments: Map<String, List<String>> by lazy {
        val catalog = JSONArray(catalogJson)
        (0 until catalog.length()).associate { i ->
            val tool = catalog.getJSONObject(i)
            val required = tool.getJSONObject("inputSchema").getJSONArray("required")
            tool.getString("name") to (0 until required.length()).map { required.getString(it) }
        }
    }

    /** tools/list 的返回：MCP 规范的 JSON 数组（name / description / inputSchema）。 */
    fun listJson(): String = catalogJson

    private fun buildCatalogJson(): String {
        fun schema(vararg props: Pair<String, String>, required: List<String>): JSONObject {
            val p = JSONObject()
            for ((k, t) in props) p.put(k, JSONObject().put("type", t))
            return JSONObject()
                .put("type", "object")
                .put("properties", p)
                .put("required", JSONArray(required))
        }

        val arr = JSONArray()
        arr.put(
            JSONObject()
                .put("name", "run_lua")
                .put("description",
                    "SO 通道已连接时在目标进程执行 Lua，未连接时在 App 内执行普通 Lua。" +
                    "本地支持普通 Lua、FFI、api()、help()、prompt() 和菜单；文件 IO、系统命令和动态加载仍受限。" +
                    "目标接口需要先注入并连接 SO 通道。")
                .put("inputSchema", schema("script" to "string", required = listOf("script")))
        )
        arr.put(
            JSONObject()
                .put("name", "il2cpp")
                .put("description",
                    "IL2CPP 反射工具（不依赖 ffi/新库：用 agent 的 symbols() 建符号表 + nativeCall 直接调 il2cpp C API）。" +
                    "cmd: init / find / methods / fields / getstatic / setstatic / invoke / new / string / eval。" +
                    "class 传短名或“命名空间.类名”；method/field 传名字；args 传 Lua 字面量列表（如 1,\"abc\"）；" +
                    "string 时 text 传字符串内容；eval 时 script 里可直接用 M（库对象）。需要已注入并连接 SO 通道。")
                .put("inputSchema", schema(
                    "cmd" to "string", "class" to "string", "method" to "string",
                    "field" to "string", "args" to "string", "value" to "string",
                    "argc" to "string", "script" to "string", "lib" to "string", "text" to "string",
                    required = listOf("cmd")))
        )
        arr.put(
            JSONObject()
                .put("name", "kill")
                .put("description",
                    "终止：type=task 取消排队中的主线程任务（target=任务 id，0=全部）；" +
                    "type=script 结束当前脚本；type=pid 杀进程（target=pid，走 root 引擎，可杀卡死的 agent）。")
                .put("inputSchema", schema(
                    "type" to "string", "target" to "string",
                    required = listOf("type")))
        )
        arr.put(
            JSONObject()
                .put("name", "agent_status")
                .put("description", "查询 agent 连接及目标进程摘要；未连接不影响 run_lua 执行 App 本地 Lua")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "list_processes")
                .put("description", "列出设备上的进程（pid 与名称）")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "list_modules")
                .put("description", "列出当前目标进程模块；优先使用 agent，未连接时通过 root 引擎读取 /proc/<pid>/maps")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "mem_read")
                .put("description", "读取目标进程内存，返回十六进制字符串")
                .put("inputSchema", schema(
                    "pid" to "integer", "addr" to "string", "len" to "integer",
                    required = listOf("pid", "addr", "len")))
        )
        arr.put(
            JSONObject()
                .put("name", "mem_write")
                .put("description", "写目标进程内存，data 为十六进制字符串（长度需为偶数）")
                .put("inputSchema", schema(
                    "pid" to "integer", "addr" to "string", "data" to "string",
                    required = listOf("pid", "addr", "data")))
        )

        arr.put(
            JSONObject()
                .put("name", "mem_page")
                .put("description",
                    "按页读取目标进程内存并附带反汇编（App 侧 capstone，不占 agent 体积）。" +
                    "每行 4 字节：地址 值 汇编；rows 默认 16（64B），最大 256（1KB）。" +
                    "addr 支持：0x1234 / 1234（十六进制/十进制）、libxxx.so+0x1234、libxxx.so-0x10、" +
                    "0x1000+0x20（模块名支持短名/全路径/包含匹配，需 agent 已连接）。")
                .put("inputSchema", schema(
                    "pid" to "integer", "addr" to "string", "rows" to "integer",
                    "disasm" to "boolean",
                    required = listOf("pid", "addr")))
        )
        arr.put(
            JSONObject()
                .put("name", "inject_pid")
                .put("description",
                    "把 agent 注入到指定进程（需要 root）。默认走传统 ptrace 注入器；" +
                    "zero=true 时走**零 ptrace**（data-only GOT 劫持，不建立 ptrace 关系，TracerPid 不变）。" +
                    "成功后会自动记录目标并尝试连接 agent，随后就能用 run_lua / list_modules / bp_* / search_* / art_*。\n" +
                    "autorun（可选）：注入+连接成功后自动执行的 Lua 源码；不传时若 " +
                    "<filesDir>/scripts/autorun.lua 存在则执行它（用 get_autorun / set_autorun 管理）。" +
                    "autorun 失败不会改变注入成功的结果，但会在返回里说明失败原因。\n" +
                    "**no_autorun=true：本次注入跳过 autorun**（不读已存文件，也不改动它）；" +
                    "想永久关闭用 set_autorun {script:\"\"} 清除。\n" +
                    "若返回「⚠ 旧 agent 仍占用」，说明目标进程里的旧 agent 没退出（固定 socket 名 + 不支持 detach）：" +
                    "先 `adb shell am force-stop <pkg>` 或手动重启目标 App，再重新 inject_pid。")
                .put("inputSchema", schema(
                    "pid" to "integer", "zero" to "boolean", "autorun" to "string",
                    "no_autorun" to "boolean", "stealth" to "boolean",
                    "memfd" to "boolean", "hide_maps" to "boolean", "hide_solist" to "boolean",
                    "dlclose_hide" to "boolean", "deep_obfuscate" to "boolean",
                    "no_copy" to "boolean",
                    required = listOf("pid")))
        )

        // ───────────── #16：拉起并注入（抢"干净注入窗口"）─────────────
        arr.put(
            JSONObject()
                .put("name", "launch_and_inject")
                .put("description",
                    "**拉起目标 App，并在它刚起来时立刻注入**（需要 root）。" +
                    "很多目标启动后几秒就完成初始化/开始自检，等它跑起来再注入会错过最干净的窗口；" +
                    "本工具把「force-stop → am start → 轮询 pid → 注入 → 连 agent → autorun」串成一步，" +
                    "并返回「启动→拿到 pid」和「启动→注入完成」两个耗时。\n" +
                    "参数：pkg（包名，必填）；zero=零 ptrace；restart 默认 true（先 force-stop 拿全新进程）；" +
                    "wait_ms 默认 8000（等进程出现的上限）；activity 可选（显式组件，如 pkg/.MainActivity）；" +
                    "autorun 可选（注入成功后的 Lua，失败不改变注入结果）；" +
                    "no_autorun=true 本次跳过 autorun（不读/不改已存脚本）。\n" +
                    "注意：force-stop 会丢掉目标当前状态；只想注入已运行的进程请用 inject_pid。")
                .put("inputSchema", schema(
                    "pkg" to "string", "zero" to "boolean", "restart" to "boolean",
                    "wait_ms" to "integer", "activity" to "string", "autorun" to "string",
                    "no_autorun" to "boolean", "stealth" to "boolean",
                    "memfd" to "boolean", "hide_maps" to "boolean", "hide_solist" to "boolean",
                    "dlclose_hide" to "boolean", "deep_obfuscate" to "boolean",
                    "no_copy" to "boolean",
                    required = listOf("pkg")))
        )

        // ───────────── 注入后自动执行脚本（P1-12）─────────────
        // 固定路径 <filesDir>/scripts/autorun.lua（与脚本页草稿 last.lua 分离）。
        arr.put(
            JSONObject()
                .put("name", "get_autorun")
                .put("description",
                    "读取「注入后自动执行脚本」：固定路径 <filesDir>/scripts/autorun.lua。" +
                    "未设置（文件不存在）时返回提示而不是报错。")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "set_autorun")
                .put("description",
                    "写入「注入后自动执行脚本」：固定路径 <filesDir>/scripts/autorun.lua（最大 1MB）。" +
                    "写完后每次 inject_pid 成功且 agent 连上都会自动执行；" +
                    "inject_pid 的 autorun 参数可临时覆盖（不落盘）；no_autorun=true 可单次跳过。" +
                    "**script 传空串 = 清除 autorun**（删除文件，之后注入不再自动执行；这是关闭 autorun 的正规入口）。")
                .put("inputSchema", schema("script" to "string", required = listOf("script")))
        )

        // ───────────── 搜索（对应悬浮窗「搜索」页；与 UI 共用同一份 native 结果集）─────────────
        // 异步语义：searchStart / fuzzyStart / searchRefine / fuzzyFilter 都在 native 里起
        // detached 线程后**立即返回**；进度用 search_status 轮询，结果用 search_page 分页读。
        arr.put(
            JSONObject()
                .put("name", "search_start")
                .put("description",
                    "启动精确/范围搜索（异步，立即返回；用 search_status 看进度、search_page 读结果）。" +
                    "value 支持 100 / 0x64 / 10~20（范围）；type 默认 dword（dword/float/qword/word/byte/double）。" +
                    "areas 省略=全部内存，可传区域名数组（如 [\"stack\",\"c_heap\"]）或整数掩码数组。" +
                    "结果上限 200000 条（达到时 status 会带「(已达上限)」）。" +
                    "注意：与手机悬浮窗共用同一份结果集，新搜索会覆盖旧结果。")
                .put("inputSchema", schema(
                    "pid" to "integer", "value" to "string", "type" to "string",
                    "areas" to "array",
                    required = listOf("pid", "value")))
        )
        arr.put(
            JSONObject()
                .put("name", "search_status")
                .put("description",
                    "查询搜索状态（三合一）：running（后台是否还在跑）/ count（已完成结果数）/ " +
                    "status（native 的中文状态文本，如「精确搜索完成: 37 个结果 (耗时 2.0s)」）。" +
                    "running=false 且 status 不再是「搜索中.../过滤中.../改善中...」即表示结束。")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "search_page")
                .put("description",
                    "分页读取搜索结果，每行「地址 值 [ascii]」。offset 默认 0，count 默认 20、最大 60。" +
                    "搜索进行中也能调用：只返回已完成的部分；还没有结果时给出明确提示而不是失败。" +
                    "尾部会注明 total/running 与下一页 offset。")
                .put("inputSchema", schema(
                    "offset" to "integer", "count" to "integer", "ascii" to "boolean",
                    required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "search_refine")
                .put("description",
                    "精确「改善」（异步）：在现有结果里只保留当前值等于 value 的地址。" +
                    "不支持范围写法（10~20 只能用于 search_start）；type 省略时沿用本次/上次搜索类型。")
                .put("inputSchema", schema(
                    "value" to "string", "type" to "string", required = listOf("value")))
        )
        arr.put(
            JSONObject()
                .put("name", "search_reset")
                .put("description",
                    "清空搜索结果与状态。注意：这不会打断正在后台跑的搜索线程，" +
                    "它结束时仍会把结果写回（所以清空前先确认 running=false）。")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "fuzzy_start")
                .put("description",
                    "模糊搜索初始化（异步快照）：按 type 对目标进程做一次全量取值快照（上限 1000000 条），" +
                    "之后用 fuzzy_filter 按「值的变化」反复筛选。与手机 UI 共用同一份结果集。")
                .put("inputSchema", schema(
                    "pid" to "integer", "type" to "string", "areas" to "array",
                    required = listOf("pid")))
        )
        arr.put(
            JSONObject()
                .put("name", "fuzzy_filter")
                .put("description",
                    "模糊搜索「改善」（异步）：比较快照值与当前值。" +
                    "op 支持 0/unchanged=未变化、1/changed=有变化、2/increased=变大、3/decreased=变小" +
                    "（整数或字符串均可）。可反复调用逐步收敛。")
                .put("inputSchema", schema("op" to "string", required = listOf("op")))
        )

        // ───────────── 硬件断点（root，复用 injector --bp 服务）─────────────
        arr.put(
            JSONObject()
                .put("name", "art_hook")
                .put("description",
                    "Hook 一个 Java/ART 方法（LSPlant，运行期替换，不改 dex）。需要 agent 已注入并连接。\n" +
                    "mode=log（默认）：只记日志，不影响原方法；命中记录用 agent_logs 读取。\n" +
                    "mode=replace：直接返回 value（原方法不执行；value_type=number/boolean/string/null 指定类型，默认自动）。\n" +
                    "mode=script：执行自定义 Lua 回调体（可用 ctx.this / ctx.args / ctx.id；return 值覆盖返回值，return nil 则透传调原方法）。")
                .put("inputSchema", schema(
                    "class" to "string", "method" to "string", "signature" to "string",
                    "mode" to "string", "value" to "string", "value_type" to "string",
                    "script" to "string",
                    required = listOf("class", "method")))
        )
        arr.put(
            JSONObject()
                .put("name", "art_unhook")
                .put("description", "卸载由 art_hook 安装的 Java hook（按 id）。")
                .put("inputSchema", schema("id" to "integer", required = listOf("id")))
        )
        arr.put(
            JSONObject()
                .put("name", "art_hooks")
                .put("description", "列出当前所有 Java hook（id/class/method/signature/mode）。")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "agent_logs")
                .put("description",
                    "读取目标进程内 agent 的 Lua 日志（含 art_hook 的命中记录、run_lua 的 print）。" +
                    "可选 lines（默认 100，最大 400），返回最后 N 行。")
                .put("inputSchema", schema("lines" to "integer", required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_status")
                .put("description", "查询硬件断点服务状态：是否运行、目标 pid、状态文本、最近一条 OK/ERR；可选 addr 查询该断点条件、捕获配置及样本计数，不重装断点。")
                .put("inputSchema", schema("addr" to "string", required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_start")
                .put("description", "启动硬件断点服务（需要 root）。pid 省略时用当前 agent 连接的目标进程")
                .put("inputSchema", schema("pid" to "integer", required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_stop")
                .put("description", "停止硬件断点服务并清理所有断点")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_set")
                .put("description",
                    "下硬件断点。addr 可直接给地址，也可用 module+offset（如 module=libtutorial.so, offset=0x1234）。" +
                    "pid 可选，用于校验断点服务绑定目标，省略时使用当前目标进程。" +
                    "type: x=执行(rw=读写数据)，默认 x；len: 1/2/4/8，执行断点用 4。" +
                    "可选 capture_reg（如 x0）、capture_offset（有符号十进制或 0x）、capture_size（0..1024，0 表示关闭捕获）、capture_condition（如 count>=512 或 mem:x1+0x18:4==0x7f454c46）。" +
                    "condition 可选，使用 count/reg/mem 表达式在 HIT/CAPTURE 输出前过滤；空串清除。" +
                    "count 是自配置以来已消费的 perf 样本数，不代表全部 CPU 命中；condition 不暂停线程。" +
                    "命中后按寄存器加偏移读取，run_lua 执行 logAll() 查看；内存是事件接收后的近实时快照。")
                .put("inputSchema", schema(
                    "pid" to "integer", "addr" to "string", "module" to "string", "offset" to "string",
                    "type" to "string", "len" to "integer", "condition" to "string", "capture_reg" to "string",
                    "capture_offset" to "string", "capture_size" to "integer", "capture_condition" to "string", required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_clear")
                .put("description", "清除指定地址的断点")
                .put("inputSchema", schema("addr" to "string", required = listOf("addr")))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_clear_all")
                .put("description", "清除所有断点")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_clear_hits")
                .put("description",
                    "清空命中记录与累计计数（不删断点本身）。高频断点会把命中环形缓冲塞满，"
                    + "先 bp_clear_hits 再下新断点，才能拿到干净数据。")
                .put("inputSchema", schema(required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_hits")
                .put("description",
                    "取最近的断点命中记录，每行 12 段：\n" +
                    "pc|tid|addr|反汇编|sp|栈|寄存器|次数|区域|模块|类型|长度\n" +
                    "其中 pc=真实命中指令地址（执行断点==addr；读写监视点=访问该数据的那条指令），" +
                    "addr=断点地址，disasm 以 pc 为基准。\n" +
                    "**java=true（默认）且 agent 已连接时**，每行末尾会追加第 13 段：\n" +
                    "`|java=<Java 帧1> <- <Java 帧2> <- ...`（按 hit 行的 tid 查该线程的 Java 栈；" +
                    "纯 native 线程没有 Java 栈，则该段不出现）。这就是硬件断点的「Java 层」信息。" +
                    "java=false 可关掉（少一次 agent 往返）。")
                .put("inputSchema", schema(
                    "max" to "integer", "java" to "boolean", required = emptyList()))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_java_stack")
                .put("description",
                    "按 **tid** 查询某个线程的完整 Java 调用栈（一行一帧 className|method|file|line|native）。\n" +
                    "典型用法：`bp_hits` 每行第 2 段就是 tid，拿它来这里看完整栈（bp_hits 只带前 8 帧摘要）。\n" +
                    "需要 agent 已连接（Java 栈要由目标进程内的 agent 问 ART）；" +
                    "纯 native 线程（未被 ART Attach）会报「不是 Java 线程」。")
                .put("inputSchema", schema(
                    "tid" to "integer", "max" to "integer", required = listOf("tid")))
        )
        arr.put(
            JSONObject()
                .put("name", "bp_wait")
                .put("description", "等待断点命中（轮询最多 timeout_sec 秒），常用于「下断点→等命中→看寄存器/栈」")
                .put("inputSchema", schema(
                    "timeout_sec" to "integer", "max" to "integer", required = emptyList()))
        )
        return arr.toString()
    }

    /**
     * tools/call 的实现。
     * @param body JSON: {"name":"run_lua","args":{...}}
     * @return Pair(是否成功, 结果文本)
     */
    fun call(ctx: Context, body: String): Pair<Boolean, String> {
        return try {
            val req = JSONObject(body)
            val name = req.optString("name", "")
            val required = requiredArguments[name]
                ?: return false to "ERR: 未知工具 $name"
            if (req.has("args") && !req.isNull("args") && req.optJSONObject("args") == null)
                return false to "ERR: args 必须是 JSON 对象"
            val args = req.optJSONObject("args") ?: JSONObject()
            val missing = required.filter { !args.has(it) || args.isNull(it) }
            if (missing.isNotEmpty()) return false to "ERR: 缺少参数 ${missing.joinToString(", ")}"
            when (name) {
                "run_lua" -> {
                    val script = args.optString("script", "")
                    if (script.isBlank()) return false to "ERR: 缺少参数 script"
                    val connected = NativeBridge.socketIsConnected()
                    val out = if (connected) {
                        AdbBridge.runLuaForTools(script)
                    } else {
                        if (script.length > MAX_LOCAL_LUA_CHARS) return false to "ERR: 本地脚本超过字符数限制"
                        NativeBridge.runLuaLocal(script, restricted = true)
                    }
                    val bad = out.startsWith("ERR") || out.startsWith("[Lua 错误]") ||
                        out.startsWith("[Lua] 引擎忙") || out.startsWith("[Lua] 引擎未初始化")
                    val mode = if (connected) "目标进程" else "MCP 本地"
                    (!bad) to ("=== run_lua 本次输出 [$mode] ===\n" + out)
                }
                "il2cpp" -> DebugActions.il2cpp(DebugActions.Il2CppRequest(
                    cmd = args.optString("cmd", ""), className = args.optString("class", ""),
                    method = args.optString("method", ""), field = args.optString("field", ""),
                    args = args.optString("args", ""), value = args.optString("value", "0"),
                    argc = args.optString("argc", ""), script = args.optString("script", ""),
                    lib = args.optString("lib", "/storage/emulated/0/rbwork/il2cpp.lua"),
                    text = args.optString("text", "")))
                "kill" -> DebugActions.kill(args.optString("type", ""), args.optString("target", ""))
                "agent_status" -> {
                    // 外部 AI 反馈：只回 connected/not_connected 信息太少，
                    // 连的是哪个进程/hook 数都说不清。这里返回 agent 自报的摘要。
                    val c = runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)
                    if (!c) return true to "not_connected"
                    val st = runCatching { NativeBridge.socketAgentStatus() }.getOrNull().orEmpty()
                    true to ("connected" + if (st.isNotBlank()) " " + st.trim() else "")
                }
                "list_processes" -> {
                    val s = runCatching { NativeBridge.scanProcesses() }.getOrNull().orEmpty()
                    if (s.isBlank()) false to "ERR: 进程扫描失败（需要 root）" else true to s
                }
                "list_modules" -> {
                    var s = ""
                    if (runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false))
                        s = runCatching { NativeBridge.socketModules() }.getOrNull().orEmpty()
                    // 没注入也可以查：root 引擎直接读 /proc/<pid>/maps
                    if (s.isBlank())
                        s = runCatching { NativeBridge.engineModules(currentTargetPid()) }
                            .getOrNull().orEmpty()
                    if (s.isBlank()) false to "ERR: 获取模块列表失败（需要 root 或已注入 agent）"
                    else true to s
                }
                "mem_read" -> {
                    val pid = args.optInt("pid", 0)
                    val addr = parseAddr(args.optString("addr", "0"))
                    val len = args.optInt("len", 0)
                    if (pid <= 0 || len <= 0) return false to "ERR: 参数不合法（pid/len）"
                    val data = runCatching { NativeBridge.memRead(pid, addr, len) }.getOrNull()
                    if (data == null) false to "ERR: 读取失败"
                    else true to data.joinToString("") { "%02x".format(it) }
                }
                "mem_write" -> {
                    val pid = args.optInt("pid", 0)
                    val addr = parseAddr(args.optString("addr", "0"))
                    val hex = args.optString("data", "")
                    val bytes = hexToBytes(hex)
                        ?: return false to "ERR: data 不是合法十六进制"
                    if (pid <= 0) return false to "ERR: pid 不合法"
                    val ok = runCatching { NativeBridge.memWrite(pid, addr, bytes) }
                        .getOrDefault(false)
                    ok to (if (ok) "written ${bytes.size} bytes" else "ERR: 写入失败")
                }
                "mem_page" -> {
                    val pid = args.optInt("pid", 0)
                    if (pid <= 0) return false to "ERR: 需要 pid（先用 list_processes 查）"
                    val addrRaw = args.optString("addr", "").trim()
                    if (addrRaw.isEmpty())
                        return false to ("ERR: 缺少 addr（支持 0x1234 / 1234 / libxxx.so+0x1234 / " +
                            "libxxx.so-0x10 / 0x1000+0x20）")
                    val addrRes = resolveAddrExpr(addrRaw)
                    val addr = addrRes.first ?: return false to addrRes.second
                    if (addr <= 0)
                        return false to ("ERR: addr 解析结果不是有效地址（0x" +
                            java.lang.Long.toHexString(addr) + "）")
                    // 表达式形式额外回显解析结果，方便核对模块基址有没有找对。
                    val exprNote = if (addrRaw.contains('+') || addrRaw.contains('-'))
                        "addr: \"$addrRaw\" → 0x" + java.lang.Long.toHexString(addr) + "\n" else ""
                    var rows = args.optInt("rows", 16)
                    if (rows <= 0) rows = 16
                    if (rows > 256) rows = 256
                    val withAsm = args.optBoolean("disasm", true)
                    val data = runCatching { NativeBridge.memRead(pid, addr, rows * 4) }
                        .getOrNull()
                    if (data == null || data.size < rows * 4)
                        return false to "ERR: 读取失败（地址不可读或进程不存在）"
                    val asmMap = HashMap<Long, Pair<String, String>>()
                    if (withAsm) {
                        val block = runCatching { NativeBridge.memDisasmBlock(addr, data) }
                            .getOrNull().orEmpty()
                        for (ln in block.lineSequence()) {
                            val p = ln.split('|')
                            if (p.size >= 3) {
                                val a = p[0].toLongOrNull(16) ?: continue
                                // 第 4 段 =1 表示宽松补解（架构上不合法），显式标注出来
                                val txt = if (p.size >= 4 && p[3] == "1")
                                              p[2] + " (.invalid)" else p[2]
                                asmMap[a] = p[1] to txt
                            }
                        }
                    }
                    true to (exprNote + formatMemPage(addr, rows, data, asmMap, withAsm))
                }
                // ───────────── 搜索（对应悬浮窗「搜索」页）─────────────
                "search_start" -> doSearchStart(args)
                "search_status" -> true to searchStateText()
                "search_page" -> doSearchPage(args)
                "search_refine" -> doSearchRefine(args)
                "search_reset" -> doSearchReset()
                "fuzzy_start" -> doFuzzyStart(args)
                "fuzzy_filter" -> doFuzzyFilter(args)
                // ───────────── 注入 ─────────────
                "inject_pid" -> {
                    val pid = args.optInt("pid", 0)
                    if (pid <= 0) return false to "ERR: 需要 pid（先用 list_processes 查）"
                    DebugActions.injectPid(ctx, pid, args.optBoolean("zero", false),
                        buildInjectorFlags(args), autorunSpec(args))
                }
                // ───────────── #16：拉起并注入 ─────────────
                "launch_and_inject" -> doLaunchAndInject(ctx, args)
                // ───────────── 注入后自动执行脚本（P1-12）─────────────
                "get_autorun" -> DebugActions.getAutorun(ctx)
                "set_autorun" -> DebugActions.setAutorun(ctx, args.optString("script", ""))
                // ───────────── 硬件断点 ─────────────
                // ───────────── Java/ART hook ─────────────
                "art_hook" -> DebugActions.artHook(DebugActions.ArtHookRequest(
                    className = args.optString("class", ""), method = args.optString("method", ""),
                    signature = args.optString("signature", ""), mode = args.optString("mode", "log"),
                    value = args.opt("value").takeUnless { it == JSONObject.NULL },
                    valueType = args.optString("value_type", "auto"), script = args.optString("script", "")))
                "art_unhook" -> DebugActions.artUnhook(args.optInt("id", 0))
                "art_hooks" -> DebugActions.artHooks()
                "agent_logs" -> DebugActions.agentLogs(args.optInt("lines", 100))
                "bp_status" -> {
                    if (args.has("addr")) {
                        val (addr, error) = resolveAddrExpr(args.optString("addr", ""))
                        if (addr == null || addr <= 0) return false to error.ifBlank { "ERR: 无效 addr" }
                        val config = NativeBridge.bpConfig(addr)
                        return config.startsWith("OK") to config
                    }
                    val running = runCatching { NativeBridge.bpIsRunning() }
                        .getOrDefault(false)
                    val tpid = runCatching { NativeBridge.bpTargetPid() }.getOrDefault(0)
                    val st = runCatching { NativeBridge.bpStatus() }.getOrNull().orEmpty()
                    val last = runCatching { NativeBridge.bpLastLine() }.getOrNull().orEmpty()
                    true to buildString {
                        appendLine("running=$running")
                        appendLine("target_pid=$tpid")
                        appendLine("status=$st")
                        append("last_line=").append(last)
                    }
                }
                "bp_start" -> {
                    if (runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false)) {
                        val tpid = runCatching { NativeBridge.bpTargetPid() }.getOrDefault(0)
                        return true to "已在运行 (target_pid=$tpid)"
                    }
                    var pid = args.optInt("pid", 0)
                    if (pid <= 0) pid = currentTargetPid()
                    if (pid <= 0) {
                        // App 重启后 agent 尚未连接时，先自动连一次再取 pid
                        val (ok, msg) = AdbBridge.connectAgentOnce()
                        if (ok) pid = currentTargetPid()
                        if (pid <= 0) return false to "ERR: 无法确定目标 pid（$msg）"
                    }
                    // 先清掉可能残留的"错误: ..."状态
                    runCatching { NativeBridge.bpStop() }
                    runCatching { Thread.sleep(120) }
                    NativeBridge.bpStart(pid)
                    // 等服务真正起来（su + injector --bp 启动需要时间）
                    var running = false
                    val deadline = System.currentTimeMillis() + 4000
                    while (System.currentTimeMillis() < deadline) {
                        Thread.sleep(150)
                        running = runCatching { NativeBridge.bpIsRunning() }
                            .getOrDefault(false)
                        if (running) break
                    }
                    val st = runCatching { NativeBridge.bpStatus() }.getOrNull().orEmpty()
                    val last = runCatching { NativeBridge.bpLastLine() }.getOrNull().orEmpty()
                    if (running) {
                        val dropped = BpUi.onTargetChanged(pid)
                        runCatching { OverlayManager.instance?.syncBpChips() }
                        val extra = if (dropped > 0)
                            "\n（已丢弃上一个目标的 $dropped 个断点记录——旧地址在新进程里无意义）" else ""
                        true to "已启动 pid=$pid | $st | $last$extra"
                    } else {
                        false to "ERR: 启动失败 pid=$pid | $st | $last"
                    }
                }
                "bp_stop" -> {
                    NativeBridge.bpStop()
                    // 保留命中结果与断点小按钮（之前这里 clearAll，看起来像结果被清了）
                    runCatching { OverlayManager.instance?.syncBpChips() }
                    Thread.sleep(200)
                    val running = runCatching { NativeBridge.bpIsRunning() }
                        .getOrDefault(false)
                    true to (if (running) "ERR: 仍在运行" else "stopped")
                }
                "bp_set" -> {
                    if (!runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false))
                        return false to "ERR: 断点服务未运行，请先调 bp_start"
                    // 旧地址会把无意义的地址装到新进程（外部 AI 实测踩到）。
                    val svcPid = runCatching { NativeBridge.bpTargetPid() }.getOrDefault(0)
                    val wantPid = args.optInt("pid", 0).let { if (it > 0) it else currentTargetPid() }
                    if (svcPid > 0 && wantPid > 0 && svcPid != wantPid) {
                        return false to ("ERR: 断点服务绑定 pid=$svcPid，当前目标是 pid=$wantPid。\n" +
                            "旧断点地址在新进程里没有意义：先 bp_clear_all / bp_stop，再对新目标 bp_start。")
                    }
                    val type = args.optString("type", "x").ifBlank { "x" }.lowercase()
                    if (type !in setOf("x", "r", "w", "rw")) return false to "ERR: type 只能是 x/r/w/rw"
                    var len = args.optInt("len", 0)
                    if (args.has("len") && len !in setOf(1, 2, 4, 8))
                        return false to "ERR: len 只能是 1/2/4/8"
                    var addr = parseAddr(args.optString("addr", ""))
                    if (addr <= 0) {
                        val module = args.optString("module", "")
                        if (module.isBlank())
                            return false to "ERR: 需要 addr，或 module+offset"
                        val base = moduleBase(module)
                            ?: return false to "ERR: 找不到模块 $module（用 list_modules 看名字）"
                        addr = base + parseAddr(args.optString("offset", "0"))
                    }
                    if (len <= 0) len = if (type == "x") 4 else 4
                    if (args.has("capture_reg") || args.has("capture_offset") || args.has("capture_size") || args.has("capture_condition")) {
                        val register = args.optString("capture_reg", "x0").lowercase()
                        if (!Regex("x([0-9]|[12][0-9]|30)|fp|lr|sp|pc").matches(register))
                            return false to "ERR: capture_reg 需要 x0..x30/fp/lr/sp/pc"
                        val size = args.optString("capture_size", "").toIntOrNull()
                        if (size == null || size !in 0..1024) {
                            return false to "ERR capture_size must be an integer from 0 to 1024"
                        }
                        val text = args.optString("capture_offset", "0").trim()
                        val sign = if (text.startsWith("-")) "-" else ""
                        val digits = text.removePrefix("-").let {
                            if (sign.isEmpty()) it.removePrefix("+") else it
                        }
                        val offset = if (digits.startsWith("0x", true)) {
                            val hex = digits.substring(2)
                            if (hex.isEmpty() || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) null
                            else "$sign$hex".toLongOrNull(16)
                        } else text.toLongOrNull()
                        if (offset == null) return false to "ERR invalid capture_offset"
                        val condition = args.optString("capture_condition", "")
                        val result = NativeBridge.bpCapture(addr, register, offset, size, condition)
                        if (!result.startsWith("OK")) return false to result
                    }
                    if (args.has("condition")) {
                        val configured = NativeBridge.bpCondition(addr, args.optString("condition", ""))
                        if (!configured.startsWith("OK")) return false to
                            "$configured\n部分捕获配置可能已应用；请用 bp_status {addr} 查询现状。"
                    }
                    val hex = "0x%x".format(addr)
                    val line = NativeBridge.bpSetChecked(addr, type, len)
                    val ok = line.startsWith("OK")
                    if (!ok) return false to (line + "\n安装失败可能已移除旧断点并清除配置，不会自动回滚；请查询 bp_status {addr}。")
                    if (ok) {
                        // P1-2：让 MCP 下的断点也出现在悬浮按钮里（0x地址 类型 ×命中数）
                        BpUi.upsert(addr, type, len)
                        runCatching { OverlayManager.instance?.syncBpChips() }
                    }
                    ok to (if (line.isNotBlank())
                        "$line  (addr=$hex type=$type len=$len；悬浮按钮可点击清除)\n" +
                            NativeBridge.bpConfig(addr)
                    else "ERR: 服务无响应（addr=$hex）")
                }
                "bp_clear" -> {
                    if (!runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false))
                        return false to "ERR: 断点服务未运行"
                    val addr = parseAddr(args.optString("addr", ""))
                    if (addr <= 0) return false to "ERR: 需要 addr"
                    val prev = runCatching { NativeBridge.bpLastLine() }.getOrNull().orEmpty()
                    NativeBridge.bpClear(addr)
                    val line = waitBpReply(prev, "OK clear", "0x%x".format(addr), 2000)
                    BpUi.clear(addr)
                    runCatching { OverlayManager.instance?.syncBpChips() }
                    line.startsWith("OK") to line
                }
                "bp_clear_all" -> {
                    if (!runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false))
                        return false to "ERR: 断点服务未运行"
                    val prev = runCatching { NativeBridge.bpLastLine() }.getOrNull().orEmpty()
                    NativeBridge.bpClearAll()
                    val line = waitBpReply(prev, "OK clearall", "", 2000)
                    BpUi.clearAll()
                    runCatching { OverlayManager.instance?.syncBpChips() }
                    line.startsWith("OK") to line
                }
                "bp_clear_hits" -> {
                    if (!runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false))
                        return false to "ERR: 断点服务未运行"
                    NativeBridge.bpClearHits()
                    runCatching { OverlayManager.instance?.syncBpChips() }
                    true to "已清空命中记录与累计计数（断点本身保留）"
                }
                "bp_hits" -> {
                    val max = args.optInt("max", 20).coerceIn(1, 200)
                    val hits = runCatching { NativeBridge.bpHits(max) }.getOrNull().orEmpty()
                    if (hits.isBlank()) return true to "(暂无命中)"
                    val fTid = args.optInt("tid", 0)
                    val fModule = args.optString("module", "").trim()
                    val fPc = parseAddr(args.optString("pc", ""))
                    val rawLines = hits.trim().lineSequence().filter { it.isNotBlank() }.toList()
                    val filtered = rawLines.filter { line ->
                        val seg = line.split('|')
                        val tidOk = fTid <= 0 ||
                            (seg.getOrNull(1)?.trim()?.toIntOrNull() == fTid)
                        val modOk = fModule.isBlank() ||
                            (seg.getOrNull(9) ?: "").contains(fModule, true)
                        val pcOk = fPc <= 0L ||
                            (seg.getOrNull(0)?.trim()?.toLongOrNull(16) == fPc)
                        tidOk && modOk && pcOk
                    }
                    // P1-2：把命中数写回悬浮按钮（MCP 轮询也能看到 ×N 增长）
                    runCatching {
                        val cnt = HashMap<Long, Int>()
                        for (l in rawLines) {
                            val seg = l.split('|')
                            val a2 = parseAddr("0x" + (seg.getOrNull(2)?.trim() ?: ""))
                            if (a2 > 0) cnt[a2] = (cnt[a2] ?: 0) + 1
                        }
                        for ((a2, n) in cnt) BpUi.setHits(a2, n)
                        OverlayManager.instance?.syncBpChips()
                    }
                    if (filtered.isEmpty())
                        return true to "(没有符合过滤条件的命中；当前共 ${rawLines.size} 条)"
                    val truncNote =
                        if (rawLines.size >= max)
                            "# 显示 ${filtered.size} 条（请求上限 $max；更早的命中可能已被覆盖，" +
                                "清空可用 bp_clear_hits 后复测）\n"
                        else ""
                    // 向 agent 要该线程的 Java 栈，压缩成前 8 帧追加到行尾。
                    // 同一 tid 只查一次（缓存）；未连 agent / java=false 时原样返回。
                    val wantJava = args.optBoolean("java", true)
                    val agentUp = runCatching { NativeBridge.socketIsConnected() }
                        .getOrDefault(false)
                    if (!wantJava || !agentUp)
                        return true to (truncNote + filtered.joinToString("\n"))
                    val cache = HashMap<Int, String>()
                    val sb = StringBuilder()
                    sb.append(truncNote)
                    for (line in filtered) {
                        if (line.isBlank()) continue
                        sb.append(line)
                        val tid = line.split('|').getOrNull(1)?.trim()?.toIntOrNull() ?: 0
                        if (tid > 0) {
                            val js = cache.getOrPut(tid) {
                                val r = runCatching { NativeBridge.bpJavaStack(tid, 8) }
                                    .getOrNull().orEmpty()
                                compactJavaStack(r)
                            }
                            if (js.isNotEmpty()) sb.append("|java=").append(js)
                        }
                        sb.append('\n')
                    }
                    true to sb.toString().trim()
                }
                // P1-21：按 tid 查完整 Java 栈（bp_hits 每行第 2 段就是 tid）
                "bp_java_stack" -> {
                    val tid = args.optInt("tid", 0)
                    if (tid <= 0) return false to "ERR: 需要 tid（bp_hits 每行第 2 段）"
                    if (!runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false))
                        return false to "ERR: 未连接 agent（Java 栈要由目标进程内的 agent 问 ART）"
                    val maxFrames = args.optInt("max", 24).coerceIn(1, 128)
                    val r = runCatching { NativeBridge.bpJavaStack(tid, maxFrames) }
                        .getOrNull().orEmpty()
                    if (r.isBlank()) return false to "ERR: agent 无响应（3s 超时）"
                    if (r.trim().startsWith("ERR")) return false to r.trim()
                    true to r.trim()
                }
                "bp_wait" -> {
                    val timeoutSec = args.optInt("timeout_sec", 5).coerceIn(1, 120)
                    val max = args.optInt("max", 10).coerceIn(1, 200)
                    if (!runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false))
                        return false to "ERR: 断点服务未运行"
                    val deadline = System.currentTimeMillis() + timeoutSec * 1000L
                    var hits = ""
                    while (System.currentTimeMillis() < deadline) {
                        hits = runCatching { NativeBridge.bpHits(max) }.getOrNull().orEmpty()
                        if (hits.isNotBlank()) break
                        Thread.sleep(200)
                    }
                    if (hits.isBlank()) false to "(${timeoutSec}s 内没有命中)"
                    else true to hits.trim()
                }
                else -> false to "ERR: 未知工具 $name"
            }
        } catch (e: Exception) {
            false to "ERR: ${e.message}"
        }
    }

    /**
     * 当前目标 pid。优先级：
     *   1) socketStatus 里的 "pid=..."（正常注入后 App 知道）；
     *   2) **agent 自报的 pid**（App 重启后 OState 丢失也能拿到，最可靠）；
     *   3) Overlay 选中的进程。
     */
    private fun currentTargetPid(): Int {
        val st = runCatching { NativeBridge.socketStatus() }.getOrNull().orEmpty()
        Regex("pid=(\\d+)").find(st)?.let { return it.groupValues[1].toInt() }
        val info = runCatching { NativeBridge.socketAgentInfo() }.getOrNull().orEmpty()
        Regex("pid=(\\d+)").find(info)?.let { return it.groupValues[1].toInt() }
        return runCatching { OState.pid }.getOrDefault(0)
    }

    /** 从模块列表查基址：支持全路径 / 短名 / 包含匹配（取第一个匹配）。 */
    fun moduleBase(name: String): Long? {
        var mods = runCatching { NativeBridge.socketModules() }.getOrNull().orEmpty()
        if (mods.isBlank())
            mods = runCatching { NativeBridge.engineModules(currentTargetPid()) }
                .getOrNull().orEmpty()
        if (mods.isBlank()) return null
        val want = name.trim()
        var partial: Long? = null
        for (line in mods.lineSequence()) {
            val t = line.trim()
            if (t.isEmpty()) continue
            val sp = t.indexOf(' ')
            if (sp <= 0) continue
            val base = t.substring(0, sp).removePrefix("0x").toLongOrNull(16) ?: continue
            val path = t.substring(sp + 1).trim()
            val baseName = path.substringAfterLast('/')
            if (baseName == want || path == want) return base
            if (partial == null && (baseName.contains(want) || path.contains(want))) {
                partial = base
            }
        }
        return partial
    }

    /**
     * 等断点服务的确认行。
     *
     * 两种算"有响应"：出现**新的一行**；或同一地址重复设置导致文本没变、但当前行
     * 已包含本次的地址/关键字（例如连续两次 `set 0x1234 x 4`）。
     */
    /**
     * 等断点服务的回复。
     *
     * 以前只要「最后一行里有这个地址」就返回，于是 bp_clear 会拿到上一次
     * 同地址的 "OK set ..."（外部 AI 实测：clear 返回的却是 set）。现在必须
     * 同时满足：① 与调用前不同；② 动词匹配（OK set / OK clear / OK clearall）；
     * ③ 地址匹配（如果有）。
     */
    private fun waitBpReply(prev: String, verb: String, addrToken: String,
                            timeoutMs: Int): String {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last = prev
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(60)
            val cur = runCatching { NativeBridge.bpLastLine() }.getOrNull().orEmpty()
            if (cur.isBlank() || cur == prev) continue
            last = cur
            if (verb.isNotBlank() && !cur.startsWith(verb)) continue
            if (addrToken.isNotBlank() && !cur.contains(addrToken, ignoreCase = true)) continue
            return cur
        }
        return last
    }

    /**
     * 用传统 ptrace 注入器注入到指定 pid，成功后记录目标并连接 agent。
     *
     * 供 MCP 的 inject_pid 工具与 adb 桥的 INJECT_PID 命令共用。
     * 注意：这是**阻塞**操作（注入本身要几秒），调用方应在工作线程里跑。
     */
    /**
     * 把 NativeBridge.memPage 的 "addr|ok|hex8|disasm|type" 行格式化成 AI 可读文本。
     * 这是「把内存页做成 MCP」的呈现层：AI 拿到地址/字节/汇编就能自己判断，
     * 不需要 agent 里再塞一份反汇编库。
     */
    private fun formatMemPage(base: Long, rows: Int, data: ByteArray,
                              asmMap: Map<Long, Pair<String, String>>,
                              withAsm: Boolean): String {
        val sb = StringBuilder()
        val page = base and 0xFFF.inv()
        sb.append("page=0x").append(java.lang.Long.toHexString(page))
            .append(" start=0x").append(java.lang.Long.toHexString(base))
            .append(" rows=").append(rows).append(" (4 bytes/row)")
            .append(if (withAsm) "  [addr  value  asm]" else "  [addr  value]")
            .append('\n')
        for (i in 0 until rows) {
            val off = i * 4
            val a = base + off
            val v = (data[off].toLong() and 0xFF) or
                    ((data[off + 1].toLong() and 0xFF) shl 8) or
                    ((data[off + 2].toLong() and 0xFF) shl 16) or
                    ((data[off + 3].toLong() and 0xFF) shl 24)
            sb.append("0x").append(java.lang.Long.toHexString(a).padStart(16, '0'))
                .append("  ").append(String.format("%08X", v))
            if (withAsm) {
                val asm = asmMap[a]?.second ?: "?"
                sb.append("  ").append(asm)
            }
            sb.append('\n')
        }
        return sb.toString().trimEnd()
    }

    // ═══════════════════ 搜索页工具的实现（search_* / fuzzy_*）═══════════════════
    //
    // 数据来源与 UI 完全一致：NativeBridge 的 search* / fuzzy* JNI，底层是 App 进程里
    // 的 MemorySearch 引擎（MemSu 后端，走 su 读写目标内存），结果集是 native 里的
    // 全局 g_hits/g_status/g_running —— 与手机悬浮窗「搜索」页**共用同一份**。

    /**
     * 搜索类型提示。
     *
     * native 的 g_type 没有 JNI getter，Kotlin 只知道**自己发起**时传了什么类型。
     * 这里记一份，供 search_page 做值格式化；0 = 未知（搜索是手机悬浮窗发起的），
     * 此时按原始 16 进制显示（不猜类型，避免显示成错误的有符号/浮点值）。
     */
    private object SearchHint {
        @Volatile var type: Int = 0
        @Volatile var pid: Int = 0
    }

    private fun searchRunning(): Boolean =
        runCatching { NativeBridge.searchRunning() }.getOrDefault(false)

    private fun searchCount(): Int =
        runCatching { NativeBridge.searchCount() }.getOrDefault(0)

    private fun searchStatusText(): String =
        runCatching { NativeBridge.searchStatus() }.getOrNull().orEmpty()

    private fun searchTypeLabel(): String =
        if (SearchHint.type > 0)
            "${MT.name(SearchHint.type)} [${MT.letter(SearchHint.type)}] ${MT.size(SearchHint.type)}B"
        else "unknown（由手机端 UI 发起；search_page 按原始 hex 显示）"

    /** 三合一状态文本（search_status 的返回体）。 */
    private fun searchStateText(): String = buildString {
        appendLine("running=${searchRunning()}")
        appendLine("count=${searchCount()}")
        appendLine("status=${searchStatusText()}")
        append("type=").append(searchTypeLabel())
        append("\n结果集与手机悬浮窗「搜索」页共用（native 全局 g_hits）")
    }

    /** "type" 参数 → MT 类型常量；空串返回 null（由调用方决定默认值）。 */
    private fun parseSearchType(s: String): Int? {
        val t = s.trim().lowercase()
        if (t.isEmpty()) return null
        return when (t) {
            "dword", "d", "int", "int32", "u32" -> MT.DWORD
            "float", "f", "f32" -> MT.FLOAT
            "qword", "q", "int64", "long", "u64" -> MT.QWORD
            "word", "w", "int16", "u16", "short" -> MT.WORD
            "byte", "b", "int8", "u8" -> MT.BYTE
            "double", "e", "float64", "f64" -> MT.DOUBLE
            else -> {
                val n = t.toIntOrNull()
                if (n != null && n in intArrayOf(MT.BYTE, MT.WORD, MT.DWORD,
                        MT.QWORD, MT.FLOAT, MT.DOUBLE)) n else null
            }
        }
    }

    /** 解析 type 参数：空 → fallback；非法 → (null, 可读错误)。 */
    private fun resolveTypeArg(args: JSONObject, fallback: Int): Pair<Int?, String> {
        val raw = args.optString("type", "").trim()
        if (raw.isEmpty()) return fallback to ""
        val t = parseSearchType(raw)
            ?: return null to ("ERR: type 非法：\"$raw\"。可用 dword/float/qword/word/byte/double，" +
                "或数值 4/16/32/2/1/64")
        return t to ""
    }

    /** 区域名 → RANGE_* 值（与 cpp/MemToolTypes.h、Pages.kt 的 Areas.list 一致）。 */
    private val AREA_NAMES = linkedMapOf(
        "all" to 0,
        "java_heap" to 2, "java-heap" to 2, "jh" to 2,
        "c_heap" to 1, "c-heap" to 1, "ch" to 1,
        "c_alloc" to 4, "c-alloc" to 4, "ca" to 4,
        "c_data" to 8, "c-data" to 8, "cd" to 8,
        "c_bss" to 16, "c-bss" to 16, "cb" to 16,
        "anonymous" to 32, "anon" to 32, "a" to 32,
        "java" to 65536, "j" to 65536,
        "stack" to 64, "s" to 64,
        "ashmem" to 524288, "as" to 524288,
        "video" to 1048576, "v" to 1048576,
        "other" to -2080896, "o" to -2080896,
        "bad" to 131072, "b" to 131072,
        "code_app" to 16384, "code-app" to 16384, "xa" to 16384,
        "code_system" to 32768, "code-system" to 32768, "xs" to 32768)

    /**
     * 解析 areas 参数：缺省/all → [0]（RANGE_ALL，即全部内存）。
     * 支持 JSON 数组（整数或区域名），也兼容单个字符串 "32,64" / "all"。
     */
    private fun areasArg(args: JSONObject): Pair<IntArray?, String> {
        val arr = args.optJSONArray("areas")
        if (arr != null) {
            val out = ArrayList<Int>(arr.length())
            for (i in 0 until arr.length()) {
                when (val e = arr.opt(i)) {
                    is Number -> out.add(e.toInt())
                    is String -> {
                        val name = e.trim()
                        if (name.isEmpty()) continue
                        val id = AREA_NAMES[name.lowercase()]
                            ?: return null to ("ERR: areas 里的区域名非法：\"$name\"。" +
                                "可用：" + AREA_NAMES.keys.joinToString("/") +
                                "（或直接给 MemToolTypes 的整数）")
                        out.add(id)
                    }
                    else -> return null to "ERR: areas 只接受整数或区域名字符串"
                }
            }
            return if (out.isEmpty()) intArrayOf(0) to "" else out.toIntArray() to ""
        }
        val raw = args.optString("areas", "").trim()
        if (raw.isEmpty() || raw.equals("all", true)) return intArrayOf(0) to ""
        val out = ArrayList<Int>()
        for (part in raw.split(',')) {
            val p = part.trim()
            if (p.isEmpty()) continue
            val id = p.toIntOrNull() ?: AREA_NAMES[p.lowercase()]
                ?: return null to ("ERR: areas 里无法识别：\"$p\"（用逗号分隔的整数或区域名，" +
                    "如 \"stack,c_heap\"）")
            out.add(id)
        }
        return if (out.isEmpty()) intArrayOf(0) to "" else out.toIntArray() to ""
    }

    /**
     * 校验搜索值写法（与 native ParseTarget 一致：100 / 0x64 / 10~20）。
     * 合法返回 null，否则返回可读中文错误。
     */
    private fun valueErrorFor(value: String, type: Int): String? {
        if (value.isEmpty()) return "ERR: value 不能为空（支持 100 / 0x64 / 10~20）"
        val isFloat = type == MT.FLOAT || type == MT.DOUBLE
        val parts = value.split('~')
        if (parts.size > 2) return "ERR: 区间写法只能是 \"最小~最大\"（只允许一个 ~）"
        val re = if (isFloat)
            Regex("^[+-]?(\\d+(\\.\\d*)?|\\.\\d+)([eE][+-]?\\d+)?$")
        else
            Regex("^(0[xX][0-9a-fA-F]+|[+-]?\\d+)$")
        for (part in parts) {
            val s = part.trim()
            if (s.isEmpty()) return "ERR: 区间两端都不能为空（如 10~20）"
            val low = s.lowercase()
            if (isFloat && (low == "inf" || low == "+inf" || low == "-inf" || low == "nan")) continue
            if (!re.matches(s)) {
                return "ERR: value \"$s\" 与类型 ${MT.name(type)} 不符；" +
                    if (isFloat) "浮点写 1.5 / -2 / 1e-3，区间用 1.0~2.0"
                    else "整数写 100 / 0x64，区间用 10~20"
            }
        }
        return null
    }

    /** 从 raw 的低位字节取 ASCII 预览（可打印字符原样，其余 `.'）。 */
    private fun asciiOf(raw: Long, stride: Int): String {
        val n = if (stride in 1..8) minOf(stride, 4) else 4
        val sb = StringBuilder()
        for (i in 0 until n) {
            val b = ((raw ushr (8 * i)) and 0xFF).toInt()
            sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
        }
        return sb.toString()
    }

    /** 启动精确/范围搜索（native 起 detached 线程，本函数立即返回）。 */
    private fun doSearchStart(args: JSONObject): Pair<Boolean, String> {
        val pid = args.optInt("pid", 0)
        if (pid <= 0) return false to "ERR: 缺少 pid（先用 list_processes 查目标进程）"
        if (!runCatching { NativeBridge.procAlive(pid) }.getOrDefault(false))
            return false to "ERR: 进程 $pid 不存在或已退出（用 list_processes 刷新后再试）"
        val value = args.optString("value", "").trim()
        if (value.isEmpty()) return false to "ERR: 缺少 value（支持 100 / 0x64 / 10~20）"
        val typeArg = resolveTypeArg(args, MT.DWORD)
        val type = typeArg.first ?: return false to typeArg.second
        val areaArg = areasArg(args)
        val areas = areaArg.first ?: return false to areaArg.second
        valueErrorFor(value, type)?.let { return false to it }
        if (searchRunning())
            return false to ("ERR: 已有搜索/过滤在后台运行（status=${searchStatusText()}）。" +
                "native 对并发 searchStart 是直接忽略（不报错），请先等它结束（search_status 轮询）")
        SearchHint.type = type
        SearchHint.pid = pid
        runCatching { NativeBridge.searchStart(pid, type, value, areas) }
        return true to buildString {
            appendLine("已启动精确搜索（异步，已立即返回）")
            appendLine("pid=$pid type=${MT.name(type)} value=\"$value\" " +
                "areas=${areas.joinToString(",")}")
            appendLine("running=${searchRunning()} count=${searchCount()}")
            append("status=${searchStatusText()}")
            append("\n说明：count 是上一轮遗留值，本次结果在后台线程结束时才写入；")
            append("用 search_status 轮询 running，完成后再用 search_page 读结果。")
        }
    }

    /** 分页读取结果（搜索进行中也允许，只返回已完成部分）。 */
    private fun doSearchPage(args: JSONObject): Pair<Boolean, String> {
        var offset = args.optInt("offset", 0)
        if (offset < 0) offset = 0
        var count = args.optInt("count", 20)
        if (count <= 0) count = 20
        if (count > 60) count = 60
        val withAscii = args.optBoolean("ascii", false)
        val running = searchRunning()
        val total = searchCount()
        if (total <= 0) {
            // 搜索进行中还没有已完成结果：这不是失败，返回成功 + 说明，避免 AI 当成报错。
            return if (running)
                true to ("搜索进行中（running=true，status=${searchStatusText()}）：" +
                    "目前还没有已完成的结果。用 search_status 轮询，等 running=false 再读。")
            else
                false to "ERR: 还没有搜索结果（先 search_start 精确搜索，或 fuzzy_start 做模糊快照）"
        }
        if (offset >= total)
            return true to "offset=$offset 超出范围（total=$total，最大有效 offset=${total - 1}）"
        val raw = runCatching { NativeBridge.searchPage(offset, count) }.getOrNull().orEmpty()
        if (raw.isBlank())
            return false to ("ERR: 读取结果页失败（total=$total offset=$offset）。" +
                "可能原因：目标进程已退出；或结果集刚被「改善/新搜索」缩小（count 变了）。" +
                "先 search_status 复核 total，再用新的 offset 重试。")
        val type = SearchHint.type
        val stride = if (type > 0) MT.size(type).coerceAtLeast(1) else 4
        val lines = raw.split('\n').filter { it.isNotBlank() }
        val sb = StringBuilder()
        sb.append("results: total=").append(total)
            .append(" offset=").append(offset)
            .append(" shown=").append(lines.size)
            .append(" running=").append(running)
            .append("  type=").append(if (type > 0) MT.name(type) else "unknown")
            .append('\n')
        sb.append("status=").append(searchStatusText()).append('\n')
        for (ln in lines) {
            val f = ln.split('|')
            if (f.size < 2) continue
            // native 给的是 "addr|raw16hex"，地址与值都可能是无符号 64 位，
            // 用 MT.parseHex（内部 parseUnsignedLong，项目内通用）解析。
            val addr = MT.parseHex(f[0]) ?: continue
            val rawVal = MT.parseHex(f[1]) ?: 0L
            sb.append("0x").append(java.lang.Long.toHexString(addr))
            sb.append("  ")
            if (type > 0) {
                sb.append(String.format("%0${MT.size(type) * 2}X", rawVal))
                sb.append("  ").append(MT.fmt(type, rawVal))
            } else {
                // 类型未知（UI 发起的搜索）：只给原始 hex，不瞎解释成有符号/浮点。
                sb.append(java.lang.Long.toHexString(rawVal).uppercase())
                sb.append("  (raw)")
            }
            if (withAscii) sb.append("  |").append(asciiOf(rawVal, stride)).append("|")
            sb.append('\n')
        }
        sb.append("(offset ").append(offset).append("..").append(offset + lines.size - 1)
            .append(" / total ").append(total)
            .append("；下一页 offset=").append(offset + lines.size).append(")")
        return true to sb.toString()
    }

    /** 精确改善（异步，native 用已保存的 pid/结果集，不接受范围）。 */
    private fun doSearchRefine(args: JSONObject): Pair<Boolean, String> {
        val value = args.optString("value", "").trim()
        if (value.isEmpty()) return false to "ERR: 缺少 value（要保留的目标值，如 100 / 0x64）"
        if (value.contains('~'))
            return false to "ERR: 改善不支持范围写法（10~20 只能用于 search_start；" +
                "模糊搜索请用 fuzzy_filter）"
        if (searchRunning())
            return false to ("ERR: 已有搜索/过滤在后台运行（status=${searchStatusText()}），" +
                "等它结束后再改善")
        if (searchCount() <= 0)
            return false to "ERR: 当前没有可改善的结果（先 search_start 精确搜索）"
        val typeArg = resolveTypeArg(args, if (SearchHint.type > 0) SearchHint.type else MT.DWORD)
        val type = typeArg.first ?: return false to typeArg.second
        valueErrorFor(value, type)?.let { return false to it }
        SearchHint.type = type
        runCatching { NativeBridge.searchRefine(type, value) }
        return true to buildString {
            appendLine("已启动「改善」（异步，已立即返回）")
            appendLine("type=${MT.name(type)} value=\"$value\"")
            appendLine("running=${searchRunning()} count=${searchCount()}")
            append("status=${searchStatusText()}")
            append("\n说明：count 在后台过滤结束时才更新；反复用新的 value 改善可逐步收敛。")
        }
    }

    /** 清空结果（不打断后台线程）。 */
    private fun doSearchReset(): Pair<Boolean, String> {
        runCatching { NativeBridge.searchReset() }
        return true to buildString {
            appendLine("已清空搜索结果（search_reset）")
            appendLine("running=${searchRunning()} count=${searchCount()}")
            append("status=${searchStatusText()}")
            if (searchRunning())
                append("\n注意：后台仍有搜索线程在跑，它结束时会把结果写回（先等 running=false 再清更稳）。")
        }
    }

    /** 模糊搜索初始化（全量快照，异步）。 */
    private fun doFuzzyStart(args: JSONObject): Pair<Boolean, String> {
        val pid = args.optInt("pid", 0)
        if (pid <= 0) return false to "ERR: 缺少 pid（先用 list_processes 查目标进程）"
        if (!runCatching { NativeBridge.procAlive(pid) }.getOrDefault(false))
            return false to "ERR: 进程 $pid 不存在或已退出（用 list_processes 刷新后再试）"
        val typeArg = resolveTypeArg(args, MT.DWORD)
        val type = typeArg.first ?: return false to typeArg.second
        val areaArg = areasArg(args)
        val areas = areaArg.first ?: return false to areaArg.second
        if (searchRunning())
            return false to ("ERR: 已有搜索/过滤在后台运行（status=${searchStatusText()}），" +
                "等它结束再初始化")
        SearchHint.type = type
        SearchHint.pid = pid
        runCatching { NativeBridge.fuzzyStart(pid, type, areas) }
        return true to buildString {
            appendLine("已启动模糊搜索初始化（异步快照，已立即返回）")
            appendLine("pid=$pid type=${MT.name(type)} areas=${areas.joinToString(",")}")
            appendLine("running=${searchRunning()} count=${searchCount()}")
            append("status=${searchStatusText()}")
            append("\n下一步：等 running=false（快照完成，上限 1000000 条）后，用 fuzzy_filter 按变化筛选。")
        }
    }

    /** 模糊改善（异步）。 */
    private fun doFuzzyFilter(args: JSONObject): Pair<Boolean, String> {
        val op = parseFuzzyOp(args.opt("op"))
            ?: return false to ("ERR: op 非法（或缺失）。用 0/unchanged=未变化、1/changed=有变化、" +
                "2/increased=变大、3/decreased=变小")
        if (searchRunning())
            return false to ("ERR: 已有搜索/过滤在后台运行（status=${searchStatusText()}），" +
                "等它结束再过滤")
        // 模糊初始化会把结果集清空，所以不能用"结果数>0"做守卫，
        // 否则初始化后第一次过滤就被拦下（用户实测：模糊永远 0 条）。
        if (!runCatching { NativeBridge.fuzzyReady() }.getOrDefault(false))
            return false to ("ERR: 模糊快照未就绪（先 fuzzy_start 做一次初始化）；" +
                "精确搜索结果请用 search_refine")
        runCatching { NativeBridge.fuzzyFilter(op) }
        val opName = when (op) {
            0 -> "未变化"; 1 -> "有变化"; 2 -> "变大"; else -> "变小"
        }
        return true to buildString {
            appendLine("已下发模糊「改善」（异步，已立即返回）")
            appendLine("op=$op ($opName)")
            appendLine("running=${searchRunning()} count=${searchCount()}")
            append("status=${searchStatusText()}")
            append("\n说明：count 在过滤结束时更新；可反复调用逐步收敛。")
        }
    }

    /** op：整数 0..3 或 unchanged/changed/increased/decreased（也接受中文）。 */
    private fun parseFuzzyOp(v: Any?): Int? {
        if (v == null || v == org.json.JSONObject.NULL) return null
        if (v is Number) return v.toInt().takeIf { it in 0..3 }
        return when (v.toString().trim().lowercase()) {
            "0", "unchanged", "same", "no_change", "nochange", "未变化", "未变", "无变化" -> 0
            "1", "changed", "change", "有变化", "变化" -> 1
            "2", "increased", "increase", "up", "变大", "增加", "增加了" -> 2
            "3", "decreased", "decrease", "down", "变小", "减少", "减少了" -> 3
            else -> null
        }
    }

    // ═══════════════════ 注入 ═══════════════════

    /** 用 ptrace 注入器（或零 ptrace）注入到指定 pid；成功后记录目标并连接 agent。 */
    // ───────────── Java/ART hook（MCP 声明式封装，底层走 agent 的 Lua artHook）─────────────
    /**
     * 注入。
     *
     * pkg 非空且没有额外开关时走**按包名注入器**（`injector <pkg>`）：
     * 这条路径由注入器自己在最早期抓住进程，比"Kotlin 轮询 pidof 再 spawn 一次
     * 注入器"快几百毫秒——后者会把注入拖到目标基线之后，反作弊一看"新增匿名
     * 可执行页 + 289ms 未调度"就命中了（用户实测）。
     */
    fun injectByPid(pid: Int, zero: Boolean = false, extraFlags: String = "",
                    pkg: String = ""): Pair<Boolean, String> =
        InjectionActions.injectByPid(pid, zero, extraFlags, pkg)

    fun finalizeInject(pid: Int, out: String, zero: Boolean,
                       extraFlags: String = "", cleanup: String = "",
                       wasConnected: Boolean = false, oldInst: String? = null,
                       oldHooks: String = "?", oldPid: Int = 0): Pair<Boolean, String> =
        InjectionActions.finalizeInject(pid, out, zero, extraFlags, cleanup,
            wasConnected, oldInst, oldHooks, oldPid)

    /**
     * 动机：`inject_pid` 只能往"已经跑起来几十秒"的进程里塞，而很多目标在启动后
     * 几秒就完成初始化 / 开始自检，最干净的注入窗口已经错过。
     * 这里把「force-stop → am start → 轮询 pid → 注入 → 连 agent → autorun」串成一步，
     * 并返回两个耗时，方便判断有没有抢到窗口。
     */
    private fun doLaunchAndInject(ctx: Context, args: JSONObject): Pair<Boolean, String> {
        val pkg = args.optString("pkg", "").trim()
        if (pkg.isEmpty()) return false to "ERR: 需要 pkg（如 com.miui.calculator）"
        return DebugActions.launchAndInject(ctx, InjectFlow.Opts(
            pkg = pkg, zero = args.optBoolean("zero", false),
            restart = args.optBoolean("restart", true), launchIfNeeded = true,
            waitMs = args.optInt("wait_ms", 8000).coerceIn(500, 30000),
            activity = args.optString("activity", "").trim(),
            extraFlags = buildInjectorFlags(args)), autorunSpec(args))
    }

    /**
     * P1-21：把 agent 返回的 Java 栈行（`className|method|file|line|native`）压成一行摘要：
     * `a.B.c(X.java:12) <- a.B.d(X.java:30) <- ...`
     * 错误行（`ERR ...`）与空行会被跳过；解析不出任何帧时返回空串。
     */
    private fun compactJavaStack(raw: String, maxFrames: Int = 8): String {
        if (raw.isBlank()) return ""
        val frames = ArrayList<String>(maxFrames)
        for (ln in raw.lineSequence()) {
            if (ln.isBlank()) continue
            val p = ln.split('|')
            if (p.size < 4) continue          // "ERR ..." 这类行
            frames.add(p[0].trim() + "." + p[1].trim() + "(" + p[2].trim() + ":" + p[3].trim() + ")")
            if (frames.size >= maxFrames) break
        }
        return frames.joinToString(" <- ")
    }

    /**
     * -m memfd / -H hide-maps / -S hide-solist / -C dlclose-hide /
     * -D deep-obfuscate / -n no-copy；`stealth=true` = memfd + hide-maps + dlclose-hide。
     * 注意：零 ptrace（zero=true）路径不使用这些开关。
     */
    private fun buildInjectorFlags(args: JSONObject): String {
        var memfd = args.optBoolean("memfd", false)
        var hideMaps = args.optBoolean("hide_maps", false)
        val hideSolist = args.optBoolean("hide_solist", false)
        var dlcloseHide = args.optBoolean("dlclose_hide", false)
        val deep = args.optBoolean("deep_obfuscate", false)
        val noCopy = args.optBoolean("no_copy", false)
        if (args.optBoolean("stealth", false)) {
            memfd = true; hideMaps = true; dlcloseHide = true
        }
        val sb = StringBuilder()
        if (memfd) sb.append(" -m")
        if (hideMaps) sb.append(" -H")
        if (hideSolist) sb.append(" -S")
        if (dlcloseHide) sb.append(" -C")
        if (deep) sb.append(" -D")
        if (noCopy) sb.append(" -n")
        return sb.toString()
    }

    internal fun classifyInjectFailure(out: String, pid: Int, zero: Boolean): String =
        InjectionActions.classifyInjectFailure(out, pid, zero)

    /** 允许 "0x1234" / "1234" / 十进制数字（JSON number 被 optString 转成十进制）。 */
    private fun parseAddr(s: String): Long {
        val t = s.trim()
        return runCatching {
            when {
                t.startsWith("0x", true) -> t.substring(2).toLong(16)
                t.isEmpty() -> 0L
                // 纯数字且不含 a-f：既可能是十进制也可能是十六进制；地址一般以 0x 给出，
                // 这里对纯数字按十进制处理，避免 1000 被当成 0x1000。
                t.all { it.isDigit() } -> t.toLong()
                else -> t.toLong(16)
            }
        }.getOrDefault(0L)
    }

    private fun hexToBytes(s: String): ByteArray? {
        val t = s.trim().replace(" ", "").replace("\n", "")
        if (t.isEmpty() || t.length % 2 != 0) return null
        if (!t.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        val out = ByteArray(t.length / 2)
        for (i in out.indices) {
            out[i] = t.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    // ═══════════════════ 地址表达式（P2-16，mem_page 的 addr）═══════════════════

    /**
     * 解析 mem_page 的 addr 表达式。支持：
     *   · 纯数字：`0x1234` / `1234`（十进制）/ `7f3a12c4`（无 0x 前缀的纯 hex，与 parseAddr 语义一致）
     *   · 模块 ± 偏移：`libxxx.so+0x1234` / `libxxx.so-0x10`
     *     （模块名交给 [moduleBase]，支持短名 / 全路径 / 包含匹配，需要 agent 已连接）
     *   · 纯数字加减：`0x1000+0x20` / `0x1000-0x20`
     * 返回 (地址, 错误文本)：成功时第二项为空串；失败时第一项为 null，
     * 且错误文本会指出**哪一段**没解析出来（模块项 / 偏移项 / 运算符个数）。
     */
    private fun resolveAddrExpr(raw: String): Pair<Long?, String> {
        val s = raw.trim()
        if (s.isEmpty()) return null to "ERR: 缺少 addr"
        asPlainNumber(s)?.let { return it to "" }

        // 只认一个运算符：从左往右找"右侧能解析成数字"的 +/-。
        // 这样模块名自带的连字符（如 libfoo-bar.so）不会被误当运算符。
        var opIdx = -1
        var op = ' '
        var i = 1
        while (i < s.length) {
            val c = s[i]
            if (c == '+' || c == '-') {
                val rhsProbe = s.substring(i + 1).trim()
                if (rhsProbe.isNotEmpty() && asPlainNumber(rhsProbe) != null) {
                    if (opIdx >= 0)
                        return null to ("ERR: 只支持一个 + 或 -；\"$s\" 里有多个运算符，" +
                            "更复杂的表达式请先自己算成地址再传")
                    opIdx = i
                    op = c
                }
            }
            i++
        }
        if (opIdx < 0) {
            // 没有运算符：也允许只给模块名 → 直接取该模块基址
            moduleBase(s)?.let { return it to "" }
            return null to ("ERR: 无法解析地址 \"$s\"。支持 0x1234 / 1234 / libxxx.so+0x1234 / " +
                "libxxx.so-0x10 / 0x1000+0x20（模块名需 agent 已连接，可先用 list_modules 确认）")
        }
        val lhs = s.substring(0, opIdx).trim()
        val rhsText = s.substring(opIdx + 1).trim()
        if (lhs.isEmpty()) return null to "ERR: 运算符 \"$op\" 左侧缺少地址或模块名"
        val rhs = asPlainNumber(rhsText)
            ?: return null to "ERR: 偏移项 \"$rhsText\" 不是合法数字（支持 0x1234 / 1234）"
        val baseNum = asPlainNumber(lhs)
        val base: Long
        val baseDesc: String
        if (baseNum != null) {
            base = baseNum
            baseDesc = "0x" + java.lang.Long.toHexString(baseNum)
        } else {
            val b = moduleBase(lhs)
                ?: return null to ("ERR: 模块项 \"$lhs\" 解析失败：没有找到该模块。" +
                    "先确认 agent 已连接，再用 list_modules 看已加载的 so 名" +
                    "（支持短名/全路径/包含匹配）")
            base = b
            baseDesc = "模块 \"$lhs\"(base=0x" + java.lang.Long.toHexString(b) + ")"
        }
        val v = if (op == '+') base + rhs else base - rhs
        if (v <= 0) {
            return null to ("ERR: 计算结果不是有效地址：" + baseDesc + " " + op + " 0x" +
                java.lang.Long.toHexString(rhs) + " = 0x" + java.lang.Long.toHexString(v) +
                "（<= 0 或溢出）")
        }
        return v to ""
    }

    /** 纯数字（十进制 / 0x 十六进制 / 无前缀纯 hex）→ Long；带符号或含其他字符返回 null。 */
    private fun asPlainNumber(s: String): Long? {
        val t = s.trim()
        if (t.isEmpty()) return null
        return runCatching {
            when {
                t.startsWith("0x", true) -> {
                    val h = t.substring(2)
                    if (h.isEmpty() || !h.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' })
                        null
                    else java.lang.Long.parseUnsignedLong(h, 16)
                }
                t.all { it.isDigit() } -> t.toLongOrNull()
                // 无 0x 前缀的纯 hex 串（与 parseAddr 对 "7f3a12c4" 的处理保持一致）
                t.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' } ->
                    java.lang.Long.parseUnsignedLong(t, 16)
                else -> null
            }
        }.getOrNull()
    }

    // ═══════════════════ 注入后自动执行脚本（P1-12）═══════════════════

    /**
     * inject_pid 成功后调用：显式传入的 autorun 优先，否则读固定文件
     * `<filesDir>/scripts/autorun.lua`。返回要**追加**在注入结果后面的文本。
     *
     * 语义：autorun 失败**不改变**注入成功的判定（inject_pid 仍返回 ok），
     * 但这里必须把失败原因写清楚，方便 AI / 人直接定位。
     */
    private fun autorunSpec(args: JSONObject): DebugActions.AutorunSpec = when {
        args.optBoolean("no_autorun", false) -> DebugActions.AutorunSpec.Skip
        args.optString("autorun", "").isNotBlank() ->
            DebugActions.AutorunSpec.Source(args.optString("autorun", ""))
        else -> DebugActions.AutorunSpec.Stored
    }
}
