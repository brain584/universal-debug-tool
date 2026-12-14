package com.Alive.Trace.overlay

import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.ArrayAdapter
import android.widget.TextView
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/** Script-page workflows. Operations share DebugActions with MCP, not its JSON dispatcher. */
internal class ScriptDebugUi(private val m: OverlayManager) {
    fun javaHooks() {
        val body = body("Java Hook 需要已注入并连接 agent。替换返回值/回调可能改变目标行为。")
        action(body, "安装 Java Hook") { installHook() }
        action(body, "查看已安装 Hook（含 ID）") { execute("Java Hook 列表") { DebugActions.artHooks() } }
        action(body, "按 Hook ID 卸载") { removeHook() }
        action(body, "读取 Hook 命中 / Lua 日志") { logs() }
        action(body, "停止脚本 / 取消任务") { executionControl() }
        recent(body)
        dialog("Java Hook", body)
    }

    private fun installHook() {
        val body = body("log 仅记录命中；replace 返回非 nil 值时跳过原方法。当前桥接将 nil 视为透传，因此 null 类型不能强制返回 Java null；script 的 return nil 也透传原方法。")
        val cls = field(body, "Java 类名 *", "如 com.example.Player")
        val method = field(body, "方法名 *", "如 getScore")
        val signature = field(body, "JNI 签名（可选，重载建议填写）", "如 ()I")
        val mode = choice(body, "Hook 模式", listOf("log", "replace", "script"))
        val type = choice(body, "replace 返回类型", listOf("auto", "number", "boolean", "string", "null"))
        val value = field(body, "replace 返回值", "boolean: true/false；number: 有限数值")
        val script = field(body, "script 回调体", "如 print(ctx.id); return nil", multiline = true)
        val status = status(body)
        action(body, "确认安装 Hook") {
            validate(status) {
                val className = required(cls, "Java 类名")
                val methodName = required(method, "方法名")
                val selectedMode = mode.selectedItem.toString()
                val valueType = type.selectedItem.toString()
                val raw = value.text.toString()
                val typedValue: Any? = if (selectedMode != "replace") null else when (valueType) {
                    "null" -> null
                    "boolean" -> when (raw.trim()) {
                        "true" -> true
                        "false" -> false
                        else -> error("返回值必须是 true 或 false")
                    }
                    "number" -> raw.trim().toDoubleOrNull()?.takeIf { it.isFinite() }
                        ?: error("返回值必须是有限数值")
                    else -> raw
                }
                val callback = script.text.toString()
                if (selectedMode == "script" && callback.isBlank()) error("script 模式需要填写回调体")
                val request = DebugActions.ArtHookRequest(
                    className = className, method = methodName,
                    signature = signature.text.toString().trim(), mode = selectedMode,
                    value = typedValue, valueType = valueType, script = callback
                )
                confirm("安装 Java Hook", "$className.$methodName ${request.signature}\n模式：$selectedMode\n替换返回类型：$valueType\n返回值：${if (selectedMode == "replace") typedValue else "不使用"}\n回调：${if (selectedMode == "script") callback else "不使用"}\n将修改目标进程的方法行为。") {
                    execute("安装 Java Hook") { DebugActions.artHook(request) }
                }
            }
        }
        dialog("安装 Java Hook", body)
    }

    private fun removeHook() {
        val body = body("先查看 Hook 列表确认 ID；卸载后恢复原方法。")
        val id = field(body, "Hook ID *", "正整数")
        val status = status(body)
        action(body, "确认卸载") {
            validate(status) {
                val hookId = positive(id, "Hook ID")
                confirm("卸载 Java Hook", "卸载 Hook #$hookId，恢复原方法。") {
                    execute("卸载 Hook #$hookId") { DebugActions.artUnhook(hookId) }
                }
            }
        }
        dialog("卸载 Java Hook", body)
    }

    private fun logs() {
        val body = body("读取 agent 中最近的 Hook 命中记录和 Lua 输出。")
        val lines = field(body, "日志行数（1–400）", "100", initial = "100")
        val status = status(body)
        action(body, "读取日志") {
            validate(status) {
                val count = positive(lines, "日志行数")
                require(count <= 400) { "日志行数不能超过 400" }
                execute("最近 $count 行日志") { DebugActions.agentLogs(count) }
            }
        }
        dialog("Hook / Lua 日志", body)
    }

    fun il2cpp() {
        val body = body("使用目标设备上的 il2cpp.lua。类查找可能匹配多项；静态读写、调用和分配使用第一项，请先确认类名。")
        action(body, "初始化 / 枚举程序集") { il2cppForm("init", "初始化 / 程序集") }
        action(body, "查找类") { il2cppForm("find", "查找 IL2CPP 类") }
        action(body, "查看类方法") { il2cppForm("methods", "类方法") }
        action(body, "查看类字段") { il2cppForm("fields", "类字段") }
        action(body, "读取静态字段（raw）") { il2cppForm("getstatic", "读取静态字段") }
        action(body, "写入静态字段（raw）") { il2cppForm("setstatic", "写入静态字段") }
        action(body, "调用静态方法（实例指针为 0）") { il2cppForm("invoke", "调用静态方法") }
        action(body, "分配对象（不调用构造函数）") { il2cppForm("new", "分配 IL2CPP 对象") }
        action(body, "创建 IL2CPP 字符串") { il2cppForm("string", "创建 IL2CPP 字符串") }
        action(body, "执行 IL2CPP Lua 片段") { il2cppForm("eval", "IL2CPP Lua 片段") }
        action(body, "停止脚本 / 取消任务") { executionControl() }
        recent(body)
        dialog("IL2CPP 脚本调试", body)
    }

    private fun il2cppForm(cmd: String, title: String) {
        val body = body("需要已注入且连接 SO 通道。将加载并初始化指定的 Lua 库，查询也会执行库代码。")
        val lib = field(body, "IL2CPP 库路径 *", "目标设备上的绝对路径", initial = "/storage/emulated/0/rbwork/il2cpp.lua")
        val cls = if (cmd in setOf("find", "methods", "fields", "getstatic", "setstatic", "invoke", "new"))
            field(body, "类名 / 命名空间筛选 *", "如 Namespace.Player") else null
        val fld = if (cmd == "getstatic" || cmd == "setstatic") field(body, "静态字段名 *", "如 Instance") else null
        val method = if (cmd == "invoke") field(body, "静态方法名 *", "如 Reset") else null
        val argc = if (cmd == "invoke") field(body, "方法参数数量（可选，用于区分重载）", "非负整数") else null
        val args = if (cmd == "invoke") field(body, "Lua 参数表达式列表（非 JSON）", "如 1, true, \"hello\"；无参数留空", multiline = true) else null
        val value = if (cmd == "setstatic") field(body, "原始值（Lua 表达式）*", "如 0 或 0x1234") else null
        val text = if (cmd == "string") field(body, "字符串内容（允许为空）", "原文创建，不作为代码执行", multiline = true) else null
        val script = if (cmd == "eval") field(body, "Lua 代码 *", "可直接使用已初始化的 M；如 print(M.d)", multiline = true) else null
        val status = status(body)
        action(body, "检查并执行") {
            validate(status) {
                val path = required(lib, "IL2CPP 库路径")
                require(path.startsWith("/")) { "库路径必须是目标设备上的绝对路径" }
                val className = cls?.let { required(it, "类名") }.orEmpty()
                val fieldName = fld?.let { required(it, "静态字段名") }.orEmpty()
                val methodName = method?.let { required(it, "静态方法名") }.orEmpty()
                val count = argc?.text?.toString()?.trim().orEmpty()
                if (count.isNotEmpty()) require(count.toIntOrNull()?.let { it >= 0 } == true) { "参数数量必须是非负整数" }
                val rawValue = value?.let { required(it, "原始值") } ?: "0"
                val code = script?.let { required(it, "Lua 代码", trim = false) }.orEmpty()
                val callArgs = args?.text?.toString().orEmpty()
                val content = text?.text?.toString().orEmpty()
                val request = DebugActions.Il2CppRequest(cmd = cmd, className = className,
                    method = methodName, field = fieldName, args = callArgs, value = rawValue,
                    argc = count, script = code, lib = path, text = content)
                val summary = buildString {
                    append("库：$path\n")
                    if (className.isNotEmpty()) append("类：$className\n")
                    if (fieldName.isNotEmpty()) append("字段：$fieldName\n")
                    if (methodName.isNotEmpty()) append("静态方法：$methodName；参数数量：${count.ifEmpty { "自动匹配" }}\n")
                    if (cmd == "setstatic") append("写入表达式：$rawValue\n")
                    if (cmd == "invoke") append("Lua 参数表达式：${callArgs.ifEmpty { "无" }}\n")
                    if (cmd == "eval") append("执行代码：$code\n")
                    if (cmd == "string") append("字符串：$content\n")
                    append("加载库会执行 Lua；写入、调用、分配及代码执行可能改变目标状态或导致崩溃。")
                }
                confirm(title, summary) { execute(title) { DebugActions.il2cpp(request) } }
            }
        }
        dialog(title, body)
    }

    fun autorun() {
        val body = body("固定管理 scripts/autorun.lua，与脚本页草稿分离。保存后在后续注入并连接成功时自动执行；不会立即执行。")
        val editor = field(body, "自动执行的 Lua 源码", "正在读取…", multiline = true)
        editor.isEnabled = false
        val status = status(body).apply { text = "正在后台读取 autorun…" }
        var loaded = false
        fun load() {
            editor.isEnabled = false
            loaded = false
            val accepted = submit("读取 autorun", control = false, work = { DebugActions.readAutorun(m.act) }) { result ->
                // A fast local read may complete before the dialog attaches. Updating these
                // local views is safe even if the user has already dismissed the dialog.
                loaded = result.first
                editor.isEnabled = result.first
                if (result.first) editor.setText(result.second)
                status.text = if (result.first) "已读取；空白源码保存相当于关闭 autorun。" else "读取失败：${result.second}"
            }
            if (!accepted) status.text = "后台仍有任务，未读取；稍后点重新读取。"
        }
        action(body, "重新读取（丢弃未保存内容）") {
            confirm("重新读取 autorun", "将丢弃当前编辑内容，重新读取已保存源码。") { load() }
        }
        action(body, "保存 autorun") {
            validate(status) {
                require(loaded) { "请先成功读取 autorun，避免覆盖未知内容" }
                val source = editor.text.toString()
                require(source.toByteArray(Charsets.UTF_8).size <= 1_048_576) { "autorun 不能超过 1 MiB" }
                confirm("保存 autorun", if (source.isBlank()) "源码为空白，将删除 autorun 文件，关闭自动执行。" else "保存以下源码，之后每次注入可能自动运行（不会立即执行）：\n$source") {
                    execute("保存 autorun") { DebugActions.setAutorun(m.act, source) }
                }
            }
        }
        action(body, "关闭 autorun（删除已存源码）") {
            confirm("关闭 autorun", "删除已保存的 autorun 文件。当前未保存编辑不会落盘，且已在运行的脚本不会因此停止。") {
                execute("关闭 autorun") { DebugActions.setAutorun(m.act, "") }
            }
        }
        dialog("autorun 编辑", body)
        load()
    }

    fun executionControl() {
        val body = body("停止/取消使用独立后台通道，不排在脚本执行或 IL2CPP 操作之后。只向目标请求停止，不杀进程；已完成的修改不会回滚。")
        stopButton(body)
        val task = field(body, "主线程任务 ID（取消指定任务）", "正整数；可从任务提交结果获取")
        val status = status(body)
        action(body, "取消指定任务") {
            validate(status) {
                val id = positive(task, "任务 ID")
                confirm("取消任务 #$id", "向 agent 请求取消主线程任务 #$id。已执行的操作不会撤销。") {
                    execute("取消任务 #$id", control = true) { DebugActions.kill("task", id.toString()) }
                }
            }
        }
        action(body, "取消所有主线程任务") {
            confirm("取消全部任务", "发送任务 ID 0，取消所有待执行的主线程任务；不会回滚已执行任务。") {
                execute("取消所有主线程任务", control = true) { DebugActions.kill("task", "0") }
            }
        }
        recent(body)
        dialog("脚本停止 / 任务取消", body)
    }

    private fun stopButton(body: LinearLayout) {
        action(body, "停止当前脚本（独立通道）") {
            confirm("停止脚本", "向当前 agent 发送停止请求。不会卸载 Hook、删除 autorun 或撤销已完成的修改。") {
                execute("停止当前脚本", control = true) { DebugActions.kill("script") }
            }
        }
    }

    private fun execute(title: String, control: Boolean = false, work: () -> Pair<Boolean, String>) {
        val record = Record(title, "执行中：$title…")
        if (!submit(title, control, work) { result ->
                record.text = ((if (result.first) "成功\n" else "失败\n") + result.second).take(MAX_OUTPUT)
            }) return
        synchronized(results) {
            results.add(record)
            while (results.size > 8) results.removeAt(0)
        }
        showResult(record)
    }

    /** No queue: at most one normal action and one independent control action globally. */
    private fun submit(title: String, control: Boolean, work: () -> Pair<Boolean, String>, done: (Pair<Boolean, String>) -> Unit): Boolean {
        val gate = if (control) controlBusy else busy
        if (!gate.compareAndSet(false, true)) {
            m.toast(if (control) "停止/取消请求正在发送，请稍候" else "已有后台任务；可独立停止脚本或取消任务")
            return false
        }
        try {
            (if (control) controls else worker).execute {
                val result = try { work() } catch (e: Exception) {
                    false to (e.message ?: e.javaClass.simpleName)
                } finally { gate.set(false) }
                m.onUi { done(result) }
            }
        } catch (_: RejectedExecutionException) {
            gate.set(false)
            m.toast("$title 暂不可用，请稍后重试")
            return false
        }
        return true
    }

    private fun showResult(record: Record) {
        val body = body("关闭结果不会取消后台任务；重新打开对应专用页可查看最近结果。")
        stopButton(body)
        action(body, "取消主线程任务…") { executionControl() }
        val output = tv(m.act, record.text, 12f, overlayForeground(m.act)).apply { setTextIsSelectable(true) }
        body.addView(output)
        val updater = object : Runnable {
            override fun run() {
                if (!output.isAttachedToWindow) return
                if (output.text.toString() != record.text) output.text = record.text
                output.postDelayed(this, 300)
            }
        }
        output.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) { output.post(updater) }
            override fun onViewDetachedFromWindow(v: View) { output.removeCallbacks(updater) }
        })
        action(body, "复制当前结果") { copyText(m.act, record.text) }
        dialog(record.title, body)
    }

    private fun recent(body: LinearLayout) {
        val snapshot = synchronized(results) { results.toList().asReversed() }
        if (snapshot.isNotEmpty()) body.addView(tv(m.act, "最近结果（最多 8 项）", 12f, ggMuted(m.act)))
        snapshot.forEach { record -> action(body, "查看：${record.title}") { showResult(record) } }
    }

    private fun body(description: String) = LinearLayout(m.act).apply {
        orientation = LinearLayout.VERTICAL
        addView(tv(m.act, description, 12f, ggMuted(m.act)))
    }

    private fun action(body: LinearLayout, label: String, click: () -> Unit) {
        body.addView(tv(m.act, label, 14f, overlayLink(m.act)).apply {
            minHeight = m.dp(44)
            setPadding(0, m.dp(10), 0, m.dp(10))
            setOnClickListener { click() }
        })
    }

    private fun field(body: LinearLayout, label: String, placeholder: String, initial: String = "", multiline: Boolean = false): EditText {
        body.addView(tv(m.act, label, 12f, ggMuted(m.act)))
        return ClipboardEditText(m.act).apply {
            textSize = 13f
            setTextColor(overlayForeground(m.act))
            setBackgroundColor(overlayField(m.act))
            hint = placeholder
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                (if (multiline) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0)
            imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI
            // Let the dialog's single bounded ScrollView handle short landscape screens.
            if (multiline) minLines = 3
            setText(initial)
            body.addView(this, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }

    private fun choice(body: LinearLayout, label: String, values: List<String>): Spinner {
        body.addView(tv(m.act, label, 12f, ggMuted(m.act)))
        return Spinner(m.act).apply {
            adapter = ArrayAdapter(m.act, android.R.layout.simple_spinner_dropdown_item, values)
            body.addView(this)
        }
    }

    private fun status(body: LinearLayout): TextView = tv(m.act, "", 12f, overlayForeground(m.act)).also { body.addView(it) }

    private fun validate(status: TextView, block: () -> Unit) {
        try { status.text = ""; block() } catch (e: IllegalArgumentException) {
            status.text = "参数错误：${e.message}"
        } catch (e: IllegalStateException) {
            status.text = "参数错误：${e.message}"
        }
    }

    private fun required(field: EditText, label: String, trim: Boolean = true): String {
        val value = field.text.toString().let { if (trim) it.trim() else it }
        if (value.isBlank()) { field.error = "$label 不能为空"; error("$label 不能为空") }
        return value
    }

    private fun positive(field: EditText, label: String): Int = required(field, label).toIntOrNull()
        ?.takeIf { it > 0 } ?: run { field.error = "$label 必须是正整数"; error("$label 必须是正整数") }

    private fun confirm(title: String, message: String, action: () -> Unit) {
        m.dialog("确认：$title", tv(m.act, message, 12f, overlayForeground(m.act)), listOf(
            Triple("取消", false) {}, Triple("确认", true, action)
        ), stackOnTop = true)
    }

    private fun dialog(title: String, body: LinearLayout) {
        // OverlayManager.dialog measures/caps its one ScrollView to 83% of available height.
        m.dialog(title, body, listOf(Triple("关闭", false) {}))
    }

    private class Record(val title: String, @Volatile var text: String)

    private companion object {
        const val MAX_OUTPUT = 100_000
        val results = mutableListOf<Record>()
        val busy = AtomicBoolean(false)
        val controlBusy = AtomicBoolean(false)
        fun executor(name: String) = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS,
            SynchronousQueue<Runnable>(), { task -> Thread(task, name).apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy())
        val worker = executor("atrace-script-actions")
        val controls = executor("atrace-script-stop")
    }
}
