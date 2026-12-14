package com.Alive.Trace.overlay

import android.content.Context
import java.io.File

/** Shared blocking operations for dedicated UI and protocol adapters. Call off the UI thread. */
object DebugActions {
    data class Il2CppRequest(
        val cmd: String, val className: String = "", val method: String = "",
        val field: String = "", val args: String = "", val value: String = "0",
        val argc: String = "", val script: String = "",
        val lib: String = "/storage/emulated/0/rbwork/il2cpp.lua", val text: String = "",
    )
    data class ArtHookRequest(
        val className: String, val method: String, val signature: String = "",
        val mode: String = "log", val value: Any? = null,
        val valueType: String = "auto", val script: String = "",
    )

    sealed class AutorunSpec {
        object Skip : AutorunSpec()
        object Stored : AutorunSpec()
        data class Source(val script: String) : AutorunSpec()
        data class Path(val path: String) : AutorunSpec()
    }

    private val injectionLock = Any()

    fun injectPid(ctx: Context, pid: Int, zero: Boolean = false, extraFlags: String = "",
                  autorun: AutorunSpec = AutorunSpec.Stored): Pair<Boolean, String> = synchronized(injectionLock) {
        completeInjection(ctx, InjectionActions.injectByPid(pid, zero, extraFlags), autorun, pid)
    }

    fun launchAndInject(ctx: Context, opts: InjectFlow.Opts,
                        autorun: AutorunSpec = AutorunSpec.Stored): Pair<Boolean, String> = synchronized(injectionLock) {
        val started = System.currentTimeMillis()
        val result = InjectFlow.run(ctx, opts)
        // finalizeInject reports its actual target, never derive it from mutable global selection.
        val targetPid = Regex("注入成功 pid=(\\d+)").find(result.second)
            ?.groupValues?.get(1)?.toIntOrNull() ?: 0
        val completed = completeInjection(ctx, result, autorun, targetPid)
        completed.first to (completed.second + "\n总用时 ${System.currentTimeMillis() - started}ms")
    }

    private fun completeInjection(ctx: Context, result: Pair<Boolean, String>,
                                  autorun: AutorunSpec, targetPid: Int): Pair<Boolean, String> {
        if (!result.first) return result // Never autorun after a failed injection.
        return true to (result.second + autorunSection(ctx, autorun, targetPid))
    }

    private const val MAX_AUTORUN_BYTES = 1024 * 1024

    private fun autorunSection(ctx: Context, spec: AutorunSpec, targetPid: Int): String {
        if (spec is AutorunSpec.Skip)
            return "\nautorun: 已跳过（已存脚本未改动）"
        val source: String
        val script: String
        when (spec) {
            is AutorunSpec.Source -> { source = "参数 autorun"; script = spec.script }
            is AutorunSpec.Path, is AutorunSpec.Stored -> {
                val file = if (spec is AutorunSpec.Path) File(spec.path)
                    else AdbBridge.autorunFile(ctx)
                source = file.absolutePath
                if (!file.isFile) return if (spec is AutorunSpec.Stored)
                    "\nautorun: 跳过（未设置存储脚本: $source）"
                    else "\nautorun: 读取失败（文件不存在: $source）"
                if (file.length() > MAX_AUTORUN_BYTES) return "\nautorun: 读取失败（超过 1MiB: $source）"
                script = runCatching { file.readText() }.getOrElse {
                    return "\nautorun: 读取失败（$source）: ${it.message}"
                }
            }
            AutorunSpec.Skip -> return ""
        }
        if (script.toByteArray(Charsets.UTF_8).size > MAX_AUTORUN_BYTES)
            return "\nautorun: 未执行（脚本超过 1MiB）"
        if (script.isBlank()) return "\nautorun: 跳过（脚本为空）"
        // finalizeInject has already attempted connection. Only a ready connection may run Lua.
        if (!InjectFlow.waitAgentReady(5000))
            return "\nautorun: 未执行（agent 5s 内未就绪；注入本身已成功）"
        val status = runCatching { NativeBridge.socketAgentStatus() }.getOrNull().orEmpty()
        val connectedPid = Regex("(?:^|\\s)pid=(\\d+)").find(status)?.groupValues?.get(1)?.toIntOrNull()
        if (targetPid <= 0 || connectedPid != targetPid)
            return "\nautorun: 未执行（agent 目标不匹配: expected=$targetPid actual=$connectedPid）"
        // Selection may change independently of the injection gate; recheck immediately before execution.
        if (OState.pid != targetPid ||
            runCatching { NativeBridge.socketAgentStatus() }.getOrNull() != status)
            return "\nautorun: 未执行（目标选择或 agent 实例在校验后发生变化）"
        val out = runCatching { AdbBridge.runLuaForTools(script) }.getOrElse {
            return "\nautorun: 执行失败（$source）: ${it.message}；注入本身已成功"
        }
        val bad = out.startsWith("ERR") || out.contains("[Lua 错误]")
        return "\nautorun: ${if (bad) "执行失败" else "已执行"}（来源=$source；不改变注入结果）" +
            "\n--- autorun 输出 ---\n" + out.take(4000) +
            if (out.length > 4000) "\n…（输出已截断；完整日志见 agent_logs）" else ""
    }

    fun readAutorun(ctx: Context): Pair<Boolean, String> = runCatching {
        val file = AdbBridge.autorunFile(ctx)
        if (file.length() > MAX_AUTORUN_BYTES) return false to "ERR: autorun 超过 1MiB"
        val text = if (file.isFile) file.readText() else ""
        if (text.toByteArray(Charsets.UTF_8).size > MAX_AUTORUN_BYTES)
            false to "ERR: autorun 超过 1MiB" else true to text
    }.getOrElse { false to "ERR: 读取 autorun 失败: ${it.message}" }

    fun il2cpp(request: Il2CppRequest): Pair<Boolean, String> = try {
        executeIl2cpp(request)
    } catch (e: Exception) {
        false to "ERR: IL2CPP 执行异常: ${e.message}"
    }

    private fun executeIl2cpp(request: Il2CppRequest): Pair<Boolean, String> {

        val cmd = request.cmd.trim().lowercase()
        val lib = request.lib
        val cls = request.className
        val meth = request.method
        val fld = request.field
        val valStr = request.value.ifBlank { "0" }
        val callArgs = request.args
        val argcS = request.argc.trim()
        val userScript = request.script
        fun q(s: String) = luaQuote(s)
        if (cmd.isBlank()) return false to "ERR: 缺少 cmd"
        val sb = StringBuilder()
        sb.append("local M=(loadstring(readFile(").append(q(lib)).append(")))()\n")
        sb.append("M.init()\n")
        sb.append("local function H(v) return string.format(\"0x%x\", v) end\n")
        when (cmd) {
            "init" -> sb.append(
                "local as=M.assemblies()\n" +
                "print(\"domain=\"..H(M.d)..\"  assemblies=\"..#as)\n" +
                "for i,a in ipairs(as) do print(i..\"  \"..M.imageName(a.image)) end\n"
            )
            "find" -> sb.append(
                "local n=0\n" +
                "for _,c in ipairs(M.findClass(" + q(cls) + ")) do n=n+1; print(M.classFull(c)..\"  \"..H(c)) end\n" +
                "print(\"命中 \"..n)\n"
            )
            "methods" -> sb.append(
                "for _,c in ipairs(M.findClass(" + q(cls) + ")) do\n" +
                "  print(\"== \"..M.classFull(c)..\" \"..H(c))\n" +
                "  for _,m in ipairs(M.methods(c)) do print(\"  \"..M.methodSig(m)..\"  \"..H(M.methodPtr(m))) end\n" +
                "end\n"
            )
            "fields" -> sb.append(
                "for _,c in ipairs(M.findClass(" + q(cls) + ")) do\n" +
                "  print(\"== \"..M.classFull(c)..\" \"..H(c))\n" +
                "  for _,f in ipairs(M.fields(c)) do\n" +
                "    print(string.format(\"  %s %s off=0x%x%s\", M.fieldTypeName(f), M.fieldName(f), M.fieldOffset(f), M.fieldIsStatic(f) and \" (static)\" or \"\"))\n" +
                "  end\n" +
                "end\n"
            )
            "getstatic", "setstatic" -> sb.append(
                "local c=M.findClass(" + q(cls) + ")[1]\n" +
                "if not c then print(\"类未找到\"); return end\n" +
                "local f=M.findField(c, " + q(fld) + ")\n" +
                "if not f then print(\"字段未找到\"); return end\n" +
                if (cmd == "getstatic")
                    "print(M.fieldName(f)..\" = \"..H(M.staticGetRaw(f)))\n"
                else
                    "M.staticSetRaw(f, " + valStr + ")\nprint(\"已写 \"..M.fieldName(f)..\" = \"..H(M.staticGetRaw(f)))\n"
            )
            "invoke" -> {
                sb.append("local c=M.findClass(" + q(cls) + ")[1]\n")
                sb.append("if not c then print(\"类未找到\"); return end\n")
                sb.append("local m=M.findMethod(c, " + q(meth) +
                    (if (argcS.isNotBlank()) ", " + argcS else "") + ")\n")
                sb.append("if not m then print(\"方法未找到\"); return end\n")
                sb.append("local r,err=M.invoke(m, 0, {" + callArgs + "})\n")
                sb.append("print(\"ret=\"..tostring(r)..(err and (\" err=\"..err) or \"\"))\n")
            }
            "new" -> sb.append(
                "local c=M.findClass(" + q(cls) + ")[1]\n" +
                "if not c then print(\"类未找到\"); return end\n" +
                "local o=M.objectNew(c)\n" +
                "print(\"obj=\"..H(o))\n"
            )
            "string" -> {
                val txt = request.text
                sb.append("local s=M.stringNew(" + q(txt) + ")\n")
                sb.append("print(\"str=\"..H(s)..\" 回读=\"..tostring(M.stringRead(s)))\n")
            }
            "eval" -> sb.append(userScript).append("\n")
            else -> return false to "ERR: cmd 只能是 init/find/methods/fields/getstatic/setstatic/invoke/new/string/eval"
        }
        if (!NativeBridge.socketIsConnected()) return false to "ERR: 需要先注入并连接 SO 通道"
        val out = AdbBridge.runLuaForTools(sb.toString())
        val bad = out.startsWith("ERR") || out.startsWith("[Lua 错误]")
        return (!bad) to ("=== il2cpp $cmd ===\n" + out)
    }

    fun kill(type: String, target: String = ""): Pair<Boolean, String> {

        val t = type.trim().lowercase()
        val target = target.trim()
        return when (t) {
            "task" -> {
                val id = target.toIntOrNull() ?: 0
                val r = runCatching {
                    NativeBridge.socketCmd("killtask $id")
                }.getOrDefault("ERR 未连接 agent")
                r.startsWith("OK") to r
            }
            "script" -> {
                val ok = runCatching {
                    NativeBridge.socketSendRaw("scriptkill")
                }.getOrDefault(false)
                ok to (if (ok) "已结束当前脚本" else "ERR 未连接 agent")
            }
            "pid" -> {
                val pid = target.toIntOrNull() ?: 0
                if (pid <= 0) return false to "ERR: target 需要 pid"
                val ok = runCatching { NativeBridge.killPid(pid) }
                    .getOrDefault(false)
                ok to (if (ok) "已杀 $pid" else "ERR 杀 $pid 失败（需要 root）")
            }
            else -> false to "ERR: type 只能是 task / script / pid"
        }
    }

    private fun luaQuote(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) {
            when (c) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> {}
                '\t' -> sb.append("\\t")
                else -> sb.append(c)
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun luaLiteral(v: Any?): String = when (v) {
        null -> "nil"
        is Boolean -> if (v) "true" else "false"
        is Number -> v.toString()
        is String -> {
            val s = v.trim()
            val asLong = s.toLongOrNull()
            val asDouble = s.toDoubleOrNull()
            when {
                asLong != null -> asLong.toString()
                asDouble != null -> asDouble.toString()
                s.equals("true", true) -> "true"
                s.equals("false", true) -> "false"
                s.equals("nil", true) || s.equals("null", true) -> "nil"
                else -> luaQuote(v)
            }
        }
        else -> luaQuote(v.toString())
    }

    private fun modeHint(mode: String): String = when (mode) {
        "log" -> "回调只打日志、不影响原方法；命中后用 agent_logs 读取（形如 [art] ... HIT ...）。"
        "replace" -> "回调直接返回固定值（原方法不执行；基本类型会自动装箱）。"
        else -> "回调执行你给的 Lua script：return 值覆盖返回值，return nil 透传调原方法。"
    }

    fun artHook(request: ArtHookRequest): Pair<Boolean, String> {
        val cls = request.className.trim()
        val method = request.method.trim()
        if (cls.isEmpty() || method.isEmpty()) return false to "ERR: 需要 class 和 method"
        val sig = request.signature.trim()
        val mode = request.mode.trim().lowercase()
        val body: String = when (mode) {
            "log" -> "  print(" + luaQuote("[art] $cls.$method HIT id=") + " .. tostring(ctx.id) .. \" this=\" .. tostring(ctx.this))"
            "replace" -> {
                val vt = request.valueType.trim().lowercase()
                val raw = request.value
                val lit = when (vt) {
                    "number" -> (raw?.toString()?.toDoubleOrNull()?.let { n -> if (n == n.toLong().toDouble()) n.toLong().toString() else n.toString() }) ?: "0"
                    "boolean" -> if (raw == true || raw?.toString().equals("true", true)) "true" else "false"
                    "string" -> luaQuote(raw?.toString() ?: "")
                    "null" -> "nil"
                    else -> luaLiteral(raw)
                }
                "  return " + lit
            }
            "script" -> request.script
            else -> return false to "ERR: mode 只能是 log / replace / script"
        }
        val script = buildString {
            appendLine("local __id, __err = artHook(${luaQuote(cls)}, ${luaQuote(method)}, ${luaQuote(sig)}, function(ctx)")
            appendLine(body)
            appendLine("end)")
            appendLine("if __id then print(\"__ATHOOK_ID__=\" .. tostring(__id)) else print(\"__ATHOOK_ERR__=\" .. tostring(__err)) end")
        }
        val out = runCatching { AdbBridge.runLuaForTools(script) }
            .getOrElse { return false to "ERR: run_lua 异常: ${it.message}" }
        val err = Regex("__ATHOOK_ERR__=(.+)").find(out)?.groupValues?.get(1)
        if (err != null) return false to "ERR: artHook 失败: ${err.trim()}\n$out"
        val id = Regex("__ATHOOK_ID__=(\\d+)").find(out)?.groupValues?.get(1)?.toIntOrNull()
            ?: return false to "ERR: 无法解析 hook id（agent 是否已注入/连接？）\n$out"
        return true to buildString {
            appendLine("已安装 Java hook: id=$id")
            appendLine("class=$cls method=$method signature=${sig.ifEmpty { "(按方法名唯一匹配)" }} mode=$mode")
            appendLine(modeHint(mode))
            append("原始响应：\n").append(out)
        }
    }

    fun artUnhook(id: Int): Pair<Boolean, String> {
        if (id <= 0) return false to "ERR: 需要 id（art_hooks 可查）"
        val script = "local ok, err = artUnhook($id)\n" +
            "print(\"__ARTUNHOOK__=\" .. tostring(ok) .. \"|\" .. tostring(err))"
        val out = runCatching { AdbBridge.runLuaForTools(script) }
            .getOrElse { return false to "ERR: run_lua 异常: ${it.message}" }
        val m = Regex("__ARTUNHOOK__=(\\w+)\\|(.*)").find(out)
        val ok = m?.groupValues?.get(1)?.equals("true", true) == true
        if (!ok) return false to "ERR: 卸载失败\n$out"
        return true to "已卸载 Java hook id=$id"
    }

    fun artHooks(): Pair<Boolean, String> {
        val script = """
            local hs = artHooks()
            if #hs == 0 then print("__ARTHOOKS__=(none)") else
              for _, h in ipairs(hs) do
                print("__ARTHOOKS__=" .. h.id .. "|" .. h.class .. "|" .. h.method .. "|" .. h.signature .. "|" .. h.mode)
              end
            end
        """.trimIndent()
        val out = runCatching { AdbBridge.runLuaForTools(script) }
            .getOrElse { return false to "ERR: run_lua 异常: ${it.message}" }
        val rows = Regex("__ARTHOOKS__=(.+)").findAll(out).map { it.groupValues[1].trim() }.toList()
        if (rows.isEmpty()) return false to "ERR: 无法读取 hook 列表（agent 是否已注入？）\n$out"
        if (rows.size == 1 && rows[0] == "(none)") return true to "当前没有 Java hook"
        return true to buildString {
            appendLine("当前 Java hook: ${rows.size} 个")
            for (r in rows) appendLine(r)
            append("原始响应：\n").append(out)
        }
    }

    fun agentLogs(lines: Int = 100): Pair<Boolean, String> {
        var n = lines
        if (n <= 0) n = 100
        if (n > 400) n = 400
        val all = runCatching { AdbBridge.toolLogs() }.getOrNull().orEmpty()
        if (all.isBlank()) return true to "（暂无日志）"
        val logLines = all.split('\n').filter { it.isNotBlank() }
        val tail = logLines.takeLast(n)
        return true to buildString {
            appendLine("agent 日志（共 ${logLines.size} 行，返回最后 ${tail.size} 行）：")
            append(tail.joinToString("\n"))
        }
    }

    /** get_autorun：读固定路径文件；不存在时返回提示（不算错误）。 */
    fun getAutorun(ctx: Context): Pair<Boolean, String> {
        val f = runCatching { AdbBridge.autorunFile(ctx) }.getOrElse { e ->
            return false to "ERR: 无法定位 autorun 路径: " + (e.message ?: e.toString())
        }
        if (!f.exists())
            return true to ("（未设置 autorun）\n路径: " + f.absolutePath +
                "\n用 set_autorun 写入，或在 inject_pid 里传 autorun 参数临时执行。")
        if (f.length() > MAX_AUTORUN_BYTES) return false to "ERR: autorun 超过 1MiB"
        val read = runCatching { f.readText() }
        if (read.isFailure)
            return false to "ERR: 读取 " + f.absolutePath + " 失败: " +
                (read.exceptionOrNull()?.message ?: "未知错误")
        val text = read.getOrNull().orEmpty()
        return true to buildString {
            append("路径: ").append(f.absolutePath).append('\n')
            append("大小: ").append(f.length()).append(" 字节 / ")
            append(text.length).append(" 字符\n")
            append("--- script ---\n").append(text.trimEnd())
        }
    }

    /** set_autorun：写固定路径文件（>1MB 拒绝，给可读错误）。 */
    fun setAutorun(ctx: Context, script: String): Pair<Boolean, String> {
        val f = runCatching { AdbBridge.autorunFile(ctx) }.getOrElse { e ->
            return false to "ERR: 无法定位 autorun 路径: " + (e.message ?: e.toString())
        }
        if (script.isBlank()) {
            if (!f.exists())
                return true to ("autorun 本来就不存在，无需清除\n路径: " + f.absolutePath)
            val del = runCatching { f.delete() }
            if (del.isFailure || del.getOrDefault(false) != true)
                return false to ("ERR: 删除 " + f.absolutePath + " 失败: " +
                    (del.exceptionOrNull()?.message ?: "delete() 返回 false"))
            return true to buildString {
                append("已清除 autorun（删除文件）\n")
                append("路径: ").append(f.absolutePath).append('\n')
                append("以后 inject_pid / launch_and_inject 不会再自动执行它")
            }
        }
        val byteCount = script.toByteArray(Charsets.UTF_8).size
        if (byteCount > MAX_AUTORUN_BYTES)
            return false to "ERR: script 过大（$byteCount 字节 > 1MiB 上限）"
        val w = runCatching { f.writeText(script) }
        if (w.isFailure)
            return false to "ERR: 写入 " + f.absolutePath + " 失败: " +
                (w.exceptionOrNull()?.message ?: "未知错误")
        return true to buildString {
            append("已保存 autorun（下次 inject_pid 成功且 agent 连上后自动执行）\n")
            append("路径: ").append(f.absolutePath).append('\n')
            append("大小: ").append(script.length).append(" 字符")
        }
    }
}
