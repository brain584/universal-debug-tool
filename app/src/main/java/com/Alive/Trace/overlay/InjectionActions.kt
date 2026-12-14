package com.Alive.Trace.overlay

/** Injection execution shared by UI, launch flow and MCP compatibility wrappers. */
internal object InjectionActions {
    fun injectByPid(pid: Int, zero: Boolean = false, extraFlags: String = "",
                    pkg: String = ""): Pair<Boolean, String> {
        if (pid <= 0) return false to "ERR: pid 不合法"

        // P0-1：记录注入前的 agent 实例，注入后对比并打印证据。
        // 固定 socket 名 + 无 detach 时，同进程重复注入会 bind 冲突、客户端连回旧 agent，
        // 没有这行用户无法判断"到底换没换"。
        val oldStatus = if (runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)) {
            runCatching { NativeBridge.socketAgentStatus() }.getOrNull().orEmpty()
        } else ""
        val oldInst = Regex("instance=(0x[0-9a-f]+)").find(oldStatus)?.groupValues?.get(1)
        val oldPid = Regex("pid=(\\d+)").find(oldStatus)?.groupValues?.get(1)?.toIntOrNull() ?: 0
        val oldHooks = Regex("hooks=(\\d+)").find(oldStatus)?.groupValues?.get(1) ?: "?"
        val wasConnected = oldStatus.isNotBlank()

        // 重注入前先清理旧 agent 的 hook，避免 Dobby 跳板指向已失效的 Lua 状态。
        val cleanup = runCatching { SocketUtil.cleanupHooksBeforeInject("重新注入 pid=$pid") }
            .getOrNull().orEmpty()
        // 与 GitHub/备份版完全一致：传统路径一律 -i <pid>，绝不用 -p <pkg>。
        // （-p 走的是"按包名解析 + 复制到应用私有目录"的另一条路，注入落点/时序都不同，
        //  实测会被靶场的"新增映射"检查抓到。）
        val out = runCatching {
            if (zero) NativeBridge.injectPidZero(pid)
            else if (extraFlags.isBlank()) NativeBridge.injectPid(pid)
            else NativeBridge.injectPidArgs(pid, extraFlags)
        }.getOrNull().orEmpty()
        // runCatching 拦不住 null，必须显式判空，否则后面 out.contains 会抛 NPE
        //（外部 AI 实测过 "Parameter specified as non-null is null"）。
        if (out.isBlank())
            return false to ("注入失败（pid=$pid）：注入器没有返回任何输出" +
                "（进程可能已退出 / 无 root / 注入器缺失）")
        // 两条注入路径的成功标记不同：
        //   · 传统 ptrace 注入器：native 输出含 "Injection successful"
        //   · 零 ptrace（data-only）：native 输出 [ZPT-OK] / [ZPT-FAIL]
        //     （与 UI 的 finishInject 判据一致，见 Pages.kt）
        val zeroOk = out.contains("[ZPT-OK]")
        val ok = out.contains("Injection successful") || zeroOk
        if (!ok) return false to classifyInjectFailure(out, pid, zero)
        return finalizeInject(pid, out, zero, extraFlags, cleanup,
                               wasConnected, oldInst, oldHooks, oldPid)
    }

    /** 注入成功后的收尾：记录目标 / 断点服务检查 / 连 agent / 组装输出。 */
    fun finalizeInject(pid: Int, out: String, zero: Boolean,
                       extraFlags: String = "", cleanup: String = "",
                       wasConnected: Boolean = false, oldInst: String? = null,
                       oldHooks: String = "?", oldPid: Int = 0): Pair<Boolean, String> {
        // 记录为当前目标：agent 连接需要 pkg 名
        val name = processNameOf(pid)
        OState.pid = pid
        OState.pname = name
        OState.pkg = if (name.contains('.')) name else ""
        var bpNote = ""
        if (runCatching { NativeBridge.bpIsRunning() }.getOrDefault(false)) {
            val svcPid = runCatching { NativeBridge.bpTargetPid() }.getOrDefault(0)
            if (svcPid > 0 && svcPid != pid) {
                runCatching { NativeBridge.bpStop() }
                BpUi.clearAll()
                runCatching { OverlayManager.instance?.syncBpChips() }
                bpNote = "\n断点服务: 之前绑在 pid=$svcPid，已自动停止并清空旧断点（新目标需重新 bp_start）"
            }
        }
        // 注入成功后 App 侧的 socket 通道要重连一次
        val (cok, cmsg) = AdbBridge.connectAgentOnce(6000)
        val base = out.lineSequence().firstOrNull { it.contains("Base:") }?.trim() ?: ""
        return true to buildString {
            if (zero) append("零 ptrace 注入成功 pid=") else append("注入成功 pid=")
            append(pid)
            if (name.isNotEmpty()) append(" (").append(name).append(")")
            if (base.isNotEmpty()) append(" | ").append(base)
            append("\n方式=").append(
                if (zero) "零 ptrace（data-only GOT 劫持，无 ptrace 关系）"
                else "传统 ptrace 注入器")
            if (extraFlags.isNotBlank())
                append("\n注入器开关=").append(extraFlags.trim())
            if (cleanup.isNotBlank()) append("\n").append(cleanup)
            append("\nagent: ").append(if (cok) cmsg else "未连上 - $cmsg")
            // P0-1：实例证据（旧 → 新）
            val newStatus = if (cok) {
                runCatching { NativeBridge.socketAgentStatus() }.getOrNull().orEmpty()
            } else ""
            val newInst = Regex("instance=(0x[0-9a-f]+)").find(newStatus)?.groupValues?.get(1)
            val newHooks = Regex("hooks=(\\d+)").find(newStatus)?.groupValues?.get(1) ?: "?"
            append("\n[实例] ")
            if (!wasConnected || oldInst == null) {
                append("首次注入，instance=").append(newInst ?: "?")
            } else if (oldInst == newInst) {
                // P2-21：给可执行指令，而不是泛泛的"请重启"。
                // 原因：agent 的抽象 socket 名固定（udt_debug_chan），旧 agent 不退出时新 agent
                // bind 失败、客户端仍连回旧实例；当前 agent 也不支持 __detach__ 热替换。
                val pkgForStop = name.ifEmpty { OState.pkg }
                append("⚠ 旧 agent 仍占用：instance=").append(oldInst)
                    .append(" 未变化（hooks=$oldHooks→$newHooks），新 agent 没能接管连接。")
                append("\n  原因：agent socket 用固定抽象名 udt_debug_chan，旧 agent 未退出时新 agent ")
                append("bind 失败、客户端仍连旧实例；当前 agent 不支持 __detach__ 热替换。")
                append("\n  处理（任选其一，需 root；本工具**不会**自动杀进程）：")
                if (pkgForStop.contains('.'))
                    append("\n    1) adb shell am force-stop ").append(pkgForStop)
                        .append("  然后重新 inject_pid（pid 会变，先用 list_processes 查新 pid）")
                else
                    append("\n    1) adb shell am force-stop <包名>  然后重新 inject_pid（pid 会变）")
                append("\n    2) 在手机上手动强停/重启目标 App，再 inject_pid")
                append("\n  说明：只想复用旧 agent 的话可以继续用当前连接（hook/base 都是旧实例的）。")
            } else {
                append("旧 instance=").append(oldInst).append(" hooks=$oldHooks")
                    .append(" → 新 instance=").append(newInst ?: "?")
                    .append(" hooks=$newHooks（已更换）")
            }
            if (bpNote.isNotBlank()) append(bpNote)
            if (oldPid != 0 && oldPid != pid) {
                append("\n[实例] 注意：注入前连接的是 pid=$oldPid，目标 pid=$pid")
            }
        }
    }

    /**
     *（外部 AI 反馈：只回 "Cannot find remote dlopen" 看不出"进程不存在"）。
     */
    internal fun classifyInjectFailure(out: String, pid: Int, zero: Boolean): String {
        val head = if (zero) "零 ptrace 注入失败（pid=$pid）" else "注入失败（pid=$pid）"
        val t = out.lowercase()
        val body = when {
            t.contains("cannot find remote dlopen") || t.contains("cannot find process") ->
                "\n原因：目标进程可能已经退出（pid 已失效）。\n" +
                    "下一步：用 list_processes 查新 pid；或直接用 launch_and_inject 一步完成拉起+注入。"
            t.contains("no such process") || t.contains("esrch") ->
                "\n原因：进程不存在（可能刚被系统/看门狗杀掉）。\n下一步：list_processes 确认存活后再注入。"
            t.contains("operation not permitted") || t.contains("eperm") || t.contains("ptrace_attach") ->
                "\n原因：无权限 attach（目标 dumpable=0 / 有反调试 / 已被其他 tracer 占用）。\n" +
                    "下一步：① 试 zero=true（不建 ptrace 关系）；② 目标重启后立刻注入（launch_and_inject）；" +
                    "③ 加 stealth=true（memfd / hide-maps / dlclose-hide）。"
            t.contains("library not found") || t.contains("cannot open agent") ->
                "\n原因：agent .so 缺失或不可读。\n下一步：重装/重开 App 后重试（首次注入会自动解压）。"
            zero && t.contains("[zpt-fail]") ->
                "\n原因：零 ptrace 没撞到可劫持窗口（目标缺少 nanosleep/open 调用点，或 400ms 窗口没命中）。\n" +
                    "下一步：改用传统注入 + stealth=true；或先让目标跑一会儿产生调用再重试。"
            else ->
                "\n原因未识别；注入器完整输出：\n" + out.takeLast(1000)
        }
        return head + "\n" + body
    }

    /** 从进程表里按 pid 反查进程名（list_processes 的 "pid|ppid|name" 格式）。 */
    private fun processNameOf(pid: Int): String {
        val table = runCatching { NativeBridge.scanProcesses() }.getOrNull().orEmpty()
        for (line in table.lineSequence()) {
            val parts = line.trim().split('|')
            if (parts.size >= 3 && parts[0].trim().toIntOrNull() == pid) {
                return parts[2].trim()
            }
        }
        return ""
    }

}
