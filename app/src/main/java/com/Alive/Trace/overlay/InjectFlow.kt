package com.Alive.Trace.overlay

import android.content.Context
import android.os.SystemClock
import java.io.File

/**
 * 「拉起 + 注入」的唯一实现。
 *
 * 以前有两条：
 *   · MCP `launch_and_inject`：force-stop → `am start`（走 su）→ pidof 轮询 → 注入 → 连 agent → autorun
 *   · 悬浮窗「按包名注入」：startActivity 拉起 → resolvePidByPkg → 注入 → **不等 agent** 就跑 autorun
 *
 * 结果就是同一目标「MCP 注入不触发反作弊，用户自己注入触发」，而且 autorun 经常在
 * agent 还没连上时就执行（脚本直接失败）。现在两者都走这里，行为完全一致。
 */
object InjectFlow {

    data class Opts(
        val pkg: String,
        /** 零 ptrace（data-only）。 */
        val zero: Boolean = false,
        /** true = 先 force-stop 拿全新进程（MCP 默认）。 */
        val restart: Boolean = true,
        /** 进程没在跑时是否拉起。 */
        val launchIfNeeded: Boolean = true,
        val waitMs: Int = 8000,
        /** 显式组件（pkg/.MainActivity），留空则用启动 Intent。 */
        val activity: String = "",
        /** 注入器开关，例如 " -m -H -C"（stealth）。 */
        val extraFlags: String = "",
        val onStatus: ((String) -> Unit)? = null,
    )

    /** 拉起 + 注入 + 等 agent 连上。返回 (ok, 文本)。【阻塞调用，放到后台线程】 */
    fun run(ctx: Context, o: Opts): Pair<Boolean, String> {
        val pkg = o.pkg.trim()
        if (pkg.isEmpty()) return false to "ERR: 需要包名"

        val pm = ctx.packageManager
        val launch = runCatching { pm.getLaunchIntentForPackage(pkg) }.getOrNull()
        val comp = launch?.component
        val component = when {
            o.activity.isNotEmpty() ->
                if (o.activity.contains('/')) o.activity else "$pkg/${o.activity}"
            comp != null -> "${comp.packageName}/${comp.className}"
            else -> ""
        }

        val sb = StringBuilder()
        sb.append("pkg=").append(pkg)
        if (component.isNotEmpty()) sb.append("  activity=").append(component)
        sb.append('\n')
        val t0 = SystemClock.elapsedRealtime()
        fun st(msg: String) { sb.append(msg).append('\n'); o.onStatus?.invoke(msg) }

        // 已在运行？restart 时不查（少一次 su，注入更早落地）
        var pid = if (o.restart) 0 else pidOf(pkg)
        var alreadyLaunched = false

        // A running process does not need a launcher. Validate before a restart can destroy it.
        if ((o.restart || pid <= 0) && o.launchIfNeeded && launch == null && o.activity.isBlank())
            return false to "ERR: 找不到 $pkg 的启动入口（需要拉起时可指定启动组件）"
        if (o.restart && !o.launchIfNeeded)
            return false to "ERR: restart 需要允许自动拉起"

        if (o.restart) {
            runCatching { NativeBridge.runSuShell("am force-stop $pkg") }
            st("1) force-stop：已强停旧进程")
            Thread.sleep(120)
            pid = 0
        } else if (pid > 0) {
            st("1) 进程已在运行（pid=$pid），直接注入")
        }

        if (pid <= 0) {
            if (!o.launchIfNeeded)
                return false to (sb.toString() + "ERR: $pkg 未运行（未开启自动拉起）")

            // ★ 单 su 快路径：force-stop → am start → 注入器 -w 自己监听进程启动并立刻注入。
            // 目标反作弊按"注入时刻"卡线（实测 1301ms 过、1488ms 被抓），
            // 分开做光 su 往返就要 400~600ms。全新进程（restart）时旧 hook 已随进程消失，
            // 不需要先做 hook 清理，所以这条路是安全的。
            // JNI fast path has a fixed 8000ms timeout; preserve explicit caller wait limits.
            if (o.restart && component.isNotEmpty() && !o.zero && o.waitMs == 8000) {
                val fast = runCatching {
                    NativeBridge.launchAndInjectFast(pkg, component, o.extraFlags)
                }.getOrNull().orEmpty()
                val fastOk = fast.contains("Injection successful") || fast.contains("[ZPT-OK]")
                if (fastOk) {
                    val fpid = pidOf(pkg)
                    st("2) 单 su 快路径：拉起→注入 pid=$fpid（总 " +
                        (SystemClock.elapsedRealtime() - t0) + "ms）")
                    val (ok2, msg2) = InjectionActions.finalizeInject(fpid, fast, o.zero)
                    return ok2 to (sb.toString() + msg2)
                }
                android.util.Log.w("ATraceInject",
                    "fast path failed, fallback. out=" + fast.take(400))
                // 快路径里已经做了 force-stop + am start，回退时**绝不能再来一遍**：
                // 上一版就是这样白等一趟，总耗时 4.8s（实测）。
                alreadyLaunched = fast.contains("FAST_BEGIN") || fast.isNotBlank()
                st("2) 快路径未成功，回退（不再重复拉起）")
            }

            // 拉起：只有快路径没做过才做（统一走 root 的 am start）
            if (!alreadyLaunched) {
                var launchOut = ""
                if (component.isNotEmpty()) {
                    launchOut = runCatching {
                        NativeBridge.runSuShell("am start -n $component")
                    }.getOrNull().orEmpty().trim()
                }
                val bad = launchOut.isEmpty() ||
                    launchOut.contains("Error", true) || launchOut.contains("Exception", true) ||
                    launchOut.contains("does not exist", true) ||
                    launchOut.contains("not found", true)
                if (bad && launch != null) {
                    runCatching {
                        launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                        ctx.startActivity(launch)
                    }
                }
                st("2) 已拉起（" + (if (bad) "startActivity" else "am start") + "）")
            }

            // 等 pid：30ms 一次 pidof（与 GitHub 版一致）
            val deadline = SystemClock.elapsedRealtime() + o.waitMs
            while (SystemClock.elapsedRealtime() < deadline) {
                pid = pidOf(pkg)
                if (pid > 0) break
                Thread.sleep(30)
            }
            if (pid <= 0)
                return false to (sb.toString() +
                    "ERR: ${o.waitMs}ms 内没等到进程（启动失败 / 包名不对 / 被系统拦截）")
            st("3) 拿到 pid=$pid（启动→pid " +
                (SystemClock.elapsedRealtime() - t0) + "ms）")
        }

        // 注入：与 MCP 同一个函数（含旧 hook 清理 / agent 连接 / 实例证据）
        // 传 pkg：走注入器的"按包名"快路径（它自己等进程，比我们先 pidof 再注入更早）
        val (ok, msg) = InjectionActions.injectByPid(pid, o.zero, o.extraFlags)
        sb.append(msg)
        return ok to sb.toString()
    }

    /**
     * 在目标进程出现的**第一时间**返回 pid：整个等待只起一个 su，
     * 内部 10ms 轮询。相比"每 30ms 起一次 su"能把注入提前几百毫秒。
     */
    private fun waitPidFast(pkg: String, timeoutMs: Int): Int {
        val loops = (timeoutMs / 10).coerceAtLeast(1)
        val cmd = "i=0; while [ \$i -lt $loops ]; do P=\$(pidof $pkg); " +
                  "if [ -n \"\$P\" ]; then echo \$P; exit 0; fi; " +
                  "i=\$((i+1)); sleep 0.01; done"
        val out = runCatching { NativeBridge.runSuShell(cmd) }.getOrNull().orEmpty()
        return out.trim().split(Regex("\\s+"))
            .firstOrNull { it.isNotEmpty() && it.all { c -> c.isDigit() } }
            ?.toIntOrNull() ?: pidOf(pkg)
    }

    /**
     * 解析主进程 pid。
     *
     * 不能用 pidof：toybox 比的是 comm（内核截断 15 字符），
     * com.example.crc_test 这种长包名永远匹配不到 → 之前卡满 20 秒超时。
     * 也不能简单扫 cmdline 取第一条：反作弊会 fork 同名同 uid 的子进程，
     * 会挑错（实测挑到 usap64 / 子进程）。这里交给 native 按
     * 「cmdline 精确匹配 + 排除 ppid 在候选里的子进程 + oom_score_adj 最前台」选。
     */
    private fun pidOf(pkg: String): Int {
        val direct = runCatching { NativeBridge.resolveAppPid(pkg) }.getOrDefault(0)
        if (direct > 0) return direct
        // 兜底：老路径（su 扫 /proc）
        val out = runCatching { NativeBridge.runSuShell("pidof $pkg") }.getOrNull().orEmpty()
        return out.trim().split(Regex("\\s+"))
            .firstOrNull { it.isNotEmpty() && it.all { c -> c.isDigit() } }
            ?.toIntOrNull() ?: 0
    }

    /** 等 agent 连上（注入完成后 socket 才可用；不等就跑 autorun 会失败）。 */
    fun waitAgentReady(timeoutMs: Int = 8000): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)) return true
            Thread.sleep(100)
        }
        return false
    }

    /**
     * 注入成功后执行 autorun：先等 agent 就绪，再跑脚本。
     * 返回 (ok, 输出或错误)。
     */
    fun runAutorun(path: String, timeoutMs: Int = 8000): Pair<Boolean, String> {
        val p = path.trim()
        if (p.isEmpty()) return true to ""
        val src = runCatching { File(p).readText() }.getOrNull()
        if (src.isNullOrBlank()) return false to "autorun 读取失败: $p（不存在或无存储权限）"
        if (!waitAgentReady(timeoutMs))
            return false to "autorun 未执行：agent 在 ${timeoutMs}ms 内未就绪"
        val out = runCatching { AdbBridge.runLuaForTools(src) }.getOrNull().orEmpty()
        return true to out
    }
}
