package com.Alive.Trace.overlay

import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** 断点页：root 硬件断点服务（perf_event_open + 管道）的完整客户端。 */
class BpPage(private val m: OverlayManager) : OverlayPage {

    private val ctx get() = m.act
    private lateinit var statusTv: TextView
    private lateinit var addrInput: EditText
    private lateinit var hitsHost: LinearLayout

    /** 每地址累计收到的匹配 HIT 输出数，来自 bpCounts()，不是全部 CPU 触发数。
     *  受过滤/限速/丢样影响；不能用有限环形记录条数替代累计输出计数。 */
    private var lastCounts = HashMap<Long, Int>()
    private var lastHits = ""
    @Volatile private var tickBusy = false
    private var selectedKey = ""
    private var hitCondition = ""
    private var captureReg = "x0"
    private var captureOffset = 0L
    private var captureSize = 0
    private var captureCondition = ""
    private var javaStackEnabled = false
    @Volatile private var commandBusy = false

    private data class Hit(
        val addr: Long, val pc: Long, val tid: String, val disasm: String,
        val sp: Long, val stack: List<Long>, val regs: List<Pair<String, String>>,
        val counter: Int, val region: String, val module: String,
        val bpt: Int, val blen: Int)

    private fun bpTypeLetter(t: Int): String = when (t) {
        1 -> "r"; 2 -> "w"; 3 -> "rw"; 4 -> "x"; else -> "?"
    }

    override fun build(): View {
        // The page has exactly one vertical scroll owner, including its controls.
        val scroll = ScrollView(ctx).apply {
            isFillViewport = true
            descendantFocusability = ViewGroup.FOCUS_BEFORE_DESCENDANTS
            isFocusableInTouchMode = true
        }
        lateinit var hitsAnchor: View
        val col = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dpc(ctx, 8), dpc(ctx, 8), dpc(ctx, 8), dpc(ctx, 4))
        }

        col.addView(TextView(ctx).apply {
            text = "硬件断点"
            textSize = 18f
            setTextColor(overlayForeground(ctx))
            typeface = Typeface.DEFAULT_BOLD
        })
        statusTv = TextView(ctx).apply {
            text = "服务未启动"
            textSize = 13f
            setTextColor(ggMuted(ctx))
        }
        col.addView(statusTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })
        col.addView(bn("查看命中 ↓") {
            // Read the laid-out anchor each time: status text, font scale and IME
            // resizing can all change the height of the controls above the hits.
            scroll.smoothScrollTo(0, col.top + hitsAnchor.top)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })

        val ctl = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dpc(ctx, 6), 0, 0)
        }
        ctl.addView(bn("启动服务") {
            if (OState.pid <= 0) { m.toast("请先选择进程"); return@bn }
            Thread {
                runCatching { NativeBridge.bpStart(OState.pid) }
                m.onUi { refresh() }
            }.start()
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dpc(ctx, 6) })
        // 再用 150ms 存活检查判成败；命令形式一旦被多套 shell 就会"秒退且报错被吞"。
        // 这个按钮用 App 内真实方式跑一遍，直接告诉你哪种形式可用。
        ctl.addView(bn("启动自检") {
            m.toast("自检中…")
            Thread {
                val r = runCatching { NativeBridge.spawnDiag() }
                    .getOrDefault("自检失败（native 调用异常）")
                m.onUi {
                    val body = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
                    val tv = TextView(ctx).apply {
                        text = r
                        textSize = 12f
                        setTextColor(if (r.contains("✓")) ggAccent(ctx)
                                      else ggError(ctx))
                        setTextIsSelectable(true)
                        typeface = Typeface.MONOSPACE
                    }
                    val sv = ScrollView(ctx).apply {
                        addView(tv, ViewGroup.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT))
                    }
                    body.addView(sv, LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
                    m.dialog("断点服务启动自检", body, listOf(Triple("关闭", true) {}))
                }
            }.start()
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dpc(ctx, 6) })
        ctl.addView(bn("停止服务") {
            Thread {
                runCatching { NativeBridge.bpStop() }
                // 停止服务不清空命中结果，也**不清断点小按钮**：
                // 清了看起来就像"结果被清掉了"（用户实测会误判）。
                // 小按钮在下次 bp_start 换目标时由 BpUi.onTargetChanged 统一处理。
                m.onUi { refresh() }
            }.start()
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        col.addView(buttonRowsAdaptive(ctx, ctl), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        val addrRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dpc(ctx, 8), 0, 0)
        }
        // 统一的输入框样式：圆角浅灰底 + 细边框，和 darkSpinner 保持一致
        fun fieldBg() = android.graphics.drawable.GradientDrawable().apply {
            setColor(overlayField(ctx))
            cornerRadius = dpc(ctx, 6).toFloat()
            setStroke(dpc(ctx, 1), overlayFieldBorder(ctx))
        }
        val fieldH = dpc(ctx, 44)
        addrInput = ClipboardEditText(ctx).apply {
            hint = "地址 (hex)"
            textSize = 14f
            isSingleLine = true
            setTextColor(overlayForeground(ctx))
            setHintTextColor(ggMuted(ctx))
            background = fieldBg()
            setPadding(dpc(ctx, 10), 0, dpc(ctx, 10), 0)
            gravity = Gravity.CENTER_VERTICAL
        }
        addrInput.layoutParams = LinearLayout.LayoutParams(0, fieldH, 1f)
        addrRow.addView(addrInput)
        // 类型/长度：与输入框同高、同圆角；宽度按"最短可读"分配（之前 132/92dp 太大像灰块）
        val typeSpin = darkSpinner(ctx,
            listOf("x 执行", "r 读", "w 写", "rw 读写"))
        typeSpin.layoutParams = LinearLayout.LayoutParams(
            dpc(ctx, 108), fieldH).apply { marginStart = dpc(ctx, 6) }
        addrRow.addView(typeSpin)
        val lenSpin = darkSpinner(ctx, listOf("1 字节", "2 字节", "4 字节", "8 字节")).apply {
            setSelection(2)
        }
        lenSpin.layoutParams = LinearLayout.LayoutParams(
            dpc(ctx, 84), fieldH).apply { marginStart = dpc(ctx, 6) }
        addrRow.addView(lenSpin)
        col.addView(addrRow)

        col.addView(bn("添加断点") {
            val a = MT.parseHex(addrInput.text.toString())
            if (a == null || a <= 0) { m.toast("地址无效"); return@bn }
            val types = listOf("x", "r", "w", "rw")
            val len = when (lenSpin.selectedItemPosition) {
                0 -> 1; 1 -> 2; 3 -> 8; else -> 4
            }
            val type = types[typeSpin.selectedItemPosition]
            val condition = hitCondition
            val reg = captureReg
            val offset = captureOffset
            val size = captureSize
            val sampleCondition = captureCondition
            val pid = OState.pid
            command("添加断点") {
                if (!targetMatches(pid)) return@command "ERR 请先为当前选择的进程启动服务"
                val validation = validateConfig(reg, size, condition, sampleCondition)
                if (validation != null) return@command validation
                if (type !in listOf("x", "r", "w", "rw") || len !in listOf(1, 2, 4, 8))
                    return@command "ERR 断点类型或长度无效"
                val filter = NativeBridge.bpCondition(a, condition)
                if (!filter.startsWith("OK")) return@command "$filter\n如超时，状态可能已改变，请查询配置。"
                try {
                    if (!targetMatches(pid)) return@command "ERR 目标已变化，部分配置已应用，请查询状态"
                    val capture = NativeBridge.bpCapture(a, reg, offset, size, sampleCondition)
                    if (!capture.startsWith("OK")) return@command "ERR 部分配置已应用（命中条件已更新），请查询状态：\n$capture"
                    if (!targetMatches(pid)) return@command "ERR 目标已变化，部分配置已应用，请查询状态"
                    val result = NativeBridge.bpSetChecked(a, type, len)
                    if (result.startsWith("OK")) m.onUi {
                        BpUi.onTargetChanged(pid)
                        m.addBpChip(a, type, len)
                    }
                    if (result.startsWith("OK")) result
                    else "ERR 部分配置已应用或安装失败后被清除，请查询状态：\n$result"
                } catch (error: Throwable) {
                    "ERR 部分配置已应用，请查询状态：${error.message}"
                }
            }
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        val advanced = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        advanced.addView(bn("条件 / 采样设置") { showAdvanced() },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        advanced.addView(bn("查询配置") {
            val a = MT.parseHex(addrInput.text.toString())
            if (a == null || a <= 0) m.toast("地址无效")
            else {
                val pid = OState.pid
                command("配置 / 样本计数") {
                    val target = NativeBridge.bpTargetPid()
                    if (pid <= 0 || OState.pid != pid || target != pid)
                        "ERR 目标不一致：选中=$pid 当前选择=${OState.pid} 服务=$target"
                    else "选中PID=$pid 服务PID=$target\n" + NativeBridge.bpConfig(a)
                }
            }
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        advanced.addView(bn("等待下一命中") { waitNextHit() },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        col.addView(buttonRowsAdaptive(ctx, advanced))

        val clr = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dpc(ctx, 6), 0, 0)
        }
        val clrInput = ClipboardEditText(ctx).apply {
            hint = "要清除的地址 (hex)"
            textSize = 14f
            isSingleLine = true
            setTextColor(overlayForeground(ctx))
            setHintTextColor(ggMuted(ctx))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(overlayField(ctx))
                cornerRadius = dpc(ctx, 6).toFloat()
                setStroke(dpc(ctx, 1), overlayFieldBorder(ctx))
            }
            setPadding(dpc(ctx, 10), 0, dpc(ctx, 10), 0)
            gravity = Gravity.CENTER_VERTICAL
        }
        clrInput.layoutParams = LinearLayout.LayoutParams(0, dpc(ctx, 44), 1f)
        clr.addView(clrInput)
        clr.addView(bn("清除") {
            val a = MT.parseHex(clrInput.text.toString())
            if (a != null && a > 0) {
                runCatching { NativeBridge.bpClear(a) }
                // 同步去掉悬浮断点按钮（以前清除后 button 还在）
                BpUi.clear(a)
                runCatching { m.syncBpChips() }
                lastHits = ""
                renderHits("")
            }
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dpc(ctx, 6) })
        clr.addView(bn("清空命中") {
            runCatching { NativeBridge.bpClearHits() }
            lastHits = ""
            renderHits("")
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dpc(ctx, 6) })
        col.addView(buttonRowsAdaptive(ctx, clr))
        col.addView(bn("清除全部断点及命中") {
            m.dialog("确认清除全部断点", TextView(ctx).apply {
                text = "停止全部硬件断点并清空命中、采样记录与条件配置。"
                setTextColor(overlayForeground(ctx))
            }, listOf(Triple("取消", false) {}, Triple("清除", true) {
                command("清除全部") {
                    NativeBridge.bpClearAll()
                    m.onUi { BpUi.clearAll(); m.syncBpChips(); lastHits = ""; renderHits("") }
                    "请求已下发（异步）；请查看服务反馈确认。"
                }
            }))
        })

        hitsAnchor = bn("返回控制 ↑") {
            scroll.smoothScrollTo(0, 0)
        }
        col.addView(hitsAnchor, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
        col.addView(TextView(ctx).apply {
            text = "匹配输出记录（受限速/丢样影响；点击地址跳转内存）"
            textSize = 13f
            setTextColor(ggAccent(ctx))
            setPadding(0, dpc(ctx, 10), 0, dpc(ctx, 2))
        })
        hitsHost = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        col.addView(hitsHost, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        refresh()
        m.syncBpChips()
        // Leave one vertical scroll owner so the controls cannot consume the
        // entire results viewport in landscape or while the keyboard is open.
        scroll.addView(col, ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        return scroll
    }

    private fun command(title: String, action: () -> String) {
        if (commandBusy) { m.toast("请等待上一操作完成"); return }
        commandBusy = true
        Thread {
            val result = runCatching(action).getOrElse { "ERR ${it.message ?: "native异常"}" }
            m.onUi {
                commandBusy = false
                val text = TextView(ctx).apply {
                    this.text = result
                    textSize = 12f
                    setTextColor(if (result.startsWith("ERR")) ggError(ctx) else overlayForeground(ctx))
                    setTextIsSelectable(true)
                }
                m.dialog(title, text, listOf(Triple("关闭", true) {}))
                refresh()
            }
        }.start()
    }

    private fun targetMatches(pid: Int): Boolean =
        pid > 0 && OState.pid == pid && NativeBridge.bpTargetPid() == pid

    private fun validateConfig(reg: String, size: Int, condition: String, sample: String): String? {
        val register = reg.matches(Regex("x([0-9]|[12][0-9]|30)|sp|pc|lr|fp"))
        if (!register || size !in 0..1024) return "ERR 采样寄存器或大小无效"
        if (listOf(condition, sample).any { it.length > 256 || it.any { ch -> ch.isWhitespace() || ch == '\u0000' } })
            return "ERR 条件最长256字符，不能包含空白"
        return null // complete condition parsing remains authoritative in the service
    }

    private fun showAdvanced() {
        val body = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        fun input(label: String, value: String): EditText {
            body.addView(TextView(ctx).apply { text = label; setTextColor(overlayForeground(ctx)) })
            return ClipboardEditText(ctx).apply {
                setText(value); textSize = 13f; isSingleLine = true
                setTextColor(overlayForeground(ctx)); body.addView(this)
            }
        }
        body.addView(TextView(ctx).apply {
            text = "非暂停式 perf 过滤：count>=512 / count%64==0 / x0==1 / mem:x1+0x18:4==1；&&连接。空条件清除。count仅为已消费perf样本，可能丢样；mem读取非冻结快照。配置条件会重置计数。"
            textSize = 12f; setTextColor(ggMuted(ctx))
        })
        val condition = input("命中条件（过滤HIT及采样）", hitCondition)
        val reg = input("采样寄存器", captureReg)
        val offset = input("采样偏移（十进制，允许负数）", captureOffset.toString())
        val size = input("采样字节数 0..1024（0关闭）", captureSize.toString())
        val sampleCondition = input("采样附加条件（只过滤采样；count为通过命中过滤后的采样次数）", captureCondition)
        val java = android.widget.CheckBox(ctx).apply {
            text = "命中卡片提供Java栈查询（需连接agent，非命中时刻栈）"
            setTextColor(overlayForeground(ctx)); isChecked = javaStackEnabled
        }
        body.addView(java)
        fun save(): Boolean {
            val off = offset.text.toString().toLongOrNull()
            val n = size.text.toString().toIntOrNull()
            if (off == null || n == null || n !in 0..1024) { m.toast("偏移或采样大小无效"); return false }
            val cond = condition.text.toString().trim()
            val register = reg.text.toString().trim()
            val sample = sampleCondition.text.toString().trim()
            val error = validateConfig(register, n, cond, sample)
            if (error != null) { m.toast(error); return false }
            hitCondition = cond
            captureReg = register
            captureOffset = off; captureSize = n
            captureCondition = sampleCondition.text.toString().trim()
            javaStackEnabled = java.isChecked
            lastHits = "" // redraw cards to expose/hide the Java-stack action
            return true
        }
        m.dialog("条件与采样（高级）", body, listOf(
            Triple("保存待添加", true) { if (save()) m.dismissTopDialog() },
            Triple("应用到地址", true) {
                if (save()) {
                    val a = MT.parseHex(addrInput.text.toString())
                    if (a == null || a <= 0) m.toast("地址无效")
                    else {
                        val cond = hitCondition; val r = captureReg; val off = captureOffset
                        val n = captureSize; val sample = captureCondition
                        val pid = OState.pid
                        command("应用配置") {
                            if (!targetMatches(pid)) return@command "ERR 服务目标与当前选择不一致，请重新启动服务"
                            val result = NativeBridge.bpCondition(a, cond)
                            if (!result.startsWith("OK")) "$result\n如超时请查询配置状态。"
                            else try {
                                if (!targetMatches(pid)) return@command "ERR 目标已变化，部分配置已应用，请查询状态"
                                val capture = NativeBridge.bpCapture(a, r, off, n, sample)
                                if (capture.startsWith("OK")) "$result\n$capture"
                                else "ERR 部分配置已应用（命中条件已更新），请查询状态：\n$capture"
                            } catch (error: Throwable) {
                                "ERR 部分配置已应用，请查询状态：${error.message}"
                            }
                        }
                    }
                }
            }, Triple("取消", false) {}), keepOpenOnPrimary = true)
    }

    private fun waitNextHit() {
        val a = MT.parseHex(addrInput.text.toString())
        val pid = OState.pid
        command("等待下一命中（最多10秒）") {
            if (!targetMatches(pid)) return@command "ERR 服务目标与当前选择不一致"
            val before = NativeBridge.bpCounts()
            val deadline = android.os.SystemClock.elapsedRealtime() + 10000
            var result = "ERR 等待超时（无新输出记录；过滤/限速/丢样可能影响结果）"
            while (android.os.SystemClock.elapsedRealtime() < deadline) {
                if (!targetMatches(pid) || !NativeBridge.bpIsRunning()) { result = "ERR 服务目标已变化或断点服务停止"; break }
                val counts = NativeBridge.bpCounts()
                fun relevant(text: String) = text.lineSequence().filter {
                    a == null || a <= 0 || MT.parseHex(it.substringBefore('|')) == a
                }.joinToString("\n")
                if (relevant(counts) != relevant(before)) {
                    result = "OK 新的匹配输出记录\n" + NativeBridge.bpHits(20); break
                }
                Thread.sleep(100)
            }
            result
        }
    }

    private fun bn(text: String, onClick: () -> Unit): TextView =
        TextView(ctx).apply {
            this.text = text
            textSize = 14f
            setTextColor(ggAccent(ctx))
            gravity = Gravity.CENTER
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(ggControl(ctx))
                cornerRadius = dpc(ctx, 8).toFloat()
            }
            setPadding(dpc(ctx, 12), dpc(ctx, 7), dpc(ctx, 12), dpc(ctx, 7))
            isClickable = true
            setOnClickListener { onClick() }
        }

    private fun clickableAddr(text: String, addr: Long): TextView =
        TextView(ctx).apply {
            this.text = text
            textSize = 12f
            setTextColor(overlayLink(ctx))
            typeface = Typeface.MONOSPACE
            setPadding(0, dpc(ctx, 3), 0, dpc(ctx, 3))
            setOnClickListener { MemoryPage.jumpTo(m, addr) }
        }

    private fun refresh() {
        val running = runCatching { NativeBridge.bpIsRunning() }
            .getOrDefault(false)
        val st = runCatching { NativeBridge.bpStatus() }.getOrNull().orEmpty()
        applyStatus(running, st)
    }

    private fun parseHit(l: String): Hit? {
        val f = l.split('|')
        if (f.size < 7) return null
        val stack = f[5].split('>').mapNotNull { MT.parseHex(it) }
        // 寄存器保留原始十六进制串显示（避免任何解析/格式化导致显示 0）。
        val regs = f[6].split(',').mapNotNull { r ->
            val kv = r.split('=')
            if (kv.size == 2)
                Pair(kv[0],
                    kv[1].removePrefix("0x").removePrefix("0X").toUpperCase())
            else null
        }
        return Hit(
            addr = MT.parseHex(f[2]) ?: 0L,
            pc = MT.parseHex(f[0]) ?: 0L,
            tid = f[1], disasm = f[3], sp = MT.parseHex(f[4]) ?: 0L,
            stack = stack, regs = regs,
            counter = f.getOrNull(7)?.toIntOrNull() ?: 0,
            region = f.getOrNull(8) ?: "",
            module = f.getOrNull(9) ?: "",
            bpt = f.getOrNull(10)?.toIntOrNull() ?: 0,
            blen = f.getOrNull(11)?.toIntOrNull() ?: 0)
    }

    // 只有"完全相同的断点"（地址 + 类型 + 长度）的结果才归为一组并堆叠；
    // 顶部横向拉条列出各断点，点选后把该断点的所有命中横向展开。
    private fun renderHits(raw: String) {
        hitsHost.removeAllViews()
        val hits = raw.split('\n').filter { it.isNotBlank() }
            .mapNotNull { parseHit(it) }
        if (hits.isEmpty()) {
            hitsHost.addView(tv(ctx, "暂无命中", 13f, ggMuted(ctx)))
            return
        }
        val groups = LinkedHashMap<String, MutableList<Hit>>()
        for (h in hits) {
            val k = "%X|%d|%d".format(h.addr, h.bpt, h.blen)
            groups.getOrPut(k) { mutableListOf() }.add(h)
        }
        if (selectedKey !in groups) selectedKey = groups.keys.first()

        // 顶部横向拉条：每个断点一个标签。
        val bar = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        for ((k, list) in groups) {
            val s = list.first()
            val sel = k == selectedKey
            val b = TextView(ctx).apply {
                text = "%X %s ×%d".format(s.addr, bpTypeLetter(s.bpt),
                    lastCounts[s.addr] ?: list.size)
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setTextColor(if (sel) ggAccent(ctx) else overlayForeground(ctx))
                background = GradientDrawable().apply {
                    setColor(if (sel) overlayColor(ctx, 0xFFC8E6C9.toInt(), 0xFF36544F.toInt())
                              else overlayField(ctx))
                    cornerRadius = dpc(ctx, 8).toFloat()
                }
                setPadding(dpc(ctx, 12), dpc(ctx, 6), dpc(ctx, 12), dpc(ctx, 6))
                isClickable = true
                setOnClickListener { selectedKey = k; renderHits(raw) }
            }
            bar.addView(b, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginEnd = dpc(ctx, 6)
            })
        }
        hitsHost.addView(HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = true
            addView(bar)
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        // 展开：选中断点的所有命中横向排列，左右滑动查看堆叠结果。
        val selList = groups[selectedKey] ?: return
        val row = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        for (h in selList) {
            row.addView(buildCard(h), LinearLayout.LayoutParams(
                dpc(ctx, 320), ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                marginEnd = dpc(ctx, 8)
            })
        }
        hitsHost.addView(HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = true
            addView(row)
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
    }

    private fun buildCard(h: Hit): View {
        val card = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(overlayColor(ctx, 0x0D000000, 0xFF26292B.toInt()))
                cornerRadius = dpc(ctx, 8).toFloat()
                setStroke(dpc(ctx, 1), overlayFieldBorder(ctx))
            }
            setPadding(dpc(ctx, 8), dpc(ctx, 6), dpc(ctx, 8), dpc(ctx, 8))
        }
        // 大号 PC + 所属模块（地址右侧）。点击地址跳内存页。
        val titleRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        titleRow.addView(TextView(ctx).apply {
            text = "%X".format(h.pc)
            textSize = 18f
            setTextColor(ggAccent(ctx))
            typeface = Typeface.MONOSPACE
            setPadding(0, dpc(ctx, 2), dpc(ctx, 8), dpc(ctx, 2))
            setOnClickListener { MemoryPage.jumpTo(m, h.pc) }
        })
        if (h.module.isNotEmpty()) {
            // 能解析到模块基址就显示 "libfoo.so+0x1234"，否则只显示模块名
            val off = runCatching {
                val base = McpTools.moduleBase(h.module)
                if (base != null && base > 0 && h.pc >= base) h.pc - base else -1L
            }.getOrDefault(-1L)
            titleRow.addView(TextView(ctx).apply {
                text = if (off >= 0) "%s+0x%X".format(h.module, off) else h.module
                textSize = 12f
                setTextColor(ggAssembly(ctx))
                typeface = Typeface.MONOSPACE
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        card.addView(titleRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        // 区域 / 模块。
        val meta = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        if (h.region.isNotEmpty())
            meta.addView(tv(ctx, h.region, 13f,
                ggAccent(ctx), true).apply {
                setPadding(0, 0, dpc(ctx, 8), 0)
            })
        if (h.module.isNotEmpty())
            meta.addView(tv(ctx, h.module, 12f, ggAssembly(ctx)))
        card.addView(meta, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        if (h.disasm.isNotEmpty())
            card.addView(tv(ctx, h.disasm, 12f, ggAssembly(ctx), true))
        card.addView(LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(tv(ctx, "命中 ", 11f, ggMuted(ctx)))
            addView(clickableAddr("%X".format(h.addr), h.addr))
            addView(tv(ctx, "  TID ${h.tid}", 11f, ggMuted(ctx)))
            addView(View(ctx), LinearLayout.LayoutParams(0, 1, 1f))
            if (h.counter > 0)
                addView(tv(ctx, "#${h.counter}", 12f, ggMuted(ctx)))
        })

        if (javaStackEnabled) card.addView(bn("查询此TID的当前Java栈") {
            val tid = h.tid.toIntOrNull()
            if (tid == null) m.toast("TID无效")
            else command("当前Java栈（非命中瞬间）") { NativeBridge.bpJavaStack(tid, 32) }
        })

        // 寄存器：每行 4 个。
        for (chunk in h.regs.chunked(4)) {
            val rr = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, dpc(ctx, 1), 0, dpc(ctx, 1))
            }
            for ((name, vstr) in chunk) {
                val v = MT.parseHex(vstr) ?: 0L
                rr.addView(clickableAddr("$name:$vstr", v).apply {
                    textSize = 11f
                    setTextColor(if (vstr.length > 8)
                        overlayColor(ctx, 0xFF8E6200.toInt(), 0xFFFFDB88.toInt()) else ggMuted(ctx))
                    setPadding(dpc(ctx, 1), dpc(ctx, 1),
                        dpc(ctx, 4), dpc(ctx, 1))
                }, LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            }
            card.addView(rr)
        }

        // 堆栈。
        val stInner = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        if (h.sp != 0L)
            stInner.addView(clickableAddr("%X".format(h.sp), h.sp).apply {
                textSize = 11f; setPadding(0, 0, dpc(ctx, 8), 0)
            })
        for (sv in h.stack)
            stInner.addView(clickableAddr("%X".format(sv), sv).apply {
                textSize = 11f; setPadding(0, 0, dpc(ctx, 8), 0)
            })
        card.addView(LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(tv(ctx, "堆栈: ", 11f, ggMuted(ctx)))
            addView(HorizontalScrollView(ctx).apply {
                isHorizontalScrollBarEnabled = false
                addView(stInner)
            }, LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        })
        return card
    }

    /** OverlayManager 每秒轮询：后台取命中（可能触发 su 读 maps），
     *  再回主线程渲染，避免阻塞 UI。 */
    fun onTick() {
        if (tickBusy) return
        tickBusy = true
        Thread {
            val hits = runCatching { NativeBridge.bpHits(200) }.getOrNull().orEmpty()
            val countsRaw = runCatching { NativeBridge.bpCounts() }.getOrNull().orEmpty()
            val running = runCatching { NativeBridge.bpIsRunning() }
                .getOrDefault(false)
            val st = runCatching { NativeBridge.bpStatus() }.getOrNull().orEmpty()
            m.onUi {
                tickBusy = false
                if (hits != lastHits) {
                    lastHits = hits
                    renderHits(hits)
                }
                // P1-2：命中数写回 BpUi，悬浮按钮显示 "0x地址 类型 ×命中数"
                // 用 bpCounts()（累计计数），不要用样本条数
                val cnt = HashMap<Long, Int>()
                for (line in countsRaw.split('\n')) {
                    val f = line.split('|')
                    if (f.size < 4) continue
                    val a = MT.parseHex(f[0]) ?: continue
                    cnt[a] = f[3].trim().toIntOrNull() ?: 0
                }
                lastCounts = cnt
                for (it in BpUi.snapshot()) {
                    it.hits = cnt[it.addr] ?: it.hits
                }
                if (running) m.syncBpChips()
                applyStatus(running, st)
            }
        }.start()
    }

    private fun applyStatus(running: Boolean, st: String) {
        statusTv.text = when {
            running && st.isNotBlank() -> "断点服务: $st"
            running -> "断点服务运行中 (pid=${OState.pid})"
            else -> "断点服务未启动"
        }
    }
}
