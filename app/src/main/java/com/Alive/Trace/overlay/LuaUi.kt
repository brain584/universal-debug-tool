package com.Alive.Trace.overlay

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * agent 和本地 Lua 共用的菜单和输入框。
 *
 * 交互（按用户要求）：
 *   · 屏幕上常驻一个**小方块**（默认写 "Sx"，可用 title 改）；
 *   · 点方块 → 弹出大窗口列出所有选项；**点空白处**收回到小方块；
 *   · 小方块旁边还有一个**红点小按钮**：点一下 = 强制结束正在跑的脚本。
 *
 * 数据流：
 *   agent 脚本线程 --UIREQ <id> {json}--> SocketClient.RecvLoop
 *     -> UiBridge.onUiRequest -> 本类（主线程）
 *     -> 用户点选 -> socketSendRaw("uiresult <id> {json}") -> agent 解除阻塞
 *     -> 用户点红点 -> socketSendRaw("scriptkill") -> agent 让脚本 luaL_error 收尾
 */
class LuaUiController(private val m: OverlayManager) {

    private val act: Activity get() = m.act
    private val wm: WindowManager get() =
        act.getSystemService(Activity.WINDOW_SERVICE) as WindowManager
    private val handler = Handler(Looper.getMainLooper())
    private val prefs get() = act.getSharedPreferences("overlay", Activity.MODE_PRIVATE)

    /** 一次菜单/输入框请求在屏幕上的全部控件。 */
    private inner class Slot(
        val id: Int,
        val multi: Boolean,
        val title: String,
        val items: JSONArray,
        val localReply: ((JSONObject) -> Unit)?,
        val defaultChoice: Int = 0,
    ) {
        var btn: TextView? = null
        var btnLp: WindowManager.LayoutParams? = null
        var killer: TextView? = null
        var killerLp: WindowManager.LayoutParams? = null
        var panel: View? = null
        var backdrop: View? = null
    }

    private val slots = HashMap<Int, Slot>()
    private val nextLocalId = java.util.concurrent.atomic.AtomicInteger(-1)
    // Breakpoint snapshot/log requests come from the agent while targets are
    // hot; a single bounded worker prevents one thread per request.
    private val bpIo = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "atrace-bp-io").apply { isDaemon = true }
    }
    private val bpPending = java.util.concurrent.atomic.AtomicInteger()

    private val overlayType: Int
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        else
            @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE

    private fun dp(v: Int): Int = (v * act.resources.displayMetrics.density).toInt()

    private fun round(color: Int, radius: Int = 10, stroke: Int = 0): GradientDrawable =
        GradientDrawable().apply {
            cornerRadius = dp(radius).toFloat()
            setColor(color)
            if (stroke != 0) setStroke(dp(1), stroke)
        }

    // ── 入口（socket 线程调用）─────────────────────────────────

    fun handle(raw: String) {
        val sp1 = raw.indexOf(' ')
        if (sp1 <= 0) return
        val sp2 = raw.indexOf(' ', sp1 + 1)
        if (sp2 <= 0) return
        val id = raw.substring(sp1 + 1, sp2).trim().toIntOrNull() ?: return
        val obj = runCatching { JSONObject(raw.substring(sp2 + 1)) }.getOrNull() ?: return
        handler.post { dispatch(id, obj) }
    }

    fun awaitLocal(request: JSONObject, timeoutMs: Int): JSONObject {
        check(Looper.myLooper() != Looper.getMainLooper())
        val id = nextLocalId.getAndDecrement()
        val completed = CountDownLatch(1)
        val reply = AtomicReference<JSONObject>()
        val finish: (JSONObject) -> Unit = { result ->
            if (reply.compareAndSet(null, result)) completed.countDown()
        }
        val posted = handler.post {
            if (reply.get() == null) {
                if (!m.luaUiActive || act.isFinishing || act.isDestroyed ||
                    !Settings.canDrawOverlays(act) || slots.values.any { it.localReply != null }) {
                    finish(JSONObject().put("unavailable", true))
                } else {
                    runCatching { dispatch(id, request, finish) }.onFailure {
                        finish(JSONObject().put("unavailable", true))
                        slots[id]?.let(::teardown)
                    }
                }
            }
        }
        if (!posted) return JSONObject().put("unavailable", true)
        try {
            if (!completed.await(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) finish(JSONObject().put("cancel", true))
        } catch (_: InterruptedException) {
            finish(JSONObject().put("cancel", true))
            Thread.currentThread().interrupt()
        } finally {
            handler.post { slots[id]?.let(::teardown) }
        }
        return checkNotNull(reply.get())
    }

    fun cancelAll() {
        handler.post {
            for (slot in slots.values.toList()) {
                slot.localReply?.invoke(JSONObject().put("cancel", true))
                teardown(slot)
            }
        }
    }

    private fun dispatch(id: Int, obj: JSONObject, reply: ((JSONObject) -> Unit)? = null) {
        when (obj.optString("kind")) {
            "menu" -> showMenu(id, obj, reply)
            "prompt" -> showPrompt(id, obj, reply)
            else -> reply?.invoke(JSONObject().put("cancel", true)) ?: send(id, """{"cancel":true}""")
        }
    }

    // ── 菜单：小方块 + 展开大窗口 ─────────────────────────────

    @SuppressLint("ClickableViewAccessibility")
    private fun showMenu(id: Int, obj: JSONObject, reply: ((JSONObject) -> Unit)?) {
        val items = obj.optJSONArray("items") ?: JSONArray()
        if (items.length() == 0) {
            reply?.invoke(JSONObject().put("cancel", true)) ?: send(id, """{"cancel":true}""")
            return
        }
        val slot = Slot(id, obj.optBoolean("multi", false),
            obj.optString("title", ""), items, reply, obj.optInt("default"))
        slots[id] = slot

        // 1) 小方块：默认显示 "Sx"，title 非空时显示 title
        val btn = TextView(act).apply {
            text = if (slot.localReply != null) "Lua" else slot.title.ifBlank { "Sx" }
            setTextColor(overlayForeground(act))
            textSize = 14f
            gravity = Gravity.CENTER
            background = round(overlayField(act), 8, overlayFieldBorder(act))
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }
        val x = prefs.getInt("lua_btn_x", dp(12))
        val y = prefs.getInt("lua_btn_y", dp(260))
        val lp = WindowManager.LayoutParams(
            dp(52), dp(44), overlayType,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            this.x = x; this.y = y
        }
        slot.btn = btn
        slot.btnLp = lp

        // 拖动 + 点击（自己判移动距离，别再叠加 OnClickListener——
        // 上一次就是 touch 吃掉 DOWN 导致点击完全不触发）
        var sx = 0f; var sy = 0f; var ox = 0; var oy = 0; var moved = false
        btn.setOnTouchListener { v, e ->
            when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    sx = e.rawX; sy = e.rawY; ox = lp.x; oy = lp.y; moved = false; true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (e.rawX - sx).toInt(); val dy = (e.rawY - sy).toInt()
                    if (!moved && (Math.abs(dx) > 8 || Math.abs(dy) > 8)) moved = true
                    if (moved) {
                        lp.x = ox + dx; lp.y = oy + dy
                        runCatching { wm.updateViewLayout(v, lp) }
                        slot.killerLp?.let { kl ->
                            kl.x = lp.x + dp(56); kl.y = lp.y + dp(4)
                            slot.killer?.let { k -> runCatching { wm.updateViewLayout(k, kl) } }
                        }
                    }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    if (moved) {
                        prefs.edit().putInt("lua_btn_x", lp.x).putInt("lua_btn_y", lp.y).apply()
                    } else {
                        v.performClick()
                        togglePanel(slot)
                    }
                    true
                }
                else -> false
            }
        }

        // 2) 强制结束按钮（红点），永远贴在小方块右边
        val killer = TextView(act).apply {
            text = "✕"
            setTextColor(Color.WHITE)
            textSize = 14f
            gravity = Gravity.CENTER
            background = round(0xE0D81B60.toInt(), 22)
        }
        val klp = WindowManager.LayoutParams(
            dp(36), dp(36), overlayType,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            this.x = lp.x + dp(56); this.y = lp.y + dp(4)
        }
        killer.setOnClickListener {
            if (slot.localReply != null) {
                complete(slot, JSONObject().put("stopped", true))
            } else {
                NativeBridge.socketSendRaw("scriptkill")
                for (other in slots.values.filter { it.localReply == null }) teardown(other)
            }
            toast("已强制结束脚本")
        }
        slot.killer = killer
        slot.killerLp = klp

        runCatching {
            wm.addView(btn, lp)
            wm.addView(killer, klp)
        }.onFailure { complete(slot, JSONObject().put("unavailable", true)) }
    }

    private fun togglePanel(slot: Slot) {
        if (slot.panel != null) closePanel(slot) else openPanel(slot)
    }

    private fun openPanel(slot: Slot) {
        if (slot.panel != null) return
        val ctx = act

        // 背景遮罩：点空白处收回（GG 的手感）
        val backdrop = View(ctx).apply {
            setBackgroundColor(0x55000000)
            setOnClickListener { closePanel(slot) }
        }
        val bdLp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            overlayType,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        )

        // 主窗口
        val panel = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = round(overlayColor(act, 0xFFF7F7F7.toInt(), 0xFF26292B.toInt()), 14)
            setPadding(dp(16), dp(12), dp(16), dp(8))
        }

        val head = TextView(ctx).apply {
            text = slot.title.ifBlank { "梦鬼提醒您：" }
            setTextColor(overlayForeground(act))
            textSize = 16f
            setPadding(0, 0, 0, dp(8))
        }
        panel.addView(head)

        // 选项区放进 ScrollView：选项多 / 横屏高度不够时可以滑动，
        // 否则超出面板的选项根本点不到。
        val optHost = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val optScroll = android.widget.ScrollView(ctx).apply {
            addView(optHost, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT))
            isVerticalScrollBarEnabled = true
        }
        // 高度先按内容走（WRAP_CONTENT），等布局完成后再按"屏幕可用高度"收口。
        // 横屏时屏幕只有 300 多 dp，写死的 min(420dp, 60%) 会算高，
        // 面板超出屏幕 → 下面的选项和「取消」都被切掉（实测）。
        panel.addView(optScroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT))
        val checks = ArrayList<CheckBox>()
        for (i in 0 until slot.items.length()) {
            val label = slot.items.optString(i, "选项${i + 1}")
            if (slot.multi) {
                val cb = CheckBox(ctx).apply {
                    text = label
                    setTextColor(overlayForeground(act))
                    textSize = 15f
                    setPadding(0, dp(2), 0, dp(2))
                    buttonTintList = ggCheckColors(ctx)
                }
                checks.add(cb)
                optHost.addView(cb)
            } else {
                val row = TextView(ctx).apply {
                    text = "「$label」"
                    if (i + 1 == slot.defaultChoice) setBackgroundColor(overlayField(act))
                    setTextColor(overlayForeground(act))
                    textSize = 16f
                    setPadding(dp(4), dp(12), dp(4), dp(12))
                }
                row.setOnClickListener {
                    complete(slot, JSONObject().put("sel", i + 1))
                }
                optHost.addView(row)
            }
        }

        // 底部按钮行：取消（多选多一个确定）
        val bar = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setPadding(0, dp(8), 0, 0)
        }
        fun mkBtn(text: String, color: Int, onClick: () -> Unit) = TextView(ctx).apply {
            this.text = text
            setTextColor(overlayForeground(act))
            textSize = 15f
            gravity = Gravity.CENTER
            background = round(color, 8)
            setPadding(dp(16), dp(8), dp(16), dp(8))
            setOnClickListener { onClick() }
        }
        if (slot.multi) {
            bar.addView(mkBtn("确定", ggControl(act)) {
                val arr = JSONArray()
                checks.forEachIndexed { i, cb -> if (cb.isChecked) arr.put((i + 1).toString()) }
                complete(slot, JSONObject().put("sel", arr))
            })
            bar.addView(android.view.View(ctx).apply {
                layoutParams = LinearLayout.LayoutParams(dp(10), 1)
            })
        }
        bar.addView(mkBtn("取消", overlayField(act)) {
            complete(slot, JSONObject().put("cancel", true))
        })
        panel.addView(bar)

        val width = minOf(dp(320), act.resources.displayMetrics.widthPixels - dp(48))
        val plp = WindowManager.LayoutParams(
            width,
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayType,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.CENTER }

        slot.backdrop = backdrop
        slot.panel = panel
        val shown = runCatching {
            wm.addView(backdrop, bdLp)
            wm.addView(panel, plp)
        }.isSuccess
        if (!shown) {
            complete(slot, JSONObject().put("unavailable", true))
            return
        }
        // 布局完成后按真实可用高度收口选项区（横屏也就不会超出屏幕）
        panel.post {
            val maxPanel = act.resources.displayMetrics.heightPixels - dp(64)
            val others = panel.height - optScroll.height
            val avail = maxPanel - others
            if (avail > dp(100) && optScroll.height > avail) {
                (optScroll.layoutParams as? LinearLayout.LayoutParams)?.height = avail
                optScroll.requestLayout()
                runCatching { wm.updateViewLayout(panel, plp) }
            }
        }
    }

    private fun closePanel(slot: Slot) {
        slot.panel?.let { runCatching { wm.removeView(it) } }
        slot.backdrop?.let { runCatching { wm.removeView(it) } }
        slot.panel = null
        slot.backdrop = null
    }

    // ── 输入框（GG gg.prompt 风格）────────────────────────────

    private fun showPrompt(id: Int, obj: JSONObject, reply: ((JSONObject) -> Unit)?) {
        val items = obj.optJSONArray("items") ?: JSONArray()
        if (items.length() == 0) {
            reply?.invoke(JSONObject().put("cancel", true)) ?: send(id, """{"cancel":true}""")
            return
        }
        val slot = Slot(id, false, obj.optString("title", ""), items, reply)
        slots[id] = slot

        val panel = LinearLayout(act).apply {
            orientation = LinearLayout.VERTICAL
            background = round(overlayColor(act, 0xFFF7F7F7.toInt(), 0xFF26292B.toInt()), 14)
            setPadding(dp(16), dp(14), dp(16), dp(10))
        }
        if (slot.title.isNotBlank()) panel.addView(TextView(act).apply {
            text = slot.title
            setTextColor(overlayForeground(act))
        })
        val fieldHost = LinearLayout(act).apply { orientation = LinearLayout.VERTICAL }
        val fields = ArrayList<EditText>()
        for (i in 0 until items.length()) {
            val it = items.optJSONObject(i) ?: JSONObject()
            fieldHost.addView(TextView(act).apply {
                text = it.optString("name", "字段${i + 1}")
                setTextColor(overlayForeground(act))
                textSize = 14f
            })
            val edit = ClipboardEditText(act).apply {
                if (slot.localReply != null) filters = arrayOf(InputFilter.LengthFilter(1024))
                setText(it.optString("default", ""))
                setTextColor(overlayForeground(act))
                textSize = 15f
                setSingleLine(true)
                background = round(overlayField(act), 8, overlayFieldBorder(act))
                setPadding(dp(8), dp(6), dp(8), dp(6))
                if (it.optString("type") == "number") {
                    inputType = InputType.TYPE_CLASS_NUMBER or
                        InputType.TYPE_NUMBER_FLAG_SIGNED or InputType.TYPE_NUMBER_FLAG_DECIMAL
                }
            }
            fields.add(edit)
            fieldHost.addView(edit, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(6) })
        }

        val fieldScroll = android.widget.ScrollView(act).apply { addView(fieldHost) }
        val maxFieldsHeight = (act.resources.displayMetrics.heightPixels / 3).coerceAtLeast(dp(72))
        fieldHost.measure(
            View.MeasureSpec.makeMeasureSpec(dp(270), View.MeasureSpec.AT_MOST),
            View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED)
        )
        panel.addView(fieldScroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, minOf(fieldHost.measuredHeight, maxFieldsHeight)))

        val bar = LinearLayout(act).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        fun mkBtn(text: String, color: Int, onClick: () -> Unit) = TextView(act).apply {
            this.text = text
            setTextColor(overlayForeground(act))
            textSize = 15f
            gravity = Gravity.CENTER
            background = round(color, 8)
            setPadding(dp(16), dp(8), dp(16), dp(8))
            setOnClickListener { onClick() }
        }
        bar.addView(mkBtn("确定", ggControl(act)) {
            val arr = JSONArray()
            fields.forEach { arr.put(it.text.toString()) }
            complete(slot, JSONObject().put("values", arr))
        })
        bar.addView(android.view.View(act).apply {
            layoutParams = LinearLayout.LayoutParams(dp(10), 1)
        })
        bar.addView(mkBtn("取消", overlayField(act)) {
            complete(slot, JSONObject().put("cancel", true))
        })
        panel.addView(bar)

        val width = minOf(dp(320), act.resources.displayMetrics.widthPixels - dp(48))
        val lp = WindowManager.LayoutParams(
            width,
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayType,
            // 输入框必须能拿焦点，否则软键盘弹不出来
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.CENTER
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        }
        val promptRoot = m.createTextSelectionHost()
        promptRoot.addView(panel, android.widget.FrameLayout.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT))
        m.attachTextSelection(panel, promptRoot)
        slot.panel = promptRoot
        if (runCatching { wm.addView(promptRoot, lp) }.isFailure) {
            complete(slot, JSONObject().put("unavailable", true))
            return
        }
        fields.firstOrNull()?.post { runCatching { fields[0].requestFocus() } }
    }

    // ── 收发 / 清理 ──────────────────────────────────────────

    private fun complete(slot: Slot, reply: JSONObject) {
        slot.localReply?.invoke(reply) ?: send(slot.id, reply.toString())
        teardown(slot)
    }

    private fun teardown(slot: Slot) {
        closePanel(slot)
        slot.btn?.let { runCatching { wm.removeView(it) } }
        slot.killer?.let { runCatching { wm.removeView(it) } }
        slots.remove(slot.id)
    }

    private fun send(id: Int, json: String) {
        val ok = runCatching { NativeBridge.socketSendRaw("uiresult $id $json") }
            .getOrDefault(false)
        if (!ok) toast("菜单结果发送失败（SO 通道已断开）")
    }

    private fun toast(msg: String) {
        handler.post { runCatching { Toast.makeText(act, msg, Toast.LENGTH_SHORT).show() } }
    }
}

/**
 * JNI 回调落点：agent 的 UIREQ 先到这里，再转给当前 OverlayManager。
 *
 * 悬浮窗没启动时不能把脚本干等死：直接把请求按「取消」回给 agent。
 */
/** Live output subscriptions have independent lifetimes; one UI cannot restore a stale owner. */
object LuaOutput {
    private val sinks = java.util.concurrent.CopyOnWriteArraySet<(String) -> Unit>()
    fun subscribe(sink: (String) -> Unit) { sinks.add(sink) }
    fun unsubscribe(sink: (String) -> Unit) { sinks.remove(sink) }
    fun emit(line: String) { for (sink in sinks) runCatching { sink(line) } }
}

object UiBridge {
    /** 正在执行的断点日志/抓取请求数（socket 线程 + 后台线程池同时增减）。 */
    private val bpPending = java.util.concurrent.atomic.AtomicInteger(0)
    /** 断点请求单独一个线程，避免多个请求同时打 agent。 */
    private val bpIo = java.util.concurrent.Executors.newSingleThreadExecutor()
    /** 脚本文件读写单独一个线程：root 回退可能几百毫秒，不能堵 socket 线程。 */
    private val fileIo = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "atrace-file-io").apply { isDaemon = true }
    }

    /** 给 agent 回一条 uiresult（不回包会一直阻塞脚本）。 */
    private fun reply(id: Int, text: String) {
        runCatching { NativeBridge.socketSendRaw("uiresult $id $text") }
    }

    /** agent 的文件读写请求：App 权限直连，失败自动走 root（见 cpp/script_io.cpp）。 */
    private fun handleFileRequest(request: JSONObject): String {
        val path = request.optString("path", "")
        if (path.isEmpty()) return "ERR 路径为空"
        return when (request.optString("kind")) {
            "file_read" -> {
                val offset = request.optLong("offset", 0L)
                val size = request.optInt("size", 512 * 1024)
                val obj = JSONObject(NativeBridge.fileReadJson(path, offset, size))
                if (!obj.optBoolean("ok", false)) {
                    "ERR " + obj.optString("err", "读取失败")
                } else {
                    "OK " + (if (obj.optBoolean("truncated", false)) "1" else "0") +
                        " " + obj.optString("data", "")
                }
            }
            "file_write" -> {
                val data = android.util.Base64.decode(
                    request.optString("data", ""), android.util.Base64.NO_WRAP)
                val obj = JSONObject(NativeBridge.fileWriteJson(
                    path, data, request.optBoolean("append", false)))
                if (!obj.optBoolean("ok", false)) {
                    "ERR " + obj.optString("err", "写入失败")
                } else {
                    "OK " + obj.optLong("written", data.size.toLong())
                }
            }
            "file_exists" -> "OK " + (if (NativeBridge.fileExists(path)) "1" else "0")
            else -> "ERR 未知文件请求"
        }
    }

    /**
     * 本地 Lua 的绘制命令（C++ 直调，见 locallua.cpp 的 draw*）。
     * 返回 "OK" 或 "ERR ..."，本地 Lua 据此返回 true / nil,err。
     */
    @JvmStatic
    fun onScriptDraw(cmd: String): String {
        val act = OverlayManager.instance?.act ?: return "ERR 悬浮窗未开启"
        return ScriptDraw.onDrawCommand(act, cmd)
    }

    /**
     * 本地 Lua 每帧一次的批量绘制提交（C++ 攒批后调用，见 FlushLocalDraw）。
     * 比逐条 onScriptDraw 少 N 倍的 JNI + JSON 解析。
     */
    @JvmStatic
    fun onScriptDrawBatch(json: String): String {
        val act = OverlayManager.instance?.act ?: return "ERR 悬浮窗未开启"
        return try {
            "OK " + ScriptDraw.onDrawBatch(act, org.json.JSONArray(json))
        } catch (e: Exception) {
            "ERR ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** 本地 Lua 查询屏幕尺寸：返回 "OK width height density"。 */
    @JvmStatic
    fun onScriptDrawInfo(ignored: String): String {
        val act = OverlayManager.instance?.act ?: return "ERR 悬浮窗未开启"
        return ScriptDraw.onScreenInfo(act)
    }

    /** Called synchronously by the local Lua worker. Window operations use the main thread. */
    @JvmStatic
    fun awaitLocalLuaUi(kind: Int, title: ByteArray, selected: Int,
                        items: Array<ByteArray>, timeoutMs: Int, fromMcp: Boolean): Array<ByteArray> {
        fun result(status: String, values: List<String> = emptyList()) =
            (listOf(status) + values).map { it.encodeToByteArray() }.toTypedArray()
        val manager = OverlayManager.instance ?: return result("unavailable")
        val text = title.decodeToString()
        val prefix = if (fromMcp) "ATrace MCP" else "ATrace 脚本"
        val displayTitle = if (text.isBlank()) prefix else "$prefix · $text"
        val list = JSONArray()
        val request = JSONObject().put("items", list).put("title", displayTitle)
        if (kind == 2) {
            request.put("kind", "prompt")
            for (i in items.indices step 3) {
                list.put(JSONObject().put("name", items[i].decodeToString())
                    .put("default", items[i + 1].decodeToString())
                    .put("type", items[i + 2].decodeToString()))
            }
        } else {
            request.put("kind", "menu").put("multi", kind == 1).put("default", selected)
            for (item in items) list.put(item.decodeToString())
        }
        val reply = manager.awaitLocalLuaUi(request, timeoutMs)
        if (reply.optBoolean("unavailable")) return result("unavailable")
        if (reply.optBoolean("stopped")) return result("stopped")
        if (reply.optBoolean("cancel") || (!reply.has("sel") && !reply.has("values"))) {
            return result("cancel")
        }
        if (kind == 0) return result("ok", listOf(reply.optInt("sel").toString()))
        val values = reply.optJSONArray(if (kind == 1) "sel" else "values")
            ?: return result("cancel")
        return result("ok", List(values.length()) { values.optString(it) })
    }

    /** agent 实时推来的脚本输出（一行一次）。 */
    @JvmStatic
    fun onLuaOutput(line: String) {
        LuaOutput.emit(line)
    }

    @JvmStatic
    fun onUiRequest(raw: String) {
        val first = raw.indexOf(' ')
        val second = if (first > 0) raw.indexOf(' ', first + 1) else -1
        if (second > 0) {
            val id = raw.substring(first + 1, second).toIntOrNull()
            val request = runCatching { JSONObject(raw.substring(second + 1)) }.getOrNull()
            if (id != null && request != null && request.optString("kind") in listOf("bp_logs", "bp_capture")) {
                if (bpPending.incrementAndGet() > 4) {
                    bpPending.decrementAndGet()
                    NativeBridge.socketSendRaw("uiresult $id ERR breakpoint log busy")
                    return
                }
                bpIo.execute {
                  try {
                    val text = runCatching {
                        val pid = request.optInt("pid", 0)
                        when {
                            pid <= 0 || NativeBridge.connectedAgentPid() != pid -> "ERR agent PID mismatch"
                            request.optString("kind") == "bp_logs" -> {
                                if (request.optBoolean("clear")) {
                                    NativeBridge.bpClearCaptureLogs(pid)
                                    ""
                                } else NativeBridge.bpCaptureLogs(
                                    pid, request.optInt("max", 200), request.optInt("skip", 0))
                            }
                            NativeBridge.bpTargetPid() != pid -> "ERR breakpoint service target does not match agent"
                            else -> NativeBridge.bpCapture(
                                request.getString("addr").removePrefix("0x").toULong(16).toLong(),
                                request.getString("reg"), request.getString("offset").toLong(),
                                request.getInt("size"), request.optString("cond", ""))
                        }
                    }.getOrElse { "ERR ${it.message}" }
                    if (NativeBridge.connectedAgentPid() == request.optInt("pid", 0)) {
                        NativeBridge.socketSendRaw("uiresult $id $text")
                    }
                  } finally {
                    bpPending.decrementAndGet()
                  }
                }
                return
            }
            if (id != null && request != null) {
                when (request.optString("kind")) {
                    // 脚本绘制：agent 侧每帧批量提交一次，noreply 时不用回包。
                    "draw" -> {
                        val act = OverlayManager.instance?.act
                        val noreply = request.optBoolean("noreply", false)
                        val result = if (act == null) "ERR 悬浮窗未开启" else {
                            val items = request.optJSONArray("items") ?: org.json.JSONArray()
                            val count = runCatching { ScriptDraw.onDrawBatch(act, items) }
                                .getOrDefault(0)
                            "OK $count"
                        }
                        if (!noreply) reply(id, result)
                        return
                    }
                    "draw_info" -> {
                        val act = OverlayManager.instance?.act
                        reply(id, if (act == null) "ERR 悬浮窗未开启" else ScriptDraw.onScreenInfo(act))
                        return
                    }
                    // 文件读写：放到独立线程，root 回退可能几百毫秒。
                    "file_read", "file_write", "file_exists" -> {
                        fileIo.execute {
                            val text = runCatching { handleFileRequest(request) }
                                .getOrElse { "ERR ${it.message ?: "file io failed"}" }
                            reply(id, text)
                        }
                        return
                    }
                }
            }
        }
        val om = OverlayManager.instance
        if (om != null) {
            om.onLuaUiRequest(raw)
            return
        }
        val sp1 = raw.indexOf(' ')
        val sp2 = if (sp1 > 0) raw.indexOf(' ', sp1 + 1) else -1
        if (sp2 > 0) {
            val id = raw.substring(sp1 + 1, sp2).trim().toIntOrNull()
            if (id != null) {
                runCatching { NativeBridge.socketSendRaw("uiresult $id {\"cancel\":true}") }
            }
        }
    }
}
