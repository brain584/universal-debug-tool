package com.Alive.Trace.overlay

import android.annotation.SuppressLint
import android.app.Activity
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.ShapeDrawable
import android.graphics.drawable.shapes.OvalShape
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.Alive.Trace.R

// ── Material 水波纹（Ripple）──
//
// 悬浮窗里的控件都是代码动态创建的普通 View，默认没有任何按压反馈。
// 这里给「可点击/可聚焦」的控件统一套一层 RippleDrawable：
//   * 保留控件原有背景（作为 RippleDrawable 的 content），不破坏配色；
//   * 波纹用半透明黑（0x33000000），在浅色/深色背景下都可见；
//   * 已有 RippleDrawable 的直接跳过，重复调用安全（幂等）。
//
// RippleDrawable 需要 API 21+（minSdk 24），risky 部分用 runCatching 兜底，
// 最坏情况只是没有波纹，绝不影响点击行为。

/** 给单个控件加波纹；mask 默认取控件自身轮廓。 */
fun View.enableRipple(color: Int = 0x33000000) {
    background = buildRipple(background, color, null)
}

/** 递归给整棵视图树里的可交互控件加波纹。 */
fun View.rippleTree(color: Int = 0x33000000) {
    if (isClickable || isFocusable) enableRipple(color)
    if (this is ViewGroup) {
        for (i in 0 until childCount) getChildAt(i).rippleTree(color)
    }
}

private fun buildRipple(content: android.graphics.drawable.Drawable?,
                        color: Int, mask: android.graphics.drawable.Drawable?):
    android.graphics.drawable.Drawable? = runCatching {
    if (content is RippleDrawable) return content
    RippleDrawable(ColorStateList.valueOf(color), content, mask)
}.getOrNull() ?: content

/**
 * 原生 View 悬浮窗：可拖动气泡（应用图标）+ 全屏半透明白色面板。
 * 面板内含六个 Tab（选项/搜索/保存/内存/断点/脚本），
 * 所有"对话框"都在面板窗口内部实现（后台 Activity 的系统对话框
 * 不会显示在其他应用上层）。
 */
class OverlayManager(val act: Activity, private val onExit: () -> Unit) {

    companion object {
        /** ：全局单例引用，供 MCP 侧（同进程）同步断点悬浮按钮。 */
        @Volatile
        var instance: OverlayManager? = null
    }

    init {
        instance = this
    }


    private val wm get() = act.getSystemService(Activity.WINDOW_SERVICE) as WindowManager
    private val prefs = act.getSharedPreferences("overlay", Activity.MODE_PRIVATE)

    init {
        // 反汇编宽松解码开关要在 native 侧生效，启动时同步一次
        runCatching {
            NativeBridge.setDisasmLenient(prefs.getBoolean("disasm_lenient", false))
        }
    }
    private val dp get() = act.resources.displayMetrics.density
    private val handler = Handler(Looper.getMainLooper())

    private var bubble: View? = null

    /** agent 侧 luaMenu / luaMultiMenu / prompt 的悬浮窗控制器。 */
    private val luaUi = LuaUiController(this)

    /** 来自 agent 的 UIREQ（脚本要弹菜单/输入框）。 */
    fun onLuaUiRequest(raw: String) = luaUi.handle(raw)

    @Volatile internal var luaUiActive = false
        private set

    internal fun awaitLocalLuaUi(request: org.json.JSONObject, timeoutMs: Int): org.json.JSONObject =
        luaUi.awaitLocal(request, timeoutMs)

    internal fun createTextSelectionHost() = selectBar.createHost()

    internal fun attachTextSelection(content: View, host: FrameLayout) = selectBar.attachTree(content, host)
    private var panel: View? = null
    private var expanded = false

    // 独立悬浮断点控件：每下一个断点就出现一个小按钮，
    // 显示断点 id，点击销毁并清除该断点。
    private val bpChips = LinkedHashMap<Long, TextView>()

    var bubbleDp = prefs.getInt("bubble_dp", 52)
    var panelAlpha = prefs.getInt("panel_alpha", 88)  // 0..100
    private var bubbleX = prefs.getInt("bubble_x", 24)
    private var bubbleY = prefs.getInt("bubble_y", 220)

    private lateinit var panelRoot: FrameLayout
    private lateinit var content: FrameLayout
    private lateinit var dialogHost: FrameLayout
    private lateinit var statusTitle: TextView
    private lateinit var footer: TextView
    private lateinit var countView: TextView
    private val tabViews = HashMap<String, TextView>()

    /** Tab 右上角数量角标（搜索 = 结果数，保存 = 已保存条数）。 */
    private val badgeViews = HashMap<String, TextView>()
    private var lastSearchBadge = -1
    private var lastSavedBadge = -1
    private val pageCache = HashMap<String, View>()
    private var curTab = ""

    val tabs = listOf("选项", "搜索", "保存", "内存", "断点", "脚本")

    fun dp(v: Int): Int = (v * act.resources.displayMetrics.density).toInt()

    private val overlayType: Int
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        else
            @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE

    // ── 生命周期 ────────────────────────────────────────────────────

    private var configRegistered = false
    private val selectBar = SelectBar(this)

    fun show() {
        tickStopped = false
        if (!configRegistered) {
            configRegistered = true
            runCatching { act.registerComponentCallbacks(configCallback) }
        }
        // 先挂上 UI 请求回调：脚本里的 luaMenu/prompt 靠它弹方块
        runCatching { NativeBridge.setUiCallback() }
        showBubble()
        luaUiActive = true
        tick()
    }

    fun hide() {
        luaUiActive = false
        selectBar.hide()
        tickStopped = true
        runCatching { luaUi.cancelAll() }
        // Lua 绘图层挂在悬浮窗生命周期上：退出悬浮窗时一起收掉。
        runCatching { ScriptDraw.release() }
        bubble?.let { runCatching { wm.removeView(it) } }
        bubble = null
        panel?.let { runCatching { wm.removeView(it) } }
        panel = null
        clearBpChips()
        expanded = false
        pageCache.clear()
    }

    fun exit() {
        hide()
        onExit()
    }

    private fun showBubble() {
        val size = dp(bubbleDp)
        val v = ImageView(act).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_XY
            clipToOutline = true
            background = ShapeDrawable(OvalShape()).apply {
                paint.style = android.graphics.Paint.Style.STROKE
                paint.strokeWidth = dp(2).toFloat()
                paint.color = 0xCCFFFFFF.toInt()
            }
        }
        val lp = WindowManager.LayoutParams(
            size, size, overlayType,
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.LEFT
            x = bubbleX; y = bubbleY
        }
        installBubbleTouch(v, lp)
        wm.addView(v, lp)
        bubble = v
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun installBubbleTouch(v: View, lp: WindowManager.LayoutParams) {
        var sx = 0f; var sy = 0f; var ox = 0; var oy = 0
        var moved = false
        v.setOnTouchListener { _, e ->
            when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    sx = e.rawX; sy = e.rawY; ox = lp.x; oy = lp.y; moved = false
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (e.rawX - sx).toInt()
                    val dy = (e.rawY - sy).toInt()
                    if (!moved && (Math.abs(dx) > 8 || Math.abs(dy) > 8)) moved = true
                    if (moved) {
                        lp.x = ox + dx; lp.y = oy + dy
                        runCatching { wm.updateViewLayout(v, lp) }
                    }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    bubbleX = lp.x; bubbleY = lp.y
                    prefs.edit().putInt("bubble_x", lp.x).putInt("bubble_y", lp.y).apply()
                    if (!moved) expand()
                    true
                }
                else -> false
            }
        }
    }

    // ── 展开面板 ────────────────────────────────────────────────────

    private var panelWindowLp: WindowManager.LayoutParams? = null
    /** 面板构建时的方向，用来判断旋转后是否需要重建。 */
    private var builtLandscape: Boolean? = null
    private var builtNight = false

    private val configCallback = object : android.content.ComponentCallbacks {
        override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
            val land = newConfig.orientation ==
                android.content.res.Configuration.ORIENTATION_LANDSCAPE
            val night = (newConfig.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
                android.content.res.Configuration.UI_MODE_NIGHT_YES
            if (builtLandscape != null && (builtLandscape != land || builtNight != night)) {
                handler.post { rebuildForRotation() }
            }
        }
        override fun onLowMemory() {}
    }

    /** 方向或主题改变时重建面板，重新应用布局和颜色。 */
    private fun rebuildForRotation() {
        if (!expanded) return
        val tab = curTab
        dismissDialogs()
        runCatching { wm.removeView(panelRoot) }
        pageCache.clear()
        pageObjs.clear()
        panelRoot = buildPanel()
        panelWindowLp?.let {
            fitOverlayPanelToSafeFrame(it)
            runCatching { wm.addView(panelRoot, it) }
        }
        panel = panelRoot
        switchTab(if (tab.isEmpty()) "选项" else tab)
        panelRoot.post { runCatching { panelRoot.requestFocus() } }
    }

    fun expand() {
        if (expanded) return
        bubble?.let { runCatching { wm.removeView(it) } }
        bubble = null
        expanded = true

        panelRoot = buildPanel()
        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            overlayType,
            0,
            PixelFormat.TRANSLUCENT
        ).apply {
            // Fit the entire panel (tabs, page and dialogs) once at window level.
            // LAYOUT_IN_SCREEN bypassed the safe frame and put tabs under bars.
            fitOverlayPanelToSafeFrame(this)
        }
        panelWindowLp = lp
        wm.addView(panelRoot, lp)
        panel = panelRoot
        // 让面板真正拿到输入焦点：否则文本选择只出手柄、不出工具条
        panelRoot.post { runCatching { panelRoot.requestFocus() } }
        applyAlpha()
        switchTab(prefs.getString("last_tab", "选项") ?: "选项")
        // 面板刚重建：角标 View 是全新的，必须按当前状态强制刷一次。
        refreshBadges()
        // 未选择目标进程时，展开面板立即弹出进程选择，避免用户
        // 在搜索/内存页操作时才发现没有目标。
        if (OState.pid <= 0) {
            switchTab("选项")
            (pageObjs["选项"] as? OptionsPage)?.openProcessDialog()
        }
        // pageObjs 随面板重建而清空（页内临时状态存于 OState）。
    }

    fun collapse() {
        selectBar.hide()
        panel?.let { runCatching { wm.removeView(it) } }
        panel = null
        expanded = false
        showBubble()
    }

    // ── 面板 UI ─────────────────────────────────────────────────────

    private fun applyAlpha() {
        val col = panelRoot.findViewById<LinearLayout>(R.id.ov_panel_column)
        val a = (panelAlpha * 255 / 100)
        (col.background as? ColorDrawable)?.alpha = a
    }

    private fun buildPanel(): FrameLayout {
        builtLandscape = act.resources.configuration.orientation ==
            android.content.res.Configuration.ORIENTATION_LANDSCAPE
        builtNight = isOverlayNight(act)
        val root = selectBar.createHost()
        root.isFocusableInTouchMode = true
        root.setOnKeyListener { _, kc, ev ->
            if (kc == KeyEvent.KEYCODE_BACK && ev.action == KeyEvent.ACTION_DOWN) {
                if (dialogHost.visibility == View.VISIBLE) dismissTopDialog()
                else collapse()
                true
            } else false
        }

        val column = LinearLayout(act).apply {
            orientation = LinearLayout.VERTICAL
            id = R.id.ov_panel_column
            background = ColorDrawable(0xFFFFFFFF.toInt())
        }
        root.addView(column, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        // ── 头部：图标 + Tab + X ──
        val header = LinearLayout(act).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(6), dp(8), dp(6))
        }
        header.addView(ImageView(act).apply {
            setImageResource(R.mipmap.ic_launcher)
            layoutParams = LinearLayout.LayoutParams(dp(30), dp(30)).apply {
                marginEnd = dp(6)
            }
        })
        val tabsScroll = HorizontalScrollView(act).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(0, dp(40), 1f)
        }
        val tabsRow = LinearLayout(act).apply { orientation = LinearLayout.HORIZONTAL }
        for (t in tabs) {
            val tv = TextView(act).apply {
                text = t
                textSize = 15f
                setPadding(dp(12), dp(8), dp(12), dp(8))
                setOnClickListener {
                prefs.edit().putString("last_tab", t).apply()
                switchTab(t)
            }
            }
            tabViews[t] = tv
            // 角标容器：Tab 文字 + 右上角数量角标（仅搜索/保存用）。
            // 用 FrameLayout 叠加，这样 switchTab 切换背景色时角标不受影响。
            val holder = FrameLayout(act)
            holder.addView(tv, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER))
            val badge = TextView(act).apply {
                textSize = 9f
                setTextColor(0xFFFFFFFF.toInt())
                setPadding(dp(4), 0, dp(4), 0)
                background = GradientDrawable().apply {
                    setColor(0xFFD32F2F.toInt())
                    cornerRadius = dp(7).toFloat()
                }
                visibility = View.GONE
            }
            holder.addView(badge, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP or Gravity.END))
            badgeViews[t] = badge
            tabsRow.addView(holder)
        }
        tabsScroll.addView(tabsRow)
        header.addView(tabsScroll)
        header.addView(TextView(act).apply {
            text = "✕"
            tag = "overlay-close"
            textSize = 20f
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(4), dp(10), dp(4))
            setOnClickListener { collapse() }
        })
        column.addView(header, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        // ── 状态行 ──
        val status = LinearLayout(act).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(28)
            setPadding(dp(10), dp(2), dp(10), dp(2))
        }
        statusTitle = TextView(act).apply {
            text = targetTitle()
            textSize = 13f
            isSingleLine = true
            ellipsize = android.text.TextUtils.TruncateAt.END
            setTextColor(overlayForeground(act))
            setOnClickListener {
                if (curTab != "选项") switchTab("选项")
                (pageObjs["选项"] as? OptionsPage)?.openProcessDialog()
            }
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        lastTitle = statusTitle.text.toString()
        status.addView(statusTitle)
        countView = TextView(act).apply {
            textSize = 13f
            setTextColor(0xFF1B8C3C.toInt())
        }
        status.addView(countView)
        column.addView(status, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        // ── 分割线 ──
        column.addView(View(act).apply { setBackgroundColor(overlayColor(act, 0x22000000, 0x22FFFFFF)) },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)))

        // ── 内容 ──
        content = FrameLayout(act)
        column.addView(content, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        // ── 底部状态 ──
        footer = TextView(act).apply {
            textSize = 12f
            setTextColor(0xFF777777.toInt())
            setPadding(dp(10), dp(3), dp(10), dp(8))
            text = "就绪"
        }
        column.addView(footer, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        dialogHost = FrameLayout(act).apply { visibility = View.GONE }
        root.addView(dialogHost, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        return root
    }

    // 页面缓存必须和当前窗口的方向、配色一致，包括收起后重新展开。
    private var pageOrientation = -1
    private var pageNight: Boolean? = null

    fun switchTab(name: String) {
        selectBar.hide()
        val orient = act.resources.configuration.orientation
        if ((pageOrientation != -1 && pageOrientation != orient) || pageNight != builtNight) {
            pageCache.clear()
            pageObjs.clear()
        }
        pageOrientation = orient
        pageNight = builtNight
        curTab = name
        content.removeAllViews()
        val v = pageCache.getOrPut(name) { createPage(name) }
        (v.parent as? ViewGroup)?.removeView(v)
        content.addView(v, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        // 收起后重新展开时会复用页面 View，选字菜单需要绑定本次的窗口。
        selectBar.attachTree(v, panelRoot)
        val darkPanel = builtNight
        val column = panelRoot.findViewById<LinearLayout>(R.id.ov_panel_column)
        column.background = ColorDrawable(if (darkPanel) 0xFF1D1F21.toInt() else Color.WHITE)
        applyAlpha()
        val titleColor = if (darkPanel) overlayForeground(act) else 0xFF333333.toInt()
        statusTitle.setTextColor(titleColor)
        countView.setTextColor(if (darkPanel) ggAccent(act) else 0xFF1B8C3C.toInt())
        footer.setTextColor(if (darkPanel) 0xFFBDC6CC.toInt() else 0xFF777777.toInt())
        panelRoot.findViewWithTag<TextView>("overlay-close")?.setTextColor(titleColor)
        // 刚重建的页面可能带来新的结果/保存条目，立即刷新一次角标。
        refreshBadges()
        // 切换/打开页面时自动刷新对应页的状态（搜索结果数值/内存数值/保存列表）。
        when (name) {
            "搜索" -> (pageObjs[name] as? SearchPage)?.refresh()
            "内存" -> (pageObjs[name] as? MemoryPage)?.refresh()
            "保存" -> (pageObjs[name] as? SavedPage)?.refresh()
            "断点" -> (pageObjs[name] as? BpPage)?.onTick()
        }
        for ((t, tv) in tabViews) {
            val sel = t == name
            tv.setTextColor(if (sel) countView.currentTextColor else titleColor)
            tv.setTypeface(null, if (sel) Typeface.BOLD else Typeface.NORMAL)
            tv.setBackgroundColor(if (sel && darkPanel) 0x3349A89F else if (sel) 0x266ED957 else Color.TRANSPARENT)
        }
    }

    val pageObjs = HashMap<String, Any>()

    fun onSavedChanged() {
        onUi { (pageObjs["保存"] as? SavedPage)?.refresh() }
    }

    /**
     * 重新解析当前目标进程并刷新选项页的进程行。
     *
     * 场景：按包名注入成功后自动把该进程设为当前进程，需要立刻在
     * 选项页反映出来。选项页可能还没构建过，用 runCatching 兜底。
     */
    fun refreshProcRow() {
        onUi {
            val pid = OState.pid
            val label = if (pid > 0) "[$pid] ${OState.pname}" else "未选择"
            runCatching {
                (pageObjs["选项"] as? OptionsPage)?.setProcLabel(label)
            }
        }
    }

    private fun createPage(name: String): View {
        val p = when (name) {
            "选项" -> OptionsPage(this)
            "搜索" -> SearchPage(this)
            "保存" -> SavedPage(this)
            "内存" -> MemoryPage(this)
            "断点" -> BpPage(this)
            else -> ScriptPage(this)
        }
        pageObjs[name] = p
        val v = p.build()
        // 页面构建完成后统一加波纹（只做一次，缓存的是同一个 View）。
        runCatching { v.rippleTree() }
        return v
    }

    // ── 面板内对话框 ────────────────────────────────────────────────
    // 后台 Activity 的系统对话框不会显示在其他应用上层，
    // 因此所有对话框都实现为面板窗口内的覆盖视图。

    fun dialog(title: String, body: View,
               buttons: List<Triple<String, Boolean, () -> Unit>>,
               fillBody: Boolean = false, keepOpenOnPrimary: Boolean = false,
               stackOnTop: Boolean = false, themed: Boolean = false,
               leftAction: Pair<String, () -> Unit>? = null) {
        val dark = isOverlayNight(act)
        selectBar.hide()
        if (!stackOnTop) dismissDialogs()
        val card = LinearLayout(act).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(if (dark) 0xFF26292B.toInt() else 0xFFF7F7F7.toInt())
                cornerRadius = dp(12).toFloat()
            }
            setPadding(dp(16), dp(14), dp(16), dp(14))
            // 卡片自身必须吃掉点击，否则事件会穿透到 scrim，
            // 变成「点对话框内部也把对话框关掉」。
            isClickable = true
            setOnClickListener { /* 消费点击，不关闭 */ }
        }
        card.addView(TextView(act).apply {
            text = title
            textSize = 16f
            setTextColor(if (dark) Color.WHITE else 0xFF222222.toInt())
            setTypeface(null, Typeface.BOLD)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(10) })
        // body 放进自己的滚动容器并**限高**：以前整张卡片放在外层 ScrollView 里，
        // 横屏屏幕矮时外层吃掉所有垂直手势，弹窗里的列表/拉条就拉不动了。
        // 注意：body 只能被收养一次。fillBody 时直接进 card，绝不能先 addView 到
        // bodyScroll 再往 card 里加（否则抛 "child already has a parent"，整个 App 崩掉）。
        var bodyScroll: ScrollView? = null
        if (fillBody) {
            // 「body 占满剩余高度」：调用方的列表用 weight=1 吃满，卡片高度固定。
            // 适合文件/进程选择这类"列表本身就是主体"的对话框——
            // 用限高 + 外层滚动的话，列表底部会被卡片裁掉（用户实测）。
            card.addView(body, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        } else {
            val sc = ScrollView(act).apply {
                addView(body)
                isFillViewport = false
                overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            }
            bodyScroll = sc
            card.addView(sc, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }

        if (buttons.isNotEmpty() || leftAction != null) {
            val row = LinearLayout(act).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.END or Gravity.CENTER_VERTICAL
            }
            if (leftAction != null) {
                val (label, action) = leftAction
                row.addView(TextView(act).apply {
                    text = label
                    textSize = 15f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(ggAccent(act))
                    gravity = Gravity.CENTER_VERTICAL
                    minHeight = dp(44)
                    setPadding(dp(8), 0, dp(12), 0)
                    setOnClickListener { button ->
                        val keyboard = act.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                        button.windowToken?.let { keyboard?.hideSoftInputFromWindow(it, 0) }
                        dismissTopDialog()
                        action()
                    }
                })
                row.addView(View(act), LinearLayout.LayoutParams(0, 0, 1f))
            }
            for ((label, primary, action) in buttons) {
                row.addView(TextView(act).apply {
                    text = label
                    textSize = 15f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(if (dark) {
                        if (primary) 0xFFA5E2AD.toInt() else Color.WHITE
                    } else if (primary) 0xFF1B8C3C.toInt() else 0xFF555555.toInt())
                    if (themed) {
                        gravity = Gravity.CENTER
                        minHeight = dp(44)
                        setPadding(dp(14), 0, dp(14), 0)
                    } else setPadding(dp(14), dp(10), dp(14), dp(2))
                    setOnClickListener {
                        if (!primary || !keepOpenOnPrimary) dismissTopDialog()
                        action()
                    }
                })
            }
            card.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        }
        val scrim = object : FrameLayout(act) {
            override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                val width = View.MeasureSpec.getSize(widthMeasureSpec)
                val height = View.MeasureSpec.getSize(heightMeasureSpec)
                val params = card.layoutParams as FrameLayout.LayoutParams
                params.width = if (themed) (width - dp(32)).coerceIn(1, dp(520))
                    else ViewGroup.LayoutParams.MATCH_PARENT
                params.height = ViewGroup.LayoutParams.WRAP_CONTENT
                if (fillBody) {
                    // 三个选择器共用卡片尺寸，只让各自的列表处理滚动。
                    params.width = (width - dp(16)).coerceAtLeast(1)
                    params.height = (height * 0.83f).toInt().coerceAtLeast(1)
                } else {
                    val viewport = bodyScroll!!
                    val bodyParams = viewport.layoutParams as LinearLayout.LayoutParams
                    bodyParams.height = ViewGroup.LayoutParams.WRAP_CONTENT
                    bodyParams.weight = 0f
                    card.measure(
                        View.MeasureSpec.makeMeasureSpec(if (themed) params.width else width, View.MeasureSpec.EXACTLY),
                        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
                    val cap = (height * 0.83f).toInt().coerceAtLeast(1)
                    if (card.measuredHeight > cap) {
                        params.height = cap
                        bodyParams.height = 0
                        bodyParams.weight = 1f
                    }
                    // 上次也有可能是固定尺寸，强制重新测量被修改过的子布局。
                    viewport.forceLayout()
                    card.forceLayout()
                }
                super.onMeasure(widthMeasureSpec, heightMeasureSpec)
            }
        }.apply {
            setBackgroundColor(0x66000000.toInt())
            setOnClickListener { dismissTopDialog() }
            addView(card, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER))
        }
        // 对话框内的按钮/可点行统一加波纹（body 是调用方构建的，这里收口）。
        runCatching { card.rippleTree() }
        selectBar.attachTree(card, panelRoot)
        dialogHost.addView(scrim, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        dialogHost.visibility = View.VISIBLE
    }

    internal fun dismissTopDialog() {
        selectBar.hide()
        if (dialogHost.childCount > 0) dialogHost.removeViewAt(dialogHost.childCount - 1)
        if (dialogHost.childCount == 0) dialogHost.visibility = View.GONE
    }

    fun dismissDialogs() {
        selectBar.hide()
        dialogHost.removeAllViews()
        dialogHost.visibility = View.GONE
    }

    fun anyDialogVisible() = dialogHost.visibility == View.VISIBLE

    // ── 设置 ────────────────────────────────────────────────────────

    fun setBubbleSize(dpSize: Int) {
        bubbleDp = dpSize
        prefs.edit().putInt("bubble_dp", dpSize).apply()
        if (!expanded) {
            bubble?.let { runCatching { wm.removeView(it) } }
            bubble = null
            showBubble()
        }
    }

    fun applyPanelAlpha(pct: Int) {
        panelAlpha = pct
        prefs.edit().putInt("panel_alpha", pct).apply()
        if (expanded) applyAlpha()
    }

    // ── 独立悬浮断点控件 ────────────────────────────────────────────
    // 这里把 BpUi 同步成右上角小按钮。按钮文本 = "0x地址 类型 ×命中数"，
    // 点击 = 清除该断点（最后一个被清除时顺带停掉断点服务）。
    fun addBpChip(addr: Long) = addBpChip(addr, "x", 4)

    fun addBpChip(addr: Long, type: String, len: Int) {
        if (addr <= 0) return
        BpUi.upsert(addr, type, len)
        syncBpChips()
    }

    private fun chipColor(type: String): Int = when (type) {
        "x" -> 0xEED32F2F.toInt()
        "w" -> 0xEEEF6C00.toInt()
        "r" -> 0xEE1565C0.toInt()
        "rw" -> 0xEE6A1B9A.toInt()
        else -> 0xEE444444.toInt()
    }

    private fun chipText(it: BpUi.Item): String =
        String.format("0x%X %s ×%d", it.addr, it.type, it.hits)

    /** 把 BpUi 的表同步成悬浮按钮（增删改一次完成；主线程执行）。 */
    fun syncBpChips() {
        onUi {
            val want = BpUi.snapshot()
            val wantAddrs = want.map { it.addr }.toHashSet()
            for (addr in bpChips.keys.toList()) {
                if (addr !in wantAddrs) {
                    bpChips.remove(addr)?.let { runCatching { wm.removeView(it) } }
                }
            }
            for (item in want) {
                val chip = bpChips[item.addr]
                if (chip == null) {
                    val v = makeChip(item)
                    val lp = WindowManager.LayoutParams(
                        WindowManager.LayoutParams.WRAP_CONTENT,
                        WindowManager.LayoutParams.WRAP_CONTENT,
                        overlayType,
                        WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                        PixelFormat.TRANSLUCENT
                    ).apply { gravity = Gravity.TOP or Gravity.RIGHT }
                    v.enableRipple()
                    runCatching {
                        wm.addView(v, lp)
                        bpChips[item.addr] = v
                    }.onFailure { e ->
                        runCatching { wm.removeView(v) }
                        toast("断点控件创建失败: ${e.message}")
                    }
                } else {
                    chip.text = chipText(item)
                    (chip.background as? GradientDrawable)?.setColor(chipColor(item.type))
                }
            }
            layoutBpChips()
        }
    }

    private fun makeChip(item: com.Alive.Trace.overlay.BpUi.Item): TextView =
        TextView(act).apply {
            text = chipText(item)
            textSize = 12f
            setTextColor(0xFFFFFFFF.toInt())
            setPadding(dp(10), dp(6), dp(10), dp(6))
            background = GradientDrawable().apply {
                setColor(chipColor(item.type))
                cornerRadius = dp(14).toFloat()
            }
            isClickable = true
            isFocusable = true
            setOnClickListener {
                // 只结束这个断点：不清它的命中历史（用户要求 button 仅用于结束断点）
                runCatching { NativeBridge.bpClearKeepHits(item.addr) }
                BpUi.clear(item.addr)
                (pageObjs["断点"] as? BpPage)?.onTick()
                syncBpChips()
                if (BpUi.snapshot().isEmpty()) runCatching { NativeBridge.bpStop() }
            }
        }

    private fun layoutBpChips() {
        bpChips.values.forEachIndexed { i, v ->
            val lp = v.layoutParams as? WindowManager.LayoutParams ?: return@forEachIndexed
            lp.gravity = Gravity.TOP or Gravity.RIGHT
            lp.x = dp(8)
            lp.y = dp(96) + i * dp(44)
            runCatching { wm.updateViewLayout(v, lp) }
        }
    }

    fun clearBpChips() {
        BpUi.clearAll()
        for (v in bpChips.values.toList()) runCatching { wm.removeView(v) }
        bpChips.clear()
    }

    // ── 状态刷新 ────────────────────────────────────────────────────

    /**
     * 让悬浮面板窗口拿到输入焦点。
     * Android 10+ 只有「有焦点的应用」才能写剪贴板；摸一下悬浮窗时 WMS 会把
     * 焦点给它，但通过代码触发（脚本页按钮/工具条）时未必，这里主动要一次。
     */
    fun ensureFocus() {
        onUi { runCatching { panel?.requestFocus() } }
    }

    fun onUi(f: () -> Unit) {
        if (act.isFinishing || act.isDestroyed) return
        act.runOnUiThread(f)
    }

    fun toast(s: String) = onUi {
        Toast.makeText(act, s, Toast.LENGTH_SHORT).show()
    }

    fun setCount(text: String) = onUi { countView.text = text }

    fun setFooter(text: String) = onUi { footer.text = text }

    /** 清空所有日志：本地池 + agent 日志池 + 日志框。只在注入成功时调用。 */
    fun clearAllLogs() {
        runCatching { NativeBridge.clearLocalLogs() }
        runCatching {
            if (NativeBridge.socketIsConnected()) NativeBridge.socketSendLua("clearLogBuffer()")
        }
        (pageObjs["脚本"] as? ScriptPage)?.clearLogView()
    }

    private fun targetTitle(): String {
        val pid = OState.pid
        return if (pid > 0) "[$pid] ${OState.pname}" else "未选择进程"
    }

    /** 立即刷新顶部进程栏，也由定时刷新覆盖其他选择入口。 */
    fun updateTargetTitle() = onUi {
        if (!expanded || !::statusTitle.isInitialized) return@onUi
        val title = targetTitle()
        if (statusTitle.text.toString() != title) statusTitle.text = title
        (pageObjs["选项"] as? OptionsPage)?.setProcLabel(if (OState.pid > 0) title else "未选择")
        lastTitle = title
    }

    /**
     * 刷新「搜索 / 保存」Tab 右上角的数量角标。
     *
     * 只在数量真正变化时才 setText/切 visibility——半透明悬浮窗每次
     * 无效化都会整窗重绘，无条件刷很费电。
     */
    /**
     * 立即按当前状态刷新两个 Tab 角标。
     *
     * 面板每次展开都会重建整棵视图树（角标 View 也是新的），而被缓存的
     * 「上次数量」还是旧值——如果数量恰好没变，tick 里的变化判断就会
     * 跳过刷新，角标一直停在 GONE（这就是「关掉再打开角标没了」）。
     * 所以重建后必须把缓存置为无效并强制刷一次。
     */
    private fun refreshBadges() {
        lastSearchBadge = -1
        lastSavedBadge = -1
        setSearchBadge(runCatching { NativeBridge.searchCount() }.getOrDefault(0))
        setSavedBadge(synchronized(OState.saved) { OState.saved.size })
    }

    /** 搜索 Tab 角标 = 当前结果数。 */
    private fun setSearchBadge(n: Int) {
        if (n == lastSearchBadge) return
        setTabBadge("搜索", n)
        lastSearchBadge = n
    }

    private fun setSavedBadge(n: Int) {
        if (n == lastSavedBadge) return
        setTabBadge("保存", n)
        lastSavedBadge = n
    }

    /** 角标数量为 0 时隐藏；超过 999 显示 999+ 防止撑破 Tab。 */
    private fun setTabBadge(tab: String, n: Int) {
        val b = badgeViews[tab] ?: return
        if (n <= 0) {
            if (b.visibility != View.GONE) b.visibility = View.GONE
            return
        }
        val t = if (n > 999) "999+" else n.toString()
        if (b.text.toString() != t) b.text = t
        if (b.visibility != View.VISIBLE) b.visibility = View.VISIBLE
    }

    // 状态轮询：只在文本实际变化时 setText——全屏半透明窗口每次
    // 无效化都会触发整窗重绘（耗电），绝不能无条件刷。
    @Volatile private var tickStopped = false
    private var lastTitle = ""
    private var lastCountText = ""
    private var lastFooter = ""

    private fun tick() {
        if (tickStopped) return
        // tick 跑在主线程 Handler 里：这里抛任何异常都会直接把整个 App 带走。
        // 所以统一兜底，异常只记日志，下一轮照常。
        try {
            tickBody()
        } catch (t: Throwable) {
            android.util.Log.e("ATraceTick",
                "tick failed: " + android.util.Log.getStackTraceString(t))
        }
        if (!tickStopped) handler.postDelayed({ tick() }, 1000)
    }

    private fun tickBody() {
        // 取证打点（已按用户要求关闭）：runCatching { NativeBridge.trace("tick pid=${OState.pid}") }
        // 存活检查必须在「是否展开」之前：收起时进程死了也要能发现，
        // 否则用户只会看到一句 socket 断开，得自己反复试错。
        val alive = OState.pid <= 0 ||
            runCatching { NativeBridge.procAlive(OState.pid) }.getOrDefault(true)
        if (!alive) {
            resetForDeadProcess()
            return
        }
        if (!expanded) {
            return
        }
        // 兜底：某些系统/窗口类型下 ComponentCallbacks 不一定回调，
        // 这里每秒对比一次方向，变了就重建面板（横屏分栏、弹窗尺寸都靠它）。
        run {
            val o = act.resources.configuration.orientation
            if ((pageOrientation != -1 && pageOrientation != o) || builtNight != isOverlayNight(act)) {
                android.util.Log.i("ATraceOrient", "configuration changed -> rebuild")
                rebuildForRotation()
                return
            }
        }
        if (targetTitle() != lastTitle) updateTargetTitle()
        // 断点小按钮的命中数：每秒都刷，不依赖「断点」页是否打开
        // （以前只有停在断点页时才更新，切走后按钮就一直停在旧次数）
        runCatching {
            val items = BpUi.snapshot()
            if (items.isNotEmpty()) {
                val txt = NativeBridge.bpCounts()
                var changed = false
                for (ln in txt.split('\n')) {
                    if (ln.isBlank()) continue
                    val f = ln.split('|')
                    if (f.size < 4) continue
                    val a = MT.parseHex(f[0]) ?: continue
                    val n = f[3].toIntOrNull() ?: continue
                    val cur = items.firstOrNull { it.addr == a } ?: continue
                    if (cur.hits != n) { BpUi.setHits(a, n); changed = true }
                }
                if (changed) syncBpChips()
            }
        }
        // 取证打点已关闭：runCatching { NativeBridge.trace("tick: searchCount") }
        val n = runCatching { NativeBridge.searchCount() }.getOrDefault(0)
        runCatching {
            (pageObjs["断点"] as? BpPage)?.let { if (curTab == "断点") it.onTick() }
        }
        val nText = n.toString()
        if (nText != lastCountText) {
            countView.text = nText
            lastCountText = nText
        }
        // Tab 角标：搜索 = 结果数，保存 = 已保存条数。
        setSearchBadge(n)
        setSavedBadge(synchronized(OState.saved) { OState.saved.size })
        // 取证打点已关闭：runCatching { NativeBridge.trace("tick: searchStatus") }
        val st = runCatching { NativeBridge.searchStatus() }.getOrNull().orEmpty()
        if (st != lastFooter) {
            footer.text = st
            lastFooter = st
        }
        (pageObjs["搜索"] as? SearchPage)?.let { if (curTab == "搜索") it.onTick() }
        (pageObjs["保存"] as? SavedPage)?.let { if (curTab == "保存") it.onTick() }
        // 选项页的 SO 通道状态需要持续刷新（绿=已连接 / 红=未连接）。
        (pageObjs["选项"] as? OptionsPage)?.let { if (curTab == "选项") it.onTick() }
    }

    /** 目标进程已死：停服务、清结果、清断点控件并重新选择进程。 */
    @Volatile private var deathHandling = false

    /**
     * 目标进程已死：清状态、停服务、回读落盘日志。
     *
     * 这里以前所有 native 调用（尤其 socketDisconnect 会 join socket 线程）
     * 都在主线程做，一旦 socket 线程正在回调 Java 就会卡死 → 系统判 ANR 把
     * App 一起杀掉。现在只把纯内存操作放主线程，其余全部丢到后台线程。
     */
    private fun resetForDeadProcess() {
        if (deathHandling) return
        deathHandling = true
        val dead = OState.pid
        val deadName = OState.pname
        val deadPkg = OState.pkg
        android.util.Log.w("ATraceDeath", "target $dead ($deadName) gone, reset (no native)")

        // 关键：目标一死，注入进去的 agent、root 引擎进程（injector --engine）、
        // 断点服务**全都随之消失**。这时再去调 bpStop / searchReset /
        // socketDisconnect 这些 native 接口，等于对着已关闭的 fd / 已退出的进程
        // 通信，实测会把 App 自己一起带走。所以这里只做 Kotlin 侧的状态清理，
        // 下一条 native 操作会在下次注入时自然重建（EnsureEngine / Connect 都会重来）。
        OState.pid = 0
        OState.pname = "-"
        OState.pkg = ""
        synchronized(OState.saved) { OState.saved.clear() }
        lastTitle = ""
        lastCountText = ""
        lastFooter = ""
        onUi {
            runCatching { clearBpChipsUiOnly() }
            runCatching { updateTargetTitle() }
            runCatching { (pageObjs["内存"] as? MemoryPage)?.onTargetCleared() }
            runCatching { (pageObjs["搜索"] as? SearchPage)?.clearForDeadProcess() }
            runCatching { (pageObjs["保存"] as? SavedPage)?.refresh() }
            runCatching { (pageObjs["选项"] as? OptionsPage)?.setProcLabel("未选择") }
            runCatching { toast("目标进程 [$dead] $deadName 已退出，相关状态已清空") }
            runCatching { setFooter("进程 $dead 已退出，已重置") }
            if (expanded) {
                runCatching { switchTab("选项") }
                runCatching { (pageObjs["选项"] as? OptionsPage)?.openProcessDialog() }
            }
            deathHandling = false
        }
        // 落盘日志回读：su 是独立进程，与目标无关，放后台做
        if (deadPkg.isNotEmpty()) {
            Thread {
              try {
                val path = "/data/user/0/$deadPkg/files/atrace_last.log"
                val tail = runCatching {
                    NativeBridge.runSuShell("cat '$path' 2>/dev/null; rm -f '$path'")
                }.getOrNull().orEmpty()
                android.util.Log.w("ATraceDeath", "tail log = ${tail.length} chars")
                if (tail.isNotBlank()) runCatching {
                    onUi {
                        (pageObjs["脚本"] as? ScriptPage)?.appendLogText(
                            "—— 进程 [$dead] $deadName 退出前日志 ——\n" + tail.trimEnd())
                    }
                }
              } catch (t: Throwable) {
                android.util.Log.e("ATraceDeath", "tail thread: $t")
              }
            }.start()
        }
    }

    /** 只清断点小按钮（不调用 native，native 侧的资源随目标进程一起没了）。 */
    private fun clearBpChipsUiOnly() {
        BpUi.clearAll()
        for (v in bpChips.values.toList()) runCatching { wm.removeView(v) }
        bpChips.clear()
    }

}
