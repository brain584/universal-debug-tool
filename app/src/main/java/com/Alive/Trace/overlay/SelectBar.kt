package com.Alive.Trace.overlay

import android.app.SearchManager
import android.content.Intent
import android.graphics.Rect
import android.graphics.drawable.GradientDrawable
import android.text.Selection
import android.text.Spannable
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import java.text.BreakIterator

/** 悬浮窗在部分系统上只显示选择手柄，由面板提供文字操作条。 */
internal class SelectBar(private val manager: OverlayManager) {
    private var host: FrameLayout? = null
    private var toolbar: View? = null
    private var observer: ViewTreeObserver? = null
    private var listener: ViewTreeObserver.OnPreDrawListener? = null
    private var generation = 0
    private val barPosition = IntArray(2)

    fun createHost(): FrameLayout = object : FrameLayout(manager.act) {
        private var consumesBack = false

        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            if (event.actionMasked == MotionEvent.ACTION_DOWN) onTouchDown(event.rawX, event.rawY)
            return super.dispatchTouchEvent(event)
        }

        override fun dispatchKeyEvent(event: KeyEvent): Boolean {
            if (event.keyCode == KeyEvent.KEYCODE_BACK) {
                if (event.action == KeyEvent.ACTION_DOWN && event.repeatCount == 0) {
                    consumesBack = host === this && hide()
                }
                if (consumesBack) {
                    if (event.action == KeyEvent.ACTION_UP) consumesBack = false
                    return true
                }
            }
            return super.dispatchKeyEvent(event)
        }

        override fun onDetachedFromWindow() {
            // WindowManager 正在分离整棵视图树，等分离结束再移除工具条子视图。
            if (host === this) android.os.Handler(android.os.Looper.getMainLooper()).post {
                if (host === this && !isAttachedToWindow) hide()
            }
            super.onDetachedFromWindow()
        }
    }

    fun attachTree(root: View, panel: FrameLayout) {
        if (root is TextView && (root is EditText || root.isTextSelectable)) {
            var touchX = Float.NaN
            var touchY = Float.NaN
            root.setOnTouchListener { _, event ->
                if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                    touchX = event.x
                    touchY = event.y
                }
                false
            }
            root.setOnLongClickListener {
                val request = ++generation
                val x = touchX
                val y = touchY
                // 让 TextView 先处理选择。部分 ROM 没有建立选区时按落点选词。
                root.post {
                    if (request == generation && root.isAttachedToWindow && panel.isAttachedToWindow && root.hasFocus()) {
                        if (selected(root).isEmpty() && x.isFinite() && y.isFinite()) {
                            selectWordAt(root, x, y)
                        }
                        show(root, panel)
                    }
                }
                false
            }
        }
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) attachTree(root.getChildAt(i), panel)
        }
    }

    private fun onTouchDown(screenX: Float, screenY: Float) {
        val bar = toolbar ?: return
        bar.getLocationOnScreen(barPosition)
        val localX = screenX - barPosition[0]
        val localY = screenY - barPosition[1]
        if (localX < 0 || localY < 0 || localX >= bar.width || localY >= bar.height) hide()
    }

    fun hide(): Boolean {
        generation++
        val bar = toolbar ?: return false
        listener?.let { if (observer?.isAlive == true) observer?.removeOnPreDrawListener(it) }
        host?.removeView(bar)
        toolbar = null
        host = null
        observer = null
        listener = null
        return true
    }

    private fun selected(view: TextView): String {
        val start = view.selectionStart
        val end = view.selectionEnd
        val text = view.text
        if (start !in 0..text.length || end !in 0..text.length || start == end) return ""
        return text.subSequence(minOf(start, end), maxOf(start, end)).toString()
    }

    private fun selectWordAt(view: TextView, x: Float, y: Float) {
        val text = view.text as? Spannable ?: return
        if (text.isEmpty()) return
        val offset = view.getOffsetForPosition(x, y).takeIf { it >= 0 }
            ?.coerceAtMost(text.lastIndex) ?: return
        val words = BreakIterator.getWordInstance().apply { setText(text.toString()) }
        val start = words.preceding(offset + 1)
        val end = words.following(offset)
        if (start >= 0 && end > start) Selection.setSelection(text, start, end)
    }

    private fun show(view: TextView, panel: FrameLayout) {
        val editable = view as? EditText
        if (selected(view).isEmpty() && editable == null) return
        hide()
        val ctx = view.context
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        fun action(label: String, keepOpen: Boolean = false, run: () -> Unit): TextView =
            tv(ctx, label, 14f, overlayForeground(ctx)).apply {
                gravity = Gravity.CENTER
                minimumHeight = manager.dp(44)
                isFocusable = false
                setPadding(manager.dp(12), 0, manager.dp(12), 0)
                setOnClickListener {
                    if (!keepOpen) hide()
                    if (view.isAttachedToWindow) run()
                }
                enableRipple(overlayColor(ctx, 0x22000000, 0x22FFFFFF))
                row.addView(this)
            }
        val cut = editable?.let { field -> action("剪切") { field.onTextContextMenuItem(android.R.id.cut) } }
        val copy = action("复制") { copyText(ctx, selected(view)) }
        if (editable != null) action("粘贴") {
            if (!editable.onTextContextMenuItem(android.R.id.paste)) manager.toast("无法读取剪贴板")
        }
        val selectAll = action("全选", keepOpen = true) {
            (view.text as? Spannable)?.let { Selection.selectAll(it) }
        }
        val search = action("搜索") {
            val query = selected(view)
            if (query.isNotBlank()) {
                val intent = Intent(Intent.ACTION_WEB_SEARCH).putExtra(SearchManager.QUERY, query)
                runCatching { manager.act.startActivity(intent) }
                    .onFailure { manager.toast("系统没有可用的搜索应用") }
            }
        }
        val bar = HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = false
            background = GradientDrawable().apply {
                setColor(overlayColor(ctx, 0xFFFFFFFF.toInt(), 0xFF282C2F.toInt()))
                cornerRadius = manager.dp(16).toFloat()
                setStroke(manager.dp(1), overlayColor(ctx, 0x22000000, 0x33FFFFFF))
            }
            elevation = manager.dp(10).toFloat()
            addView(row)
        }
        host = panel
        toolbar = bar
        panel.addView(bar, FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP or Gravity.LEFT))
        val panelPosition = IntArray(2)
        val inputPosition = IntArray(2)
        val visible = Rect()
        val window = Rect()
        var lastMaxWidth = 0
        val preDraw = ViewTreeObserver.OnPreDrawListener {
            if (!view.isAttachedToWindow || !view.hasFocus() || !view.hasWindowFocus() ||
                !view.getGlobalVisibleRect(visible)) {
                hide()
                return@OnPreDrawListener true
            }
            val hasSelection = view.selectionStart >= 0 && view.selectionEnd >= 0 &&
                view.selectionStart != view.selectionEnd
            var needsMeasure = false
            fun available(button: TextView?, show: Boolean) {
                val visibility = if (show) View.VISIBLE else View.GONE
                if (button != null && button.visibility != visibility) {
                    button.visibility = visibility
                    needsMeasure = true
                }
            }
            available(cut, hasSelection)
            available(copy, hasSelection)
            available(search, hasSelection)
            available(selectAll, view.length() > 0)
            if (!hasSelection && editable == null) {
                hide()
                return@OnPreDrawListener true
            }
            val padding = manager.dp(6)
            val maxWidth = (panel.width - padding * 2).coerceAtLeast(1)
            if (needsMeasure || maxWidth != lastMaxWidth) {
                lastMaxWidth = maxWidth
                val widthSpec = View.MeasureSpec.makeMeasureSpec(maxWidth, View.MeasureSpec.AT_MOST)
                bar.measure(widthSpec, View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
                val params = bar.layoutParams as FrameLayout.LayoutParams
                if (params.width != bar.measuredWidth) {
                    params.width = bar.measuredWidth
                    bar.layoutParams = params
                }
            }
            val width = bar.measuredWidth.coerceAtMost(maxWidth)
            val height = bar.measuredHeight
            panel.getLocationOnScreen(panelPosition)
            view.getLocationOnScreen(inputPosition)
            val layout = view.layout
            val offset = minOf(view.selectionStart, view.selectionEnd).coerceIn(0, view.length())
            val x = inputPosition[0] - panelPosition[0] + view.totalPaddingLeft - view.scrollX +
                (layout?.getPrimaryHorizontal(offset)?.toInt() ?: 0)
            val line = layout?.getLineForOffset(offset) ?: 0
            val top = inputPosition[1] - panelPosition[1] + view.totalPaddingTop - view.scrollY
            val lineTop = top + (layout?.getLineTop(line) ?: 0)
            val lineBottom = top + (layout?.getLineBottom(line) ?: view.height)
            view.getWindowVisibleDisplayFrame(window)
            val topEdge = (window.top - panelPosition[1]).coerceIn(0, panel.height) + padding
            val bottomEdge = (window.bottom - panelPosition[1]).coerceIn(0, panel.height) - padding
            val rightEdge = (panel.width - width - padding).coerceAtLeast(padding)
            bar.translationX = (x - width / 2).coerceIn(padding, rightEdge).toFloat()
            val above = lineTop - height - padding
            val y = if (above >= topEdge) above else lineBottom + padding
            bar.translationY = y.coerceIn(topEdge, (bottomEdge - height).coerceAtLeast(topEdge)).toFloat()
            true
        }
        observer = panel.viewTreeObserver
        listener = preDraw
        observer?.addOnPreDrawListener(preDraw)
    }
}
