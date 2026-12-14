package com.Alive.Trace.overlay

import android.app.Activity
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RectF
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.DisplayMetrics
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.ceil
import kotlin.math.floor

/**
 * Lua 脚本绘图层：一个全屏、透明、**不可触摸**的 overlay 窗口，画在游戏/目标上面。
 *
 * 数据流：
 *   本地 Lua  ──JNI──┐
 *                    ├──> UiBridge.onScriptDraw(JSON) ──> 本对象（图元列表）
 *   agent Lua ──socket UIREQ──┘                              │
 *                                                            └─> DrawView.onDraw
 *
 * 设计：
 *   · 所有绘制命令只追加到线程安全的图元列表，主线程 onDraw 统一画；
 *   · 第一笔绘制时按需创建窗口，drawClear() 只清空图元、不销毁窗口
 *     （脚本常见写法是 while: drawClear() + 一堆图元 + msleep(16)）；
 *   · 退出悬浮窗（OverlayManager.hide）时整个绘图层一起移除。
 */
object ScriptDraw {

    /** 图元数量上限：防止脚本不 clear 一直画把内存吃爆。 */
    private const val MAX_ITEMS = 16384
    private const val MAX_TEXT = 2048

    private val lock = Any()
    private val main = Handler(Looper.getMainLooper())

    private val items = ArrayList<Primitive>(256)
    /** 所有图元的并集（屏幕坐标），用于 clear 时知道要擦掉哪块。 */
    private val allBounds = RectF()
    /** 自上次 onDraw 以来变化过的区域，用于局部 invalidate。 */
    private val dirty = RectF()
    @Volatile private var view: DrawView? = null
    @Volatile private var host: Activity? = null
    private var dropped = 0L

    private sealed class Primitive {
        /** 屏幕坐标下的包围盒（留一点余量即可，不要求像素级精确）。 */
        abstract fun bounds(out: RectF)

        data class Text(
            val x: Float, val y: Float, val size: Float, val color: Int,
            val text: String, val width: Float,
        ) : Primitive() {
            override fun bounds(out: RectF) {
                out.set(x, y, x + width, y + size * 1.25f)
            }
        }

        data class Line(
            val x1: Float, val y1: Float, val x2: Float, val y2: Float,
            val width: Float, val color: Int,
        ) : Primitive() {
            override fun bounds(out: RectF) {
                val pad = width / 2f
                out.set(minOf(x1, x2) - pad, minOf(y1, y2) - pad,
                    maxOf(x1, x2) + pad, maxOf(y1, y2) + pad)
            }
        }

        data class Box(
            val x: Float, val y: Float, val w: Float, val h: Float,
            val color: Int, val filled: Boolean, val width: Float,
        ) : Primitive() {
            override fun bounds(out: RectF) {
                val pad = if (filled) 0f else width / 2f
                out.set(x - pad, y - pad, x + w + pad, y + h + pad)
            }
        }

        data class Circle(
            val cx: Float, val cy: Float, val r: Float,
            val color: Int, val filled: Boolean, val width: Float,
        ) : Primitive() {
            override fun bounds(out: RectF) {
                val pad = r + if (filled) 0f else width / 2f
                out.set(cx - pad, cy - pad, cx + pad, cy + pad)
            }
        }

        data class Point(val x: Float, val y: Float, val size: Float, val color: Int) : Primitive() {
            override fun bounds(out: RectF) {
                val pad = size / 2f
                out.set(x - pad, y - pad, x + pad, y + pad)
            }
        }
    }

    private class DrawView(ctx: Context) : View(ctx) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

        init {
            // 不要背景：透明窗口每帧都会被系统清成透明，再画一层全屏透明背景
            // 只是白多一次全屏 overdraw。
            setFocusable(false)
        }

        override fun onDraw(canvas: Canvas) {
            val snapshot = synchronized(ScriptDraw.lock) {
                val copy = ArrayList(ScriptDraw.items)
                ScriptDraw.dirty.setEmpty()   // 这一帧的 damage 已交给系统
                copy
            }
            for (p in snapshot) {
                when (p) {
                    is Primitive.Text -> {
                        paint.reset()
                        paint.isAntiAlias = true
                        paint.style = Paint.Style.FILL
                        paint.color = p.color
                        paint.textSize = p.size
                        // (x, y) 按"文字左上角"用，内部换算到基线。
                        val fm = paint.fontMetrics
                        canvas.drawText(p.text, p.x, p.y - fm.top, paint)
                    }
                    is Primitive.Line -> {
                        paint.reset()
                        paint.isAntiAlias = true
                        paint.style = Paint.Style.STROKE
                        paint.strokeWidth = p.width
                        paint.strokeCap = Paint.Cap.ROUND
                        paint.color = p.color
                        canvas.drawLine(p.x1, p.y1, p.x2, p.y2, paint)
                    }
                    is Primitive.Box -> {
                        paint.reset()
                        paint.isAntiAlias = true
                        paint.style = if (p.filled) Paint.Style.FILL else Paint.Style.STROKE
                        paint.strokeWidth = p.width
                        paint.color = p.color
                        if (p.filled) {
                            canvas.drawRect(p.x, p.y, p.x + p.w, p.y + p.h, paint)
                        } else {
                            canvas.drawRect(p.x, p.y, p.x + p.w, p.y + p.h, paint)
                        }
                    }
                    is Primitive.Circle -> {
                        paint.reset()
                        paint.isAntiAlias = true
                        paint.style = if (p.filled) Paint.Style.FILL else Paint.Style.STROKE
                        paint.strokeWidth = p.width
                        paint.color = p.color
                        canvas.drawCircle(p.cx, p.cy, p.r, paint)
                    }
                    is Primitive.Point -> {
                        paint.reset()
                        paint.isAntiAlias = true
                        paint.style = Paint.Style.FILL
                        paint.color = p.color
                        canvas.drawCircle(p.x, p.y, p.size / 2f, paint)
                    }
                }
            }
        }
    }

    // ── 单条命令（本地 Lua 每次绘制走这里）──────────────────────────

    @JvmStatic
    fun onDrawCommand(act: Activity, json: String): String {
        return try {
            val obj = JSONObject(json)
            if (obj.optString("op") == "clear") {
                onClear()
                return "OK"
            }
            val prim = parse(act, obj) ?: return "ERR unknown draw op"
            host = act
            append(prim)
            ensureWindow()
            requestInvalidate()
            "OK"
        } catch (e: Exception) {
            "ERR ${e.message ?: e.javaClass.simpleName}"
        }
    }

    // ── 批量命令（agent Lua 每帧一次，原子提交）─────────────────────

    @JvmStatic
    fun onDrawBatch(act: Activity, array: JSONArray): Int {
        var applied = 0
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            if (obj.optString("op") == "clear") {
                clearItems()
                continue
            }
            val prim = runCatching { parse(act, obj) }.getOrNull() ?: continue
            host = act
            append(prim)
            applied++
        }
        if (applied > 0) ensureWindow()
        requestInvalidate()
        return applied
    }

    @JvmStatic
    fun onClear() {
        clearItems()
        requestInvalidate()
    }

    /**
     * 请求重绘。View.postInvalidateOnAnimation 内部会合并同一帧的重复请求
     * （ViewRootImpl 的 mInvalidateOnAnimationRunnable 有 posted 去重），
     * 所以本地模式每条 draw* 调一次也不会灌爆 Choreographer。
     */
    private fun requestInvalidate() {
        val v = view ?: return
        var l = 0
        var t = 0
        var r = 0
        var b = 0
        var full = false
        synchronized(lock) {
            if (dirty.isEmpty) return
            val w = v.width
            val h = v.height
            if (w <= 0 || h <= 0) {
                full = true
            } else {
                l = floor(dirty.left).toInt().coerceIn(0, w - 1)
                t = floor(dirty.top).toInt().coerceIn(0, h - 1)
                r = ceil(dirty.right).toInt().coerceIn(l + 1, w)
                b = ceil(dirty.bottom).toInt().coerceIn(t + 1, h)
                // 变化接近整屏时直接全刷，避免碎片化的刷新请求。
                if (r - l >= w * 9 / 10 || b - t >= h * 9 / 10) full = true
            }
        }
        if (full) v.postInvalidateOnAnimation() else v.postInvalidateOnAnimation(l, t, r, b)
    }

    /** 屏幕信息："w h density"（像素 / 像素 / dpi 比例）。 */
    @Suppress("DEPRECATION")
    @JvmStatic
    fun onScreenInfo(act: Activity): String {
        return try {
            val dm = DisplayMetrics()
            (act.getSystemService(Activity.WINDOW_SERVICE) as WindowManager)
                .defaultDisplay.getRealMetrics(dm)
            "OK ${dm.widthPixels} ${dm.heightPixels} ${dm.density}"
        } catch (e: Exception) {
            "ERR ${e.message ?: e.javaClass.simpleName}"
        }
    }

    // ── 生命周期 ────────────────────────────────────────────────────

    /** 退出悬浮窗时调用：移除绘制窗口并清空图元。 */
    @JvmStatic
    fun release() {
        val task = Runnable {
            val v = view
            val h = host
            view = null
            host = null
            if (v != null && h != null) {
                runCatching {
                    (h.getSystemService(Activity.WINDOW_SERVICE) as WindowManager).removeView(v)
                }
            }
            synchronized(lock) {
                items.clear()
                allBounds.setEmpty()
                dirty.setEmpty()
                dropped = 0
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) task.run() else main.post(task)
    }

    // ── 内部 ────────────────────────────────────────────────────────

    private fun clearItems() {
        synchronized(lock) {
            if (!allBounds.isEmpty) {
                // 旧内容要被擦掉，所以旧包围盒也要算进 damage。
                dirty.union(allBounds.left, allBounds.top, allBounds.right, allBounds.bottom)
            }
            items.clear()
            allBounds.setEmpty()
            dropped = 0
        }
    }

    private fun append(prim: Primitive) {
        val b = RectF()
        prim.bounds(b)
        synchronized(lock) {
            if (items.size >= MAX_ITEMS) {
                dropped++
                return
            }
            items.add(prim)
            allBounds.union(b.left, b.top, b.right, b.bottom)
            dirty.union(b.left, b.top, b.right, b.bottom)
        }
    }

    private fun parse(act: Activity, obj: JSONObject): Primitive? {
        val density = act.resources.displayMetrics.density
        val color = parseColor(obj.opt("color"))
        val strokeDefault = 2f * density
        return when (obj.optString("op")) {
            "text" -> {
                val sizePx = obj.optDouble("size", 14.0 * density).toFloat()
                    .takeIf { it > 0f } ?: (14f * density)
                val content = obj.optString("text", "").take(MAX_TEXT)
                val measure = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = sizePx }
                Primitive.Text(
                    obj.optDouble("x", 0.0).toFloat(),
                    obj.optDouble("y", 0.0).toFloat(),
                    sizePx,
                    color,
                    content,
                    measure.measureText(content),
                )
            }
            "line" -> Primitive.Line(
                obj.optDouble("x1", 0.0).toFloat(),
                obj.optDouble("y1", 0.0).toFloat(),
                obj.optDouble("x2", 0.0).toFloat(),
                obj.optDouble("y2", 0.0).toFloat(),
                obj.optDouble("width", strokeDefault.toDouble()).toFloat().takeIf { it > 0f }
                    ?: strokeDefault,
                color,
            )
            "box" -> Primitive.Box(
                obj.optDouble("x", 0.0).toFloat(),
                obj.optDouble("y", 0.0).toFloat(),
                obj.optDouble("w", 0.0).toFloat(),
                obj.optDouble("h", 0.0).toFloat(),
                color,
                obj.optBoolean("filled", false),
                obj.optDouble("width", strokeDefault.toDouble()).toFloat().takeIf { it > 0f }
                    ?: strokeDefault,
            )
            "circle" -> Primitive.Circle(
                obj.optDouble("cx", 0.0).toFloat(),
                obj.optDouble("cy", 0.0).toFloat(),
                obj.optDouble("r", 0.0).toFloat(),
                color,
                obj.optBoolean("filled", false),
                obj.optDouble("width", strokeDefault.toDouble()).toFloat().takeIf { it > 0f }
                    ?: strokeDefault,
            )
            "point" -> Primitive.Point(
                obj.optDouble("x", 0.0).toFloat(),
                obj.optDouble("y", 0.0).toFloat(),
                obj.optDouble("size", (4.0 * density)).toFloat().takeIf { it > 0f }
                    ?: (4f * density),
                color,
            )
            else -> null
        }
    }

    /** "#AARRGGBB" / "#RRGGBB" / 整数 0xAARRGGBB；默认半透明红。 */
    private fun parseColor(raw: Any?): Int {
        return try {
            when (raw) {
                is Number -> raw.toLong().toInt()
                is String -> {
                    val text = raw.trim().removePrefix("#")
                    when (text.length) {
                        8 -> text.toLong(16).toInt()
                        6 -> (0xFF000000L or text.toLong(16)).toInt()
                        3 -> {
                            val r = text[0].toString().toInt(16) * 17
                            val g = text[1].toString().toInt(16) * 17
                            val b = text[2].toString().toInt(16) * 17
                            (0xFF000000L or (r shl 16).toLong() or (g shl 8).toLong() or b.toLong()).toInt()
                        }
                        else -> 0xFFFF4444.toInt()
                    }
                }
                else -> 0xFFFF4444.toInt()
            }
        } catch (e: Exception) {
            0xFFFF4444.toInt()
        }
    }

    private fun ensureWindow() {
        // 每条绘制命令都会走到这里；窗口已存在时不要每条命令都往主线程 post。
        if (view != null) return
        val act = host ?: return
        if (Looper.myLooper() == Looper.getMainLooper()) {
            ensureWindowOnMain(act)
        } else {
            main.post { ensureWindowOnMain(act) }
        }
    }

    private fun ensureWindowOnMain(act: Activity) {
        if (view != null) return
        if (act.isFinishing || act.isDestroyed) return
        if (!Settings.canDrawOverlays(act)) return
        val wm = act.getSystemService(Activity.WINDOW_SERVICE) as WindowManager
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            type,
            WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                // 关键：手动 addView 的窗口不会自动开硬件加速；不设这个标志就是
                // 软件渲染 —— 全屏 60fps 每帧都要 CPU 光栅化 + 上传整屏 buffer，
                // 游戏会被拖到个位数帧率。
                WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = 0
            y = 0
        }
        val v = DrawView(act)
        runCatching {
            wm.addView(v, lp)
            view = v
            v.post {
                android.util.Log.i("ATraceDraw", "draw layer hw=" + v.isHardwareAccelerated)
            }
        }
    }
}
