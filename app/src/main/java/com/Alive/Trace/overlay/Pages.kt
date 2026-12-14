package com.Alive.Trace.overlay

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Spinner
import android.widget.HorizontalScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import androidx.core.content.ContextCompat
import com.Alive.Trace.R
import java.io.File

// ── 页面接口 ──
interface OverlayPage {
    fun build(): View
}

// ── 包名 / 进程辅助 ──

/**
 * 从 `scanProcesses()` 的输出（每行 `pid|uid|cmdline`）里解析某个包名的
 * 主进程 PID。优先精确等于包名的进程（主进程），没有才退化为
 * `包名:子进程` 形式。
 *
 * 必须放在文件级：`SearchPage` 等处也要用，避免嵌套函数无法共享。
 */
internal fun resolvePidByPkg(pkg: String): Int {
    if (pkg.isEmpty()) return 0
    val text = runCatching { NativeBridge.scanProcesses() }.getOrDefault("")
    var fallback = 0
    for (line in text.lineSequence()) {
        val f = line.split('|')
        if (f.size < 3) continue
        val pid = f[0].toIntOrNull() ?: continue
        val cmd = f[2]
        if (cmd == pkg) return pid
        if (fallback == 0 && cmd.startsWith("$pkg:")) fallback = pid
    }
    return fallback
}

// ── UI 辅助函数 ──

internal fun dpc(ctx: Context, v: Int) =
    (v * ctx.resources.displayMetrics.density).toInt()

internal fun tv(ctx: Context, text: CharSequence = "", size: Float = 14f,
                color: Int = overlayForeground(ctx), mono: Boolean = false): TextView =
    TextView(ctx).apply {
        this.text = text
        textSize = size
        setTextColor(color)
        if (mono) typeface = Typeface.MONOSPACE
    }


/**
 * 横屏适配：多排按钮并成**一条可横滑的工具条**（GG 那种），竖屏保持原样上下排。
 * 合并时把子 View 的宽度改成 WRAP_CONTENT —— 原来它们是 weight=1（宽度 0），
 * 放进横向容器会直接塌成 0。
 */
/**
 * 按可用高度给 View 限高（比例）。弹窗里的列表用它，避免把卡片撑出屏幕。
 */
internal fun capHeightFractionally(v: View, fraction: Float) {
    v.post {
        val avail = (v.parent as? View)?.height?.takeIf { it > 0 }
            ?: v.resources.displayMetrics.heightPixels
        val cap = (avail * fraction).toInt()
        if (cap > 0 && v.height > cap) {
            v.layoutParams = (v.layoutParams ?: ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, cap)).apply { height = cap }
            v.requestLayout()
        }
    }
}

/**
 * 自适应分栏：宽度 > 高度时左右分栏，否则上下堆叠。
 * 悬浮窗里 Configuration.orientation 常常是旧值，只能按自身测量尺寸判断。
 */
private class SplitColumns(ctx: Context) : LinearLayout(ctx) {
    init { isBaselineAligned = false }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = View.MeasureSpec.getSize(widthMeasureSpec)
        val height = View.MeasureSpec.getSize(heightMeasureSpec)
        val landscape = width > height
        orientation = if (landscape) HORIZONTAL else VERTICAL
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            val params = child.layoutParams as LinearLayout.LayoutParams
            params.width = if (landscape) 0 else ViewGroup.LayoutParams.MATCH_PARENT
            params.height = if (landscape) ViewGroup.LayoutParams.MATCH_PARENT else 0
            params.leftMargin = if (landscape && i > 0) dpc(context, 8) else 0
            params.topMargin = if (!landscape && i > 0) dpc(context, 4) else 0
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }
}

internal fun buttonRowsAdaptive(ctx: Context, vararg rows: LinearLayout): View {
    val land = ctx.resources.configuration.orientation ==
        android.content.res.Configuration.ORIENTATION_LANDSCAPE
    if (!land) {
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            rows.forEach { addView(it) }
        }
    }
    val density = ctx.resources.displayMetrics.density
    val gap = (8 * density).toInt()
    val merged = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
    for (r in rows) {
        while (r.childCount > 0) {
            val v = r.getChildAt(0)
            r.removeViewAt(0)
            v.layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = gap }
            merged.addView(v)
        }
    }
    return HorizontalScrollView(ctx).apply {
        isHorizontalScrollBarEnabled = false
        addView(merged)
    }
}

private fun btn(ctx: Context, text: String, themed: Boolean = true, onClick: () -> Unit): TextView =
    TextView(ctx).apply {
        this.text = text
        textSize = 14f
        setTextColor(if (themed) ggAccent(ctx) else 0xFF1B5E20.toInt())
        gravity = Gravity.CENTER
        background = GradientDrawable().apply {
            setColor(if (themed) ggControl(ctx) else 0xFFE8F5E9.toInt())
            cornerRadius = dpc(ctx, 8).toFloat()
        }
        setPadding(dpc(ctx, 12), dpc(ctx, 7), dpc(ctx, 12), dpc(ctx, 7))
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }
    }

/**
 * 带文字的 CheckBox，**强制显式文字色**。
 *
 * 写死的浅色 `0xFFF7F7F7`，而 CheckBox 的文字色若走主题默认值，在**深色模式**下
 * 会变成浅色 → 浅底浅字，选项直接看不见（用户实测：零 ptrace 选项在深色模式下不可见）。
 * 本文件的既有惯例就是所有控件显式 setTextColor，这里把缺失的补齐并收口成一处。
 */
private fun labelCheckBox(ctx: Context, label: String, checked: Boolean,
                          color: Int = overlayForeground(ctx),
                          onChange: (Boolean) -> Unit): CheckBox =
    CheckBox(ctx).apply {
        text = label
        textSize = 12f
        isChecked = checked
        buttonTintList = ggCheckColors(ctx)
        setTextColor(color)
        setOnCheckedChangeListener { _, v -> onChange(v) }
    }

private fun edit(ctx: Context, hint: String, themed: Boolean = true): EditText =    ClipboardEditText(ctx).apply {
        this.hint = hint
        textSize = 14f
        setTextColor(if (themed) overlayForeground(ctx) else 0xFF222222.toInt())
        setHintTextColor(if (themed) ggMuted(ctx) else 0xFF999999.toInt())
        isSingleLine = true
        background = GradientDrawable().apply {
            setColor(if (themed) overlayField(ctx) else 0xFFF0F0F0.toInt())
            cornerRadius = dpc(ctx, 6).toFloat()
            setStroke(dpc(ctx, 1), if (themed) overlayFieldBorder(ctx) else 0xFFDDDDDD.toInt())
        }
        setPadding(dpc(ctx, 10), dpc(ctx, 8), dpc(ctx, 10), dpc(ctx, 8))
    }

private fun hrow(ctx: Context): LinearLayout =
    LinearLayout(ctx).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }

private fun vcol(ctx: Context): LinearLayout =
    LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }

private fun actionIcon(m: OverlayManager, icon: Int, description: String, action: () -> Unit) =
    android.widget.ImageButton(m.act).apply {
        setImageResource(icon)
        contentDescription = description
        setColorFilter(overlayForeground(context))
        scaleType = ImageView.ScaleType.FIT_CENTER
        val padding = m.dp(10)
        setPadding(padding, padding, padding, padding)
        background = null
        setOnClickListener { action() }
        enableRipple(overlayColor(context, 0x22000000, 0x22FFFFFF))
        setOnLongClickListener { m.toast(description); true }
    }

private fun LinearLayout.addTool(m: OverlayManager, icon: Int, label: String, action: () -> Unit) {
    addView(actionIcon(m, icon, label, action), LinearLayout.LayoutParams(0, m.dp(44), 1f))
}

private fun showSelectionActions(m: OverlayManager, all: () -> Unit, none: () -> Unit, invert: () -> Unit) {
    val ctx = m.act
    val body = vcol(ctx)
    for ((label, action) in listOf("全选" to all, "全不选" to none, "反选" to invert)) {
        body.addView(btn(ctx, label, themed = true) {
            m.dismissTopDialog()
            action()
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = m.dp(6) })
    }
    m.dialog("选择条目", body, listOf(Triple("关闭", false) {}), themed = true)
}

private fun historyInput(m: OverlayManager, input: EditText, key: String): View = hrow(m.act).apply {
    addView(input, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    addView(btn(m.act, "历史") { InputHistory.show(m, input, key) },
        LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { marginStart = m.dp(6) })
}

private fun divider(ctx: Context): View =
    View(ctx).apply { setBackgroundColor(overlayColor(ctx, 0x14000000, 0x22FFFFFF)) }

/** 通过透明前台 Activity 写剪贴板（Android 10+ 后台写入被禁时的兜底）。 */
private fun copyViaActivity(ctx: Context, text: String) {
    runCatching {
        ctx.startActivity(
            android.content.Intent(ctx, com.Alive.Trace.CopyActivity::class.java)
                .putExtra(com.Alive.Trace.CopyActivity.EXTRA_TEXT, text)
                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

/**
 * 复制文本。Android 10+ 禁止后台应用写剪贴板，而且被拦时
 * `setPrimaryClip` 不抛异常（静默丢弃），所以这里写完必须校验：
 *
 *   1. 开了「兼容复制」→ 直接走透明 Activity（必然成功）；
 *   2. 否则先尝试直写，读回剪贴板校验内容；
 *   3. 校验不通过（被系统丢弃）→ 自动升级到透明 Activity 重写一次。
 *
 * 第 3 步是必要的：输入法菜单里的复制也走这里，如果只依赖选项页
 * 那个开关，默认状态下输入法复制会静默失败（就是"复制没效果"）。
 */
internal fun copyText(ctx: Context, text: String) {
    if (text.isEmpty()) return
    val prefs = runCatching {
        ctx.getSharedPreferences("overlay", Context.MODE_PRIVATE)
    }.getOrNull()
    val compat = runCatching {
        prefs?.getBoolean("copy_compat", false) ?: false
    }.getOrDefault(false)
    if (compat) {
        copyViaActivity(ctx, text)
        return
    }
    val ok = runCatching {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE)
            as android.content.ClipboardManager
        cm.setPrimaryClip(android.content.ClipData.newPlainText("ATrace", text))
        // 读回校验：后台写入被拦时 setPrimaryClip 不报错，只能这样发现。
        val back = cm.primaryClip?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)?.coerceToText(ctx)?.toString()
        back == text
    }.getOrDefault(false)
    if (!ok) copyViaActivity(ctx, text)
}

/** 深色模式也可读的 Spinner：显式指定下拉与选中项文字颜色。 */
internal fun darkSpinner(ctx: Context, items: List<String>): Spinner =
    Spinner(ctx).apply {
        val color = overlayForeground(ctx)
        // 之前只 setBackgroundColor 是直角大灰块，和地址输入框放一起很难看。
        background = GradientDrawable().apply {
            setColor(overlayField(ctx))
            cornerRadius = dpc(ctx, 6).toFloat()
            setStroke(dpc(ctx, 1), overlayFieldBorder(ctx))
        }
        setPadding(0, 0, dpc(ctx, 2), 0)
        adapter = object : ArrayAdapter<String>(
            ctx, android.R.layout.simple_spinner_dropdown_item, items) {
            override fun getView(position: Int, convertView: View?,
                                 parent: ViewGroup): View {
                val v = super.getView(position, convertView, parent) as TextView
                v.setTextColor(color)
                v.textSize = 14f
                v.gravity = Gravity.CENTER
                v.setBackgroundColor(Color.TRANSPARENT)
                return v
            }
            override fun getDropDownView(position: Int, convertView: View?,
                                        parent: ViewGroup): View {
                val v = super.getDropDownView(position, convertView, parent)
                    as TextView
                v.setTextColor(color)
                v.textSize = 14f
                v.setBackgroundColor(overlayColor(ctx, 0xFFF7F7F7.toInt(), 0xFF26292B.toInt()))
                v.setPadding(dpc(ctx, 14), dpc(ctx, 10), dpc(ctx, 14), dpc(ctx, 10))
                return v
            }
        }
    }

/**
 * 读取 addr 处的 8 字节指针并剥掉 ARM64 TBI tag（高 8 位）。
 * 失败/空指针返回 0（0 地址本身也按"空"处理，实际目标里不会有 0 页）。
 */
internal fun readPointerAt(addr: Long): Long {
    if (OState.pid <= 0 || addr <= 0) return 0
    val b = runCatching { NativeBridge.memRead(OState.pid, addr, 8) }
        .getOrNull() ?: return 0
    if (b.size < 8) return 0
    var v = 0L
    for (k in 0 until 8)
        v = v or (((b.getOrNull(k)?.toLong()?.and(0xFF)) ?: 0L) shl (8 * k))
    return v and 0x00FFFFFFFFFFFFFFL
}

/** UI 写入与冻结、撤回共用写锁。 */
private fun memWriteUndoable(addr: Long, bytes: ByteArray, pid: Int, target: Long): Boolean {
    return Freezer.withWriteLock {
        if (pid <= 0 || OState.pid != pid || target != OState.targetGeneration || bytes.isEmpty())
            return@withWriteLock false
        val old = runCatching { NativeBridge.memRead(pid, addr, bytes.size) }.getOrNull()
        if (OState.pid != pid || target != OState.targetGeneration) return@withWriteLock false
        val ok = runCatching { NativeBridge.memWrite(pid, addr, bytes) }.getOrDefault(false)
        if (ok && old != null && old.size == bytes.size) UndoStack.record(target, addr, old, bytes)
        ok
    }
}

private fun rawValue(bytes: ByteArray): Long {
    var value = 0L
    for (i in 0 until minOf(bytes.size, 8)) {
        value = value or ((bytes[i].toLong() and 0xFF) shl (i * 8))
    }
    return value
}

private fun ggNumber(type: Int, raw: Long): String = when (type) {
    MT.BYTE, MT.WORD, MT.DWORD, MT.QWORD ->
        String.format(java.util.Locale.US, "%,d", MT.normalizeRaw(type, raw))
    else -> MT.fmt(type, raw)
}

private fun oldValue(addr: Long, type: Int, raw: Long? = null): String? {
    val bytes = UndoStack.original(OState.targetGeneration, addr, MT.size(type), raw) ?: return null
    return when (type) {
        MT.ASCII -> bytes.toString(Charsets.US_ASCII).trimEnd('\u0000')
        MT.UTF8 -> bytes.toString(Charsets.UTF_8).trimEnd('\u0000')
        MT.UTF16 -> bytes.toString(Charsets.UTF_16LE).trimEnd('\u0000')
        else -> ggNumber(type, rawValue(bytes))
    }
}

private fun valueWithOriginal(current: String, original: String?): String =
    if (original == null) current else "$current($original)"

internal fun isOverlayNight(ctx: Context): Boolean {
    val mode = ctx.resources.configuration.uiMode
    return (mode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
        android.content.res.Configuration.UI_MODE_NIGHT_YES
}

internal fun overlayColor(ctx: Context, light: Int, dark: Int): Int =
    if (isOverlayNight(ctx)) dark else light

internal fun overlayForeground(ctx: Context): Int =
    overlayColor(ctx, 0xFF242824.toInt(), 0xFFF1F3F4.toInt())

private fun ggSurface(ctx: Context) = overlayColor(ctx, 0xFFFFFFFF.toInt(), 0xFF1D1F21.toInt())
private fun ggAddress(ctx: Context) = overlayColor(ctx, 0xFF216B39.toInt(), 0xFFADF2B1.toInt())
internal fun ggAssembly(ctx: Context) = overlayColor(ctx, 0xFF843D87.toInt(), 0xFFF0A9E6.toInt())
internal fun ggAccent(ctx: Context) = overlayColor(ctx, 0xFF24736B.toInt(), 0xFF8BCBC8.toInt())
internal fun ggMuted(ctx: Context) = overlayColor(ctx, 0xFF626A64.toInt(), 0xFFBDC6CC.toInt())
internal fun overlayField(ctx: Context) = overlayColor(ctx, 0xFFF0F0F0.toInt(), 0xFF33373A.toInt())
internal fun overlayFieldBorder(ctx: Context) = overlayColor(ctx, 0xFFDDDDDD.toInt(), 0xFF51575A.toInt())
internal fun overlayLink(ctx: Context) = overlayColor(ctx, 0xFF1565C0.toInt(), 0xFF91C2FF.toInt())
internal fun ggControl(ctx: Context) = overlayColor(ctx, 0xFFE8F5E9.toInt(), 0xFF33373A.toInt())
internal fun ggError(ctx: Context) = overlayColor(ctx, 0xFFAC2924.toInt(), 0xFFFFA198.toInt())
internal fun ggCheckColors(ctx: Context) = android.content.res.ColorStateList(
    arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
    intArrayOf(ggAccent(ctx), ggMuted(ctx)))

private fun ggTypeColor(ctx: Context, type: Int): Int = when (type) {
    MT.DWORD -> overlayColor(ctx, 0xFF08666D.toInt(), 0xFFA6F0F4.toInt())
    MT.FLOAT -> overlayColor(ctx, 0xFF943D35.toInt(), 0xFFF3A9A3.toInt())
    MT.DOUBLE -> overlayColor(ctx, 0xFF756015.toInt(), 0xFFFFEDA0.toInt())
    MT.WORD -> overlayColor(ctx, 0xFF256A43.toInt(), 0xFF83E8AD.toInt())
    MT.BYTE -> ggAssembly(ctx)
    MT.QWORD -> overlayColor(ctx, 0xFF235C9D.toInt(), 0xFF86C0FF.toInt())
    else -> overlayForeground(ctx)
}

private fun ggRegionColor(ctx: Context, region: String): Int = when (region) {
    "Xa" -> ggAssembly(ctx)
    "Xs" -> overlayColor(ctx, 0xFF8B2999.toInt(), 0xFFF293FF.toInt())
    "B" -> ggError(ctx)
    "O" -> overlayColor(ctx, 0xFF766000.toInt(), 0xFFF8E56C.toInt())
    "J", "S", "As", "V" -> ggTypeColor(ctx, MT.DOUBLE)
    "Jh", "Ch", "Ca", "Cd", "Cb", "A", "PS" -> ggAddress(ctx)
    else -> overlayForeground(ctx)
}

private fun ggRowBackground(ctx: Context, selected: Boolean, highlighted: Boolean = false): Int = when {
    highlighted -> overlayColor(ctx, 0xFFFFF3CF.toInt(), 0xFF48492F.toInt())
    selected -> overlayColor(ctx, 0xFFE8F5E9.toInt(), 0xFF41344C.toInt())
    else -> ggSurface(ctx)
}

private fun ggBadge(ctx: Context, type: Int, region: String): CharSequence {
    val label = MT.letter(type)
    return android.text.SpannableString("$label\n$region").apply {
        setSpan(android.text.style.ForegroundColorSpan(ggTypeColor(ctx, type)), 0, label.length,
            android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        setSpan(android.text.style.ForegroundColorSpan(ggRegionColor(ctx, region)), label.length + 1, length,
            android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
}

private fun addressValueText(ctx: Context, current: String, original: String?, suffix: String = ""): CharSequence {
    if (original == null) return current + suffix
    return android.text.SpannableString(valueWithOriginal(current, original) + suffix).apply {
        setSpan(android.text.style.ForegroundColorSpan(ggMuted(ctx)),
            current.length, length - suffix.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
}

private fun memoryValueText(ctx: Context, addr: Long, raw: Long): CharSequence {
    val number = addressValueText(ctx, ggNumber(MT.DWORD, raw), oldValue(addr, MT.DWORD, raw), " D")
    val decimal = Float.fromBits(raw.toInt())
    val floatValue = String.format(java.util.Locale.US, "%.6g", decimal)
    return android.text.SpannableStringBuilder(number).apply {
        append("    ")
        val floatStart = length
        append(floatValue).append(" F")
        setSpan(android.text.style.ForegroundColorSpan(ggTypeColor(ctx, MT.FLOAT)),
            floatStart, length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
}

private fun addressText(ctx: Context, text: String = ""): TextView =
    tv(ctx, text, 12f, ggAddress(ctx), true).apply { isSingleLine = true }

private fun addressLine(ctx: Context, address: TextView, bits: TextView, digits: Int = 16): View = hrow(ctx).apply {
    val columnWidth = kotlin.math.ceil(address.paint.measureText("0".repeat(digits) + ":")).toInt()
    addView(address, LinearLayout.LayoutParams(columnWidth, ViewGroup.LayoutParams.WRAP_CONTENT)
        .apply { marginEnd = dpc(ctx, 8) })
    bits.isSingleLine = true
    bits.ellipsize = android.text.TextUtils.TruncateAt.END
    addView(bits, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
}

private fun addressRowTail(ctx: Context, label: TextView, openMenu: () -> Unit): View = hrow(ctx).apply {
    label.gravity = Gravity.CENTER
    label.maxLines = 2
    addView(label, LinearLayout.LayoutParams(dpc(ctx, 30), ViewGroup.LayoutParams.WRAP_CONTENT))
    addView(tv(ctx, "⋯", 18f, ggMuted(ctx)).apply {
        gravity = Gravity.CENTER
        contentDescription = "地址详情和操作"
        setOnClickListener { openMenu() }
        enableRipple()
    }, LinearLayout.LayoutParams(dpc(ctx, 32), dpc(ctx, 40)))
}

private fun ggBits(type: Int, raw: Long): String {
    val size = MT.size(type).coerceIn(1, 8)
    val mask = if (size == 8) -1L else (1L shl (size * 8)) - 1
    return "%0${size * 2}Xh".format(raw and mask)
}

private fun bytesAsText(raw: Long, size: Int, utf16: Boolean): String {
    val stride = if (utf16) 2 else 1
    return (0 until size step stride).joinToString("") { offset ->
        val mask = if (utf16) 0xFFFFL else 0xFFL
        val char = ((raw ushr (offset * 8)) and mask).toInt().toChar()
        if (char.isISOControl() || Character.isSurrogate(char) || (!utf16 && char.code > 126)) "."
        else char.toString()
    }
}

private fun ggRegion(type: String, path: String): String = when {
    type == "java" && ("dalvik" in path || "art" in path) &&
        listOf("alloc space", "main space", "large object", "zygote space", "region space")
            .any { it in path.lowercase() } -> "Jh"
    else -> when (type.lowercase()) {
        "cpp heap", "ch" -> "Ch"
        "cpp alloc", "ca" -> "Ca"
        "cpp data", "cd" -> "Cd"
        "bss", "cb" -> "Cb"
        "anonymous", "a" -> "A"
        "stack", "s" -> "S"
        "ashmem", "as" -> "As"
        "video", "v" -> "V"
        "bad", "b" -> "B"
        "code app", "xa" -> "Xa"
        "code system", "xs" -> "Xs"
        "java", "j" -> "J"
        "jh" -> "Jh"
        else -> "O"
    }
}

private data class GgRegion(val start: Long, val end: Long, val label: String)

private fun loadGgRegions(pid: Int): List<GgRegion> =
    runCatching { NativeBridge.memRegions(pid) }.getOrDefault("").lineSequence().mapNotNull { line ->
        val fields = line.split('|', limit = 4)
        if (fields.size < 3) return@mapNotNull null
        val start = MT.parseHex(fields[0]) ?: return@mapNotNull null
        val end = MT.parseHex(fields[1]) ?: return@mapNotNull null
        GgRegion(start, end, ggRegion(fields[2], fields.getOrElse(3) { "" }))
    }.toList()

private fun List<GgRegion>.labelAt(addr: Long): String =
    firstOrNull { addr >= it.start && addr < it.end }?.label ?: "O"

private val arm64RowText = android.util.LruCache<Pair<Long, Int>, String>(512)

private fun ggDisasm(addr: Long, raw: Long): String {
    val key = addr to raw.toInt()
    arm64RowText.get(key)?.let { return it }
    val bytes = ByteArray(4) { (raw ushr (it * 8)).toByte() }
    val text = runCatching { NativeBridge.memDisasmBlock(addr, bytes) }.getOrDefault("")
        .lineSequence().firstOrNull()?.split('|', limit = 4)?.getOrNull(2).orEmpty()
    val display = if (text.isBlank()) "<未定义指令> 0x%08X".format(raw.toInt()) else text.uppercase()
    arm64RowText.put(key, display)
    return display
}

private fun undoSelected(m: OverlayManager, selected: Collection<Long>, refresh: () -> Unit) {
    if (selected.isEmpty()) { m.toast("请先勾选要撤回的地址"); return }
    val pid = OState.pid
    val target = OState.targetGeneration
    if (pid <= 0) { m.toast("请先选择进程"); return }
    val addresses = selected.toList()
    Thread {
        var restored = 0
        var failed = 0
        for (addr in addresses) Freezer.withWriteLock<Unit> {
            if (!UndoStack.contains(target, addr)) return@withWriteLock
            val ok = UndoStack.restore(target, addr) { address, bytes ->
                OState.pid == pid && OState.targetGeneration == target &&
                    runCatching { NativeBridge.memWrite(pid, address, bytes) }.getOrDefault(false)
            }
            if (!ok) {
                failed++
                return@withWriteLock
            }
            restored++
            val rows = synchronized(OState.saved) {
                if (OState.targetGeneration != target) emptyList()
                else OState.saved.filter { it.addr == addr }.onEach {
                    it.frozen = false
                    it.frozenBytes = null
                    it.textWriteType = null
                    it.textWriteSize = 0
                }
            }
            for (row in rows) {
                val width = MT.size(row.type)
                val length = if (width > 0) width else MT.encode(row.type, row.valueText)?.size ?: 0
                if (length <= 0 || OState.targetGeneration != target) continue
                val original = runCatching { NativeBridge.memRead(pid, addr, length) }.getOrNull()
                if (original == null || original.size != length) continue
                val value = when (row.type) {
                    MT.ASCII -> original.toString(Charsets.US_ASCII).substringBefore('\u0000')
                    MT.UTF8 -> original.toString(Charsets.UTF_8).substringBefore('\u0000')
                    MT.UTF16 -> original.toString(Charsets.UTF_16LE).substringBefore('\u0000')
                    else -> MT.fmt(row.type, rawValue(original))
                }
                synchronized(OState.saved) {
                    if (OState.targetGeneration == target && row in OState.saved) row.valueText = value
                }
            }
        }
        m.onUi {
            if (OState.targetGeneration != target) return@onUi
            val absent = addresses.size - restored - failed
            m.toast("已撤回 $restored 项" + (if (failed > 0) "，失败 $failed 项" else "") +
                (if (absent > 0) "，$absent 项无修改记录" else ""))
            refresh()
        }
    }.start()
}

/** 数值写入类型选择，带颜色区分和单选状态。 */
internal fun buildTypeChooser(m: OverlayManager, current: Int,
                              types: List<Int>, onPick: (Int) -> Unit): LinearLayout {
    val ctx = m.act
    return vcol(ctx).apply {
        for (type in types) {
            val row = hrow(ctx).apply {
                minimumHeight = dpc(ctx, 48)
                setPadding(dpc(ctx, 8), dpc(ctx, 6), dpc(ctx, 4), dpc(ctx, 6))
                addView(tv(ctx, MT.describe(type), 14f, ggTypeColor(ctx, type)),
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(android.widget.RadioButton(ctx).apply {
                    buttonTintList = ggCheckColors(ctx)
                    isChecked = type == current
                    isClickable = false
                    isFocusable = false
                    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                })
                setOnClickListener { onPick(type) }
            }
            addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }
}

private fun jumpFromEditor(m: OverlayManager, addr: Long, pid: Int, generation: Long): Pair<String, () -> Unit> =
    "转到" to {
        if (OState.pid != pid || OState.targetGeneration != generation) {
            m.toast("目标进程已变更")
        } else {
            MemoryPage.jumpTo(m, addr)
        }
    }

private class ValueEditor(m: OverlayManager, body: LinearLayout, type: Int?, initial: String,
                          batch: Boolean = false, onType: (() -> Unit)? = null,
                          beforeShortcuts: (() -> Unit)? = null) {
    private val ctx = m.act
    val input = ClipboardEditText(ctx).apply {
        isSingleLine = true
        imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI
        backgroundTintList = android.content.res.ColorStateList.valueOf(ggAccent(ctx))
        textSize = 15f
        setTextColor(overlayForeground(ctx))
        setHintTextColor(ggMuted(ctx))
        hint = if (batch) "1;2;3" else "输入值"
        setText(initial)
        setSelectAllOnFocus(true)
    }
    private val mode = tv(ctx, "", 12f, ggMuted(ctx))

    init {
        val row = hrow(ctx).apply {
            addView(tv(ctx, "值", 14f, overlayForeground(ctx)).apply { setPadding(0, 0, m.dp(8), 0) })
            addView(input, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            if (onType != null) {
                addView(key(MT.letter(type ?: MT.DWORD) + " ▾", "切换数据类型", onType),
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, m.dp(36)))
            }
        }
        body.addView(row)
        body.addView(mode, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = m.dp(6) })
        beforeShortcuts?.invoke()
        val keys = hrow(ctx)
        fun addKey(label: String, description: String, action: () -> Unit) {
            keys.addView(key(label, description, action), LinearLayout.LayoutParams(0, m.dp(36), 1f)
                .apply { if (keys.childCount > 0) marginStart = m.dp(4) })
        }
        addKey(":", "UTF-8 前缀") { insert(":") }
        addKey(";", "UTF-16LE 前缀或批量分隔符") { insert(";") }
        addKey("~A8", "汇编前缀") { insert("~A8 ") }
        addKey("←", "向左移动光标") { move(-1) }
        addKey("→", "向右移动光标") { move(1) }
        addKey("历史", "输入历史") { InputHistory.show(m, input, "value") }
        body.addView(keys, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = m.dp(4) })
        fun update(text: String) {
            val encoding = MT.textMode(text)
            val assembly = AsmKit.isAsm(text)
            mode.text = when {
                encoding != null -> {
                    val size = MT.encodeEditValue(type ?: MT.DWORD, text)?.size ?: 0
                    val scope = if (batch) " · 写入所有勾选地址" else ""
                    "${MT.name(encoding)} · $size 字节$scope"
                }
                assembly -> "ARM64 汇编"
                batch -> "批量数值 · 分号分隔 · 首字符 : 或 ; 切换文本模式"
                type != null && MT.size(type) > 0 ->
                    "${MT.name(type)} · ${MT.typeRange(type)}"
                type != null -> "文本 ${MT.name(type)}"
                else -> "首字符 : 切换 UTF-8，; 切换 UTF-16LE"
            }
            mode.setTextColor(when {
                encoding != null -> ggAccent(ctx)
                assembly -> ggAssembly(ctx)
                type != null -> ggTypeColor(ctx, type)
                else -> ggMuted(ctx)
            })
        }
        input.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) =
                update(s?.toString().orEmpty())
            override fun afterTextChanged(s: Editable?) = Unit
        })
        update(initial)
    }

    private fun key(label: String, description: String, action: () -> Unit) =
        tv(ctx, label, 12f, overlayForeground(ctx)).apply {
            gravity = Gravity.CENTER
            setPadding(dpc(ctx, 4), 0, dpc(ctx, 4), 0)
            contentDescription = description
            background = GradientDrawable().apply {
                setColor(ggControl(ctx))
                cornerRadius = dpc(ctx, 6).toFloat()
            }
            setOnClickListener { action() }
        }

    private fun insert(value: String) {
        input.requestFocus()
        val start = input.selectionStart.takeIf { it >= 0 } ?: input.length()
        val end = input.selectionEnd.takeIf { it >= 0 } ?: start
        val offset = minOf(start, end)
        input.text.replace(offset, maxOf(start, end), value)
        input.setSelection((offset + value.length).coerceAtMost(input.length()))
    }

    private fun move(delta: Int) {
        input.requestFocus()
        val position = input.selectionEnd.takeIf { it >= 0 } ?: input.length()
        input.setSelection((position + delta).coerceIn(0, input.length()))
    }
}

/**
 *
 * 旧的实现把所有动作塞进 dialog 的按钮行，按钮一多就被挤出屏幕
 * （用户实测：长按后「跳转到地址 / 下断点」直接看不见）。现在每一项是
 * 一行可点条目，纵向排列，永不裁切：
 *   跳转到指针（解引用，32 位截断时多一条）/ 跳转到此地址 / 下断点 /
 *   复制地址 / 复制值
 */
internal fun showRowMenu(m: OverlayManager, addr: Long, type: Int, raw: Long?,
                        disasm: String = "", extraActions: List<Pair<String, () -> Unit>> = emptyList(),
                        textValue: String? = null) {
    val ctx = m.act
    val body = vcol(ctx)
    val size = MT.size(type)
    val instruction = disasm.ifBlank { if (raw != null && size >= 4) ggDisasm(addr, raw) else "" }
    val details = android.text.SpannableStringBuilder()
    fun detail(label: String, value: CharSequence, color: Int = overlayForeground(ctx)) {
        if (details.isNotEmpty()) details.append('\n')
        details.append(label).append("  ")
        val start = details.length
        details.append(value)
        if (details.length > start) details.setSpan(android.text.style.ForegroundColorSpan(color),
            start, details.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
    val value = textValue ?: raw?.let { ggNumber(type, it) } ?: "不可读"
    detail(MT.name(type), valueWithOriginal(value, oldValue(addr, type, raw)), ggTypeColor(ctx, type))
    if (raw != null && size > 0) {
        detail("十六进制", ggBits(type, raw))
        detail("ASCII", bytesAsText(raw, size, utf16 = false))
        if (size >= 2) detail("UTF-16LE", bytesAsText(raw, size, utf16 = true))
        if (type == MT.DWORD) detail("FLOAT", ggNumber(MT.FLOAT, raw), ggTypeColor(ctx, MT.FLOAT))
    }
    if (instruction.isNotEmpty()) detail("ARM64", instruction.uppercase(), ggAssembly(ctx))
    body.addView(tv(ctx, details, 13f, ggMuted(ctx), true).apply {
        setPadding(dpc(ctx, 10), dpc(ctx, 8), dpc(ctx, 10), dpc(ctx, 12))
        setLineSpacing(dpc(ctx, 3).toFloat(), 1f)
        setTextIsSelectable(true)
    })

    fun item(label: String, onClick: () -> Unit) {
        val row = tv(ctx, label, 14f, overlayForeground(ctx))
        row.setPadding(dpc(ctx, 12), dpc(ctx, 10), dpc(ctx, 12), dpc(ctx, 10))
        row.background = GradientDrawable().apply {
            setColor(ggControl(ctx))
            cornerRadius = dpc(ctx, 6).toFloat()
        }
        row.isClickable = true
        row.setOnClickListener {
            m.dismissDialogs()
            onClick()
        }
        body.addView(row, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dpc(ctx, 4) })
    }

    // 解引用（GG 的「跳转到指针」）：只有长按菜单里提供
    val ptr = readPointerAt(addr)
    if (ptr != 0L) {
        item("跳转到指针 0x%X".format(ptr)) { MemoryPage.jumpTo(m, ptr) }
        val low32 = ptr and 0xFFFFFFFFL
        if (low32 != 0L && low32 != ptr) {
            item("跳转到指针 0x%X（32 位截断）".format(low32)) { MemoryPage.jumpTo(m, low32) }
        }
    } else {
        item("跳转到指针（空/读取失败）") { m.toast("该地址的指针为空，或读取失败") }
    }
    item("跳转到此地址") { MemoryPage.jumpTo(m, addr) }
    val refAddrs = Regex("0x([0-9a-f]{5,16})", RegexOption.IGNORE_CASE).findAll(disasm)
        .map { java.lang.Long.parseUnsignedLong(it.groupValues[1], 16) }
        .filter { it > 0x1000L }
        .distinct()
        .toList()
    for (a2 in refAddrs.take(2)) {
        item("转到地址 0x%X（指令引用）".format(a2)) { MemoryPage.jumpTo(m, a2) }
    }
    item("下断点") { bpDialog(m, addr) }
    item("偏移量计算器") { offsetCalcDialog(m, addr) }
    item("指针搜索") { pointerSearchDialog(m, addr) }
    item("搜索附近") { searchNearbyDialog(m, addr) }
    item("自定义勾选") { customSelectDialog(m, addr) }
    item("复制地址") {
        copyText(ctx, MT.addr(addr))
        m.toast("已复制地址")
    }
    item("复制值") {
        val live = if (size > 0) runCatching { NativeBridge.memRead(OState.pid, addr, size) }
            .getOrNull()?.takeIf { it.size == size }?.let(::rawValue) else null
        val value = textValue ?: (live ?: raw)?.let { MT.fmt(type, it) }
        if (value == null) m.toast("未读到数值") else {
            copyText(ctx, value)
            m.toast("已复制值")
        }
    }
    for ((label, action) in extraActions) item(label, action)
    m.dialog(MT.addr(addr), body, listOf(Triple("关闭", false) {}), themed = true)
}

/** 偏移量计算器：起始地址 + 若干 ±offset，可跳转/复制。 */
internal fun offsetCalcDialog(m: OverlayManager, addr: Long) {
    val ctx = m.act
    val body = vcol(ctx)
    body.addView(tv(ctx, "起始地址", 12f, ggMuted(ctx)))
    val baseEdit = edit(ctx, "起始地址 (hex)").apply { setText("%X".format(addr)) }
    body.addView(baseEdit, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    body.addView(tv(ctx, "偏移链（空格分隔，+/− 混用；0x 前缀按十六进制）",
        12f, ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 6), 0, 0) })
    val chainEdit = edit(ctx, "+10 -8 +0x20")
    body.addView(chainEdit, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    val resultTv = tv(ctx, "", 14f, ggAccent(ctx), true)
    body.addView(resultTv, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
        topMargin = dpc(ctx, 8)
    })
    fun calc(): Long? {
        val b = MT.parseHex(baseEdit.text.toString())
        if (b == null || b <= 0) { resultTv.text = "结果: 起始地址无效"; return null }
        var v = b
        val tokens = chainEdit.text.toString().trim()
            .split(Regex("\\s+")).filter { it.isNotEmpty() }
        for (t in tokens) {
            val neg = t.startsWith("-")
            val raw = t.removePrefix("+").removePrefix("-")
            val n = MT.parseHex(raw)
            if (n == null) { resultTv.text = "结果: 偏移 '$t' 无效"; return null }
            v += if (neg) -n else n
        }
        resultTv.text = "结果: 0x%X".format(v)
        return v
    }
    calc()
    m.dialog("偏移量计算器", body, listOf(
        Triple("计算", false) { calc() },
        Triple("复制", false) {
            val v = calc() ?: return@Triple
            copyText(ctx, "0x%X".format(v))
            m.toast("已复制结果")
        },
        Triple("跳转", true) {
            val v = calc() ?: return@Triple
            MemoryPage.jumpTo(m, v)
        }))
}

/** 指针搜索：搜"值等于某地址"的 8 字节指针（QWORD 精确搜索，结果在搜索页）。 */
internal fun pointerSearchDialog(m: OverlayManager, addr: Long) {
    val ctx = m.act
    if (OState.pid <= 0) { m.toast("请先选择进程"); return }
    val body = vcol(ctx)
    body.addView(tv(ctx, "搜索内容等于下面地址的 8 字节指针（QWORD）",
        12f, ggMuted(ctx)).apply { setPadding(0, 0, 0, dpc(ctx, 6)) })
    val target = edit(ctx, "指针目标地址 (hex)").apply { setText("%X".format(addr)) }
    body.addView(target, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    body.addView(tv(ctx, "结果会出现在「搜索」页（类型 QWORD），可继续用精确搜索过滤",
        11f, ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 6), 0, 0) })
    m.dialog("指针搜索", body, listOf(
        Triple("取消", false) {},
        Triple("搜索", true) {
            val t = MT.parseHex(target.text.toString())
            if (t == null || t <= 0) { m.toast("地址无效"); return@Triple }
            OState.searchType = MT.QWORD
            runCatching {
                NativeBridge.searchStart(OState.pid, MT.QWORD, "0x%X".format(t),
                    OState.areas.toIntArray())
            }
            m.switchTab("搜索")
            m.toast("指针搜索中…（结果在搜索页）")
        }))
}

/** 搜索附近：以该地址的当前值发起一次精确搜索。 */
internal fun searchNearbyDialog(m: OverlayManager, addr: Long) {
    val ctx = m.act
    if (OState.pid <= 0) { m.toast("请先选择进程"); return }
    val body = vcol(ctx)
    body.addView(tv(ctx, "以该地址的当前值发起精确搜索", 12f,
        ggMuted(ctx)).apply { setPadding(0, 0, 0, dpc(ctx, 6)) })
    body.addView(tv(ctx, "地址: 0x%X".format(addr), 13f,
        ggAccent(ctx), true))
    val spinner = darkSpinner(ctx, MT.all.map { "${MT.name(it)} [${MT.letter(it)}]" })
        .apply { setSelection(MT.all.indexOf(OState.searchType).coerceAtLeast(0)) }
    body.addView(spinner, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
    val valueTv = tv(ctx, "当前值: …", 13f, overlayForeground(ctx))
    body.addView(valueTv, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
        topMargin = dpc(ctx, 6)
    })
    fun type() = MT.all[spinner.selectedItemPosition]
    fun readValue(): String {
        val t = type()
        val n = MT.size(t)
        if (n <= 0) return ""
        val b = runCatching { NativeBridge.memRead(OState.pid, addr, n) }.getOrNull() ?: return ""
        var raw = 0L
        for (k in 0 until n)
            raw = raw or (((b.getOrNull(k)?.toLong()?.and(0xFF)) ?: 0L) shl (8 * k))
        return MT.fmt(t, raw)
    }
    valueTv.text = "当前值: " + readValue()
    m.dialog("搜索附近", body, listOf(
        Triple("取消", false) {},
        Triple("搜索", true) {
            val t = type()
            val v = readValue()
            if (v.isEmpty()) { m.toast("读取失败"); return@Triple }
            OState.searchType = t
            runCatching { NativeBridge.searchStart(OState.pid, t, v, OState.areas.toIntArray()) }
            m.switchTab("搜索")
            m.toast("搜索中…（$v）")
        }))
}

/** 自定义勾选：以长按地址为起始，勾选 N 行（替代原内存页范围框）。 */
internal fun customSelectDialog(m: OverlayManager, addr: Long) {
    val ctx = m.act
    if (OState.pid <= 0) { m.toast("请先选择进程"); return }
    val body = vcol(ctx)
    body.addView(tv(ctx, "以该地址为起始勾选内存行（正数向下，负数向上）",
        12f, ggMuted(ctx)).apply { setPadding(0, 0, 0, dpc(ctx, 6)) })
    body.addView(tv(ctx, "起始地址: 0x%X".format(addr), 13f,
        ggAccent(ctx), true))
    val nEdit = edit(ctx, "行数，如 8 / -8").apply { setText("8") }
    body.addView(nEdit, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
    m.dialog("自定义勾选", body, listOf(
        Triple("取消", false) {},
        Triple("应用", true) {
            val n = nEdit.text.toString().trim().toIntOrNull() ?: 0
            if (n == 0) { m.toast("行数无效"); return@Triple }
            MemoryPage.customSelect(m, addr, n)
        }))
}

/** 断点对话框：x/r/w/rw 选类型，长度固定 4 字节。 */
internal fun bpDialog(m: OverlayManager, addr: Long) {
    val ctx = m.act
    if (OState.pid <= 0) { m.toast("请先选择进程"); return }
    val body = vcol(ctx)
    var type = "x"
    val typeRow = hrow(ctx)
    val btns = mutableListOf<Pair<String, TextView>>()
    for (t in listOf("x", "r", "w", "rw")) {
        val b = btn(ctx, t) {
            type = t
            for ((tt, bb) in btns)
                bb.setBackgroundColor(if (tt == type) overlayColor(ctx, 0xFFC8E6C9.toInt(), 0xFF36544F.toInt())
                                      else overlayField(ctx))
        }
        btns.add(t to b)
        typeRow.addView(b, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dpc(ctx, 4)
        })
    }
    for ((tt, bb) in btns)
        bb.setBackgroundColor(if (tt == "x") overlayColor(ctx, 0xFFC8E6C9.toInt(), 0xFF36544F.toInt())
                              else overlayField(ctx))
    body.addView(typeRow)
    body.addView(tv(ctx, "长度固定 4 字节（按 GG 习惯）", 11f,
        ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 4), 0, 0) })
    m.dialog("对 %08X 下断点".format(addr), body, listOf(
        Triple("取消", false) {},
        Triple("下断", true) {
            Thread {
                runCatching { NativeBridge.bpStart(OState.pid) }
                Thread.sleep(300)
                runCatching { NativeBridge.bpSet(addr, type, 4) }
                m.onUi {
                    m.addBpChip(addr, type, 4)   // 类型/长度必须传，否则界面永远显示 x
                    m.toast("已下发断点，可用右上角悬浮按钮关闭")
                }
            }.start()
        }))
}

// ── 保存地址：先选内存格式 ──

/**
 * 保存地址前的「选择类型」。列出所有可显示的内存格式及其数值范围
 * （MT.all：D/F/Q/W/B/E），点击某项即以该格式保存。
 *
 * 返回 true 表示弹出了对话框，由回调负责后续保存。
 */
internal fun chooseMemType(m: OverlayManager, current: Int, addr: Long,
                           onPick: (Int) -> Unit) {
    val ctx = m.act
    val body = vcol(ctx)
    body.addView(tv(ctx, "保存地址 ${MT.addr(addr)}", 13f,
        ggMuted(ctx), true).apply { setPadding(0, 0, 0, dpc(ctx, 6)) })
    for (t in MT.all) {
        val row = vcol(ctx).apply {
            setPadding(dpc(ctx, 10), dpc(ctx, 8), dpc(ctx, 10), dpc(ctx, 8))
            isClickable = true
            background = GradientDrawable().apply {
                setColor(ggControl(ctx))
                cornerRadius = dpc(ctx, 6).toFloat()
            }
            setOnClickListener {
                m.dismissDialogs()
                onPick(t)
            }
        }
        // 第一行：类型字母 + 名称（占用剩余宽度，长名也不会挤压范围）。
        row.addView(tv(ctx, "${MT.letter(t)}    ${MT.name(t)}", 15f,
            ggTypeColor(ctx, t)))
        // 第二行：数值范围。单行显示、超宽就省略号——之前并排放在
        // 同一行里会把整行撑得极高（QWORD 那行占了"一大坨"）。
        row.addView(tv(ctx, MT.typeRange(t), 11f, ggMuted(ctx), true)
            .apply {
                isSingleLine = true
                ellipsize = android.text.TextUtils.TruncateAt.END
                setPadding(0, dpc(ctx, 2), 0, 0)
            })
        body.addView(row, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dpc(ctx, 4) })
    }
    body.addView(tv(ctx, "当前格式: ${MT.name(current)}", 11f,
        ggMuted(ctx)).apply { setPadding(dpc(ctx, 2), dpc(ctx, 2), 0, 0) })
    m.dialog("选择类型", body, listOf(Triple("取消", false) {}), themed = true)
}

/**
 * 以指定格式保存地址：读回当前内存值，按该格式显示。
 * 返回是否真的新增（地址已存在则跳过）。
 */
internal fun saveAddrAs(m: OverlayManager, addr: Long, type: Int): Boolean {
    val size = MT.size(type)
    if (size <= 0 || OState.pid <= 0) return false
    var inserted = false
    synchronized(OState.saved) {
        if (OState.saved.none { it.addr == addr }) {
            val bytes = runCatching {
                NativeBridge.memRead(OState.pid, addr, size)
            }.getOrNull()
            var raw = 0L
            if (bytes != null) {
                for (k in 0 until minOf(size, bytes.size))
                    raw = raw or ((bytes[k].toLong() and 0xFF) shl (8 * k))
            }
            OState.saved.add(SavedRow(addr, type, MT.addr(addr),
                MT.fmt(type, raw), false))
            inserted = true
        }
    }
    return inserted
}

// ── 选项页 ──

class OptionsPage(private val m: OverlayManager) : OverlayPage {
    private val ctx get() = m.act
    private var injectAutorunEdit: EditText? = null
    private var injectSkipAutorun: CheckBox? = null
    private var injectRestart: CheckBox? = null
    private var injectWait: EditText? = null
    private var injectActivity: EditText? = null
    private var injectAdvancedFlags: Map<String, CheckBox> = emptyMap()

    private fun injectPrefs() = m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
    private fun injectAutorunPath(): String =
        injectPrefs().getString("inject_autorun_path", "") ?: ""
    private fun setInjectAutorunPath(p: String) {
        runCatching { injectPrefs().edit().putString("inject_autorun_path", p).apply() }
    }


    private lateinit var procValue: TextView
    private lateinit var areaValue: TextView
    private lateinit var soValue: TextView
    private var lastSoText = ""
    private var lastSoColor = 0
    private val iconCache = HashMap<String, android.graphics.drawable.Drawable?>()

    private val packageNamePattern = Regex("""(?:[A-Za-z][A-Za-z0-9_]*\.)+[A-Za-z][A-Za-z0-9_]*""")

    override fun build(): View {
        val ctx = m.act
        runCatching {
            val saved = ctx.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                .getString("areas", null)
            if (saved != null) {
                val list = saved.split(",").mapNotNull { it.toIntOrNull() }
                if (list.isNotEmpty()) {
                    OState.areas.clear()
                    OState.areas.addAll(list)
                }
            }
        }
        val col = vcol(ctx)

        col.addView(section(ctx, "进程"))

        procValue = TextView(ctx).apply {
            text = if (OState.pid > 0) "[${OState.pid}] ${OState.pname}" else "未选择"
            setTextColor(ggMuted(ctx))
        }
        col.addView(optionRow(ctx, "选择进程", procValue) { processDialog() })
        col.addView(optionRow(ctx, "注入", TextView(ctx).apply {
            text = "按 PID / 包名"
            setTextColor(ggMuted(ctx))
        }) { injectDialog() })
        // 独立入口：不经过「选择进程」也能直接对任意 PID 注入
        // （native ELF 等非应用进程没有可解析的包名，只能按 PID）。
        col.addView(optionRow(ctx, "按 PID 注入", TextView(ctx).apply {
            text = "直接指定 pid"
            setTextColor(ggMuted(ctx))
        }) { injectPidDialog() })
        col.addView(optionRow(ctx, "杀死游戏进程", TextView(ctx).apply {
            text = "kill -9"
            setTextColor(ggMuted(ctx))
        }) {
            if (OState.pid <= 0) { m.toast("请先选择进程"); return@optionRow }
            m.dialog("杀死 [${OState.pid}] ${OState.pname}",
                vcol(ctx), listOf(
                    Triple("取消", false) {}, Triple("杀死", true) {
                        val pid = OState.pid
                        Thread {
                            val result = DebugActions.kill("pid", pid.toString())
                            m.onUi { m.toast(result.second) }
                        }.start()
                    }))
        })

        col.addView(section(ctx, "搜索范围"))
        col.addView(TextView(ctx).apply {
            textSize = 12f
            setTextColor(ggMuted(ctx))
            text = "内存范围只影响搜索结果的类型过滤；即使全不选，" +
                "内存页依然可以浏览全部地址（只是无法搜索）。"
            setPadding(0, 0, 0, dpc(ctx, 6))
        })
        areaValue = TextView(ctx).apply {
            text = areaText()
            setTextColor(ggMuted(ctx))
        }
        col.addView(optionRow(ctx, "选择内存范围", areaValue) { areasDialog() })

        col.addView(section(ctx, "悬浮窗"))
        col.addView(seekRow(ctx, "悬浮窗大小", m.bubbleDp, 40, 90) { v, label ->
            m.setBubbleSize(v); label.text = "${v}dp"
        })
        col.addView(seekRow(ctx, "悬浮窗透明度", m.panelAlpha, 50, 100) { v, label ->
            m.applyPanelAlpha(v); label.text = "$v%"
        })
        val kbRow = hrow(ctx).apply { setPadding(0, dpc(ctx, 10), 0, dpc(ctx, 10)) }
        kbRow.addView(TextView(ctx).apply {
            text = "启用自带键盘"
            textSize = 16f
            setTextColor(overlayForeground(ctx))
            layoutParams = LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        kbRow.addView(Switch(ctx).apply {
            thumbTintList = ggCheckColors(ctx)
            trackTintList = android.content.res.ColorStateList.valueOf(overlayFieldBorder(ctx))
            isChecked = m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                .getBoolean("builtin_kb", false)
            setOnCheckedChangeListener { _, c ->
                m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                    .edit().putBoolean("builtin_kb", c).apply()
                m.toast(if (c) "自带键盘后续接入，当前用系统输入法"
                    else "使用系统输入法")
            }
        })
        col.addView(kbRow)

        val copyRow = hrow(ctx).apply { setPadding(0, dpc(ctx, 4), 0, dpc(ctx, 10)) }
        copyRow.addView(TextView(ctx).apply {
            text = "兼容复制（会短暂切到应用）"
            textSize = 16f
            setTextColor(overlayForeground(ctx))
            layoutParams = LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        copyRow.addView(Switch(ctx).apply {
            thumbTintList = ggCheckColors(ctx)
            trackTintList = android.content.res.ColorStateList.valueOf(overlayFieldBorder(ctx))
            isChecked = m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                .getBoolean("copy_compat", false)
            setOnCheckedChangeListener { _, c ->
                m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                    .edit().putBoolean("copy_compat", c).apply()
                m.toast(if (c) "已开启兼容复制" else "已关闭兼容复制")
            }
        })
        col.addView(copyRow)

        // 反汇编宽松解码：遇到非法指令时按 4 字节槽继续往后解（而不是整体停住）。
        val disasmRow = hrow(ctx).apply { setPadding(0, dpc(ctx, 4), 0, dpc(ctx, 10)) }
        disasmRow.addView(TextView(ctx).apply {
            text = "反汇编宽松解码（非法指令不中断）"
            textSize = 16f
            setTextColor(overlayForeground(ctx))
            layoutParams = LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        disasmRow.addView(Switch(ctx).apply {
            thumbTintList = ggCheckColors(ctx)
            trackTintList = android.content.res.ColorStateList.valueOf(overlayFieldBorder(ctx))
            isChecked = m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                .getBoolean("disasm_lenient", false)
            setOnCheckedChangeListener { _, c ->
                m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                    .edit().putBoolean("disasm_lenient", c).apply()
                runCatching { NativeBridge.setDisasmLenient(c) }
                m.toast(if (c) "已开启：非法指令按槽继续解码" else "已关闭：遇非法指令停止")
            }
        })
        col.addView(disasmRow)

        col.addView(section(ctx, "SO 通道"))

        col.addView(tv(ctx, "注入操作与 MCP 一致：成功后尝试连接 agent，再按本次设置执行自动脚本。需要时可在 SO 通道中手动断开。", 12f, ggMuted(ctx)))

        // 状态行：仅显示是否连接（绿=已连接 / 红=未连接），
        // 点击打开 SO 通道操作面板（连接 / 断开）。
        soValue = TextView(ctx).apply {
            text = "未连接"
            setTextColor(ggError(ctx))
            setTypeface(null, Typeface.BOLD)
        }
        col.addView(optionRow(ctx, "连接 agent (脚本/hook)", soValue) {
            soDialog()
        })

        // ── 电脑连接（adb 调试桥 / MCP）────────────────────────────────────
        // 两个 checkbox 对应用户的两个需求：
        //   ① adb 脚本模式：电脑在 cmd 里编辑并执行 Lua，不需要开悬浮窗；
        //   ② MCP 工具通道：电脑的 MCP 服务可以调用手机工具。
        // 二者**共用同一个 loopback 端口**（28471），电脑通过
        // `adb forward tcp:28471 tcp:28471` 连进来；不是给局域网用的。
        col.addView(section(ctx, "电脑连接（USB 调试）"))

        val adbStatus = TextView(ctx).apply {
            text = if (AdbBridge.isRunning()) "监听中 127.0.0.1:${AdbBridge.PORT}"
                   else "未监听"
            textSize = 12f
            setTextColor(if (AdbBridge.isRunning()) ggAccent(ctx)
                          else ggMuted(ctx))
        }
        val adbCb = labelCheckBox(
            ctx, "adb 脚本模式（电脑 cmd 编辑执行 Lua，无需悬浮窗）",
             AdbBridge.isEnabled(m.act), overlayForeground(ctx)
        ) { on ->
            AdbBridge.setEnabled(m.act, on)
            val msg = AdbBridge.applyPref(m.act)
            adbStatus.text = if (AdbBridge.isRunning())
                "监听中 127.0.0.1:${AdbBridge.PORT}" else "未监听（$msg）"
            adbStatus.setTextColor(if (AdbBridge.isRunning()) ggAccent(ctx)
                                   else ggError(ctx))
            m.toast(if (on) "已开启：$msg" else "已关闭 adb 脚本模式")
        }
        col.addView(adbCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })
        col.addView(adbStatus, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        // 电脑端要执行的命令：复制即用
        col.addView(optionRow(ctx, "复制电脑端命令", TextView(ctx).apply {
            text = "adb forward ›"
            setTextColor(overlayLink(ctx))
        }) {
            copyText(ctx, "adb forward tcp:${AdbBridge.PORT} tcp:${AdbBridge.PORT}")
            m.toast("已复制 adb forward 命令")
        })

        // 电脑端 IDE 启动命令（留空 = 电脑端自动探测 code / notepad++ 等）
        val ideValue = TextView(ctx).apply {
            val c = AdbBridge.ideCmd(m.act)
            text = if (c.isEmpty()) "自动探测" else c.take(18)
            setTextColor(ggMuted(ctx))
        }
        col.addView(optionRow(ctx, "电脑端 IDE 命令", ideValue) {
            val box = edit(ctx, "例如 code -n \"{file}\"（{file} 会被替换成脚本路径）").apply {
                setText(AdbBridge.ideCmd(m.act))
            }
            val b = vcol(ctx)
            b.addView(tv(ctx, "留空则在电脑端自动探测（code / notepad++ / subl / notepad）；" +
                "都找不到时直接在 cmd 里逐行编辑。{file} 是占位符。", 12f,
                ggMuted(ctx)).apply { setPadding(0, 0, 0, dpc(ctx, 8)) })
            b.addView(box, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
            m.dialog("电脑端 IDE 命令", b, listOf(
                Triple("取消", false) {},
                Triple("保存", true) {
                    AdbBridge.setIdeCmd(m.act, box.text.toString().trim())
                    val c = AdbBridge.ideCmd(m.act)
                    ideValue.text = if (c.isEmpty()) "自动探测" else c.take(18)
                    m.toast("已保存")
                }
            ))
        })

        // ② MCP 工具通道
        val mcpStatus = TextView(ctx).apply {
            text = if (AdbBridge.isMcpEnabled(m.act))
                "已开启（手机本地 MCP：http://127.0.0.1:${McpHttpServer.PORT}/mcp）" else "已关闭"
            textSize = 12f
            setTextColor(if (AdbBridge.isMcpEnabled(m.act)) ggAccent(ctx)
                          else ggMuted(ctx))
        }
        val mcpCb = labelCheckBox(
            ctx, "MCP 工具通道（电脑 AI/编辑器调用手机工具）",
             AdbBridge.isMcpEnabled(m.act), overlayForeground(ctx)
        ) { on ->
            AdbBridge.setMcpEnabled(m.act, on)
            AdbBridge.applyPref(m.act)
            // 手机本地 MCP（HTTP）：给手机上的 AI App 用 URL 导入
            val lr = McpHttpServer.applyPref(m.act)
            mcpStatus.text = if (on)
                "已开启（手机本地 MCP：http://127.0.0.1:${McpHttpServer.PORT}/mcp）" else "已关闭"
            mcpStatus.setTextColor(if (on) ggAccent(ctx) else ggMuted(ctx))
            m.toast(if (on) "已开启 MCP：$lr" else "已关闭 MCP 工具通道")
        }
        col.addView(mcpCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        col.addView(mcpStatus, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        col.addView(tv(ctx, "电脑桥端口 ${AdbBridge.PORT}，手机 MCP 端口 ${McpHttpServer.PORT}。" +
            "MCP 与各功能页面复用同一套操作；Java、IL2CPP 和自动脚本管理见脚本页。", 11f, ggMuted(ctx)).apply {
            setPadding(0, dpc(ctx, 4), 0, 0)
        })

        // 手机本地 MCP 的导入 JSON：给手机上支持「导入 MCP 服务器 JSON」的 App 直接用。
        // 手机 App 连不了电脑上的 stdio 服务，所以需要这个跑在手机里的 HTTP MCP。
        col.addView(optionRow(ctx, "复制手机 MCP 导入 JSON", TextView(ctx).apply {
            text = "http ›"
            setTextColor(overlayLink(ctx))
        }) {
            copyText(ctx,
                "{\"mcpServers\":{\"atrace\":{\"type\":\"http\",\"url\":\"http://127.0.0.1:" +
                McpHttpServer.PORT + "/mcp\"}}}")
            m.toast("已复制（type=http）；若客户端只认 SSE，用 /sse 那条")
        })

        col.addView(optionRow(ctx, "退出悬浮窗", TextView(ctx).apply {
            text = "›"
            setTextColor(ggMuted(ctx))
        }) { m.exit() })

        col.addView(divider(ctx), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)).apply {
            topMargin = dpc(ctx, 12)
        })

        return ScrollView(ctx).apply {
            addView(col, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }

    private fun areaText(): String {
        val n = OState.areas.size
        return if (OState.areas.contains(Areas.ALL)) "所有内存" else "$n 项"
    }

    private fun section(ctx: Context, title: String): View =
        TextView(ctx).apply {
            text = title
            textSize = 13f
            setTextColor(ggAccent(ctx))
            setTypeface(null, Typeface.BOLD)
            setPadding(0, dpc(ctx, 14), 0, dpc(ctx, 4))
        }

    private fun optionRow(ctx: Context, label: String, value: View,
                          onClick: () -> Unit): View {
        val row = hrow(ctx).apply {
            setPadding(0, dpc(ctx, 12), 0, dpc(ctx, 12))
            isClickable = true
            isFocusable = true
            background = GradientDrawable().apply {
                setColor(overlayColor(ctx, 0x05000000, 0xFF292C2E.toInt()))
                cornerRadius = dpc(ctx, 8).toFloat()
            }
            setOnClickListener { onClick() }
        }
        row.addView(TextView(ctx).apply {
            text = label
            textSize = 16f
            setTextColor(overlayForeground(ctx))
            layoutParams = LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        value.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT)
        row.addView(value)
        row.addView(TextView(ctx).apply {
            text = "  "
            setTextColor(ggMuted(ctx))
        })
        return row
    }

    private fun seekRow(ctx: Context, label: String, init: Int, lo: Int,
                        hi: Int, onChange: (Int, TextView) -> Unit): View {
        val col = vcol(ctx).apply { setPadding(0, dpc(ctx, 10), 0, dpc(ctx, 4)) }
        val head = hrow(ctx)
        head.addView(TextView(ctx).apply {
            text = label
            textSize = 16f
            setTextColor(overlayForeground(ctx))
            layoutParams = LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        val valLabel = TextView(ctx).apply {
            text = "$init"
            setTextColor(overlayForeground(ctx))
        }
        head.addView(valLabel)
        col.addView(head)
        col.addView(SeekBar(ctx).apply {
            thumbTintList = android.content.res.ColorStateList.valueOf(ggAccent(ctx))
            progressTintList = thumbTintList
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(overlayFieldBorder(ctx))
            setMax(hi - lo)
            progress = init - lo
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(sb: SeekBar?, p: Int, b: Boolean) {
                    if (b) onChange(p + lo, valLabel)
                }
                override fun onStartTrackingTouch(sb: SeekBar?) {}
                override fun onStopTrackingTouch(sb: SeekBar?) {}
            })
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        return col
    }

    // ── 选择进程对话框 ──
    /** 供 OverlayManager 在外部（注入成功自动选择进程）刷新进程行。 */
    fun setProcLabel(label: String) {
        if (::procValue.isInitialized) procValue.text = label
    }

    /** 供 OverlayManager 在未选进程时自动弹出。 */
    fun openProcessDialog() {
        processDialog()
    }

    private fun processDialog() {
        val body = vcol(ctx)
        val prefs = ctx.getSharedPreferences("overlay", Context.MODE_PRIVATE)
        val search = edit(ctx, "搜索 PID / 包名 / 应用名")
        val controls = hrow(ctx)
        controls.addView(search, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        body.addView(controls)
        val status = tv(ctx, "正在扫描进程…", 12f, ggMuted(ctx))
        body.addView(status)
        val listHost = vcol(ctx)
        val scroll = ScrollView(ctx).apply { addView(listHost) }
        body.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        val filterKeys = listOf("hide_system_processes", "hide_no_package", "hide_app_subprocesses")
        val filterLabels = listOf("过滤系统进程", "过滤无包名进程", "过滤应用子进程")
        var filters = filterKeys.map { prefs.getBoolean(it, false) }
        data class ProcessRow(val pid: Int, val command: String, val label: String,
                              val app: android.content.pm.ApplicationInfo?, val isSystem: Boolean)
        var processes = emptyList<ProcessRow>()
        var scanning = true
        fun render() {
            if (scanning) return
            val query = search.text.toString().trim()
            val visible = processes.filter { process ->
                (!filters[0] || !process.isSystem) &&
                    (!filters[1] || process.app != null) &&
                    (!filters[2] || process.app == null || ':' !in process.command) &&
                    (process.pid.toString().contains(query) || process.label.contains(query, true) ||
                        process.command.contains(query, true))
            }
            listHost.removeAllViews()
            scroll.scrollTo(0, 0)
            status.text = when {
                processes.isEmpty() -> "未读取到进程，请检查 Root 授权"
                visible.isEmpty() -> "没有匹配的进程"
                visible.size > 400 -> "匹配 ${visible.size} 项 · 显示前 400 项"
                else -> "${visible.size} / ${processes.size} 个进程"
            }
            for (process in visible.take(400)) {
                val row = hrow(ctx).apply {
                    setPadding(0, dpc(ctx, 6), 0, dpc(ctx, 6))
                    setOnClickListener {
                        OState.pid = process.pid
                        OState.pname = process.label
                        OState.pkg = process.app?.packageName ?: process.command
                        setProcLabel("[${process.pid}] ${process.label}")
                        m.updateTargetTitle()
                        m.dismissDialogs()
                    }
                }
                val icon = process.app?.let { app ->
                    iconCache.getOrPut(app.packageName) {
                        runCatching { ctx.packageManager.getApplicationIcon(app) }.getOrNull()
                    }
                }
                row.addView(ImageView(ctx).apply {
                    setImageDrawable(icon ?: ctx.getDrawable(android.R.drawable.sym_def_app_icon))
                }, LinearLayout.LayoutParams(dpc(ctx, 34), dpc(ctx, 34)).apply { marginEnd = dpc(ctx, 10) })
                row.addView(vcol(ctx).apply {
                    addView(tv(ctx, process.label, 14f).apply {
                        isSingleLine = true
                        ellipsize = android.text.TextUtils.TruncateAt.END
                    })
                    addView(tv(ctx, "PID ${process.pid} | ${process.command}", 11f, ggMuted(ctx), true).apply {
                        isSingleLine = true
                        ellipsize = android.text.TextUtils.TruncateAt.END
                    })
                }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                listHost.addView(row)
                listHost.addView(divider(ctx), LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)))
            }
        }

        lateinit var filterButton: android.widget.ImageButton
        fun updateFilterIcon() {
            val active = filters.count { it }
            filterButton.setColorFilter(if (active > 0) ggAccent(ctx) else overlayForeground(ctx))
            filterButton.contentDescription = if (active > 0) "进程筛选，已启用 $active 项" else "进程筛选"
        }
        filterButton = actionIcon(m, R.drawable.ic_process_filter, "进程筛选") {
            val filterBody = vcol(ctx)
            val boxes = filterLabels.mapIndexed { index, label ->
                labelCheckBox(ctx, label, filters[index]) {}.also { filterBody.addView(it) }
            }
            m.dialog("进程筛选", filterBody, listOf(
                Triple("取消", false) {},
                Triple("应用", true) {
                    filters = boxes.map { it.isChecked }
                    prefs.edit().apply { filterKeys.zip(filters).forEach { (key, enabled) -> putBoolean(key, enabled) } }.apply()
                    updateFilterIcon()
                    render()
                }), stackOnTop = true, themed = true)
        }
        controls.addView(filterButton, LinearLayout.LayoutParams(dpc(ctx, 44), dpc(ctx, 44)))
        updateFilterIcon()
        val scanButton = actionIcon(m, android.R.drawable.ic_menu_rotate, "重新扫描进程") {}
        controls.addView(scanButton, LinearLayout.LayoutParams(dpc(ctx, 44), dpc(ctx, 44)))
        fun scan() {
            scanning = true
            scanButton.isEnabled = false
            status.text = "正在扫描进程…"
            Thread {
                val pm = ctx.packageManager
                // 批量枚举有时只返回部分应用，漏项继续按包名单独查询。
                @Suppress("DEPRECATION")
                val apps = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
                    .associateBy { it.packageName }
                val fallbackApps = HashMap<String, android.content.pm.ApplicationInfo?>()
                fun resolveApp(packageName: String): android.content.pm.ApplicationInfo? {
                    apps[packageName]?.let { return it }
                    if (packageName != "android" && !packageNamePattern.matches(packageName)) return null
                    if (!fallbackApps.containsKey(packageName)) {
                        @Suppress("DEPRECATION")
                        val info = runCatching { pm.getApplicationInfo(packageName, 0) }.getOrNull()
                        fallbackApps[packageName] = info
                    }
                    return fallbackApps[packageName]
                }
                val raw = runCatching { NativeBridge.scanProcesses() }.getOrDefault("")
                val result = raw.lineSequence().mapNotNull { line ->
                    val fields = line.split('|', limit = 3)
                    if (fields.size != 3) return@mapNotNull null
                    val pid = fields[0].toIntOrNull()?.takeIf { it > 0 } ?: return@mapNotNull null
                    val command = fields[2].substringBefore('\u0000').trim()
                    if (command.isEmpty()) return@mapNotNull null
                    val packageName = command.substringBefore(':')
                    val app = resolveApp(packageName)
                    val uid = fields[1].toIntOrNull()
                    val systemFlags = android.content.pm.ApplicationInfo.FLAG_SYSTEM or
                        android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                    val isSystem = (uid != null && uid % 100000 in 0..9999) ||
                        ((app?.flags ?: 0) and systemFlags) != 0
                    val label = app?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() }
                        ?: command.substringAfterLast('/').ifEmpty { command }
                    ProcessRow(pid, command, label, app, isSystem)
                }.toList()
                m.onUi {
                    if (!body.isAttachedToWindow) return@onUi
                    scanning = false
                    scanButton.isEnabled = true
                    iconCache.clear()
                    processes = result
                    render()
                }
            }.start()
        }
        scanButton.setOnClickListener { scan() }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = render()
            override fun afterTextChanged(s: Editable?) = Unit
        })
        m.dialog("选择进程", body, listOf(Triple("关闭", true) {}), fillBody = true)
        scan()
    }

    // ── 选择内存区域对话框 ──
    private fun areasDialog() {
        val ctx = m.act
        val body = vcol(ctx)
        val boxes = mutableListOf<Pair<Int, CheckBox>>()
        for ((id, name) in Areas.list) {
            val cb = CheckBox(ctx).apply {
                text = name
                textSize = 14f
                minimumHeight = dpc(ctx, 44)
                buttonTintList = ggCheckColors(ctx)
                setTextColor(ggRegionColor(ctx, name.substringAfterLast('[').substringBefore(']')))
                isChecked = OState.areas.contains(id)
                setOnCheckedChangeListener { _, c ->
                    if (c && id == Areas.ALL)
                        boxes.forEach { it.second.isChecked = it.first == Areas.ALL }
                    else if (c) boxes.firstOrNull { it.first == Areas.ALL }
                        ?.second?.isChecked = false
                }
            }
            boxes.add(id to cb)
            body.addView(cb)
        }
        m.dialog("选择内存区域", body, listOf(
            Triple("否", false) {},
            Triple("保存", true) {
                OState.areas.clear()
                for ((id, cb) in boxes) if (cb.isChecked) OState.areas.add(id)
                if (OState.areas.isEmpty()) OState.areas.add(Areas.ALL)
                areaValue.text = areaText()
                m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)
                    .edit().putString("areas", OState.areas.joinToString(",")).apply()
            }), themed = true)
    }

    // ── 注入对话框 ──
    private fun injectDialog() {
        val ctx = m.act
        val body = vcol(ctx)
        body.addView(TextView(ctx).apply {
            text = "目标: [${OState.pid}] ${OState.pname}"
            textSize = 13f
            setTextColor(ggMuted(ctx))
        })
        val pkg = edit(ctx, "包名 (com.xxx.yyy)")
        body.addView(pkg, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
        // 包名未运行时先拉起应用，等进程起来再注入。
        val autoStart = CheckBox(ctx).apply {
            buttonTintList = ggCheckColors(ctx)
            text = "进程未运行时自动拉起后再注入"
            textSize = 13f
            setTextColor(overlayForeground(ctx))
            isChecked = true
        }
        body.addView(autoStart, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })
        val resultTv = TextView(ctx).apply {
            textSize = 12f
            setTextColor(overlayForeground(ctx))
        }
        body.addView(resultTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        // 两条注入路径并排放在最底部：包名输入框聚焦弹出键盘后，
        // 对话框会被 ScrollView 滚动，横排能保证两个按钮都还在可视区内
        // （之前纵向堆叠时「当前进程注入」会被滚出屏幕，看起来像没了）。
        val zeroCb = labelCheckBox(
            ctx, "零 ptrace 注入（data-only，反作弊看不到 TracerPid）",
            SocketUtil.isZeroPtrace(m.act)) { SocketUtil.setZeroPtrace(m.act, it) }
        body.addView(zeroCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        //（memfd 注入 + 隐藏 maps + dlclose 隐藏），解决"agent 落 /data/local/tmp 被扫图发现"。
        val stealthCb = labelCheckBox(
            ctx, "stealth 注入（memfd + 隐藏 maps + dlclose，反扫图）",
            SocketUtil.isStealthInject(m.act)) { SocketUtil.setStealthInject(m.act, it) }
        body.addView(stealthCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        body.addView(tv(ctx, "注入后脚本路径（留空使用脚本页保存的自动脚本）：", 12f,
            ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 8), 0, 0) })
        val autorunEdit = edit(ctx, "/sdcard/autorun.lua")
        autorunEdit.setText(injectAutorunPath())
        injectAutorunEdit = autorunEdit
        body.addView(autorunEdit, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })

        addInjectionSettings(body, packageMode = true)
        addSuDiagRow(body)

        val btns = hrow(ctx)
        btns.addView(btn(ctx, "当前进程注入") {
            if (OState.pid <= 0) { m.toast("请先选择进程"); return@btn }
            runInjectPid(resultTv, OState.pid)
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dpc(ctx, 6) })
        btns.addView(btn(ctx, "按包名注入") {
            val name = pkg.text.toString().trim()
            if (name.isEmpty()) { m.toast("请输入包名"); return@btn }
            runInjectPkg(resultTv, name, autoStart.isChecked)
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        body.addView(btns, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dpc(ctx, 10)
        })
        m.dialog("注入 agent", body, listOf(Triple("关闭", true) {}))
    }

    /**
     *
     * 为什么放在注入对话框里：ptrace 与零 ptrace 两条注入路径的**第一步都是 `su`**。
     * 一旦 su 在 App 进程里提不了权（KernelSU 未把 su 暴露到该命名空间、
     * 或授权状态异常），注入只会失败，而原来的报错是"无法启动 su"这种
     * 无法定位的文案。这里一键把实测结论打出来：
     *   - 每个候选路径「文件在不在 / 可不可执行」
     *   - 当前进程真实的 PATH
     *   - 最关键的一项：`su -c id` 到底有没有拿到 uid=0
     */
    private fun addSuDiagRow(parent: LinearLayout) {
        val ctx = m.act
        val row = hrow(ctx)
        row.addView(btn(ctx, "su 自检") {
            m.toast("检测中…")
            Thread {
                val r = runCatching { NativeBridge.suDiag() }
                    .getOrDefault("su 自检失败（native 调用异常）")
                m.onUi {
                    val body = vcol(ctx)
                    val tv = TextView(ctx).apply {
                        text = r
                        textSize = 12f
                        setTextColor(
                            if (r.contains("[OK]")) ggAccent(ctx)
                            else ggError(ctx))
                        // 诊断文本按原样显示，方便直接复制给排障方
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
                    m.dialog("su 自检（注入前置条件）", body,
                        listOf(Triple("关闭", true) {}))
                }
            }.start()
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val hint = tv(ctx, "两条注入路径的第一步都是 su；失败先点这里", 11f,
            ggMuted(ctx))
        row.addView(hint, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 2f).apply { marginStart = dpc(ctx, 8) })
        parent.addView(row, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
    }

    /**
     * 按 PID 注入：直接对指定 pid 注入，不需要先「选择进程」。
     * 目标可以是 native ELF 等没有包名的进程（注入器会为 PID 直注入
     * 把 agent 复制到公共可读目录供目标 dlopen）。
     */
    private fun injectPidDialog() {
        val ctx = m.act
        val body = vcol(ctx)
        if (OState.pid > 0) {
            body.addView(tv(ctx, "当前已选进程: [${OState.pid}] ${OState.pname}",
                12f, ggMuted(ctx)).apply { setPadding(0, 0, 0, dpc(ctx, 6)) })
        }
        val pidInput = edit(ctx, "PID（十进制）")
        body.addView(pidInput, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        val resultTv = TextView(ctx).apply {
            textSize = 12f
            setTextColor(overlayForeground(ctx))
        }
        body.addView(resultTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        val zeroCb = labelCheckBox(
            ctx, "零 ptrace 注入（data-only，反作弊看不到 TracerPid）",
            SocketUtil.isZeroPtrace(m.act)) { SocketUtil.setZeroPtrace(m.act, it) }
        body.addView(zeroCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        //（memfd 注入 + 隐藏 maps + dlclose 隐藏），解决"agent 落 /data/local/tmp 被扫图发现"。
        val stealthCb = labelCheckBox(
            ctx, "stealth 注入（memfd + 隐藏 maps + dlclose，反扫图）",
            SocketUtil.isStealthInject(m.act)) { SocketUtil.setStealthInject(m.act, it) }
        body.addView(stealthCb, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        body.addView(tv(ctx, "注入后脚本路径（留空使用脚本页保存的自动脚本）：", 12f,
            ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 8), 0, 0) })
        val autorunEdit = edit(ctx, "/sdcard/autorun.lua")
        autorunEdit.setText(injectAutorunPath())
        injectAutorunEdit = autorunEdit
        body.addView(autorunEdit, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 4) })

        addInjectionSettings(body, packageMode = false)
        addSuDiagRow(body)

        val btns = hrow(ctx)
        btns.addView(btn(ctx, "注入当前进程") {
            if (OState.pid <= 0) { m.toast("尚未选择进程"); return@btn }
            pidInput.setText(OState.pid.toString())
            runInjectPid(resultTv, OState.pid)
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dpc(ctx, 6) })
        btns.addView(btn(ctx, "按 PID 注入") {
            val pid = pidInput.text.toString().trim().toIntOrNull()
            if (pid == null || pid <= 0) { m.toast("PID 无效"); return@btn }
            if (!runCatching { NativeBridge.procAlive(pid) }.getOrDefault(false)) {
                m.toast("进程 $pid 不存在")
                return@btn
            }
            runInjectPid(resultTv, pid)
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        body.addView(btns, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 10) })
        m.dialog("按 PID 注入", body, listOf(Triple("关闭", true) {}))
    }

    /** Dedicated injection controls; execution is shared with MCP, not reimplemented here. */
    private fun addInjectionSettings(body: LinearLayout, packageMode: Boolean) {
        injectSkipAutorun = labelCheckBox(ctx, "本次跳过注入后脚本（不修改已保存脚本）", false) {}.also { body.addView(it) }
        injectRestart = if (packageMode) labelCheckBox(ctx,
            "先强停并重新拉起（会丢失目标当前状态）", false) {}.also { body.addView(it) } else null
        injectWait = if (packageMode) edit(ctx, "等待进程毫秒数，默认 8000").apply { setText("8000") }.also { body.addView(it) } else null
        injectActivity = if (packageMode) edit(ctx, "启动组件（可选，包名/.Activity）").also { body.addView(it) } else null
        body.addView(tv(ctx, "高级注入选项（零 ptrace 路径不使用这些开关）：", 12f, ggMuted(ctx)))
        val flags = linkedMapOf<String, CheckBox>()
        for ((flag, label) in listOf("-m" to "memfd 加载", "-H" to "隐藏 maps", "-S" to "隐藏 solist",
            "-C" to "dlclose 隐藏", "-D" to "深度混淆", "-n" to "不复制 agent 文件")) {
            flags[flag] = labelCheckBox(ctx, label, false) {}.also { body.addView(it) }
        }
        injectAdvancedFlags = flags
    }

    private fun injectionFlags(): String {
        val flags = linkedSetOf<String>()
        if (SocketUtil.isStealthInject(m.act)) flags.addAll(listOf("-m", "-H", "-C"))
        injectAdvancedFlags.filterValues { it.isChecked }.keys.forEach { flags.add(it) }
        return flags.joinToString(" ", prefix = if (flags.isEmpty()) "" else " ")
    }

    private fun injectionAutorun(): DebugActions.AutorunSpec {
        val path = injectAutorunEdit?.text?.toString()?.trim().orEmpty()
        setInjectAutorunPath(path)
        return when {
            injectSkipAutorun?.isChecked == true -> DebugActions.AutorunSpec.Skip
            path.isNotEmpty() -> DebugActions.AutorunSpec.Path(path)
            else -> DebugActions.AutorunSpec.Stored
        }
    }

    private fun runInjectPid(resultTv: TextView?, pid: Int) {
        val zero = SocketUtil.isZeroPtrace(m.act)
        val flags = injectionFlags()
        val autorun = injectionAutorun()
        runInjection(resultTv) { DebugActions.injectPid(m.act, pid, zero, flags, autorun) }
    }

    private fun runInjectPkg(resultTv: TextView?, pkg: String, autoStart: Boolean) {
        val wait = injectWait?.text?.toString()?.trim().orEmpty().ifEmpty { "8000" }.toIntOrNull()
        if (wait == null || wait !in 100..120000) { m.toast("等待时间须为 100..120000 毫秒"); return }
        val opts = InjectFlow.Opts(pkg = pkg, zero = SocketUtil.isZeroPtrace(m.act),
            restart = injectRestart?.isChecked == true, launchIfNeeded = autoStart,
            waitMs = wait, activity = injectActivity?.text?.toString()?.trim().orEmpty(),
            extraFlags = injectionFlags(),
            onStatus = { status -> m.onUi { resultTv?.text = status } })
        if (opts.restart && !autoStart) { m.toast("重新拉起需要勾选自动启动"); return }
        val autorun = injectionAutorun()
        runInjection(resultTv) { DebugActions.launchAndInject(m.act, opts, autorun) }
    }

    private fun runInjection(resultTv: TextView?, action: () -> Pair<Boolean, String>) {
        if (!injectionBusy.compareAndSet(false, true)) { m.toast("注入正在进行，请等待结果"); return }
        resultTv?.text = "注入中…"
        Thread {
            try {
                val result = runCatching { action() }.getOrElse { false to "注入异常：${it.message}" }
                m.onUi {
                    resultTv?.text = result.second
                    resultTv?.setTextColor(if (result.first) ggAccent(ctx) else ggError(ctx))
                    m.toast(if (result.first) "注入操作完成（请检查连接与脚本结果）" else "注入失败")
                }
            } finally { injectionBusy.set(false) }
        }.start()
    }

    private companion object {
        val injectionBusy = java.util.concurrent.atomic.AtomicBoolean(false)
    }
    // ── SO 通道：agent socket/hook 连接 ──

    /**
     * SO 通道操作面板：显式的「连接」/「断开」按钮，外加
     * 状态行是只读显示，不做任何连接动作；注入操作统一自动尝试连接。
     */
    private fun soDialog() {
        val ctx = m.act
        val body = vcol(ctx)
        val status = TextView(ctx).apply {
            text = SocketUtil.statusText()
            textSize = 13f
            setTextColor(overlayForeground(ctx))
        }
        fun refreshStatus() {
            val c = SocketUtil.isConnected()
            val st = SocketUtil.statusText()
            status.text = if (c) st else "未连接"
            status.setTextColor(if (c) ggAccent(ctx)
                                else ggError(ctx))
            refreshSoRow()
        }
        refreshStatus()
        body.addView(status)

        // ── 待选 agent：列出当前持有 agent socket 的进程，可单独杀掉 ──
        body.addView(tv(ctx, "待选", 13f, ggMuted(ctx)).apply {
            setPadding(0, dpc(ctx, 10), 0, dpc(ctx, 2))
        })
        val agentHost = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        body.addView(agentHost)
        fun reloadAgents() {
            agentHost.removeAllViews()
            agentHost.addView(tv(ctx, "扫描中…", 12f, ggMuted(ctx)))
            Thread {
                val txt = runCatching { NativeBridge.engineAgents() }.getOrDefault("")
                val rows = txt.split('\n').mapNotNull { l ->
                    if (!l.startsWith("AGENT ")) return@mapNotNull null
                    val f = l.trim().split(' ')
                    val pid = f.getOrNull(1)?.toIntOrNull() ?: return@mapNotNull null
                    pid to (f.getOrNull(2) ?: "?")
                }
                m.onUi {
                    agentHost.removeAllViews()
                    if (rows.isEmpty()) {
                        agentHost.addView(tv(ctx, "没有在监听 agent socket 的进程",
                            12f, ggMuted(ctx)))
                        return@onUi
                    }
                    for ((pid, name) in rows) {
                        val row = hrow(ctx)
                        row.addView(tv(ctx, "pid：$pid  $name", 13f,
                            overlayForeground(ctx)),
                            LinearLayout.LayoutParams(0,
                                ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                        row.addView(btn(ctx, "杀") {
                            val ok = NativeBridge.killPid(pid)
                            m.toast(if (ok) "已杀 $pid" else "杀掉失败（需要 root）")
                            Thread {
                                Thread.sleep(300)
                                m.onUi { reloadAgents() }
                            }.start()
                        }, LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT))
                        agentHost.addView(row)
                    }
                }
            }.start()
        }
        reloadAgents()

        body.addView(tv(ctx, "注入成功后会尝试连接，自动脚本只在连接到本次目标后执行。这里可手动连接或断开。", 12f, ggMuted(ctx)))

        val btns = hrow(ctx)
        btns.addView(btn(ctx, "连接") {
            if (SocketUtil.isConnected()) {
                m.toast("已连接")
            } else {
                SocketUtil.prepareTarget(
                    OState.pkg.ifEmpty { OState.pname })
                NativeBridge.socketConnect()
                m.toast("连接中…")
                Thread { Thread.sleep(1200); m.onUi { refreshStatus() } }
                    .start()
            }
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dpc(ctx, 6) })
        btns.addView(btn(ctx, "断开") {
            if (!SocketUtil.isConnected()) {
                m.toast("当前未连接")
            } else {
                NativeBridge.socketDisconnect()
                m.toast("已断开 SO 通道")
                Thread { Thread.sleep(400); m.onUi { refreshStatus() } }.start()
            }
        }, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        body.addView(btns, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        m.dialog("SO 通道", body, listOf(Triple("关闭", true) { refreshStatus() }))
    }

    // ── SO 通道状态：绿=已连接，红=未连接 ──

    /** 立即刷新 SO 通道状态行。 */
    private fun refreshSoRow() {
        if (!::soValue.isInitialized) return
        val c = SocketUtil.isConnected()
        val text = if (c) "已连接" else "未连接"
        val color = if (c) ggAccent(ctx) else ggError(ctx)
        // 只在真正变化时 setText/setTextColor：半透明悬浮窗每次
        // 无效化都会整窗重绘，无条件刷很费电。
        if (text != lastSoText) { soValue.text = text; lastSoText = text }
        if (color != lastSoColor) {
            soValue.setTextColor(color)
            lastSoColor = color
        }
    }

    /** 由 OverlayManager 每秒轮询（仅当停在选项页时）。 */
    fun onTick() = refreshSoRow()
}

// ── 搜索页 ──

class SearchPage(private val m: OverlayManager) : OverlayPage {

    private val ctx get() = m.act
    private val listHost = LinearLayout(m.act).apply {
        orientation = LinearLayout.VERTICAL
    }
    private val rangeLabel = TextView(m.act).apply {
        textSize = 12f
        setTextColor(ggMuted(m.act))
    }
    private var offset = 0
    private var total = 0
    private val pageSize = 60
    private val checked = LinkedHashSet<Long>()
    private val deleted = HashSet<Long>()
    private var cur: List<Pair<Long, Long>> = emptyList()
    private var lastRunning = false
    @Volatile private var awaitResult = false
    private val rowValueViews = mutableListOf<TextView>()
    private val rowHexViews = mutableListOf<TextView>()
    private var rowRegions = emptyList<GgRegion>()
    private var valueTick = 0
    private val progress = android.widget.ProgressBar(m.act)
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())

    override fun build(): View {
        val col = vcol(m.act)
        col.addView(hrow(ctx).apply {
            setPadding(m.dp(4), 0, m.dp(4), 0)
            addTool(m, android.R.drawable.ic_menu_help, "模糊搜索") { fuzzyDialog() }
            addTool(m, android.R.drawable.ic_menu_search, "精确搜索") { exactDialog() }
            addTool(m, android.R.drawable.checkbox_on_background, "选择搜索结果") {
                showSelectionActions(m,
                    all = { checked.addAll(cur.map { it.first }); refreshRows() },
                    none = { checked.clear(); refreshRows() },
                    invert = {
                        cur.forEach { (address, _) -> if (!checked.remove(address)) checked.add(address) }
                        refreshRows()
                    })
            }
            addTool(m, android.R.drawable.ic_menu_save, "保存选中") { saveChecked() }
            addTool(m, android.R.drawable.ic_menu_edit, "批量修改选中") { batchEditChecked() }
            addTool(m, android.R.drawable.ic_menu_delete, "批量删除选中") { batchDeleteChecked() }
            addTool(m, android.R.drawable.ic_menu_revert, "撤回选中") {
                undoSelected(m, checked) { refreshValues() }
            }
        })

        progress.visibility = View.GONE
        col.addView(progress, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 6)))

        col.addView(divider(ctx), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)).apply {
            topMargin = dpc(ctx, 6)
        })
        // 结果列表必须放进 ScrollView 才能滚动查看底部的地址。
        col.addView(ScrollView(ctx).apply {
            addView(listHost, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        val r3 = hrow(ctx).apply {
            setPadding(m.dp(8), 0, m.dp(8), 0)
            addView(actionIcon(m, android.R.drawable.ic_media_previous, "上一页") {
                if (offset > 0) { offset = (offset - pageSize).coerceAtLeast(0); refresh() }
            }, LinearLayout.LayoutParams(m.dp(48), m.dp(44)))
            rangeLabel.gravity = Gravity.CENTER
            addView(rangeLabel, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(actionIcon(m, android.R.drawable.ic_media_next, "下一页") {
                if (offset + pageSize < total) { offset += pageSize; refresh() }
            }, LinearLayout.LayoutParams(m.dp(48), m.dp(44)))
        }
        col.addView(r3)

        refresh()
        return col
    }

    /** OverlayManager 每秒轮询：搜索状态 + 结果数值刷新。 */
    fun onTick() {
        val running = runCatching { NativeBridge.searchRunning() }.getOrDefault(false)
        progress.visibility = if (running) View.VISIBLE else View.GONE
        // 搜索结束（或等待结果）时刷新整页。
        if ((lastRunning && !running) || (awaitResult && !running)) {
            awaitResult = false
            refresh()
        }
        lastRunning = running
        // 空闲时每约 2 秒重新读取当前页数值，保证数值与目标进程同步。
        if (!running) {
            valueTick++
            if (valueTick >= 2) {
                valueTick = 0
                refreshValues()
            }
        }
    }

    /** 只更新已显示行的数值，不重建列表（避免滚动位置丢失）。 */
    private fun refreshValues() {
        if (OState.pid <= 0 || cur.isEmpty()) return
        val type = OState.searchType
        val snapshot = cur
        val pageOffset = offset
        val target = OState.targetGeneration
        Thread {
            val text = runCatching {
                NativeBridge.searchPage(pageOffset, pageSize)
            }.getOrDefault("")
            val map = HashMap<Long, Long>()
            for (l in text.split('\n')) {
                val f = l.split('|')
                if (f.size < 2) continue
                val a = MT.parseHex(f[0]) ?: continue
                val v = MT.parseHex(f[1]) ?: continue
                map[a] = v
            }
            if (map.isEmpty()) return@Thread
            m.onUi {
                if (offset != pageOffset || cur !== snapshot || OState.targetGeneration != target || OState.searchType != type)
                    return@onUi
                cur = snapshot.map { (addr, raw) -> addr to (map[addr] ?: raw) }
                for (i in snapshot.indices) {
                    val addr = snapshot[i].first
                    val value = map[addr] ?: continue
                    rowValueViews.getOrNull(i)?.text = searchValue(addr, type, value)
                    rowHexViews.getOrNull(i)?.text = ggBits(type, value)
                }
            }
        }.start()
    }

    fun refresh() {
        val pid = OState.pid
        val target = OState.targetGeneration
        Thread {
            val totalNow = runCatching { NativeBridge.searchCount() }.getOrDefault(0)
            if (offset >= totalNow) offset = 0
            val text = runCatching {
                NativeBridge.searchPage(offset, pageSize)
            }.getOrDefault("")
            val list = text.split('\n').mapNotNull { l ->
                val f = l.split('|')
                if (f.size < 2) null
                else Pair(MT.parseHex(f[0]) ?: return@mapNotNull null,
                    MT.parseHex(f[1]) ?: 0L)
            }.filter { (a, _) -> !deleted.contains(a) }
            val mapped = if (pid > 0 && list.isNotEmpty()) loadGgRegions(pid) else emptyList()
            m.onUi {
                if (OState.targetGeneration != target) return@onUi
                rowRegions = mapped
                total = totalNow
                cur = list
                runCatching { renderRows() }.onFailure {
                    android.util.Log.e("ATrace", "renderRows", it) }
            }
        }.start()
    }

    private fun searchValue(addr: Long, type: Int, value: Long): CharSequence =
        addressValueText(ctx, ggNumber(type, value), oldValue(addr, type, value))

    private fun renderRows() {
        val ctx = m.act
        val type = OState.searchType
        listHost.removeAllViews()
        rowValueViews.clear()
        rowHexViews.clear()
        rangeLabel.text = if (total == 0) "无结果" else
            "${offset + 1}-${offset + cur.size} / $total (${MT.letter(type)})"
        m.setCount(total.toString())
        for ((addr, raw) in cur) {
            val row = hrow(ctx).apply {
                setBackgroundColor(ggRowBackground(ctx, addr in checked))
                setPadding(dpc(ctx, 8), dpc(ctx, 5), dpc(ctx, 8), dpc(ctx, 5))
            }
            fun latestValue() = cur.firstOrNull { it.first == addr }?.second ?: raw
            fun openMenu() {
                showRowMenu(m, addr, type, latestValue(), extraActions = listOf(
                    "移除此结果" to {
                        deleted.add(addr)
                        checked.remove(addr)
                        refresh()
                    }
                ))
            }
            val cb = labelCheckBox(ctx, "", checked.contains(addr)) { selected ->
                if (selected) checked.add(addr) else checked.remove(addr)
                row.setBackgroundColor(ggRowBackground(ctx, selected))
            }.apply { buttonTintList = ggCheckColors(ctx) }
            row.addView(cb, LinearLayout.LayoutParams(dpc(ctx, 32), ViewGroup.LayoutParams.WRAP_CONTENT))
            val hex = tv(ctx, ggBits(type, raw), 12f, overlayForeground(ctx), true)
            rowHexViews.add(hex)
            val value = tv(ctx, searchValue(addr, type, raw), 13f, ggTypeColor(ctx, type), true)
            rowValueViews.add(value)
            val info = vcol(ctx).apply {
                addView(addressLine(ctx, addressText(ctx, "${MT.addr(addr)}:"), hex))
                addView(value)
                setOnClickListener { editHit(addr, latestValue()) }
                setOnLongClickListener { openMenu(); true }
            }
            row.addView(info, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            val label = tv(ctx, ggBadge(ctx, type, rowRegions.labelAt(addr)), 11f, ggMuted(ctx), true)
            row.addView(addressRowTail(ctx, label, ::openMenu))
            listHost.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            listHost.addView(divider(ctx), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)))
        }
        if (cur.isEmpty())
            listHost.addView(tv(ctx, "暂无结果（点击上方按钮开始搜索）", 13f,
                ggMuted(ctx)).apply {
                setPadding(dpc(ctx, 8), dpc(ctx, 12), 0, 0)
            })
    }

    private fun refreshRows() {
        // 重新渲染，并过滤掉「已从列表删除」的地址（否则批量删除看起来没反应）。
        cur = cur.filter { (a, _) -> !deleted.contains(a) }
        renderRows()
    }

    private fun saveChecked() {
        if (checked.isEmpty()) { m.toast("请先勾选结果"); return }
        // 先让用户确认要按哪种内存格式保存（默认当前搜索类型）。
        val first = checked.firstOrNull() ?: return
        chooseMemType(m, OState.searchType, first) { type -> doSaveChecked(type) }
    }

    private fun doSaveChecked(type: Int) {
        val addrs = checked.toList()
        m.toast("保存中…")
        Thread {
            var n = 0
            synchronized(OState.saved) {
                for (addr in addrs) {
                    if (OState.saved.any { it.addr == addr }) continue
                    val size = MT.size(type)
                    val bytes = runCatching {
                        NativeBridge.memRead(OState.pid, addr, size)
                    }.getOrNull()
                    var raw = 0L
                    if (bytes != null) {
                        for (k in 0 until minOf(size, bytes.size))
                            raw = raw or ((bytes[k].toLong() and 0xFF) shl (8 * k))
                    }
                    OState.saved.add(SavedRow(addr, type, MT.addr(addr),
                        MT.fmt(type, raw), false))
                    n++
                }
            }
            m.onUi {
                checked.clear()
                refreshRows()
                m.toast(if (n > 0) "已保存 $n 条" else "这些地址已在保存列表中")
                m.onSavedChanged()
            }
        }.start()
    }

    /** P1-3：把勾选的多个地址一次写成同一个值。 */
    /**
     * 多值批量修改（按勾选顺序一一对应）：
     *   "1;2;3" → 三个地址分别写 1/2/3；不足用最后一个填充
     *   "~A8 mov w0,#4;~A8 ret" → 两条地址分别写两条指令
     */
    private fun batchEditChecked(preset: String = "", pid: Int = OState.pid,
                                 target: Long = OState.targetGeneration) {
        if (checked.isEmpty()) {
            val ctx0 = m.act
            val b0 = vcol(ctx0)
            b0.addView(tv(ctx0, "没有勾选任何结果。\n\n在结果列表里，每条地址最左边有个勾选框，" +
                "先勾上要改的几条再来。\n（当前列表 ${cur.size} 条 / 共 $total 条）", 13f, overlayForeground(ctx)))
            m.dialog("批量修改", b0, listOf(Triple("知道了", true) {}))
            return
        }
        if (pid <= 0 || OState.pid != pid || OState.targetGeneration != target) {
            m.toast("请确认目标进程"); return
        }
        val ctx = m.act
        val type = OState.searchType
        val addrs = checked.toList()
        val body = vcol(ctx)
        body.addView(tv(ctx, "共 ${addrs.size} 个地址（${MT.name(type)}）\n" +
            "用 ; 分隔、按勾选顺序一一对应；数量不足时用最后一个填充：",
            12f, ggMuted(ctx)))
        val input = ValueEditor(m, body, type, preset, batch = true).input
        m.dialog("批量修改 ${addrs.size} 个地址", body, listOf(
            Triple("取消", false) {},
            Triple("写入", true) {
                val raw = input.text.toString()
                val parts = MT.splitEditValues(raw)
                if (parts.size > addrs.size || parts.any { it.isBlank() }) {
                    input.error = "请填写有效的值，项数不能超过勾选地址数"
                    return@Triple
                }
                val encoded = ArrayList<ByteArray>(parts.size)
                for ((index, value) in parts.withIndex()) {
                    val assembly = AsmKit.isAsm(value)
                    val bytes = if (assembly) AsmKit.encode(value) else MT.encodeEditValue(type, value)
                    if (bytes == null || bytes.isEmpty()) {
                        if (assembly) AsmKit.suggest(m, value, addrs[index], overEditor = true, onUse = { fixed ->
                            input.setText(parts.toMutableList().also { it[index] = fixed }.joinToString(";"))
                            input.setSelection(input.length())
                        }) else input.error = "第 ${index + 1} 项的值格式错误或文本为空"
                        return@Triple
                    }
                    encoded.add(bytes)
                }
                InputHistory.remember(ctx, "value", raw)
                m.dismissDialogs()
                doBatchWrite(addrs, encoded, pid, target)
            }), keepOpenOnPrimary = true, themed = true,
            leftAction = jumpFromEditor(m, addrs.first(), pid, target))
    }

    private fun doBatchWrite(addrs: List<Long>, parts: List<ByteArray>, pid: Int, target: Long) {
        m.toast("写入中…")
        Thread {
            var ok = 0
            var fail = 0
            for ((i, addr) in addrs.withIndex()) {
                if (OState.targetGeneration != target) break
                val bytes = parts.getOrElse(i) { parts.last() }
                if (memWriteUndoable(addr, bytes, pid, target)) ok++ else fail++
            }
            m.onUi {
                if (OState.targetGeneration != target) return@onUi
                m.toast("已写入 $ok/${addrs.size}" + if (fail > 0) "（失败 $fail）" else "")
                if (fail > 0 && ok == 0) {
                    val b = vcol(m.act)
                    b.addView(tv(m.act, "全部写入失败：目标内存不可写（只读段 / 地址已失效）。\n" +
                        "前几个地址：\n" + addrs.take(3).joinToString("\n") { "%08X".format(it) },
                        13f, ggError(ctx)))
                    m.dialog("写入失败", b, listOf(Triple("知道了", true) {}))
                }
                refreshValues()
            }
        }.start()
    }

    /** P1-3：批量从本页结果里删除勾选项（只影响列表，不动目标内存）。 */
    private fun batchDeleteChecked() {
        if (checked.isEmpty()) { m.toast("请先勾选结果"); return }
        val n = checked.size
        deleted.addAll(checked)
        checked.clear()
        refreshRows()
        m.toast("已从列表删除 $n 条（未改目标内存）")
    }

    private fun editHit(addr: Long, raw: Long, preset: String = "", pid: Int = OState.pid,
                        target: Long = OState.targetGeneration) {
        val type = OState.searchType
        if (pid <= 0 || OState.pid != pid || OState.targetGeneration != target) {
            m.toast("请确认目标进程"); return
        }
        val ctx = m.act
        val liveRaw = runCatching {
            val n = MT.size(type)
            val b = NativeBridge.memRead(pid, addr, n)
            if (b == null || b.size != n) raw else {
                var r2 = 0L
                for (k in 0 until n)
                    r2 = r2 or (((b.getOrNull(k)?.toLong()?.and(0xFF)) ?: 0L) shl (8 * k))
                r2
            }
        }.getOrDefault(raw)
        val body = vcol(ctx)
        val input = ValueEditor(m, body, type, preset.ifEmpty { MT.fmt(type, liveRaw) }).input
        m.dialog("修改 ${MT.addr(addr)}", body, listOf(
            Triple("取消", false) {},
            Triple("写入", true) {
                val text0 = input.text.toString()
                val assembly = AsmKit.isAsm(text0)
                val bytes = if (assembly) AsmKit.encode(text0) else MT.encodeEditValue(type, text0)
                if (bytes == null || bytes.isEmpty()) {
                    if (assembly) AsmKit.suggest(m, text0, addr, overEditor = true, onUse = { fixed ->
                        input.setText(fixed)
                        input.setSelection(input.length())
                    }) else input.error = "值格式错误或文本为空"
                    return@Triple
                }
                InputHistory.remember(ctx, "value", text0)
                m.dismissDialogs()
                Thread {
                    val ok = memWriteUndoable(addr, bytes, pid, target)
                    m.onUi {
                        if (OState.targetGeneration != target) return@onUi
                        m.toast(if (ok) "写入成功（可撤回）" else "写入失败")
                        if (ok) refresh()
                    }
                }.start()
            }), keepOpenOnPrimary = true, themed = true,
            leftAction = jumpFromEditor(m, addr, pid, target))
    }

    // ── 精确搜索对话框 ──
    private fun exactDialog() {
        if (requirePid()) return
        val ctx = m.act
        val body = vcol(ctx)
        val typeRow = hrow(ctx)
        typeRow.addView(tv(ctx, "类型:", 14f).apply {
            layoutParams = LinearLayout.LayoutParams(
                dpc(ctx, 52), ViewGroup.LayoutParams.WRAP_CONTENT)
        })
        val spinner = darkSpinner(ctx,
            MT.all.map { "${MT.name(it)} [${MT.letter(it)}]" }).apply {
            setSelection(MT.all.indexOf(OState.searchType).coerceAtLeast(0))
        }
        typeRow.addView(spinner, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        body.addView(typeRow)
        val input = edit(ctx, "数值 (100 / 0x64 / 10~20)")
        body.addView(historyInput(m, input, "value"), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        body.addView(tv(ctx, "支持十进制 / 0x 十六进制 / 10~20 范围", 11f,
            ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 4), 0, 0) })

        m.dialog("精确搜索", body, listOf(
            Triple("新搜索", false) {
                OState.searchType = MT.all[spinner.selectedItemPosition]
                offset = 0; deleted.clear(); checked.clear()
                InputHistory.remember(ctx, "value", input.text.toString())
                runSearchWithProgress(input.text.toString().trim(), false)
            },
                Triple("取消", false) {},
                Triple("改善", true) {
                InputHistory.remember(ctx, "value", input.text.toString())
                runSearchWithProgress(input.text.toString().trim(), true)
            }))
    }

    /**
     * 带进度条的搜索（GG 风格）：值、百分比、找到数、取消。
     * 引擎在 root 子进程里跑，这里只是轮询状态。
     */
    private fun runSearchWithProgress(value: String, refine: Boolean) {
        runWithProgress("值 = $value  ${MT.name(OState.searchType)}") {
            if (refine) NativeBridge.searchRefine(OState.searchType, value)
            else NativeBridge.searchStart(OState.pid, OState.searchType, value,
                OState.areas.toIntArray())
        }
    }

    /**
     * 通用进度流程：所有搜索（精确/范围/改善/模糊初始化/模糊过滤）共用一套
     * 「值 + 百分比 + 找到 N + 取消」的面板。action 里只负责发命令。
     */
    private fun runWithProgress(label: String, action: () -> Unit) {
        val ctx2 = ctx
        val body = vcol(ctx2)
        val title = tv(ctx2, label, 15f).apply {
            gravity = Gravity.CENTER
            setTextColor(overlayLink(ctx))
        }
        val pctLabel = tv(ctx2, "0 %", 15f).apply {
            gravity = Gravity.CENTER
            setTextColor(overlayLink(ctx))
        }
        val bar = android.widget.ProgressBar(ctx2, null,
            android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx2, 6)).apply {
                topMargin = dpc(ctx2, 8); bottomMargin = dpc(ctx2, 8)
            }
        }
        val found = tv(ctx2, "找到: 0", 15f).apply {
            setTextColor(overlayForeground(ctx))
        }
        body.addView(title)
        body.addView(pctLabel)
        body.addView(bar)
        body.addView(found)

        m.dialog("处理中", body, listOf(
            Triple("取消", false) {
                NativeBridge.searchCancel()
            }))

        Thread {
            action()
            var idle = 0
            while (idle < 3) {
                Thread.sleep(150)
                val running = runCatching { NativeBridge.searchRunning() }
                    .getOrDefault(false)
                val pct = runCatching { NativeBridge.searchProgress() }.getOrDefault(0)
                val cnt = runCatching { NativeBridge.searchCount() }.getOrDefault(0)
                val st = runCatching { NativeBridge.searchStatus() }.getOrDefault("")
                if (!running && st.contains("失败")) {
                    m.onUi { m.dismissDialogs(); m.toast(st) }
                    awaitResult = false
                    return@Thread
                }
                idle = if (running) 0 else idle + 1
                m.onUi {
                    bar.progress = if (running) pct.coerceIn(0, 99) else 100
                    pctLabel.text = "${if (running) pct.coerceIn(0, 99) else 100} %"
                    found.text = "找到: $cnt"
                }
            }
            m.onUi { m.dismissDialogs() }
            awaitResult = false
            refresh()
        }.start()
    }

    // ── 模糊搜索对话框 / 初始化 ──
    /** 模糊快照是否已初始化（初始化会清空结果集，不能靠"有没有结果"判断）。 */
    private var fuzzyInited = false

    private fun fuzzyDialog(forceInit: Boolean = false) {
        if (requirePid()) return
        fuzzyInited = fuzzyInited ||
            runCatching { NativeBridge.fuzzyReady() }.getOrDefault(false)
        if (fuzzyInited && !forceInit) {
            // 已有结果：在结果基础上按数值变化过滤。
            val ctx = m.act
            val body = vcol(ctx)
            body.addView(tv(ctx, "在已有结果中筛选（对比本次搜索前后的值）：", 15f,
                overlayForeground(ctx)).apply {
                setPadding(0, 0, 0, dpc(ctx, 8))
            })
            val grid = listOf("无变化" to 0, "有变化" to 1, "增加了" to 2, "减少了" to 3)
            grid.chunked(2).forEach { pairRow ->
                val r = hrow(ctx)
                for ((label, op) in pairRow) {
                    r.addView(btn(ctx, label) {
                        runWithProgress("过滤: $label") {
                            NativeBridge.fuzzyFilter(op)
                        }
                    }, LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dpc(ctx, 6); bottomMargin = dpc(ctx, 6)
                    })
                }
                body.addView(r, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT))
            }
            m.dialog("模糊搜索", body, listOf(
            Triple("否", false) {},
            Triple("重新初始化", true) { fuzzyDialog(true) }))
        } else {
            // 首次模糊搜索：选择数据类型后初始化结果集。
            val ctx = m.act
            val body = vcol(ctx)
            body.addView(tv(ctx, "选择要搜索的数据类型", 14f).apply {
                setPadding(0, 0, 0, dpc(ctx, 6))
            })
            val spinner = darkSpinner(ctx,
                MT.all.map { "${MT.name(it)} [${MT.letter(it)}]" }).apply {
                setSelection(MT.all.indexOf(OState.searchType).coerceAtLeast(0))
            }
            body.addView(spinner)
        m.dialog("模糊搜索", body, listOf(
            Triple("取消", false) {},
            Triple("开始", true) {
                    OState.searchType = MT.all[spinner.selectedItemPosition]
                    offset = 0; deleted.clear(); checked.clear()
                    runWithProgress("模糊初始化（${MT.name(OState.searchType)}）") {
                        NativeBridge.fuzzyStart(OState.pid, OState.searchType,
                            OState.areas.toIntArray())
                    }
                    fuzzyInited = true
                    // 初始化完立刻给筛选面板（native 已把快照整体 dump 成结果）
                    m.onUi { fuzzyDialog() }
                }))
        }
    }

    /** 目标进程已退出：清空列表与分页状态。 */
    fun clearForDeadProcess() {
        offset = 0
        deleted.clear(); checked.clear()
        cur = emptyList()
        total = 0
        fuzzyInited = false
        runCatching { renderRows() }
    }

    private fun requirePid(): Boolean {
        if (OState.pid <= 0) { m.toast("请先在选项页选择进程"); return true }
        return false
    }
}

// ── 保存页 ──

class SavedPage(private val m: OverlayManager) : OverlayPage {

    private val ctx get() = m.act
    private val listHost = LinearLayout(m.act).apply {
        orientation = LinearLayout.VERTICAL
    }
    private val valueViews = HashMap<Long, TextView>()
    private val hexViews = HashMap<Long, TextView>()
    private val typeViews = HashMap<Long, TextView>()
    private var rowRegions = emptyList<GgRegion>()
    private var valueTick = 0
    @Volatile private var editVersion = 0L
    private val sel = LinkedHashSet<Long>()
    private val writeStatus = tv(m.act, "", 12f, ggMuted(m.act)).apply {
        visibility = View.GONE
        setPadding(dpc(m.act, 8), dpc(m.act, 4), dpc(m.act, 8), 0)
    }

    private fun showWriteStatus(message: String) {
        writeStatus.text = message
        writeStatus.visibility = View.VISIBLE
    }

    private val lockViews = HashMap<Long, android.widget.ImageButton>()
    private val freezePending = HashSet<SavedRow>()

    override fun build(): View {
        val col = vcol(ctx)
        val toolbar = hrow(ctx).apply {
            setPadding(dpc(ctx, 8), 0, dpc(ctx, 8), 0)
        }
        toolbar.addTool(m, android.R.drawable.checkbox_on_background, "选择保存项") { selectionDialog() }
        toolbar.addTool(m, android.R.drawable.ic_menu_edit, "修改选中") { batchEditSel() }
        toolbar.addTool(m, android.R.drawable.ic_menu_delete, "删除选中") { batchDeleteSel() }
        toolbar.addTool(m, android.R.drawable.ic_menu_revert, "撤回选中") {
            undoSelected(m, sel) { refresh(); onTick(force = true) }
        }
        col.addView(toolbar)
        col.addView(divider(ctx), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)))
        col.addView(writeStatus)
        col.addView(ScrollView(m.act).apply { addView(listHost) },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        refresh()
        return col
    }

    private fun selectionDialog() = showSelectionActions(m,
        all = {
            synchronized(OState.saved) { sel.addAll(OState.saved.map { it.addr }) }
            refresh()
        },
        none = { sel.clear(); refresh() },
        invert = {
            synchronized(OState.saved) {
                for (row in OState.saved) if (!sel.remove(row.addr)) sel.add(row.addr)
            }
            refresh()
        })

    private fun updateLock(row: SavedRow) {
        val view = lockViews[row.addr] ?: return
        view.setImageResource(if (row.frozen) R.drawable.ic_saved_lock else R.drawable.ic_saved_unlock)
        view.setColorFilter(if (row.frozen) ggAccent(ctx) else ggMuted(ctx))
        view.contentDescription = if (row.frozen) "取消冻结" else "冻结当前值"
        view.isEnabled = row !in freezePending
    }

    private fun toggleFreeze(row: SavedRow) {
        val pid = OState.pid
        val target = OState.targetGeneration
        if (pid <= 0) { m.toast("请先选择进程"); return }
        if (!freezePending.add(row)) return
        updateLock(row)
        Thread {
            val result = Freezer.withWriteLock {
                val width = synchronized(OState.saved) {
                    if (row !in OState.saved || OState.targetGeneration != target) return@withWriteLock null
                    if (row.frozen) {
                        row.frozen = false
                        row.frozenBytes = null
                        return@withWriteLock false
                    }
                    if (row.textWriteType != null) row.textWriteSize else MT.size(row.type)
                }
                if (width <= 0) return@withWriteLock null
                val bytes = runCatching { NativeBridge.memRead(pid, row.addr, width) }.getOrNull()
                if (bytes == null || bytes.size != width) return@withWriteLock null
                synchronized(OState.saved) {
                    if (row !in OState.saved || OState.targetGeneration != target) return@withWriteLock null
                    row.frozenBytes = bytes
                    row.valueText = when (row.textWriteType) {
                        MT.UTF8 -> bytes.toString(Charsets.UTF_8)
                        MT.UTF16 -> bytes.toString(Charsets.UTF_16LE)
                        else -> MT.fmt(row.type, rawValue(bytes))
                    }
                    row.frozen = true
                }
                Freezer.ensureStarted()
                true
            }
            m.onUi {
                freezePending.remove(row)
                if (OState.targetGeneration != target) return@onUi
                if (result == null) m.toast("未能读取当前值")
                refresh()
                onTick(force = true)
            }
        }.start()
    }

    private fun removeSavedRow(row: SavedRow) {
        synchronized(OState.saved) { OState.saved.remove(row) }
        sel.remove(row.addr)
        refresh()
        m.toast("已删除保存项")
    }

    fun refresh() {
        val ctx = m.act
        val rows = synchronized(OState.saved) { OState.saved.toList() }
        m.onUi {
            listHost.removeAllViews()
            valueViews.clear()
            hexViews.clear()
            typeViews.clear()
            lockViews.clear()
            val addressDigits = rows.maxOfOrNull { MT.addr(it.addr).length } ?: 8
            if (rows.isEmpty())
                listHost.addView(tv(ctx, "暂无保存数据",
                    13f, ggMuted(ctx)).apply {
                    setPadding(dpc(ctx, 8), dpc(ctx, 12), 0, 0)
                })
            for (r in rows) {
                val row = hrow(ctx).apply {
                    setBackgroundColor(ggRowBackground(ctx, r.addr in sel))
                    setPadding(dpc(ctx, 8), dpc(ctx, 5), dpc(ctx, 8), dpc(ctx, 5))
                }
                fun openMenu() {
                    val displayType = r.textWriteType ?: r.type
                    val numeric = MT.size(displayType) > 0
                    val raw = if (numeric) MT.encode(displayType, r.valueText)?.let(::rawValue) else null
                    showRowMenu(m, r.addr, displayType, raw, extraActions = listOf(
                        "标记名称" to { nameDialog(r) }
                    ), textValue = if (numeric) null else r.valueText)
                }
                val cb = labelCheckBox(ctx, "", sel.contains(r.addr)) { selected ->
                    if (selected) sel.add(r.addr) else sel.remove(r.addr)
                    row.setBackgroundColor(ggRowBackground(ctx, selected))
                }.apply { buttonTintList = ggCheckColors(ctx) }
                row.addView(cb, LinearLayout.LayoutParams(dpc(ctx, 32), ViewGroup.LayoutParams.WRAP_CONTENT))
                val bits = tv(ctx, "", 12f, overlayForeground(ctx), true)
                hexViews[r.addr] = bits
                val value = tv(ctx, "", 13f, overlayForeground(ctx), true)
                valueViews[r.addr] = value
                val info = vcol(ctx).apply {
                    addView(tv(ctx, r.name.ifBlank { "Var #${MT.addr(r.addr)}" }, 12f, ggMuted(ctx)).apply {
                        isSingleLine = true
                        ellipsize = android.text.TextUtils.TruncateAt.END
                    })
                    addView(addressLine(ctx, addressText(ctx, "${MT.addr(r.addr)}:"), bits, addressDigits))
                    addView(value)
                    setOnClickListener { editRow(r) }
                    setOnLongClickListener { openMenu(); true }
                }
                row.addView(info, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                val label = tv(ctx, "", 11f, ggMuted(ctx), true)
                typeViews[r.addr] = label
                val lock = actionIcon(m, R.drawable.ic_saved_unlock, "冻结当前值") { toggleFreeze(r) }
                lockViews[r.addr] = lock
                lock.setOnLongClickListener { m.toast(lock.contentDescription.toString()); true }
                updateLock(r)
                row.addView(lock, LinearLayout.LayoutParams(dpc(ctx, 36), dpc(ctx, 44)))
                row.addView(actionIcon(m, android.R.drawable.ic_menu_delete, "删除保存项") { removeSavedRow(r) },
                    LinearLayout.LayoutParams(dpc(ctx, 36), dpc(ctx, 44)))
                label.gravity = Gravity.CENTER
                row.addView(label, LinearLayout.LayoutParams(dpc(ctx, 28), ViewGroup.LayoutParams.WRAP_CONTENT))
                bindSavedValue(r, if (r.textWriteType == null) MT.encode(r.type, r.valueText)?.let(::rawValue) else null)
                listHost.addView(row, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
                listHost.addView(divider(ctx), LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)))
            }
            m.setCount(rows.count { it.frozen }.toString() + "/" + rows.size)
        }
    }

    private fun bindSavedValue(row: SavedRow, raw: Long?) {
        val type = row.textWriteType ?: row.type
        val number = if (raw != null && MT.size(type) > 0) ggNumber(type, raw) else row.valueText
        valueViews[row.addr]?.apply {
            setTextColor(ggTypeColor(ctx, type))
            text = addressValueText(ctx, number, oldValue(row.addr, type, raw))
        }
        hexViews[row.addr]?.apply {
            visibility = if (raw != null && MT.size(type) > 0) View.VISIBLE else View.GONE
            text = if (raw != null && MT.size(type) > 0) ggBits(type, raw) else ""
        }
        typeViews[row.addr]?.apply {
            text = ggBadge(ctx, type, rowRegions.labelAt(row.addr))
            contentDescription = if (row.frozen) "已冻结，${MT.name(type)}" else MT.name(type)
        }
    }

    /** OverlayManager 每秒轮询：约每 2 秒同步一次保存项数值。 */
    fun onTick(force: Boolean = false) {
        if (OState.pid <= 0) return
        valueTick++
        if (!force && valueTick < 2) return
        valueTick = 0
        val rows = synchronized(OState.saved) { OState.saved.toList() }
        if (rows.isEmpty()) return
        val pid = OState.pid
        val target = OState.targetGeneration
        val version = editVersion
        if (version % 2L != 0L) return
        Thread {
            val updates = HashMap<SavedRow, ByteArray>()
            val mapped = if (force || rowRegions.isEmpty()) loadGgRegions(pid) else null
            for (r in rows) {
                if (OState.pid != pid || OState.targetGeneration != target || editVersion != version) return@Thread
                val n = if (r.textWriteType != null) r.textWriteSize else MT.size(r.type)
                if (n <= 0) continue
                val bytes = runCatching { NativeBridge.memRead(pid, r.addr, n) }.getOrNull()
                if (bytes != null && bytes.size == n) updates[r] = bytes
            }
            m.onUi {
                if (OState.pid != pid || OState.targetGeneration != target || editVersion != version) return@onUi
                if (mapped != null) rowRegions = mapped
                synchronized(OState.saved) {
                    for ((row, bytes) in updates) {
                        if (row !in OState.saved) continue
                        val encoding = row.textWriteType
                        val raw = if (encoding == null) rawValue(bytes) else null
                        if (!row.frozen) row.valueText = when (encoding) {
                            MT.UTF8 -> bytes.toString(Charsets.UTF_8)
                            MT.UTF16 -> bytes.toString(Charsets.UTF_16LE)
                            else -> MT.fmt(row.type, raw ?: 0L)
                        }
                        bindSavedValue(row, raw)
                    }
                }
            }
        }.start()
    }

    private fun batchEditSel() {
        if (sel.isEmpty()) { m.toast("请先勾选条目"); return }
        val pid = OState.pid
        if (pid <= 0) { m.toast("请先在选项页选择进程"); return }
        val rows = synchronized(OState.saved) {
            val byAddress = OState.saved.associateBy { it.addr }
            sel.mapNotNull { byAddress[it] }
        }
        if (rows.isEmpty()) { sel.clear(); refresh(); return }
        editValues(rows, pid, batch = true)
    }

    private fun editValues(rows: List<SavedRow>, pid: Int, batch: Boolean) {
        if (pid <= 0 || OState.pid != pid) { m.toast("目标进程已变更"); return }
        val target = OState.targetGeneration
        val first = rows.first()
        val ctx = m.act
        val body = vcol(ctx)
        if (batch) {
            body.addView(tv(ctx, "共 ${rows.size} 项，按勾选顺序用分号分隔。\n" +
                "例如 1;2;3，可混用 ~A8 指令。值不足时沿用最后一个值。",
                12f, ggMuted(ctx)))
        }
        val initial = if (batch) "" else when (first.textWriteType) {
            MT.UTF8 -> ":" + first.valueText
            MT.UTF16 -> ";" + first.valueText
            else -> first.valueText
        }
        val inputStatus = tv(ctx, "", 12f, ggError(ctx)).apply {
            visibility = View.GONE
            setPadding(0, dpc(ctx, 4), 0, 0)
        }
        fun showInputError(message: String) {
            inputStatus.text = message
            inputStatus.visibility = View.VISIBLE
        }
        val freeze = CheckBox(ctx).apply {
            text = "写入后冻结"
            textSize = 14f
            setTextColor(overlayForeground(ctx))
            buttonTintList = ggCheckColors(ctx)
            isChecked = rows.all { it.frozen }
        }
        val nameInput = if (batch) null else edit(ctx, "Var #${MT.addr(first.addr)}", themed = true).apply {
            setText(first.name)
        }
        val input = ValueEditor(m, body, if (batch) null else first.type, initial, batch = batch,
            beforeShortcuts = {
                body.addView(freeze)
                if (nameInput != null) {
                    body.addView(hrow(ctx).apply {
                        addView(tv(ctx, "名称", 14f, overlayForeground(ctx)).apply {
                            setPadding(0, 0, m.dp(8), 0)
                        })
                        addView(nameInput, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    })
                }
            }).input
        body.addView(inputStatus)
        val title = if (batch) "批量修改 ${rows.size} 项" else
            "修改 ${MT.addr(first.addr)}  ${MT.name(first.type)}"
        m.dialog(title, body, listOf(
            Triple("取消", false) {},
            Triple("写入", true) {
                inputStatus.visibility = View.GONE
                if (editVersion % 2L != 0L) {
                    showInputError("正在写入，请稍候")
                    return@Triple
                }
                if (OState.pid != pid || OState.targetGeneration != target) {
                    showInputError("目标进程已变更")
                    return@Triple
                }
                val raw = input.text.toString()
                val parts = if (batch) MT.splitEditValues(raw).toMutableList()
                    else mutableListOf(raw)
                if (parts.size > rows.size) {
                    showInputError("有 ${parts.size} 个值，只勾选了 ${rows.size} 项")
                    return@Triple
                }
                val emptyIndex = parts.indexOfFirst { it.isBlank() }
                if (emptyIndex >= 0) {
                    showInputError("第 ${emptyIndex + 1} 项没有填写值")
                    return@Triple
                }
                val doFreeze = freeze.isChecked
                val newName = nameInput?.text?.toString()?.trim()
                val assembled = HashMap<Int, ByteArray>()
                val writes = ArrayList<Triple<SavedRow, String, ByteArray>>(rows.size)
                for ((index, row) in rows.withIndex()) {
                    val partIndex = minOf(index, parts.lastIndex)
                    val value = parts[partIndex]
                    val bytes = if (AsmKit.isAsm(value)) {
                        val encoded = assembled[partIndex] ?: AsmKit.encode(value)
                        if (encoded == null) {
                            AsmKit.suggest(m, value, row.addr, overEditor = true, onUse = { fixed ->
                                parts[partIndex] = fixed
                                input.setText(parts.joinToString(";"))
                                input.setSelection(input.length())
                            })
                            return@Triple
                        }
                        assembled[partIndex] = encoded
                        encoded
                    } else MT.encodeEditValue(row.type, value)
                    if (bytes == null || bytes.isEmpty()) {
                        showInputError("第 ${index + 1} 项的值格式错误或文本为空")
                        return@Triple
                    }
                    writes.add(Triple(row, value, bytes))
                }
                InputHistory.remember(ctx, "value", raw)
                m.dismissDialogs()
                editVersion++
                showWriteStatus("正在写入 ${rows.size} 项…")
                Thread {
                    var written = 0
                    try {
                        for ((row, value, bytes) in writes) {
                            if (OState.pid != pid) break
                            Freezer.withWriteLock<Unit> {
                                val isSaved = synchronized(OState.saved) { row in OState.saved }
                                if (isSaved && memWriteUndoable(row.addr, bytes, pid, target)) {
                                    synchronized(OState.saved) {
                                        if (OState.targetGeneration == target && row in OState.saved) {
                                            val textMode = MT.textMode(value)
                                            row.textWriteType = textMode
                                            row.textWriteSize = if (textMode != null) bytes.size else 0
                                            row.valueText = if (textMode != null) value.substring(1) else value
                                            if (newName != null) row.name = newName
                                            row.frozen = doFreeze
                                            row.frozenBytes = if (doFreeze) bytes else null
                                        }
                                    }
                                    written++
                                }
                            }
                        }
                        if (doFreeze && written > 0) Freezer.ensureStarted()
                    } finally {
                        m.onUi {
                            editVersion++
                            if (OState.targetGeneration != target) return@onUi
                            val failed = writes.size - written
                            val message = "已写入 $written/${rows.size}" +
                                (if (failed > 0) "，写入失败 $failed 项" else "")
                            showWriteStatus(message)
                            refresh()
                            onTick(force = true)
                        }
                    }
                }.start()
            }), keepOpenOnPrimary = true, themed = true,
            leftAction = jumpFromEditor(m, first.addr, pid, target))
    }

    /** P1-3：批量删除勾选的保存项。 */
    private fun batchDeleteSel() {
        if (sel.isEmpty()) { m.toast("请先勾选条目"); return }
        val n = sel.size
        synchronized(OState.saved) { OState.saved.removeAll { it.addr in sel } }
        sel.clear()
        refresh()
        m.toast("已删除 $n 条保存项")
    }

    /** 给保存地址命名/标记。 */
    private fun nameDialog(r: SavedRow) {
        val ctx = m.act
        val body = vcol(ctx)
        body.addView(tv(ctx, MT.addr(r.addr), 14f, ggAccent(ctx), true))
        val input = edit(ctx, "标记名称（如：血量/金币）", themed = true).apply { setText(r.name) }
        body.addView(input, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })
        m.dialog("标记 ${MT.addr(r.addr)}", body, listOf(
            Triple("清除", false) { r.name = ""; refresh() },
            Triple("取消", false) {},
            Triple("保存", true) {
                r.name = input.text.toString().trim()
                refresh()
            }), themed = true)
    }

    private fun editRow(row: SavedRow) {
        editValues(listOf(row), OState.pid, batch = false)
    }
}

// ── 内存页 ──

class MemoryPage(private val m: OverlayManager) : OverlayPage {

    companion object {
        @Volatile var pendingJump: Long = 0

        fun jumpTo(m: OverlayManager, addr: Long) {
            pendingJump = addr
            m.switchTab("内存")
            m.onUi { (m.pageObjs["内存"] as? MemoryPage)?.refresh() }
        }

        // 正数 N：起始地址为第一行，向下 N 行；负数 N：起始地址为最后一行，向上 |N| 行。
        @Volatile private var pendingSelStart: Long = 0
        @Volatile private var pendingSelRows: Int = 0

        fun customSelect(m: OverlayManager, startAddr: Long, rows: Int) {
            val n = if (rows == 0) 1 else rows
            val count = kotlin.math.abs(n).coerceAtMost(64)
            val baseAddr = if (n >= 0) (startAddr and -4L)
                           else ((startAddr and -4L) + (n + 1) * 4L)
            pendingSelStart = baseAddr
            pendingSelRows = count
            pendingJump = baseAddr
            m.switchTab("内存")
            m.onUi { (m.pageObjs["内存"] as? MemoryPage)?.refresh() }
        }

        private fun takePendingSel(): Pair<Long, Int>? {
            val s = pendingSelStart
            if (s == 0L) return null
            val r = pendingSelRows
            pendingSelStart = 0
            pendingSelRows = 0
            return s to r
        }
    }

    private val ctx get() = m.act
    // 连续滚动 + 右侧系统滚动条；页首/页尾各一条「地址跳转」。
    private val PAGE = 0x2000L
    private val PAGE_ROWS = (PAGE / 4).toInt()   // 2048 行（0x0000..0x1FFC）
    private var base = -1L                       // 当前页起始（0x2000 对齐）
    private val backStack = ArrayDeque<Long>()
    private val fwdStack = ArrayDeque<Long>()
    private var anchor = -1
    private val checkedAddrs = HashSet<Long>()
    private var muteChecks = false
    private lateinit var addrInput: EditText
    private lateinit var pageLabel: TextView
    private lateinit var recycler: RecyclerView
    private var memAdapter: MemAdapter? = null
    private val pageCache = HashMap<Long, MemRow>()   // 整页按块加载的行缓存
    @Volatile private var regions = emptyList<GgRegion>()
    private var loadingBase = -1L
    private var loadedBase = -1L
    private val disasmBusy = java.util.concurrent.atomic.AtomicBoolean(false)     // 已完整加载（含反汇编）的页：切页/重开悬浮窗直接复用缓存
    private var pendingScrollAddr = -1L
    // 当前视口第一行的地址：切走再回来时按它恢复位置（否则每次都回到页首）
    private var lastTopAddr = -1L
    private var highlightAddr = -1L   // 跳转目标行高亮
    private val refreshBusy = java.util.concurrent.atomic.AtomicBoolean(false)
    private lateinit var scrollTrack: android.widget.FrameLayout
    private lateinit var scrollThumb: android.view.View
    private data class MemRow(val addr: Long, val ok: Boolean, val value: Long,
                              val disasm: String, val type: String)

    override fun build(): View {
        return try {
            buildInner()
        } catch (t: Throwable) {
            val c = vcol(ctx)
            c.addView(tv(ctx, "内存页构建失败: " + (t.message ?: t.toString()),
                12f, ggError(ctx), true).apply {
                setPadding(dpc(ctx, 12), dpc(ctx, 12), dpc(ctx, 12), dpc(ctx, 12))
            })
            c
        }
    }

    private fun buildInner(): View {
        val col = vcol(ctx)
        val nav = hrow(ctx).apply { setPadding(m.dp(8), m.dp(4), m.dp(4), 0) }
        addrInput = edit(ctx, "地址 (hex)", themed = true)
        nav.addView(addrInput, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        fun addNav(icon: Int, label: String, action: () -> Unit) {
            nav.addView(actionIcon(m, icon, label, action), LinearLayout.LayoutParams(m.dp(40), m.dp(44)))
        }
        addNav(android.R.drawable.ic_media_play, "跳转到地址") {
            val addr = MT.parseHex(addrInput.text.toString())
            if (addr == null || addr < 0) m.toast("地址无效") else {
                InputHistory.remember(ctx, "address", MT.addr(addr))
                navigateTo(addr)
            }
        }
        addNav(R.drawable.ic_clock, "地址历史") { InputHistory.show(m, addrInput, "address", overEditor = false) }
        addNav(R.drawable.ic_arrow_back, "返回上个地址") { goBack() }
        addNav(R.drawable.ic_arrow_back, "前进到下个地址") { goForward() }
        (nav.getChildAt(nav.childCount - 1) as ImageView).scaleX = -1f
        col.addView(nav)

        col.addView(hrow(ctx).apply {
            setPadding(m.dp(4), 0, m.dp(4), 0)
            addTool(m, android.R.drawable.ic_menu_rotate, "刷新内存") { reloadAfterWrite() }
            addTool(m, android.R.drawable.ic_menu_save, "保存勾选") { saveChecked() }
            addTool(m, R.drawable.ic_cpu, "分配内存") { allocDialog() }
            addTool(m, android.R.drawable.ic_menu_agenda, "链接库") { libsDialog() }
            addTool(m, android.R.drawable.ic_menu_revert, "撤回选中") {
                undoSelected(m, checkedAddrs) { reloadAfterWrite() }
            }
        })
        pageLabel = tv(ctx, "加载中…", 12f, ggMuted(ctx), true).apply {
            setPadding(m.dp(8), 0, m.dp(8), m.dp(4))
        }
        col.addView(pageLabel)
        col.addView(divider(ctx), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, m.dp(1)))

        runCatching {
            recycler = RecyclerView(ctx).apply {
                layoutManager = LinearLayoutManager(ctx)
                // 关键：关掉系统滚动条。悬浮窗窗口主题里 scrollbarThumb 为 null，
                // 开启后 onDrawScrollBars 会 NPE（实测闪退：ScrollBarDrawable.mutate null）。
                isVerticalScrollBarEnabled = false
            }
            memAdapter = MemAdapter().also { recycler.adapter = it }
            recycler.addOnScrollListener(object : RecyclerView.OnScrollListener() {
                override fun onScrolled(rv: RecyclerView, dx: Int, dy: Int) {
                    syncScrollBar()
                    ensureVisibleDisasm()
                    runCatching {
                        val lm = rv.layoutManager as? LinearLayoutManager ?: return@runCatching
                        val fp = lm.findFirstVisibleItemPosition()
                        if (fp >= 1 && fp <= PAGE_ROWS) {
                            lastTopAddr = base + (fp - 1) * 4L
                        }
                    }
                }
            })
            val listRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
            listRow.addView(recycler, LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))
            // 右侧自绘滚动条：轨道 + 滑块（上下留边，全面屏圆角不会遮住）
            scrollTrack = android.widget.FrameLayout(ctx).apply {
                layoutParams = LinearLayout.LayoutParams(dpc(ctx, 14),
                    ViewGroup.LayoutParams.MATCH_PARENT).apply {
                    topMargin = dpc(ctx, 6)
                    bottomMargin = dpc(ctx, 24)
                }
                background = GradientDrawable().apply {
                    setColor(0x1A888888)
                    cornerRadius = dpc(ctx, 7).toFloat()
                }
            }
            scrollThumb = android.view.View(ctx).apply {
                background = GradientDrawable().apply {
                    setColor(0xAA9E9E9E.toInt())
                    cornerRadius = dpc(ctx, 5).toFloat()
                }
                layoutParams = android.widget.FrameLayout.LayoutParams(
                    dpc(ctx, 8), dpc(ctx, 48))
            }
            scrollTrack.addView(scrollThumb)
            scrollTrack.setOnTouchListener { _, e ->
                val th = scrollTrack.height
                if (th <= 0) return@setOnTouchListener false
                when (e.actionMasked) {
                    android.view.MotionEvent.ACTION_DOWN,
                    android.view.MotionEvent.ACTION_MOVE -> {
                        val lm = recycler.layoutManager as? LinearLayoutManager
                        val total = memAdapter?.itemCount ?: 0
                        if (lm != null && total > 1) {
                            val frac = (e.y / th).coerceIn(0f, 1f)
                            lm.scrollToPositionWithOffset(
                                (frac * (total - 1)).toInt(), 0)
                        }
                        true
                    }
                    else -> true
                }
            }
            listRow.addView(scrollTrack)
            col.addView(listRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        }.onFailure { e ->
            col.addView(tv(ctx, "内存列表初始化失败: " + (e.message ?: e.toString()),
                12f, ggError(ctx), true))
        }
        return col
    }

    private fun saveChecked() {
        if (checkedAddrs.isEmpty()) { m.toast("请先勾选内存行"); return }
        // 内存页默认按 DWORD 显示，但仍先询问要保存成哪种格式。
        val first = checkedAddrs.minOrNull() ?: return
        if (OState.pid <= 0) { m.toast("请先在选项页选择进程"); return }
        chooseMemType(m, MT.DWORD, first) { type ->
            val addrs = checkedAddrs.sorted()
            m.toast("保存中…")
            Thread {
                var n = 0
                for (addr in addrs) {
                    if (saveAddrAs(m, addr, type)) n++
                }
                m.onUi {
                    m.toast(if (n > 0) "已保存 $n 条" else "这些地址已在保存列表中")
                    m.onSavedChanged()
                }
            }.start()
        }
    }

    private fun libsDialog() {
        val pid = OState.pid
        val target = OState.targetGeneration
        if (pid <= 0) { m.toast("请先选择进程"); return }
        val body = vcol(ctx)
        val search = edit(ctx, "搜索库名或路径")
        body.addView(search)
        val status = tv(ctx, "正在读取 PID $pid 的链接库…", 12f, ggMuted(ctx))
        body.addView(status)
        val list = vcol(ctx)
        val scroll = ScrollView(ctx).apply { addView(list) }
        body.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
            .apply { topMargin = dpc(ctx, 6) })
        var libraries = emptyList<Pair<Long, String>>()
        var loaded = false
        fun render() {
            if (!loaded) return
            list.removeAllViews()
            scroll.scrollTo(0, 0)
            val query = search.text.toString().trim()
            val matches = libraries.filter { (_, path) -> path.contains(query, ignoreCase = true) }
            status.text = when {
                OState.targetGeneration != target -> "目标进程已变更，请重新打开列表"
                libraries.isEmpty() -> "未读取到链接库，请检查目标进程和 Root 授权"
                matches.isEmpty() -> "没有匹配的链接库"
                matches.size > 400 -> "匹配 ${matches.size} 项 · 显示前 400 项"
                else -> "${matches.size} / ${libraries.size} 个库"
            }
            if (OState.targetGeneration != target) return
            for ((address, path) in matches.take(400)) {
                val row = vcol(ctx).apply {
                    setPadding(0, dpc(ctx, 7), 0, dpc(ctx, 7))
                    addView(tv(ctx, "${MT.addr(address)}  ${path.substringAfterLast('/')}", 13f,
                        overlayLink(ctx), true))
                    addView(tv(ctx, path, 11f, ggMuted(ctx)))
                    setOnClickListener {
                        if (OState.targetGeneration != target) { m.toast("目标进程已变更"); return@setOnClickListener }
                        m.dismissDialogs()
                        jumpTo(m, address)
                    }
                }
                list.addView(row)
            }
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = render()
            override fun afterTextChanged(s: Editable?) = Unit
        })
        m.dialog("跳转链接库", body, listOf(Triple("关闭", true) {}), fillBody = true)
        Thread {
            val modules = runCatching { NativeBridge.engineModules(pid) }.getOrDefault("")
            val rows = modules.lineSequence().mapNotNull { line ->
                val fields = line.split(' ', limit = 2)
                val address = MT.parseHex(fields[0])?.takeIf { it > 0 } ?: return@mapNotNull null
                val path = fields.getOrNull(1)?.trim()?.removeSuffix(" (deleted)") ?: return@mapNotNull null
                val file = path.substringAfterLast('/')
                if (!file.endsWith(".so") && !file.contains(".so.")) return@mapNotNull null
                address to path
            }.distinct().toList()
            m.onUi {
                if (!body.isAttachedToWindow) return@onUi
                libraries = rows
                loaded = true
                render()
            }
        }.start()
    }

    // 分配内存页：注入器 --alloc ptrace 远程 mmap。
    private fun allocDialog() {
        if (OState.pid <= 0) { m.toast("请先在选项页选择进程"); return }
        val ctx = m.act
        val body = vcol(ctx)
        val sizeInput = edit(ctx, "大小（字节）").apply { setText("4096") }
        body.addView(sizeInput)
        val protRow = hrow(ctx)
        val boxes = mutableListOf<Pair<String, CheckBox>>()
        for (p in listOf("r", "w", "x")) {
            val cb = CheckBox(ctx).apply {
                text = p
                setTextColor(overlayForeground(ctx))
                isChecked = p != "x"
            }
            boxes.add(p to cb)
            protRow.addView(cb)
        }
        body.addView(protRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 8) })
        body.addView(tv(ctx, "分配完成后可选择跳转到新页或复制地址", 11f,
            ggMuted(ctx)).apply { setPadding(0, dpc(ctx, 6), 0, 0) })
        m.dialog("分配内存页", body, listOf(
            Triple("取消", false) {},
            Triple("分配", true) {
                val size = sizeInput.text.toString().toLongOrNull() ?: 0L
                if (size <= 0) { m.toast("大小无效"); return@Triple }
                val prot = boxes.filter { it.second.isChecked }
                    .joinToString("") { it.first }
                m.toast("分配中…")
                Thread {
                    // 并对返回地址做 memRead 校验；注入器 --alloc 的结果也要校验，
                    // 避免把错误地址当分配页（GG 里会看到别人的数据）。
                    if (!runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)) {
                        runCatching { NativeBridge.socketConnect() }
                        Thread.sleep(200)
                    }
                    // 固定 socket 名易连到旧 agent：连上后先校验 pid，不匹配直接清理并按失败处理
                    val staleAgent = !SocketUtil.verifyAgentPid(OState.pid)
                    val connected = !staleAgent &&
                        runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)

                    fun parseAddr(text: String): Long? {
                        val m = Regex("0x([0-9a-fA-F]{6,16})").findAll(text).lastOrNull()
                            ?: return null
                        return m.groupValues[1].toLongOrNull(16)
                    }
                    fun verify(a: Long): Boolean =
                        runCatching { NativeBridge.memRead(OState.pid, a, 16) }
                            .getOrNull()?.isNotEmpty() == true
                    fun tryOne(pr: String): Pair<Long?, String> {
                        val out = if (connected) {
                            runCatching { NativeBridge.socketAlloc(size, pr) }
                                .getOrDefault("ERR:socket")
                        } else {
                            runCatching { NativeBridge.allocRemote(OState.pid, size, pr) }
                                .getOrDefault("ERR:")
                        }
                        val a = parseAddr(out)
                        val okv = a != null && a > 0x1000 && verify(a)
                        android.util.Log.i("ATraceAlloc",
                            "prot=%s out=%s parsed=%s ok=%s".format(
                                pr, out.replace("\n", " | "),
                                a?.let { "0x%X".format(it) } ?: "null", okv))
                        return if (okv) a to out else null to out
                    }

                    var got: Long? = null
                    var usedProt = prot
                    var lastOut = ""
                    val tries = if (prot.contains("x"))
                        listOf(prot, prot, "rw") else listOf(prot, prot)
                    outer@ for (pr in tries) {
                        val (a, out) = tryOne(pr)
                        lastOut = out
                        if (a != null) { got = a; usedProt = pr; break@outer }
                    }
                    m.onUi {
                        val a = got
                        if (a != null) {
                            if (usedProt != prot)
                                m.toast("rwx 被系统拒绝，已降级为 $usedProt")
                            allocDoneDialog("0x%X".format(a))
                        } else {
                            m.dialog("分配失败", vcol(ctx).apply {
                                addView(tv(ctx,
                                    ("返回内容:\n" + lastOut.take(300) +
                                     "\n\n地址校验失败：该地址在目标进程不可读，可能是注入器 --alloc 返回了错误地址。" +
                                     "\n建议：先在选项页连上 agent（注入后自动连接 socket）再分配。"),
                                    12f, ggError(ctx)).apply {
                                    setTextIsSelectable(true)
                                })
                            }, listOf(Triple("关闭", true) {}))
                        }
                    }
                }.start()
            }))
    }

    private fun allocDoneDialog(addrText: String) {
        val ctx = m.act
        val body = vcol(ctx)
        body.addView(tv(ctx, "新页地址:", 13f, ggMuted(ctx)))
        body.addView(tv(ctx, addrText, 18f, ggAccent(ctx), true).apply {
            setPadding(0, dpc(ctx, 4), 0, dpc(ctx, 4))
            setOnClickListener { copyText(ctx, addrText) }
        })
        m.dialog("分配成功", body, listOf(
            Triple("复制地址", false) {
                copyText(ctx, addrText)
            },
            Triple("跳转", true) {
                base = addrText.removePrefix("0x").removePrefix("0X")
                    .toLongOrNull(16) ?: base
                refresh()
            }))
    }

    /** 目标进程退出后复位视图状态。 */
    fun onTargetCleared() {
        base = -1L
        loadedBase = -1L
        loadingBase = -1L
        checkedAddrs.clear()
        pageCache.clear()
        regions = emptyList()
        runCatching { refresh() }
    }

    private fun editRow(addr: Long, type: Int = MT.DWORD, presetText: String = "",
                        pid: Int = OState.pid, target: Long = OState.targetGeneration) {
        if (pid <= 0 || OState.pid != pid || OState.targetGeneration != target) {
            m.toast("请确认目标进程"); return
        }
        val body = vcol(ctx)
        val initial = presetText.ifEmpty {
            val length = MT.size(type)
            when (type) {
                MT.UTF8 -> ":"
                MT.UTF16 -> ";"
                else -> if (length > 0) runCatching { NativeBridge.memRead(pid, addr, length) }
                    .getOrNull()?.takeIf { it.size == length }?.let { MT.fmt(type, rawValue(it)) }.orEmpty()
                    else ""
            }
        }
        val input = ValueEditor(m, body, type, initial, onType = {
            val types = MT.all.toList() + listOf(MT.UTF8, MT.UTF16, MT.ASCII)
            val chooser = buildTypeChooser(m, type, types) { picked ->
                m.dismissDialogs()
                editRow(addr, picked, pid = pid, target = target)
            }
            m.dialog("选择数据类型", chooser, listOf(Triple("取消", false) {}),
                stackOnTop = true, themed = true)
        }).input
        m.dialog("修改 %08X ".format(addr), body, listOf(
            Triple("取消", false) {},
            Triple("写入", true) {
                val txt = input.text.toString()
                val isAsm = AsmKit.isAsm(txt)
                val bytes = if (isAsm) AsmKit.encode(txt) else MT.encodeEditValue(type, txt)
                if (bytes == null || bytes.isEmpty()) {
                    if (isAsm) {
                        AsmKit.suggest(m, txt, addr, overEditor = true, onUse = { fixed ->
                            input.setText(fixed)
                            input.setSelection(input.length())
                        })
                    } else input.error = "值格式错误或文本为空"
                    return@Triple
                }
                if (OState.pid != pid || OState.targetGeneration != target) {
                    m.toast("目标进程已变更"); return@Triple
                }
                InputHistory.remember(ctx, "value", input.text.toString())
                m.dismissDialogs()
                Thread {
                    val ok = memWriteUndoable(addr, bytes, pid, target)
                    m.onUi {
                        m.toast(if (ok) "已写入 ${bytes.size} 字节" else "写入失败")
                        if (ok && OState.pid == pid && OState.targetGeneration == target) reloadAfterWrite()
                    }
                }.start()
            }), keepOpenOnPrimary = true, themed = true)
    }

    private fun reloadAfterWrite() {
        if (refreshBusy.get()) {
            recycler.postDelayed({ if (recycler.isAttachedToWindow) reloadAfterWrite() }, 100)
            return
        }
        loadedBase = -1L
        pageCache.clear()
        refresh()
    }

    /** 当前可见的行下标范围（0 基，不含页首/页尾跳转项）。 */
    private fun visibleRowRange(): IntRange {
        val lm = recycler.layoutManager as? LinearLayoutManager ?: return 0 until 0
        val f = lm.findFirstVisibleItemPosition()
        val l = lm.findLastVisibleItemPosition()
        if (f < 0 || l < 0) return 0 until 0
        return (f - 1).coerceAtLeast(0)..(l - 1).coerceAtLeast(0)
    }

    /** 按 512B 块补齐 [fromRow,toRow] 的反汇编（懒加载：先可见区，再其余）。 */
    private fun disasmRows(wantBase: Long, fromRow: Int, toRow: Int) {
        val startOff = (fromRow * 4 / 512) * 512
        val endOff = minOf(PAGE.toInt(),
            (((toRow + 1) * 4 + 511) / 512) * 512)
        var offB = startOff
        while (offB < endOff) {
            val want = minOf(512, PAGE.toInt() - offB)
            val rb = runCatching {
                NativeBridge.memRead(OState.pid, wantBase + offB, want)
            }.getOrNull()
            if (rb != null && rb.isNotEmpty()) {
                val disMap = HashMap<Long, String>()
                val dt = runCatching {
                    NativeBridge.memDisasmBlock(wantBase + offB, rb)
                }.getOrNull().orEmpty()
                for (ln in dt.split('\n')) {
                    if (ln.isBlank()) continue
                    val f = ln.split('|')
                    if (f.size >= 3) {
                        val a2 = MT.parseHex(f[0]) ?: continue
                        disMap[a2] = f[2]
                    }
                }
                var k = 0
                while (k + 4 <= rb.size) {
                    val a2 = wantBase + offB + k
                    val old = pageCache[a2]
                    if (old != null && disMap.containsKey(a2)) {
                        pageCache[a2] = old.copy(disasm = disMap[a2] ?: old.disasm)
                    }
                    k += 4
                }
            }
            offB += 512
        }
        m.onUi { memAdapter?.notifyDataSetChanged() }
    }

    /** 滚动后如果可见行还有缺反汇编的，后台补这一段。 */
    private fun ensureVisibleDisasm() {
        val wantBase = loadedBase
        if (wantBase < 0 || pageCache.isEmpty()) return
        val vr = visibleRowRange()
        if (vr.first > vr.last) return
        var need = false
        for (r in vr.first..vr.last) {
            if (pageCache[wantBase + r * 4L]?.disasm.isNullOrEmpty()) { need = true; break }
        }
        if (!need || !disasmBusy.compareAndSet(false, true)) return
        Thread {
            try { disasmRows(wantBase, vr.first, vr.last) }
            catch (_: Throwable) { }
            finally { disasmBusy.set(false) }
        }.start()
    }

    /** 跳转定位：数据就绪后滚到目标行（立即 + post + postDelayed 三次，覆盖布局未就绪）。 */
    private fun applyJumpScroll(wantBase: Long) {
        val ps = pendingScrollAddr
        pendingScrollAddr = -1L
        m.onUi {
            val idx = if (ps >= 0)
                (((ps - wantBase) / 4L)).toInt().coerceIn(0, PAGE_ROWS - 1) else 0
            fun jumpTo() {
                runCatching {
                    (recycler.layoutManager as? LinearLayoutManager)
                        ?.scrollToPositionWithOffset(idx + 1, 0)
                }
            }
            android.util.Log.i("ATraceMem",
                "JUMP target=%X page=%X idx=%d".format(ps, wantBase, idx))
            jumpTo()
            recycler.post { jumpTo(); syncScrollBar() }
            recycler.postDelayed({ jumpTo(); syncScrollBar() }, 250)
        }
    }

    /** 按 RecyclerView 滚动位置同步右侧自绘滚动条。 */
    /** 某地址属于哪个内存区间类型（cd/ca/java/xa…）。 */
    private fun regionTypeOf(a: Long): String = regions.labelAt(a)

    private fun syncScrollBar() {
        runCatching {
            if (!this::scrollThumb.isInitialized || !this::scrollTrack.isInitialized) return
            val th = scrollTrack.height
            if (th <= 0) return
            val lm = recycler.layoutManager as? LinearLayoutManager ?: return
            val total = (memAdapter?.itemCount ?: 0).coerceAtLeast(1)
            val first = lm.findFirstVisibleItemPosition().coerceAtLeast(0)
            val last = lm.findLastVisibleItemPosition().coerceAtLeast(first)
            val vis = (last - first + 1).coerceAtLeast(1)
            val denom = (total - vis).coerceAtLeast(1)
            val frac = (first.toFloat() / denom).coerceIn(0f, 1f)
            val ph = (th * (vis.toFloat() / total)).toInt()
                .coerceIn(dpc(m.act, 40), th)
            (scrollThumb.layoutParams as android.widget.FrameLayout.LayoutParams)
                .apply { height = ph }
            scrollThumb.translationY = (th - ph).coerceAtLeast(0) * frac
        }
    }

    /** 跳转到某地址所在的页（0x2000 对齐），记录历史。 */
    fun navigateTo(addr: Long) {
        if (addr < 0) return
        MemoryPage.pendingJump = 0
        val newBase = addr and -PAGE
        pendingScrollAddr = addr
        highlightAddr = addr
        if (newBase == base) {
            runCatching { recycler.scrollToPosition(0) }
            refresh()
            return
        }
        if (base >= 0) { backStack.addLast(base); fwdStack.clear() }
        base = newBase
        refresh()
    }

    private fun goBack() {
        val prev = backStack.removeLastOrNull() ?: return m.toast("没有可返回的地址")
        if (base >= 0) fwdStack.addLast(base)
        base = prev
        pendingScrollAddr = -1
        refresh()
    }

    private fun goForward() {
        val next = fwdStack.removeLastOrNull() ?: return m.toast("没有可前进的地址")
        if (base >= 0) backStack.addLast(base)
        base = next
        pendingScrollAddr = -1
        refresh()
    }

    // ── RecyclerView 适配器（整页 2048 行 + 页首/页尾跳转行）──────────────
    private inner class RowVH(val root: LinearLayout, val cb: CheckBox,
                              val addr: TextView, val hex: TextView,
                              val value: TextView, val dis: TextView,
                              val typeTv: TextView) :
        RecyclerView.ViewHolder(root) {
        var openMenu: () -> Unit = {}
    }

    private inner class MemAdapter : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
        private val TYPE_HEAD = 0
        private val TYPE_ROW = 1
        private val TYPE_FOOT = 2
        override fun getItemCount(): Int = PAGE_ROWS + 2
        override fun getItemViewType(position: Int): Int = when (position) {
            0 -> TYPE_HEAD
            itemCount - 1 -> TYPE_FOOT
            else -> TYPE_ROW
        }
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int):
                RecyclerView.ViewHolder {
            if (viewType != TYPE_ROW) {
                val v = btn(ctx, "地址跳转 -") {
                    val target = if (viewType == TYPE_HEAD) {
                        if (base > 0) base - 4 else 0L      // 上一页最后一个地址
                    } else base + PAGE                       // 下一页起始
                    navigateTo(target)
                }
                v.layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                v.gravity = Gravity.CENTER_VERTICAL
                v.setPadding(dpc(ctx, 10), dpc(ctx, 8), dpc(ctx, 10), dpc(ctx, 8))
                v.isClickable = true
                v.isFocusable = true
                return object : RecyclerView.ViewHolder(v) {}
            }
            val cb = labelCheckBox(ctx, "", false) { }.apply { buttonTintList = ggCheckColors(ctx) }
            val address = addressText(ctx)
            val hex = tv(ctx, "", 12f, overlayForeground(ctx), true)
            val value = tv(ctx, "", 13f, ggTypeColor(ctx, MT.DWORD), true)
            val instruction = tv(ctx, "", 12f, ggAssembly(ctx), true).apply {
                isSingleLine = true
                ellipsize = android.text.TextUtils.TruncateAt.END
            }
            val region = tv(ctx, "", 11f, 0xFF54645B.toInt(), true)
            val root = vcol(ctx).apply {
                layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
            val holder = RowVH(root, cb, address, hex, value, instruction, region)
            val row = hrow(ctx).apply {
                setPadding(dpc(ctx, 8), dpc(ctx, 5), dpc(ctx, 8), dpc(ctx, 5))
                addView(cb, LinearLayout.LayoutParams(dpc(ctx, 32), ViewGroup.LayoutParams.WRAP_CONTENT))
                addView(vcol(ctx).apply {
                    addView(addressLine(ctx, address, hex))
                    addView(instruction)
                    addView(value)
                }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(addressRowTail(ctx, region) { holder.openMenu() })
            }
            root.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            root.addView(divider(ctx), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dpc(ctx, 1)))
            return holder
        }
        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
          try {
            if (holder !is RowVH) {
                val isHead = getItemViewType(position) == TYPE_HEAD
                val target = if (isHead) {
                    if (base > 0) base - 4 else 0L          // 上一页最后一个地址（GG 显示 ...FFFC）
                } else base + PAGE
                (holder.itemView as TextView).text =
                    "地址跳转 ${MT.addr(target)}（点此处翻页）"
                return
            }
            val a = base + (position - 1) * 4L
            holder.addr.text = "${MT.addr(a)}:"
            val row = pageCache[a]
            val raw = row?.takeIf { it.ok }?.value
            holder.hex.text = if (raw != null) ggBits(MT.DWORD, raw) else "—"
            holder.value.text = if (raw != null) memoryValueText(ctx, a, raw) else "—"
            val instruction = row?.disasm.orEmpty()
            holder.dis.text = instruction.uppercase()
            holder.dis.visibility = if (instruction.isBlank()) View.GONE else View.VISIBLE
            val region = regionTypeOf(a)
            holder.typeTv.text = region
            holder.typeTv.setTextColor(ggRegionColor(ctx, region))
            holder.root.setBackgroundColor(ggRowBackground(ctx, a in checkedAddrs, a == highlightAddr))
            muteChecks = true
            holder.cb.isChecked = checkedAddrs.contains(a)
            muteChecks = false
            holder.cb.setOnCheckedChangeListener { _, c ->
                if (muteChecks) return@setOnCheckedChangeListener
                if (c) { checkedAddrs.add(a); anchor = position - 1 }
                else checkedAddrs.remove(a)
                holder.root.setBackgroundColor(ggRowBackground(ctx, c, a == highlightAddr))
            }
            val pid = OState.pid
            val generation = OState.targetGeneration
            holder.root.setOnClickListener { editRow(a, pid = pid, target = generation) }
            holder.openMenu = { showRowMenu(m, a, MT.DWORD, raw, instruction) }
            holder.root.setOnLongClickListener { holder.openMenu(); true }
            holder.addr.setOnLongClickListener { holder.openMenu(); true }
          } catch (t: Throwable) {
            // 单行绑定异常不影响整个列表
          }
        }
    }

    fun refresh() {
        if (OState.pid <= 0) {
            m.onUi { pageLabel.text = "未选择进程"; memAdapter?.notifyDataSetChanged() }
            return
        }
        if (!refreshBusy.compareAndSet(false, true)) return   // 已有线程在刷新
        Thread {
          try {
            if (MemoryPage.pendingJump != 0L) {
                val target = MemoryPage.pendingJump
                MemoryPage.pendingJump = 0
                val newBase = target and -PAGE
                if (base >= 0 && base != newBase) {
                    backStack.addLast(base); fwdStack.clear()
                }
                base = newBase
                // 断点/指针/菜单跳转：页基址 0x2000 对齐，但列表要滚到目标地址
                pendingScrollAddr = target
                highlightAddr = target
            }
            if (base < 0) {
                base = runCatching { NativeBridge.memFirstAddress(OState.pid) }
                    .getOrDefault(0L)
            }
            // 重新进入页面（刷新）且没有显式跳转时，回到上次看到的位置，
            // 而不是把视图拉回页首。
            if (pendingScrollAddr < 0 && lastTopAddr >= base &&
                lastTopAddr < base + PAGE) {
                pendingScrollAddr = lastTopAddr
            }
            if (base <= 0) {
                m.onUi { pageLabel.text = "无法定位可读内存" }
                return@Thread
            }
            base = base and -PAGE
            val wantBase = base
            val focusAddress = pendingScrollAddr.takeIf { it in wantBase until (wantBase + PAGE) } ?: wantBase
            m.onUi {
                if (base == wantBase) {
                    pageLabel.text = "${MT.addr(wantBase)} – ${MT.addr(wantBase + PAGE - 1)}"
                    if (!addrInput.hasFocus()) addrInput.setText(MT.addr(focusAddress))
                }
            }
            android.util.Log.i("ATraceMem",
                "refresh rawBase=%X aligned=%X pid=%d".format(base, wantBase, OState.pid))
            loadingBase = wantBase
            // 立即显示数值+反汇编；后台只静默更新数值，不重算反汇编。
            if (wantBase == loadedBase && pageCache.isNotEmpty()) {
                m.onUi {
                    memAdapter?.notifyDataSetChanged()
                    recycler.post { syncScrollBar() }
                }
                var offB = 0
                while (offB < PAGE.toInt() && loadingBase == wantBase) {
                    val want = minOf(512, PAGE.toInt() - offB)
                    val rb = runCatching {
                        NativeBridge.memRead(OState.pid, wantBase + offB, want)
                    }.getOrNull()
                    if (rb != null && rb.isNotEmpty()) {
                        var k = 0
                        while (k + 4 <= rb.size) {
                            val a2 = wantBase + offB + k
                            var v = 0L
                            for (b in 0 until 4)
                                v = v or (((rb[k + b].toLong() and 0xFF)) shl (8 * b))
                            val oldRow = pageCache[a2]
                            pageCache[a2] = if (oldRow != null)
                                oldRow.copy(value = v, ok = true)
                            else MemRow(a2, true, v, "", "")
                            k += 4
                        }
                    }
                    offB += 512
                }
                m.onUi { memAdapter?.notifyDataSetChanged() }
                applyJumpScroll(wantBase)
                return@Thread
            }
            loadedBase = wantBase
            pageCache.clear()
            // 先本地填 0 立即显示（分配页通常就是 0，避免"空等"）
            for (i in 0 until PAGE_ROWS) {
                val a0 = wantBase + i * 4L
                pageCache[a0] = MemRow(a0, true, 0L, "", "")
            }
            m.onUi { memAdapter?.notifyDataSetChanged() }
            regions = loadGgRegions(OState.pid)
            // 正常页几十毫秒出全部数值+反汇编；失败/读不满才走下面的分块回退。
            val whole = runCatching {
                NativeBridge.memRead(OState.pid, wantBase, PAGE.toInt())
            }.getOrNull()
            if (whole != null && whole.size == PAGE.toInt()) {
                val disMap = HashMap<Long, String>()
                val dt = runCatching {
                    NativeBridge.memDisasmBlock(wantBase, whole)
                }.getOrNull().orEmpty()
                for (ln in dt.split('\n')) {
                    if (ln.isBlank()) continue
                    val f = ln.split('|')
                    if (f.size >= 3) {
                        val a2 = MT.parseHex(f[0]) ?: continue
                        disMap[a2] = f[2]
                    }
                }
                for (i in 0 until PAGE_ROWS) {
                    val off = i * 4
                    if (off + 4 > whole.size) break
                    val a2 = wantBase + i * 4L
                    var v = 0L
                    for (b in 0 until 4)
                        v = v or (((whole[off + b].toLong() and 0xFF)) shl (8 * b))
                    pageCache[a2] = MemRow(a2, true, v, disMap[a2] ?: "", "")
                }
                m.onUi {
                    memAdapter?.notifyDataSetChanged()
                    recycler.post { syncScrollBar() }
                }
                applyJumpScroll(wantBase)
                return@Thread
            }
            MemoryPage.takePendingSel()?.let { (st, cnt) ->
                for (i in 0 until cnt) checkedAddrs.add(st + i * 4L)
                pendingScrollAddr = st
            }
            m.onUi {
                memAdapter?.notifyDataSetChanged()
                val ps = pendingScrollAddr
                pendingScrollAddr = -1
                if (ps >= 0) {
                    val idx = (((ps - wantBase) / 4L)).toInt()
                        .coerceIn(0, PAGE_ROWS - 1)
                    fun jumpTo() {
                        runCatching {
                            (recycler.layoutManager as? LinearLayoutManager)
                                ?.scrollToPositionWithOffset(idx + 1, 0)
                        }
                    }
                    android.util.Log.i("ATraceMem",
                        "JUMP target=%X page=%X idx=%d highlight=%X".format(
                            ps, wantBase, idx, highlightAddr))
                    jumpTo()
                    recycler.post {
                        jumpTo(); syncScrollBar()
                        val lm = recycler.layoutManager as? LinearLayoutManager
                        android.util.Log.i("ATraceMem",
                            "JUMP(post) first=%d".format(lm?.findFirstVisibleItemPosition() ?: -99))
                    }
                    recycler.postDelayed({
                        jumpTo(); syncScrollBar()
                        val lm = recycler.layoutManager as? LinearLayoutManager
                        android.util.Log.i("ATraceMem",
                            "JUMP(+250) first=%d".format(lm?.findFirstVisibleItemPosition() ?: -99))
                    }, 250)
                } else {
                    recycler.scrollToPosition(0)
                }
            }
            // Pass1：只读数值（memRead 512B/块），块字节缓存给 Pass2 反汇编复用
            val chunkBytes = 512
            val chunkBuf = HashMap<Int, ByteArray>()
            var offB = 0
            while (offB < PAGE.toInt() && loadingBase == wantBase) {
                val want = minOf(chunkBytes, PAGE.toInt() - offB)
                val rb = runCatching {
                    NativeBridge.memRead(OState.pid, wantBase + offB, want)
                }.getOrNull()
                if (rb != null && rb.isNotEmpty()) {
                    chunkBuf[offB] = rb
                    var k = 0
                    while (k + 4 <= rb.size) {
                        val a2 = wantBase + offB + k
                        var v = 0L
                        for (b in 0 until 4)
                            v = v or (((rb[k + b].toLong() and 0xFF)) shl (8 * b))
                        pageCache[a2] = MemRow(a2, true, v, pageCache[a2]?.disasm ?: "", "")
                        k += 4
                    }
                }
                offB += chunkBytes
            }
            m.onUi {
                memAdapter?.notifyDataSetChanged()
                recycler.post { syncScrollBar() }
            }
            // Pass2：懒加载反汇编——先补当前可见区（立刻看到指令），再补齐整页
            run {
                val vr = visibleRowRange()
                if (vr.first <= vr.last) disasmRows(wantBase, vr.first, vr.last)
                disasmRows(wantBase, 0, PAGE_ROWS - 1)
            }
            m.onUi { recycler.post { syncScrollBar() } }
            offB = 0
            while (offB < PAGE.toInt() && loadingBase == wantBase) {
                val want = minOf(chunkBytes, PAGE.toInt() - offB)
                val rb = runCatching {
                    NativeBridge.memRead(OState.pid, wantBase + offB, want)
                }.getOrNull()
                if (rb != null && rb.isNotEmpty()) {
                    val disMap = HashMap<Long, String>()
                    val dt = runCatching {
                        NativeBridge.memDisasmBlock(wantBase + offB, rb)
                    }.getOrNull().orEmpty()
                    for (ln in dt.split('\n')) {
                        if (ln.isBlank()) continue
                        val f = ln.split('|')
                        if (f.size >= 3) {
                            val a2 = MT.parseHex(f[0]) ?: continue
                            disMap[a2] = f[2]
                        }
                    }
                    if (disMap.isEmpty()) {
                        val rows2 = minOf(64, want / 4)
                        val t2 = runCatching {
                            NativeBridge.memPage(OState.pid, wantBase + offB, rows2)
                        }.getOrDefault("")
                        for (ln in t2.split('\n')) {
                            val f = ln.split('|')
                            if (f.size < 5) continue
                            val a2 = MT.parseHex(f[0]) ?: continue
                            if (f[3].isNotEmpty()) disMap[a2] = f[3]
                        }
                    }
                    var k = 0
                    while (k + 4 <= rb.size) {
                        val a2 = wantBase + offB + k
                        val old = pageCache[a2]
                        if (old != null) {
                            pageCache[a2] = old.copy(disasm = disMap[a2] ?: old.disasm)
                        }
                        k += 4
                    }
                }
                offB += chunkBytes
            }
            m.onUi {
                memAdapter?.notifyDataSetChanged()
                recycler.post { syncScrollBar() }
            }
          } catch (t: Throwable) {
            m.onUi { m.toast("内存页刷新失败: " + (t.message ?: t.toString())) }
          } finally {
              refreshBusy.set(false)
              if (pendingJump != 0L) m.onUi { if (recycler.isAttachedToWindow) refresh() }
          }
        }.start()
    }
}

// ── 脚本页（Lua 脚本编辑与执行）──

class ScriptPage(private val m: OverlayManager) : OverlayPage {
    private lateinit var editor: EditText
    private lateinit var luaResult: TextView

    /** 追加文本到脚本页输出区（进程死亡日志回读等）。 */
    fun appendLogText(text: String) {
        if (!::luaResult.isInitialized) return
        val old = luaResult.text?.toString().orEmpty()
        val merged = if (old.isEmpty()) text else old + "\n" + text
        luaResult.text = if (merged.length > 200_000) merged.takeLast(200_000) else merged
    }

    /** 清空脚本页输出区。 */
    fun clearLogView() {
        if (::luaResult.isInitialized) luaResult.text = ""
    }
    // 固定高度的输出面板：竖向滚动外层 + 横向滚动内层（长行不折行，可左右滑）
    private lateinit var luaScroll: ScrollView
    private lateinit var luaHScroll: HorizontalScrollView

    private fun scriptFile(): File =
        File(m.act.filesDir, "scripts/last.lua").apply {
            parentFile?.mkdirs()
        }

    // ── 「选择脚本并执行」用到的偏好键（存 overlay 这一份，与其它设置一致）──
    // KEY_LUA_PATH：最近一次选中的脚本**完整路径**，下次打开对话框默认显示它；
    // KEY_LUA_DIR ：最近一次浏览的**目录**，当上面的文件不在了时用它当起始目录。
    // 首次使用两者都为空 → 默认 /sdcard（用户要求）。
    private fun prefs() = m.act.getSharedPreferences("overlay", Context.MODE_PRIVATE)

    private fun lastScriptPath(): String =
        prefs().getString(KEY_LUA_PATH, "") ?: ""

    private fun lastBrowseDir(): String =
        (prefs().getString(KEY_LUA_DIR, "") ?: "").ifEmpty { "/sdcard" }

    private fun saveScriptPath(p: String) {
        prefs().edit().putString(KEY_LUA_PATH, p).apply()
    }

    private fun saveBrowseDir(p: String) {
        prefs().edit().putString(KEY_LUA_DIR, p).apply()
    }

    /**
     * 是否已获得「任意文件读取」权限。
     *
     * 为什么需要它：用户要求文件浏览器**自己写**、不要调系统文件管理器（SAF）。
     * 在 Android 11+（本机是 Android 16 / targetSdk 36）上，直接按路径遍历 /sdcard
     * 只有一条合法途径 —— 用户手动授予「所有文件访问权限」。
     * Android 10 及以下仍可用运行时权限 READ_EXTERNAL_STORAGE。
     */
    private fun storageGranted(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { Environment.isExternalStorageManager() }.getOrDefault(false)
        } else {
            ContextCompat.checkSelfPermission(
                m.act, Manifest.permission.READ_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
        }

    /**
     * 引导用户授予存储权限。
     *
     * 原则（用户明确要求）：**不要什么都走 root**。没权限就明确告诉用户去给权限，
     * 给完之后直接可用 —— 而不是偷偷用 su 去读文件。
     */
    private fun requestStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // 「所有文件访问权限」只能跳到系统设置页由用户手动开，没有运行时弹窗。
            val ok = runCatching {
                m.act.startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:${m.act.packageName}")
                    )
                )
            }.isSuccess
            if (!ok) {
                // 个别 ROM 没有应用级页面，退回列表页
                runCatching {
                    m.act.startActivity(
                        Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
                    )
                }
            }
            m.toast("请在设置里开启「所有文件访问权限」，返回后再点「刷新」")
        } else {
            m.act.requestPermissions(
                arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), REQ_STORAGE
            )
        }
    }

    /** 目录里的一项：目录还是文件（用于自己画列表，不依赖任何系统选择器）。 */
    private data class FsNode(val name: String, val dir: Boolean)

    /**
     * 列出目录内容。返回 null 表示**列不出来**（没权限 / 不存在）。
     * 只用 java.io.File，不调 su —— 权限由用户授予。
     */
    private fun listDir(path: String): List<FsNode>? {
        val f = File(path)
        if (!f.isDirectory) return null
        val arr = runCatching { f.listFiles() }.getOrNull() ?: return null
        return arr.map { FsNode(it.name, it.isDirectory) }
            .sortedWith(
                compareByDescending<FsNode> { it.dir }.thenBy { it.name.lowercase() }
            )
    }

    /** 由路径推断浏览器该从哪个目录开始。 */
    private fun startDirOf(path: String): String {
        val p = path.trim()
        if (p.isEmpty()) return lastBrowseDir()
        val f = File(p)
        return when {
            f.isDirectory -> p
            f.parentFile != null -> f.parentFile!!.absolutePath
            else -> lastBrowseDir()
        }
    }

    /**
     * 「选择脚本并执行」对话框。
     *
     * 一个对话框里同时提供两种选择方式（用户要求）：
     *   1) 直接输入/粘贴路径；
     *   2) 下方的自绘文件浏览器：点目录进入、点文件选中（选中即把路径填进上面的输入框）。
     * 没有存储权限时**不降级走 root**，而是显示「授予存储权限」按钮引导用户授权。
     */
    private fun openScriptDialog() {
        val ctx = m.act
        val body = vcol(ctx)

        // 打开选择器时保留完整列表，用户点路径输入框后才请求输入焦点。
        body.isFocusableInTouchMode = true
        body.descendantFocusability = ViewGroup.FOCUS_BEFORE_DESCENDANTS

        body.addView(tv(ctx, "输入脚本路径，或在下方列表里选择（点目录进入、点文件选中）",
            12f, ggMuted(ctx)).apply {
            setPadding(0, 0, 0, dpc(ctx, 6))
        })

        val pathEdit = edit(ctx, "/sdcard/演示脚本.lua").apply {
            val init = lastScriptPath().ifEmpty { lastBrowseDir() }
            setText(init)
            setSelection(text.length)
        }
        body.addView(pathEdit, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        val dirTv = tv(ctx, "", 12f, ggAccent(ctx)).apply {
            typeface = Typeface.MONOSPACE
            setPadding(0, dpc(ctx, 8), 0, dpc(ctx, 4))
        }
        val msgTv = tv(ctx, "", 12f, ggError(ctx)).apply { visibility = View.GONE }
        val listHost = vcol(ctx)
        val listScroll = ScrollView(ctx).apply {
            addView(listHost)
            isFillViewport = true
        }

        // 当前浏览目录（点目录会改它）
        var curDir: String = startDirOf(pathEdit.text.toString())

        // 刷新列表：目录标题 + 条目 + 权限/错误提示
        fun reload() {
            listHost.removeAllViews()
            listScroll.scrollTo(0, 0)
            dirTv.text = curDir
            msgTv.visibility = View.GONE
            if (!storageGranted()) {
                msgTv.visibility = View.VISIBLE
                msgTv.text = "没有存储访问权限。请点「授予权限」在系统设置里开启" +
                        "「所有文件访问权限」，返回后再点「刷新」。"
                return
            }
            val nodes = listDir(curDir)
            if (nodes == null) {
                msgTv.visibility = View.VISIBLE
                msgTv.text = "无法列出该目录（权限不足或目录不存在）"
                return
            }
            if (nodes.isEmpty()) {
                msgTv.visibility = View.VISIBLE
                msgTv.text = "（空目录）"
                return
            }
            for (n in nodes) {
                val full = if (curDir == "/") "/${n.name}" else "$curDir/${n.name}"
                val row = TextView(ctx).apply {
                    text = if (n.dir) "▸ ${n.name}/" else "   ${n.name}"
                    textSize = 13f
                    setTextColor(if (n.dir) overlayLink(ctx) else overlayForeground(ctx))
                    typeface = Typeface.MONOSPACE
                    setPadding(dpc(ctx, 6), dpc(ctx, 7), dpc(ctx, 6), dpc(ctx, 7))
                    isClickable = true
                    setOnClickListener {
                        if (n.dir) {
                            curDir = full
                            saveBrowseDir(curDir)
                            reload()
                        } else {
                            // 手动选中文件 → 直接填入用户选择的脚本路径（用户要求）
                            pathEdit.setText(full)
                            pathEdit.setSelection(pathEdit.text.length)
                            saveScriptPath(full)
                            saveBrowseDir(curDir)
                            m.toast("已选中 ${n.name}")
                        }
                    }
                }
                listHost.addView(row, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT))
            }
        }

        body.addView(dirTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        val nav = hrow(ctx)
        nav.addView(btn(ctx, "上级目录") {
            // 存储根目录（/sdcard 或它的真实路径）再往上就是 "/"，
            // 那里列不出东西（也没有意义），直接拦下避免用户以为坏了。
            val atStorageRoot = curDir == "/sdcard" ||
                    curDir == "/storage/emulated/0" || curDir == "/storage/emulated/0/"
            val parent = File(curDir).parentFile
            when {
                atStorageRoot -> m.toast("已在存储根目录")
                parent == null -> m.toast("已经是根目录")
                else -> {
                    curDir = parent.absolutePath
                    saveBrowseDir(curDir)
                    reload()
                }
            }
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dpc(ctx, 6)
        })
        nav.addView(btn(ctx, "刷新") { reload() },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dpc(ctx, 6)
            })
        nav.addView(btn(ctx, "授予权限") { requestStoragePermission() },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        body.addView(nav, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        // 文件列表占用卡片剩余高度，是唯一的纵向滚动容器。
        listScroll.background = GradientDrawable().apply {
            setColor(overlayField(ctx))
            cornerRadius = dpc(ctx, 6).toFloat()
        }
        body.addView(listScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f).apply {
            topMargin = dpc(ctx, 6)
        })
        body.addView(msgTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpc(ctx, 6) })

        reload()

        m.dialog("打开脚本并执行", body, listOf(
            Triple("取消", false) {},
            Triple("执行", true) { runLuaFile(pathEdit.text.toString()) }
        ), fillBody = true)
        body.requestFocus()
    }

    /** 读取指定路径的脚本文件并执行（不经过 root：权限由用户授予）。 */
    private fun runLuaFile(rawPath: String) {
        val path = rawPath.trim()
        if (path.isEmpty()) {
            m.toast("请先输入或选择脚本路径")
            return
        }
        if (!storageGranted()) {
            m.toast("缺少存储权限，请先授予")
            requestStoragePermission()
            return
        }
        val f = File(path)
        if (!f.isFile) {
            m.toast("文件不存在：$path")
            return
        }
        if (f.length() > 1024L * 1024L) {
            m.toast("脚本过大（超过 1MB），拒绝执行")
            return
        }
        val text = runCatching { f.readText() }.getOrNull()
        if (text == null) {
            m.toast("读取失败：$path")
            return
        }
        // 记住这次的选择，下次打开对话框默认就是它（用户要求）
        saveScriptPath(path)
        f.parentFile?.let { saveBrowseDir(it.absolutePath) }
        // 同步到编辑框，用户能看到/接着改这次执行的脚本
        if (::editor.isInitialized) editor.setText(text)
        m.toast("已载入 ${f.name}，开始执行")
        runLua(text)
    }

    /** 编辑器和脚本文件共用执行入口，按执行时的 SO 通道状态选择运行环境。 */
    private fun runLua(script: String) {
        if (!::luaResult.isInitialized) return
        if (!scriptRunning.compareAndSet(false, true)) {
            m.toast("已有脚本正在执行")
            return
        }
        val agent = runCatching { NativeBridge.socketIsConnected() }.getOrDefault(false)
        val mode = if (agent) "目标进程" else "本地"
        luaResult.text = "[$mode] 执行中…\n"
        Thread {
            // agent 推送实时日志。本地脚本执行结束后一次性显示结果。
            val sink: (String) -> Unit = { line ->
                m.onUi {
                    if (::luaResult.isInitialized) {
                        if (luaResult.length() > 200_000) {
                            luaResult.text = "…（输出过长，已截断前段）\n"
                        }
                        luaResult.append(line + "\n")
                        luaScroll.post { runCatching { luaScroll.fullScroll(View.FOCUS_DOWN) } }
                    }
                }
            }
            if (agent) LuaOutput.subscribe(sink)
            val out = try {
                runCatching {
                    if (agent) NativeBridge.socketSendLua(script) else NativeBridge.runLuaLocal(script)
                }.getOrElse { "ERR: 执行失败（${it.message ?: it.javaClass.simpleName}）" }
            } finally {
                if (agent) LuaOutput.unsubscribe(sink)
            }
            val lines = out.split('\n')
            val shown = if (lines.size > MAX_LOG_LINES) {
                listOf("…（本次共 ${lines.size} 行，仅显示最后 $MAX_LOG_LINES 行）") +
                    lines.takeLast(MAX_LOG_LINES)
            } else lines
            val body = shown.joinToString("\n")
            // 单行过长也要截断（寄存器 dump 之类），否则横向滚动条会拉得极长
            val text = body.lineSequence()
                .map { if (it.length > MAX_LOG_LINE_LEN && !it.startsWith("CAPTURE "))
                    it.take(MAX_LOG_LINE_LEN) + " …(截断)" else it }
                .joinToString("\n")
            m.onUi {
                scriptRunning.set(false)
                if (::luaResult.isInitialized) {
                    luaResult.text = "[$mode]\n$text"
                    // 新输出后自动滚到底部（竖向），横向保持最左
                    luaScroll.post {
                        runCatching { luaScroll.fullScroll(View.FOCUS_DOWN) }
                        runCatching { luaHScroll.scrollTo(0, 0) }
                    }
                }
            }
        }.start()
    }

    /** 读 agent 日志：返回 (总数, 全部日志行)。首行是总数，其余是非破坏性读取的全部日志。 */
    private fun readLuaLogs(): Pair<Int, List<String>> {
        val raw = runCatching { NativeBridge.socketLuaLogs() }.getOrDefault("")
        if (raw.isBlank()) return 0 to emptyList()
        val all = raw.split('\n')
        val count = all.firstOrNull()?.trim()?.toIntOrNull() ?: 0
        return count to all.drop(1).filter { it.isNotBlank() }
    }

    private fun readLogWatermark(): Int = readLuaLogs().first

    override fun build(): View {
        val ctx = m.act
        val col = vcol(ctx)
        col.addView(hrow(ctx).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dpc(ctx, 8), dpc(ctx, 4), dpc(ctx, 8), 0)
            addView(tv(ctx, "Lua 脚本", 18f, overlayForeground(ctx)).apply {
                setTypeface(null, Typeface.BOLD)
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(btn(ctx, "选择脚本并执行") { openScriptDialog() },
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT))
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        val debugUi = ScriptDebugUi(m)
        col.addView(HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = true
            addView(hrow(ctx).apply {
                addView(btn(ctx, "Java Hook") { debugUi.javaHooks() })
                addView(btn(ctx, "IL2CPP") { debugUi.il2cpp() })
                addView(btn(ctx, "注入后脚本") { debugUi.autorun() })
                addView(btn(ctx, "停止 / 任务") { debugUi.executionControl() })
            })
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))

        editor = ClipboardEditText(ctx).apply {
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI
            gravity = Gravity.TOP
            minLines = 6
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextColor(overlayForeground(ctx))
            background = GradientDrawable().apply {
                setColor(overlayField(ctx))
                cornerRadius = dpc(ctx, 8).toFloat()
            }
            setPadding(dpc(ctx, 10), dpc(ctx, 8), dpc(ctx, 10), dpc(ctx, 8))
            setText(runCatching { scriptFile().readText() }.getOrDefault(
                "-- help() 查看接口分组\nprint(\"Hello, Lua!\")\n"))
        }
        val leftCol = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        leftCol.addView(ScrollView(ctx).apply {
            isFillViewport = true
            addView(editor)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        val btns = hrow(ctx).apply { setPadding(dpc(ctx, 8), dpc(ctx, 6), dpc(ctx, 8), dpc(ctx, 8)) }
        btns.addView(btn(ctx, "保存草稿") {
            runCatching { scriptFile().writeText(editor.text.toString()) }
            m.toast("已保存")
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dpc(ctx, 6)
        })
        luaResult = TextView(ctx).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(overlayForeground(ctx))
            setTextIsSelectable(true)
            // 日志一行一条、不折行：超出宽度用横向滚动查看（原来是自动换行，
            setHorizontallyScrolling(true)
            setPadding(dpc(ctx, 8), dpc(ctx, 6), dpc(ctx, 8), dpc(ctx, 6))
            text = "未连接 SO 通道时在本地运行。执行 help() 查看接口。"

        }
        luaHScroll = HorizontalScrollView(ctx).apply {
            isHorizontalScrollBarEnabled = true
            addView(luaResult, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        luaScroll = ScrollView(ctx).apply {
            isVerticalScrollBarEnabled = true
            isFillViewport = true
            addView(luaHScroll, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
        }

        val logPanel = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(overlayField(ctx))
                cornerRadius = dpc(ctx, 8).toFloat()
            }
            setPadding(dpc(ctx, 4), dpc(ctx, 4), dpc(ctx, 4), dpc(ctx, 4))
        }
        val logHeader = hrow(ctx).apply {
            addView(tv(ctx, "执行输出", 11f, ggMuted(ctx)).apply {
                setPadding(dpc(ctx, 6), 0, 0, 0)
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(btn(ctx, "复制") {
                val output = luaResult.text.toString()
                if (output.isNotEmpty() && !output.endsWith("] 执行中…\n")) copyText(ctx, output)
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = m.dp(4) })
            addView(btn(ctx, "清空") {
                if (::luaResult.isInitialized) luaResult.text = ""
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        logPanel.addView(logHeader, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT))
        logPanel.addView(luaScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        val split = SplitColumns(ctx).apply {
            setPadding(dpc(ctx, 8), dpc(ctx, 6), dpc(ctx, 8), 0)
            addView(leftCol, LinearLayout.LayoutParams(0, 0, 3f))
            addView(logPanel, LinearLayout.LayoutParams(0, 0, 2f))
        }
        col.addView(split, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        // 复制脚本：优先复制选中的片段，没有选中就复制全文。
        btns.addView(btn(ctx, "复制") {
            val sel = editor.selectionStart.coerceAtLeast(0) to
                editor.selectionEnd.coerceAtLeast(0)
            val text = if (sel.first != sel.second)
                editor.text.substring(sel.first, sel.second)
            else editor.text.toString()
            if (text.isEmpty()) {
                m.toast("脚本为空")
            } else {
                copyText(ctx, text)
                m.toast("已复制 ${text.length} 字符")
            }
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dpc(ctx, 6)
        })
        btns.addView(btn(ctx, "执行") {
            runLua(editor.text.toString())
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        leftCol.addView(btns)
        return col
    }

    private companion object {
        val scriptRunning = java.util.concurrent.atomic.AtomicBoolean(false)

        // 最近一次选择的脚本路径 / 浏览目录（持久化在 SharedPreferences("overlay")）
        const val KEY_LUA_PATH = "lua_script_path"
        const val KEY_LUA_DIR = "lua_script_dir"
        // Android 10 及以下请求 READ_EXTERNAL_STORAGE 的 requestCode
        const val REQ_STORAGE = 2001
        // 输出面板最多显示多少行 / 单行最长多少字符（避免日志无限膨胀）
        const val MAX_LOG_LINES = 300
        const val MAX_LOG_LINE_LEN = 1200
    }
}
