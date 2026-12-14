package com.Alive.Trace.overlay

import android.widget.LinearLayout
import android.widget.TextView

/**
 * 汇编输入支持（照 GG 的交互抄的）：前缀判断、只汇编不写入的校验、
 * 写错/没写操作数时弹「错误」对话框给出建议，点"是"回填到原输入框。
 *
 * GG 的原文：
 *   错误
 *   没有认识到 ARM64 操作码:
 *   'LDR'
 *
 *   你的意思是:
 *   'LDR W0,[PC,#0x0] ;7628DD2000 ↑'
 *   ?                                   [否] [是]
 */
object AsmKit {
    const val PREFIX = "~A8"

    /** 助记符 → 带默认操作数的完整指令（寄存器/偏移全是 0，方便改）。 */
    private val TABLE = linkedMapOf(
        "NOP" to "NOP",
        "RET" to "RET",
        "LDR" to "LDR W0, [PC,#0x0]",
        "LDRB" to "LDRB W0,[X0,#0x0]",
        "LDRH" to "LDRH W0,[X0,#0x0]",
        "LDUR" to "LDUR W0,[X0,#0x0]",
        "STR" to "STR W0,[X0,#0x0]",
        "STRB" to "STRB W0,[X0,#0x0]",
        "STRH" to "STRH W0,[X0,#0x0]",
        "MOV" to "MOV W0,#0x0",
        "MOVK" to "MOVK W0,#0x0",
        "MOVZ" to "MOVZ W0,#0x0",
        "ADD" to "ADD W0,W0,#0x0",
        "SUB" to "SUB W0,W0,#0x0",
        "AND" to "AND W0,W0,#0x1",
        "ORR" to "ORR W0,W0,#0x1",
        "CMP" to "CMP W0,W0",
        "B" to "B #4",
        "BL" to "BL #4",
        "BR" to "BR X0",
        "BLR" to "BLR X0",
        "CBZ" to "CBZ W0,#8",
        "CBNZ" to "CBNZ W0,#8",
        "TST" to "TST W0,#0x1",
        "SVC" to "SVC #0x0"
    )

    private val usableTemplates by lazy { TABLE.filterValues { check(it) == null } }

    // 手机输入法会输入波浪线、数学波浪号和小型波浪号等外形相近的字符。
    // 前缀中也允许全角空格和粘贴时夹带的零宽格式符。
    private const val PREFIX_GAP = """[\s\p{Z}\p{Cf}]*"""
    private const val TILDE = """[~\u02DC\u02F7\u2053\u223C\u223D\u223F\u301C\uFE4B\uFE4C\uFF5E]"""
    private val prefix = Regex("""^$PREFIX_GAP$TILDE$PREFIX_GAP[AaＡａ]$PREFIX_GAP[8８]$PREFIX_GAP""")

    fun isAsm(text: String): Boolean = prefix.containsMatchIn(text)

    /** 只写了前缀（没有指令本体）。 */
    fun isBare(text: String): Boolean = isAsm(text) && body(text).isEmpty()

    fun body(text: String): String = prefix.replaceFirst(text, "").trim()

    fun encode(text: String): ByteArray? {
        val instruction = body(text)
        if (instruction.isEmpty()) return null
        return runCatching { NativeBridge.asmBytes(instruction) }.getOrNull()
    }

    /** 只汇编不写入；合法返回 null，否则返回 "错误: ..."（异常也当错误，别静默通过）。 */
    fun check(item: String): String? {
        val r = runCatching { NativeBridge.asmAssemble(body(item)) }
        val text = r.getOrNull()
        if (text == null) {
            // JNI 不可用 / 抛异常：也要让用户看到提示，而不是"点了没反应"
            return "错误: 汇编器不可用(" + (r.exceptionOrNull()?.javaClass?.simpleName ?: "?") + ")"
        }
        return if (text.startsWith("OK ")) null else text
    }

    /** 取助记符（第一个空格前的部分，大写）。 */
    private fun mnemonic(text: String): String =
        body(text).trim().split(Regex("\\s+")).firstOrNull().orEmpty().uppercase()

    /** 按助记符猜一条能汇编的完整指令；不认识就返回 "". */
    fun guess(text: String): String {
        val mn = mnemonic(text)
        usableTemplates[mn]?.let { return it }
        // 前缀匹配（用户可能只敲了 "LD"/"ST" 这种）
        if (mn.isNotEmpty()) {
            usableTemplates.entries.firstOrNull { it.key.startsWith(mn) }?.let { return it.value }
        }
        return ""
    }

    private fun dpcOf(ctx: android.content.Context, dp: Int): Int =
        (dp * ctx.resources.displayMetrics.density).toInt()

    private fun label(ctx: android.content.Context, text: String, size: Float, color: Int): TextView =
        TextView(ctx).apply {
            this.text = text
            textSize = size
            setTextColor(color)
            setPadding(dpcOf(ctx, 10), dpcOf(ctx, 6), dpcOf(ctx, 10), dpcOf(ctx, 6))
        }

    /**
     * 出错时的"错误"对话框（完全照 GG）：
     *   没有认识到 ARM64 操作码: '<输入>'
     *   你的意思是: '<建议> ;<地址> ↑' ?
     * 是 → onUse(建议)；否 → onCancel()
     */
    fun suggest(m: OverlayManager, bad: String, addr: Long,
                onUse: (String) -> Unit, onCancel: (() -> Unit)? = null,
                overEditor: Boolean = false) {
        val ctx = m.act
        val bare = isBare(bad)
        val candidate = if (bare) usableTemplates["NOP"].orEmpty() else guess(bad)
        val instruction = body(bad).uppercase()
        val body = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val foreground = overlayForeground(ctx)
        body.addView(label(ctx, "没有识别到 ARM64 操作码：\n'$instruction'",
            15f, foreground))
        val buttons = if (candidate.isNotEmpty()) {
            val address = if (!bare && addr > 0) " ; %X ↑".format(addr) else ""
            body.addView(label(ctx, "你的意思是：\n'$candidate$address'\n?", 15f, foreground))
            listOf(
                Triple("否", false) { onCancel?.invoke(); Unit },
                Triple("是", true) { onUse("$PREFIX $candidate") })
        } else {
            body.addView(label(ctx, check(bad) ?: "汇编失败", 14f, foreground))
            listOf(Triple("返回编辑", true) { onCancel?.invoke(); Unit })
        }
        m.dialog("错误", body, buttons, stackOnTop = overEditor, themed = true)
    }

    /**
     * 确认前检查：合法 → true（调用方继续写）；
     * 需要用户确认建议 → 弹 GG 式「错误」框并返回 false。
     *
     * @param addr    要写入的地址（显示在建议后面，和 GG 一致）
     * @param refill  把修正后的文本回填到原输入框并重新显示（不直接写内存）
     */
    fun validateOrPrompt(m: OverlayManager, text: String, addr: Long,
                         refill: (String) -> Unit): Boolean {
        if (!isAsm(text)) return true
        if (isBare(text) || check(text) != null) {
            suggest(m, text, addr, onUse = { fixed -> refill(fixed) },
                onCancel = { refill(text) })
            return false
        }
        return true
    }
}
