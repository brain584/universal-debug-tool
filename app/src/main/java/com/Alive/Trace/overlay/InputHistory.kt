package com.Alive.Trace.overlay

import android.content.Context
import android.view.Gravity
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.EditText
import android.widget.LinearLayout
import org.json.JSONArray
import org.json.JSONObject

internal object InputHistory {
    private const val LIMIT = 100
    private data class Entry(val text: String, val pinned: Boolean)

    private fun prefs(context: Context) = context.getSharedPreferences("input_history", Context.MODE_PRIVATE)

    private fun load(context: Context, key: String): List<Entry> = runCatching {
        val array = JSONArray(prefs(context).getString(key, null) ?: "[]")
        (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            Entry(item.getString("text"), item.optBoolean("pinned"))
        }
    }.getOrDefault(emptyList())

    private fun save(context: Context, key: String, entries: List<Entry>) {
        val array = JSONArray()
        val (pinned, recent) = entries.partition { it.pinned }
        for (entry in pinned + recent.take(LIMIT)) {
            array.put(JSONObject().put("text", entry.text).put("pinned", entry.pinned))
        }
        prefs(context).edit().putString(key, array.toString()).apply()
    }

    fun remember(context: Context, key: String, text: String) {
        if (text.isBlank()) return
        val entries = load(context, key)
        val previous = entries.firstOrNull { it.text == text }
        save(context, key, listOf(previous ?: Entry(text, false)) + entries.filterNot { it.text == text })
    }

    fun show(manager: OverlayManager, input: EditText, key: String, overEditor: Boolean = true) {
        val context = manager.act
        val entries = load(context, key)
        val body = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        if (entries.isEmpty()) body.addView(tv(context, "暂无历史记录", 14f, overlayForeground(context)))
        for (entry in entries) {
            val row = LinearLayout(context).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, manager.dp(6), 0, manager.dp(6))
            }
            row.addView(tv(context, entry.text, 14f, overlayForeground(context), true).apply {
                setPadding(manager.dp(6), manager.dp(8), manager.dp(8), manager.dp(8))
                setOnClickListener {
                    manager.dismissTopDialog()
                    if (input.isAttachedToWindow) {
                        input.setText(entry.text)
                        input.setSelection(input.length())
                    }
                }
            }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            row.addView(tv(context, if (entry.pinned) "取消置顶" else "置顶", 12f,
                ggAccent(context)).apply {
                setPadding(manager.dp(8), manager.dp(8), manager.dp(8), manager.dp(8))
                setOnClickListener {
                    save(context, key, entries.map {
                        if (it == entry) it.copy(pinned = !it.pinned) else it
                    })
                    manager.dismissTopDialog()
                    show(manager, input, key, overEditor)
                }
            })
            body.addView(row)
        }
        manager.dialog("历史记录", body, listOf(Triple("关闭", false) {}),
            stackOnTop = overEditor, themed = true)
    }
}
