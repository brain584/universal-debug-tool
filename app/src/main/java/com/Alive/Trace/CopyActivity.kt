package com.Alive.Trace

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper

/**
 * Android 10+ 禁止后台应用读写剪贴板。这个透明 Activity 短暂
 * 进入前台后再写入剪贴板，随后立刻退出，保证复制功能始终可用。
 */
class CopyActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val text = intent?.getStringExtra(EXTRA_TEXT) ?: ""
        if (text.isNotEmpty()) {
            val ok = runCatching {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("ATrace", text))
                true
            }.getOrDefault(false)
            // 不再弹 Toast：那是最容易被看见的"闪一下"来源。只写日志。
            android.util.Log.i("ATraceCopy",
                if (ok) "copy via activity ok (${text.length} chars)"
                else "copy via activity failed")
        }
        // 立刻退出，并且不要切换动画
        Handler(Looper.getMainLooper()).post {
            runCatching { overridePendingTransition(0, 0) }
            finish()
        }
    }

    companion object {
        const val EXTRA_TEXT = "atrace_copy_text"
    }
}
