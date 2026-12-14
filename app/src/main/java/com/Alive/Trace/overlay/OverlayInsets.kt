package com.Alive.Trace.overlay

import android.os.Build
import android.view.WindowInsets
import android.view.WindowManager

/**
 * Keep the expanded overlay inside the current display's safe window frame.
 *
 * WindowManager is the only inset owner: do not also pad the panel with status
 * bar/IME insets. Its fitted frame changes with rotation, system-bar visibility
 * and adjustResize, including when the Activity keeps an older configuration.
 * API 24-29 use the default non-fullscreen window policy; API 30+ explicitly fit
 * system bars and display cutouts so target-SDK/default policy changes cannot
 * place the tab strip under a status bar or a landscape navigation bar.
 */
internal fun fitOverlayPanelToSafeFrame(params: WindowManager.LayoutParams) {
    params.flags = params.flags and (
        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
            WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or
            WindowManager.LayoutParams.FLAG_LAYOUT_INSET_DECOR or
            WindowManager.LayoutParams.FLAG_FULLSCREEN or
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_OVERSCAN
        ).inv()
    params.softInputMode = (params.softInputMode and
        WindowManager.LayoutParams.SOFT_INPUT_MASK_ADJUST.inv()) or
        WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        params.layoutInDisplayCutoutMode =
            WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_NEVER
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        params.setFitInsetsTypes(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
        params.setFitInsetsSides(WindowInsets.Side.all())
        params.setFitInsetsIgnoringVisibility(false)
    }
}
