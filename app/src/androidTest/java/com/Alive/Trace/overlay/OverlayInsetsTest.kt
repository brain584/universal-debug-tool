package com.Alive.Trace.overlay

import android.os.Build
import android.view.WindowInsets
import android.view.WindowManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Window policy tests run on every supported device (API 24+), without overlay permission.
 * An actual WindowManager/bar/cutout/IME integration still needs a device smoke test.
 */
@RunWith(AndroidJUnit4::class)
class OverlayInsetsTest {
    @Test fun removesFullDisplayFlagsButKeepsInputAndWindowBehavior() {
        val params = WindowManager.LayoutParams().apply {
            flags = WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or
                WindowManager.LayoutParams.FLAG_FULLSCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_INSET_DECOR or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_OVERSCAN or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_SECURE
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN or
                WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN
        }
        fitOverlayPanelToSafeFrame(params)
        assertEquals(WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
            WindowManager.LayoutParams.FLAG_SECURE, params.flags)
        assertEquals(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE,
            params.softInputMode and WindowManager.LayoutParams.SOFT_INPUT_MASK_ADJUST)
        assertEquals(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN,
            params.softInputMode and WindowManager.LayoutParams.SOFT_INPUT_MASK_STATE)
    }

    @Test fun safeFrameFitsAllEdgesAndCutoutWithoutFittingImeTwice() {
        val params = WindowManager.LayoutParams()
        fitOverlayPanelToSafeFrame(params)
        if (Build.VERSION.SDK_INT >= 28) {
            assertEquals(WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_NEVER,
                params.layoutInDisplayCutoutMode)
        }
        if (Build.VERSION.SDK_INT >= 30) {
            assertEquals(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                params.fitInsetsTypes)
            assertEquals(WindowInsets.Side.all(), params.fitInsetsSides)
            assertFalse(params.isFitInsetsIgnoringVisibility)
            assertEquals("IME is handled by adjustResize, not an additional fitted inset", 0,
                params.fitInsetsTypes and WindowInsets.Type.ime())
        }
    }

    @Test fun reapplyingAfterRotationIsIdempotentAndKeepsMatchParentDimensions() {
        val params = WindowManager.LayoutParams().apply {
            width = WindowManager.LayoutParams.MATCH_PARENT
            height = WindowManager.LayoutParams.MATCH_PARENT
        }
        fitOverlayPanelToSafeFrame(params)
        val flags = params.flags
        val input = params.softInputMode
        repeat(4) { fitOverlayPanelToSafeFrame(params) }
        assertEquals(flags, params.flags)
        assertEquals(input, params.softInputMode)
        assertEquals(WindowManager.LayoutParams.MATCH_PARENT, params.width)
        assertEquals(WindowManager.LayoutParams.MATCH_PARENT, params.height)
        // No cached portrait status-bar height or orientation-dependent offsets.
        assertEquals(0, params.x)
        assertEquals(0, params.y)
    }
}
