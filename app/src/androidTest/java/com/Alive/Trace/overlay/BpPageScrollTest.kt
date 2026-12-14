package com.Alive.Trace.overlay

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.graphics.Rect
import android.view.ContextThemeWrapper
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Real Android measurement, not a model of ScrollView/LinearLayout's measure rules.
 * No overlay permission, root, target process or native breakpoint service is needed.
 */
@RunWith(AndroidJUnit4::class)
class BpPageScrollTest {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()

    // A themed, unattached Activity avoids launching MainActivity's native/startup UI.
    // These tests build/measure the page on the UI thread, without opening a window.
    private class PageActivity(context: Context) : Activity() {
        init {
            attachBaseContext(ContextThemeWrapper(context,
                android.R.style.Theme_Material_Light_NoActionBar))
        }
    }

    private fun withPage(orientation: Int = Configuration.ORIENTATION_LANDSCAPE,
                         block: (BpPage, ScrollView, FrameLayout) -> Unit) {
        instrumentation.runOnMainSync {
            val previous = OverlayManager.instance
            // syncBpChips must not create real system overlay windows in this fixture.
            assertTrue("Run in an isolated test process with no active breakpoints",
                BpUi.snapshot().isEmpty())
            try {
                val context = instrumentation.targetContext
                val config = Configuration(context.resources.configuration).apply {
                    this.orientation = orientation
                }
                val manager = OverlayManager(PageActivity(context.createConfigurationContext(config))) {}
                val page = BpPage(manager)
                val root = page.build()
                assertTrue("The whole page, including controls, must have one scroll owner",
                    root is ScrollView)
                val scroll = root as ScrollView
                // Same content host and MATCH_PARENT child contract as switchTab().
                val host = FrameLayout(manager.act).apply {
                    addView(scroll, FrameLayout.LayoutParams(-1, -1))
                }
                block(page, scroll, host)
            } finally {
                OverlayManager.instance = previous
            }
        }
    }

    private fun measure(host: FrameLayout, widthDp: Int, heightDp: Int) {
        val width = dpc(host.context, widthDp)
        val height = dpc(host.context, heightDp)
        host.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY))
        host.layout(0, 0, width, height)
    }

    private fun descendants(view: View): List<View> = listOf(view) +
        if (view is ViewGroup) (0 until view.childCount).flatMap {
            descendants(view.getChildAt(it))
        } else emptyList()

    private fun render(page: BpPage, raw: String) {
        // Exercise production parsing/rendering without a native service or timer race.
        BpPage::class.java.getDeclaredMethod("renderHits", String::class.java).apply {
            isAccessible = true
        }.invoke(page, raw)
    }

    private fun sample(count: Int): String = (1..count).joinToString("\n") { index ->
        val regs = (0..30).joinToString(",") { "x$it=123456789ABCDEF0" }
        "${(0x1000 + index).toString(16)}|123|2000|ldr x0, [x1]|3000|4000>5000|$regs|$index|||4|4"
    }

    private fun assertReachable(scroll: ScrollView, view: View) {
        val rect = Rect(0, 0, view.width, view.height)
        scroll.offsetDescendantRectToMyCoords(view, rect)
        assertTrue("Expected view to intersect the scrolled viewport: $rect, y=${scroll.scrollY}",
            rect.bottom > scroll.scrollY && rect.top < scroll.scrollY + scroll.height)
    }

    private fun assertSingleOwnerAndReachableEnds(scroll: ScrollView) {
        val tree = descendants(scroll)
        assertEquals("No nested vertical ScrollView may steal height/gestures", 1,
            tree.count { it is ScrollView })
        val content = scroll.getChildAt(0) as LinearLayout
        val results = content.getChildAt(content.childCount - 1)
        assertEquals(ViewGroup.LayoutParams.WRAP_CONTENT, results.layoutParams.height)
        assertEquals(0f, (results.layoutParams as LinearLayout.LayoutParams).weight, 0f)
        assertTrue("Natural content height must exceed the short viewport",
            content.height > scroll.height)
        scroll.scrollTo(0, Int.MAX_VALUE)
        assertTrue("Must have a positive real Android scroll range", scroll.scrollY > 0)
        val last = descendants(results).last { it is TextView }
        assertReachable(scroll, last)
        scroll.scrollTo(0, 0)
        assertReachable(scroll, tree.first { it is TextView && it.text == "硬件断点" })
    }

    @Test fun shortLandscapeAndKeyboardSizedViewportReachControlsAndLastResult() = withPage { page, scroll, host ->
        render(page, sample(4))
        for ((width, height) in listOf(640 to 220, 640 to 96, 320 to 96)) {
            measure(host, width, height)
            assertSingleOwnerAndReachableEnds(scroll)
            val cards = descendants(scroll).filterIsInstance<HorizontalScrollView>()
                .first { (it.getChildAt(0) as? ViewGroup)?.childCount == 4 }
            cards.scrollTo(Int.MAX_VALUE, 0)
            assertTrue("Multiple hit cards must still scroll horizontally", cards.scrollX > 0)
        }
    }

    @Test fun resizeAndFreshLandscapePageKeepOneScrollOwner() {
        withPage(Configuration.ORIENTATION_PORTRAIT) { page, scroll, host ->
            render(page, sample(2))
            measure(host, 360, 640)
            measure(host, 640, 160) // Actual bounds may change before Configuration does.
            assertSingleOwnerAndReachableEnds(scroll)
        }
        withPage { page, scroll, host ->
            render(page, sample(2))
            measure(host, 640, 160) // Fresh page, as after the overlay clears its page cache.
            assertSingleOwnerAndReachableEnds(scroll)
        }
    }

    @Test fun refreshingHitsPreservesVerticalPositionAndClearingClampsIt() = withPage { page, scroll, host ->
        render(page, sample(2))
        measure(host, 640, 160)
        scroll.scrollTo(0, dpc(host.context, 60))
        val before = scroll.scrollY
        assertTrue(before > 0)
        render(page, sample(5))
        measure(host, 640, 160)
        assertEquals("Replacing only result views must not jump back to controls", before, scroll.scrollY)
        assertSingleOwnerAndReachableEnds(scroll)
        scroll.scrollTo(0, Int.MAX_VALUE)
        render(page, "")
        measure(host, 640, 160)
        assertSingleOwnerAndReachableEnds(scroll)
    }

    @Test fun anchorsNavigateBetweenControlsAndResultsWithoutFocusingInput() = withPage { page, scroll, host ->
        render(page, sample(2))
        measure(host, 640, 160)
        assertEquals(ViewGroup.FOCUS_BEFORE_DESCENDANTS, scroll.descendantFocusability)
        assertTrue(scroll.isFocusableInTouchMode)
        scroll.requestFocus()
        assertTrue("Initial focus must stay on the page, not its address editor", scroll.hasFocus())
        assertSame(scroll, scroll.findFocus())
        val tree = descendants(scroll)
        val down = tree.filterIsInstance<TextView>().first { it.text == "查看命中 ↓" }
        val up = tree.filterIsInstance<TextView>().first { it.text == "返回控制 ↑" }
        down.performClick()
        // This fixture is unattached, so advance the framework Scroller explicitly.
        android.os.SystemClock.sleep(350)
        scroll.computeScroll()
        assertTrue(scroll.scrollY > 0)
        assertReachable(scroll, up)
        render(page, sample(4)) // Dynamic result replacement must not destroy the anchors.
        measure(host, 640, 160)
        up.performClick()
        android.os.SystemClock.sleep(350)
        scroll.computeScroll()
        assertEquals(0, scroll.scrollY)
        assertReachable(scroll, down)
    }

    @Test fun verticalDragStartingOnHitCardScrollsPageNotCard() = withPage { page, scroll, host ->
        render(page, sample(4))
        measure(host, 640, 96)
        val cards = descendants(scroll).filterIsInstance<HorizontalScrollView>()
            .first { (it.getChildAt(0) as? ViewGroup)?.childCount == 4 }
        val rect = Rect(0, 0, cards.width, cards.height)
        scroll.offsetDescendantRectToMyCoords(cards, rect)
        scroll.scrollTo(0, rect.top)
        val before = scroll.scrollY
        val x = scroll.width / 2f
        val y = minOf(scroll.height - 8f, rect.top - before + cards.height / 2f)
        val downTime = android.os.SystemClock.uptimeMillis()
        fun event(action: Int, dy: Float, elapsed: Long) {
            MotionEvent.obtain(downTime, downTime + elapsed, action, x, y + dy, 0).also {
                scroll.dispatchTouchEvent(it)
                it.recycle()
            }
        }
        event(MotionEvent.ACTION_DOWN, 0f, 0)
        event(MotionEvent.ACTION_MOVE, -dpc(host.context, 24).toFloat(), 20)
        event(MotionEvent.ACTION_MOVE, -dpc(host.context, 64).toFloat(), 40)
        event(MotionEvent.ACTION_CANCEL, -dpc(host.context, 64).toFloat(), 60)
        assertTrue("Dragging upward on a card must reveal lower results", scroll.scrollY > before)
        assertEquals("A vertical drag must not consume horizontal card offset", 0, cards.scrollX)
    }
}
