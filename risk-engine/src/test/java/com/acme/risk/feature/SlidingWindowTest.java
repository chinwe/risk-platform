package com.acme.risk.feature;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 滑动窗口（R-15 断言）：窗口边界不能双倍击穿。 */
class SlidingWindowTest {

    private static final long FIVE_MIN = 5 * 60_000L;

    @Test
    @DisplayName("跨界打点：4:59:50 打满后，5:00:10 仍然拒绝（固定窗口会放行）")
    void crossBoundaryNotDoubled() {
        SlidingWindow w = new SlidingWindow(FIVE_MIN, 1000);
        long t = 299_000; // 4:59:50
        for (int i = 0; i < 5; i++) {
            assertTrue(w.tryAcquire(t, 5), "第 " + (i + 1) + " 次应放行");
        }
        assertFalse(w.tryAcquire(t, 5), "第 6 次应被拒");

        long t2 = 300_010; // 5:00:10，跨越了 5 分钟边界
        assertEquals(5, w.count(t2), "旧窗口的 5 条仍在滑动窗口内");
        assertFalse(w.tryAcquire(t2, 5), "滑动窗口下第 6 次仍应被拒（这正是固定窗口会漏的地方）");
    }

    @Test
    @DisplayName("窗口滑过后自动释放")
    void releasesAfterWindow() {
        SlidingWindow w = new SlidingWindow(FIVE_MIN, 1000);
        long t = 0;
        for (int i = 0; i < 5; i++) {
            w.tryAcquire(t, 5);
        }
        assertTrue(w.tryAcquire(t + FIVE_MIN + 1, 5), "窗口已滑过，应重新放行");
        assertEquals(1, w.count(t + FIVE_MIN + 1));
    }

    @Test
    @DisplayName("计数不超过容量，且不因长期高频而内存增长")
    void boundedMemory() {
        SlidingWindow w = new SlidingWindow(FIVE_MIN, 10);
        for (int i = 0; i < 1000; i++) {
            w.tryAcquire(i, 1000);
        }
        assertEquals(10, w.count(999));
    }
}
