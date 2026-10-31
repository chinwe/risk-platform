package com.acme.risk.feature;

/**
 * 滑动窗口（§5.3，控制点 C-04）。
 * <p>为什么必须是滑动窗口而不是固定窗口：固定窗口在窗口边界会被"双倍击穿"——
 * 4:59:50 打 5 次、5:00:10 再打 5 次，固定窗口两次都从 0 开始，限 5 次/5 分钟形同虚设。
 * 这类绕过不需要任何技巧，只要看着表打。
 * <p>生产实现是 Redis ZSET + Lua（原子性 + 跨副本）；这里是同语义的内存实现，
 * 用于单测与本地压测。两侧必须用同一套语义，否则会出现"测试通过、线上绕过"。
 */
public final class SlidingWindow {

    private final long windowMillis;
    private final int capacity;
    private final long[] ring;
    private int head;
    private int size;

    public SlidingWindow(long windowMillis, int capacity) {
        if (windowMillis <= 0) {
            throw new IllegalArgumentException("windowMillis must be positive");
        }
        this.windowMillis = windowMillis;
        this.capacity = capacity;
        this.ring = new long[capacity];
    }

    /** 当前窗口内的事件数。时间必须单调不减（调用方传系统时钟，天然满足）。 */
    public synchronized int count(long now) {
        purge(now);
        return size;
    }

    /**
     * 计数并占位：未达上限返回 true 并记录一次；已达上限返回 false 且不记录。
     * 返回 false 就是"该触发频控"的信号。
     */
    public synchronized boolean tryAcquire(long now, int limit) {
        purge(now);
        if (size >= limit) {
            return false;
        }
        ring[head] = now;
        head = (head + 1) % capacity;
        if (size < capacity) {
            size++;
        }
        return true;
    }

    private void purge(long now) {
        while (size > 0) {
            long oldest = ring[Math.floorMod(head - size, capacity)];
            if (now - oldest >= windowMillis) {
                size--;
            } else {
                break;
            }
        }
    }

    public synchronized int size() {
        return size;
    }

    public long windowMillis() {
        return windowMillis;
    }
}
