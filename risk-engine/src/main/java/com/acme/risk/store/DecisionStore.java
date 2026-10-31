package com.acme.risk.store;

import com.acme.risk.model.Decision;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 决策快照存储（内存版）。
 * <p>生产应落 CH/对象存储，但接口语义不变：<b>只 append，不 update</b>。
 * 允许 update 的决策快照不能作为证据 —— 出事时无法证明"当时看到的就是这条"。
 */
public final class DecisionStore {

    private final Map<String, Decision> byId = new ConcurrentHashMap<>();
    private final int maxEntries;

    public DecisionStore(int maxEntries) {
        this.maxEntries = maxEntries;
    }

    public static DecisionStore inMemory() {
        return new DecisionStore(100_000);
    }

    public void put(Decision d) {
        if (byId.size() >= maxEntries) {
            // 骨架里用粗暴淘汰；生产应由 TTL + 分区表管理，且淘汰不得发生在保留期内
            byId.clear();
        }
        byId.put(d.decisionId(), d);
    }

    public Optional<Decision> get(String decisionId) {
        return Optional.ofNullable(byId.get(decisionId));
    }

    public int size() {
        return byId.size();
    }
}
