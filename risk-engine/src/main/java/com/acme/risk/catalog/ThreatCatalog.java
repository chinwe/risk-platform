package com.acme.risk.catalog;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 威胁字典（§2.4–2.6 攻击树叶子编号）。
 * <p>规则必须引用真实威胁编号，否则不允许上线（§6.2）。这条约束的真实作用是：
 * 下线某条规则时，能回答"它挡的是哪个威胁、这个威胁还有没有别的控制点"。
 * 没有这层引用，规则会越加越多，没人敢删。
 */
public final class ThreatCatalog {

    private static final Pattern ID_FORMAT = Pattern.compile("^AT[123]-\\d+\\.\\d+$");

    private static final Set<String> KNOWN = new LinkedHashSet<>(Set.of(
            // AT1 让风控失效
            "AT1-1.1",  // 阈值探测
            "AT1-1.2",  // 时间侧信道反推
            "AT1-1.3",  // 名单白名单化
            "AT1-2.1",  // 分散撞库绕过单维度阈值
            "AT1-2.2",  // 慢速低频
            "AT1-2.3",  // IDC/代理出口
            "AT1-3.1",  // 事件字段伪造
            "AT1-3.2",  // 刷样本稀释分母
            "AT1-4.1",  // 打挂风控迫使降级放行
            // AT2 让风控误杀
            "AT2-1.1",  // 阈值过紧
            "AT2-1.2",  // 共享出口 NAT
            "AT2-2.1",  // 规则写错批量封禁
            // AT3 篡改引擎
            "AT3-1.1",  // 规则里硬编码后门账号
            "AT3-1.2",  // 表达式沙箱逃逸
            "AT3-1.3",  // ReDoS 拖垮引擎
            "AT3-1.4",  // 规则调类/IO
            "AT3-2.1",  // 名单污染
            "AT3-3.1",  // 决策快照篡改
            "AT3-4.1"   // 标签投毒
    ));

    private ThreatCatalog() {}

    public static boolean exists(String id) {
        return id != null && KNOWN.contains(id);
    }

    public static boolean formatValid(String id) {
        return id != null && ID_FORMAT.matcher(id).matches();
    }

    public static Set<String> all() {
        return Set.copyOf(KNOWN);
    }
}
