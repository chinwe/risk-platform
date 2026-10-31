package com.acme.risk.catalog;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 特征字典（§5.2.5）。特征不是代码里的魔法字符串。
 * <p>两个治理点在这里落地：
 * <ol>
 *   <li>{@code status != ACTIVE} 的特征不得出现在 active 规则里 —— 编译期拦截。
 *       不拦的后果是"规则引用已下线特征 → 运行时返回 null → 规则永不命中"，
 *       而这在监控上与"今天没人攻击"完全一样。</li>
 *   <li>声明 {@code minDenominator} 的特征，比值类计算在分母不足时必须返回 null 而不是 0。
 *       返回 0 会把"新用户第一次发短信"判成"只发不验"。</li>
 * </ol>
 */
public final class FeatureCatalog {

    public enum Status { DRAFT, ACTIVE, DEPRECATED }

    public enum Type { NUMBER, STRING, BOOL }

    public record Feature(String key, String definition, String implType, String window,
                          Integer minDenominator, Type type, Status status) {}

    private static final Map<String, Feature> REGISTRY = new LinkedHashMap<>();

    private static void put(String key, String def, String impl, String window,
                            Integer minDenom, Type type, Status status) {
        REGISTRY.put(key, new Feature(key, def, impl, window, minDenom, type, status));
    }

    static {
        // 登录与凭据
        put("login_fail_cnt_uid", "同账号登录失败次数", "redis_zset", "5m", null, Type.NUMBER, Status.ACTIVE);
        put("login_fail_cnt_ip", "同 IP 登录失败次数", "redis_zset", "5m", null, Type.NUMBER, Status.ACTIVE);
        put("login_fail_accounts_ip24", "同 /24 段涉及的不同账号数", "redis_hll", "1h", 5, Type.NUMBER, Status.ACTIVE);
        put("login_success_after_fails", "多次失败后突然成功", "redis_hash", "1h", null, Type.BOOL, Status.ACTIVE);
        put("pwd_fail_success_ratio", "失败/成功比", "derived", "1h", 20, Type.NUMBER, Status.ACTIVE);
        put("account_age_hours", "账号注册时长（小时）", "mysql_cached", "lifetime", null, Type.NUMBER, Status.ACTIVE);
        put("did_account_cnt_7d", "同一设备关联的账号数", "ch_mv", "7d", null, Type.NUMBER, Status.ACTIVE);
        put("did_new_for_account", "该设备对该账号是否首次", "redis_set", "30d", null, Type.BOOL, Status.ACTIVE);
        put("geo_velocity_kmh", "上次登录到本次的位移速度", "redis_hash", "lifetime", null, Type.NUMBER, Status.ACTIVE);
        put("asn_type", "宽带/移动/IDC/代理", "local_asn_db", "lifetime", null, Type.STRING, Status.ACTIVE);
        put("ip24_tenant_cnt_24h", "同 /24 段涉及的租户数", "ch_mv", "24h", 3, Type.NUMBER, Status.ACTIVE);
        put("mfa_fail_cnt_uid", "MFA 连续失败次数", "redis_zset", "10m", null, Type.NUMBER, Status.ACTIVE);

        // 短信与注册
        put("sms_send_cnt_phone", "同号码发送次数", "redis_zset", "1h", null, Type.NUMBER, Status.ACTIVE);
        put("sms_send_cnt_ip", "同 IP 发送次数", "redis_zset", "1h", null, Type.NUMBER, Status.ACTIVE);
        put("sms_verify_ratio", "短信验证成功率", "redis_hash", "1h", 10, Type.NUMBER, Status.ACTIVE);
        put("sms_distinct_phone_ip", "同 IP 发送的不同号码数", "redis_hll", "1h", null, Type.NUMBER, Status.ACTIVE);
        put("reg_cnt_ip24", "同 /24 段注册数", "redis_counter", "24h", null, Type.NUMBER, Status.ACTIVE);
        put("reg_did_cnt", "同设备注册数", "redis_counter", "30d", null, Type.NUMBER, Status.ACTIVE);

        // 视频与外带
        put("ticket_issue_cnt_uid", "票据签发次数", "redis_zset", "1h", null, Type.NUMBER, Status.ACTIVE);
        put("distinct_channel_uid", "同用户访问的不同通道数", "redis_hll", "1h", null, Type.NUMBER, Status.ACTIVE);
        put("daily_export_minutes", "当日导出总时长（分钟）", "ch_mv", "24h", null, Type.NUMBER, Status.ACTIVE);
        put("role_p99_export_minutes", "同角色导出时长 P99 基线", "ch_mv", "30d", 20, Type.NUMBER, Status.ACTIVE);
        put("share_create_cnt_uid", "分享创建数", "redis_zset", "24h", null, Type.NUMBER, Status.ACTIVE);
        put("share_access_ip_spread", "单分享链接访问的 /16 离散度", "redis_hll", "lifetime", 10, Type.NUMBER, Status.ACTIVE);
        put("share_access_geo_cnt", "单分享链接访问省份数", "redis_hll", "lifetime", 10, Type.NUMBER, Status.ACTIVE);
        put("p2p_ratio_uid", "该用户 P2P 会话占比", "ch_mv", "7d", 50, Type.NUMBER, Status.ACTIVE);

        // 设备与鉴权
        put("dev_cred_fail_sn", "同 SN 凭证失败次数", "redis_zset", "10m", null, Type.NUMBER, Status.ACTIVE);
        put("dev_cred_fail_ip", "同 IP 设备凭证失败次数", "redis_zset", "10m", null, Type.NUMBER, Status.ACTIVE);
        put("dev_cred_fail_distinct_sn_ip", "同 IP 尝试的不同 SN 数", "redis_hll", "10m", null, Type.NUMBER, Status.ACTIVE);
        put("deny_cnt_uid", "鉴权拒绝次数", "redis_zset", "5m", null, Type.NUMBER, Status.ACTIVE);
        put("deny_tenant_spread_uid", "被拒资源涉及的不同租户数", "redis_set", "5m", null, Type.NUMBER, Status.ACTIVE);
        put("degraded_play_cnt_uid", "降级期播放次数", "redis_zset", "1h", null, Type.NUMBER, Status.ACTIVE);

        // 一个已下线特征，用于验证"引用即编译失败"
        put("legacy_ip_reputation", "旧版 IP 信誉分（已下线）", "mysql_cached", "lifetime", null, Type.NUMBER, Status.DEPRECATED);
    }

    private FeatureCatalog() {}

    public static Optional<Feature> find(String key) {
        return Optional.ofNullable(REGISTRY.get(key));
    }

    public static boolean isActive(String key) {
        Feature f = REGISTRY.get(key);
        return f != null && f.status() == Status.ACTIVE;
    }

    public static Type typeOf(String key) {
        Feature f = REGISTRY.get(key);
        return f == null ? null : f.type();
    }

    public static Integer minDenominator(String key) {
        Feature f = REGISTRY.get(key);
        return f == null ? null : f.minDenominator();
    }

    public static List<String> activeKeys() {
        return REGISTRY.values().stream()
                .filter(f -> f.status() == Status.ACTIVE)
                .map(Feature::key)
                .toList();
    }

    public static Map<String, Feature> all() {
        return Map.copyOf(REGISTRY);
    }
}
