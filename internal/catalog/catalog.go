package catalog

// Status represents the lifecycle status of a registered feature.
type Status string

const (
	StatusDraft      Status = "DRAFT"
	StatusActive     Status = "ACTIVE"
	StatusDeprecated Status = "DEPRECATED"
)

// Type represents the static value type of a feature.
type Type string

const (
	TypeNumber Type = "NUMBER"
	TypeString Type = "STRING"
	TypeBool   Type = "BOOL"
)

// Feature defines a governed risk feature in the catalog.
type Feature struct {
	Key            string
	Definition     string
	ImplType       string
	Window         string
	MinDenominator int // 0 means no minimum denominator requirement
	Type           Type
	Status         Status
}

var featureRegistry = map[string]Feature{
	// 登录与凭据
	"login_fail_cnt_uid":       {Key: "login_fail_cnt_uid", Definition: "同账号登录失败次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"login_fail_cnt_ip":        {Key: "login_fail_cnt_ip", Definition: "同 IP 登录失败次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"login_fail_accounts_ip24": {Key: "login_fail_accounts_ip24", Definition: "同 /24 段涉及的不同账号数", ImplType: "redis_hll", Window: "1h", MinDenominator: 5, Type: TypeNumber, Status: StatusActive},
	"login_success_after_fails": {Key: "login_success_after_fails", Definition: "多次失败后突然成功", ImplType: "redis_hash", Window: "1h", Type: TypeBool, Status: StatusActive},
	"pwd_fail_success_ratio":   {Key: "pwd_fail_success_ratio", Definition: "失败/成功比", ImplType: "derived", Window: "1h", MinDenominator: 20, Type: TypeNumber, Status: StatusActive},
	"account_age_hours":        {Key: "account_age_hours", Definition: "账号注册时长（小时）", ImplType: "mysql_cached", Window: "lifetime", Type: TypeNumber, Status: StatusActive},
	"did_account_cnt_7d":       {Key: "did_account_cnt_7d", Definition: "同一设备关联的账号数", ImplType: "ch_mv", Window: "7d", Type: TypeNumber, Status: StatusActive},
	"did_new_for_account":      {Key: "did_new_for_account", Definition: "该设备对该账号是否首次", ImplType: "redis_set", Window: "30d", Type: TypeBool, Status: StatusActive},
	"geo_velocity_kmh":         {Key: "geo_velocity_kmh", Definition: "上次登录到本次的位移速度", ImplType: "redis_hash", Window: "lifetime", Type: TypeNumber, Status: StatusActive},
	"asn_type":                 {Key: "asn_type", Definition: "宽带/移动/IDC/代理", ImplType: "local_asn_db", Window: "lifetime", Type: TypeString, Status: StatusActive},
	"ip24_tenant_cnt_24h":      {Key: "ip24_tenant_cnt_24h", Definition: "同 /24 段涉及的租户数", ImplType: "ch_mv", Window: "24h", MinDenominator: 3, Type: TypeNumber, Status: StatusActive},
	"mfa_fail_cnt_uid":         {Key: "mfa_fail_cnt_uid", Definition: "MFA 连续失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},

	// 短信与注册
	"sms_send_cnt_phone":    {Key: "sms_send_cnt_phone", Definition: "同号码发送次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"sms_send_cnt_ip":       {Key: "sms_send_cnt_ip", Definition: "同 IP 发送次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"sms_verify_ratio":      {Key: "sms_verify_ratio", Definition: "短信验证成功率", ImplType: "redis_hash", Window: "1h", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"sms_distinct_phone_ip": {Key: "sms_distinct_phone_ip", Definition: "同 IP 发送的不同号码数", ImplType: "redis_hll", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"reg_cnt_ip24":          {Key: "reg_cnt_ip24", Definition: "同 /24 段注册数", ImplType: "redis_counter", Window: "24h", Type: TypeNumber, Status: StatusActive},
	"reg_did_cnt":           {Key: "reg_did_cnt", Definition: "同设备注册数", ImplType: "redis_counter", Window: "30d", Type: TypeNumber, Status: StatusActive},

	// 视频与外带
	"ticket_issue_cnt_uid":    {Key: "ticket_issue_cnt_uid", Definition: "票据签发次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"distinct_channel_uid":    {Key: "distinct_channel_uid", Definition: "同用户访问的不同通道数", ImplType: "redis_hll", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"daily_export_minutes":    {Key: "daily_export_minutes", Definition: "当日导出总时长（分钟）", ImplType: "ch_mv", Window: "24h", Type: TypeNumber, Status: StatusActive},
	"role_p99_export_minutes": {Key: "role_p99_export_minutes", Definition: "同角色导出时长 P99 基线", ImplType: "ch_mv", Window: "30d", MinDenominator: 20, Type: TypeNumber, Status: StatusActive},
	"share_create_cnt_uid":    {Key: "share_create_cnt_uid", Definition: "分享创建数", ImplType: "redis_bucket_hash", Window: "24h", Type: TypeNumber, Status: StatusActive},
	"share_access_ip_spread":  {Key: "share_access_ip_spread", Definition: "单分享链接访问的 /16 离散度", ImplType: "redis_hll", Window: "lifetime", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"share_access_geo_cnt":    {Key: "share_access_geo_cnt", Definition: "单分享链接访问省份数", ImplType: "redis_hll", Window: "lifetime", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"p2p_ratio_uid":           {Key: "p2p_ratio_uid", Definition: "该用户 P2P 会话占比", ImplType: "ch_mv", Window: "7d", MinDenominator: 50, Type: TypeNumber, Status: StatusActive},

	// 设备与鉴权
	"dev_cred_fail_sn":             {Key: "dev_cred_fail_sn", Definition: "同 SN 凭证失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_cred_fail_ip":             {Key: "dev_cred_fail_ip", Definition: "同 IP 设备凭证失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_cred_fail_distinct_sn_ip": {Key: "dev_cred_fail_distinct_sn_ip", Definition: "同 IP 尝试的不同 SN 数", ImplType: "redis_hll", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"deny_cnt_uid":                 {Key: "deny_cnt_uid", Definition: "鉴权拒绝次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"deny_tenant_spread_uid":       {Key: "deny_tenant_spread_uid", Definition: "被拒资源涉及的不同租户数", ImplType: "redis_set", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"degraded_play_cnt_uid":        {Key: "degraded_play_cnt_uid", Definition: "降级期播放次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},

	// 已下线特征，用于验证"引用即编译失败"
	"legacy_ip_reputation": {Key: "legacy_ip_reputation", Definition: "旧版 IP 信誉分（已下线）", ImplType: "mysql_cached", Window: "lifetime", Type: TypeNumber, Status: StatusDeprecated},
}

func FindFeature(key string) (Feature, bool) {
	f, ok := featureRegistry[key]
	return f, ok
}

func IsFeatureActive(key string) bool {
	f, ok := featureRegistry[key]
	return ok && f.Status == StatusActive
}

func AllFeatures() map[string]Feature {
	out := make(map[string]Feature, len(featureRegistry))
	for k, v := range featureRegistry {
		out[k] = v
	}
	return out
}

var knownThreats = map[string]bool{
	"AT1-1.1": true, "AT1-1.2": true, "AT1-1.3": true,
	"AT1-2.1": true, "AT1-2.2": true, "AT1-2.3": true,
	"AT1-3.1": true, "AT1-3.2": true, "AT1-4.1": true,
	"AT2-1.1": true, "AT2-1.2": true, "AT2-2.1": true,
	"AT3-1.1": true, "AT3-1.2": true, "AT3-1.3": true,
	"AT3-1.4": true, "AT3-2.1": true, "AT3-3.1": true,
	"AT3-4.1": true,
}

func ThreatExists(id string) bool {
	return knownThreats[id]
}
