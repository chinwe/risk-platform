package catalog

type Status string

const (
	StatusDraft      Status = "DRAFT"
	StatusActive     Status = "ACTIVE"
	StatusDeprecated Status = "DEPRECATED"
)

type Type string

const (
	TypeNumber Type = "NUMBER"
	TypeString Type = "STRING"
	TypeBool   Type = "BOOL"
)

type FallbackPolicy string

const (
	FallbackPass      FallbackPolicy = "pass"
	FallbackChallenge FallbackPolicy = "challenge"
	FallbackDefault   FallbackPolicy = "default_value"
)

type Feature struct {
	Key            string
	Definition     string
	ImplType       string
	Window         string
	MinDenominator int
	Type           Type
	Status         Status
	FallbackPolicy FallbackPolicy
	FallbackValue  any
}

func (f Feature) EffectiveFallback() FallbackPolicy {
	if f.FallbackPolicy == "" {
		return FallbackPass
	}
	return f.FallbackPolicy
}

var featureRegistry = map[string]Feature{
	"login_fail_cnt_uid":        {Key: "login_fail_cnt_uid", Definition: "同账号登录失败次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"login_fail_cnt_ip":         {Key: "login_fail_cnt_ip", Definition: "同 IP 登录失败次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"login_fail_accounts_ip24":  {Key: "login_fail_accounts_ip24", Definition: "同 /24 段涉及的不同账号数", ImplType: "redis_hll", Window: "1h", MinDenominator: 5, Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackChallenge},
	"login_success_after_fails": {Key: "login_success_after_fails", Definition: "多次失败后突然成功", ImplType: "redis_hash", Window: "1h", Type: TypeBool, Status: StatusActive},
	"pwd_fail_success_ratio":    {Key: "pwd_fail_success_ratio", Definition: "失败/成功比", ImplType: "derived", Window: "1h", MinDenominator: 20, Type: TypeNumber, Status: StatusActive},
	"account_age_hours":         {Key: "account_age_hours", Definition: "账号注册时长（小时）", ImplType: "mysql_cached", Window: "lifetime", Type: TypeNumber, Status: StatusActive},
	"did_account_cnt_7d":        {Key: "did_account_cnt_7d", Definition: "同一设备关联的账号数", ImplType: "ch_mv", Window: "7d", Type: TypeNumber, Status: StatusActive},
	"did_new_for_account":       {Key: "did_new_for_account", Definition: "该设备对该账号是否首次", ImplType: "redis_set", Window: "30d", Type: TypeBool, Status: StatusActive},
	"geo_velocity_kmh":          {Key: "geo_velocity_kmh", Definition: "上次登录到本次的位移速度", ImplType: "redis_hash", Window: "lifetime", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackChallenge},
	"asn_type":                  {Key: "asn_type", Definition: "宽带/移动/IDC/代理", ImplType: "local_asn_db", Window: "lifetime", Type: TypeString, Status: StatusActive},
	"ip24_tenant_cnt_24h":       {Key: "ip24_tenant_cnt_24h", Definition: "同 /24 段涉及的租户数", ImplType: "ch_mv", Window: "24h", MinDenominator: 3, Type: TypeNumber, Status: StatusActive},
	"mfa_fail_cnt_uid":          {Key: "mfa_fail_cnt_uid", Definition: "MFA 连续失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},

	"sms_send_cnt_phone":    {Key: "sms_send_cnt_phone", Definition: "同号码发送次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"sms_send_cnt_ip":       {Key: "sms_send_cnt_ip", Definition: "同 IP 发送次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"sms_verify_ratio":      {Key: "sms_verify_ratio", Definition: "短信验证成功率", ImplType: "redis_hash", Window: "1h", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"sms_distinct_phone_ip": {Key: "sms_distinct_phone_ip", Definition: "同 IP 发送的不同号码数", ImplType: "redis_hll", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"reg_cnt_ip24":          {Key: "reg_cnt_ip24", Definition: "同 /24 段注册数", ImplType: "redis_counter", Window: "24h", Type: TypeNumber, Status: StatusActive},
	"reg_did_cnt":           {Key: "reg_did_cnt", Definition: "同设备注册数", ImplType: "redis_counter", Window: "30d", Type: TypeNumber, Status: StatusActive},

	"ticket_issue_cnt_uid":    {Key: "ticket_issue_cnt_uid", Definition: "票据签发次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"distinct_channel_uid":    {Key: "distinct_channel_uid", Definition: "同用户访问的不同通道数", ImplType: "redis_hll", Window: "1h", Type: TypeNumber, Status: StatusActive},
	"daily_export_minutes":    {Key: "daily_export_minutes", Definition: "当日导出总时长（分钟）", ImplType: "ch_mv", Window: "24h", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackChallenge},
	"role_p99_export_minutes": {Key: "role_p99_export_minutes", Definition: "同角色导出时长 P99 基线", ImplType: "ch_mv", Window: "30d", MinDenominator: 20, Type: TypeNumber, Status: StatusActive},
	"share_create_cnt_uid":    {Key: "share_create_cnt_uid", Definition: "分享创建数", ImplType: "redis_bucket_hash", Window: "24h", Type: TypeNumber, Status: StatusActive},
	"share_access_ip_spread":  {Key: "share_access_ip_spread", Definition: "单分享链接访问的 /16 离散度", ImplType: "redis_hll", Window: "lifetime", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"share_access_geo_cnt":    {Key: "share_access_geo_cnt", Definition: "单分享链接访问省份数", ImplType: "redis_hll", Window: "lifetime", MinDenominator: 10, Type: TypeNumber, Status: StatusActive},
	"p2p_ratio_uid":           {Key: "p2p_ratio_uid", Definition: "该用户 P2P 会话占比", ImplType: "ch_mv", Window: "7d", MinDenominator: 50, Type: TypeNumber, Status: StatusActive},

	"dev_cred_fail_sn":             {Key: "dev_cred_fail_sn", Definition: "同 SN 凭证失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_cred_fail_ip":             {Key: "dev_cred_fail_ip", Definition: "同 IP 设备凭证失败次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_cred_fail_distinct_sn_ip": {Key: "dev_cred_fail_distinct_sn_ip", Definition: "同 IP 尝试的不同 SN 数", ImplType: "redis_hll", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_bind_attempt_cnt_uid":     {Key: "dev_bind_attempt_cnt_uid", Definition: "同账号设备绑定/纳管尝试次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive},
	"dev_rebind_owner_changed":     {Key: "dev_rebind_owner_changed", Definition: "设备 SN 绑定归属租户/账号是否发生变更", ImplType: "device_registry", Window: "lifetime", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackChallenge},
	"dev_mtls_cert_valid":          {Key: "dev_mtls_cert_valid", Definition: "设备 mTLS 硬件证书校验是否通过", ImplType: "device_pki", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"deny_cnt_uid":                 {Key: "deny_cnt_uid", Definition: "鉴权拒绝次数", ImplType: "redis_bucket_hash", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"deny_tenant_spread_uid":       {Key: "deny_tenant_spread_uid", Definition: "被拒资源涉及的不同租户数", ImplType: "redis_set", Window: "5m", Type: TypeNumber, Status: StatusActive},
	"degraded_play_cnt_uid":        {Key: "degraded_play_cnt_uid", Definition: "降级期播放次数", ImplType: "redis_bucket_hash", Window: "1h", Type: TypeNumber, Status: StatusActive},

	"dbsc_bound":              {Key: "dbsc_bound", Definition: "会话是否绑定 DBSC", ImplType: "browser_dbsc", Window: "session", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"dpop_bound":              {Key: "dpop_bound", Definition: "请求令牌是否绑定 DPoP", ImplType: "oauth_dpop", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"session_ip_asn_changed":  {Key: "session_ip_asn_changed", Definition: "会话期间 IP/ASN 是否发生切换", ImplType: "redis_hash", Window: "session", Type: TypeBool, Status: StatusActive},
	"session_ja4_changed":     {Key: "session_ja4_changed", Definition: "会话期间 JA4 指纹是否发生变化", ImplType: "edge_ja4", Window: "session", Type: TypeBool, Status: StatusActive},
	"oauth_app_verified":      {Key: "oauth_app_verified", Definition: "OAuth 应用是否经过平台认证", ImplType: "oauth_registry", Window: "lifetime", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"oauth_high_priv_scope":   {Key: "oauth_high_priv_scope", Definition: "OAuth 请求是否包含高危权限范围", ImplType: "oauth_policy", Window: "request", Type: TypeBool, Status: StatusActive},
	"oauth_device_code_flow":  {Key: "oauth_device_code_flow", Definition: "是否为 OAuth Device Code 授权流", ImplType: "oauth_flow", Window: "request", Type: TypeBool, Status: StatusActive},
	"account_aal":             {Key: "account_aal", Definition: "账号当前身份保障等级（AAL1/AAL2/AAL3）", ImplType: "idp_profile", Window: "lifetime", Type: TypeString, Status: StatusActive},
	"recovery_aal_downgraded": {Key: "recovery_aal_downgraded", Definition: "账号恢复流程是否发生 AAL 降级", ImplType: "idp_recovery", Window: "request", Type: TypeBool, Status: StatusActive},
	"agent_tool_call_cnt_1m":  {Key: "agent_tool_call_cnt_1m", Definition: "Agent 1 分钟内工具调用次数", ImplType: "redis_bucket_hash", Window: "1m", Type: TypeNumber, Status: StatusActive},
	"agent_sensitive_tool":    {Key: "agent_sensitive_tool", Definition: "Agent 调用的目标工具是否为敏感工具", ImplType: "mcp_policy", Window: "request", Type: TypeBool, Status: StatusActive},
	"agent_delegation_depth":  {Key: "agent_delegation_depth", Definition: "AI Agent OBO 委托链深度", ImplType: "agent_obo", Window: "request", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: 0},
	"agent_scope_escalated":   {Key: "agent_scope_escalated", Definition: "AI Agent OBO 委托链是否存在越权提权", ImplType: "agent_obo", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"agent_hitl_approved":     {Key: "agent_hitl_approved", Definition: "AI Agent 敏感工具调用是否已获人工 HITL 审批通过", ImplType: "agent_hitl", Window: "5m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"ssf_session_revoked":     {Key: "ssf_session_revoked", Definition: "OpenID SSF/CAEP 会话撤销或凭证变更信号", ImplType: "ssf_signal_store", Window: "30m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"ssf_account_compromised": {Key: "ssf_account_compromised", Definition: "OpenID RISC 账号失陷高危信号", ImplType: "ssf_signal_store", Window: "30m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"reg_stage_valid":         {Key: "reg_stage_valid", Definition: "注册串行漏斗 Email->SMS 阶段令牌是否有效", ImplType: "reg_funnel", Window: "10m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"reg_captcha_required":    {Key: "reg_captcha_required", Definition: "注册发码动态滑块是否强制要求校验", ImplType: "reg_funnel", Window: "10m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: true},
	"captcha_verified":        {Key: "captcha_verified", Definition: "当前注册请求是否已通过人机滑块验证", ImplType: "captcha_verifier", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"dev_clone_suspected":          {Key: "dev_clone_suspected", Definition: "终端双轨指纹是否检测到克隆分叉或单调计数器回滚", ImplType: "device_fp", Window: "30m", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"dev_fp_similarity":            {Key: "dev_fp_similarity", Definition: "终端双轨指纹槽位加权相似度", ImplType: "device_fp", Window: "request", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: 1.0},
	"video_live_view_cnt_10m":      {Key: "video_live_view_cnt_10m", Definition: "10 分钟内视频实时拉流次数", ImplType: "redis_bucket_hash", Window: "10m", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: 0},
	"video_distinct_cam_uid_10m":   {Key: "video_distinct_cam_uid_10m", Definition: "单操作员 10 分钟内访问的不同摄像头 SN 去重数", ImplType: "redis_hll_window", Window: "10m", Type: TypeNumber, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: 0},
	"video_privacy_mask_off":       {Key: "video_privacy_mask_off", Definition: "本次操作是否包含关闭摄像头隐私遮罩", ImplType: "video_control", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"space_cross_tenant":           {Key: "space_cross_tenant", Definition: "主体所属租户与目标 Space 租户是否跨租户访问", ImplType: "space_guard", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},
	"space_installer_grant_valid":  {Key: "space_installer_grant_valid", Definition: "跨租户访问是否持有有效的客户临时 PRO 安装商授权", ImplType: "space_guard", Window: "request", Type: TypeBool, Status: StatusActive, FallbackPolicy: FallbackDefault, FallbackValue: false},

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
	"AT1-5.1": true, "AT1-5.2": true, "AT1-5.3": true, "AT1-5.4": true,
	"AT2-1.1": true, "AT2-1.2": true, "AT2-2.1": true, "AT2-3.1": true, "AT2-3.2": true,
	"AT3-1.1": true, "AT3-1.2": true, "AT3-1.3": true,
	"AT3-1.4": true, "AT3-2.1": true, "AT3-3.1": true,
	"AT3-4.1": true,
}

func ThreatExists(id string) bool {
	return knownThreats[id]
}
