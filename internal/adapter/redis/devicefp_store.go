package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/devicefp"
)

const defaultDeviceFPProfileTTLSec = int64(30 * 24 * time.Hour / time.Second)

const RedisDeviceFPUpsertLua = `
local profKey = KEYS[1]
local payload = ARGV[1]
local devID = ARGV[2]
local ttlSec = tonumber(ARGV[3]) or 2592000
if ttlSec < 1 then
  ttlSec = 1
end
redis.call('SET', profKey, payload)
redis.call('EXPIRE', profKey, ttlSec)
for i = 2, #KEYS do
  redis.call('SET', KEYS[i], devID)
  redis.call('EXPIRE', KEYS[i], ttlSec)
end
return 1
`

const RedisDeviceFPGetLua = `
local val = redis.call('GET', KEYS[1])
if not val then
  return ''
end
return val
`

const RedisDeviceFPFindCandidatesLua = `
local prefix = ARGV[1]
local seen = {}
local out = {}
for i = 1, #KEYS do
  local devID = redis.call('GET', KEYS[i])
  if devID and devID ~= '' and not seen[devID] then
    seen[devID] = true
    local raw = redis.call('GET', prefix .. devID)
    if raw and raw ~= '' then
      out[#out + 1] = cjson.decode(raw)
    end
  end
end
if #out == 0 then
  return '[]'
end
return cjson.encode(out)
`

var _ devicefp.Store = (*DeviceFPStore)(nil)

type DeviceFPStore struct {
	runner        ScriptRunner
	profileTTLSec int64
}

func NewDeviceFPStore(runner ScriptRunner) *DeviceFPStore {
	return &DeviceFPStore{
		runner:        runner,
		profileTTLSec: defaultDeviceFPProfileTTLSec,
	}
}

func DeviceFPProfilePrefix(tenantID string) string {
	return fmt.Sprintf("risk:devfp:prof:%s:", devicefp.NormalizeTenant(tenantID))
}

func DeviceFPProfileKey(tenantID, deviceID string) string {
	return DeviceFPProfilePrefix(tenantID) + strings.TrimSpace(deviceID)
}

func DeviceFPSlotIndexKey(tenantID, slot, val string) string {
	return fmt.Sprintf("risk:devfp:idx:%s:%s:%s", devicefp.NormalizeTenant(tenantID), strings.TrimSpace(slot), strings.TrimSpace(val))
}

func (s *DeviceFPStore) UpsertProfile(ctx context.Context, p devicefp.DeviceProfile) error {
	if s == nil || s.runner == nil {
		return errors.New("redis devicefp runner not configured")
	}
	p.TenantID = devicefp.NormalizeTenant(p.TenantID)
	p.DeviceID = strings.TrimSpace(p.DeviceID)
	if p.DeviceID == "" {
		return devicefp.ErrInvalidRequest
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	keys := []string{DeviceFPProfileKey(p.TenantID, p.DeviceID)}
	slots := []struct {
		slot string
		val  string
	}{
		{"pop", strings.TrimSpace(p.PopJKT)},
		{"smbios", strings.TrimSpace(p.SMBIOSHash)},
		{"disk", strings.TrimSpace(p.DiskSNHash)},
		{"mguid", strings.TrimSpace(p.MachineGUIDHash)},
	}
	for _, sl := range slots {
		if sl.val != "" {
			keys = append(keys, DeviceFPSlotIndexKey(p.TenantID, sl.slot, sl.val))
		}
	}
	ttl := s.profileTTLSec
	if ttl <= 0 {
		ttl = defaultDeviceFPProfileTTLSec
	}
	_, err = s.runner.EvalInt(ctx, RedisDeviceFPUpsertLua, keys, string(raw), p.DeviceID, ttl)
	return err
}

func (s *DeviceFPStore) GetProfile(ctx context.Context, tenantID, deviceID string) (devicefp.DeviceProfile, bool, error) {
	if s == nil || s.runner == nil {
		return devicefp.DeviceProfile{}, false, errors.New("redis devicefp runner not configured")
	}
	devID := strings.TrimSpace(deviceID)
	if devID == "" {
		return devicefp.DeviceProfile{}, false, nil
	}
	key := DeviceFPProfileKey(tenantID, devID)
	raw, err := s.runner.EvalString(ctx, RedisDeviceFPGetLua, []string{key})
	if err != nil {
		return devicefp.DeviceProfile{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return devicefp.DeviceProfile{}, false, nil
	}
	var prof devicefp.DeviceProfile
	if err := json.Unmarshal([]byte(trimmed), &prof); err != nil {
		return devicefp.DeviceProfile{}, false, err
	}
	return prof, true, nil
}

func (s *DeviceFPStore) FindCandidates(ctx context.Context, tenantID string, in devicefp.FingerprintInput) ([]devicefp.DeviceProfile, error) {
	if s == nil || s.runner == nil {
		return nil, errors.New("redis devicefp runner not configured")
	}
	t := devicefp.NormalizeTenant(tenantID)
	var keys []string
	slots := []struct {
		slot string
		val  string
	}{
		{"pop", strings.TrimSpace(in.PopJKT)},
		{"smbios", strings.TrimSpace(in.SMBIOSHash)},
		{"disk", strings.TrimSpace(in.DiskSNHash)},
		{"mguid", strings.TrimSpace(in.MachineGUIDHash)},
	}
	for _, sl := range slots {
		if sl.val != "" {
			keys = append(keys, DeviceFPSlotIndexKey(t, sl.slot, sl.val))
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	raw, err := s.runner.EvalString(ctx, RedisDeviceFPFindCandidatesLua, keys, DeviceFPProfilePrefix(t))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	var out []devicefp.DeviceProfile
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, err
	}
	return out, nil
}
