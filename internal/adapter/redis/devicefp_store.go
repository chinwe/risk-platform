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
	ttl := s.profileTTLSec
	if ttl <= 0 {
		ttl = defaultDeviceFPProfileTTLSec
	}
	if err := redisSetEX(ctx, s.runner, DeviceFPProfileKey(p.TenantID, p.DeviceID), string(raw), ttl); err != nil {
		return err
	}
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
			if err := redisSAddExpire(ctx, s.runner, DeviceFPSlotIndexKey(p.TenantID, sl.slot, sl.val), p.DeviceID, ttl); err != nil {
				return err
			}
		}
	}
	return nil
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
	raw, ok, err := redisGet(ctx, s.runner, key)
	if err != nil || !ok {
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
	var slotKeys []string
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
			slotKeys = append(slotKeys, DeviceFPSlotIndexKey(t, sl.slot, sl.val))
		}
	}
	if len(slotKeys) == 0 {
		return nil, nil
	}

	var orderedIDs []string
	idToSlots := make(map[string][]string)
	for _, sk := range slotKeys {
		members, err := redisSMembers(ctx, s.runner, sk)
		if err != nil {
			return nil, err
		}
		for _, devID := range members {
			if _, exists := idToSlots[devID]; !exists {
				orderedIDs = append(orderedIDs, devID)
			}
			idToSlots[devID] = append(idToSlots[devID], sk)
		}
	}
	if len(orderedIDs) == 0 {
		return nil, nil
	}

	var out []devicefp.DeviceProfile
	for _, devID := range orderedIDs {
		raw, ok, err := redisGet(ctx, s.runner, DeviceFPProfileKey(t, devID))
		if err != nil {
			return nil, err
		}
		if !ok {
			for _, sk := range idToSlots[devID] {
				_ = redisSRem(ctx, s.runner, sk, devID)
			}
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] != '{' {
			continue
		}
		var prof devicefp.DeviceProfile
		if err := json.Unmarshal([]byte(trimmed), &prof); err != nil {
			return nil, err
		}
		out = append(out, prof)
	}
	return out, nil
}
