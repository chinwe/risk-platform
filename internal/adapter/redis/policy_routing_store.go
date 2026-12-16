package redis

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/chinwe/risk-platform/internal/engine"
)

const DefaultPolicyRoutingKey = "risk:policy:routing"

type PolicyRoutingStore struct {
	runner ScriptRunner
	key    string
}

func NewPolicyRoutingStore(runner ScriptRunner) *PolicyRoutingStore {
	return &PolicyRoutingStore{
		runner: runner,
		key:    DefaultPolicyRoutingKey,
	}
}

func (s *PolicyRoutingStore) Save(ctx context.Context, state engine.PolicyRoutingState) error {
	if s == nil || s.runner == nil {
		return errors.New("redis policy routing store runner not configured")
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = redisDo(ctx, s.runner, "SET", s.key, string(raw))
	return err
}

func (s *PolicyRoutingStore) Load(ctx context.Context) (engine.PolicyRoutingState, bool, error) {
	if s == nil || s.runner == nil {
		return engine.PolicyRoutingState{}, false, errors.New("redis policy routing store runner not configured")
	}
	raw, ok, err := redisGet(ctx, s.runner, s.key)
	if err != nil || !ok {
		return engine.PolicyRoutingState{}, ok, err
	}
	var state engine.PolicyRoutingState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return engine.PolicyRoutingState{}, false, err
	}
	return state, true, nil
}
