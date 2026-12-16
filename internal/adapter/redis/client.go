package redis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/rueidis"
)

type ScriptRunner interface {
	EvalInt(ctx context.Context, script string, keys []string, args ...any) (int64, error)
	EvalString(ctx context.Context, script string, keys []string, args ...any) (string, error)
	Ping(ctx context.Context) error
}

type CommandRunner interface {
	Do(ctx context.Context, args ...string) (any, error)
}

type Client struct {
	addrs       []string
	password    string
	dialTimeout time.Duration

	mu      sync.Mutex
	raw     rueidis.Client
	closed  bool
	scripts sync.Map
}

func NewClient(addr, password string, dialTimeout time.Duration) *Client {
	if dialTimeout <= 0 {
		dialTimeout = 500 * time.Millisecond
	}
	return &Client{
		addrs:       parseSeedAddrs(addr),
		password:    password,
		dialTimeout: dialTimeout,
	}
}

func parseSeedAddrs(addr string) []string {
	parts := strings.Split(addr, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c *Client) ensureClient() (rueidis.Client, error) {
	if c == nil {
		return nil, errors.New("redis client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("redis client is closed")
	}
	if c.raw != nil {
		return c.raw, nil
	}
	if len(c.addrs) == 0 {
		return nil, errors.New("redis address is empty")
	}
	writeTimeout := c.dialTimeout
	if writeTimeout < 2*time.Second {
		writeTimeout = 2 * time.Second
	}
	raw, err := rueidis.NewClient(rueidis.ClientOption{
		InitAddress:      append([]string(nil), c.addrs...),
		Password:         c.password,
		Dialer:           net.Dialer{Timeout: c.dialTimeout},
		ConnWriteTimeout: writeTimeout,
		DisableCache:     true,
	})
	if err != nil {
		return nil, err
	}
	c.raw = raw
	return raw, nil
}

func (c *Client) Raw() rueidis.Client {
	raw, err := c.ensureClient()
	if err != nil {
		return nil
	}
	return raw
}

func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	raw := c.raw
	c.raw = nil
	c.mu.Unlock()

	if raw != nil {
		raw.Close()
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	raw, err := c.ensureClient()
	if err != nil {
		return err
	}
	return raw.Do(ctx, raw.B().Ping().Build()).Error()
}

func (c *Client) Do(ctx context.Context, args ...string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("redis command is empty")
	}
	raw, err := c.ensureClient()
	if err != nil {
		return nil, err
	}
	res := raw.Do(ctx, buildRueidisCmd(raw, args))
	if err := res.Error(); err != nil {
		if rueidis.IsRedisNil(err) {
			return nil, nil
		}
		return nil, err
	}
	msg, err := res.ToMessage()
	if err != nil {
		if rueidis.IsRedisNil(err) {
			return nil, nil
		}
		return nil, err
	}
	return redisMessageToAny(msg)
}

func (c *Client) EvalInt(ctx context.Context, script string, keys []string, args ...any) (int64, error) {
	raw, err := c.ensureClient()
	if err != nil {
		return 0, err
	}
	strArgs := make([]string, len(args))
	for i, a := range args {
		strArgs[i] = fmt.Sprint(a)
	}
	res := c.luaScript(script).Exec(ctx, raw, keys, strArgs)
	if err := res.Error(); err != nil {
		return 0, err
	}
	msg, err := res.ToMessage()
	if err != nil {
		return 0, err
	}
	if msg.IsInt64() {
		return msg.ToInt64()
	}
	if msg.IsString() {
		s, err := msg.ToString()
		if err != nil {
			return 0, err
		}
		n, parseErr := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if parseErr != nil {
			return 0, fmt.Errorf("redis eval non-integer reply %q: %w", s, parseErr)
		}
		return n, nil
	}
	return 0, fmt.Errorf("redis eval unexpected reply type %T", msg)
}

func (c *Client) EvalString(ctx context.Context, script string, keys []string, args ...any) (string, error) {
	raw, err := c.ensureClient()
	if err != nil {
		return "", err
	}
	strArgs := make([]string, len(args))
	for i, a := range args {
		strArgs[i] = fmt.Sprint(a)
	}
	res := c.luaScript(script).Exec(ctx, raw, keys, strArgs)
	if err := res.Error(); err != nil {
		if rueidis.IsRedisNil(err) {
			return "", nil
		}
		return "", err
	}
	msg, err := res.ToMessage()
	if err != nil {
		if rueidis.IsRedisNil(err) {
			return "", nil
		}
		return "", err
	}
	if msg.IsNil() {
		return "", nil
	}
	if msg.IsString() {
		return msg.ToString()
	}
	if msg.IsInt64() {
		n, err := msg.ToInt64()
		if err != nil {
			return "", err
		}
		return strconv.FormatInt(n, 10), nil
	}
	return "", fmt.Errorf("redis eval unexpected string reply type %T", msg)
}

func (c *Client) luaScript(script string) *rueidis.Lua {
	if v, ok := c.scripts.Load(script); ok {
		return v.(*rueidis.Lua)
	}
	l := rueidis.NewLuaScript(script)
	actual, _ := c.scripts.LoadOrStore(script, l)
	return actual.(*rueidis.Lua)
}

func redisMessageToAny(msg rueidis.RedisMessage) (any, error) {
	if msg.IsNil() {
		return nil, nil
	}
	if msg.IsString() {
		return msg.ToString()
	}
	if msg.IsInt64() {
		return msg.ToInt64()
	}
	if msg.IsArray() {
		items, err := msg.ToArray()
		if err != nil {
			return nil, err
		}
		out := make([]any, len(items))
		for i, item := range items {
			v, err := redisMessageToAny(item)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	}
	return msg.ToAny()
}

func redisDo(ctx context.Context, runner ScriptRunner, args ...string) (any, error) {
	cr, ok := runner.(CommandRunner)
	if !ok {
		return nil, errors.New("redis runner does not support direct commands")
	}
	return cr.Do(ctx, args...)
}

func redisGet(ctx context.Context, runner ScriptRunner, key string) (string, bool, error) {
	reply, err := redisDo(ctx, runner, "GET", key)
	if err != nil {
		return "", false, err
	}
	if reply == nil {
		return "", false, nil
	}
	s, ok := reply.(string)
	if !ok {
		return "", false, fmt.Errorf("redis GET unexpected reply type %T", reply)
	}
	if s == "" {
		return "", false, nil
	}
	return s, true, nil
}

func redisSetEX(ctx context.Context, runner ScriptRunner, key, val string, ttlSec int64) error {
	if ttlSec < 1 {
		ttlSec = 1
	}
	_, err := redisDo(ctx, runner, "SET", key, val, "EX", strconv.FormatInt(ttlSec, 10))
	return err
}

func redisSAddExpire(ctx context.Context, runner ScriptRunner, key, member string, ttlSec int64) error {
	if _, err := redisDo(ctx, runner, "SADD", key, member); err != nil {
		return err
	}
	if ttlSec < 1 {
		ttlSec = 1
	}
	_, err := redisDo(ctx, runner, "EXPIRE", key, strconv.FormatInt(ttlSec, 10))
	return err
}

func redisSMembers(ctx context.Context, runner ScriptRunner, key string) ([]string, error) {
	reply, err := redisDo(ctx, runner, "SMEMBERS", key)
	if err != nil {
		return nil, err
	}
	if reply == nil {
		return nil, nil
	}
	items, ok := reply.([]any)
	if !ok {
		return nil, fmt.Errorf("redis SMEMBERS unexpected reply type %T", reply)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func redisSRem(ctx context.Context, runner ScriptRunner, key string, members ...string) error {
	if len(members) == 0 {
		return nil
	}
	args := make([]string, 0, 2+len(members))
	args = append(args, "SREM", key)
	args = append(args, members...)
	_, err := redisDo(ctx, runner, args...)
	return err
}

func buildRueidisCmd(raw rueidis.Client, args []string) rueidis.Completed {
	cmd := strings.ToUpper(strings.TrimSpace(args[0]))
	if len(args) >= 2 && isFirstArgKeyCommand(cmd) {
		return raw.B().Arbitrary(args[0]).Keys(args[1]).Args(args[2:]...).Build()
	}
	return raw.B().Arbitrary(args[0]).Args(args[1:]...).Build()
}

func isFirstArgKeyCommand(cmd string) bool {
	switch cmd {
	case "GET", "SET", "SETEX", "SETNX", "DEL", "UNLINK", "EXISTS",
		"EXPIRE", "PEXPIRE", "TTL", "PTTL", "INCR", "INCRBY", "DECR",
		"SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD",
		"HGET", "HSET", "HDEL", "HGETALL", "HMGET",
		"PFADD", "PFCOUNT", "ZADD", "ZREM", "ZRANGE":
		return true
	default:
		return false
	}
}
