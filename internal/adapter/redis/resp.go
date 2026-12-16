package redis

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxIdlePerAddr = 16
	maxClusterRedirects   = 3
)

type ScriptRunner interface {
	EvalInt(ctx context.Context, script string, keys []string, args ...any) (int64, error)
	EvalString(ctx context.Context, script string, keys []string, args ...any) (string, error)
	Ping(ctx context.Context) error
}

type CommandRunner interface {
	Do(ctx context.Context, args ...string) (any, error)
}

type redisError struct {
	msg string
}

func (e *redisError) Error() string {
	return "redis error: " + e.msg
}

type RESPClient struct {
	addr        string
	password    string
	db          int
	dialTimeout time.Duration
	maxIdle     int

	mu     sync.Mutex
	pools  map[string]chan net.Conn
	closed bool
}

func NewRESPClient(addr, password string, dialTimeout time.Duration) *RESPClient {
	if dialTimeout <= 0 {
		dialTimeout = 500 * time.Millisecond
	}
	return &RESPClient{
		addr:        addr,
		password:    password,
		dialTimeout: dialTimeout,
		maxIdle:     defaultMaxIdlePerAddr,
		pools:       make(map[string]chan net.Conn),
	}
}

func (c *RESPClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	pools := c.pools
	c.pools = nil
	c.mu.Unlock()

	var firstErr error
	for _, ch := range pools {
		for {
			select {
			case conn := <-ch:
				if err := conn.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			default:
				goto nextPool
			}
		}
	nextPool:
	}
	return firstErr
}

func (c *RESPClient) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "PING")
	return err
}

func (c *RESPClient) Do(ctx context.Context, args ...string) (any, error) {
	return c.do(ctx, args...)
}

func (c *RESPClient) Eval(ctx context.Context, script string, keys []string, args ...string) (any, error) {
	anyArgs := make([]any, len(args))
	for i, a := range args {
		anyArgs[i] = a
	}
	return c.evalRaw(ctx, script, keys, anyArgs...)
}

func (c *RESPClient) EvalInt(ctx context.Context, script string, keys []string, args ...any) (int64, error) {
	reply, err := c.evalRaw(ctx, script, keys, args...)
	if err != nil {
		return 0, err
	}
	switch v := reply.(type) {
	case int64:
		return v, nil
	case string:
		n, parseErr := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if parseErr != nil {
			return 0, fmt.Errorf("redis eval non-integer reply %q: %w", v, parseErr)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("redis eval unexpected reply type %T", reply)
	}
}

func (c *RESPClient) EvalString(ctx context.Context, script string, keys []string, args ...any) (string, error) {
	reply, err := c.evalRaw(ctx, script, keys, args...)
	if err != nil {
		return "", err
	}
	switch v := reply.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	default:
		return "", fmt.Errorf("redis eval unexpected string reply type %T", reply)
	}
}

func (c *RESPClient) evalRaw(ctx context.Context, script string, keys []string, args ...any) (any, error) {
	sum := sha1.Sum([]byte(script))
	sha := hex.EncodeToString(sum[:])

	shaCmd := make([]string, 0, 3+len(keys)+len(args))
	shaCmd = append(shaCmd, "EVALSHA", sha, strconv.Itoa(len(keys)))
	shaCmd = append(shaCmd, keys...)
	for _, a := range args {
		shaCmd = append(shaCmd, fmt.Sprint(a))
	}

	reply, err := c.do(ctx, shaCmd...)
	if err == nil {
		return reply, nil
	}
	var re *redisError
	if !errors.As(err, &re) || !isNoScriptError(re.msg) {
		return nil, err
	}

	evalCmd := make([]string, 0, 3+len(keys)+len(args))
	evalCmd = append(evalCmd, "EVAL", script, strconv.Itoa(len(keys)))
	evalCmd = append(evalCmd, keys...)
	evalCmd = append(evalCmd, shaCmd[3+len(keys):]...)
	return c.do(ctx, evalCmd...)
}

func isNoScriptError(msg string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(msg)), "NOSCRIPT")
}

func parseClusterRedirect(msg string) (kind string, addr string, ok bool) {
	fields := strings.Fields(msg)
	if len(fields) < 3 {
		return "", "", false
	}
	upper := strings.ToUpper(fields[0])
	if upper != "MOVED" && upper != "ASK" {
		return "", "", false
	}
	return upper, fields[2], true
}

func (c *RESPClient) do(ctx context.Context, args ...string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("redis command is empty")
	}
	targetAddr := strings.TrimSpace(c.addr)
	if targetAddr == "" {
		return nil, errors.New("redis address is empty")
	}
	asking := false
	for hop := 0; hop <= maxClusterRedirects; hop++ {
		reply, err := c.doOnce(ctx, targetAddr, asking, args...)
		if err == nil {
			return reply, nil
		}
		var re *redisError
		if !errors.As(err, &re) {
			return nil, err
		}
		kind, redirectAddr, ok := parseClusterRedirect(re.msg)
		if !ok || hop == maxClusterRedirects {
			return nil, err
		}
		targetAddr = redirectAddr
		asking = (kind == "ASK")
	}
	return nil, errors.New("redis cluster redirect limit exceeded")
}

func (c *RESPClient) doOnce(ctx context.Context, addr string, asking bool, args ...string) (any, error) {
	conn, reused, err := c.getConn(ctx, addr)
	if err != nil {
		return nil, err
	}
	reply, firstByteFailed, err := c.execOnConn(ctx, conn, asking, args...)
	if err != nil && reused && firstByteFailed && ctx.Err() == nil {
		_ = conn.Close()
		freshConn, dialErr := c.dialFresh(ctx, addr)
		if dialErr != nil {
			return nil, dialErr
		}
		conn = freshConn
		reply, _, err = c.execOnConn(ctx, conn, asking, args...)
	}
	if err != nil {
		var re *redisError
		if errors.As(err, &re) {
			c.putConn(addr, conn)
			return nil, err
		}
		_ = conn.Close()
		return nil, err
	}
	c.putConn(addr, conn)
	return reply, nil
}

func (c *RESPClient) execOnConn(ctx context.Context, conn net.Conn, asking bool, args ...string) (any, bool, error) {
	c.applyDeadline(ctx, conn)
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if asking {
		if err := writeRESPCommand(rw.Writer, "ASKING"); err != nil {
			return nil, true, err
		}
		prefix, err := rw.Reader.ReadByte()
		if err != nil {
			return nil, true, err
		}
		askReply, err := readRESPReplyFromPrefix(rw.Reader, prefix)
		if err != nil {
			return nil, false, err
		}
		if s, ok := askReply.(string); !ok || strings.ToUpper(s) != "OK" {
			return nil, false, fmt.Errorf("redis ASKING unexpected reply %v", askReply)
		}
	}
	if err := writeRESPCommand(rw.Writer, args...); err != nil {
		return nil, !asking, err
	}
	prefix, err := rw.Reader.ReadByte()
	if err != nil {
		return nil, !asking, err
	}
	reply, err := readRESPReplyFromPrefix(rw.Reader, prefix)
	return reply, false, err
}

func (c *RESPClient) applyDeadline(ctx context.Context, conn net.Conn) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.dialTimeout))
	}
}

func (c *RESPClient) getConn(ctx context.Context, addr string) (net.Conn, bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, errors.New("redis client is closed")
	}
	ch := c.pools[addr]
	c.mu.Unlock()

	if ch != nil {
		select {
		case conn := <-ch:
			return conn, true, nil
		default:
		}
	}
	conn, err := c.dialFresh(ctx, addr)
	if err != nil {
		return nil, false, err
	}
	return conn, false, nil
}

func (c *RESPClient) dialFresh(ctx context.Context, addr string) (net.Conn, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, errors.New("redis client is closed")
	}

	dialer := net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c.applyDeadline(ctx, conn)
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if c.password != "" {
		if err := writeRESPCommand(rw.Writer, "AUTH", c.password); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := readRESPReply(rw.Reader); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if c.db > 0 {
		if err := writeRESPCommand(rw.Writer, "SELECT", strconv.Itoa(c.db)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := readRESPReply(rw.Reader); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func (c *RESPClient) putConn(addr string, conn net.Conn) {
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	if c.closed || c.pools == nil {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	ch := c.pools[addr]
	if ch == nil {
		maxIdle := c.maxIdle
		if maxIdle <= 0 {
			maxIdle = defaultMaxIdlePerAddr
		}
		ch = make(chan net.Conn, maxIdle)
		c.pools[addr] = ch
	}
	c.mu.Unlock()

	select {
	case ch <- conn:
	default:
		_ = conn.Close()
	}
}

func writeRESPCommand(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return err
		}
	}
	return w.Flush()
}

func readRESPReply(r *bufio.Reader) (any, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	return readRESPReplyFromPrefix(r, prefix)
}

func readRESPReplyFromPrefix(r *bufio.Reader, prefix byte) (any, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	switch prefix {
	case '+':
		return line, nil
	case '-':
		return nil, &redisError{msg: line}
	case ':':
		n, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid redis integer %q: %w", line, err)
		}
		return n, nil
	case '$':
		length, err := strconv.Atoi(line)
		if err != nil {
			return nil, fmt.Errorf("invalid redis bulk length %q: %w", line, err)
		}
		if length < 0 {
			return nil, nil
		}
		buf := make([]byte, length+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:length]), nil
	case '*':
		count, err := strconv.Atoi(line)
		if err != nil {
			return nil, fmt.Errorf("invalid redis array length %q: %w", line, err)
		}
		if count < 0 {
			return nil, nil
		}
		items := make([]any, count)
		for i := 0; i < count; i++ {
			item, err := readRESPReply(r)
			if err != nil {
				return nil, err
			}
			items[i] = item
		}
		return items, nil
	default:
		return nil, fmt.Errorf("unsupported RESP prefix %q", prefix)
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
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
