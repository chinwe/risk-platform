package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type ScriptRunner interface {
	EvalInt(ctx context.Context, script string, keys []string, args ...any) (int64, error)
	EvalString(ctx context.Context, script string, keys []string, args ...any) (string, error)
	Ping(ctx context.Context) error
}

type RESPClient struct {
	addr        string
	password    string
	dialTimeout time.Duration
}

func NewRESPClient(addr, password string, dialTimeout time.Duration) *RESPClient {
	if dialTimeout <= 0 {
		dialTimeout = 500 * time.Millisecond
	}
	return &RESPClient{
		addr:        addr,
		password:    password,
		dialTimeout: dialTimeout,
	}
}

func (c *RESPClient) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "PING")
	return err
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
	cmd := make([]string, 0, 3+len(keys)+len(args))
	cmd = append(cmd, "EVAL", script, strconv.Itoa(len(keys)))
	cmd = append(cmd, keys...)
	for _, a := range args {
		cmd = append(cmd, fmt.Sprint(a))
	}
	return c.do(ctx, cmd...)
}

func (c *RESPClient) do(ctx context.Context, args ...string) (any, error) {
	if strings.TrimSpace(c.addr) == "" {
		return nil, errors.New("redis address is empty")
	}
	dialer := net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.dialTimeout))
	}

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if c.password != "" {
		if err := writeRESPCommand(rw.Writer, "AUTH", c.password); err != nil {
			return nil, err
		}
		if _, err := readRESPReply(rw.Reader); err != nil {
			return nil, err
		}
	}

	if err := writeRESPCommand(rw.Writer, args...); err != nil {
		return nil, err
	}
	return readRESPReply(rw.Reader)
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
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	switch prefix {
	case '+':
		return line, nil
	case '-':
		return nil, fmt.Errorf("redis error: %s", line)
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
