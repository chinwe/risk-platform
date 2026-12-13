package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chinwe/risk-platform/internal/model"
)

type Config struct {
	Path             string
	QueueSize        int
	MaxMemoryRecords int
}

type writeItem struct {
	decision model.Decision
	flushAck chan error
}

type JSONLDecisionStore struct {
	file   *os.File
	writer *bufio.Writer

	queue  chan writeItem
	sendMu sync.RWMutex
	closed bool

	memMu      sync.RWMutex
	records    map[string]model.Decision
	order      []string
	maxRecords int

	done      chan struct{}
	closeOnce sync.Once
	closeErr  error

	written atomic.Int64
	dropped atomic.Int64
	errors  atomic.Int64
}

func NewJSONLDecisionStore(cfg Config) (*JSONLDecisionStore, error) {
	if strings.TrimSpace(cfg.Path) == "" {
		return nil, errors.New("audit jsonl path is required")
	}
	if dir := filepath.Dir(cfg.Path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create audit directory: %w", err)
		}
	}
	f, err := os.OpenFile(cfg.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open audit jsonl file: %w", err)
	}

	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = 1024
	}
	maxRecords := cfg.MaxMemoryRecords
	if maxRecords <= 0 {
		maxRecords = 10000
	}

	s := &JSONLDecisionStore{
		file:       f,
		writer:     bufio.NewWriterSize(f, 64*1024),
		queue:      make(chan writeItem, queueSize),
		records:    make(map[string]model.Decision),
		order:      make([]string, 0, min(maxRecords, 1024)),
		maxRecords: maxRecords,
		done:       make(chan struct{}),
	}
	go s.runWriter()
	return s, nil
}

func (s *JSONLDecisionStore) Save(_ context.Context, d model.Decision) error {
	s.memMu.Lock()
	if _, exists := s.records[d.DecisionID]; !exists {
		if len(s.order) >= s.maxRecords {
			evictID := s.order[0]
			s.order = s.order[1:]
			delete(s.records, evictID)
		}
		s.order = append(s.order, d.DecisionID)
	}
	s.records[d.DecisionID] = d
	s.memMu.Unlock()

	s.sendMu.RLock()
	if s.closed {
		s.sendMu.RUnlock()
		s.dropped.Add(1)
		return nil
	}
	select {
	case s.queue <- writeItem{decision: d}:
	default:
		s.dropped.Add(1)
	}
	s.sendMu.RUnlock()
	return nil
}

func (s *JSONLDecisionStore) Get(_ context.Context, decisionID string) (model.Decision, bool) {
	s.memMu.RLock()
	defer s.memMu.RUnlock()
	d, ok := s.records[decisionID]
	return d, ok
}

func (s *JSONLDecisionStore) Flush(ctx context.Context) error {
	ack := make(chan error, 1)
	s.sendMu.RLock()
	if s.closed {
		s.sendMu.RUnlock()
		select {
		case <-s.done:
			return s.closeErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case s.queue <- writeItem{flushAck: ack}:
		s.sendMu.RUnlock()
	case <-ctx.Done():
		s.sendMu.RUnlock()
		return ctx.Err()
	}

	select {
	case err := <-ack:
		return err
	case <-s.done:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *JSONLDecisionStore) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.sendMu.Lock()
		s.closed = true
		close(s.queue)
		s.sendMu.Unlock()
	})
	select {
	case <-s.done:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *JSONLDecisionStore) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_audit_write_total Total async JSONL audit writes by outcome\n")
	b.WriteString("# TYPE risk_audit_write_total counter\n")
	fmt.Fprintf(&b, "risk_audit_write_total{outcome=\"written\"} %d\n", s.written.Load())
	fmt.Fprintf(&b, "risk_audit_write_total{outcome=\"dropped\"} %d\n", s.dropped.Load())
	fmt.Fprintf(&b, "risk_audit_write_total{outcome=\"error\"} %d\n", s.errors.Load())
	return b.String()
}

func (s *JSONLDecisionStore) runWriter() {
	defer close(s.done)
	for item := range s.queue {
		if item.flushAck != nil {
			err := s.flushAndSync()
			item.flushAck <- err
			continue
		}
		if err := s.writeRecord(item.decision); err != nil {
			s.errors.Add(1)
		} else {
			s.written.Add(1)
		}
		if len(s.queue) == 0 {
			_ = s.writer.Flush()
		}
	}
	err := s.flushAndSync()
	if closeErr := s.file.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	s.closeErr = err
}

func (s *JSONLDecisionStore) writeRecord(d model.Decision) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err := s.writer.Write(data); err != nil {
		return err
	}
	return nil
}

func (s *JSONLDecisionStore) flushAndSync() error {
	if err := s.writer.Flush(); err != nil {
		return err
	}
	return s.file.Sync()
}
