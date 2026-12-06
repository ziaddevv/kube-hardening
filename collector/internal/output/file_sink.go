package output

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kube-hardening/collector/internal/models"
)

const (
	NetworkFlowsFilename     = "network-flows.jsonl"
	ResourceEventsFilename   = "resource-events.jsonl"
	ResourceSnapshotFilename = "resource-snapshot.json"
)

// ErrSinkClosed is returned when publishing after the sink has been closed.
var ErrSinkClosed = errors.New("output sink is closed")

type queuedRecord struct {
	isNetwork bool
	payload   []byte
}

type rotatingJSONL struct {
	path     string
	maxBytes int64
	file     *os.File
	writer   *bufio.Writer
	written  int64
}

func openRotatingJSONL(path string, maxBytes int64) (*rotatingJSONL, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return &rotatingJSONL{
		path:     path,
		maxBytes: maxBytes,
		file:     f,
		writer:   bufio.NewWriterSize(f, 32*1024),
		written:  info.Size(),
	}, nil
}

func (r *rotatingJSONL) writeLine(line []byte) error {
	needed := int64(len(line) + 1)
	if r.maxBytes > 0 && r.written > 0 && r.written+needed > r.maxBytes {
		if err := r.rotate(); err != nil {
			return err
		}
	}
	if _, err := r.writer.Write(line); err != nil {
		return err
	}
	if err := r.writer.WriteByte('\n'); err != nil {
		return err
	}
	r.written += needed
	return nil
}

func (r *rotatingJSONL) flush() error {
	if r.writer == nil {
		return nil
	}
	return r.writer.Flush()
}

func (r *rotatingJSONL) rotate() error {
	if err := r.writer.Flush(); err != nil {
		return err
	}
	if err := r.file.Close(); err != nil {
		return err
	}
	backupPath := r.path + ".1"
	if err := os.Rename(r.path, backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rotate %s to %s: %w", r.path, backupPath, err)
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("reopen %s after rotation: %w", r.path, err)
	}
	r.file = f
	r.writer = bufio.NewWriterSize(f, 32*1024)
	r.written = 0
	return nil
}

func (r *rotatingJSONL) close() error {
	var firstErr error
	if r.writer != nil {
		if err := r.writer.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.file != nil {
		if err := r.file.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := r.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// FileSinkOptions configures FileSink behavior.
type FileSinkOptions struct {
	Dir           string
	MaxFileBytes  int64
	QueueSize     int
	FlushInterval time.Duration
	Logger        *slog.Logger
}

// FileSink writes network and resource events to bounded JSONL files via a
// bounded async queue and writes atomic JSON resource snapshots.
//
// Backpressure policy:
//   - PublishNetworkEvent and PublishResourceEvent enqueue non-blockingly.
//   - If the bounded queue is full, the newest record is dropped, an atomic
//     drop counter is incremented, and a throttled warning is logged so the
//     upstream gRPC / watch loops do not stall indefinitely.
type FileSink struct {
	dir          string
	logger       *slog.Logger
	networkFile  *rotatingJSONL
	resourceFile *rotatingJSONL

	queue      chan queuedRecord
	flushEvery time.Duration

	mu         sync.RWMutex
	closed     bool
	snapshotMu sync.Mutex
	wg         sync.WaitGroup

	networkWritten  atomic.Uint64
	resourceWritten atomic.Uint64
	snapshotsCount  atomic.Uint64
	droppedNetwork  atomic.Uint64
	droppedResource atomic.Uint64
	writeErrors     atomic.Uint64
}

// NewFileSink initializes the output directory, rotating JSONL writers, and background writer loop.
func NewFileSink(opts FileSinkOptions) (*FileSink, error) {
	if opts.Dir == "" {
		return nil, errors.New("output dir must not be empty")
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 2048
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 10 * 1024 * 1024
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = 500 * time.Millisecond
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
		return nil, fmt.Errorf("create output dir %s: %w", opts.Dir, err)
	}

	netFile, err := openRotatingJSONL(filepath.Join(opts.Dir, NetworkFlowsFilename), opts.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	resFile, err := openRotatingJSONL(filepath.Join(opts.Dir, ResourceEventsFilename), opts.MaxFileBytes)
	if err != nil {
		_ = netFile.close()
		return nil, err
	}

	s := &FileSink{
		dir:          opts.Dir,
		logger:       opts.Logger,
		networkFile:  netFile,
		resourceFile: resFile,
		queue:        make(chan queuedRecord, opts.QueueSize),
		flushEvery:   opts.FlushInterval,
	}

	s.wg.Add(1)
	go s.runWriter()
	return s, nil
}

func (s *FileSink) PublishNetworkEvent(ctx context.Context, event models.NetworkEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal network event: %w", err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSinkClosed
	}

	select {
	case s.queue <- queuedRecord{isNetwork: true, payload: raw}:
		return nil
	default:
		dropped := s.droppedNetwork.Add(1)
		if dropped == 1 || dropped%100 == 0 {
			s.logger.Warn("output queue full; dropping network event",
				"dropped_network_events", dropped,
				"queue_capacity", cap(s.queue),
			)
		}
		return nil
	}
}

func (s *FileSink) PublishResourceEvent(ctx context.Context, event models.ResourceEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal resource event: %w", err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSinkClosed
	}

	select {
	case s.queue <- queuedRecord{isNetwork: false, payload: raw}:
		return nil
	default:
		dropped := s.droppedResource.Add(1)
		if dropped == 1 || dropped%50 == 0 {
			s.logger.Warn("output queue full; dropping resource event",
				"dropped_resource_events", dropped,
				"queue_capacity", cap(s.queue),
			)
		}
		return nil
	}
}

// WriteResourceSnapshot writes the current resource inventory atomically via temp file + fsync + rename.
func (s *FileSink) WriteResourceSnapshot(ctx context.Context, snapshot models.ResourceSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal resource snapshot: %w", err)
	}
	raw = append(raw, '\n')

	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()

	tmpFile, err := os.CreateTemp(s.dir, ".resource-snapshot-*.tmp")
	if err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("create temp snapshot file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		s.writeErrors.Add(1)
		return fmt.Errorf("write temp snapshot file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		s.writeErrors.Add(1)
		return fmt.Errorf("sync temp snapshot file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("close temp snapshot file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("chmod temp snapshot file: %w", err)
	}

	targetPath := filepath.Join(s.dir, ResourceSnapshotFilename)
	if err := os.Rename(tmpPath, targetPath); err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("rename snapshot to %s: %w", targetPath, err)
	}
	cleanupTmp = false
	s.snapshotsCount.Add(1)
	return nil
}

func (s *FileSink) runWriter() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.flushEvery)
	defer ticker.Stop()

	writeOne := func(rec queuedRecord) {
		if rec.isNetwork {
			if err := s.networkFile.writeLine(rec.payload); err != nil {
				s.writeErrors.Add(1)
				s.logger.Error("failed writing network event", "error", err)
				return
			}
			s.networkWritten.Add(1)
		} else {
			if err := s.resourceFile.writeLine(rec.payload); err != nil {
				s.writeErrors.Add(1)
				s.logger.Error("failed writing resource event", "error", err)
				return
			}
			s.resourceWritten.Add(1)
		}
	}

	for {
		select {
		case rec, ok := <-s.queue:
			if !ok {
				_ = s.networkFile.flush()
				_ = s.resourceFile.flush()
				return
			}
			writeOne(rec)
		case <-ticker.C:
			if err := s.networkFile.flush(); err != nil {
				s.writeErrors.Add(1)
				s.logger.Error("failed flushing network flows file", "error", err)
			}
			if err := s.resourceFile.flush(); err != nil {
				s.writeErrors.Add(1)
				s.logger.Error("failed flushing resource events file", "error", err)
			}
		}
	}
}

func (s *FileSink) Stats() SinkStats {
	return SinkStats{
		NetworkEventsWritten:  s.networkWritten.Load(),
		ResourceEventsWritten: s.resourceWritten.Load(),
		SnapshotsWritten:      s.snapshotsCount.Load(),
		DroppedNetworkEvents:  s.droppedNetwork.Load(),
		DroppedResourceEvents: s.droppedResource.Load(),
		WriteErrors:           s.writeErrors.Load(),
	}
}

// Close stops accepting new events, drains the bounded queue, flushes, and closes files.
func (s *FileSink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.queue)
	s.mu.Unlock()

	s.wg.Wait()

	var errs []error
	if err := s.networkFile.close(); err != nil {
		errs = append(errs, err)
	}
	if err := s.resourceFile.close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
