package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// BatchWriter abstracts audit persistence so FileTailer can be unit-tested without PostgreSQL.
type BatchWriter interface {
	InsertRawBatch(ctx context.Context, records []RawAuditRecord) (int64, error)
	LoadCheckpoint(ctx context.Context, clusterID, sourcePath string) (Checkpoint, bool, error)
	SaveCheckpoint(ctx context.Context, cp Checkpoint) error
}

// TailerOptions configures the Kubernetes JSON audit log file tailer.
type TailerOptions struct {
	ClusterID           string
	FilePath            string
	LocalCheckpointPath string // optional local JSON checkpoint fallback
	PollInterval        time.Duration
	BatchSize           int
	FlushInterval       time.Duration
	QueueSize           int
	ExcludeUsers        []string
	Logger              *slog.Logger
	HealthStore         *postgres.Store
}

// FileTailer continuously reads Kubernetes audit JSONL logs with rotation detection,
// restart-safe checkpointing, bounded buffering, backpressure, and health reporting.
type FileTailer struct {
	opts         TailerOptions
	writer       BatchWriter
	logger       *slog.Logger
	excludeUsers map[string]struct{}

	linesRead      atomic.Int64
	eventsParsed   atomic.Int64
	eventsFiltered atomic.Int64
	eventsWritten  atomic.Int64
	eventsDropped  atomic.Int64
	parseErrors    atomic.Int64
	rotationsSeen  atomic.Int64
	writeErrors    atomic.Int64

	mu             sync.Mutex
	lastObservedAt time.Time
}

// NewFileTailer validates options and constructs a FileTailer.
func NewFileTailer(opts TailerOptions, writer BatchWriter) (*FileTailer, error) {
	if strings.TrimSpace(opts.FilePath) == "" {
		return nil, errors.New("audit log file path must not be empty")
	}
	if writer == nil {
		return nil, errors.New("audit batch writer must not be nil")
	}
	if opts.ClusterID == "" {
		opts.ClusterID = "security-lab"
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 500 * time.Millisecond
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 128
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = 500 * time.Millisecond
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 2048
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	excl := make(map[string]struct{}, len(opts.ExcludeUsers))
	for _, u := range opts.ExcludeUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			excl[u] = struct{}{}
		}
	}
	return &FileTailer{
		opts:         opts,
		writer:       writer,
		logger:       opts.Logger,
		excludeUsers: excl,
	}, nil
}

// Stats returns a snapshot of tailer metrics.
func (t *FileTailer) Stats() Stats {
	t.mu.Lock()
	lastObs := t.lastObservedAt
	t.mu.Unlock()
	return Stats{
		LinesRead:      t.linesRead.Load(),
		EventsParsed:   t.eventsParsed.Load(),
		EventsFiltered: t.eventsFiltered.Load(),
		EventsWritten:  t.eventsWritten.Load(),
		EventsDropped:  t.eventsDropped.Load(),
		ParseErrors:    t.parseErrors.Load(),
		RotationsSeen:  t.rotationsSeen.Load(),
		WriteErrors:    t.writeErrors.Load(),
		LastObservedAt: lastObs,
	}
}

// Run tails the configured audit log file until ctx is cancelled.
func (t *FileTailer) Run(ctx context.Context) error {
	cp := t.loadInitialCheckpoint(ctx)
	t.logger.Info("starting kubernetes audit log tailer",
		"cluster_id", t.opts.ClusterID,
		"file_path", t.opts.FilePath,
		"resume_inode", cp.Inode,
		"resume_offset", cp.ByteOffset,
	)

	var (
		file          *os.File
		reader        *bufio.Reader
		currentInode  int64 = cp.Inode
		currentOffset int64 = cp.ByteOffset
		batch               = make([]RawAuditRecord, 0, t.opts.BatchSize)
		lastFlush           = time.Now()
		lastWarn            time.Time
	)

	defer func() {
		if len(batch) > 0 {
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.flushBatch(flushCtx, &batch, currentInode, currentOffset)
			cancel()
		}
		if file != nil {
			_ = file.Close()
		}
	}()

	openOrRotate := func() error {
		fi, err := os.Stat(t.opts.FilePath)
		if err != nil {
			return err
		}
		inode := fileInode(fi)
		size := fi.Size()

		if file != nil {
			// Detect rotation (inode changed) or truncation (file shrank below currentOffset).
			if inode != currentInode || size < currentOffset {
				t.rotationsSeen.Add(1)
				t.logger.Info("detected audit log rotation or truncation; reopening from offset 0",
					"old_inode", currentInode,
					"new_inode", inode,
					"old_offset", currentOffset,
					"new_size", size,
				)
				_ = file.Close()
				file = nil
				reader = nil
				currentInode = inode
				currentOffset = 0
			} else {
				return nil
			}
		} else {
			if currentInode != 0 && inode != currentInode {
				t.logger.Info("audit log inode changed since last checkpoint; starting from offset 0",
					"checkpoint_inode", currentInode,
					"current_inode", inode,
				)
				currentOffset = 0
			} else if size < currentOffset {
				currentOffset = 0
			}
			currentInode = inode
		}

		f, err := os.Open(t.opts.FilePath)
		if err != nil {
			return err
		}
		if currentOffset > 0 {
			if _, err := f.Seek(currentOffset, io.SeekStart); err != nil {
				_ = f.Close()
				return fmt.Errorf("seek audit log to %d: %w", currentOffset, err)
			}
		}
		file = f
		reader = bufio.NewReaderSize(f, 256*1024)
		return nil
	}

	pollTicker := time.NewTicker(t.opts.PollInterval)
	defer pollTicker.Stop()

	for {
		if err := openOrRotate(); err != nil {
			if time.Since(lastWarn) > 15*time.Second {
				t.logger.Warn("waiting for kubernetes audit log file", "path", t.opts.FilePath, "error", err)
				lastWarn = time.Now()
			}
		} else {
			// Drain complete lines available right now (bounded per tick to keep flush responsive).
			for i := 0; i < t.opts.QueueSize; i++ {
				lineBytes, readErr := reader.ReadBytes('\n')
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						// Partial line without trailing newline: rewind so next tick re-reads once complete.
						if len(lineBytes) > 0 {
							_, _ = file.Seek(currentOffset, io.SeekStart)
							reader.Reset(file)
						}
						break
					}
					t.logger.Warn("error reading audit log line", "error", readErr)
					break
				}
				currentOffset += int64(len(lineBytes))
				t.linesRead.Add(1)

				trimmed := strings.TrimSpace(string(lineBytes))
				if trimmed == "" {
					continue
				}
				rec, parseErr := ParseAndSanitize(t.opts.ClusterID, []byte(trimmed), time.Now().UTC())
				if parseErr != nil {
					t.parseErrors.Add(1)
					continue
				}
				t.eventsParsed.Add(1)

				if _, skip := t.excludeUsers[rec.Username]; skip {
					t.eventsFiltered.Add(1)
					continue
				}

				t.mu.Lock()
				if rec.ObservedAt.After(t.lastObservedAt) {
					t.lastObservedAt = rec.ObservedAt
				}
				t.mu.Unlock()

				batch = append(batch, rec)
				if len(batch) >= t.opts.BatchSize {
					t.flushBatch(ctx, &batch, currentInode, currentOffset)
					lastFlush = time.Now()
				}
			}

			if len(batch) > 0 && time.Since(lastFlush) >= t.opts.FlushInterval {
				t.flushBatch(ctx, &batch, currentInode, currentOffset)
				lastFlush = time.Now()
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-pollTicker.C:
		}
	}
}

func (t *FileTailer) flushBatch(ctx context.Context, batch *[]RawAuditRecord, inode, offset int64) {
	if len(*batch) == 0 {
		return
	}
	records := *batch
	var lastErr error
	backoff := 200 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		written, err := t.writer.InsertRawBatch(ctx, records)
		if err == nil {
			t.eventsWritten.Add(written)
			*batch = records[:0]
			t.saveCheckpoint(ctx, inode, offset)
			return
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			break
		case <-time.After(backoff):
			backoff *= 2
		}
	}

	t.writeErrors.Add(1)
	t.eventsDropped.Add(int64(len(records)))
	t.logger.Error("failed writing audit batch after retries; dropping bounded batch to preserve backpressure",
		"count", len(records),
		"error", lastErr,
	)
	if t.opts.HealthStore != nil {
		_ = t.opts.HealthStore.RecordHealth(context.Background(), postgres.HealthRecord{
			ClusterID: t.opts.ClusterID,
			Component: "audit-collector",
			EventType: "audit_batch_dropped",
			Severity:  "warning",
			Count:     int64(len(records)),
			Message:   fmt.Sprintf("Dropped %d audit events after DB retry failure: %v", len(records), lastErr),
		})
	}
	*batch = records[:0]
}

func (t *FileTailer) loadInitialCheckpoint(ctx context.Context) Checkpoint {
	cp, ok, err := t.writer.LoadCheckpoint(ctx, t.opts.ClusterID, t.opts.FilePath)
	if err == nil && ok {
		return cp
	}
	if t.opts.LocalCheckpointPath != "" {
		if raw, err := os.ReadFile(t.opts.LocalCheckpointPath); err == nil {
			var localCP Checkpoint
			if json.Unmarshal(raw, &localCP) == nil {
				return localCP
			}
		}
	}
	return Checkpoint{ClusterID: t.opts.ClusterID, SourcePath: t.opts.FilePath}
}

func (t *FileTailer) saveCheckpoint(ctx context.Context, inode, offset int64) {
	t.mu.Lock()
	lastObs := t.lastObservedAt
	t.mu.Unlock()
	cp := Checkpoint{
		ClusterID:      t.opts.ClusterID,
		SourcePath:     t.opts.FilePath,
		Inode:          inode,
		ByteOffset:     offset,
		LastObservedAt: lastObs,
	}
	if err := t.writer.SaveCheckpoint(ctx, cp); err != nil {
		t.logger.Warn("failed saving audit checkpoint to database", "error", err)
	}
	if t.opts.LocalCheckpointPath != "" {
		if b, err := json.Marshal(cp); err == nil {
			_ = os.MkdirAll(filepath.Dir(t.opts.LocalCheckpointPath), 0o750)
			_ = os.WriteFile(t.opts.LocalCheckpointPath, b, 0o600)
		}
	}
}

func fileInode(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Ino)
	}
	return 0
}
