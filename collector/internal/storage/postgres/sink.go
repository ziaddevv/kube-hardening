package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/output"
)

// InventoryApplier decouples PostgresSink from internal/inventory to avoid import cycles.
type InventoryApplier interface {
	ApplyEvent(ctx context.Context, evt models.ResourceEvent) error
	ApplySnapshot(ctx context.Context, snap models.ResourceSnapshot) error
}

// SinkOptions configures batched PostgreSQL persistence and backpressure limits.
type SinkOptions struct {
	ClusterID           string
	NetworkQueueSize    int
	ResourceQueueSize   int
	NetworkBatchSize    int
	FlushInterval       time.Duration
	RetryInitial        time.Duration
	RetryMax            time.Duration
	MaxWriteRetries     int
	OnResourceResyncReq func()
	Logger              *slog.Logger
}

// Sink implements output.Sink backed by PostgreSQL with:
//   - Batched, idempotent network event inserts (deduplicated by cluster_id + event_uuid).
//   - Stronger reliability for Kubernetes resource inventory events (separate ordered queue,
//     retries, and automatic resync trigger if resource events are ever lost).
//   - Bounded memory queues and observable drop/error counters recorded in collection_health.
type Sink struct {
	store     *Store
	inventory InventoryApplier
	opts      SinkOptions
	logger    *slog.Logger

	netQueue chan models.NetworkEvent
	resQueue chan models.ResourceEvent

	mu              sync.RWMutex
	closed          bool
	wg              sync.WaitGroup
	resyncNeeded    atomic.Bool
	pendingNetDrops atomic.Uint64
	pendingResDrops atomic.Uint64

	networkWritten  atomic.Uint64
	resourceWritten atomic.Uint64
	snapshotsCount  atomic.Uint64
	droppedNetwork  atomic.Uint64
	droppedResource atomic.Uint64
	writeErrors     atomic.Uint64
}

// NewSink initializes the PostgreSQL sink and starts its background batch writers.
func NewSink(store *Store, inv InventoryApplier, opts SinkOptions) (*Sink, error) {
	if store == nil {
		return nil, errors.New("postgres store must not be nil")
	}
	if inv == nil {
		return nil, errors.New("inventory applier must not be nil")
	}
	if opts.NetworkQueueSize <= 0 {
		opts.NetworkQueueSize = 4096
	}
	if opts.ResourceQueueSize <= 0 {
		opts.ResourceQueueSize = 2048
	}
	if opts.NetworkBatchSize <= 0 {
		opts.NetworkBatchSize = 128
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = 250 * time.Millisecond
	}
	if opts.RetryInitial <= 0 {
		opts.RetryInitial = 200 * time.Millisecond
	}
	if opts.RetryMax <= 0 {
		opts.RetryMax = 5 * time.Second
	}
	if opts.MaxWriteRetries <= 0 {
		opts.MaxWriteRetries = 5
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	s := &Sink{
		store:     store,
		inventory: inv,
		opts:      opts,
		logger:    opts.Logger,
		netQueue:  make(chan models.NetworkEvent, opts.NetworkQueueSize),
		resQueue:  make(chan models.ResourceEvent, opts.ResourceQueueSize),
	}

	s.wg.Add(2)
	go s.runNetworkWriter()
	go s.runResourceWriter()
	return s, nil
}

// SetResourceResyncHandler wires a callback invoked when resource events were
// dropped during a DB outage so the Kubernetes retriever can re-emit a full snapshot.
func (s *Sink) SetResourceResyncHandler(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.OnResourceResyncReq = fn
}

func (s *Sink) PublishNetworkEvent(ctx context.Context, event models.NetworkEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return output.ErrSinkClosed
	}

	select {
	case s.netQueue <- event:
		return nil
	default:
		dropped := s.droppedNetwork.Add(1)
		s.pendingNetDrops.Add(1)
		if dropped == 1 || dropped%100 == 0 {
			s.logger.Warn("postgres network queue full; dropping newest network event",
				"dropped_network_events", dropped,
				"queue_capacity", cap(s.netQueue),
			)
		}
		return nil
	}
}

func (s *Sink) PublishResourceEvent(ctx context.Context, event models.ResourceEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return output.ErrSinkClosed
	}

	// Give resource inventory events brief backpressure wait before dropping + flagging resync.
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case s.resQueue <- event:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		dropped := s.droppedResource.Add(1)
		s.pendingResDrops.Add(1)
		s.resyncNeeded.Store(true)
		s.logger.Warn("postgres resource queue full; flagging inventory resync",
			"dropped_resource_events", dropped,
			"kind", event.Kind,
			"name", event.Name,
		)
		return nil
	}
}

func (s *Sink) WriteResourceSnapshot(ctx context.Context, snapshot models.ResourceSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.withRetry(ctx, "write_resource_snapshot", func(attemptCtx context.Context) error {
		return s.inventory.ApplySnapshot(attemptCtx, snapshot)
	})
	if err != nil {
		s.writeErrors.Add(1)
		return err
	}
	s.snapshotsCount.Add(1)
	return nil
}

func (s *Sink) runNetworkWriter() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.opts.FlushInterval)
	defer ticker.Stop()

	batch := make([]models.NetworkEvent, 0, s.opts.NetworkBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.withRetry(ctx, "insert_network_events_batch", func(attemptCtx context.Context) error {
			return s.insertNetworkBatch(attemptCtx, batch)
		})
		if err != nil {
			s.writeErrors.Add(1)
			s.droppedNetwork.Add(uint64(len(batch)))
			s.pendingNetDrops.Add(uint64(len(batch)))
			s.logger.Error("failed persisting network event batch after retries",
				"batch_size", len(batch),
				"error", err,
			)
		} else {
			s.networkWritten.Add(uint64(len(batch)))
			s.flushPendingDropHealth(ctx)
		}
		cancel()
		batch = batch[:0]
	}

	for {
		select {
		case evt, ok := <-s.netQueue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, evt)
			if len(batch) >= s.opts.NetworkBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *Sink) insertNetworkBatch(ctx context.Context, events []models.NetworkEvent) error {
	tx, err := s.store.Pool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	pgBatch := &pgx.Batch{}
	var healthRecords []HealthRecord

	for _, evt := range events {
		eventUUID := extractFlowUUID(evt.OriginalNetworkEvent)
		var origJSON any
		if len(evt.OriginalNetworkEvent) > 0 {
			origJSON = string(evt.OriginalNetworkEvent)
		}
		var metaJSON any
		if evt.StreamMetadata != nil {
			if b, err := json.Marshal(evt.StreamMetadata); err == nil {
				metaJSON = string(b)
			}
		}

		pgBatch.Queue(`
			INSERT INTO network_events (
				cluster_id, event_uuid, event_kind, observed_at, collected_at,
				node_name, original_event, stream_metadata
			) VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7::jsonb, $8::jsonb)
			ON CONFLICT (cluster_id, event_uuid)
			WHERE event_uuid IS NOT NULL AND event_uuid <> ''
			DO NOTHING
		`, evt.ClusterID, eventUUID, evt.EventKind, evt.ObservedAt, evt.CollectedAt.UTC(),
			evt.NodeName, origJSON, metaJSON)

		// Mirror stream interruptions and Hubble lost-event notifications into collection_health
		// so they remain clearly distinguishable from collector/sink drops.
		switch evt.EventKind {
		case models.NetworkEventKindStreamInterruption:
			reason := "stream interrupted"
			attempt := 0
			if evt.StreamMetadata != nil {
				if evt.StreamMetadata.Reason != "" {
					reason = evt.StreamMetadata.Reason
				}
				attempt = evt.StreamMetadata.Attempt
			}
			healthRecords = append(healthRecords, HealthRecord{
				ClusterID:  evt.ClusterID,
				Component:  "hubble-collector",
				EventType:  "hubble_stream_interruption",
				Severity:   "warn",
				Count:      1,
				Message:    reason,
				Details:    map[string]any{"attempt": attempt},
				RecordedAt: evt.CollectedAt.UTC(),
			})
		case models.NetworkEventKindLostEvents:
			lostCount := int64(1)
			lostSrc := ""
			if evt.StreamMetadata != nil {
				if evt.StreamMetadata.NumEventsLost > 0 {
					lostCount = int64(evt.StreamMetadata.NumEventsLost)
				}
				lostSrc = evt.StreamMetadata.LostSource
			}
			healthRecords = append(healthRecords, HealthRecord{
				ClusterID:  evt.ClusterID,
				Component:  "hubble-collector",
				EventType:  "hubble_lost_events",
				Severity:   "warn",
				Count:      lostCount,
				Message:    fmt.Sprintf("Hubble reported %d lost flow events (%s)", lostCount, lostSrc),
				Details:    map[string]any{"node_name": evt.NodeName, "lost_source": lostSrc},
				RecordedAt: evt.CollectedAt.UTC(),
			})
		}
	}

	br := tx.SendBatch(ctx, pgBatch)
	for range events {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return fmt.Errorf("exec network batch item: %w", err)
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("close network batch: %w", err)
	}

	for _, hr := range healthRecords {
		detailsBytes, _ := json.Marshal(hr.Details)
		if _, err := tx.Exec(ctx, `
			INSERT INTO collection_health (cluster_id, component, event_type, severity, count, message, details, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
		`, hr.ClusterID, hr.Component, hr.EventType, hr.Severity, hr.Count, hr.Message, string(detailsBytes), hr.RecordedAt); err != nil {
			return fmt.Errorf("insert health record in network batch: %w", err)
		}
	}

	return tx.Commit(ctx)
}

func (s *Sink) runResourceWriter() {
	defer s.wg.Done()
	for evt := range s.resQueue {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.withRetry(ctx, "apply_resource_event", func(attemptCtx context.Context) error {
			return s.inventory.ApplyEvent(attemptCtx, evt)
		})
		if err != nil {
			s.writeErrors.Add(1)
			s.droppedResource.Add(1)
			s.pendingResDrops.Add(1)
			s.resyncNeeded.Store(true)
			s.logger.Error("failed persisting resource event after retries; flagging inventory resync",
				"kind", evt.Kind,
				"namespace", evt.Namespace,
				"name", evt.Name,
				"error", err,
			)
		} else {
			s.resourceWritten.Add(1)
			if s.resyncNeeded.CompareAndSwap(true, false) {
				dropped := s.pendingResDrops.Swap(0)
				_ = s.store.RecordHealth(ctx, HealthRecord{
					ClusterID: s.opts.ClusterID,
					Component: "postgres-sink",
					EventType: "k8s_resync_triggered",
					Severity:  "warn",
					Count:     int64(max(dropped, 1)),
					Message:   "Triggered fresh Kubernetes inventory snapshot after resource event persistence loss",
					Details:   map[string]any{"dropped_resource_events": dropped},
				})
				s.mu.RLock()
				handler := s.opts.OnResourceResyncReq
				s.mu.RUnlock()
				if handler != nil {
					go handler()
				}
			}
		}
		cancel()
	}
}

func (s *Sink) flushPendingDropHealth(ctx context.Context) {
	if dropped := s.pendingNetDrops.Swap(0); dropped > 0 {
		_ = s.store.RecordHealth(ctx, HealthRecord{
			ClusterID: s.opts.ClusterID,
			Component: "postgres-sink",
			EventType: "sink_queue_dropped",
			Severity:  "warn",
			Count:     int64(dropped),
			Message:   fmt.Sprintf("PostgresSink dropped %d network events under backpressure or DB outage", dropped),
		})
	}
}

func (s *Sink) withRetry(ctx context.Context, opName string, fn func(context.Context) error) error {
	backoff := s.opts.RetryInitial
	var lastErr error
	for attempt := 1; attempt <= s.opts.MaxWriteRetries; attempt++ {
		if err := fn(ctx); err == nil {
			return nil
		} else {
			lastErr = err
			if ctx.Err() != nil {
				return lastErr
			}
			if attempt == s.opts.MaxWriteRetries {
				break
			}
			s.logger.Warn("temporary postgres error; retrying",
				"operation", opName,
				"attempt", attempt,
				"backoff", backoff.String(),
				"error", err,
			)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
			if backoff > s.opts.RetryMax {
				backoff = s.opts.RetryMax
			}
		}
	}
	return lastErr
}

func (s *Sink) Stats() output.SinkStats {
	return output.SinkStats{
		NetworkEventsWritten:  s.networkWritten.Load(),
		ResourceEventsWritten: s.resourceWritten.Load(),
		SnapshotsWritten:      s.snapshotsCount.Load(),
		DroppedNetworkEvents:  s.droppedNetwork.Load(),
		DroppedResourceEvents: s.droppedResource.Load(),
		WriteErrors:           s.writeErrors.Load(),
	}
}

func (s *Sink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.netQueue)
	close(s.resQueue)
	s.mu.Unlock()

	s.wg.Wait()
	return nil
}

func extractFlowUUID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var head struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return ""
	}
	return head.UUID
}
