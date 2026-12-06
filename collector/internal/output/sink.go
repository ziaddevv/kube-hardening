package output

import (
	"context"

	"github.com/kube-hardening/collector/internal/models"
)

// SinkStats summarizes delivery and backpressure metrics for an output sink.
type SinkStats struct {
	NetworkEventsWritten  uint64 `json:"network_events_written"`
	ResourceEventsWritten uint64 `json:"resource_events_written"`
	SnapshotsWritten      uint64 `json:"snapshots_written"`
	DroppedNetworkEvents  uint64 `json:"dropped_network_events"`
	DroppedResourceEvents uint64 `json:"dropped_resource_events"`
	WriteErrors           uint64 `json:"write_errors"`
}

// Sink decouples collectors from concrete storage implementations.
// Phase 2 provides FileSink for local development; Phase 3 can swap in
// PostgreSQL by implementing this interface without changing collector logic.
type Sink interface {
	PublishNetworkEvent(ctx context.Context, event models.NetworkEvent) error
	PublishResourceEvent(ctx context.Context, event models.ResourceEvent) error
	WriteResourceSnapshot(ctx context.Context, snapshot models.ResourceSnapshot) error
	Stats() SinkStats
	Close() error
}
