package output

import (
	"context"
	"errors"

	"github.com/kube-hardening/collector/internal/models"
)

// MultiSink fans out events and snapshots to multiple Sink implementations
// (for example, FileSink + PostgresSink when STORAGE_MODE=both).
type MultiSink struct {
	sinks []Sink
}

// NewMultiSink wraps one or more non-nil Sinks.
func NewMultiSink(sinks ...Sink) (*MultiSink, error) {
	filtered := make([]Sink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	if len(filtered) == 0 {
		return nil, errors.New("multi sink requires at least one sink")
	}
	return &MultiSink{sinks: filtered}, nil
}

func (m *MultiSink) PublishNetworkEvent(ctx context.Context, event models.NetworkEvent) error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.PublishNetworkEvent(ctx, event); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *MultiSink) PublishResourceEvent(ctx context.Context, event models.ResourceEvent) error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.PublishResourceEvent(ctx, event); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *MultiSink) WriteResourceSnapshot(ctx context.Context, snapshot models.ResourceSnapshot) error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.WriteResourceSnapshot(ctx, snapshot); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *MultiSink) Stats() SinkStats {
	var agg SinkStats
	for _, s := range m.sinks {
		st := s.Stats()
		agg.NetworkEventsWritten += st.NetworkEventsWritten
		agg.ResourceEventsWritten += st.ResourceEventsWritten
		agg.SnapshotsWritten += st.SnapshotsWritten
		agg.DroppedNetworkEvents += st.DroppedNetworkEvents
		agg.DroppedResourceEvents += st.DroppedResourceEvents
		agg.WriteErrors += st.WriteErrors
	}
	return agg
}

func (m *MultiSink) Close() error {
	var errs []error
	for _, s := range m.sinks {
		if err := s.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
