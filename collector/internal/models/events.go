package models

import (
	"encoding/json"
	"time"
)

// SchemaVersion identifies the Phase 2 collector event contract version.
const SchemaVersion = "v1"

// Network event kinds emitted by the Hubble collector.
const (
	NetworkEventKindFlow               = "flow"
	NetworkEventKindLostEvents         = "lost_events"
	NetworkEventKindNodeStatus         = "node_status"
	NetworkEventKindStreamInterruption = "stream_interruption"
)

// Kubernetes resource lifecycle event types emitted by the configuration retriever.
const (
	ResourceEventSnapshot = "SNAPSHOT"
	ResourceEventAdded    = "ADDED"
	ResourceEventModified = "MODIFIED"
	ResourceEventDeleted  = "DELETED"
)

// StreamMetadata records stream-level notifications such as lost events,
// node status updates, or transport interruptions without fabricating flow fields.
type StreamMetadata struct {
	Reason        string     `json:"reason,omitempty"`
	Attempt       int        `json:"attempt,omitempty"`
	LostSource    string     `json:"lost_source,omitempty"`
	NumEventsLost uint64     `json:"num_events_lost,omitempty"`
	FirstLostAt   *time.Time `json:"first_lost_at,omitempty"`
	LastLostAt    *time.Time `json:"last_lost_at,omitempty"`
	NodeState     string     `json:"node_state,omitempty"`
	AffectedNodes []string   `json:"affected_nodes,omitempty"`
	Message       string     `json:"message,omitempty"`
}

// NetworkEvent wraps a raw Hubble protobuf-derived observation (or stream status
// notification) with collector metadata while keeping observed_at separate from
// collected_at.
type NetworkEvent struct {
	SchemaVersion        string          `json:"schema_version"`
	ClusterID            string          `json:"cluster_id"`
	CollectedAt          time.Time       `json:"collected_at"`
	ObservedAt           *time.Time      `json:"observed_at,omitempty"`
	EventKind            string          `json:"event_kind"`
	NodeName             string          `json:"node_name,omitempty"`
	OriginalNetworkEvent json.RawMessage `json:"original_network_event,omitempty"`
	StreamMetadata       *StreamMetadata `json:"stream_metadata,omitempty"`
}

// ResourceEvent captures an initial snapshot record or a live watch event
// (ADDED, MODIFIED, DELETED) for a sanitized Kubernetes or Cilium resource.
type ResourceEvent struct {
	SchemaVersion   string          `json:"schema_version"`
	ClusterID       string          `json:"cluster_id"`
	CollectedAt     time.Time       `json:"collected_at"`
	EventType       string          `json:"event_type"`
	APIVersion      string          `json:"api_version"`
	Kind            string          `json:"kind"`
	Namespace       string          `json:"namespace,omitempty"`
	Name            string          `json:"name"`
	UID             string          `json:"uid"`
	ResourceVersion string          `json:"resource_version"`
	Resource        json.RawMessage `json:"resource"`
}

// ResourceSnapshot represents a point-in-time inventory of all discovered and
// cached Kubernetes and Cilium resources. Synced is only true once every
// registered informer cache has completed its initial synchronization.
type ResourceSnapshot struct {
	SchemaVersion       string                       `json:"schema_version"`
	ClusterID           string                       `json:"cluster_id"`
	CapturedAt          time.Time                    `json:"captured_at"`
	Synced              bool                         `json:"synced"`
	DiscoveredResources []string                     `json:"discovered_resources"`
	SkippedOptionalCRDs []string                     `json:"skipped_optional_crds,omitempty"`
	ResourceCounts      map[string]int               `json:"resource_counts"`
	Items               map[string][]json.RawMessage `json:"items"`
}
