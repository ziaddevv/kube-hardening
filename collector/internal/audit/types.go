package audit

import (
	"encoding/json"
	"time"
)

// Authorization decision categories explicitly separated from raw HTTP status codes.
const (
	DecisionAllowed    = "allowed"
	DecisionDenied     = "denied"
	DecisionAuthFailed = "auth_failed"
	DecisionAPIError   = "api_error"
	DecisionUnknown    = "unknown"
)

// Principal types inferred from Kubernetes audit user.username.
const (
	PrincipalServiceAccount = "service_account"
	PrincipalNode           = "node"
	PrincipalSystem         = "system"
	PrincipalUser           = "user"
	PrincipalAnonymous      = "anonymous"
)

// RawAuditRecord represents a sanitized audit.k8s.io/v1 Event ready for persistence.
type RawAuditRecord struct {
	ClusterID     string
	AuditID       string
	Stage         string
	ObservedAt    time.Time
	CollectedAt   time.Time
	Username      string
	OriginalEvent json.RawMessage
}

// NormalizedAuditEvent represents a single deduplicated logical Kubernetes API operation.
type NormalizedAuditEvent struct {
	AuditEventID            int64
	ClusterID               string
	AuditID                 string
	Stage                   string
	PrincipalType           string
	PrincipalName           string
	ImpersonatedUser        string
	ServiceAccountNamespace string
	ServiceAccountName      string
	IsNonResource           bool
	NonResourceURL          string
	APIGroup                string
	Resource                string
	Subresource             string
	ResourceName            string
	Verb                    string
	TargetNamespace         string
	AuthorizationDecision   string
	AuthorizationReason     string
	ResponseCode            int
	ObservedAt              time.Time
}

// Checkpoint records the last persisted file inode and byte offset for restart recovery.
type Checkpoint struct {
	ClusterID      string    `json:"cluster_id"`
	SourcePath     string    `json:"source_path"`
	Inode          int64     `json:"inode"`
	ByteOffset     int64     `json:"byte_offset"`
	LastObservedAt time.Time `json:"last_observed_at,omitempty"`
}

// Stats exposes runtime counters for the audit tailer.
type Stats struct {
	LinesRead       int64
	EventsParsed    int64
	EventsFiltered  int64
	EventsWritten   int64
	EventsDropped   int64
	ParseErrors     int64
	RotationsSeen   int64
	WriteErrors     int64
	LastObservedAt  time.Time
}
