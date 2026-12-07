package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/kube-hardening/collector/internal/aggregation"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
	k8scol "github.com/kube-hardening/collector/internal/kubernetes"
	"github.com/kube-hardening/collector/internal/rbac"
	"github.com/kube-hardening/collector/internal/securitycontext"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

const (
	MaxQueryWindow     = 7 * 24 * time.Hour // Cap max query span to 7 days
	DefaultQueryWindow = 15 * time.Minute
	MaxPageLimit       = 200
	DefaultPageLimit   = 50
	MaxGraphNodes      = 500
	DefaultGraphNodes  = 200
	MaxGraphEdges      = 2000
	DefaultGraphEdges  = 500
)

// Server holds shared read-only dependencies and configuration for all HTTP handlers.
type Server struct {
	store            *postgres.Store
	secCtx           *securitycontext.Service
	rbacSvc          *rbac.Service
	defaultClusterID string
	storageBudgetMB  int64
	storageWarnPct   int
	storageCritPct   int
	logger           *slog.Logger
}

// ServerOptions configures the Phase 4 read-only API handler server.
type ServerOptions struct {
	DefaultClusterID   string
	StorageBudgetMB    int64
	StorageWarnPct     int
	StorageCriticalPct int
	Logger             *slog.Logger
}

// NewServer constructs the API handler server backed by a read-only PostgreSQL Store.
func NewServer(store *postgres.Store, opts ServerOptions) *Server {
	if opts.DefaultClusterID == "" {
		opts.DefaultClusterID = "security-lab"
	}
	if opts.StorageBudgetMB <= 0 {
		opts.StorageBudgetMB = 2048
	}
	if opts.StorageWarnPct <= 0 {
		opts.StorageWarnPct = 70
	}
	if opts.StorageCriticalPct <= 0 {
		opts.StorageCriticalPct = 85
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Server{
		store:            store,
		secCtx:           securitycontext.NewService(store),
		rbacSvc:          rbac.NewService(store),
		defaultClusterID: opts.DefaultClusterID,
		storageBudgetMB:  opts.StorageBudgetMB,
		storageWarnPct:   opts.StorageWarnPct,
		storageCritPct:   opts.StorageCriticalPct,
		logger:           opts.Logger,
	}
}

// writeJSON marshals payload as JSON and supports ETag / If-None-Match conditional responses when cacheable is true.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, payload any, cacheable bool) {
	writeJSONWithETag(w, r, status, payload, nil, cacheable)
}

// writeJSONWithETag hashes etagBasis (if non-nil) rather than volatile response timestamps
// such as generated_at so polling clients reliably receive 304 Not Modified when data is unchanged.
func writeJSONWithETag(w http.ResponseWriter, r *http.Request, status int, payload any, etagBasis any, cacheable bool) {
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode_error", "failed to encode JSON response")
		return
	}
	raw = append(raw, '\n')

	if cacheable && status == http.StatusOK {
		hashInput := raw
		if etagBasis != nil {
			if basisBytes, bErr := json.Marshal(etagBasis); bErr == nil {
				hashInput = basisBytes
			}
		}
		sum := sha256.Sum256(hashInput)
		etag := `"` + hex.EncodeToString(sum[:12]) + `"`
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeYAML(w http.ResponseWriter, status int, jsonBytes []byte) {
	yamlBytes, err := sigsyaml.JSONToYAML(jsonBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "yaml_encode_error", "failed to convert resource to YAML")
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(yamlBytes)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apimodels.ErrorResponse{
		Error: apimodels.ErrorBody{Code: code, Message: msg},
	})
}

func (s *Server) clusterIDParam(r *http.Request) string {
	if v := strings.TrimSpace(r.PathValue("clusterId")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.URL.Query().Get("cluster_id")); v != "" {
		return v
	}
	return s.defaultClusterID
}

// parseTimeWindow parses ?from=RFC3339&to=RFC3339 or ?window=15m with strict upper bounds.
func parseTimeWindow(r *http.Request, defaultDur time.Duration) (aggregation.ObservationWindow, error) {
	if defaultDur <= 0 {
		defaultDur = DefaultQueryWindow
	}
	q := r.URL.Query()
	now := time.Now().UTC()

	fromStr := strings.TrimSpace(q.Get("from"))
	toStr := strings.TrimSpace(q.Get("to"))
	winStr := strings.TrimSpace(q.Get("window"))

	if fromStr == "" && toStr == "" {
		dur := defaultDur
		if winStr != "" {
			parsed, err := parseFriendlyDuration(winStr)
			if err != nil || parsed <= 0 {
				return aggregation.ObservationWindow{}, fmt.Errorf("invalid window %q (use e.g. 5m, 15m, 1h, 24h)", winStr)
			}
			dur = parsed
		}
		if dur > MaxQueryWindow {
			return aggregation.ObservationWindow{}, fmt.Errorf("requested window %s exceeds maximum allowed duration %s", dur, MaxQueryWindow)
		}
		return aggregation.ObservationWindow{Start: now.Add(-dur), End: now}, nil
	}

	var start, end time.Time
	var err error
	if toStr != "" {
		end, err = time.Parse(time.RFC3339, toStr)
		if err != nil {
			return aggregation.ObservationWindow{}, fmt.Errorf("invalid 'to' timestamp %q: must be ISO 8601 / RFC3339", toStr)
		}
		end = end.UTC()
	} else {
		end = now
	}

	if fromStr != "" {
		start, err = time.Parse(time.RFC3339, fromStr)
		if err != nil {
			return aggregation.ObservationWindow{}, fmt.Errorf("invalid 'from' timestamp %q: must be ISO 8601 / RFC3339", fromStr)
		}
		start = start.UTC()
	} else {
		dur := defaultDur
		if winStr != "" {
			if parsed, pErr := parseFriendlyDuration(winStr); pErr == nil && parsed > 0 {
				dur = parsed
			}
		}
		start = end.Add(-dur)
	}

	if !end.After(start) {
		return aggregation.ObservationWindow{}, errors.New("'to' timestamp must be strictly after 'from' timestamp")
	}
	if end.Sub(start) > MaxQueryWindow {
		return aggregation.ObservationWindow{}, fmt.Errorf("time range %s exceeds maximum allowed duration %s", end.Sub(start), MaxQueryWindow)
	}
	return aggregation.ObservationWindow{Start: start, End: end}, nil
}

func parseFriendlyDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.HasSuffix(s, "d") {
		daysStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(daysStr)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func parsePagination(r *http.Request, defaultLimit, maxLimit int) (limit, offset int, err error) {
	if defaultLimit <= 0 {
		defaultLimit = DefaultPageLimit
	}
	if maxLimit <= 0 {
		maxLimit = MaxPageLimit
	}
	limit = defaultLimit
	offset = 0

	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n <= 0 {
			return 0, 0, fmt.Errorf("invalid limit %q: must be a positive integer", v)
		}
		if n > maxLimit {
			n = maxLimit
		}
		limit = n
	}
	if v := strings.TrimSpace(r.URL.Query().Get("offset")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n < 0 {
			return 0, 0, fmt.Errorf("invalid offset %q: must be a non-negative integer", v)
		}
		offset = n
	}
	return limit, offset, nil
}

func parseBoolQuery(r *http.Request, key string, defaultVal bool) (bool, error) {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	if v == "" {
		return defaultVal, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid boolean parameter %s=%q", key, v)
	}
	return b, nil
}

func parseOptionalPort(r *http.Request, key string) (*int, error) {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	if v == "" {
		return nil, nil
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 0 || p > 65535 {
		return nil, fmt.Errorf("invalid port %s=%q: must be 0..65535", key, v)
	}
	return &p, nil
}

func wantsYAML(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "yaml") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/yaml") || strings.Contains(accept, "text/yaml")
}

// FormatWorkloadID produces a stable external API workload identifier (e.g. "wl:20").
func FormatWorkloadID(id int64) string {
	return fmt.Sprintf("wl:%d", id)
}

// ParseWorkloadID parses either "wl:<id>" or numeric "<id>".
func ParseWorkloadID(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "wl:")
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid workloadId %q", raw)
	}
	return id, nil
}

// EdgeIDDescriptor uniquely identifies an aggregated communication edge across
// exact, hybrid, and coarse queries with a stable URL-safe ID.
type EdgeIDDescriptor struct {
	ClusterID string
	SrcKey    string
	DstKey    string
	Protocol  string
	DstPort   *int
}

// EncodeEdgeID encodes an edge descriptor into a stable, URL-safe edge identifier.
func EncodeEdgeID(clusterID, srcKey, dstKey, protocol string, dstPort *int) string {
	portStr := "none"
	if dstPort != nil {
		portStr = strconv.Itoa(*dstPort)
	}
	raw := strings.Join([]string{clusterID, srcKey, dstKey, strings.ToUpper(protocol), portStr}, "|")
	return "edge_" + base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeEdgeID parses a stable edge identifier produced by EncodeEdgeID.
func DecodeEdgeID(edgeID string) (EdgeIDDescriptor, error) {
	if !strings.HasPrefix(edgeID, "edge_") {
		return EdgeIDDescriptor{}, fmt.Errorf("invalid edgeId %q", edgeID)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(edgeID, "edge_"))
	if err != nil {
		return EdgeIDDescriptor{}, fmt.Errorf("malformed edgeId %q", edgeID)
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 5 {
		return EdgeIDDescriptor{}, fmt.Errorf("malformed edgeId payload %q", edgeID)
	}
	var portPtr *int
	if parts[4] != "none" {
		p, pErr := strconv.Atoi(parts[4])
		if pErr != nil || p < 0 || p > 65535 {
			return EdgeIDDescriptor{}, fmt.Errorf("invalid port in edgeId %q", edgeID)
		}
		portPtr = &p
	}
	return EdgeIDDescriptor{
		ClusterID: parts[0],
		SrcKey:    parts[1],
		DstKey:    parts[2],
		Protocol:  parts[3],
		DstPort:   portPtr,
	}, nil
}

// sanitizeRawResource re-validates persisted resource JSON before returning via HTTP
// (defense-in-depth ensuring Secrets or sensitive literal values are never exposed).
func sanitizeRawResource(raw []byte) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{Object: obj}
	sanitized, err := k8scol.SanitizeObject(u)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(sanitized.Object)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}
