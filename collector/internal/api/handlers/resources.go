package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleListResources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	clusterID := s.clusterIDParam(r)
	namespace := strings.TrimSpace(q.Get("namespace"))
	kind := strings.TrimSpace(q.Get("kind"))
	name := strings.TrimSpace(q.Get("name"))
	search := strings.TrimSpace(q.Get("q"))
	state := strings.ToLower(strings.TrimSpace(q.Get("state")))
	if state == "" {
		state = "active"
	}
	if state != "active" && state != "deleted" && state != "all" {
		writeError(w, http.StatusBadRequest, "invalid_param", "state must be active, deleted, or all")
		return
	}
	if strings.EqualFold(kind, "Secret") {
		writeError(w, http.StatusForbidden, "secrets_excluded", "Kubernetes Secret objects are never collected or exposed by this platform")
		return
	}
	includeSpec, err := parseBoolQuery(r, "include_resource", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	limit, offset, err := parsePagination(r, DefaultPageLimit, MaxPageLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	// Defense-in-depth: always exclude kind='Secret' at the SQL level.
	where := []string{"cluster_id = $1", "LOWER(kind) <> 'secret'"}
	args := []any{clusterID}
	idx := 2

	if namespace != "" {
		where = append(where, fmt.Sprintf("namespace = $%d", idx))
		args = append(args, namespace)
		idx++
	}
	if kind != "" {
		where = append(where, fmt.Sprintf("LOWER(kind) = LOWER($%d)", idx))
		args = append(args, kind)
		idx++
	}
	if name != "" {
		where = append(where, fmt.Sprintf("name = $%d", idx))
		args = append(args, name)
		idx++
	}
	if search != "" {
		where = append(where, fmt.Sprintf("(name ILIKE $%d OR namespace ILIKE $%d OR kind ILIKE $%d)", idx, idx, idx))
		args = append(args, "%"+search+"%")
		idx++
	}
	switch state {
	case "active":
		where = append(where, "deleted_at IS NULL")
	case "deleted":
		where = append(where, "deleted_at IS NOT NULL")
	}

	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.store.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM resources WHERE "+whereSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting resources")
		return
	}

	listSQL := fmt.Sprintf(`
		SELECT cluster_id, uid, api_version, kind, namespace, name, resource_version,
		       labels, resource_json, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE %s
		ORDER BY kind ASC, namespace ASC, name ASC, uid ASC
		LIMIT $%d OFFSET $%d
	`, whereSQL, idx, idx+1)
	args = append(args, limit, offset)

	rows, err := s.store.Pool().Query(ctx, listSQL, args...)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying resources")
		return
	}
	defer rows.Close()

	items := []apimodels.ResourceItem{}
	for rows.Next() {
		item, scanErr := scanResourceItem(rows, includeSpec)
		if scanErr != nil {
			continue
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating resources")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"resources": items,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(items) < total,
		},
	}, false)
}

func (s *Server) HandleGetResource(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID, uid := parseResourcePathID(r.PathValue("resourceId"), s.clusterIDParam(r))
	if uid == "" {
		writeError(w, http.StatusBadRequest, "invalid_resource_id", "resourceId is required")
		return
	}

	row := s.store.Pool().QueryRow(ctx, `
		SELECT cluster_id, uid, api_version, kind, namespace, name, resource_version,
		       labels, resource_json, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND uid = $2 AND LOWER(kind) <> 'secret'
	`, clusterID, uid)

	item, err := scanResourceItem(row, true)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "resource_not_found", fmt.Sprintf("resource %q not found", r.PathValue("resourceId")))
			return
		}
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed fetching resource")
		return
	}

	if wantsYAML(r) {
		writeYAML(w, http.StatusOK, item.Resource)
		return
	}
	writeJSON(w, r, http.StatusOK, item, true)
}

func (s *Server) HandleResourceHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID, uid := parseResourcePathID(r.PathValue("resourceId"), s.clusterIDParam(r))
	if uid == "" {
		writeError(w, http.StatusBadRequest, "invalid_resource_id", "resourceId is required")
		return
	}

	limit, offset, err := parsePagination(r, 25, 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	includeSpec, err := parseBoolQuery(r, "include_resource", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	var total int
	if err := s.store.Pool().QueryRow(ctx, `
		SELECT COUNT(*) FROM resource_history
		WHERE cluster_id = $1 AND uid = $2 AND LOWER(kind) <> 'secret'
	`, clusterID, uid).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting resource history")
		return
	}

	rows, err := s.store.Pool().Query(ctx, `
		SELECT id, uid, event_type, api_version, kind, namespace, name, resource_version, collected_at, resource_json
		FROM resource_history
		WHERE cluster_id = $1 AND uid = $2 AND LOWER(kind) <> 'secret'
		ORDER BY collected_at DESC, id DESC
		LIMIT $3 OFFSET $4
	`, clusterID, uid, limit, offset)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying resource history")
		return
	}
	defer rows.Close()

	entries := []securitycontext.ResourceHistoryEntry{}
	for rows.Next() {
		var e securitycontext.ResourceHistoryEntry
		var raw []byte
		if err := rows.Scan(&e.ID, &e.UID, &e.EventType, &e.APIVersion, &e.Kind, &e.Namespace, &e.Name, &e.ResourceVersion, &e.CollectedAt, &raw); err != nil {
			continue
		}
		e.CollectedAt = e.CollectedAt.UTC()
		if includeSpec {
			sanitized, sErr := sanitizeRawResource(raw)
			if sErr != nil {
				continue
			}
			e.Resource = sanitized
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating resource history")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"resource_id": clusterID + ":" + uid,
		"history":     entries,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(entries) < total,
		},
	}, false)
}

func (s *Server) HandleWorkloadConfiguration(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}
	if wl.ControllerUID == "" {
		writeError(w, http.StatusNotFound, "configuration_unavailable", "no controller resource UID is associated with this workload")
		return
	}

	row := s.store.Pool().QueryRow(ctx, `
		SELECT cluster_id, uid, api_version, kind, namespace, name, resource_version,
		       labels, resource_json, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND uid = $2 AND LOWER(kind) <> 'secret'
	`, wl.ClusterID, wl.ControllerUID)

	item, err := scanResourceItem(row, true)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "configuration_not_found", "workload controller manifest not found in inventory")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed loading workload configuration")
		return
	}

	if wantsYAML(r) {
		writeYAML(w, http.StatusOK, item.Resource)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id":   wl.ID,
		"workload":      wl,
		"resource":      item,
		"configuration": item.Resource,
	}, true)
}

func (s *Server) HandleWorkloadPods(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}
	pods, err := s.fetchWorkloadPodDetails(ctx, wl)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed fetching workload pods")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id": wl.ID,
		"pods":        pods,
		"total":       len(pods),
	}, true)
}

func (s *Server) HandleWorkloadServices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}
	secCtx, err := s.secCtx.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
		ClusterID:    wl.ClusterID,
		Namespace:    wl.Namespace,
		WorkloadName: wl.Name,
		HistoryLimit: 1,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed loading candidate services")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id":        wl.ID,
		"candidate_services": secCtx.CandidateServices,
		"total":              len(secCtx.CandidateServices),
		"notice":             "Candidate services are matched by pod template label selectors.",
	}, true)
}

func parseResourcePathID(raw, defaultCluster string) (clusterID, uid string) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, ":") {
		parts := strings.SplitN(raw, ":", 2)
		return parts[0], parts[1]
	}
	return defaultCluster, raw
}

func scanResourceItem(row scannableRow, includeSpec bool) (apimodels.ResourceItem, error) {
	var (
		item      apimodels.ResourceItem
		labelsRaw []byte
		resRaw    []byte
	)
	if err := row.Scan(
		&item.ClusterID, &item.UID, &item.APIVersion, &item.Kind, &item.Namespace,
		&item.Name, &item.ResourceVersion, &labelsRaw, &resRaw,
		&item.FirstSeenAt, &item.LastUpdatedAt, &item.DeletedAt,
	); err != nil {
		return apimodels.ResourceItem{}, err
	}
	item.ID = item.ClusterID + ":" + item.UID
	item.FirstSeenAt = item.FirstSeenAt.UTC()
	item.LastUpdatedAt = item.LastUpdatedAt.UTC()
	if item.DeletedAt != nil {
		t := item.DeletedAt.UTC()
		item.DeletedAt = &t
		item.Status = "deleted"
	} else {
		item.Status = "active"
	}
	if len(labelsRaw) > 0 {
		_ = json.Unmarshal(labelsRaw, &item.Labels)
	}
	if includeSpec {
		sanitized, err := sanitizeRawResource(resRaw)
		if err != nil {
			return apimodels.ResourceItem{}, err
		}
		item.Resource = sanitized
	}
	return item, nil
}
