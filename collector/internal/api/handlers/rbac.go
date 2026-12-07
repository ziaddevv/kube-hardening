package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/rbac"
)

// HandleListServiceAccounts serves GET /api/v1/serviceaccounts
func (s *Server) HandleListServiceAccounts(w http.ResponseWriter, r *http.Request) {
	clusterID := s.clusterIDParam(r)
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	search := strings.TrimSpace(r.URL.Query().Get("search"))

	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}
	limit, offset, err := parsePagination(r, 100, MaxPageLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	all, err := s.rbacSvc.ListServiceAccounts(r.Context(), clusterID, ns, search, win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	total := len(all)
	if offset > total {
		offset = total
	}
	endIdx := offset + limit
	if endIdx > total {
		endIdx = total
	}
	page := all[offset:endIdx]

	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id":       clusterID,
		"service_accounts": page,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: endIdx < total,
		},
		"window": map[string]any{"start": win.Start, "end": win.End},
	}, false)
}

// HandleGetServiceAccount serves GET /api/v1/serviceaccounts/{id}
func (s *Server) HandleGetServiceAccount(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}
	secCtx, err := s.rbacSvc.GetRBACSecurityContext(r.Context(), clusterID, ns, name, win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"service_account":       secCtx.Identity,
		"configuration":         secCtx.ServiceAccountConfig,
		"permission_comparison": secCtx.PermissionComparison,
		"findings":              secCtx.SecurityFindings,
		"window":                map[string]any{"start": win.Start, "end": win.End},
	}, false)
}

// HandleServiceAccountWorkloads serves GET /api/v1/serviceaccounts/{id}/workloads
func (s *Server) HandleServiceAccountWorkloads(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	now := time.Now().UTC()
	sas, err := s.rbacSvc.ListServiceAccounts(r.Context(), clusterID, ns, "", now.Add(-1*time.Hour), now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	var workloads []rbac.AssociatedWorkload
	ambiguous := false
	for _, sa := range sas {
		if sa.Name == name && sa.Namespace == ns {
			workloads = sa.AssociatedWorkloads
			ambiguous = sa.SharedWorkloadAmbiguity
			break
		}
	}
	if workloads == nil {
		workloads = []rbac.AssociatedWorkload{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"service_account_id":        fmt.Sprintf("%s:%s:%s", clusterID, ns, name),
		"workloads":                 workloads,
		"total":                     len(workloads),
		"shared_workload_ambiguity": ambiguous,
	}, false)
}

// HandleServiceAccountPermissions serves GET /api/v1/serviceaccounts/{id}/permissions
func (s *Server) HandleServiceAccountPermissions(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	roles, bindings, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	inv := rbac.ResolvePermissionInventory(clusterID, ns, name, roles, bindings)
	writeJSON(w, r, http.StatusOK, inv, false)
}

// HandleServiceAccountBindings serves GET /api/v1/serviceaccounts/{id}/bindings
func (s *Server) HandleServiceAccountBindings(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	roles, bindings, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	inv := rbac.ResolvePermissionInventory(clusterID, ns, name, roles, bindings)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"service_account_id": inv.ServiceAccountID,
		"bindings":           inv.Bindings,
		"roles":              inv.Roles,
		"total_bindings":     len(inv.Bindings),
		"total_roles":        len(inv.Roles),
	}, false)
}

// HandleServiceAccountAAL serves GET /api/v1/serviceaccounts/{id}/aal
func (s *Server) HandleServiceAccountAAL(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}
	aal, err := s.rbacSvc.GetServiceAccountAAL(r.Context(), clusterID, ns, name, win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "aal_query_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, aal, false)
}

// HandleServiceAccountSecurityContext serves GET /api/v1/serviceaccounts/{id}/security-context
func (s *Server) HandleServiceAccountSecurityContext(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID, ns, name, err := s.rbacSvc.ResolveServiceAccountKey(r.Context(), s.defaultClusterID, rawID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_service_account_id", err.Error())
		return
	}
	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}
	secCtx, err := s.rbacSvc.GetRBACSecurityContext(r.Context(), clusterID, ns, name, win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_context_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, secCtx, false)
}

// HandleListRBACRoles serves GET /api/v1/rbac/roles
func (s *Server) HandleListRBACRoles(w http.ResponseWriter, r *http.Request) {
	clusterID := s.clusterIDParam(r)
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	includeSystem, err := parseBoolQuery(r, "include_system", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	roles, _, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}

	filtered := make([]rbac.RoleResource, 0, len(roles))
	for _, role := range roles {
		if !includeSystem && role.IsSystemManaged {
			continue
		}
		if kind != "" && !strings.EqualFold(role.Kind, kind) {
			continue
		}
		if ns != "" && role.Namespace != ns {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(role.Name), search) && !strings.Contains(strings.ToLower(role.Namespace), search) {
			continue
		}
		// Keep list payload compact by omitting raw configuration (available on GET /api/v1/rbac/roles/{id})
		role.RawConfiguration = nil
		filtered = append(filtered, role)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
		"roles":      filtered,
		"total":      len(filtered),
	}, false)
}

// HandleGetRBACRole serves GET /api/v1/rbac/roles/{id}
func (s *Server) HandleGetRBACRole(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	clusterID := s.clusterIDParam(r)
	uid := rawID
	if parts := strings.SplitN(rawID, ":", 2); len(parts) == 2 {
		clusterID = parts[0]
		uid = parts[1]
	}
	roles, bindings, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	for _, role := range roles {
		if role.UID == uid || role.ID == rawID {
			if wantsYAML(r) {
				writeYAML(w, http.StatusOK, role.RawConfiguration)
				return
			}
			var matchingBindings []rbac.BindingResource
			for _, b := range bindings {
				if b.RoleRef.Kind == role.Kind && b.RoleRef.Name == role.Name && (role.Kind == "ClusterRole" || b.Namespace == role.Namespace) {
					b.RawConfiguration = nil
					matchingBindings = append(matchingBindings, b)
				}
			}
			if matchingBindings == nil {
				matchingBindings = []rbac.BindingResource{}
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"role":     role,
				"bindings": matchingBindings,
			}, false)
			return
		}
	}
	writeError(w, http.StatusNotFound, "role_not_found", fmt.Sprintf("RBAC role %q not found", rawID))
}

// HandleListRBACBindings serves GET /api/v1/rbac/bindings
func (s *Server) HandleListRBACBindings(w http.ResponseWriter, r *http.Request) {
	clusterID := s.clusterIDParam(r)
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	includeSystem, err := parseBoolQuery(r, "include_system", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	_, bindings, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}

	filtered := make([]rbac.BindingResource, 0, len(bindings))
	for _, b := range bindings {
		if !includeSystem && (strings.HasPrefix(b.Name, "system:") || strings.HasPrefix(b.RoleRef.Name, "system:")) {
			continue
		}
		if kind != "" && !strings.EqualFold(b.Kind, kind) {
			continue
		}
		if ns != "" && b.Namespace != ns {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(b.Name), search) && !strings.Contains(strings.ToLower(b.RoleRef.Name), search) {
			continue
		}
		b.RawConfiguration = nil
		filtered = append(filtered, b)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
		"bindings":   filtered,
		"total":      len(filtered),
	}, false)
}

// HandleListRBACFindings serves GET /api/v1/rbac/findings
func (s *Server) HandleListRBACFindings(w http.ResponseWriter, r *http.Request) {
	clusterID := s.clusterIDParam(r)
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	severity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))

	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}

	roles, bindings, err := s.rbacSvc.LoadRolesAndBindings(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}
	sas, err := s.rbacSvc.ListServiceAccounts(r.Context(), clusterID, ns, "", win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_query_error", err.Error())
		return
	}

	allFindings := make([]rbac.RBACFinding, 0)
	for _, sa := range sas {
		inv := rbac.ResolvePermissionInventory(clusterID, sa.Namespace, sa.Name, roles, bindings)
		cmp := rbac.PermissionComparison{GrantedAndObserved: []rbac.GrantedPermission{}, GrantedNotObserved: []rbac.GrantedPermission{}}
		for _, f := range rbac.EvaluateFindings(sa, inv, cmp) {
			if severity != "" && strings.ToLower(f.Severity) != severity {
				continue
			}
			allFindings = append(allFindings, f)
		}
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
		"findings":   allFindings,
		"total":      len(allFindings),
	}, false)
}

// HandleListAuditEvents serves GET /api/v1/audit/events
func (s *Server) HandleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	clusterID := s.clusterIDParam(r)
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	saName := strings.TrimSpace(r.URL.Query().Get("service_account"))
	resource := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("resource")))
	verb := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("verb")))
	decision := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("decision")))
	search := strings.TrimSpace(r.URL.Query().Get("search"))

	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}
	limit, offset, err := parsePagination(r, 30, 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	events, total, err := s.rbacSvc.ListAuditEvents(r.Context(), clusterID, ns, saName, resource, verb, decision, search, win.Start, win.End, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_query_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
		"events":     events,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(events) < total,
		},
		"window": map[string]any{"start": win.Start, "end": win.End},
	}, false)
}

// HandleGetAuditEvent serves GET /api/v1/audit/events/{id}
func (s *Server) HandleGetAuditEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_audit_event_id", "audit event id must be a positive integer")
		return
	}
	ev, err := s.rbacSvc.GetAuditEvent(r.Context(), id)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusNotFound, "audit_event_not_found", fmt.Sprintf("audit event %d not found", id))
			return
		}
		writeError(w, http.StatusInternalServerError, "audit_query_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"event": ev}, false)
}

// HandleWorkloadRBAC serves GET /api/v1/workloads/{workloadId}/rbac
func (s *Server) HandleWorkloadRBAC(w http.ResponseWriter, r *http.Request) {
	wlID, err := ParseWorkloadID(r.PathValue("workloadId"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_workload_id", err.Error())
		return
	}
	win, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_window", err.Error())
		return
	}

	var clusterID, saNS, saName string
	err = s.store.Pool().QueryRow(r.Context(), `
		SELECT cluster_id, service_account_namespace, service_account_name
		FROM service_account_workloads
		WHERE workload_id = $1
		ORDER BY deleted_at NULLS FIRST, last_seen_at DESC
		LIMIT 1
	`, wlID).Scan(&clusterID, &saNS, &saName)
	if err != nil {
		// Fallback to default SA in the workload's namespace if mapping hasn't synced yet.
		var wlNS string
		if qErr := s.store.Pool().QueryRow(r.Context(), `SELECT cluster_id, namespace FROM workloads WHERE id = $1`, wlID).Scan(&clusterID, &wlNS); qErr != nil {
			if qErr == pgx.ErrNoRows {
				writeError(w, http.StatusNotFound, "workload_not_found", fmt.Sprintf("workload wl:%d not found", wlID))
				return
			}
			writeError(w, http.StatusInternalServerError, "workload_query_error", qErr.Error())
			return
		}
		saNS = wlNS
		saName = "default"
	}

	secCtx, err := s.rbacSvc.GetRBACSecurityContext(r.Context(), clusterID, saNS, saName, win.Start, win.End)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rbac_context_error", err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id":      FormatWorkloadID(wlID),
		"security_context": secCtx,
	}, false)
}
