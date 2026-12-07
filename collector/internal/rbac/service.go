package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// Service provides strictly read-only RBAC inventory, Aggregated Audit Log (AAL),
// Security Context, and audit event queries backed by PostgreSQL.
type Service struct {
	store *postgres.Store
}

// NewService constructs a read-only RBAC query service.
func NewService(store *postgres.Store) *Service {
	return &Service{store: store}
}

// LoadRolesAndBindings fetches active Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings.
func (s *Service) LoadRolesAndBindings(ctx context.Context, clusterID string) ([]RoleResource, []BindingResource, error) {
	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, kind, namespace, name, resource_version, last_updated_at, resource_json
		FROM resources
		WHERE cluster_id = $1
		  AND deleted_at IS NULL
		  AND kind IN ('Role', 'ClusterRole', 'RoleBinding', 'ClusterRoleBinding')
		ORDER BY kind, namespace, name
	`, clusterID)
	if err != nil {
		return nil, nil, fmt.Errorf("query rbac resources: %w", err)
	}
	defer rows.Close()

	var roles []RoleResource
	var bindings []BindingResource
	for rows.Next() {
		var (
			uid, kind, ns, name, rv string
			updatedAt               time.Time
			rawJSON                 []byte
		)
		if err := rows.Scan(&uid, &kind, &ns, &name, &rv, &updatedAt, &rawJSON); err != nil {
			return nil, nil, err
		}
		switch kind {
		case "Role", "ClusterRole":
			r := ParseRoleFromJSON(clusterID, uid, kind, ns, name, rv, rawJSON)
			r.LastUpdatedAt = updatedAt.UTC()
			roles = append(roles, r)
		case "RoleBinding", "ClusterRoleBinding":
			b := ParseBindingFromJSON(clusterID, uid, kind, ns, name, rv, rawJSON)
			b.LastUpdatedAt = updatedAt.UTC()
			bindings = append(bindings, b)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	roles = ResolveAggregatedClusterRoles(roles)

	// Populate binding counts per role
	bindCount := make(map[string]int)
	subjCount := make(map[string]int)
	for _, b := range bindings {
		rk := roleLookupKey(b.RoleRef.Kind, bindingRoleNamespace(b), b.RoleRef.Name)
		bindCount[rk]++
		subjCount[rk] += len(b.Subjects)
	}
	for i := range roles {
		rk := roleLookupKey(roles[i].Kind, roles[i].Namespace, roles[i].Name)
		roles[i].BindingCount = bindCount[rk]
		roles[i].BoundSubjectsCount = subjCount[rk]
	}

	return roles, bindings, nil
}

// ParseServiceAccountID parses either `<cluster>:<namespace>:<name>` or `<cluster>:<uid>`
// and returns (clusterID, namespace, name).
func (s *Service) ResolveServiceAccountKey(ctx context.Context, defaultCluster, rawID string) (clusterID, namespace, name string, err error) {
	parts := strings.Split(rawID, ":")
	if len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" {
		return parts[0], parts[1], parts[2], nil
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		// Try resolving as <cluster>:<uid>
		var ns, n string
		qErr := s.store.Pool().QueryRow(ctx, `
			SELECT namespace, name FROM resources
			WHERE cluster_id = $1 AND uid = $2 AND kind = 'ServiceAccount'
			LIMIT 1
		`, parts[0], parts[1]).Scan(&ns, &n)
		if qErr == nil {
			return parts[0], ns, n, nil
		}
		// Fallback: <namespace>:<name>
		return defaultCluster, parts[0], parts[1], nil
	}
	return "", "", "", fmt.Errorf("invalid service account identifier %q (expected <cluster>:<namespace>:<name> or <cluster>:<uid>)", rawID)
}

// ListServiceAccounts lists discovered ServiceAccounts with workload counts, permission counts,
// observed audit activity, and finding counts.
func (s *Service) ListServiceAccounts(ctx context.Context, clusterID, namespaceFilter, search string, start, end time.Time) ([]ServiceAccountSummary, error) {
	roles, bindings, err := s.LoadRolesAndBindings(ctx, clusterID)
	if err != nil {
		return nil, err
	}

	// 1. Load ServiceAccounts from resources table.
	saMap := make(map[string]*ServiceAccountSummary)
	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, namespace, name, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND kind = 'ServiceAccount'
		  AND ($2 = '' OR namespace = $2)
		ORDER BY namespace, name
	`, clusterID, namespaceFilter)
	if err != nil {
		return nil, fmt.Errorf("list serviceaccounts: %w", err)
	}
	for rows.Next() {
		var (
			uid, ns, name string
			updatedAt     time.Time
			deletedAt     *time.Time
		)
		if err := rows.Scan(&uid, &ns, &name, &updatedAt, &deletedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if deletedAt != nil {
			continue
		}
		key := ns + "/" + name
		u := updatedAt.UTC()
		saMap[key] = &ServiceAccountSummary{
			ID:                  fmt.Sprintf("%s:%s:%s", clusterID, ns, name),
			ClusterID:           clusterID,
			UID:                 uid,
			Namespace:           ns,
			Name:                name,
			PrincipalName:       fmt.Sprintf("system:serviceaccount:%s:%s", ns, name),
			Status:              "active",
			AssociatedWorkloads: []AssociatedWorkload{},
			LastUpdatedAt:       &u,
		}
	}
	rows.Close()

	// 2. Attach associated workloads from service_account_workloads.
	wlRows, err := s.store.Pool().Query(ctx, `
		SELECT service_account_namespace, service_account_name, workload_id, workload_kind, workload_name, is_default_sa, first_seen_at, last_seen_at, deleted_at
		FROM service_account_workloads
		WHERE cluster_id = $1 AND ($2 = '' OR service_account_namespace = $2)
		ORDER BY workload_name
	`, clusterID, namespaceFilter)
	if err == nil {
		for wlRows.Next() {
			var (
				ns, saName, kind, wlName string
				wlID                     int64
				isDef                    bool
				firstSeen, lastSeen      time.Time
				delAt                    *time.Time
			)
			if err := wlRows.Scan(&ns, &saName, &wlID, &kind, &wlName, &isDef, &firstSeen, &lastSeen, &delAt); err != nil {
				continue
			}
			key := ns + "/" + saName
			sa := saMap[key]
			if sa == nil {
				sa = &ServiceAccountSummary{
					ID:                  fmt.Sprintf("%s:%s:%s", clusterID, ns, saName),
					ClusterID:           clusterID,
					Namespace:           ns,
					Name:                saName,
					PrincipalName:       fmt.Sprintf("system:serviceaccount:%s:%s", ns, saName),
					Status:              "active",
					AssociatedWorkloads: []AssociatedWorkload{},
				}
				saMap[key] = sa
			}
			st := "active"
			if delAt != nil {
				st = "deleted"
			}
			sa.AssociatedWorkloads = append(sa.AssociatedWorkloads, AssociatedWorkload{
				WorkloadID:  fmt.Sprintf("wl:%d", wlID),
				Namespace:   ns,
				Kind:        kind,
				Name:        wlName,
				IsDefaultSA: isDef,
				FirstSeenAt: firstSeen.UTC(),
				LastSeenAt:  lastSeen.UTC(),
				Status:      st,
			})
		}
		wlRows.Close()
	}

	// 3. Attach observed authorized/denied totals from aggregated_audit_permissions within window.
	aggRows, err := s.store.Pool().Query(ctx, `
		SELECT service_account_namespace, service_account_name,
		       COALESCE(SUM(authorized_count), 0), COALESCE(SUM(denied_count), 0)
		FROM aggregated_audit_permissions
		WHERE cluster_id = $1
		  AND service_account_namespace <> '' AND service_account_name <> ''
		  AND window_end >= $2 AND window_start <= $3
		  AND ($4 = '' OR service_account_namespace = $4)
		GROUP BY service_account_namespace, service_account_name
	`, clusterID, start.UTC(), end.UTC(), namespaceFilter)
	if err == nil {
		for aggRows.Next() {
			var ns, saName string
			var authCnt, deniedCnt int64
			if err := aggRows.Scan(&ns, &saName, &authCnt, &deniedCnt); err != nil {
				continue
			}
			key := ns + "/" + saName
			sa := saMap[key]
			if sa == nil {
				sa = &ServiceAccountSummary{
					ID:                  fmt.Sprintf("%s:%s:%s", clusterID, ns, saName),
					ClusterID:           clusterID,
					Namespace:           ns,
					Name:                saName,
					PrincipalName:       fmt.Sprintf("system:serviceaccount:%s:%s", ns, saName),
					Status:              "audit_only",
					AssociatedWorkloads: []AssociatedWorkload{},
				}
				saMap[key] = sa
			}
			sa.ObservedAuthorizedOps = authCnt
			sa.ObservedDeniedOps = deniedCnt
		}
		aggRows.Close()
	}

	q := strings.ToLower(strings.TrimSpace(search))
	out := make([]ServiceAccountSummary, 0, len(saMap))
	for _, sa := range saMap {
		if q != "" && !strings.Contains(strings.ToLower(sa.Name), q) && !strings.Contains(strings.ToLower(sa.Namespace), q) {
			continue
		}
		activeWL := 0
		for _, w := range sa.AssociatedWorkloads {
			if w.Status == "active" {
				activeWL++
			}
		}
		sa.SharedWorkloadAmbiguity = activeWL > 1

		inv := ResolvePermissionInventory(clusterID, sa.Namespace, sa.Name, roles, bindings)
		sa.BindingCount = len(inv.Bindings)
		sa.GrantedRuleCount = len(inv.GrantedPermissions)

		// Compute quick finding counts (without needing full AAL query per SA in list view)
		cmp := PermissionComparison{GrantedAndObserved: []GrantedPermission{}, GrantedNotObserved: []GrantedPermission{}}
		findings := EvaluateFindings(*sa, inv, cmp)
		sa.FindingCount = len(findings)
		for _, f := range findings {
			if f.Severity == "high" {
				sa.HighRiskFindingCount++
			}
		}
		out = append(out, *sa)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// GetServiceAccountAAL builds the KubeGuard-inspired Aggregated Audit Log for a ServiceAccount,
// including raw vs aggregated log size reduction statistics.
func (s *Service) GetServiceAccountAAL(ctx context.Context, clusterID, saNamespace, saName string, start, end time.Time) (AggregatedAuditLog, error) {
	principal := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	saID := fmt.Sprintf("%s:%s:%s", clusterID, saNamespace, saName)

	aal := AggregatedAuditLog{
		SchemaVersion:        "v1",
		ClusterID:            clusterID,
		ServiceAccountID:     saID,
		PrincipalName:        principal,
		Namespace:            saNamespace,
		ServiceAccountName:   saName,
		WindowStart:          start.UTC(),
		WindowEnd:            end.UTC(),
		AuthorizedOperations: []AALEntry{},
		DeniedOperations:     []AALEntry{},
		OtherOperations:      []AALEntry{},
		Caveat:               "Aggregated Audit Logs summarize observed Kubernetes API operations over the selected window. Observed usage does not guarantee completeness, and denied requests do not imply missing legitimate permissions.",
	}

	// Count active associated workloads to surface attribution ambiguity.
	var activeWL int
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT COUNT(*) FROM service_account_workloads
		WHERE cluster_id = $1 AND service_account_namespace = $2 AND service_account_name = $3 AND deleted_at IS NULL
	`, clusterID, saNamespace, saName).Scan(&activeWL)
	aal.AssociatedWorkloadCount = activeWL
	aal.AttributionAmbiguous = activeWL > 1

	// Query aggregated_audit_permissions over the requested time window preserving complete tuples.
	rows, err := s.store.Pool().Query(ctx, `
		SELECT
			is_non_resource, non_resource_url, api_group, resource, subresource, resource_name, verb, target_namespace,
			SUM(authorized_count), SUM(denied_count), SUM(auth_failed_count), SUM(api_error_count), SUM(unknown_count),
			MIN(first_seen_at), MAX(last_seen_at)
		FROM aggregated_audit_permissions
		WHERE cluster_id = $1
		  AND service_account_namespace = $2
		  AND service_account_name = $3
		  AND window_end >= $4 AND window_start <= $5
		GROUP BY is_non_resource, non_resource_url, api_group, resource, subresource, resource_name, verb, target_namespace
		ORDER BY SUM(authorized_count) + SUM(denied_count) DESC, resource, verb
	`, clusterID, saNamespace, saName, start.UTC(), end.UTC())
	if err != nil {
		return aal, fmt.Errorf("query aggregated_audit_permissions: %w", err)
	}
	defer rows.Close()

	var distinctRequests int64
	for rows.Next() {
		var e AALEntry
		if err := rows.Scan(
			&e.IsNonResource, &e.NonResourceURL, &e.APIGroup, &e.Resource, &e.Subresource, &e.ResourceName, &e.Verb, &e.TargetNamespace,
			&e.AuthorizedCount, &e.DeniedCount, &e.AuthFailedCount, &e.APIErrorCount, &e.UnknownCount,
			&e.FirstSeenAt, &e.LastSeenAt,
		); err != nil {
			return aal, err
		}
		e.FirstSeenAt = e.FirstSeenAt.UTC()
		e.LastSeenAt = e.LastSeenAt.UTC()
		distinctRequests += e.AuthorizedCount + e.DeniedCount + e.AuthFailedCount + e.APIErrorCount + e.UnknownCount

		if e.AuthorizedCount > 0 {
			aal.AuthorizedOperations = append(aal.AuthorizedOperations, e)
		}
		if e.DeniedCount > 0 {
			aal.DeniedOperations = append(aal.DeniedOperations, e)
		}
		if e.AuthorizedCount == 0 && e.DeniedCount == 0 {
			aal.OtherOperations = append(aal.OtherOperations, e)
		}
	}
	if err := rows.Err(); err != nil {
		return aal, err
	}

	// Measure raw audit records & JSON bytes for this principal in the window.
	var rawRecords, rawBytes int64
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT COUNT(*), COALESCE(SUM(octet_length(original_event::text)), 0)
		FROM audit_events
		WHERE cluster_id = $1 AND username = $2 AND observed_at >= $3 AND observed_at <= $4
	`, clusterID, principal, start.UTC(), end.UTC()).Scan(&rawRecords, &rawBytes)

	aggBytes := int64(0)
	if b, err := json.Marshal(map[string]any{
		"authorized": aal.AuthorizedOperations,
		"denied":     aal.DeniedOperations,
		"other":      aal.OtherOperations,
	}); err == nil {
		aggBytes = int64(len(b))
	}

	reduction := 0.0
	if rawBytes > 0 && aggBytes <= rawBytes {
		reduction = math.Round(((float64(rawBytes-aggBytes)/float64(rawBytes))*100.0)*100) / 100
	}
	aal.ReductionStats = AALReductionStats{
		RawAuditRecords:     rawRecords,
		DistinctAPIRequests: distinctRequests,
		AggregatedTuples:    len(aal.AuthorizedOperations) + len(aal.DeniedOperations) + len(aal.OtherOperations),
		RawJSONBytes:        rawBytes,
		AggregatedJSONBytes: aggBytes,
		ByteReductionPct:    reduction,
		EstimatedRawTokens:  (rawBytes + 3) / 4,
		EstimatedAggTokens:  (aggBytes + 3) / 4,
		TokenEstimateNote:   "Token counts are approximate (~4 bytes/token heuristic); byte sizes are exact UTF-8 JSON measurements.",
	}
	return aal, nil
}

// GetRBACSecurityContext assembles the complete RBACSecurityContext for a ServiceAccount.
func (s *Service) GetRBACSecurityContext(ctx context.Context, clusterID, saNamespace, saName string, start, end time.Time) (RBACSecurityContext, error) {
	roles, bindings, err := s.LoadRolesAndBindings(ctx, clusterID)
	if err != nil {
		return RBACSecurityContext{}, err
	}

	sas, err := s.ListServiceAccounts(ctx, clusterID, saNamespace, "", start, end)
	if err != nil {
		return RBACSecurityContext{}, err
	}
	var identity ServiceAccountSummary
	found := false
	for _, sa := range sas {
		if sa.Name == saName && sa.Namespace == saNamespace {
			identity = sa
			found = true
			break
		}
	}
	if !found {
		identity = ServiceAccountSummary{
			ID:                  fmt.Sprintf("%s:%s:%s", clusterID, saNamespace, saName),
			ClusterID:           clusterID,
			Namespace:           saNamespace,
			Name:                saName,
			PrincipalName:       fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName),
			Status:              "unresolved",
			AssociatedWorkloads: []AssociatedWorkload{},
		}
	}

	inv := ResolvePermissionInventory(clusterID, saNamespace, saName, roles, bindings)
	aal, err := s.GetServiceAccountAAL(ctx, clusterID, saNamespace, saName, start, end)
	if err != nil {
		return RBACSecurityContext{}, err
	}
	cmp := ComparePermissions(inv, aal)
	findings := EvaluateFindings(identity, inv, cmp)
	identity.BindingCount = len(inv.Bindings)
	identity.GrantedRuleCount = len(inv.GrantedPermissions)
	identity.FindingCount = len(findings)
	identity.HighRiskFindingCount = 0
	for _, f := range findings {
		if f.Severity == "high" {
			identity.HighRiskFindingCount++
		}
	}

	// Fetch sanitized ServiceAccount manifest & associated workload manifests.
	var saCfg []byte
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT resource_json FROM resources
		WHERE cluster_id = $1 AND kind = 'ServiceAccount' AND namespace = $2 AND name = $3 AND deleted_at IS NULL
		LIMIT 1
	`, clusterID, saNamespace, saName).Scan(&saCfg)

	var wlConfigs []json.RawMessage
	if len(identity.AssociatedWorkloads) > 0 {
		for _, w := range identity.AssociatedWorkloads {
			if w.Status != "active" {
				continue
			}
			var raw []byte
			if err := s.store.Pool().QueryRow(ctx, `
				SELECT resource_json FROM resources
				WHERE cluster_id = $1 AND kind = $2 AND namespace = $3 AND name = $4 AND deleted_at IS NULL
				LIMIT 1
			`, clusterID, w.Kind, w.Namespace, w.Name).Scan(&raw); err == nil && len(raw) > 0 {
				wlConfigs = append(wlConfigs, raw)
			}
		}
	}

	// Recent RBAC configuration history touching this ServiceAccount or its Roles/Bindings.
	uids := make([]string, 0, 1+len(inv.Roles)+len(inv.Bindings))
	if identity.UID != "" {
		uids = append(uids, identity.UID)
	}
	for _, r := range inv.Roles {
		if r.UID != "" {
			uids = append(uids, r.UID)
		}
	}
	for _, b := range inv.Bindings {
		if b.UID != "" {
			uids = append(uids, b.UID)
		}
	}
	history := []RBACConfigChange{}
	if len(uids) > 0 {
		hRows, hErr := s.store.Pool().Query(ctx, `
			SELECT id, uid, event_type, kind, namespace, name, resource_version, collected_at
			FROM resource_history
			WHERE cluster_id = $1 AND uid = ANY($2)
			ORDER BY collected_at DESC
			LIMIT 30
		`, clusterID, uids)
		if hErr == nil {
			for hRows.Next() {
				var c RBACConfigChange
				if hRows.Scan(&c.ID, &c.UID, &c.EventType, &c.Kind, &c.Namespace, &c.Name, &c.ResourceVersion, &c.CollectedAt) == nil {
					c.CollectedAt = c.CollectedAt.UTC()
					history = append(history, c)
				}
			}
			hRows.Close()
		}
	}

	quality := s.GetAuditCollectionQuality(ctx, clusterID, start, end)

	return RBACSecurityContext{
		SchemaVersion:        "v1",
		GeneratedAt:          time.Now().UTC(),
		ClusterID:            clusterID,
		Identity:             identity,
		ServiceAccountConfig: saCfg,
		WorkloadConfigs:      wlConfigs,
		PermissionInventory:  inv,
		AggregatedAuditLogs:  aal,
		PermissionComparison: cmp,
		SecurityFindings:     findings,
		ConfigurationHistory: history,
		CollectionQuality:    quality,
	}, nil
}

// GetAuditCollectionQuality reports live Kubernetes audit pipeline health.
func (s *Service) GetAuditCollectionQuality(ctx context.Context, clusterID string, start, end time.Time) AuditCollectionQuality {
	q := AuditCollectionQuality{
		Status:      "no_data",
		WindowStart: start.UTC(),
		WindowEnd:   end.UTC(),
	}
	var lastObs *time.Time
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT MAX(observed_at) FROM audit_events WHERE cluster_id = $1),
			(SELECT COUNT(*) FROM audit_events WHERE cluster_id = $1 AND normalized_at IS NULL),
			(SELECT COUNT(*) FROM normalized_audit_events WHERE cluster_id = $1 AND aggregated_at IS NULL),
			(SELECT COALESCE(SUM(count), 0) FROM collection_health WHERE cluster_id = $1 AND event_type = 'audit_batch_dropped' AND recorded_at >= NOW() - INTERVAL '24 hours')
	`, clusterID).Scan(&lastObs, &q.UnnormalizedAuditEvents, &q.UnaggregatedAuditEvents, &q.AuditDropped24h)

	if lastObs != nil {
		t := lastObs.UTC()
		q.LastObservedAuditAt = &t
		age := time.Since(t)
		switch {
		case age <= 3*time.Minute:
			q.Status = "active"
		case age <= 15*time.Minute:
			q.Status = "stale"
		default:
			q.Status = "disconnected"
		}
	}
	return q
}

// ListAuditEvents queries normalized_audit_events with filtering and pagination.
func (s *Service) ListAuditEvents(
	ctx context.Context,
	clusterID, namespace, saName, resource, verb, decision, search string,
	start, end time.Time,
	limit, offset int,
) ([]AuditEventRow, int, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	if offset < 0 {
		offset = 0
	}

	where := `
		WHERE cluster_id = $1
		  AND observed_at >= $2 AND observed_at <= $3
		  AND ($4 = '' OR service_account_namespace = $4 OR target_namespace = $4)
		  AND ($5 = '' OR service_account_name = $5)
		  AND ($6 = '' OR resource = $6)
		  AND ($7 = '' OR verb = $7)
		  AND ($8 = '' OR authorization_decision = $8)
		  AND ($9 = '' OR principal_name ILIKE '%' || $9 || '%' OR resource ILIKE '%' || $9 || '%' OR resource_name ILIKE '%' || $9 || '%')
	`
	var total int
	if err := s.store.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM normalized_audit_events `+where,
		clusterID, start.UTC(), end.UTC(), namespace, saName, resource, verb, decision, search,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count normalized_audit_events: %w", err)
	}

	rows, err := s.store.Pool().Query(ctx, `
		SELECT
			id, audit_event_id, cluster_id, audit_id, stage,
			principal_type, principal_name, impersonated_user,
			service_account_namespace, service_account_name,
			is_non_resource, non_resource_url,
			api_group, resource, subresource, resource_name, verb, target_namespace,
			authorization_decision, authorization_reason, response_code, observed_at
		FROM normalized_audit_events `+where+`
		ORDER BY observed_at DESC, id DESC
		LIMIT $10 OFFSET $11
	`, clusterID, start.UTC(), end.UTC(), namespace, saName, resource, verb, decision, search, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list normalized_audit_events: %w", err)
	}
	defer rows.Close()

	out := make([]AuditEventRow, 0)
	for rows.Next() {
		var r AuditEventRow
		if err := rows.Scan(
			&r.ID, &r.AuditEventID, &r.ClusterID, &r.AuditID, &r.Stage,
			&r.PrincipalType, &r.PrincipalName, &r.ImpersonatedUser,
			&r.ServiceAccountNamespace, &r.ServiceAccountName,
			&r.IsNonResource, &r.NonResourceURL,
			&r.APIGroup, &r.Resource, &r.Subresource, &r.ResourceName, &r.Verb, &r.TargetNamespace,
			&r.AuthorizationDecision, &r.AuthorizationReason, &r.ResponseCode, &r.ObservedAt,
		); err != nil {
			return nil, 0, err
		}
		r.ObservedAt = r.ObservedAt.UTC()
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// GetAuditEvent returns a single normalized audit event along with its sanitized raw JSON if still retained.
func (s *Service) GetAuditEvent(ctx context.Context, id int64) (*AuditEventRow, error) {
	var r AuditEventRow
	var raw []byte
	err := s.store.Pool().QueryRow(ctx, `
		SELECT
			n.id, n.audit_event_id, n.cluster_id, n.audit_id, n.stage,
			n.principal_type, n.principal_name, n.impersonated_user,
			n.service_account_namespace, n.service_account_name,
			n.is_non_resource, n.non_resource_url,
			n.api_group, n.resource, n.subresource, n.resource_name, n.verb, n.target_namespace,
			n.authorization_decision, n.authorization_reason, n.response_code, n.observed_at,
			a.original_event
		FROM normalized_audit_events n
		LEFT JOIN audit_events a ON a.id = n.audit_event_id
		WHERE n.id = $1
	`, id).Scan(
		&r.ID, &r.AuditEventID, &r.ClusterID, &r.AuditID, &r.Stage,
		&r.PrincipalType, &r.PrincipalName, &r.ImpersonatedUser,
		&r.ServiceAccountNamespace, &r.ServiceAccountName,
		&r.IsNonResource, &r.NonResourceURL,
		&r.APIGroup, &r.Resource, &r.Subresource, &r.ResourceName, &r.Verb, &r.TargetNamespace,
		&r.AuthorizationDecision, &r.AuthorizationReason, &r.ResponseCode, &r.ObservedAt,
		&raw,
	)
	if err != nil {
		return nil, err
	}
	r.ObservedAt = r.ObservedAt.UTC()
	if len(raw) > 0 {
		r.OriginalEvent = raw
		r.RawEventRetained = true
	}
	return &r, nil
}
