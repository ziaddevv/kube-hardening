package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

const candidatePolicyNotice = "Candidate policy associations are derived from namespace and label selector hints only; they do not represent authoritative effective network permissions or prove a workload is protected."

func (s *Server) HandleListPolicies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	clusterID := s.clusterIDParam(r)
	namespace := strings.TrimSpace(q.Get("namespace"))
	kind := strings.TrimSpace(q.Get("kind"))
	limit, offset, err := parsePagination(r, DefaultPageLimit, MaxPageLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	where := []string{
		"cluster_id = $1",
		"deleted_at IS NULL",
		"kind IN ('NetworkPolicy', 'CiliumNetworkPolicy', 'CiliumClusterwideNetworkPolicy')",
	}
	args := []any{clusterID}
	idx := 2

	if namespace != "" {
		where = append(where, fmt.Sprintf("(namespace = $%d OR kind = 'CiliumClusterwideNetworkPolicy')", idx))
		args = append(args, namespace)
		idx++
	}
	if kind != "" {
		where = append(where, fmt.Sprintf("LOWER(kind) = LOWER($%d)", idx))
		args = append(args, kind)
		idx++
	}

	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.store.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM resources WHERE "+whereSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting policies")
		return
	}

	listSQL := fmt.Sprintf(`
		SELECT cluster_id, uid, api_version, kind, namespace, name, resource_json, last_updated_at
		FROM resources
		WHERE %s
		ORDER BY kind ASC, namespace ASC, name ASC
		LIMIT $%d OFFSET $%d
	`, whereSQL, idx, idx+1)
	args = append(args, limit, offset)

	rows, err := s.store.Pool().Query(ctx, listSQL, args...)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying policies")
		return
	}
	defer rows.Close()

	_, _, allWorkloads := s.loadWorkloadIndex(ctx, clusterID, "", false)

	items := []apimodels.PolicyItem{}
	for rows.Next() {
		item, scanErr := buildPolicyItem(rows, allWorkloads)
		if scanErr != nil {
			continue
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating policies")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"policies":                     items,
		"candidate_association_notice": candidatePolicyNotice,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(items) < total,
		},
	}, true)
}

func (s *Server) HandleGetPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID, uid := parseResourcePathID(r.PathValue("policyId"), s.clusterIDParam(r))
	if uid == "" {
		writeError(w, http.StatusBadRequest, "invalid_policy_id", "policyId is required")
		return
	}

	row := s.store.Pool().QueryRow(ctx, `
		SELECT cluster_id, uid, api_version, kind, namespace, name, resource_json, last_updated_at
		FROM resources
		WHERE cluster_id = $1 AND uid = $2
		  AND kind IN ('NetworkPolicy', 'CiliumNetworkPolicy', 'CiliumClusterwideNetworkPolicy')
	`, clusterID, uid)

	_, _, allWorkloads := s.loadWorkloadIndex(ctx, clusterID, "", false)
	item, err := buildPolicyItem(row, allWorkloads)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "policy_not_found", fmt.Sprintf("policy %q not found", r.PathValue("policyId")))
			return
		}
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed fetching policy")
		return
	}

	if wantsYAML(r) {
		writeYAML(w, http.StatusOK, item.Configuration)
		return
	}
	writeJSON(w, r, http.StatusOK, item, true)
}

func (s *Server) HandleWorkloadPolicies(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed fetching workload candidate policies")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id":                  wl.ID,
		"workload":                     wl,
		"candidate_policies":           secCtx.CandidatePolicies,
		"total":                        len(secCtx.CandidatePolicies),
		"candidate_association_notice": candidatePolicyNotice,
	}, true)
}

func buildPolicyItem(row scannableRow, workloads []apimodels.WorkloadItem) (apimodels.PolicyItem, error) {
	var (
		item   apimodels.PolicyItem
		resRaw []byte
	)
	if err := row.Scan(&item.ClusterID, &item.UID, &item.APIVersion, &item.Kind, &item.Namespace, &item.Name, &resRaw, &item.LastUpdatedAt); err != nil {
		return apimodels.PolicyItem{}, err
	}
	sanitized, err := sanitizeRawResource(resRaw)
	if err != nil {
		return apimodels.PolicyItem{}, err
	}
	item.ID = item.ClusterID + ":" + item.UID
	item.LastUpdatedAt = item.LastUpdatedAt.UTC()
	item.Configuration = sanitized
	item.CandidateNotice = candidatePolicyNotice

	var parsed struct {
		Spec struct {
			PolicyTypes      []string        `json:"policyTypes"`
			PodSelector      json.RawMessage `json:"podSelector"`
			EndpointSelector json.RawMessage `json:"endpointSelector"`
			Ingress          json.RawMessage `json:"ingress"`
			Egress           json.RawMessage `json:"egress"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(sanitized, &parsed); err == nil {
		item.PolicyTypes = parsed.Spec.PolicyTypes
		if len(parsed.Spec.PodSelector) > 0 {
			item.Selector = parsed.Spec.PodSelector
		} else if len(parsed.Spec.EndpointSelector) > 0 {
			item.Selector = parsed.Spec.EndpointSelector
		}
		item.IngressRules = parsed.Spec.Ingress
		item.EgressRules = parsed.Spec.Egress
	}

	item.CandidateWorkloads = matchCandidateWorkloads(item.Kind, item.Namespace, item.Selector, workloads)
	return item, nil
}

func matchCandidateWorkloads(policyKind, policyNS string, selectorRaw json.RawMessage, workloads []apimodels.WorkloadItem) []apimodels.WorkloadItem {
	out := []apimodels.WorkloadItem{}
	var sel struct {
		MatchLabels map[string]string `json:"matchLabels"`
	}
	_ = json.Unmarshal(selectorRaw, &sel)

	for _, wl := range workloads {
		if policyKind != "CiliumClusterwideNetworkPolicy" && wl.Namespace != policyNS {
			continue
		}
		if len(sel.MatchLabels) == 0 {
			out = append(out, wl)
			continue
		}
		matched := true
		for k, v := range sel.MatchLabels {
			if wl.Labels[k] != v {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, wl)
		}
	}
	return out
}

// unused import guard if context needed in future extensions
var _ = context.Background
