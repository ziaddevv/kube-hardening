package handlers

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleWorkloadANL(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}

	window, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}

	secCtx, err := s.secCtx.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
		ClusterID:    wl.ClusterID,
		Namespace:    wl.Namespace,
		WorkloadName: wl.Name,
		Window:       window,
		HistoryLimit: 1,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed generating Aggregated Network Logs")
		return
	}

	writeJSON(w, r, http.StatusOK, secCtx.AggregatedNetworkLogs, true)
}

func (s *Server) HandleWorkloadSecurityContext(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}

	window, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}

	historyLimit := 10
	if v := strings.TrimSpace(r.URL.Query().Get("history_limit")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid_param", "history_limit must be a non-negative integer")
			return
		}
		if n > 50 {
			n = 50
		}
		historyLimit = n
	}

	secCtx, err := s.secCtx.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
		ClusterID:    wl.ClusterID,
		Namespace:    wl.Namespace,
		WorkloadName: wl.Name,
		Window:       window,
		HistoryLimit: historyLimit,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed building workload security context")
		return
	}

	// Defense-in-depth re-sanitization of embedded controller configuration.
	if len(secCtx.Configuration) > 0 {
		if sanitized, sErr := sanitizeRawResource(secCtx.Configuration); sErr == nil {
			secCtx.Configuration = sanitized
		}
	}

	writeJSON(w, r, http.StatusOK, secCtx, true)
}
