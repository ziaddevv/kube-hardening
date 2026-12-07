package rbacgov

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/rbac"
)

// Server exposes the Phase 7C RBAC & Network Governance REST API on :8083.
// Privileged mutating and live SubjectAccessReview endpoints require X-Argus-Operator-Token.
type Server struct {
	Service       *Service
	OperatorToken string
	mux           *http.ServeMux
}

func NewServer(svc *Service, operatorToken string) *Server {
	s := &Server{
		Service:       svc,
		OperatorToken: strings.TrimSpace(operatorToken),
		mux:           http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /api/v1/gov/status", s.handleStatus)

	// Read-only governance listings (consumed by Dashboard)
	s.mux.HandleFunc("GET /api/v1/gov/validations", s.handleListValidations)
	s.mux.HandleFunc("GET /api/v1/gov/validations/{id}", s.handleGetValidation)
	s.mux.HandleFunc("GET /api/v1/gov/approvals", s.handleListApprovals)
	s.mux.HandleFunc("GET /api/v1/gov/enforcements", s.handleListEnforcements)
	s.mux.HandleFunc("GET /api/v1/gov/enforcements/{id}", s.handleGetEnforcement)
	s.mux.HandleFunc("GET /api/v1/gov/rollbacks", s.handleListRollbacks)
	s.mux.HandleFunc("GET /api/v1/gov/audit", s.handleListAudit)

	// Deterministic offline validation (safe, read-only against live cluster unless dry-run/SAR enabled)
	s.mux.HandleFunc("POST /api/v1/gov/rbac/validate", s.handleValidateRBAC)

	// Privileged operator-authenticated actions (require X-Argus-Operator-Token)
	s.mux.HandleFunc("POST /api/v1/gov/approvals", s.requireOperator(s.handleDecideApproval))
	s.mux.HandleFunc("POST /api/v1/gov/rbac/enforce", s.requireOperator(s.handleEnforceRBAC))
	s.mux.HandleFunc("POST /api/v1/gov/rbac/rollback", s.requireOperator(s.handleRollbackRBAC))
	s.mux.HandleFunc("POST /api/v1/gov/rbac/sar-verify", s.requireOperator(s.handleSARVerify))
}

func (s *Server) requireOperator(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.OperatorToken == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": map[string]string{
					"code":    "operator_auth_unconfigured",
					"message": "Privileged governance endpoints require ARGUS_OPERATOR_TOKEN to be configured.",
				},
			})
			return
		}
		provided := strings.TrimSpace(r.Header.Get("X-Argus-Operator-Token"))
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.OperatorToken)) != 1 {
			if s.Service != nil && s.Service.Store != nil {
				s.Service.Store.RecordAudit(r.Context(), s.Service.ClusterID, "", "unauthorized-client",
					"auth_denied", "auth", r.URL.Path, "denied", "Missing or invalid X-Argus-Operator-Token", nil)
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": map[string]string{
					"code":    "operator_unauthorized",
					"message": "Valid X-Argus-Operator-Token header is required for privileged governance operations.",
				},
			})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now().UTC()})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.Service == nil || s.Service.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
		return
	}
	if err := s.Service.Store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "database": "connected"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	dbOK := s.Service != nil && s.Service.Store != nil && s.Service.Store.Ping(r.Context()) == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at":           time.Now().UTC(),
		"service":              "argus-governance",
		"database_connected":   dbOK,
		"cluster_id":           s.Service.ClusterID,
		"allowed_namespaces":   s.Service.AllowedNamespaces,
		"gitops_configured":    s.Service.Repo != nil && s.Service.ArgoSync != nil,
		"argocd_rbac_app":      argoAppSafe(s.Service.ArgoSync),
		"sar_available":        s.Service.SAR != nil && s.Service.SAR.Client != nil,
		"operator_auth_active": s.OperatorToken != "",
		"enforcement_boundary": "Namespaced Role & RoleBinding ONLY within explicitly allowlisted test namespaces; manual operator token required.",
	})
}

func (s *Server) handleValidateRBAC(w http.ResponseWriter, r *http.Request) {
	var req ValidateRBACRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Namespace == "" || req.ServiceAccountName == "" {
		writeErr(w, http.StatusBadRequest, "missing_fields", "namespace and service_account_name are required")
		return
	}
	// If baseline live SAR or dry-run is requested, enforce operator token so unauthenticated clients cannot probe live authz!
	if req.RunBaselineSAR || req.RunServerDryRun {
		provided := strings.TrimSpace(r.Header.Get("X-Argus-Operator-Token"))
		if s.OperatorToken == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.OperatorToken)) != 1 {
			req.RunBaselineSAR = false
			req.RunServerDryRun = false
		}
	}

	rec, rep, sar, err := s.Service.ValidateRBAC(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "validation_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"validation":             rec,
		"report":                 rep,
		"authorization_baseline": sar,
	})
}

func (s *Server) handleListValidations(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("security_domain")
	ns := r.URL.Query().Get("namespace")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Service.Store.ListValidations(r.Context(), domain, ns, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"validations": items, "total": len(items)})
}

func (s *Server) handleGetValidation(w http.ResponseWriter, r *http.Request) {
	v, err := s.Service.Store.GetValidation(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "validation not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"validation": v})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	var req ApprovalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	app, err := s.Service.DecideApproval(r.Context(), req)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if errors.Is(err, ErrInvalidApproval) {
		writeErr(w, http.StatusBadRequest, "invalid_approval", err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "approval_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"approval": app})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("security_domain")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Service.Store.ListApprovals(r.Context(), domain, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": items, "total": len(items)})
}

func (s *Server) handleEnforceRBAC(w http.ResponseWriter, r *http.Request) {
	var req EnforceRBACRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	enf, sar, appRep, err := s.Service.EnforceRBAC(r.Context(), req)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if errors.Is(err, ErrStaleApproval) {
		writeErr(w, http.StatusConflict, "stale_approval", err.Error())
		return
	}
	if errors.Is(err, ErrConcurrentEnforce) {
		writeErr(w, http.StatusConflict, "concurrent_enforcement", err.Error())
		return
	}
	if errors.Is(err, ErrInvalidApproval) {
		writeErr(w, http.StatusBadRequest, "invalid_approval", err.Error())
		return
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":       map[string]string{"code": "enforcement_failed", "message": err.Error()},
			"enforcement": enf,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enforcement":       enf,
		"post_sar":          sar,
		"app_verification":  appRep,
	})
}

func (s *Server) handleRollbackRBAC(w http.ResponseWriter, r *http.Request) {
	var req RollbackRBACRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rb, sar, appRep, err := s.Service.RollbackRBAC(r.Context(), req)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    map[string]string{"code": "rollback_failed", "message": err.Error()},
			"rollback": rb,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rollback":         rb,
		"recovery_sar":     sar,
		"app_verification": appRep,
	})
}

func (s *Server) handleSARVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClusterID          string          `json:"cluster_id"`
		Namespace          string          `json:"namespace"`
		ServiceAccountName string          `json:"service_account_name"`
		Phase              string          `json:"phase"`
		Checks             []SARCheckInput `json:"checks"`
		RunAppVerify       bool            `json:"run_app_verify"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Namespace == "" || req.ServiceAccountName == "" || len(req.Checks) == 0 {
		writeErr(w, http.StatusBadRequest, "missing_fields", "namespace, service_account_name, and non-empty checks are required")
		return
	}
	cid := req.ClusterID
	if cid == "" {
		cid = s.Service.ClusterID
	}
	phase := req.Phase
	if phase == "" {
		phase = "manual"
	}

	// Attach offline modeled RBAC decision for comparison alongside live SAR!
	if snap, _, err := s.Service.LoadLiveRBACSnapshot(r.Context(), cid); err == nil {
		model := rbac.BuildEffectivePermissionModel(snap, req.Namespace, req.ServiceAccountName)
		for i := range req.Checks {
			if req.Checks[i].ModeledAllowed == nil {
				m := model.EvaluatePermission(req.Checks[i].Query).Allowed
				req.Checks[i].ModeledAllowed = &m
			}
		}
	}

	rep := s.Service.SAR.ReviewBatch(r.Context(), newID("authz"), cid, req.Namespace, req.ServiceAccountName, phase, req.Checks)
	var appRep *AppVerificationReport
	if req.RunAppVerify && s.Service.AppVerifier != nil {
		appRep = s.Service.AppVerifier.VerifyServiceAccountOperations(r.Context(), cid, req.Namespace, req.ServiceAccountName, time.Now().UTC().Add(-2*time.Minute))
	}
	if s.Service.Store != nil {
		_ = s.Service.Store.SaveAuthzRun(r.Context(), rep, appRep, nil, nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sar_report":       rep,
		"app_verification": appRep,
	})
}

func (s *Server) handleListEnforcements(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("security_domain")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Service.Store.ListEnforcements(r.Context(), domain, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enforcements": items, "total": len(items)})
}

func (s *Server) handleGetEnforcement(w http.ResponseWriter, r *http.Request) {
	item, err := s.Service.Store.GetEnforcement(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "enforcement not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enforcement": item})
}

func (s *Server) handleListRollbacks(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("security_domain")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Service.Store.ListRollbacks(r.Context(), domain, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollbacks": items, "total": len(items)})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.Service.Store.ListAuditEvents(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": items, "total": len(items)})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]any{
		"error": map[string]string{
			"code":    errCode,
			"message": msg,
		},
	})
}
