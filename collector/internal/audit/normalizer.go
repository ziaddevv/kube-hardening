package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type k8sAuditEvent struct {
	Kind                     string            `json:"kind"`
	APIVersion               string            `json:"apiVersion"`
	Level                    string            `json:"level"`
	AuditID                  string            `json:"auditID"`
	Stage                    string            `json:"stage"`
	RequestURI               string            `json:"requestURI"`
	Verb                     string            `json:"verb"`
	User                     *k8sAuditUser     `json:"user"`
	ImpersonatedUser         *k8sAuditUser     `json:"impersonatedUser"`
	SourceIPs                []string          `json:"sourceIPs"`
	UserAgent                string            `json:"userAgent"`
	ObjectRef                *k8sObjectRef     `json:"objectRef"`
	ResponseStatus           *k8sStatus        `json:"responseStatus"`
	RequestReceivedTimestamp string            `json:"requestReceivedTimestamp"`
	StageTimestamp           string            `json:"stageTimestamp"`
	Annotations              map[string]string `json:"annotations"`
}

type k8sAuditUser struct {
	Username string              `json:"username"`
	UID      string              `json:"uid"`
	Groups   []string            `json:"groups"`
	Extra    map[string][]string `json:"extra"`
}

type k8sObjectRef struct {
	Resource        string `json:"resource"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	APIGroup        string `json:"apiGroup"`
	APIVersion      string `json:"apiVersion"`
	ResourceVersion string `json:"resourceVersion"`
	Subresource     string `json:"subresource"`
}

type k8sStatus struct {
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// ParseAndSanitize parses a single JSON line from Kubernetes audit.k8s.io/v1,
// strips request/response bodies and sensitive annotations/extra fields, and returns
// a RawAuditRecord ready for persistence.
func ParseAndSanitize(clusterID string, line []byte, collectedAt time.Time) (RawAuditRecord, error) {
	if len(line) == 0 {
		return RawAuditRecord{}, errors.New("empty audit line")
	}
	var ev k8sAuditEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		return RawAuditRecord{}, fmt.Errorf("unmarshal audit json: %w", err)
	}
	if strings.TrimSpace(ev.AuditID) == "" {
		return RawAuditRecord{}, errors.New("audit event missing auditID")
	}
	stage := strings.TrimSpace(ev.Stage)
	if stage == "" {
		stage = "Unknown"
	}

	observedAt := parseAuditTimestamp(ev.StageTimestamp, ev.RequestReceivedTimestamp, collectedAt)
	username := ""
	if ev.User != nil {
		username = strings.TrimSpace(ev.User.Username)
	}

	// Build a strictly minimized, sanitized metadata-only JSON object:
	// never includes requestObject, responseObject, raw bearer tokens, or user.extra.
	sanitized := map[string]any{
		"kind":                     ev.Kind,
		"apiVersion":               ev.APIVersion,
		"level":                    ev.Level,
		"auditID":                  ev.AuditID,
		"stage":                    stage,
		"requestURI":               sanitizeRequestURI(ev.RequestURI),
		"verb":                     ev.Verb,
		"requestReceivedTimestamp": ev.RequestReceivedTimestamp,
		"stageTimestamp":           ev.StageTimestamp,
	}
	if ev.User != nil {
		sanitized["user"] = map[string]any{
			"username": ev.User.Username,
			"uid":      ev.User.UID,
			"groups":   ev.User.Groups,
		}
	}
	if ev.ImpersonatedUser != nil && ev.ImpersonatedUser.Username != "" {
		sanitized["impersonatedUser"] = map[string]any{
			"username": ev.ImpersonatedUser.Username,
			"groups":   ev.ImpersonatedUser.Groups,
		}
	}
	if ev.ObjectRef != nil {
		sanitized["objectRef"] = ev.ObjectRef
	}
	if ev.ResponseStatus != nil {
		sanitized["responseStatus"] = map[string]any{
			"code":   ev.ResponseStatus.Code,
			"status": ev.ResponseStatus.Status,
			"reason": ev.ResponseStatus.Reason,
		}
	}
	if len(ev.Annotations) > 0 {
		safeAnn := make(map[string]string)
		for k, v := range ev.Annotations {
			if strings.HasPrefix(k, "authorization.k8s.io/") || strings.HasPrefix(k, "authentication.k8s.io/") {
				safeAnn[k] = v
			}
		}
		if len(safeAnn) > 0 {
			sanitized["annotations"] = safeAnn
		}
	}

	rawBytes, err := json.Marshal(sanitized)
	if err != nil {
		return RawAuditRecord{}, fmt.Errorf("marshal sanitized audit event: %w", err)
	}

	return RawAuditRecord{
		ClusterID:     clusterID,
		AuditID:       ev.AuditID,
		Stage:         stage,
		ObservedAt:    observedAt,
		CollectedAt:   collectedAt.UTC(),
		Username:      username,
		OriginalEvent: rawBytes,
	}, nil
}

// Normalize converts a sanitized RawAuditRecord into a NormalizedAuditEvent,
// preserving subresources, non-resource URLs, impersonation, and distinguishing
// Kubernetes authorization annotations from HTTP response codes.
func Normalize(auditEventID int64, rec RawAuditRecord) (NormalizedAuditEvent, error) {
	var ev k8sAuditEvent
	if err := json.Unmarshal(rec.OriginalEvent, &ev); err != nil {
		return NormalizedAuditEvent{}, fmt.Errorf("unmarshal raw audit event %d: %w", auditEventID, err)
	}

	username := rec.Username
	if username == "" && ev.User != nil {
		username = strings.TrimSpace(ev.User.Username)
	}
	impersonated := ""
	if ev.ImpersonatedUser != nil {
		impersonated = strings.TrimSpace(ev.ImpersonatedUser.Username)
	}

	// Effective acting principal for authorization is impersonatedUser when present, else user.
	effectivePrincipal := username
	if impersonated != "" {
		effectivePrincipal = impersonated
	}
	principalType, saNS, saName := classifyPrincipal(effectivePrincipal)

	out := NormalizedAuditEvent{
		AuditEventID:            auditEventID,
		ClusterID:               rec.ClusterID,
		AuditID:                 rec.AuditID,
		Stage:                   rec.Stage,
		PrincipalType:           principalType,
		PrincipalName:           effectivePrincipal,
		ImpersonatedUser:        impersonated,
		ServiceAccountNamespace: saNS,
		ServiceAccountName:      saName,
		Verb:                    strings.ToLower(strings.TrimSpace(ev.Verb)),
		ObservedAt:              rec.ObservedAt.UTC(),
	}

	if ev.ObjectRef != nil && strings.TrimSpace(ev.ObjectRef.Resource) != "" {
		out.IsNonResource = false
		out.APIGroup = strings.TrimSpace(ev.ObjectRef.APIGroup)
		out.Resource = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Resource))
		out.Subresource = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Subresource))
		out.ResourceName = strings.TrimSpace(ev.ObjectRef.Name)
		out.TargetNamespace = strings.TrimSpace(ev.ObjectRef.Namespace)
	} else {
		out.IsNonResource = true
		out.NonResourceURL = stripQuery(ev.RequestURI)
	}

	respCode := 0
	if ev.ResponseStatus != nil {
		respCode = ev.ResponseStatus.Code
	}
	out.ResponseCode = respCode

	authDecision, authReason := classifyAuthorizationDecision(ev.Annotations, respCode)
	out.AuthorizationDecision = authDecision
	out.AuthorizationReason = authReason

	return out, nil
}

func classifyPrincipal(username string) (principalType, saNamespace, saName string) {
	u := strings.TrimSpace(username)
	if u == "" || u == "system:anonymous" {
		return PrincipalAnonymous, "", ""
	}
	if strings.HasPrefix(u, "system:serviceaccount:") {
		parts := strings.Split(strings.TrimPrefix(u, "system:serviceaccount:"), ":")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return PrincipalServiceAccount, parts[0], parts[1]
		}
		return PrincipalServiceAccount, "", ""
	}
	if strings.HasPrefix(u, "system:node:") {
		return PrincipalNode, "", ""
	}
	if strings.HasPrefix(u, "system:") {
		return PrincipalSystem, "", ""
	}
	return PrincipalUser, "", ""
}

// classifyAuthorizationDecision separates authorization annotations from HTTP response codes:
// - authorization.k8s.io/decision == "allow" => allowed (even if HTTP 404/409/422 occurred later!)
// - authorization.k8s.io/decision == "forbid" => denied
// - HTTP 401 without allow/forbid => auth_failed
// - Missing decision annotation with HTTP 403 => denied (fallback when RBAC reason omitted)
// - Missing decision annotation with HTTP 5xx => api_error
// - Otherwise unknown (never blindly equate HTTP 200 or 404 with authorization when annotation is missing).
func classifyAuthorizationDecision(annotations map[string]string, statusCode int) (string, string) {
	decision := strings.ToLower(strings.TrimSpace(annotations["authorization.k8s.io/decision"]))
	reason := strings.TrimSpace(annotations["authorization.k8s.io/reason"])

	switch decision {
	case "allow":
		return DecisionAllowed, reason
	case "forbid":
		return DecisionDenied, reason
	}

	if statusCode == 401 {
		return DecisionAuthFailed, reason
	}
	if statusCode == 403 {
		return DecisionDenied, reason
	}
	if statusCode >= 500 && statusCode < 600 {
		return DecisionAPIError, reason
	}
	return DecisionUnknown, reason
}

func parseAuditTimestamp(stageTS, reqTS string, fallback time.Time) time.Time {
	for _, raw := range []string{stageTS, reqTS} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC()
		}
	}
	return fallback.UTC()
}

func stripQuery(uri string) string {
	if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		return uri[:idx]
	}
	return uri
}

func sanitizeRequestURI(uri string) string {
	// Never retain token/secret query parameters if present in a URI.
	if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		base := uri[:idx]
		q := uri[idx+1:]
		lower := strings.ToLower(q)
		if strings.Contains(lower, "token=") || strings.Contains(lower, "secret=") || strings.Contains(lower, "password=") {
			return base + "?<REDACTED>"
		}
	}
	return uri
}

// StagePriority returns ordering priority so ResponseComplete supersedes ResponseStarted.
func StagePriority(stage string) int {
	switch stage {
	case "ResponseComplete":
		return 3
	case "Panic":
		return 3
	case "ResponseStarted":
		return 2
	case "RequestReceived":
		return 1
	default:
		return 0
	}
}
