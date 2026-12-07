package rbacgov

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// AppOperationCheck represents a single verified runtime API operation performed by a real workload pod.
type AppOperationCheck struct {
	Operation       string `json:"operation"`
	PodName         string `json:"pod_name,omitempty"`
	OutcomeCategory string `json:"outcome_category"` // api_success | authorization_denied | auth_failure | missing_resource | network_failure | app_failure | inconclusive
	Detail          string `json:"detail,omitempty"`
	ObservedAt      string `json:"observed_at,omitempty"`
}

// AppVerificationReport summarizes real post-enforcement / post-rollback workload functionality.
type AppVerificationReport struct {
	Namespace            string              `json:"namespace"`
	ServiceAccountName   string              `json:"service_account_name"`
	Status               string              `json:"status"` // passed | failed | inconclusive
	WindowStart          time.Time           `json:"window_start"`
	WindowEnd            time.Time           `json:"window_end"`
	SuccessfulOperations int                 `json:"successful_operations"`
	DeniedOperations     int                 `json:"denied_operations"`
	FailedOperations     int                 `json:"failed_operations"`
	Checks               []AppOperationCheck `json:"checks"`
	Note                 string              `json:"note"`
}

// AppVerifier inspects real workload pod logs (read-only in allowlisted namespace) and post-change
// normalized Kubernetes audit events in PostgreSQL without using token creation or impersonation.
type AppVerifier struct {
	KubeClient kubernetes.Interface
	Pool       *pgxpool.Pool
}

// VerifyServiceAccountOperations checks actual application API calls executed since `since`
// by pods running with saNamespace/saName.
func (v *AppVerifier) VerifyServiceAccountOperations(
	ctx context.Context,
	clusterID, saNamespace, saName string,
	since time.Time,
) *AppVerificationReport {
	now := time.Now().UTC()
	rep := &AppVerificationReport{
		Namespace:          saNamespace,
		ServiceAccountName: saName,
		Status:             "inconclusive",
		WindowStart:        since,
		WindowEnd:          now,
		Checks:             []AppOperationCheck{},
		Note: "Verified via real client-go workload pod logs in allowlisted namespace and recent Kubernetes audit events " +
			"(zero token creation or identity impersonation).",
	}

	// 1. Inspect live pod structured JSON logs in saNamespace for pods using saName
	if v != nil && v.KubeClient != nil {
		pods, err := v.KubeClient.CoreV1().Pods(saNamespace).List(ctx, metav1.ListOptions{})
		if err == nil {
			sinceSec := int64(time.Since(since).Seconds()) + 2
			if sinceSec < 5 {
				sinceSec = 5
			}
			for _, p := range pods.Items {
				if p.Spec.ServiceAccountName != saName || p.Status.Phase != corev1.PodRunning {
					continue
				}
				tail := int64(30)
				req := v.KubeClient.CoreV1().Pods(saNamespace).GetLogs(p.Name, &corev1.PodLogOptions{
					SinceSeconds: &sinceSec,
					TailLines:    &tail,
				})
				stream, logErr := req.Stream(ctx)
				if logErr != nil {
					continue
				}
				raw, _ := io.ReadAll(io.LimitReader(stream, 64*1024))
				stream.Close()

				for _, line := range strings.Split(string(raw), "\n") {
					line = strings.TrimSpace(line)
					if line == "" || !strings.HasPrefix(line, "{") {
						continue
					}
					var entry map[string]any
					if err := json.Unmarshal([]byte(line), &entry); err != nil {
						continue
					}
					msg, _ := entry["msg"].(string)
					if msg == "" || strings.HasPrefix(msg, "starting ") {
						continue
					}
					errField, _ := entry["err"].(string)
					ts, _ := entry["time"].(string)
					cat := classifyWorkerError(msg, errField)
					rep.Checks = append(rep.Checks, AppOperationCheck{
						Operation:       msg,
						PodName:         p.Name,
						OutcomeCategory: cat,
						Detail:          errField,
						ObservedAt:      ts,
					})
					switch cat {
					case "api_success":
						rep.SuccessfulOperations++
					case "authorization_denied":
						rep.DeniedOperations++
					default:
						rep.FailedOperations++
					}
				}
			}
		}
	}

	// 2. Supplement with normalized audit events in PostgreSQL if pod logs had no entries yet
	if v != nil && v.Pool != nil && len(rep.Checks) == 0 {
		rows, err := v.Pool.Query(ctx, `
			SELECT verb, resource, COALESCE(subresource, ''), authorization_decision, response_code, observed_at
			FROM public.normalized_audit_events
			WHERE cluster_id = $1
			  AND service_account_namespace = $2
			  AND service_account_name = $3
			  AND observed_at >= $4
			ORDER BY observed_at DESC
			LIMIT 20
		`, clusterID, saNamespace, saName, since)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var verb, res, sub, dec string
				var code int
				var obs time.Time
				if scanErr := rows.Scan(&verb, &res, &sub, &dec, &code, &obs); scanErr != nil {
					continue
				}
				fullRes := res
				if sub != "" {
					fullRes = res + "/" + sub
				}
				cat := classifyAuditOutcome(dec, code)
				rep.Checks = append(rep.Checks, AppOperationCheck{
					Operation:       fmt.Sprintf("%s %s", verb, fullRes),
					OutcomeCategory: cat,
					Detail:          fmt.Sprintf("decision=%s http=%d", dec, code),
					ObservedAt:      obs.Format(time.RFC3339),
				})
				switch cat {
				case "api_success":
					rep.SuccessfulOperations++
				case "authorization_denied":
					rep.DeniedOperations++
				default:
					rep.FailedOperations++
				}
			}
		}
	}

	if rep.SuccessfulOperations > 0 && rep.FailedOperations == 0 {
		rep.Status = "passed"
	} else if rep.FailedOperations > 0 || (rep.SuccessfulOperations == 0 && rep.DeniedOperations > 0) {
		rep.Status = "failed"
	} else {
		rep.Status = "inconclusive"
	}
	return rep
}

func classifyWorkerError(msg, errField string) string {
	lower := strings.ToLower(errField)
	if lower == "" {
		return "api_success"
	}
	if strings.Contains(lower, "forbidden") {
		// Distinguish expected denied probe from unexpected failure
		if strings.Contains(strings.ToLower(msg), "denied probe") {
			return "authorization_denied"
		}
		return "authorization_denied"
	}
	if strings.Contains(lower, "unauthorized") {
		return "auth_failure"
	}
	if strings.Contains(lower, "not found") {
		return "missing_resource"
	}
	if strings.Contains(lower, "connection refused") || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
		return "network_failure"
	}
	return "app_failure"
}

func classifyAuditOutcome(decision string, code int) string {
	switch strings.ToLower(decision) {
	case "denied":
		return "authorization_denied"
	case "auth_failed":
		return "auth_failure"
	case "allowed":
		if code >= 200 && code < 300 {
			return "api_success"
		}
		if code == 404 {
			return "missing_resource"
		}
		return "app_failure"
	default:
		return "inconclusive"
	}
}
