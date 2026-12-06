package kubernetes

import (
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const RedactedPlaceholder = "<REDACTED>"

// ErrSecretDisallowed is returned if a Kubernetes Secret ever reaches the sanitizer.
var ErrSecretDisallowed = errors.New("kubernetes Secret objects must not be collected or persisted")

var sensitiveNameRegex = regexp.MustCompile(
	`(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth|bearer|cookie|session[_-]?key|dsn|connection[_-]?string|database[_-]?url|signing[_-]?key|tls[_-]?key)`,
)

var sensitiveFlagNames = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"api-key",
	"apikey",
	"access-key",
	"private-key",
	"auth",
	"credential",
	"dsn",
	"database-url",
	"connection-string",
}

// Standard non-sensitive Kubernetes annotations that contain words like "key" or "account".
var safeAnnotationKeys = map[string]struct{}{
	"kubernetes.io/service-account.name": {},
	"kubernetes.io/service-account.uid":  {},
	"deployment.kubernetes.io/revision":  {},
}

// SanitizeObject returns a deep-copied, sanitized Kubernetes resource ready for
// persistence. It rejects Secrets, strips ConfigMap data payloads (retaining
// only metadata and key names), removes managedFields and last-applied-configuration,
// and redacts sensitive annotations, literal env vars, and CLI flag values while
// preserving secretKeyRef / configMapKeyRef references.
func SanitizeObject(obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	if obj == nil {
		return nil, errors.New("cannot sanitize nil object")
	}
	if strings.EqualFold(obj.GetKind(), "Secret") {
		return nil, ErrSecretDisallowed
	}

	cp := obj.DeepCopy()
	content := cp.Object

	sanitizeMetadata(content)

	switch cp.GetKind() {
	case "ConfigMap":
		sanitizeConfigMap(content)
	case "Pod":
		if spec, ok := content["spec"].(map[string]any); ok {
			sanitizePodSpec(spec)
		}
	case "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job":
		if podSpec := nestedMap(content, "spec", "template", "spec"); podSpec != nil {
			sanitizePodSpec(podSpec)
		}
		if tplMeta := nestedMap(content, "spec", "template", "metadata"); tplMeta != nil {
			sanitizeAnnotationsMap(tplMeta)
		}
	case "CronJob":
		if podSpec := nestedMap(content, "spec", "jobTemplate", "spec", "template", "spec"); podSpec != nil {
			sanitizePodSpec(podSpec)
		}
		if tplMeta := nestedMap(content, "spec", "jobTemplate", "spec", "template", "metadata"); tplMeta != nil {
			sanitizeAnnotationsMap(tplMeta)
		}
	}

	return cp, nil
}

func sanitizeMetadata(content map[string]any) {
	meta, ok := content["metadata"].(map[string]any)
	if !ok {
		return
	}
	delete(meta, "managedFields")
	sanitizeAnnotationsMap(meta)
}

func sanitizeAnnotationsMap(meta map[string]any) {
	ann, ok := meta["annotations"].(map[string]any)
	if !ok || len(ann) == 0 {
		return
	}
	delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
	for k, v := range ann {
		if _, safe := safeAnnotationKeys[k]; safe {
			continue
		}
		strVal, isStr := v.(string)
		if sensitiveNameRegex.MatchString(k) || (isStr && looksLikeSecretValue(strVal)) {
			ann[k] = RedactedPlaceholder
		}
	}
	if len(ann) == 0 {
		delete(meta, "annotations")
	}
}

func sanitizeConfigMap(content map[string]any) {
	if data, ok := content["data"].(map[string]any); ok {
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		delete(content, "data")
		content["data_keys"] = keys
	}
	if binData, ok := content["binaryData"].(map[string]any); ok {
		keys := make([]string, 0, len(binData))
		for k := range binData {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		delete(content, "binaryData")
		content["binary_data_keys"] = keys
	}
}

func sanitizePodSpec(podSpec map[string]any) {
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list, ok := podSpec[field].([]any)
		if !ok {
			continue
		}
		for _, item := range list {
			container, ok := item.(map[string]any)
			if !ok {
				continue
			}
			sanitizeContainer(container)
		}
	}
}

func sanitizeContainer(container map[string]any) {
	if envList, ok := container["env"].([]any); ok {
		for _, item := range envList {
			envVar, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := envVar["name"].(string)
			val, hasVal := envVar["value"].(string)
			if !hasVal || val == "" {
				// Preserve valueFrom (secretKeyRef / configMapKeyRef) intact.
				continue
			}
			if sensitiveNameRegex.MatchString(name) || looksLikeSecretValue(val) {
				envVar["value"] = RedactedPlaceholder
			}
		}
	}

	for _, field := range []string{"command", "args"} {
		if rawList, ok := container[field].([]any); ok {
			sanitizeStringArgs(rawList)
		}
	}
}

func sanitizeStringArgs(args []any) {
	redactNext := false
	for i, item := range args {
		s, ok := item.(string)
		if !ok {
			redactNext = false
			continue
		}
		if redactNext {
			args[i] = RedactedPlaceholder
			redactNext = false
			continue
		}
		if looksLikeSecretValue(s) {
			args[i] = RedactedPlaceholder
			continue
		}
		if strings.HasPrefix(s, "-") {
			trimmed := strings.TrimLeft(s, "-")
			if eqIdx := strings.IndexByte(trimmed, '='); eqIdx > 0 {
				flagName := strings.ToLower(trimmed[:eqIdx])
				if isSensitiveFlagName(flagName) {
					prefix := s[:strings.IndexByte(s, '=')+1]
					args[i] = prefix + RedactedPlaceholder
					continue
				}
			} else if isSensitiveFlagName(strings.ToLower(trimmed)) {
				redactNext = true
				continue
			}
		}
		if sanitized, changed := redactURLCredentials(s); changed {
			args[i] = sanitized
		}
	}
}

func isSensitiveFlagName(name string) bool {
	for _, s := range sensitiveFlagNames {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

func looksLikeSecretValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "-----BEGIN ") && strings.Contains(trimmed, "PRIVATE KEY-----") {
		return true
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "bearer ") || strings.HasPrefix(lower, "basic ") {
		return true
	}
	// Detect compact JWT format (three base64url segments starting with eyJ).
	if strings.HasPrefix(trimmed, "eyJ") && strings.Count(trimmed, ".") == 2 && !strings.ContainsAny(trimmed, " \t\n") {
		return true
	}
	if _, changed := redactURLCredentials(trimmed); changed {
		return true
	}
	return false
}

func redactURLCredentials(raw string) (string, bool) {
	if !strings.Contains(raw, "://") || !strings.Contains(raw, "@") {
		return raw, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw, false
	}
	if _, hasPass := u.User.Password(); hasPass {
		u.User = url.UserPassword(u.User.Username(), RedactedPlaceholder)
		return u.String(), true
	}
	return raw, false
}

func nestedMap(root map[string]any, path ...string) map[string]any {
	cur := root
	for _, key := range path {
		next, ok := cur[key].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}
