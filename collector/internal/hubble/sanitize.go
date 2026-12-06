package hubble

import (
	"net/url"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"google.golang.org/protobuf/proto"
)

const redactedValue = "<REDACTED>"

var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
	"api-key":             {},
}

var sensitiveQueryKeySubstrings = []string{
	"token",
	"secret",
	"password",
	"passwd",
	"key",
	"auth",
	"credential",
	"sig",
}

// SanitizeFlow returns a flow suitable for persistence without mutating the
// caller's protobuf message when sensitive L7 HTTP headers or query parameters
// are present. Non-L7 flows are returned unchanged without copying.
func SanitizeFlow(f *flowpb.Flow) *flowpb.Flow {
	if f == nil || f.GetL7() == nil {
		return f
	}
	httpRec := f.GetL7().GetHttp()
	if httpRec == nil {
		return f
	}

	needsClone := false
	for _, h := range httpRec.GetHeaders() {
		if isSensitiveHeader(h.GetKey()) {
			needsClone = true
			break
		}
	}
	if !needsClone && hasSensitiveQuery(httpRec.GetUrl()) {
		needsClone = true
	}
	if !needsClone {
		return f
	}

	cloned := proto.Clone(f).(*flowpb.Flow)
	clonedHTTP := cloned.GetL7().GetHttp()
	for _, h := range clonedHTTP.GetHeaders() {
		if isSensitiveHeader(h.GetKey()) {
			h.Value = redactedValue
		}
	}
	if sanitizedURL, changed := sanitizeURLQuery(clonedHTTP.GetUrl()); changed {
		clonedHTTP.Url = sanitizedURL
	}
	return cloned
}

func isSensitiveHeader(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if _, ok := sensitiveHeaderNames[lower]; ok {
		return true
	}
	return strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "credential")
}

func hasSensitiveQuery(rawURL string) bool {
	if !strings.Contains(rawURL, "?") {
		return false
	}
	_, changed := sanitizeURLQuery(rawURL)
	return changed
}

func sanitizeURLQuery(rawURL string) (string, bool) {
	if !strings.Contains(rawURL, "?") {
		return rawURL, false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, false
	}
	q := u.Query()
	changed := false
	for k := range q {
		lower := strings.ToLower(k)
		for _, sub := range sensitiveQueryKeySubstrings {
			if strings.Contains(lower, sub) {
				q.Set(k, redactedValue)
				changed = true
				break
			}
		}
	}
	if !changed {
		return rawURL, false
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}
