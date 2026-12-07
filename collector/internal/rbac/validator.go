package rbac

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	sigsyaml "sigs.k8s.io/yaml"
)

var (
	rfc1123NameRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

	validVerbs = map[string]bool{
		"get": true, "list": true, "watch": true,
		"create": true, "update": true, "patch": true,
		"delete": true, "deletecollection": true,
		"use": true, "bind": true, "escalate": true, "impersonate": true,
		"approve": true, "sign": true, "*": true,
	}

	escalationVerbs = map[string]bool{
		"bind": true, "escalate": true, "impersonate": true,
	}

	sensitiveResources = map[string]bool{
		"secrets": true, "pods/exec": true, "pods/attach": true, "pods/portforward": true,
		"serviceaccounts/token": true, "nodes": true, "nodes/proxy": true,
		"certificatesigningrequests": true, "mutatingwebhookconfigurations": true,
		"validatingwebhookconfigurations": true, "roles": true, "rolebindings": true,
		"clusterroles": true, "clusterrolebindings": true,
	}

	protectedNamespaces = map[string]bool{
		"kube-system": true, "kube-public": true, "kube-node-lease": true,
		"argocd": true, "kube-hardening": true, "boutique": true,
	}
)

// ValidationCheck records an individual deterministic check result across stages 1–4.
type ValidationCheck struct {
	Stage    string `json:"stage"` // schema | resource | security | server_side
	Check    string `json:"check"`
	Passed   bool   `json:"passed"`
	Severity string `json:"severity"` // info | warning | error
	Message  string `json:"message"`
}

// DiscoveryResourceInfo describes an API resource discovered from kube-apiserver.
type DiscoveryResourceInfo struct {
	Group      string
	Name       string
	Namespaced bool
}

// RBACValidationInput holds all inputs required for full 4-stage RBAC validation.
type RBACValidationInput struct {
	ClusterID           string
	TargetNamespace     string
	TargetSAName        string
	AllowedNamespaces   []string
	ProposedYAML        string
	ExtraDeleteActions  []RBACChangeAction // optional managed Roles/RoleBindings to remove during refinement
	Snapshot            RBACSnapshot
	ObservedAllowed     []PermissionQuery
	ObservedDenied      []PermissionQuery
	RequiredQueries     []PermissionQuery
	DiscoveredResources map[string]DiscoveryResourceInfo // key: "<group>/<resource>"
	ServiceAccountExists *bool
	ServerDryRunClient  kubernetes.Interface // optional; performs real Server-Side DryRun=All when non-nil
}

// RBACValidationReport is the complete 4-stage deterministic RBAC validation + effective diff output.
type RBACValidationReport struct {
	ValidationStatus     string                   `json:"validation_status"` // valid | valid_with_warnings | invalid | incomplete_analysis | unsupported_policy_semantics
	Valid                bool                     `json:"valid"`
	ManifestBundleHash   string                   `json:"manifest_bundle_hash"`
	ConfigurationSnapID  string                   `json:"configuration_snapshot_id"`
	ParsedChanges        []RBACChangeAction       `json:"parsed_changes"`
	ParsedManifestsJSON  []json.RawMessage        `json:"parsed_manifests_json"`
	EffectiveDiff        *EffectivePermissionDiff `json:"effective_diff,omitempty"`
	Checks               []ValidationCheck        `json:"checks"`
	BlockingErrors       []string                 `json:"blocking_errors"`
	Warnings             []string                 `json:"warnings"`
	UnsupportedSemantics []string                 `json:"unsupported_semantics"`
	ServerSideDryRunOK   *bool                    `json:"server_side_dry_run_ok,omitempty"`
	ServerSideNotice     string                   `json:"server_side_notice"`
}

// ValidateRBACBundle runs all 4 deterministic validation stages plus offline effective permission diffing.
func ValidateRBACBundle(ctx context.Context, in RBACValidationInput) *RBACValidationReport {
	rep := &RBACValidationReport{
		ConfigurationSnapID:  in.Snapshot.SnapshotID,
		ParsedChanges:        []RBACChangeAction{},
		ParsedManifestsJSON:  []json.RawMessage{},
		Checks:               []ValidationCheck{},
		BlockingErrors:       []string{},
		Warnings:             []string{},
		UnsupportedSemantics: []string{},
		ServerSideNotice:     "Kubernetes server-side dry-run validates schema and admission only; it is NOT proof of least privilege or effective authorization.",
	}

	add := func(stage, check string, passed bool, severity, msg string) {
		rep.Checks = append(rep.Checks, ValidationCheck{
			Stage: stage, Check: check, Passed: passed, Severity: severity, Message: msg,
		})
		if !passed {
			switch severity {
			case "error":
				rep.BlockingErrors = append(rep.BlockingErrors, msg)
			case "warning":
				rep.Warnings = append(rep.Warnings, msg)
			}
		}
	}

	allowNS := make(map[string]bool)
	for _, ns := range in.AllowedNamespaces {
		if strings.TrimSpace(ns) != "" {
			allowNS[strings.TrimSpace(ns)] = true
		}
	}
	if len(allowNS) == 0 {
		allowNS["argus-rbac-test"] = true
	}

	// ---- STAGE 1: YAML/JSON Schema & Structural Validation ----
	if strings.TrimSpace(in.ProposedYAML) == "" {
		add("schema", "non_empty_manifest", false, "error", "Proposed RBAC manifest bundle is empty.")
		rep.ValidationStatus = "invalid"
		return rep
	}

	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewBufferString(in.ProposedYAML), 4096)
	var rawDocs []json.RawMessage
	var parsedRoles []*rbacv1.Role
	var parsedBindings []*rbacv1.RoleBinding
	proposedRoleNames := make(map[string]bool)

	for {
		var rawObj map[string]any
		err := dec.Decode(&rawObj)
		if err == io.EOF {
			break
		}
		if err != nil {
			add("schema", "yaml_parse", false, "error", fmt.Sprintf("Invalid YAML/JSON manifest document: %v", err))
			rep.ValidationStatus = "invalid"
			return rep
		}
		if len(rawObj) == 0 {
			continue
		}
		jsonBytes, err := json.Marshal(rawObj)
		if err != nil {
			add("schema", "json_marshal", false, "error", fmt.Sprintf("Failed to canonicalize manifest: %v", err))
			continue
		}
		rawDocs = append(rawDocs, jsonBytes)

		apiVer, _ := rawObj["apiVersion"].(string)
		kind, _ := rawObj["kind"].(string)

		if kind == "ClusterRole" || kind == "ClusterRoleBinding" {
			add("security", "no_cluster_scoped_rbac", false, "error",
				fmt.Sprintf("Modifying or creating cluster-scoped %s is prohibited in Phase 7C; only namespaced Role and RoleBinding are supported for enforcement.", kind))
			rep.UnsupportedSemantics = append(rep.UnsupportedSemantics, fmt.Sprintf("Cluster-scoped %s enforcement unsupported", kind))
			continue
		}
		if apiVer != "rbac.authorization.k8s.io/v1" || (kind != "Role" && kind != "RoleBinding") {
			add("schema", "api_version_and_kind", false, "error",
				fmt.Sprintf("Unsupported apiVersion/kind %q/%q (expected rbac.authorization.k8s.io/v1 Role or RoleBinding).", apiVer, kind))
			continue
		}
		add("schema", "api_version_and_kind", true, "info", fmt.Sprintf("Valid %s/%s manifest.", apiVer, kind))

		switch kind {
		case "Role":
			var role rbacv1.Role
			if err := json.Unmarshal(jsonBytes, &role); err != nil {
				add("schema", "role_decode", false, "error", fmt.Sprintf("Failed to decode Role: %v", err))
				continue
			}
			validateRoleStruct(&role, in, allowNS, add, &rep.UnsupportedSemantics)
			parsedRoles = append(parsedRoles, &role)
			proposedRoleNames[role.Name] = true

			rr := ParseRoleFromJSON(in.ClusterID, "proposed:"+role.Name, "Role", role.Namespace, role.Name, "proposed", jsonBytes)
			op := "create"
			for _, ex := range in.Snapshot.Roles {
				if ex.Kind == "Role" && ex.Namespace == role.Namespace && ex.Name == role.Name {
					op = "update"
					break
				}
			}
			rep.ParsedChanges = append(rep.ParsedChanges, RBACChangeAction{
				Operation: op, Kind: "Role", Namespace: role.Namespace, Name: role.Name, Role: &rr,
			})

		case "RoleBinding":
			var rb rbacv1.RoleBinding
			if err := json.Unmarshal(jsonBytes, &rb); err != nil {
				add("schema", "rolebinding_decode", false, "error", fmt.Sprintf("Failed to decode RoleBinding: %v", err))
				continue
			}
			validateRoleBindingStruct(&rb, in, allowNS, proposedRoleNames, add)
			parsedBindings = append(parsedBindings, &rb)

			br := ParseBindingFromJSON(in.ClusterID, "proposed:"+rb.Name, "RoleBinding", rb.Namespace, rb.Name, "proposed", jsonBytes)
			op := "create"
			for _, ex := range in.Snapshot.Bindings {
				if ex.Kind == "RoleBinding" && ex.Namespace == rb.Namespace && ex.Name == rb.Name {
					op = "update"
					break
				}
			}
			rep.ParsedChanges = append(rep.ParsedChanges, RBACChangeAction{
				Operation: op, Kind: "RoleBinding", Namespace: rb.Namespace, Name: rb.Name, Binding: &br,
			})
		}
	}

	if len(rawDocs) == 0 {
		add("schema", "non_empty_docs", false, "error", "No YAML documents found in manifest bundle.")
		rep.ValidationStatus = "invalid"
		return rep
	}
	rep.ParsedManifestsJSON = rawDocs
	rep.ManifestBundleHash = ComputeManifestBundleHash(rawDocs)

	// Append any explicit managed deletions (e.g. removing superseded binding during refinement)
	allChanges := append([]RBACChangeAction(nil), rep.ParsedChanges...)
	allChanges = append(allChanges, in.ExtraDeleteActions...)

	// ---- STAGE 2: Resource Existence & Kubernetes Discovery Validation ----
	if in.ServiceAccountExists != nil {
		add("resource", "target_service_account_exists", *in.ServiceAccountExists, "error",
			fmt.Sprintf("Target ServiceAccount %s/%s exists in cluster.", in.TargetNamespace, in.TargetSAName))
	}
	if len(in.DiscoveredResources) > 0 {
		for _, role := range parsedRoles {
			for _, rule := range role.Rules {
				groups := rule.APIGroups
				if len(groups) == 0 {
					groups = []string{""}
				}
				for _, g := range groups {
					if g == "*" {
						continue
					}
					for _, rawRes := range rule.Resources {
						if rawRes == "*" || strings.Contains(rawRes, "*") {
							continue
						}
						baseRes, _ := splitResourceSubresource(rawRes)
						key := strings.ToLower(g + "/" + baseRes)
						info, ok := in.DiscoveredResources[key]
						if !ok {
							add("resource", "discovery_resource_exists", false, "warning",
								fmt.Sprintf("Resource %q in API group %q was not found in cluster API discovery (verify if CRD or typo).", rawRes, g))
						} else if !info.Namespaced {
							add("resource", "namespaced_resource_scope", false, "error",
								fmt.Sprintf("Resource %q in group %q is cluster-scoped and cannot be granted via a namespaced Role.", rawRes, g))
						}
					}
				}
			}
		}
	}

	// ---- STAGE 3: Effective Permission Diff, Shared-Role, Denied-Expansion & Security Validation ----
	diff := CompareEffectivePermissions(
		in.Snapshot,
		in.TargetNamespace,
		in.TargetSAName,
		allChanges,
		in.ObservedAllowed,
		in.RequiredQueries,
		in.ObservedDenied,
	)
	rep.EffectiveDiff = diff
	rep.UnsupportedSemantics = dedupeStrings(append(rep.UnsupportedSemantics, diff.UnsupportedSemantics...))

	if diff.SharedRoleBlocked {
		for _, reason := range diff.SharedRoleBlockReasons {
			add("security", "shared_role_protection", false, "error", reason)
		}
	} else {
		add("security", "shared_role_protection", true, "info", "No unrelated identities are impacted by Role/RoleBinding modifications.")
	}

	// Check denied-only audit request privilege expansion!
	deniedOnlySet := make(map[string]bool, len(in.ObservedDenied))
	allowedSet := make(map[string]bool, len(in.ObservedAllowed))
	for _, q := range in.ObservedAllowed {
		allowedSet[q.TupleKey()] = true
	}
	for _, q := range in.ObservedDenied {
		if !allowedSet[q.TupleKey()] {
			deniedOnlySet[q.TupleKey()] = true
		}
	}
	for _, ng := range diff.NewlyGranted {
		if deniedOnlySet[ng.Query.TupleKey()] {
			add("security", "no_denied_request_privilege_expansion", false, "error",
				fmt.Sprintf("Unauthorized privilege expansion rejected: newly grants denied-only operation %s.", ng.Query.TupleKey()))
		} else {
			add("security", "unexpected_privilege_expansion", false, "warning",
				fmt.Sprintf("Proposed manifests grant a permission not previously held: %s.", ng.Query.TupleKey()))
		}
	}
	for _, risk := range diff.ObservedPermissionsAtRisk {
		add("security", "observed_permission_removed", false, "warning",
			fmt.Sprintf("Proposed change removes a runtime-observed permission: %s.", risk.Query.TupleKey()))
	}
	for _, rem := range diff.RemainingExcessivePermissions {
		add("security", "overlapping_binding_remaining_access", false, "warning",
			fmt.Sprintf("Permission %s remains granted through another overlapping binding even after this change.", rem.Query.TupleKey()))
	}

	// ---- STAGE 4: Kubernetes Server-Side Dry-Run Validation (when authorized client provided) ----
	if in.ServerDryRunClient != nil && len(rep.BlockingErrors) == 0 {
		dryOK := true
		proposedRoleSet := make(map[string]bool, len(parsedRoles))
		existingRoleSet := make(map[string]bool, len(in.Snapshot.Roles))
		for _, r := range in.Snapshot.Roles {
			if r.Kind == "Role" {
				existingRoleSet[r.Namespace+"/"+r.Name] = true
			}
		}
		for _, role := range parsedRoles {
			proposedRoleSet[role.Namespace+"/"+role.Name] = true
			err := serverDryRunRole(ctx, in.ServerDryRunClient, role)
			if err != nil {
				dryOK = false
				add("server_side", "role_dry_run", false, "error",
					fmt.Sprintf("Server-side dry-run rejected Role %s/%s: %v", role.Namespace, role.Name, err))
			} else {
				add("server_side", "role_dry_run", true, "info",
					fmt.Sprintf("Server-side dry-run accepted Role %s/%s.", role.Namespace, role.Name))
			}
		}
		for _, rb := range parsedBindings {
			err := serverDryRunRoleBinding(ctx, in.ServerDryRunClient, rb)
			if err != nil {
				// Kubernetes RBAC anti-escalation lookup returns NotFound during dry-run when a RoleBinding
				// references a brand-new Role created in the same multi-document bundle (not yet persisted).
				refKey := rb.Namespace + "/" + rb.RoleRef.Name
				if rb.RoleRef.Kind == "Role" && proposedRoleSet[refKey] && !existingRoleSet[refKey] && apierrors.IsNotFound(err) {
					add("server_side", "rolebinding_dry_run", true, "info",
						fmt.Sprintf("RoleBinding %s/%s targets new Role %q created in the same bundle (Role dry-run passed; server-side binding lookup deferred until Role creation).", rb.Namespace, rb.Name, rb.RoleRef.Name))
					continue
				}
				dryOK = false
				add("server_side", "rolebinding_dry_run", false, "error",
					fmt.Sprintf("Server-side dry-run rejected RoleBinding %s/%s: %v", rb.Namespace, rb.Name, err))
			} else {
				add("server_side", "rolebinding_dry_run", true, "info",
					fmt.Sprintf("Server-side dry-run accepted RoleBinding %s/%s.", rb.Namespace, rb.Name))
			}
		}
		rep.ServerSideDryRunOK = &dryOK
	}

	rep.Valid = len(rep.BlockingErrors) == 0
	switch {
	case !rep.Valid:
		rep.ValidationStatus = "invalid"
	case len(rep.UnsupportedSemantics) > 0:
		rep.ValidationStatus = "unsupported_policy_semantics"
	case len(rep.Warnings) > 0:
		rep.ValidationStatus = "valid_with_warnings"
	default:
		rep.ValidationStatus = "valid"
	}
	return rep
}

func validateRoleStruct(
	role *rbacv1.Role,
	in RBACValidationInput,
	allowNS map[string]bool,
	add func(stage, check string, passed bool, severity, msg string),
	unsup *[]string,
) {
	if role.Name == "" || len(role.Name) > 63 || !rfc1123NameRe.MatchString(role.Name) {
		add("schema", "role_metadata_name", false, "error", fmt.Sprintf("Invalid Role metadata.name %q.", role.Name))
	}
	if strings.HasPrefix(role.Name, "system:") || role.Name == "cluster-admin" || role.Name == "admin" || role.Name == "edit" || role.Name == "view" {
		add("security", "no_system_managed_role", false, "error", fmt.Sprintf("Modifying system-managed Role %q is prohibited.", role.Name))
	}
	if protectedNamespaces[role.Namespace] || !allowNS[role.Namespace] {
		add("security", "namespace_allowlist", false, "error",
			fmt.Sprintf("Role namespace %q is outside the authorized enforcement allowlist.", role.Namespace))
	}
	if role.Namespace != in.TargetNamespace {
		add("schema", "role_namespace_match", false, "error",
			fmt.Sprintf("Role namespace %q does not match target namespace %q.", role.Namespace, in.TargetNamespace))
	}
	if len(role.Rules) == 0 {
		add("schema", "role_rules_non_empty", false, "error", fmt.Sprintf("Role %q has no rules.", role.Name))
	}

	for _, rule := range role.Rules {
		if len(rule.NonResourceURLs) > 0 {
			add("schema", "no_nonresource_in_role", false, "error",
				fmt.Sprintf("Namespaced Role %q cannot declare nonResourceURLs.", role.Name))
			*unsup = append(*unsup, "nonResourceURLs in namespaced Role")
		}
		if len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
			add("schema", "rule_resources_and_verbs", false, "error",
				fmt.Sprintf("Role %q contains a rule with empty resources or verbs.", role.Name))
		}
		for _, g := range rule.APIGroups {
			if g == "*" {
				add("security", "no_wildcard_apigroup", false, "error", fmt.Sprintf("Wildcard apiGroup '*' rejected in Role %q.", role.Name))
			}
		}
		for _, res := range rule.Resources {
			rl := strings.ToLower(strings.TrimSpace(res))
			if rl == "*" || strings.Contains(rl, "*") {
				add("security", "no_wildcard_resource", false, "error", fmt.Sprintf("Wildcard resource %q rejected in Role %q.", res, role.Name))
			}
			if rl == "serviceaccounts/token" {
				for _, v := range rule.Verbs {
					if strings.EqualFold(v, "create") {
						add("security", "no_token_creation_escalation", false, "error",
							fmt.Sprintf("Privilege escalation rejected: create serviceaccounts/token in Role %q.", role.Name))
					}
				}
			}
			if sensitiveResources[rl] {
				add("security", "sensitive_resource_access", false, "warning",
					fmt.Sprintf("Role %q grants access to sensitive resource %q; verify carefully.", role.Name, rl))
			}
		}
		for _, v := range rule.Verbs {
			vl := strings.ToLower(strings.TrimSpace(v))
			if vl == "*" {
				add("security", "no_wildcard_verb", false, "error", fmt.Sprintf("Wildcard verb '*' rejected in Role %q.", role.Name))
			} else if !validVerbs[vl] {
				add("schema", "valid_verb", false, "error", fmt.Sprintf("Invalid Kubernetes RBAC verb %q in Role %q.", v, role.Name))
			}
			if escalationVerbs[vl] {
				add("security", "no_privilege_escalation_verb", false, "error",
					fmt.Sprintf("Privilege escalation verb %q rejected in Role %q.", vl, role.Name))
			}
			if len(rule.ResourceNames) > 0 && (vl == "create" || vl == "deletecollection") {
				add("schema", "invalid_resource_names_verb", false, "error",
					fmt.Sprintf("Role %q combines resourceNames %v with verb %q, which Kubernetes does not support.", role.Name, rule.ResourceNames, vl))
			}
			if len(rule.ResourceNames) > 0 && (vl == "list" || vl == "watch") {
				add("schema", "resource_names_list_watch_note", false, "warning",
					fmt.Sprintf("Role %q combines resourceNames with %q; clients must pass metadata.name fieldSelector.", role.Name, vl))
			}
		}
	}
}

func validateRoleBindingStruct(
	rb *rbacv1.RoleBinding,
	in RBACValidationInput,
	allowNS map[string]bool,
	proposedRoleNames map[string]bool,
	add func(stage, check string, passed bool, severity, msg string),
) {
	if rb.Name == "" || len(rb.Name) > 63 || !rfc1123NameRe.MatchString(rb.Name) {
		add("schema", "binding_metadata_name", false, "error", fmt.Sprintf("Invalid RoleBinding metadata.name %q.", rb.Name))
	}
	if strings.HasPrefix(rb.Name, "system:") {
		add("security", "no_system_managed_binding", false, "error", fmt.Sprintf("Modifying system-managed RoleBinding %q is prohibited.", rb.Name))
	}
	if protectedNamespaces[rb.Namespace] || !allowNS[rb.Namespace] {
		add("security", "namespace_allowlist", false, "error",
			fmt.Sprintf("RoleBinding namespace %q is outside the authorized enforcement allowlist.", rb.Namespace))
	}
	if rb.Namespace != in.TargetNamespace {
		add("schema", "binding_namespace_match", false, "error",
			fmt.Sprintf("RoleBinding namespace %q does not match target namespace %q.", rb.Namespace, in.TargetNamespace))
	}

	if rb.RoleRef.APIGroup != "rbac.authorization.k8s.io" || (rb.RoleRef.Kind != "Role" && rb.RoleRef.Kind != "ClusterRole") || rb.RoleRef.Name == "" {
		add("schema", "binding_roleref", false, "error",
			fmt.Sprintf("Invalid RoleBinding roleRef %+v.", rb.RoleRef))
	} else {
		// Verify referenced Role exists either in proposed bundle or snapshot
		found := proposedRoleNames[rb.RoleRef.Name]
		if !found {
			for _, r := range in.Snapshot.Roles {
				if r.Kind == rb.RoleRef.Kind && r.Name == rb.RoleRef.Name && (r.Kind == "ClusterRole" || r.Namespace == rb.Namespace) {
					found = true
					break
				}
			}
		}
		if !found {
			add("resource", "binding_roleref_exists", false, "error",
				fmt.Sprintf("RoleBinding %q references non-existent %s %q.", rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name))
		}
	}

	if len(rb.Subjects) == 0 {
		add("schema", "binding_subjects_non_empty", false, "error", fmt.Sprintf("RoleBinding %q has no subjects.", rb.Name))
	}
	targetFound := false
	for _, s := range rb.Subjects {
		if s.Kind == "ServiceAccount" && s.Name == in.TargetSAName && (s.Namespace == "" || s.Namespace == in.TargetNamespace) {
			targetFound = true
		} else {
			add("security", "unrelated_binding_subject", false, "error",
				fmt.Sprintf("RoleBinding %q includes unrelated subject %s:%s/%s (expected only ServiceAccount %s/%s).",
					rb.Name, s.Kind, s.Namespace, s.Name, in.TargetNamespace, in.TargetSAName))
		}
	}
	if !targetFound {
		add("schema", "binding_target_subject", false, "error",
			fmt.Sprintf("RoleBinding %q does not bind target ServiceAccount %s/%s.", rb.Name, in.TargetNamespace, in.TargetSAName))
	}
}

func serverDryRunRole(ctx context.Context, client kubernetes.Interface, role *rbacv1.Role) error {
	_, err := client.RbacV1().Roles(role.Namespace).Get(ctx, role.Name, metav1.GetOptions{})
	if err == nil {
		_, err = client.RbacV1().Roles(role.Namespace).Update(ctx, role, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	if apierrors.IsNotFound(err) {
		_, err = client.RbacV1().Roles(role.Namespace).Create(ctx, role, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	return err
}

func serverDryRunRoleBinding(ctx context.Context, client kubernetes.Interface, rb *rbacv1.RoleBinding) error {
	existing, err := client.RbacV1().RoleBindings(rb.Namespace).Get(ctx, rb.Name, metav1.GetOptions{})
	if err == nil {
		if existing.RoleRef != rb.RoleRef {
			// Immutable roleRef: validate via dry-run creation of a temporary synthetic name check or skip update conflict
			clone := rb.DeepCopy()
			clone.Name = rb.Name + "-dryrun-check"
			if len(clone.Name) > 63 {
				clone.Name = clone.Name[:63]
			}
			_, err = client.RbacV1().RoleBindings(rb.Namespace).Create(ctx, clone, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			return err
		}
		_, err = client.RbacV1().RoleBindings(rb.Namespace).Update(ctx, rb, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	if apierrors.IsNotFound(err) {
		_, err = client.RbacV1().RoleBindings(rb.Namespace).Create(ctx, rb, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	return err
}

// DiscoverAPIResources builds a map of "<group>/<resource>" -> DiscoveryResourceInfo from live K8s discovery.
func DiscoverAPIResources(client kubernetes.Interface) (map[string]DiscoveryResourceInfo, error) {
	lists, err := client.Discovery().ServerPreferredResources()
	if err != nil && len(lists) == 0 {
		return nil, err
	}
	out := make(map[string]DiscoveryResourceInfo)
	for _, list := range lists {
		grp := ""
		if idx := strings.Index(list.GroupVersion, "/"); idx >= 0 {
			grp = list.GroupVersion[:idx]
		}
		for _, r := range list.APIResources {
			key := strings.ToLower(grp + "/" + r.Name)
			out[key] = DiscoveryResourceInfo{
				Group:      grp,
				Name:       r.Name,
				Namespaced: r.Namespaced,
			}
		}
	}
	return out, nil
}

// MarshalYAMLDocument converts a Go Kubernetes struct to clean YAML.
func MarshalYAMLDocument(obj any) (string, error) {
	b, err := sigsyaml.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
