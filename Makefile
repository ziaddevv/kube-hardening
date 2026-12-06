SHELL := /usr/bin/env bash
include infrastructure/versions.env
export

.PHONY: help setup verify collect-samples teardown \
        port-forward-frontend port-forward-argocd port-forward-hubble argocd-password \
        collector-test collector-build collector-run collector-docker collector-deploy collector-undeploy

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2}'

setup: ## Create kind cluster, install Cilium + Hubble Relay, Argo CD, and Online Boutique
	./scripts/setup.sh

verify: ## Verify cluster health, Cilium/Hubble, Argo CD, Online Boutique, and traffic visibility
	./scripts/verify.sh

collect-samples: ## Collect bounded Hubble flow samples and Kubernetes config snapshots
	./scripts/collect-samples.sh

collector-test: ## Format check, vet, and run collector unit tests with race detector
	cd collector && go vet ./... && go test -race -v ./...

collector-build: ## Build the Go collector binary locally
	cd collector && go build -o bin/collector ./cmd/collector

collector-run: ## Run collector locally against kind-security-lab (requires Hubble Relay port-forward on :4245)
	cd collector && go run ./cmd/collector --kube-context $(KUBE_CONTEXT) --hubble-address localhost:4245 --output-dir ../data/runtime

collector-docker: ## Build collector Docker image and load it into the security-lab kind cluster
	docker build -t kube-hardening/collector:v0.1.0 ./collector
	@if ! kind load docker-image kube-hardening/collector:v0.1.0 --name $(KIND_CLUSTER_NAME); then \
		echo "kind load failed (e.g. kind v0.32 vs containerd config v4); importing via ctr into kind nodes..."; \
		for node in $$(kind get nodes --name $(KIND_CLUSTER_NAME)); do \
			docker save kube-hardening/collector:v0.1.0 | docker exec -i "$$node" ctr --namespace=k8s.io images import --digests -; \
		done; \
	fi

collector-deploy: ## Deploy the collector with read-only RBAC into the kube-hardening namespace
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/collector/namespace.yaml
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/collector/
	kubectl --context $(KUBE_CONTEXT) -n kube-hardening rollout status deployment/collector --timeout=2m

collector-undeploy: ## Remove the in-cluster collector deployment and RBAC
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/collector/ --ignore-not-found

port-forward-frontend: ## Forward Online Boutique frontend to http://localhost:8080
	kubectl --context $(KUBE_CONTEXT) -n $(ONLINE_BOUTIQUE_NAMESPACE) port-forward svc/frontend 8080:80

port-forward-argocd: ## Forward Argo CD UI to https://localhost:8443
	kubectl --context $(KUBE_CONTEXT) -n $(ARGOCD_NAMESPACE) port-forward svc/argocd-server 8443:443

port-forward-hubble: ## Forward Hubble Relay gRPC API to localhost:4245
	kubectl --context $(KUBE_CONTEXT) -n kube-system port-forward svc/hubble-relay 4245:80

argocd-password: ## Print the initial Argo CD admin password (never commit this value)
	@kubectl --context $(KUBE_CONTEXT) -n $(ARGOCD_NAMESPACE) get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo

teardown: ## Safely delete ONLY the project's security-lab kind cluster
	./scripts/teardown.sh
