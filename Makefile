SHELL := /usr/bin/env bash
include infrastructure/versions.env
export

.PHONY: help setup verify collect-samples teardown \
        port-forward-frontend port-forward-boutique port-forward-argocd port-forward-hubble port-forward-postgres port-forward-api argocd-password \
        postgres-deploy postgres-dsn context-export context-eval \
        collector-test collector-test-postgres collector-build collector-run collector-run-postgres collector-docker collector-deploy collector-undeploy \
        api-build api-run api-test api-docker api-deploy api-undeploy \
        frontend-install frontend-dev frontend-build frontend-test frontend-docker frontend-deploy frontend-undeploy \
        ai-install ai-test ai-test-postgres ai-run ai-dsn ai-docker ai-deploy ai-undeploy port-forward-ai \
        gov-test gov-deploy gov-undeploy port-forward-gov gov-operator-token gov-scenarios eval-unified \
        eval-check eval-list-scenarios eval-hardware-check eval-model-check eval-snapshot eval-plan eval-pilot eval-network eval-rbac eval-compare eval-resume eval-analyze eval-report

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-26s\033[0m %s\n", $$1, $$2}'

setup: ## Create kind cluster, install Cilium + Hubble Relay, Argo CD, and Online Boutique
	./scripts/setup.sh

verify: ## Verify cluster health, Cilium/Hubble, Argo CD, Online Boutique, and traffic visibility
	./scripts/verify.sh

collect-samples: ## Collect bounded Hubble flow samples and Kubernetes config snapshots
	./scripts/collect-samples.sh

postgres-deploy: ## Deploy PostgreSQL 17 StatefulSet + PVC + least-privilege user in kube-hardening
	./scripts/deploy-postgres.sh

port-forward-postgres: ## Forward PostgreSQL service to localhost:5432
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) port-forward svc/postgres 5432:5432

postgres-dsn: ## Print the local port-forwarded PostgreSQL DSN (never commit this value)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	echo "postgres://$(POSTGRES_APP_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable"

collector-test: ## Run Go vet and unit tests with race detector
	cd collector && go vet ./... && go test -race -v ./...

collector-test-postgres: ## Run PostgreSQL integration tests (requires port-forward on :5432)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	cd collector && TEST_POSTGRES_DSN="postgres://$(POSTGRES_APP_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" go test -race -v ./internal/storage/postgres/... ./internal/processor/...

collector-build: ## Build the Go collector and context-export binaries locally
	cd collector && go build -o bin/collector ./cmd/collector && go build -o bin/context-export ./cmd/context-export

collector-run: ## Run collector locally in file mode (requires Hubble Relay port-forward on :4245)
	cd collector && go run ./cmd/collector --kube-context $(KUBE_CONTEXT) --hubble-address localhost:4245 --storage-mode file --output-dir ../data/runtime

collector-run-postgres: ## Run collector locally in postgres+processing mode (requires port-forwards on :4245 and :5432)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	cd collector && DATABASE_URL="postgres://$(POSTGRES_APP_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	go run ./cmd/collector --kube-context $(KUBE_CONTEXT) --hubble-address localhost:4245 --storage-mode postgres --enable-processing=true

context-export: ## Export JSON security context for a workload (WORKLOAD=frontend NAMESPACE=boutique [WINDOW=1h] [FORMAT=full|anl])
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	cd collector && DATABASE_URL="postgres://$(POSTGRES_APP_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	go run ./cmd/context-export --cluster-id $(KIND_CLUSTER_NAME) --namespace "$${NAMESPACE:-boutique}" --workload "$${WORKLOAD:-frontend}" --window "$${WINDOW:-1h}" --format "$${FORMAT:-full}"

context-eval: ## Evaluate raw vs normalized vs Aggregated Network Log reduction ([NAMESPACE=boutique] [WINDOW=1h])
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	cd collector && DATABASE_URL="postgres://$(POSTGRES_APP_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	go run ./cmd/context-export --cluster-id $(KIND_CLUSTER_NAME) --namespace "$${NAMESPACE:-boutique}" --window "$${WINDOW:-1h}" --eval-aggregation

collector-docker: ## Build collector Docker image (v0.3.0) and load it into the security-lab kind cluster
	docker build -t kube-hardening/collector:v0.3.0 ./collector
	@if ! kind load docker-image kube-hardening/collector:v0.3.0 --name $(KIND_CLUSTER_NAME); then \
		echo "kind load failed (e.g. kind v0.32 vs containerd config v4); importing via ctr into kind nodes..."; \
		for node in $$(kind get nodes --name $(KIND_CLUSTER_NAME)); do \
			docker save kube-hardening/collector:v0.3.0 | docker exec -i "$$node" ctr --namespace=k8s.io images import --digests -; \
		done; \
	fi

collector-deploy: ## Deploy the collector and control-plane audit collector with read-only RBAC
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/collector/namespace.yaml
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/collector/
	kubectl --context $(KUBE_CONTEXT) -n kube-hardening rollout status deployment/collector --timeout=2m
	kubectl --context $(KUBE_CONTEXT) -n kube-hardening rollout status deployment/audit-collector --timeout=2m

collector-undeploy: ## Remove the in-cluster collector deployment and RBAC
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/collector/ --ignore-not-found

api-build: ## Build the read-only REST API binary locally
	cd collector && go build -o bin/api ./cmd/api

api-run: ## Run the read-only REST API locally on :8081 (requires port-forward-postgres on :5432)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-api-credentials -o jsonpath='{.data.RO_DB_PASSWORD}' | base64 -d); \
	cd collector && DATABASE_URL="postgres://$(POSTGRES_RO_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	go run ./cmd/api --listen-addr :8081 --cluster-id $(KIND_CLUSTER_NAME)

api-test: ## Run API unit and read-only PostgreSQL integration tests (requires port-forward-postgres on :5432)
	@APP_PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-credentials -o jsonpath='{.data.APP_DB_PASSWORD}' | base64 -d); \
	RO_PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-api-credentials -o jsonpath='{.data.RO_DB_PASSWORD}' | base64 -d); \
	cd collector && \
	TEST_POSTGRES_DSN="postgres://$(POSTGRES_APP_USER):$${APP_PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	TEST_POSTGRES_RO_DSN="postgres://$(POSTGRES_RO_USER):$${RO_PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	go test -race -v ./internal/api/...

api-docker: ## Build API Docker image (v0.2.0) and load it into the security-lab kind cluster
	docker build -f collector/Dockerfile.api -t kube-hardening/api:v0.2.0 ./collector
	@if ! kind load docker-image kube-hardening/api:v0.2.0 --name $(KIND_CLUSTER_NAME); then \
		echo "kind load failed (e.g. kind v0.32 vs containerd config v4); importing via ctr into kind nodes..."; \
		for node in $$(kind get nodes --name $(KIND_CLUSTER_NAME)); do \
			docker save kube-hardening/api:v0.2.0 | docker exec -i "$$node" ctr --namespace=k8s.io images import --digests -; \
		done; \
	fi

api-deploy: ## Deploy the read-only REST API into kube-hardening namespace
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/api/
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) rollout status deployment/api --timeout=2m

api-undeploy: ## Remove the in-cluster API deployment
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/api/ --ignore-not-found

port-forward-api: ## Forward read-only REST API to http://localhost:8081
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) port-forward svc/api 8081:8081

frontend-install: ## Install frontend Node.js dependencies
	cd frontend && npm ci

frontend-dev: ## Run Vite frontend dev server on http://localhost:3000 (requires port-forward-api on :8081)
	cd frontend && npm run dev

frontend-build: ## Typecheck and build production frontend bundle
	cd frontend && npm run typecheck && npm run build

frontend-test: ## Run frontend Vitest unit and component tests
	cd frontend && npm test

frontend-docker: ## Build frontend Docker image (v0.4.1) and load it into the security-lab kind cluster
	docker build -t kube-hardening/frontend:v0.4.1 ./frontend
	@if ! kind load docker-image kube-hardening/frontend:v0.4.1 --name $(KIND_CLUSTER_NAME); then \
		echo "kind load failed (e.g. kind v0.32 vs containerd config v4); importing via ctr into kind nodes..."; \
		for node in $$(kind get nodes --name $(KIND_CLUSTER_NAME)); do \
			docker save kube-hardening/frontend:v0.4.1 | docker exec -i "$$node" ctr --namespace=k8s.io images import --digests -; \
		done; \
	fi

frontend-deploy: ## Deploy the frontend dashboard into kube-hardening namespace
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/frontend/
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) rollout status deployment/frontend --timeout=2m

frontend-undeploy: ## Remove the in-cluster frontend dashboard deployment
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/frontend/ --ignore-not-found

ai-install: ## Sync Python 3.12 hardening-engine virtualenv via uv
	cd hardening-engine && uv sync --python 3.12

ai-test: ## Run hardening-engine Pytest unit, workflow, and security tests (mocked LLM)
	cd hardening-engine && uv run pytest -v

ai-test-postgres: ## Run hardening-engine Pytest suite with live PostgreSQL argus_ai persistence (requires port-forward on :5432)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-ai-credentials -o jsonpath='{.data.AI_DB_PASSWORD}' | base64 -d); \
	cd hardening-engine && TEST_AI_DATABASE_URL="postgres://$(POSTGRES_AI_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" uv run pytest -v

ai-dsn: ## Print the local port-forwarded AI PostgreSQL DSN (never commit this value)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-ai-credentials -o jsonpath='{.data.AI_DB_PASSWORD}' | base64 -d); \
	echo "postgres://$(POSTGRES_AI_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable"

ai-run: ## Run hardening-engine locally on :8082 (requires port-forward-api on :8081 and port-forward-postgres on :5432)
	@PASS=$$(kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret postgres-ai-credentials -o jsonpath='{.data.AI_DB_PASSWORD}' | base64 -d); \
	cd hardening-engine && AI_DATABASE_URL="postgres://$(POSTGRES_AI_USER):$${PASS}@127.0.0.1:5432/$(POSTGRES_DB)?sslmode=disable" \
	ARGUS_API_BASE_URL="http://127.0.0.1:8081" uv run uvicorn app.main:app --host 127.0.0.1 --port 8082

ai-docker: ## Build hardening-engine Docker image (v0.2.1) and load it into the security-lab kind cluster
	docker build -t kube-hardening/hardening-engine:v0.2.1 ./hardening-engine
	@if ! kind load docker-image kube-hardening/hardening-engine:v0.2.1 --name $(KIND_CLUSTER_NAME); then \
		echo "kind load failed (e.g. kind v0.32 vs containerd config v4); importing via ctr into kind nodes..."; \
		for node in $$(kind get nodes --name $(KIND_CLUSTER_NAME)); do \
			docker save kube-hardening/hardening-engine:v0.2.1 | docker exec -i "$$node" ctr --namespace=k8s.io images import --digests -; \
		done; \
	fi

ai-deploy: ## Deploy the hardening-engine service into kube-hardening namespace
	kubectl --context $(KUBE_CONTEXT) apply -f deployments/hardening-engine/
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) rollout status deployment/hardening-engine --timeout=2m

ai-undeploy: ## Remove the in-cluster hardening-engine deployment
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/hardening-engine/ --ignore-not-found

port-forward-ai: ## Forward hardening-engine API to http://localhost:8082
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) port-forward svc/hardening-engine 8082:8082

gov-test: ## Run Phase 7C RBAC effective analyzer, validator, GitOps, and governance tests
	cd collector && go test -race -v ./internal/rbac/... ./internal/rbacgov/... ./internal/gitops/... ./internal/validation/... ./internal/policyanalysis/...

gov-deploy: ## Build, load, and deploy Argus Phase 7C Governance API + restricted Argo CD RBAC app
	./scripts/deploy-governance.sh

gov-undeploy: ## Remove the in-cluster governance deployment
	kubectl --context $(KUBE_CONTEXT) delete -f deployments/governance/ --ignore-not-found

port-forward-gov: ## Forward Argus Governance API to http://localhost:8083
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) port-forward svc/governance 8083:8083

gov-operator-token: ## Print the local Argus Governance operator token (never commit this value)
	@kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) get secret argus-governance-operator-token -o jsonpath='{.data.ARGUS_OPERATOR_TOKEN}' | base64 -d; echo

gov-scenarios: ## Run live Phase 7C RBAC governance integration scenarios A-J against argus-rbac-test
	./scripts/run-phase7c-scenarios.sh

eval-unified: ## Run unified Network + RBAC evaluation summary exporter (JSON + CSV)
	python3 evaluation/runner.py

eval-check: ## Run Phase 8 evaluation unit tests and security/robustness suite S1-S5
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run pytest $(CURDIR)/evaluation/tests/test_phase8_eval.py -v
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/security_robustness.py

eval-list-scenarios: ## List all Phase 8 Network and RBAC benchmark scenarios
	@cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --mode list-scenarios

eval-hardware-check: ## Inspect host CPU/RAM/GPU VRAM/disk and recommend local LLM sizing
	python3 evaluation/providers/hardware.py

eval-model-check: ## Run 8-check model capability verification suite (uses LLM_PROVIDER, LLM_MODEL, OPENAI_API_KEY/LLM_BASE_URL)
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/providers/capability_check.py

eval-snapshot: ## Capture frozen SHA-256 evidence snapshots from Argus REST API (requires port-forward-api on :8081 or ARGUS_API_BASE_URL)
	ARGUS_API_BASE_URL=$${ARGUS_API_BASE_URL:-http://127.0.0.1:8081} python3 evaluation/snapshots/capture_snapshots.py

eval-plan: ## Print pilot and proposed full Phase 8D benchmark plans with cost estimates (no LLM calls)
	@echo "=== Pilot Plan (Phase 8C) ==="
	@cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/pilot_plan.yaml --mode plan
	@echo "=== Proposed Full Benchmark Plan (Phase 8D — requires approval) ==="
	@cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/full_benchmark_plan.yaml --mode plan

eval-pilot: ## Run bounded Phase 8C pilot experiment (uses pilot_plan.yaml budget guardrails)
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/pilot_plan.yaml --mode run

eval-network: ## Run NetworkPolicy scenarios only (pass M1_ONLY=--m1-only for zero-cost deterministic run)
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/pilot_plan.yaml --mode run --domain network $(M1_ONLY)

eval-rbac: ## Run RBAC scenarios only (pass M1_ONLY=--m1-only for zero-cost deterministic run)
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/pilot_plan.yaml --mode run --domain rbac $(M1_ONLY)

eval-compare: ## Resume pilot comparison across M1, M2, and M3 and export consolidated JSON/CSV
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $(CURDIR)/evaluation/configs/pilot_plan.yaml --mode resume

eval-resume: ## Resume an interrupted benchmark run without repeating completed entries
	cd hardening-engine && PYTHONPATH=$(CURDIR) uv run python $(CURDIR)/evaluation/runners/benchmark_runner.py --plan $${EVAL_PLAN:-$(CURDIR)/evaluation/configs/pilot_plan.yaml} --mode resume

eval-analyze: ## Run statistical aggregation on consolidated results
	python3 evaluation/analysis/stats.py

eval-report: ## Run statistical aggregation and generate PNG + SVG research figures from measured results
	python3 evaluation/analysis/stats.py
	python3 evaluation/analysis/figures.py

port-forward-frontend: ## Forward custom security dashboard to http://localhost:3000
	kubectl --context $(KUBE_CONTEXT) -n $(KUBE_HARDENING_NAMESPACE) port-forward svc/frontend 3000:3000

port-forward-boutique: ## Forward Online Boutique demo storefront to http://localhost:8080
	kubectl --context $(KUBE_CONTEXT) -n $(ONLINE_BOUTIQUE_NAMESPACE) port-forward svc/frontend 8080:80

port-forward-argocd: ## Forward Argo CD UI to https://localhost:8443
	kubectl --context $(KUBE_CONTEXT) -n $(ARGOCD_NAMESPACE) port-forward svc/argocd-server 8443:443

port-forward-hubble: ## Forward Hubble Relay gRPC API to localhost:4245
	kubectl --context $(KUBE_CONTEXT) -n kube-system port-forward svc/hubble-relay 4245:80

argocd-password: ## Print the initial Argo CD admin password (never commit this value)
	@kubectl --context $(KUBE_CONTEXT) -n $(ARGOCD_NAMESPACE) get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo

teardown: ## Safely delete ONLY the project's security-lab kind cluster
	./scripts/teardown.sh
