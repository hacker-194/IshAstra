REGISTRY ?= ghcr.io/hacker-194
TAG ?= v4.0.2
NAMESPACE ?= ishastra-system
RELEASE ?= ishastra
PLATFORM ?= linux/amd64,linux/arm64

.PHONY: help build push build-and-push deploy verify clean test readiness

help:
	@grep -E '^[a-zA-Z_-]+:.*?##' Makefile | awk 'BEGIN {FS = ":.*?##"}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

build: ## Build a Docker image for the host platform
	docker buildx create --name ishastra-builder --use 2>/dev/null || docker buildx use ishastra-builder
	docker buildx build -t $(REGISTRY)/ishastra-platform:$(TAG) -f Dockerfile --load .

push: ## Build and push the multi-arch image
	docker buildx create --name ishastra-builder --use 2>/dev/null || docker buildx use ishastra-builder
	docker buildx build --platform $(PLATFORM) -t $(REGISTRY)/ishastra-platform:$(TAG) -f Dockerfile --push .

build-and-push: push ## Alias for push

deploy: ## Deploy to Kubernetes using Helm
	@./scripts/deploy-ishastra.sh $(NAMESPACE) $(RELEASE)

deploy-dev: ## Deploy development stack with embedded Postgres/Redis
	helm upgrade --install $(RELEASE) deploy/helm/ishastra \
	  --namespace $(NAMESPACE) --create-namespace \
	  --set postgresql.enabled=true \
	  --set redis.enabled=true \
	  --set operator.enabled=false \
	  --wait --timeout=5m

undeploy: ## Remove deployment and namespace
	helm uninstall $(RELEASE) -n $(NAMESPACE) || true
	kubectl delete namespace $(NAMESPACE) --ignore-not-found=true

verify: ## Verify deployment status and health
	@echo "=== Pods ==="
	kubectl get pods -n $(NAMESPACE) -o wide
	@echo ""
	@echo "=== CRDs ==="
	kubectl get crd | grep ishastra.io
	@echo ""
	@echo "=== Operator logs (last 50) ==="
	kubectl logs -n $(NAMESPACE) -l app.kubernetes.io/component=operator --tail=50
	@echo ""
	@echo "=== Health checks ==="
	kubectl exec -n $(NAMESPACE) deploy/$(RELEASE)-operator -- ishastra dr health 2>/dev/null || echo "DR health check failed"

verify-resources: ## List all IshAstra CR resources
	@echo "=== Tenants ==="
	kubectl get tenants -A
	@echo ""
	@echo "=== Policies ==="
	kubectl get policies -A
	@echo ""
	@echo "=== AssessmentJobs ==="
	kubectl get assessmentjobs -A
	@echo ""
	@echo "=== ScanResults ==="
	kubectl get scanresults -A

create-tenant: ## Create example Tenant, Policy, AssessmentJob
	kubectl apply -f deploy/examples/production-resources.yaml

run-assessment: ## Run example assessment
	kubectl apply -f deploy/examples/production-resources.yaml

dr-health: ## Check DR health status
	kubectl exec -n $(NAMESPACE) deploy/$(RELEASE)-operator -- ishastra dr health

dr-backup: ## Create verified database backup
	kubectl exec -n $(NAMESPACE) deploy/$(RELEASE)-operator -- ishastra backup --verify

dr-failover: ## Initiate DR failover (with confirmation)
	@read -p "This will initiate failover. Continue? [y/N] " confirm && [ "$$confirm" = "y" ]
	kubectl exec -n $(NAMESPACE) deploy/$(RELEASE)-operator -- ishastra standby-promote --verify

test: ## Run full test suite with coverage
	python3 -m pytest tests/ --cov=src --cov-report=term-missing --cov-fail-under=60

test-unit: ## Run unit tests only
	python3 -m pytest tests/unit/ -v

readiness: ## Run the release checks locally (set ISHASTRA_TEST_PG_DSN to include PostgreSQL suites)
	ruff check src/ tests/ scripts/
	ruff format --check src/ tests/ scripts/
	mypy src/
	python3 -m pytest tests/ -q --no-cov
	@if [ -n "$$ISHASTRA_TEST_PG_DSN" ]; then \
		python3 -m pytest -q tests/test_rls.py tests/integration/test_pg_queue.py \
			tests/integration/test_pg_job_transitions.py tests/integration/test_verifier_read_only.py; \
	else \
		echo "SKIP postgres suites: set ISHASTRA_TEST_PG_DSN (e.g. postgresql://user:pass@host:5432/ishastra_test)"; \
	fi
	mkdir -p security-reports
	bandit -r src/ --exit-zero -f json -o security-reports/bandit-results.json
	pip-audit --format=json --output=security-reports/pip-audit-results.json || true
	python3 scripts/security_gate.py --exceptions security-gate-exceptions.json --optional grype

lint: ## Run linter, format check, type checker and secret scan
	ruff check src/ tests/ scripts/
	ruff format --check src/ tests/ scripts/
	mypy src/
	python3 scripts/check_secrets.py

preflight: ## Validate a production environment file (fails closed)
	python3 scripts/production_preflight.py --env-file $${ENV_FILE:-.env} --scope-file $${SCOPE_FILE:-config/scope.json} $${PREFLIGHT_ARGS:-}

format: ## Format code with ruff
	ruff format src/ tests/ scripts/

benchmark: ## Run detection + scope-gate benchmarks (records results in benchmarks/)
	python3 scripts/detection_benchmark.py --allow-unmeasured --output benchmarks/detection-benchmark-results.json
	python3 scripts/benchmark_scope_gate.py --requests 5000

clean: ## Clean build artifacts
	docker buildx rm ishastra-builder 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache .ruff_cache .hypothesis .coverage .coverage.* coverage.json coverage.xml htmlcov/ dist/ build/ site/ *.egg-info/ src/*.egg-info/
	find . -path ./.git -prune -o -type d -name __pycache__ -exec rm -rf {} +

release-dry-run: ## Build and verify package
	python3 -m build
	python3 -m twine check dist/*

release: ## Publish package to PyPI
	python3 -m build
	python3 -m twine upload dist/*