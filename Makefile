# Makefile for impersonate-proxy
# Enforces isolated Python virtual environments using uv to prevent local .venv leakage.

.PHONY: help \
	setup sync run \
	test test-verbose test-live test-extended benchmark \
	lint format lint-fix typecheck \
	docs-sync docs-build docs-serve \
	build bump-patch bump-minor clean

.DEFAULT_GOAL := help

# Isolated uv execution prefix — keeps the venv out of the repo directory.
VENV := $(HOME)/.local/venvs/impersonate-proxy
CACHE := /tmp/.uv-cache-impersonate-proxy
UV := UV_PROJECT_ENVIRONMENT=$(VENV) UV_CACHE_DIR=$(CACHE) UV_LINK_MODE=copy uv

# Isolated uv configuration for documentation (prevents package dev dependency conflicts)
DOCS_UV := UV_PROJECT_ENVIRONMENT=$(HOME)/.local/venvs/impersonate-proxy-docs UV_CACHE_DIR=/tmp/.uv-cache-impersonate-proxy-docs UV_LINK_MODE=copy uv

# Show help menu of available commands
help:
	@echo "Setup & Environment:"
	@echo "  make setup         - Create virtual environment and sync dependencies"
	@echo "  make sync          - Sync python dependencies (dev environment)"
	@echo "  make run           - Run the impersonate-proxy server"
	@echo ""
	@echo "Testing & Benchmarking:"
	@echo "  make test          - Run offline unit and integration tests"
	@echo "  make test-verbose  - Run offline tests with verbose output"
	@echo "  make test-live     - Run basic live tests (hit real URLs)"
	@echo "  make test-extended - Run extended fingerprint/bot-detection live tests"
	@echo "  make benchmark     - Run concurrency performance benchmark"
	@echo ""
	@echo "Code Quality:"
	@echo "  make lint          - Run linting checks (ruff)"
	@echo "  make format        - Format code (ruff)"
	@echo "  make lint-fix      - Auto-fix linting and formatting issues"
	@echo "  make typecheck     - Run type checking (basedpyright)"
	@echo ""
	@echo "Documentation:"
	@echo "  make docs-sync     - Sync documentation dependencies"
	@echo "  make docs-build    - Build documentation site"
	@echo "  make docs-serve    - Serve documentation locally"
	@echo ""
	@echo "Build & Release:"
	@echo "  make build         - Build wheel and source distributions"
	@echo "  make bump-patch    - Bump the patch version number (e.g. 0.1.0 -> 0.1.1)"
	@echo "  make bump-minor    - Bump the minor version number (e.g. 0.1.0 -> 0.2.0)"
	@echo "  make clean         - Clean build and cache artifacts"
	@echo ""


# =============================================================================
# Setup & Environment
# =============================================================================

# Create virtual environment and sync dependencies
setup:
	@echo "Initializing isolated virtual environment..."
	$(UV) venv --clear $(VENV)
	@echo "Syncing dependencies..."
	$(UV) sync --extra dev

# Sync Python dependencies
sync:
	$(UV) sync --extra dev

# Run the app
run:
	$(UV) run python -m impersonate_proxy.main


# =============================================================================
# Testing & Benchmarking
# =============================================================================

# Run tests
test:
	$(UV) run --extra dev pytest

# Run tests with verbose output
test-verbose:
	$(UV) run --extra dev pytest -v

# Run basic live tests (hit real URLs)
test-live:
	$(UV) run --extra dev pytest -m live -v

# Run extended fingerprint/bot-detection live tests
test-extended:
	$(UV) run --extra dev pytest -m live_extended -v

# Run concurrency performance benchmark
benchmark:
	$(UV) run python tests/benchmark.py


# =============================================================================
# Code Quality
# =============================================================================

# Run linting checks
lint:
	$(UV) run --extra dev ruff check src tests docker

# Format code
format:
	$(UV) run --extra dev ruff format src tests docker

# Auto-fix linting and formatting issues
lint-fix:
	$(UV) run --extra dev ruff check --fix src tests docker
	$(UV) run --extra dev ruff format src tests docker

# Run type checking
typecheck:
	$(UV) run --extra dev basedpyright


# =============================================================================
# Documentation
# =============================================================================

# Sync documentation dependencies
docs-sync:
	cd docs && $(DOCS_UV) sync

# Build documentation site
docs-build:
	cd docs && $(DOCS_UV) run zensical build --clean --strict

# Serve documentation locally
docs-serve:
	cd docs && $(DOCS_UV) run zensical serve


# =============================================================================
# Build & Release
# =============================================================================

# Build distribution packages
build:
	$(UV) build

# Bump the patch version number (e.g. 0.1.0 -> 0.1.1)
bump-patch:
	@$(UV) run python -c 'import re; from pathlib import Path; p = Path("src/impersonate_proxy/__init__.py"); c = p.read_text(); m = re.search(r"^__version__\s*=\s*\"([^\"]+)\"", c, re.MULTILINE); v = m.group(1); parts = v.split("."); n = f"{parts[0]}.{parts[1]}.{int(parts[2])+1}"; p.write_text(re.sub(r"^__version__\s*=\s*\"[^\"]+\"", f"__version__ = \"{n}\"", c, flags=re.MULTILINE)); print(f"Bumped patch version: {v} -> {n}")'

# Bump the minor version number (e.g. 0.1.0 -> 0.2.0)
bump-minor:
	@$(UV) run python -c 'import re; from pathlib import Path; p = Path("src/impersonate_proxy/__init__.py"); c = p.read_text(); m = re.search(r"^__version__\s*=\s*\"([^\"]+)\"", c, re.MULTILINE); v = m.group(1); parts = v.split("."); n = f"{parts[0]}.{int(parts[1])+1}.0"; p.write_text(re.sub(r"^__version__\s*=\s*\"[^\"]+\"", f"__version__ = \"{n}\"", c, flags=re.MULTILINE)); print(f"Bumped minor version: {v} -> {n}")'

# Clean build/test/cache artifacts
clean:
	rm -rf dist build *.egg-info src/*.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type d -name .pytest_cache -exec rm -rf {} +
	find . -type d -name .ruff_cache -exec rm -rf {} +
