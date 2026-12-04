# poubelmail - development tasks.
# Run `make help` to list the available targets.

PYTHON      ?= python3
VENV        ?= .venv
BIN         := $(VENV)/bin
IMAGE       ?= poubelmail
TAG         ?= latest
SUDO        ?= sudo
SERVICE_DIR ?= /etc/systemd/system
ENV_FILE    ?= /etc/default/poubelmail

.DEFAULT_GOAL := help

.PHONY: help venv install lint format check test run build dist clean \
        docker-build docker-run install-service uninstall-service

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

$(BIN)/python:
	$(PYTHON) -m venv $(VENV)

venv: $(BIN)/python ## Create the virtual environment

install: venv ## Install the project (editable) with the dev dependencies
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -e ".[dev]"

lint: ## Run ruff (lint + format check)
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

format: ## Auto-format and auto-fix with ruff
	$(BIN)/ruff check --fix .
	$(BIN)/ruff format .

check: lint test ## Run lint and tests

test: ## Run the test suite
	$(BIN)/pytest

run: ## Run the server locally (SMTP 9025, web 9080)
	$(BIN)/poubelmail

build: ## Build the wheel and the source distribution into dist/
	rm -rf dist
	$(BIN)/python -m build --sdist --wheel

dist: build ## Alias of build

pypitest: dist
	$(BIN)/python -m twine upload --repository testpypi --verbose dist/*

pypi:
	$(BIN)/python -m twine upload --repository pypi --verbose dist/*

clean: ## Remove build artifacts and caches
	rm -rf build dist src/*.egg-info .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

docker-build: ## Build the Docker image (IMAGE:TAG)
	docker build -t $(IMAGE):$(TAG) .

docker-run: ## Run the Docker image in the foreground
	docker run --rm --name poubelmail \
		-p 127.0.0.1:9025:9025 -p 127.0.0.1:9026:9026 -p 127.0.0.1:9027:9027 \
		-p 127.0.0.1:9080:9080 \
		-v poubelmail-data:/data $(IMAGE):$(TAG)

install-service: ## Install and start the systemd service (needs root, see docs/docker.md)
	$(SUDO) install -m 0644 contrib/poubelmail.service $(SERVICE_DIR)/poubelmail.service
	@if [ ! -f $(ENV_FILE) ]; then \
		$(SUDO) install -m 0644 contrib/poubelmail.default $(ENV_FILE); \
	fi
	$(SUDO) systemctl daemon-reload
	$(SUDO) systemctl enable --now poubelmail.service

uninstall-service: ## Stop and remove the systemd service
	-$(SUDO) systemctl disable --now poubelmail.service
	$(SUDO) rm -f $(SERVICE_DIR)/poubelmail.service
	$(SUDO) systemctl daemon-reload
