# BankShield — Stage 1 convenience commands
# Assumes the venv created by scripts/setup_dev.sh at $$HOME/.venvs/bankshield

VENV ?= $(HOME)/.venvs/bankshield
PY   := $(VENV)/bin/python
PIP  := $(VENV)/bin/pip

.PHONY: help install api worker beat flower test

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

install: ## Install backend dependencies into the WSL venv
	$(PIP) install -r backend/requirements.txt

api: ## Run the FastAPI server (dev, hot reload)
	$(PY) -m uvicorn backend.main:app --reload --port 8000

worker: ## Run the Celery worker (analysis queue)
	PYTHONPATH=. $(VENV)/bin/celery -A backend.worker.celery_app worker --loglevel=info --queues=analysis --concurrency=1

beat: ## Run the Celery beat scheduler
	$(VENV)/bin/celery -A backend.worker.celery_app beat --loglevel=info

flower: ## Run the Celery Flower monitoring UI
	$(VENV)/bin/celery -A backend.worker.celery_app flower --port=5555

test: ## Run the test suite
	$(PY) -m pytest tests/ -v
