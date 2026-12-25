.PHONY: install test lint fmt check serve docker-up docker-down

install:
	pip install -e ".[dev]"

test:
	pytest tests/ -v --tb=short

lint:
	ruff check .

fmt:
	ruff format .

check: lint test

serve:
	uvicorn agentguard.gateway.app:app --reload --port 8000

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down
