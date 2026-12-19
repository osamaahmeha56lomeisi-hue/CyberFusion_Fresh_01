.PHONY: install test lint format migrate seed-rbac create-admin seed-admin run up down logs

install:
	python -m pip install -e '.[dev]'

test:
	pytest --cov=app --cov-report=term-missing --cov-fail-under=80 -q

lint:
	ruff check .

format:
	ruff format .

migrate:
	alembic upgrade head

seed-rbac:
	python -m app.cli seed-rbac

create-admin:
	python -m app.cli create-admin

seed-admin: create-admin

run:
	uvicorn app.main:app --reload

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f api db
