.PHONY: setup build up test test-unit reset smoke down lint tasks scenario-validate scenario-smoke

setup:
	uv sync --locked

build:
	uv run --locked runtime-baseline build

up: build
	uv run --locked runtime-baseline up

test:
	uv run --locked pytest -q

test-unit:
	uv run --locked pytest -q -m 'not docker and not live'

reset:
	uv run --locked runtime-baseline reset

smoke: build
	uv run --locked runtime-baseline smoke

down:
	uv run --locked runtime-baseline down

lint:
	uv run --locked ruff check src tests docker

tasks:
	uv run --locked runtime-baseline tasks

scenario-validate:
	uv run --locked runtime-baseline experiment validate --config configs/experiments/exp01.yaml

scenario-smoke: build
	uv run --locked runtime-baseline experiment smoke --config configs/experiments/exp01.yaml --suite smoke12 --offline
