PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: venv install run test pull-images demo-admin demo-mcp demo-http token-list token-rotate token-revoke

venv:
	$(PYTHON) -m venv $(VENV)

install: venv
	$(BIN)/pip install -e '.[dev]'

run:
	$(BIN)/uvicorn secure_mcp.app:create_app --factory --host 127.0.0.1 --port 8000 --reload

test:
	$(BIN)/pytest -q

pull-images:
	$(BIN)/python scripts/pull_runtime_images.py

demo-admin:
	$(BIN)/python examples/demo_admin_client.py

demo-mcp:
	$(BIN)/python examples/demo_mcp_client.py

demo-http:
	$(BIN)/secure-mcp-demo admin-http

token-list:
	$(BIN)/secure-mcp-demo token-list

token-rotate:
	$(BIN)/secure-mcp-demo token-rotate demo-network

token-revoke:
	$(BIN)/secure-mcp-demo token-revoke demo-network
