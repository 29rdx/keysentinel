# ==============================================================================
# KeySentinel Makefile
# Linux & Shell Programming (CSET-213)
# Authors: Shorya Jain & Rupraj Datta
# Supervisor: Mr. Vimal Kumar
# School of Computer Science Engineering & Technology, Bennett University
# ==============================================================================

SHELL := /bin/bash
PYTHON := python3
PORT ?= 4173

.PHONY: all help run test verify simulate cli clean docker-up docker-down objectives verify-full

all: help

help:
	@echo "KeySentinel: Adaptive API Credential Security Framework (CSET-213)"
	@echo "Bennett University · Shorya Jain & Rupraj Datta"
	@echo ""
	@echo "Available commands:"
	@echo "  make run         Start KeySentinel FastAPI backend & dashboard on port $(PORT)"
	@echo "  make test        Run complete test suite (190 integration checks)"
	@echo "  make verify-full Run comprehensive 43-point backend & database verification"
	@echo "  make objectives  Prove Bennett University's 3 Quantified Course Objectives"
	@echo "  make simulate    Execute attack simulations (Objective 2 & 3 benchmark)"
	@echo "  make cli         Display keysentinel-cli shell administration help"
	@echo "  make docker-up   Deploy multi-container environment (NGINX + PostgreSQL + FastAPI)"
	@echo "  make docker-down Stop Docker containers and clean network"
	@echo "  make clean       Remove temporary SQLite development database & cache"

run:
	PORT=$(PORT) ./start.sh

test:
	$(PYTHON) tests/verify_system.py

verify-full:
	$(PYTHON) tests/verify_full_backend.py

objectives:
	@chmod +x scripts/verify_objectives.py
	$(PYTHON) scripts/verify_objectives.py


simulate:
	@chmod +x scripts/simulate_attacks.sh
	./scripts/simulate_attacks.sh

cli:
	@chmod +x scripts/keysentinel-cli.sh
	./scripts/keysentinel-cli.sh

docker-up:
	$(PYTHON) scripts/setup_env.py
	docker compose up --build -d
	@echo "KeySentinel active behind NGINX at http://127.0.0.1:4173"

docker-down:
	docker compose down

clean:
	rm -rf data/standalone/keysentinel.db* /tmp/keysentinel* .pytest_cache __pycache__ backend/__pycache__
	@echo "Cleaned runtime cache and temporary database."
