#!/usr/bin/env bash
set -euo pipefail

# IshAstra — First-time setup
# Usage: ./setup.sh

echo "=== IshAstra Setup ==="
echo ""

# Check prerequisites
command -v python3 >/dev/null 2>&1 || { echo "Error: python3 is required (3.12+)."; exit 1; }
command -v pip3 >/dev/null 2>&1 || { echo "Error: pip3 is required."; exit 1; }

# Check Python version
PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
if [[ "$(printf '%s\n' "3.12" "$PYTHON_VERSION" | sort -V | head -n1)" != "3.12" ]]; then
    echo "Error: Python 3.12+ is required (found $PYTHON_VERSION)."
    exit 1
fi

echo "Python $PYTHON_VERSION ✓"

# Check for Docker (optional but recommended)
if command -v docker >/dev/null 2>&1 && command -v docker compose >/dev/null 2>&1; then
    echo "Docker ✓ (available for containerized deployment)"
    DOCKER_AVAILABLE=1
else
    echo "Docker not found (optional; you can run locally with SQLite)"
    DOCKER_AVAILABLE=0
fi

# Environment
if [ ! -f .env ]; then
    if [ -f .env.example ]; then
        cp .env.example .env
        echo "Created .env from .env.example — edit it with your values"
    else
        cat > .env <<'EOF'
# IshAstra Configuration
# Required for production (ishastra demo generates these automatically)

# Database
# ISHASTRA_DB=ishastra.db                    # SQLite (default)
# ISHASTRA_DATABASE_URL=postgresql://ishastra_app:password@localhost:5432/ishastra  # PostgreSQL

# Authentication & Security (REQUIRED for production)
ISHASTRA_API_KEY=
ISHASTRA_AUDIT_HMAC_KEY=
ISHASTRA_ENCRYPTION_KEY=

# Scope Authorization (REQUIRED)
ISHASTRA_SCOPE_FILE=examples/scopes/default.json
ISHASTRA_SCOPE_JWKS=examples/jwks/jwks.json

# Queue (optional: Redis for durable queue)
# ISHASTRA_REDIS_URL=redis://localhost:6379/0
# ISHASTRA_QUEUE_MODE=redis-streams

# Logging
ISHASTRA_LOG_LEVEL=INFO
ISHASTRA_ENV=development

# Worker
ISHASTRA_WORKERS=1

# External tools (nmap, nuclei, nikto, sqlmap) require the egress gateway
# ISHASTRA_GATEWAY_URL=http://localhost:8080
EOF
        echo "Created .env with defaults — edit it with your values"
    fi
fi

# Virtual environment
if [ ! -d .venv ]; then
    echo ""
    echo "Creating virtual environment..."
    python3 -m venv .venv
fi

# Activate and install
echo ""
echo "Installing dependencies..."
source .venv/bin/activate
pip install --upgrade pip setuptools >/dev/null
pip install -c constraints.txt -e ".[dev]"

echo ""
echo "=== Setup complete! ==="
echo ""
echo "Next steps:"
echo "  1. Edit .env with your configuration (required for production):"
echo "     - ISHASTRA_API_KEY (generate: python -c 'import secrets; print(secrets.token_urlsafe(32))')"
echo "     - ISHASTRA_AUDIT_HMAC_KEY (generate: python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
echo "     - ISHASTRA_ENCRYPTION_KEY (generate: python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
echo "     - ISHASTRA_SCOPE_FILE / ISHASTRA_SCOPE_JWKS (or use ishastra demo)"
echo ""
echo "  2. Run the self-contained demo (no external deps, SQLite, localhost-only scope):"
echo "     source .venv/bin/activate"
echo "     ishastra demo"
echo "     # Opens http://localhost:8000 — paste the printed API key into the top bar"
echo ""
echo "  3. Or run with Docker Compose (PostgreSQL, Redis, Grafana, Prometheus):"
if [ "$DOCKER_AVAILABLE" -eq 1 ]; then
    echo "     # Edit .env with POSTGRES_PASSWORD and GRAFANA_PASSWORD first"
    echo "     docker compose up -d --build"
    echo "     # API     → http://localhost:8000"
    echo "     # Grafana → http://localhost:3000"
else
    echo "     # Install Docker first, then:"
    echo "     docker compose up -d --build"
fi
echo ""
echo "  4. Using Claude Code? CLAUDE.md has all the context."
echo "     claude    # Start Claude Code — reads CLAUDE.md automatically"