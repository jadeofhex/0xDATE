#!/usr/bin/env bash
# 0xDATE setup - first-run environment preparation.
# Safe to re-run (idempotent). Does NOT install external tools unless
# --tools is passed (see install_tools.sh).
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

log()  { printf '\033[1;36m[0xDATE setup]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  OK\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  WARN\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m  FAIL\033[0m %s\n' "$*"; }

WITH_TOOLS=0
[[ "${1:-}" == "--tools" ]] && WITH_TOOLS=1

log "preparing 0xDATE environment"

# --- OS / architecture -------------------------------------------------------
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  ok "OS: ${PRETTY_NAME:-unknown} ($(uname -m))"
else
  warn "cannot read /etc/os-release"
fi

# --- Python ------------------------------------------------------------------
PY=python3
if ! command -v "$PY" >/dev/null 2>&1; then
  fail "python3 not found"
  exit 1
fi
PYVER=$("$PY" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
if "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  ok "Python $PYVER (>= 3.11)"
else
  fail "Python $PYVER < 3.11 - 0xDATE requires Python 3.11+"
  exit 1
fi

# --- Virtualenv + dependencies ------------------------------------------------
VENV="$PROJECT_ROOT/.venv"
if [[ ! -d "$VENV" ]]; then
  log "creating virtualenv at .venv"
  "$PY" -m venv "$VENV"
fi
ok "virtualenv: $VENV"

log "installing python dependencies (this may take a minute)"
"$VENV/bin/pip" install --quiet --upgrade pip
if ! "$VENV/bin/pip" install --quiet -r "$PROJECT_ROOT/requirements.txt"; then
  warn "requirements.txt install had issues; trying editable project install"
fi
"$VENV/bin/pip" install --quiet -e "$PROJECT_ROOT" || warn "editable install failed"
ok "python dependencies installed"

# Optional: playwright (browser capture)
if "$PY" -c "import playwright" 2>/dev/null || "$VENV/bin/python" -c "import playwright" 2>/dev/null; then
  ok "playwright present"
else
  warn "playwright not installed (optional). Enable browser capture with:"
  warn "  $VENV/bin/pip install playwright && $VENV/bin/playwright install chromium"
fi

# --- Directories ----------------------------------------------------------------
mkdir -p "$PROJECT_ROOT"/{results,logs,data,configs}
ok "directories ready: results/ logs/ data/ configs/"

# --- Go / Node (informational) ----------------------------------------------------
command -v go >/dev/null 2>&1 && ok "Go: $(go version | awk '{print $3}')" || warn "Go not installed (needed for go-based tool installs)"
command -v node >/dev/null 2>&1 && ok "Node: $(node --version)" || warn "Node not installed (needed for newman/retire)"
command -v npm >/dev/null 2>&1 && ok "npm: $(npm --version)" || true

# --- Optional tool installation -----------------------------------------------------
if [[ "$WITH_TOOLS" == "1" ]]; then
  bash "$PROJECT_ROOT/scripts/install_tools.sh"
fi

log "setup complete. Next steps:"
echo "  source $VENV/bin/activate   # or use $VENV/bin/0xDATE directly"
echo "  0xDATE doctor               # verify environment"
echo "  0xDATE tools --check        # verify external tools"
echo "  0xDATE scan -u https://TARGET --profile safe"