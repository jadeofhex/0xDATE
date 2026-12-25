#!/usr/bin/env bash
# 0xDATE bash-level diagnostics (complements the Python `0xDATE doctor`).
# Checks: OS, python, venv, go, node, disk, memory, PATH tools, configs, DB.
set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/go/bin:$HOME/.local/bin:/usr/local/bin:$PATH"

PROBLEMS=0
ok()   { printf '\033[1;32m  OK\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  WARN\033[0m %s\n' "$*"; }
bad()  { printf '\033[1;31m  FAIL\033[0m %s\n' "$*"; PROBLEMS=$((PROBLEMS+1)); }
info() { printf '  --   %s\n' "$*"; }

printf '\033[1m0xDATE doctor (bash)\033[0m\n\n'

# OS
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  ok "OS: ${PRETTY_NAME:-unknown} $(uname -m)"
  case "${ID:-}${ID_LIKE:-}" in
    *parrot*|*debian*|*ubuntu*) ok "distribution family supported (Debian-based)" ;;
    *) warn "untested distribution (0xDATE targets Parrot/Debian first)" ;;
  esac
else
  warn "no /etc/os-release"
fi

# Python + venv
if command -v python3 >/dev/null 2>&1; then
  PYV=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)'; then
    ok "python3 $PYV"
  else
    bad "python3 $PYV < 3.11"
  fi
else
  bad "python3 missing"
fi

if [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
  ok "venv present: $PROJECT_ROOT/.venv"
  if "$PROJECT_ROOT/.venv/bin/python" -c "import zeroxdate" 2>/dev/null; then
    ok "zeroxdate package importable from venv"
  else
    warn "zeroxdate not importable - run: .venv/bin/pip install -e ."
  fi
else
  warn "no .venv - run scripts/setup.sh"
fi

# Go / Node
command -v go >/dev/null 2>&1   && ok "go $(go version | awk '{print $3}')"   || warn "go missing (go-tool installs unavailable)"
command -v node >/dev/null 2>&1 && ok "node $(node --version)" || warn "node missing (newman/retire unavailable)"

# Disk / memory
AVAIL_GB=$(df -BG --output=avail "$PROJECT_ROOT" 2>/dev/null | tail -1 | tr -d ' G')
if [[ -n "${AVAIL_GB:-}" ]] && (( AVAIL_GB > 2 )); then
  ok "disk available: ${AVAIL_GB}GB"
else
  warn "low disk space: ${AVAIL_GB:-?}GB available"
fi
MEM_AVAIL=$(free -g 2>/dev/null | awk '/^Mem:/ {print $7}')
[[ -n "${MEM_AVAIL:-}" ]] && info "memory available: ${MEM_AVAIL}GB"

# PATH tools
TOOLS="subfinder httpx katana dnsx nuclei gau waybackurls dalfox jsluice gitleaks syft ffuf sqlmap nmap wafw00f newman retire osv-scanner trivy arjun dig openssl curl jq"
FOUND=0; MISSING=()
for t in $TOOLS; do
  if command -v "$t" >/dev/null 2>&1; then FOUND=$((FOUND+1)); else MISSING+=("$t"); fi
done
ok "$FOUND/${#TOOLS[@]} PATH tools available"
if (( ${#MISSING[@]} )); then
  info "missing: ${MISSING[*]}"
  info "install with: bash scripts/install_tools.sh (system pkgs need sudo)"
fi

# ZAP
if command -v zap.sh >/dev/null 2>&1 || [[ -x /usr/share/zaproxy/zap.sh ]]; then
  ok "zaproxy available"
else
  info "zaproxy missing (optional; ZAP integration disabled)"
fi

# Playwright
if [[ -x "$PROJECT_ROOT/.venv/bin/playwright" ]] && "$PROJECT_ROOT/.venv/bin/python" -c "import playwright" 2>/dev/null; then
  ok "playwright (venv)"
else
  info "playwright missing (optional; browser capture disabled)"
fi

# Configs + dirs
for f in configs/default.yaml configs/tools.yaml configs/profiles.yaml configs/scope.yaml; do
  [[ -f "$PROJECT_ROOT/$f" ]] && ok "$f" || bad "$f missing"
done
for d in results logs data; do
  [[ -d "$PROJECT_ROOT/$d" ]] && ok "dir $d/" || { mkdir -p "$PROJECT_ROOT/$d" && ok "created $d/"; }
done

# Database
if [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
  "$PROJECT_ROOT/.venv/bin/python" - <<'PYEOF'
import sys
sys.path.insert(0, ".")
try:
    from zeroxdate.core.state_manager import StateManager
    s = StateManager()
    print("  OK   sqlite state database integrity:", "ok" if s.integrity_check() else "FAILED")
    s.close()
except Exception as e:
    print(f"  FAIL state database: {e}")
    sys.exit(1)
PYEOF
  [[ $? -ne 0 ]] && PROBLEMS=$((PROBLEMS+1))
fi

printf '\n'
if (( PROBLEMS > 0 )); then
  printf '\033[1;31m%d problem(s) found.\033[0m\n' "$PROBLEMS"
  exit 1
fi
printf '\033[1;32mbash doctor: healthy\033[0m\n'