#!/usr/bin/env bash
# 0xDATE external tool installer.
#
# Principles:
#   - idempotent: skips tools that already work (no needless reinstallation)
#   - resilient: one failing tool never aborts the run; results are summarized
#   - official sources only: go install / npm / pip / GitHub release binaries
#   - never downloads-and-executes unverified scripts
#   - user-level installs by default (no sudo); system packages are suggested,
#     not forced (sudo required -> skipped with a hint)
set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$GOPATH/bin:$HOME/.local/bin:/usr/local/bin:$PATH"
LOG_DIR="$PROJECT_ROOT/logs"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/install_tools_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

OK=0; SKIPPED=0; FAILED=0; FAILED_TOOLS=()

have() { command -v "$1" >/dev/null 2>&1; }

step()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
ok()    { printf '\033[1;32m  OK\033[0m %s\n' "$*"; OK=$((OK+1)); }
skip()  { printf '\033[0;33m  SKIP\033[0m %s\n' "$*"; SKIPPED=$((SKIPPED+1)); }
bad()   { printf '\033[1;31m  FAIL\033[0m %s\n' "$*"; FAILED=$((FAILED+1)); FAILED_TOOLS+=("$1"); }

# go_install <tool-id> <module-path> <binary-name>
go_install() {
  local id="$1" mod="$2" bin="$3"
  step "$id"
  if have "$bin"; then
    skip "$id already installed: $(command -v "$bin")"
    return
  fi
  if ! have go; then bad "$id (go not installed)"; return; fi
  if go install "$mod@latest"; then
    if have "$bin"; then ok "$id installed: $(command -v "$bin")"; else bad "$id (binary not on PATH after install)"; fi
  else
    bad "$id (go install failed)"
  fi
}

# npm_install <id> <package> <binary>
npm_install() {
  local id="$1" pkg="$2" bin="$3"
  step "$id"
  if have "$bin"; then skip "$id already installed"; return; fi
  if ! have npm; then bad "$id (npm not installed)"; return; fi
  if npm install -g "$pkg" >/dev/null 2>&1 && have "$bin"; then
    ok "$id installed"
  else
    bad "$id (npm install failed)"
  fi
}

# pip_install <id> <package> <binary>
pip_install() {
  local id="$1" pkg="$2" bin="$3"
  step "$id"
  if have "$bin"; then skip "$id already installed"; return; fi
  if pip3 install --user -q "$pkg" 2>/dev/null || pip3 install --user -q --break-system-packages "$pkg" 2>/dev/null; then
    if have "$bin"; then ok "$id installed"; else bad "$id (binary not on PATH)"; fi
  else
    bad "$id (pip install failed)"
  fi
}

# github_binary <id> <repo> <asset-name-pattern> <binary-name>
github_binary() {
  local id="$1" repo="$2" pattern="$3" bin="$4"
  step "$id"
  if have "$bin"; then skip "$id already installed"; return; fi
  local url
  url=$(curl -s --max-time 30 "https://api.github.com/repos/$repo/releases/latest" \
        | grep -oE '"browser_download_url": *"[^"]*'"$pattern"'[^"]*"' \
        | head -1 | sed 's/.*"\(https[^"]*\)"/\1/')
  if [[ -z "$url" ]]; then bad "$id (no matching release asset)"; return; fi
  local tmp; tmp=$(mktemp -d)
  if curl -sL --retry 2 --max-time 300 "$url" -o "$tmp/pkg"; then
    case "$url" in
      *.deb)
        dpkg-deb -x "$tmp/pkg" "$tmp/x" 2>/dev/null
        if [[ -f "$tmp/x/usr/bin/$bin" ]]; then
          mkdir -p "$HOME/.local/bin"
          cp "$tmp/x/usr/bin/$bin" "$HOME/.local/bin/$bin" && chmod +x "$HOME/.local/bin/$bin"
          ok "$id installed to ~/.local/bin/$bin"
        else bad "$id (deb extract failed)"; fi
        ;;
      *.tar.gz)
        tar -xzf "$tmp/pkg" -C "$tmp" 2>/dev/null
        local found; found=$(find "$tmp" -name "$bin" -type f | head -1)
        if [[ -n "$found" ]]; then
          mkdir -p "$HOME/.local/bin"
          cp "$found" "$HOME/.local/bin/$bin" && chmod +x "$HOME/.local/bin/$bin"
          ok "$id installed to ~/.local/bin/$bin"
        else bad "$id (tarball did not contain $bin)"; fi
        ;;
      *)
        mkdir -p "$HOME/.local/bin"
        cp "$tmp/pkg" "$HOME/.local/bin/$bin" && chmod +x "$HOME/.local/bin/$bin"
        ok "$id installed to ~/.local/bin/$bin"
        ;;
    esac
  else
    bad "$id (download failed)"
  fi
  rm -rf "$tmp"
}

printf '\033[1m0xDATE tool installation\033[0m (log: %s)\n' "$LOG_FILE"

# --- Recon / crawl (projectdiscovery + others, via Go) -------------------------
go_install subfinder   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder" subfinder
go_install httpx       "github.com/projectdiscovery/httpx/cmd/httpx"            httpx
go_install katana      "github.com/projectdiscovery/katana/cmd/katana"          katana
go_install dnsx        "github.com/projectdiscovery/dnsx/cmd/dnsx"              dnsx
go_install nuclei      "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"       nuclei
go_install gau         "github.com/lc/gau/v2/cmd/gau"                           gau
go_install waybackurls "github.com/tomnomnom/waybackurls"                       waybackurls
go_install dalfox      "github.com/hahwul/dalfox/v2"                            dalfox
go_install jsluice     "github.com/BishopFox/jsluice/cmd/jsluice"               jsluice
go_install anew        "github.com/tomnomnom/anew"                              anew

# --- Optional Go tools -----------------------------------------------------------
# waymore: module path has changed over time; try the documented one, skip on fail.
step waymore
if have waymore; then skip "waymore already installed"
elif go install github.com/xnl-h4ck3r/waymore/cmd/waymore@latest 2>/dev/null && have waymore; then
  ok "waymore installed"
else
  skip "waymore unavailable (optional; gau+waybackurls cover historical URLs)"
fi

# --- System / pip tools -------------------------------------------------------------
# ffuf, sqlmap, nmap, wafw00f, gitleaks, syft, dig, openssl, curl, zaproxy come
# from distribution packages. We do NOT run sudo automatically; check and hint.
for t in ffuf sqlmap nmap wafw00f gitleaks syft dig openssl curl; do
  step "$t (system package)"
  if have "$t"; then skip "$t already installed: $(command -v "$t")"; continue; fi
  if have apt-get; then
    warn "$t missing. Install with: sudo apt-get install -y $t"
    warn "(skipped automatically: 0xDATE never runs sudo without you)"
  else
    bad "$t missing and apt-get unavailable"
  fi
done

# ZAP (optional, large): hint only.
step "zaproxy (optional)"
if have zap.sh || [[ -x /usr/share/zaproxy/zap.sh ]]; then
  skip "zaproxy already installed"
else
  warn "zaproxy missing (optional). Install with: sudo apt-get install -y zaproxy"
fi

pip_install arjun  arjun  arjun
pip_install corsy  corsy  corsy
pip_install wafw00f-py wafw00f wafw00f 2>/dev/null || true

# --- npm tools -----------------------------------------------------------------------
npm_install newman newman newman
npm_install retire retire retire

# --- GitHub release binaries -----------------------------------------------------------
github_binary osv-scanner "google/osv-scanner"        'osv-scanner_linux_amd64' osv-scanner
github_binary trivy       "aquasecurity/trivy"        'Linux-64bit.deb'          trivy

# --- nuclei templates ----------------------------------------------------------------------
step "nuclei templates"
if have nuclei; then
  if nuclei -update-templates >/dev/null 2>&1; then
    ok "nuclei templates up to date"
  else
    bad "nuclei template update failed"
  fi
else
  skip "nuclei not installed; templates skipped"
fi

# --- Summary ------------------------------------------------------------------------------
printf '\n\033[1m== Summary ==\033[0m\n'
printf '  installed/ok: %d\n  skipped:      %d\n  failed:       %d\n' "$OK" "$SKIPPED" "$FAILED"
if (( FAILED > 0 )); then
  printf '  failed tools: %s\n' "${FAILED_TOOLS[*]}"
  printf '\nLog: %s\n' "$LOG_FILE"
  exit 1
fi
printf '\nLog: %s\n' "$LOG_FILE"
printf '\033[1;32mAll available tools installed.\033[0m Run: 0xDATE doctor\n'