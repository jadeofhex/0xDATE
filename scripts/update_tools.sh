#!/usr/bin/env bash
# 0xDATE tool updater - refreshes Go/npm-installed tools to latest releases.
# System-package tools (ffuf, sqlmap, nmap, ...) are NOT touched (sudo territory);
# hints are printed instead. Safe to re-run.
set -uo pipefail

export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$GOPATH/bin:$HOME/.local/bin:/usr/local/bin:$PATH"

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$PROJECT_ROOT/logs"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/update_tools_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

have() { command -v "$1" >/dev/null 2>&1; }

update_go() {
  local id="$1" mod="$2" bin="$3"
  printf '\n\033[1;36m== updating %s ==\033[0m\n' "$id"
  if ! have "$bin"; then
    printf '  not installed - run scripts/install_tools.sh first\n'
    return
  fi
  if ! have go; then printf '  go not found - skipping\n'; return; fi
  if go install "$mod@latest" 2>&1 | tail -2; then
    printf '  \033[1;32mOK\033[0m %s updated\n' "$id"
  else
    printf '  \033[1;31mFAIL\033[0m %s update failed (keeping previous version)\n' "$id"
  fi
}

update_npm() {
  local id="$1" pkg="$2" bin="$3"
  printf '\n\033[1;36m== updating %s ==\033[0m\n' "$id"
  if ! have "$bin"; then printf '  not installed - skipping\n'; return; fi
  if ! have npm; then printf '  npm not found - skipping\n'; return; fi
  if npm install -g "$pkg" >/dev/null 2>&1; then
    printf '  \033[1;32mOK\033[0m %s updated\n' "$id"
  else
    printf '  \033[1;31mFAIL\033[0m %s update failed\n' "$id"
  fi
}

printf '\033[1m0xDATE tool update\033[0m (log: %s)\n' "$LOG_FILE"

update_go subfinder   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder" subfinder
update_go httpx       "github.com/projectdiscovery/httpx/cmd/httpx"            httpx
update_go katana      "github.com/projectdiscovery/katana/cmd/katana"          katana
update_go dnsx        "github.com/projectdiscovery/dnsx/cmd/dnsx"              dnsx
update_go nuclei      "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"       nuclei
update_go gau         "github.com/lc/gau/v2/cmd/gau"                           gau
update_go waybackurls "github.com/tomnomnom/waybackurls"                       waybackurls
update_go dalfox      "github.com/hahwul/dalfox/v2"                            dalfox
update_go jsluice     "github.com/BishopFox/jsluice/cmd/jsluice"               jsluice

update_npm newman newman newman
update_npm retire retire retire

printf '\n\033[1;36m== nuclei templates ==\033[0m\n'
if have nuclei; then
  nuclei -update-templates 2>&1 | tail -2
fi

printf '\n\033[1;36m== system packages (manual) ==\033[0m\n'
printf '  ffuf/sqlmap/nmap/zaproxy: sudo apt-get update && sudo apt-get install --only-upgrade <pkg>\n'
printf '  osv-scanner/trivy: re-run scripts/install_tools.sh (re-downloads release binaries)\n'

printf '\n\033[1mUpdate pass complete.\033[0m Log: %s\n' "$LOG_FILE"