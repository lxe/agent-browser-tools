#!/usr/bin/env bash
set -euo pipefail
umask 077

repo=$(cd "$(dirname "$0")" && pwd)

ab_bin=$(command -v agent-browser || true)
if [[ -z "$ab_bin" ]]; then
  echo "Stock agent-browser not found on PATH. Install it first:" >&2
  echo "  npm install -g agent-browser@latest" >&2
  exit 1
fi
if command -v mise >/dev/null 2>&1; then
  resolved=$(mise which agent-browser 2>/dev/null || true)
  if [[ -n "$resolved" && -x "$resolved" ]]; then
    ab_bin="$resolved"
  fi
fi

mkdir -p \
  "$HOME/.local/share/agent-browser-credentials" \
  "$HOME/.local/share/agent-browser-handoff" \
  "$HOME/.local/bin" \
  "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/agent-browser"
chmod 700 "$HOME/.local/share/agent-browser-credentials" "$HOME/.local/share/agent-browser-handoff"

install -m 600 \
  "$repo/credential-manager/server.py" \
  "$repo/credential-manager/manager.py" \
  "$repo/credential-manager/manager-page.html" \
  "$HOME/.local/share/agent-browser-credentials/"
install -m 755 "$repo/credential-manager/credential-cli.py" "$HOME/.local/bin/agent-browser-credentials"

install -m 600 \
  "$repo/handoff/cdp_bridge.py" \
  "$repo/handoff/server.py" \
  "$repo/handoff/page.html" \
  "$HOME/.local/share/agent-browser-handoff/"
install -m 755 "$repo/handoff/handoff-cli.py" "$HOME/.local/bin/agent-browser-handoff"
install -m 755 "$repo/display/agent-browser-display.py" "$HOME/.local/bin/agent-browser-display"
install -m 755 "$repo/display/agent-browser-chrome" "$HOME/.local/bin/agent-browser-chrome"

python3 - "$repo" "$ab_bin" <<'PY'
import json
import sys
from pathlib import Path

repo = Path(sys.argv[1])
ab_bin = sys.argv[2]
home = Path.home()

for src, name in [
    ("credential-manager/agent-browser-credentials.service", "agent-browser-credentials.service"),
    ("handoff/agent-browser-handoff.service", "agent-browser-handoff.service"),
]:
    unit = (repo / src).read_text().replace("@HOME@", str(home))
    p = home / ".config/systemd/user" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(unit)

cfg_path = home / ".config/agent-browser-handoff/config.json"
if cfg_path.is_file():
    cfg = json.loads(cfg_path.read_text())
    changed = False
    if cfg.get("agent_browser_bin") != ab_bin:
        cfg["agent_browser_bin"] = ab_bin
        changed = True
    if changed:
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
        cfg_path.chmod(0o600)
        print(f"updated agent_browser_bin in {cfg_path} -> {ab_bin}")
PY

if command -v tailscale >/dev/null 2>&1; then
  python3 "$HOME/.local/share/agent-browser-handoff/server.py" --init-config --agent-browser-bin "$ab_bin" || true
fi

systemctl --user daemon-reload
systemctl --user enable --now agent-browser-credentials.service
systemctl --user restart agent-browser-credentials.service
# Handoff relay runs on-demand: started automatically by `agent-browser-handoff`
# and shuts itself down cleanly after 30s idle (never stays running at boot).
systemctl --user disable --now agent-browser-handoff.service 2>/dev/null || true

# Optional: tiny virtual-mouse helper for the isolated display (skipped quietly if build tools are missing).
mkdir -p "$HOME/.local/share/agent-browser-display"
bash "$repo/display/build-virtual-pointer.sh" "$HOME/.local/share/agent-browser-display/virtual-pointer" 2>/dev/null \
  || echo "note: virtual-pointer helper not built (needs gcc, wayland-scanner, wlr-protocols); the isolated display will have no mouse"
# Optional isolated off-screen display for headed browsers (opt in with: agent-browser-display enable).
# Nothing is started or reconfigured here.
"$ab_bin" --version
echo "Installed standalone wrapper from $repo (using $ab_bin)"
echo "To expose the handoff relay on your tailnet (tailnet-only, never Funnel):"
echo "  tailscale serve --bg --https=8452 http://127.0.0.1:4850"
echo "To sync the agent-browser skill across all harnesses:"
echo "  npx --yes skills add $repo -g -a '*' -s agent-browser -y"
