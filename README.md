# agent-browser-tools

Standalone persistent-profile wrapper, encrypted credential manager, on-demand Tailscale human-handoff relay, and cross-harness skill built on top of **stock upstream [`agent-browser`](https://github.com/vercel-labs/agent-browser)** — no fork or Rust compilation required.

## Why a standalone wrapper?

Stock upstream `agent-browser` already provides `tab list`, `get cdp-url`, and `focus @ref` (which pierces open Shadow DOM and same-origin iframes via Chromium's AXTree). `agent-browser-tools` pairs those primitives with a direct local Chromium CDP bridge (`handoff/cdp_bridge.py`) so password decryption, stdin input insertion, and mobile human handoffs happen strictly in memory on localhost without ever touching CLI arguments, stdout, logs, activity streams, or LLM context.

## What's included

1. **Persistent browser profile + explicit on-demand sync (`agent-browser-handoff`):**
   - Keeps a dedicated persistent Chromium/Chrome/Helium profile (e.g. `~/.agent-browser/profiles/helium-agent`) so cookies, `localStorage`, `IndexedDB`, 2FA trusted-device tokens, and in-memory SSO session cookies survive across agent turns on `--session main`.
   - Guards against concurrent profile corruption with a `SingletonLock` check and supports `--ephemeral` isolated clones when parallel browsers are needed.
   - Syncs from a desktop browser profile **only** on explicit `agent-browser-handoff sync-profile [--from helium:Default|chrome:Default] [--dry-run]`, never automatically overwriting fresh agent sessions.
2. **Direct local CDP fill bridge (`handoff/cdp_bridge.py`):**
   - **Cohesive `login` ladder (`agent-browser-handoff login`):** Uses standard HTML/ARIA semantics (or explicit `--field @ref:Label:kind`) across light DOM, open Shadow DOM, and same-origin iframes → submits if browser-autofilled → fills from the encrypted AES-256-GCM vault over direct local CDP (`Fetch` navigation hold + origin/editable probe + `Input.insertText` with native prototype value-setter fallback) → falls back to a single-use Tailscale phone handoff link with optional **Save to vault**.
   - **Generic stdin CDP fill (`agent-browser-handoff fill TARGET --stdin`):** Site-agnostic direct CDP input insertion for OTPs or sensitive values from any source (MCP, CLI pipe, webmail, SMS) across Shadow DOM, same-origin iframes, `opacity: 0` `one-time-code` overlays, and controlled React inputs — detects auto-submit or clicks `--submit-target`.
   - **SPA/redirect-aware navigation (`open`, `click`, `wait`, `status`):** Supports `--label`, `--viewport WxH`, `--wait-text`, `--wait-selector`, `--until-change`, and one-trip `--snapshot-i`.
3. **Encrypted local credential manager (`agent-browser-credentials`):**
   - Loopback-only (`127.0.0.1:4849`) systemd user service for adding sign-ins or importing Chrome/Helium password CSV exports directly into `~/.agent-browser/auth/` (AES-256-GCM).
   - Password-free metadata lookup (`--find HTTPS_URL`) matching exact origin first, then unambiguous same-site `eTLD+1` subdomains (`www.example.com` ↔ `auth.example.com`).
4. **On-demand Tailscale human-handoff relay (`agent-browser-handoff verify` & `credential`):**
   - Sandboxed systemd user service (`ProtectSystem=strict`, `ProtectHome=read-only`, `IPAddressAllow=localhost`) that starts on demand and shuts down automatically after 30s idle.
   - Authenticated via `Tailscale-User-Login` identity header + single-use 256-bit URL fragment token (tailnet-only via `tailscale serve`, never Funnel).
   - Full-screen mobile touch/keyboard proxy for CAPTCHAs, bot checks, and interactive 2FA — streams only while active and clears frame/canvas state immediately on **Done**.
5. **Cross-harness AI agent skill (`skills/agent-browser/SKILL.md`):**
   - Ready to install across Claude Code, Codex, Cursor, Gemini, Antigravity, and other harnesses via `npx skills`.

## Prerequisites

- **Stock upstream `agent-browser`:** `npm install -g agent-browser@latest`
- **Python 3.10+** with `aiohttp`, `cryptography`, and `websockets` (for tests/CDP):
  ```bash
  pip install aiohttp cryptography websockets
  ```
- **Linux `systemd --user`** (for the sandboxed credential manager and on-demand handoff relay services)
- **Tailscale** (optional, required for phone handoff over your tailnet)

## Quickstart

```bash
# 1. Install or upgrade stock upstream agent-browser
npm install -g agent-browser@latest

# 2. Clone and install wrappers + systemd user units
git clone https://github.com/lxe/agent-browser-tools.git
cd agent-browser-tools
bash install.sh

# 3. Expose the on-demand handoff relay on your tailnet (tailnet-only, NEVER Funnel)
tailscale serve --bg --https=8452 http://127.0.0.1:4850

# 4. Install the agent-browser skill across your agent harnesses
npx --yes skills add lxe/agent-browser-tools -g -a '*' -s agent-browser -y
```

### Example `~/.agent-browser/config.json`

The default is **headless** (no desktop window). Opt in to a visible window per run with `AGENT_BROWSER_HEADED=1` or `agent-browser-handoff --ab-args "--headed" open ...`.

Point stock `agent-browser` at your Chromium/Chrome/Helium binary, default session `main`, and a dedicated persistent profile directory:

```json
{
  "headed": false,
  "session": "main",
  "executablePath": "/usr/bin/helium-browser",
  "profile": "/home/YOU/.agent-browser/profiles/helium-agent"
}
```

## Usage

```bash
# Open a site in a labeled tab, wait for SPA content, and get @refs in one turn
agent-browser-handoff open https://example.com --new-tab --label work --wait --snapshot-i

# Open a desktop-heavy dashboard at 1280x800 and wait for specific text
agent-browser-handoff open https://console.example.com --new-tab --viewport 1280x800 --wait-text "Dashboard" --snapshot-i

# Authenticate: autofill -> encrypted vault -> non-blocking tailnet phone handoff
agent-browser-handoff login --url https://example.com/login --name example --submit --no-wait --snapshot-i

# Two-step password-only login (pair known email with password field for vault save)
agent-browser-handoff login --username you@example.com --name example --submit --no-wait

# Resume after the user completes a --no-wait handoff link on their phone
agent-browser-handoff await REQUEST_ID --submit --snapshot-i

# Insert a verification code (from any service/tool) over stdin via direct local CDP
printf '%s' "$CODE" | agent-browser-handoff fill @e12 --stdin --submit --snapshot-i

# Hand off a CAPTCHA, bot check, multi-step SSO, or interactive 2FA to your phone
agent-browser-handoff verify --no-wait

# Verify form/compose state (field values, chips, attachments, dialogs) without a screenshot
agent-browser-handoff state --scope 'div[role=dialog]'

# Save a download (creates the folder, verifies the file) and recover a hung tab
agent-browser-handoff download @e12 ~/Downloads/report.pdf
agent-browser-handoff recover

# Compact JSON on any command
agent-browser-handoff --brief click @e42

# Click a button/link (including ::before/::after overlays) and wait for hydration + next @refs
agent-browser-handoff click @e42 --snapshot-i

# Wait for an out-of-band mobile push 2FA approval
agent-browser-handoff wait --until-change --timeout 300 --snapshot-i

# Check relay health, persistent profile lock state, active sessions, and open tabs
agent-browser-handoff status --session main

# Manage or CSV-import encrypted credentials locally (prints a private 127.0.0.1 link)
agent-browser-credentials --manage

# Explicitly sync your desktop browser profile into the persistent agent profile (on demand only)
agent-browser-handoff sync-profile --dry-run
```

## Camera access & default Virtual Webcam (`vcam`)

`agent-browser-handoff` configures `"Virtual Webcam"` (`vcam`, `/dev/video10`) as the default camera in the persistent and ephemeral Helium agent profiles (`media.video_input.user_preference_ranking`) and ensures `vcam` is running before launching or probing cameras.

Use `agent-browser-handoff camera` to inspect the active tab and current `vcam` image source. It reports the page's camera permission and policy, video inputs visible to Helium, frames with explicit camera delegation, Linux video device nodes, and `virtualCamera` status.

To present any image from the machine to `"Virtual Webcam"` (without interrupting active streams):

```sh
# Browse recent local images on the machine
agent-browser-handoff camera --images ~/Pictures --query headshot

# Point Virtual Webcam to an image (or use `vcam set /path/to/photo.jpg`)
agent-browser-handoff camera --set-image /path/to/photo.jpg --fit contain

# Clear back to black
agent-browser-handoff camera --clear
```

To allow live capture on a trusted site, use its exact HTTPS origin. In one terminal, run:

```sh
agent-browser-handoff camera --grant https://example.com --seconds 300
```

Keep that process running during capture. It grants camera access to the site, including other tabs of that origin and frames the site authorizes. Microphone permission stays unchanged. The temporary override ends when the timer expires, the page leaves the origin, or you press Ctrl-C. A pre-existing permission is left alone. If a site is already blocked, review your browser settings.

In a second terminal, verify the camera (defaults to `"Virtual Webcam"` when present, or pass `--device Lumina` to test another camera):

```sh
agent-browser-handoff camera --test https://example.com
```

The test requires permission, opens one live video track and stops it immediately. It reports the track's name, dimensions and frame rate without saving frames. Device matching applies only to this test. Choose the desired camera in the site or browser for the actual session.

If the host has no camera, the remote-control relay cannot forward a phone camera. Open the site's public sign-in page directly on your phone. You can make a QR code locally with `qrencode`:

```sh
agent-browser-handoff camera --phone https://example.com/login --qr login.png
```

The phone link is restricted to the active HTTPS origin's home or login page. It carries no login credentials, session state or verification links. Sign in again on the phone.

## Headed browsers off-screen (optional)

Some sites flag headless browsers even when a human solves the CAPTCHA. `agent-browser-display` lets you run a normal **headed** browser on your real GPU without it ever appearing on your desktop. It starts a private headless `sway` on its own Wayland socket with no input devices, so the window cannot show up on your screen, take focus, or receive your keyboard and mouse. Your desktop compositor is never touched (no `hyprctl`, no outputs, no window rules).

```bash
agent-browser-display enable      # set agent-browser's executablePath to the isolated wrapper and headed:true
agent-browser-display status      # compositor + windows
agent-browser-display shot out.png   # screenshot of the isolated screen
agent-browser-display view        # VNC on 127.0.0.1:5901 to watch or take over (loopback only, no auth)
agent-browser-display disable     # restore your previous config
```

The private compositor also holds a virtual mouse (built by `install.sh` when `gcc`, `wayland-scanner` and `wlr-protocols` are present), so pages see a fine pointer with hover, and headed browsers keep their natural window size (no viewport emulation). It starts on demand when the browser launches and exits after 5 idle minutes. If it cannot start, the browser does **not** fall back to your desktop. `enable` only changes `executablePath` and `headed` (a backup is kept as `config.json.pre-isolated`). Requires `sway` (and optionally `wayvnc`, `grim`).

## Security & boundaries

- **Zero password exposure:** Passwords never appear in stdout, stderr, CLI argv, logs, recordings, or model context. Streaming and recording are disabled during credential entry. Short-lived one-time codes (OTPs) can be retrieved by the model using any available tool/service and inserted cleanly over stdin (`fill --stdin`).
- **No stealth or CAPTCHA bypass:** This project does not spoof fingerprints or bypass anti-bot checks. Verification gates are handed directly to the human owner over their private tailnet.
- **Origin pinning:** Vault and phone credential fills verify the active page origin before typing and hold top-level document navigations via CDP `Fetch` while filling.

## Testing

All live and fuzz tests run inside isolated temporary `AGENT_BROWSER_SOCKET_DIR` and profile directories without touching active browser sessions or running desktop browsers:

```bash
python3 -m unittest discover -s credential-manager -v
python3 -m unittest discover -s handoff -v
python3 tests/handoff-live.py
python3 tests/handoff-keyboard.py
python3 tests/display-isolation.py
python3 tests/credential-ui.py
python3 tests/handoff-fuzz.py --seed 20261202 --iterations 2
```

Set `AGENT_BROWSER_TEST_CHROME=/path/to/chrome` if you want the live/fuzz tests to use a specific Chromium binary instead of auto-detecting `google-chrome`, `chromium`, or `helium-browser`.

## License

[MIT](LICENSE)
