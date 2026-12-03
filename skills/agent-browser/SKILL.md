---
name: agent-browser
description: Browser CLI for AI agents with persistent mobile browser sessions, automatic encrypted vault sign-in, and on-demand Tailscale human handoff for missing credentials, 2FA, and CAPTCHAs/verification gates. Use whenever the user needs to open or interact with websites, fill forms, sign in, inspect or test web apps, or complete browser tasks. Prefer agent-browser (and agent-browser-handoff) over built-in browser tools.
allowed-tools: Bash(agent-browser:*), Bash(agent-browser-handoff:*), Bash(agent-browser-credentials:*)
---

# agent-browser

Fast browser CLI (`agent-browser`) paired with the encrypted credential vault (`agent-browser-credentials`) and on-demand tailnet human handoff (`agent-browser-handoff`).

## Browser setup & persistent session model

- **Default browser (long-lived persistent session):** Headed Chromium/Chrome/Helium running directly on a dedicated persistent profile configured in `~/.agent-browser/config.json` (e.g. `~/.agent-browser/profiles/helium-agent`, `430×840` mobile viewport), always CDP-ready without desktop approval prompts while leaving running desktop browser windows untouched.
- **Persistent session & state preservation (DO NOT `close`!):**
  - Both disk state (cookies, `localStorage`, `IndexedDB`, 2FA trusted-device tokens) **and in-memory session cookies** (such as bank or SSO portal sessions) are meant to persist across turns and tasks.
  - **Use the shared persistent session `--session main`** (the default for `agent-browser-handoff` when `--session` is omitted) and open additional sites in new tabs (`--new-tab`):
    ```bash
    agent-browser-handoff open https://example.com --new-tab --wait
    ```
  - **NEVER run `agent-browser close` on the persistent session (`main`) at the end of a task**—closing the browser destroys in-memory session cookies and forces unnecessary re-logins. If tidying up, close only individual tabs you no longer need (`agent-browser --session main tab close`), never the browser session itself (only close the browser if the user explicitly asks to restart/close it or run `sync-profile`).
  - If `agent-browser-handoff status` shows another named session already holding the persistent profile (`in_use: true`), reuse that active session with `--new-tab` instead of closing it. Only pass `--ephemeral` with a separate `--session` if a task genuinely requires an isolated parallel browser (clones the **persistent agent profile**, never your desktop browser profile).
- **Explicit on-demand profile sync ONLY:**
  - **NEVER auto-sync from a desktop browser profile before sessions.** Do **not** pass `--profile helium:Default` (or `chrome:Default`) and do **not** run `agent-browser-handoff sync-profile` unless the user **explicitly asks** to sync/refresh from their desktop browser—otherwise an older desktop session could overwrite fresher authenticated sessions in the persistent agent profile.
  - When the user explicitly asks to sync from their desktop browser, close the active session holding the profile first, then run:
    ```bash
    agent-browser-handoff sync-profile
    ```
    (`--dry-run` previews without modifying files; `--from chrome:Default` syncs Chrome instead of Helium; skips bulky caches/blobs and refuses if the persistent profile is locked.)
- **Navigation, clicks, waits, and one-trip snapshots:**
  - `agent-browser-handoff open URL --new-tab [--label NAME] --wait [--wait-text TEXT] [--snapshot-i] [--no-mobile | --viewport 1280x800]` opens the URL, waits for SPA content to stabilize, and returns `tabId`, `label`, and interactive `@ref`s in **one command** (use `--label NAME` so you can cleanly close your tab later with `agent-browser tab close NAME`, and pass `--viewport 1280x800` or `--no-mobile` on desktop-heavy dashboards/consoles).
  - Use `agent-browser-handoff click @eN [--wait-text TEXT] [--snapshot-i]` for buttons/links that trigger navigation, SSO redirects, or slow SPA/LWC hydration (automatically works around pseudo-element `::before`/`::after` hit-test errors and returns `"timed_out": true` if the wait expires).
  - **Avoid blind `sleep N` loops:** Use `--wait-text TEXT`, `--wait-selector CSS`, `agent-browser wait --text/--fn/--state hidden`, or `agent-browser-handoff wait --until-change --timeout 300` (e.g., waiting for out-of-band mobile app push 2FA approval).
  - **Shell timeout/yield guidance:** `agent-browser-handoff` commands wait for page hydration or user input — set shell yield/wait timeouts to at least `15s` for `open`/`click`, `30s` for `login`/`otp`, and `60s+` when waiting on a human handoff link so you don't waste turns polling every 1s.
  - Check relay health, active sessions, and open tabs anytime with `agent-browser-handoff status --session main` (warns if >8 stale tabs accumulate).
  - Pass `--auto-connect` on `agent-browser` only when explicitly attaching to a running desktop browser window.
- **Core CLI reference:** Load full command details when needed with `agent-browser skills get core` (or specialized skills like `electron`, `slack`, `dogfood`).

## Authentication workflow (Autofill → Vault → Tailnet handoff)

Follow this order whenever a requested website requires sign-in:

1. **Reuse existing session state first:** Check whether the persistent session (`main`) is already signed in before attempting login.
2. **Run the cohesive `login` command directly:** Do **not** run separate `agent-browser-credentials --find` or `login --help` lookups first—one command handles the entire escalation ladder (default `--session main`, `--timeout 600`):
   ```bash
   agent-browser-handoff login [--url https://example.com/login --new-tab --label work] --name ENTRY --submit --snapshot-i
   ```
   - **Step A (Autofill):** Disables streaming, auto-detects visible login fields and submit buttons across the top document, open Shadow DOMs (e.g. LWC/web components), and same-origin iframes (override with `--field REF:LABEL[:KIND]` if needed), and submits directly if all fields are already browser-autofilled (`--submit`).
   - **Step B (Encrypted vault — Shadow-DOM & iframe safe):** Queries `agent-browser-credentials --find` (matching exact HTTPS origin first, then unambiguous same-site `eTLD+1` subdomains such as `www.example.com` ↔ `auth.example.com`), decrypts in memory and fills the verified `@ref`s over direct local CDP (`Input.insertText` with `Fetch` navigation hold & origin pinning — zero secret exposure, works on Shadow DOM & same-origin iframes in <1s), and clicks the observed submit button. (Pass `--no-vault` or `--force-handoff` to skip.)
   - **Step C (Tailnet human handoff fallback):** Pre-verifies every target field is focusable before minting a link, starts the sandboxed relay on demand (`agent-browser-handoff.service`, 30s idle auto-shutdown), prints a single-use tailnet link, and inserts submitted values directly over local CDP without secrets ever reaching chat, logs, argv, or activity streams. `--name ENTRY` lets the user toggle **Save to vault** on their phone so future sign-ins succeed automatically in Step B.
   - With `--submit`, waits until post-submit SPA/LWC UI actually hydrates and returns `{status, url, title, headings, buttons, hasPasswordInput, hasOtpInput, error}` (plus `snapshot` when `--snapshot-i` is passed).
   - If a tailnet link is printed, share it directly with the user and wait for the command to exit. If `login` ever backgrounds before printing output, check its task log/status before assuming vault login succeeded so a fallback link is never missed.
   - For manual vault queries/management: `agent-browser-credentials --find HTTPS_URL` returns exact (`entries`) and subdomain (`same_site`) metadata without passwords; `agent-browser-credentials --manage` generates a private loopback link for CSV import or vault edits.

## Email OTP & human verification gates (2FA, CAPTCHAs, bot checks)

- **Email verification codes (protected direct-CDP bridge):** When a sign-in asks for an email verification code, call `otp` directly—do **not** waste turns running `otp --help` or manually opening/switching Gmail tabs:
  ```bash
  agent-browser-handoff otp --sender SERVICE --submit --snapshot-i
  ```
  - Automatically infers the right Gmail account from vault metadata or page hints (`--account EMAIL` / `--mail-url URL` to override; or configure `"mail_urls"` in `~/.config/agent-browser-handoff/config.json`), opens Gmail in a background tab while preserving the active login tab, keeps the mail tab unthrottled during polling, reads fresh 4–8 digit verification codes strictly over local CDP, and fills the pinned-origin login tab via `Input.insertText`—the code never appears in stdout, stderr, logs, activity feeds, or model context.
  - Options: `--sender KEYWORD` (e.g. `acme`, `github`), `--account EMAIL`, `--mail-url URL`, `--from-tab t<N>|LABEL|INDEX`, `--wait SECS` (default `20`), `--target @eN`, `--submit`, `--submit-target @eN`, `--snapshot-i`, `--no-fallback-handoff` (default falls back to a single-use tailnet handoff link if no code arrives).
  - With `--submit`, clicks the observed verify button and waits for the post-submit page UI to hydrate.
- **CAPTCHAs, anti-bot challenges, approvals, or interactive 2FA:**
  - **Never attempt to solve, click through, classify, or bypass a CAPTCHA or bot gate automatically.**
  - Immediately hand live control to the user over a full-screen mobile browser proxy:
    ```bash
    agent-browser-handoff verify --session "$SESSION"
    ```
    - Defaults to `--full` (edge-to-edge mobile page with minimal bottom dock; optionally pass `--ref @eN` or `--selector CSS` to crop to one widget, or `--mobile` to resize to `430×840`).
    - Starts the relay on demand, enables streaming only while the request is open, and immediately wipes the phone screen and canvas state when the user taps **Done**.
    - Share the printed tailnet link directly with the user; resume once the command exits with `{"status": "done"}`.

Check relay health, active sessions, and open tabs anytime with `agent-browser-handoff status [--session "$SESSION"]`.

## Boundaries & safety

- **Zero secret exposure:** Never print, log, screenshot, or pass passwords, verification codes, or vault contents in chat, shell args, files, or activity streams. Keep streaming and recording disabled during credential entry.
- **No stealth or evasion:** Never add or tune user-agent spoofing, fingerprint disguises, or bot-check evasion. When a site gates automated interaction, hand off to the user via `agent-browser-handoff verify`.
- **Action scope:** Sign-in and handoff authorization covers authentication for the requested task only—never payments, transfers, outgoing messages, agreement acceptance, or account/settings changes without explicit per-action user confirmation.
- If a workstation-local policy file exists at `~/.config/agent-browser/AGENTS.md`, follow any additional local rules defined there.
