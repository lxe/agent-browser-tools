#!/usr/bin/env python3
"""Live end-to-end test for the tailnet human-handoff relay.

Uses its own isolated agent-browser sessions (temp config, temp profile,
--no-auto-connect) and never touches running desktop browsers or other sessions.
"""
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "handoff" / "fixtures"))
from harness import CHROME, HANDOFF, Harness, Phone, free_port  # noqa: E402


def main():
    port = free_port()
    h = Harness(relay_port=port, label="live")
    passed = []
    secret_pw = "Live-Pass-" + secrets.token_hex(6) + "!#\"'\\"
    secret_user = "owner+" + secrets.token_hex(3) + "@example.test"
    cli_outputs = []
    try:
        h.start()

        # 1. Credential handoff (plus optional vault save)
        s1 = h.new_session(h.site + "/login/plain?page=live-plain")
        ref_user = h.ref_for(s1, "Email")
        ref_pass = h.ref_for(s1, "Password")
        proc = h.cli(
            s1, "credential", "--session", s1,
            "--field", ref_user + ":Email:email",
            "--field", ref_pass + ":Password:password",
            "--name", "live-plain-entry",
        )
        link = h.link(proc)
        phone = Phone(h, link)
        st, html = phone.get_page()
        assert st == 200 and "Agent Browser handoff" in html, (st, html[:120])
        st, info = phone.post("info")
        assert st == 200 and info["kind"] == "credential" and info["origin"] == h.site, (st, info)
        assert info["vault"] is True and info["vaultName"] == "live-plain-entry", info
        st, resp = phone.post("submit", {
            "values": {"f0": secret_user, "f1": secret_pw},
            "save": False,
            "replace": False,
        })
        assert st == 200 and resp["status"] == "filled", (st, resp)
        res, out, err, rc = h.finish(proc)
        cli_outputs.extend([out, err])
        assert rc == 0 and res["status"] == "filled" and res["fields"] == ["Email", "Password"], (rc, res)
        got = h.wait_fields("live-plain", {"user": secret_user, "pass": secret_pw})
        assert got.get("user") == secret_user and got.get("pass") == secret_pw, got
        # Token must be single-use
        st2, _ = phone.post("submit", {"values": {"f0": "x", "f1": "y"}})
        assert st2 == 410, st2
        passed.append("credential:plain+vault")

        # 2. Verification handoff: click-the-box
        s2 = h.new_session(h.site + "/verify/box?page=live-box", viewport=(1280, 720))
        proc = h.cli(s2, "verify", "--session", s2, "--selector", "#box", "--pad", "40")
        link = h.link(proc)
        phone = Phone(h, link).open_view()
        try:
            phone.fresh_frame()
            hit = phone.find_color((0x22, 0xBB, 0x66))
            assert hit is not None, "box not visible in cropped stream"
            phone.tap(hit[0], hit[1])
            ev = h.wait_event("live-box", "success")
            assert ev is not None, h.results("live-box")
            st, resp = phone.post("done")
            assert st == 200 and resp["status"] == "done", (st, resp)
        finally:
            phone.close_view()
        res, out, err, rc = h.finish(proc)
        cli_outputs.extend([out, err])
        assert rc == 0 and res["status"] == "done", (rc, res)
        passed.append("verify:box")

        # 3. Verification handoff: press-and-hold
        s3 = h.new_session(h.site + "/verify/hold?page=live-hold&ms=600", viewport=(1280, 720))
        proc = h.cli(s3, "verify", "--session", s3, "--selector", "#hold", "--pad", "40")
        link = h.link(proc)
        phone = Phone(h, link).open_view()
        try:
            phone.fresh_frame()
            hit = phone.find_color((0x33, 0x66, 0xCC))
            assert hit is not None, "hold widget not visible"
            phone.tap(hit[0], hit[1], hold=0.75)
            ev = h.wait_event("live-hold", "success")
            assert ev is not None, h.results("live-hold")
            st, resp = phone.post("done")
            assert st == 200 and resp["status"] == "done", (st, resp)
        finally:
            phone.close_view()
        res, out, err, rc = h.finish(proc)
        cli_outputs.extend([out, err])
        assert rc == 0 and res["status"] == "done", (rc, res)
        passed.append("verify:hold")

        # 4. Cohesive `login` (auto-detect fields inside same-origin iframe + mobile viewport)
        s4 = "abh-login-" + secrets.token_hex(3)
        h.sessions.append(s4)
        iframe_user = "auto-" + secrets.token_hex(3) + "@example.test"
        iframe_pw = "Auto-Pass-" + secrets.token_hex(6) + "!"
        proc = h.cli(
            s4, "login", "--session", s4,
            "--url", h.site + "/login/iframe-same?page=live-auto-iframe",
        )
        link = h.link(proc)
        phone = Phone(h, link)
        st, info = phone.post("info")
        assert st == 200 and len(info["fields"]) == 2, (st, info)
        st, resp = phone.post("submit", {"values": {"f0": iframe_user, "f1": iframe_pw}})
        assert st == 200 and resp["status"] == "filled", (st, resp)
        res, out, err, rc = h.finish(proc)
        cli_outputs.extend([out, err])
        assert rc == 0 and res["status"] == "filled", (rc, res)
        got = h.wait_fields("live-auto-iframe", {"user": iframe_user, "pass": iframe_pw})
        assert got.get("user") == iframe_user and got.get("pass") == iframe_pw, got
        passed.append("login:auto-detect+iframe+mobile")

        # 5. Cohesive `verify` defaulting to full-screen when no target is passed
        s5 = h.new_session(h.site + "/verify/box?page=live-full", viewport=(430, 840))
        proc = h.cli(s5, "verify", "--session", s5)
        link = h.link(proc)
        phone = Phone(h, link).open_view()
        try:
            phone.fresh_frame()
            hit = phone.find_color((0x22, 0xBB, 0x66))
            assert hit is not None, "box not visible in default full-screen verify"
            phone.tap(hit[0], hit[1])
            assert h.wait_event("live-full", "success") is not None
            phone.post("done")
        finally:
            phone.close_view()
        res, out, err, rc = h.finish(proc)
        assert rc == 0 and res["status"] == "done", (rc, res)
        passed.append("verify:default-fullscreen")

        # 6. Generic `fill --stdin --submit --snapshot-i` on standard OTP form + open --new-tab --wait + status --session
        s6 = "abh-fill-" + secrets.token_hex(3)
        h.sessions.append(s6)
        otp_code = str(secrets.randbelow(900000) + 100000)
        p_open0 = h.cli(s6, "open", "--session", s6, h.site + "/login/plain?page=live-tab0", "--wait")
        r_open0, out0, err0, rc0 = h.finish(p_open0)
        cli_outputs.extend([out0, err0])
        assert rc0 == 0 and r_open0["status"] == "open" and r_open0["viewport"] == [430, 840] and r_open0.get("tabId"), (rc0, r_open0)

        p_open1 = h.cli(s6, "open", "--session", s6, h.site + "/login/otp?page=live-otp", "--new-tab", "--wait")
        r_open1, out1, err1, rc1 = h.finish(p_open1)
        cli_outputs.extend([out1, err1])
        assert rc1 == 0 and r_open1["status"] == "open", (rc1, r_open1)

        p_stat = h.cli(s6, "status", "--session", s6)
        out_st, err_st = p_stat.communicate(timeout=30)
        cli_outputs.extend([out_st, err_st])
        st_json = json.loads(out_st)
        assert len(st_json.get("tabs") or []) == 2 and st_json.get("tab_count") == 2, st_json

        ref_otp = h.ref_for(s6, "Enter Code")
        fill_proc = subprocess.run(
            [sys.executable, str(HANDOFF / "handoff-cli.py"), "--ab-args", shlex.join(h.ab_args(s6)),
             "fill", "--session", s6, ref_otp, "--stdin", "--submit", "--snapshot-i"],
            input=otp_code + "\n", capture_output=True, text=True, timeout=60, env=h.env,
        )
        cli_outputs.extend([fill_proc.stdout, fill_proc.stderr])
        r_otp = json.loads([l for l in fill_proc.stdout.splitlines() if l.strip()][-1])
        assert fill_proc.returncode == 0 and r_otp["status"] == "filled" and r_otp.get("submitted") is True, (fill_proc.returncode, r_otp)
        assert r_otp.get("headings") == ["Signed in"] and r_otp.get("hasOtpInput") is False, r_otp
        assert isinstance(r_otp.get("snapshot"), str), r_otp
        got_otp = h.wait_fields("live-otp", {"otp": otp_code})
        assert got_otp.get("otp") == otp_code, got_otp
        ev_otp = h.wait_event("live-otp", "success")
        assert ev_otp is not None and ev_otp["data"].get("value") == otp_code, ev_otp
        passed.append("fill:stdin+submit+new-tab+status+snapshot")

        # 6b. Generic `fill --stdin --submit` on opacity:0 one-time-code widget with auto-submit
        s6b = "abh-clerk-" + secrets.token_hex(3)
        h.sessions.append(s6b)
        clerk_code = str(secrets.randbelow(900000) + 100000)
        r_c1, o_c1, e_c1, rc_c1 = h.finish(h.cli(s6b, "open", "--session", s6b, h.site + "/login/otp-clerk?page=live-clerk", "--wait"))
        assert rc_c1 == 0, (rc_c1, r_c1)
        ref_clerk = h.ref_for(s6b, "Enter verification code")
        fill_c = subprocess.run(
            [sys.executable, str(HANDOFF / "handoff-cli.py"), "--ab-args", shlex.join(h.ab_args(s6b)),
             "fill", "--session", s6b, ref_clerk, "--stdin", "--submit"],
            input=clerk_code, capture_output=True, text=True, timeout=60, env=h.env,
        )
        cli_outputs.extend([o_c1, e_c1, fill_c.stdout, fill_c.stderr])
        r_co = json.loads([l for l in fill_c.stdout.splitlines() if l.strip()][-1])
        assert fill_c.returncode == 0 and r_co["status"] == "filled" and r_co.get("submitted") is True, (fill_c.returncode, r_co)
        assert "Your new key" in (r_co.get("headings") or []), r_co
        ev_c = h.wait_event("live-clerk", "success")
        assert ev_c is not None and ev_c["data"].get("value") == clerk_code, ev_c
        passed.append("fill:opacity0-one-time-code+auto-submit")

        # 7. Cohesive `login --submit` post-submit SPA state reporting
        s7 = "abh-spa-" + secrets.token_hex(3)
        h.sessions.append(s7)
        spa_user = "spa-" + secrets.token_hex(3) + "@example.test"
        spa_pw = "Spa-Pass-" + secrets.token_hex(6) + "!"
        p_spa = h.cli(s7, "login", "--session", s7, "--url", h.site + "/login/spa?page=live-spa", "--submit")
        link = h.link(p_spa)
        phone = Phone(h, link)
        st, resp = phone.post("submit", {"values": {"f0": spa_user, "f1": spa_pw}})
        assert st == 200 and resp["status"] == "filled", (st, resp)
        r_spa, out_spa, err_spa, rc_spa = h.finish(p_spa)
        cli_outputs.extend([out_spa, err_spa])
        assert rc_spa == 0 and r_spa["status"] == "filled" and r_spa.get("submitted") is True, (rc_spa, r_spa)
        assert r_spa.get("hasOtpInput") is True and r_spa.get("hasPasswordInput") is False, r_spa
        assert "Verify your sign-in" in (r_spa.get("headings") or []), r_spa
        passed.append("login:submit+spa-state")

        # 7b. Nested Shadow DOM LWC login (shadow labels, mismatched name, shadow Log In button)
        s7b = "abh-lwc-" + secrets.token_hex(3)
        h.sessions.append(s7b)
        lwc_user = "lwc-" + secrets.token_hex(3) + "@example.test"
        lwc_pw = "Lwc-Pass-" + secrets.token_hex(6) + "!"
        p_lwc = h.cli(s7b, "login", "--session", s7b, "--url", h.site + "/login/shadow-lwc?page=live-lwc", "--submit")
        link = h.link(p_lwc)
        phone = Phone(h, link)
        st, info = phone.post("info")
        assert st == 200 and [f["label"] for f in info["fields"]] == ["Email", "Password"], (st, info)
        st, resp = phone.post("submit", {"values": {"f0": lwc_user, "f1": lwc_pw}})
        assert st == 200 and resp["status"] == "filled", (st, resp)
        r_lwc, out_lwc, err_lwc, rc_lwc = h.finish(p_lwc)
        cli_outputs.extend([out_lwc, err_lwc])
        assert rc_lwc == 0 and r_lwc["status"] == "filled" and r_lwc.get("submitted") is True, (rc_lwc, r_lwc)
        assert "Account Home" in (r_lwc.get("headings") or []), r_lwc
        got_lwc = h.wait_fields("live-lwc", {"user": lwc_user, "pass": lwc_pw})
        assert got_lwc.get("user") == lwc_user and got_lwc.get("pass") == lwc_pw, got_lwc
        assert h.wait_event("live-lwc", "submit") is not None
        passed.append("login:shadow-lwc+submit")

        # 7c. Protected direct-CDP `cdp_vault_fill` on nested Shadow DOM LWC + origin_mismatch refusal
        fake_home = h.root / "vault-home"
        fake_home.mkdir(mode=0o700)
        real_ab = (
            subprocess.run(["mise", "which", "agent-browser"], capture_output=True, text=True).stdout.strip()
            if shutil.which("mise")
            else ""
        ) or h.ab_bin
        v_user = "vault-" + secrets.token_hex(3) + "@example.test"
        v_pw = "Vault-Pass-" + secrets.token_hex(6) + "!"
        v_env = {**h.env, "HOME": str(fake_home)}
        save_proc = subprocess.run(
            [real_ab, "--json", "auth", "save", "lwc-vault",
             "--url", h.site + "/login/shadow-lwc",
             "--username", v_user, "--password", v_pw],
            capture_output=True, text=True, timeout=30, env=v_env,
        )
        assert save_proc.returncode == 0, save_proc.stdout + save_proc.stderr
        s7c = "abh-vf-" + secrets.token_hex(3)
        h.sessions.append(s7c)
        try:
            open_vf = subprocess.run(
                [real_ab, *h.ab_args(s7c), "--session", s7c, "--json", "open", h.site + "/login/shadow-lwc?page=live-vf"],
                capture_output=True, text=True, timeout=60, env=v_env,
            )
            assert open_vf.returncode == 0, open_vf.stdout + open_vf.stderr
            import asyncio
            import importlib.util
            spec_h = importlib.util.spec_from_file_location("hcli_t", str(HANDOFF / "handoff-cli.py"))
            hcli_t = importlib.util.module_from_spec(spec_h)
            spec_h.loader.exec_module(hcli_t)
            old_sock = os.environ.get("AGENT_BROWSER_SOCKET_DIR")
            os.environ["AGENT_BROWSER_SOCKET_DIR"] = str(h.sock_dir)
            try:
                b7 = hcli_t.Browser(s7c, h.ab_args(s7c))
                b7.binary = real_ab
                det7 = (b7.run("eval", hcli_t.DETECT_LOGIN_JS) or {}).get("result") or {}
                res7, sub7 = hcli_t.resolve_refs_from_snapshot(b7, det7.get("fields") or [], det7.get("submit"))
                assert len(res7) == 2 and sub7, (res7, sub7)
                cdp_ws = b7.cdp_url()
                target_id = b7.active_target()
                assert cdp_ws and target_id, (cdp_ws, target_id)
                # Cross-origin mismatch must be refused
                bad = asyncio.run(hcli_t.cdp_bridge.cdp_vault_fill(
                    cdp_ws, target_id, b7.async_focus, fake_home / ".agent-browser", "lwc-vault", h.other,
                    username_target=res7[0]["target"], password_target=res7[1]["target"],
                    allow_http_loopback=True,
                ))
                assert bad.get("status") == "origin_mismatch", bad
                # Matching origin fills both Shadow DOM inputs over direct CDP
                ok_vf = asyncio.run(hcli_t.cdp_bridge.cdp_vault_fill(
                    cdp_ws, target_id, b7.async_focus, fake_home / ".agent-browser", "lwc-vault", h.site,
                    username_target=res7[0]["target"], username_label="Email",
                    password_target=res7[1]["target"], password_label="Password",
                    allow_http_loopback=True,
                ))
                assert ok_vf.get("status") == "filled" and ok_vf.get("source") == "vault", ok_vf
                cli_outputs.append(json.dumps(ok_vf))
                b7.run("click", sub7)
            finally:
                if old_sock is not None:
                    os.environ["AGENT_BROWSER_SOCKET_DIR"] = old_sock
                else:
                    os.environ.pop("AGENT_BROWSER_SOCKET_DIR", None)
            got_vf = h.wait_fields("live-vf", {"user": v_user, "pass": v_pw})
            assert got_vf.get("user") == v_user and got_vf.get("pass") == v_pw, got_vf
            assert h.wait_event("live-vf", "submit") is not None
        finally:
            subprocess.run([real_ab, *h.ab_args(s7c), "--session", s7c, "close"], capture_output=True, text=True, timeout=30, env=v_env)
        passed.append("vault:shadow-lwc-cdp-fill")

        # 7d. `click` waits across delayed redirect AND empty-shell Shadow DOM hydration
        s7d = h.new_session(h.site + "/login/delayed-nav?page=live-dnav")
        ref_go = h.ref_for(s7d, "Open App", role="button")
        p_ck = h.cli(s7d, "click", "--session", s7d, ref_go, "--timeout", "10")
        r_ck, out_ck, err_ck, rc_ck = h.finish(p_ck)
        cli_outputs.extend([out_ck, err_ck])
        assert rc_ck == 0 and r_ck["status"] == "clicked", (rc_ck, r_ck)
        assert "/login/hydrated" in (r_ck.get("url") or ""), r_ck
        assert "App Dashboard" in (r_ck.get("headings") or []) and "View Inbox" in (r_ck.get("buttons") or []), r_ck
        passed.append("click:delayed-redirect+shadow-hydration")

        # 7e. Pseudo-element (::after) click fallback + error detail propagation + --snapshot-i
        s7e = h.new_session(h.site + "/verify/pseudo-after?page=live-pseudo")
        ref_hit = h.ref_for(s7e, "Agree and Continue", role="button")
        r_ps, o_ps, e_ps, rc_ps = h.finish(h.cli(s7e, "click", "--session", s7e, ref_hit, "--snapshot-i", "--timeout", "8"))
        cli_outputs.extend([o_ps, e_ps])
        assert rc_ps == 0 and r_ps["status"] == "clicked" and "Pseudo Clicked" in (r_ps.get("headings") or []), (rc_ps, r_ps)
        assert "Confirmed" in (r_ps.get("snapshot") or ""), r_ps
        assert h.wait_event("live-pseudo", "success") is not None
        r_bad, o_bad, e_bad, rc_bad = h.finish(h.cli(s7e, "click", "--session", s7e, "#no-such-element-xyz", "--timeout", "3"))
        assert rc_bad != 0 and r_bad.get("error") == "agent_browser_failed:click" and r_bad.get("detail"), (rc_bad, r_bad)
        passed.append("click:pseudo-after-fallback+error-detail")

        # 7f. Labeled tab + custom viewport + --wait-text on busy SPA shell + wait --until-change
        s7f = "abh-spa-shell-" + secrets.token_hex(3)
        h.sessions.append(s7f)
        r_sh, o_sh, e_sh, rc_sh = h.finish(h.cli(
            s7f, "open", "--session", s7f, h.site + "/login/delayed-spa-shell?page=live-shell&push=1",
            "--new-tab", "--label", "console", "--viewport", "1024x768",
            "--wait-text", "Plans Loaded", "--snapshot-i", "--timeout", "10",
        ))
        cli_outputs.extend([o_sh, e_sh])
        assert rc_sh == 0 and r_sh["status"] == "open" and r_sh.get("tabId") and r_sh.get("label") == "console", (rc_sh, r_sh)
        assert r_sh.get("viewport") == [1024, 768] and "Upgrade Plan" in (r_sh.get("snapshot") or ""), r_sh
        r_wt, o_wt, e_wt, rc_wt = h.finish(h.cli(
            s7f, "wait", "--session", s7f, "--until-change", "--snapshot-i", "--timeout", "8",
        ))
        cli_outputs.extend([o_wt, e_wt])
        assert rc_wt == 0 and r_wt["status"] == "ready" and "Push Approved" in (r_wt.get("headings") or []), (rc_wt, r_wt)
        assert not r_wt.get("timed_out"), r_wt
        passed.append("open:label+viewport+wait-text+until-change")

        # 7g. Non-blocking --no-wait + await + delayed redirect login + two-step password-only (--username & graceful --name skip)
        s7g = "abh-nw-" + secrets.token_hex(3)
        h.sessions.append(s7g)
        step2_pw1 = "Step2-NoUser-" + secrets.token_hex(6) + "!"
        step2_pw2 = "Step2-Vault-" + secrets.token_hex(6) + "!"
        step2_user = "twostep+" + secrets.token_hex(3) + "@example.test"

        # 7g-1: `login --url` waits across a 700ms redirect and returns handoff_ready immediately with --no-wait
        r_rd, o_rd, e_rd, rc_rd = h.finish(h.cli(
            s7g, "login", "--session", s7g,
            "--url", h.site + "/login/redirect-to-plain?page=live-redir",
            "--name", "redir-entry", "--submit", "--no-wait",
        ))
        cli_outputs.extend([o_rd, e_rd])
        assert rc_rd == 0 and r_rd["status"] == "handoff_ready" and r_rd.get("id") and r_rd.get("url"), (rc_rd, r_rd)
        assert r_rd.get("vault") is True and r_rd.get("submitTarget"), r_rd
        phone_rd = Phone(h, r_rd["url"])
        st_c, _ = phone_rd.post("cancel")
        assert st_c == 200, st_c
        r_rd_aw, o_rd_aw, e_rd_aw, rc_rd_aw = h.finish(h.cli(s7g, "await", r_rd["id"], "--session", s7g))
        cli_outputs.extend([o_rd_aw, e_rd_aw])
        assert rc_rd_aw == 2 and r_rd_aw["status"] == "cancelled", (rc_rd_aw, r_rd_aw)

        # 7g-2: Password-only step 2 with --name and NO --username must succeed (vault: false) instead of failing
        s7g2 = h.new_session(h.site + "/login/step2?page=live-step2-nouser")
        ref_p1 = h.ref_for(s7g2, "Password")
        r_s2a, o_s2a, e_s2a, rc_s2a = h.finish(h.cli(
            s7g2, "credential", "--session", s7g2,
            "--field", ref_p1 + ":Password:password",
            "--name", "step2-ignored", "--no-wait",
        ))
        cli_outputs.extend([o_s2a, e_s2a])
        assert rc_s2a == 0 and r_s2a["status"] == "handoff_ready" and r_s2a["vault"] is False, (rc_s2a, r_s2a)
        phone_s2a = Phone(h, r_s2a["url"])
        st_s2a, resp_s2a = phone_s2a.post("submit", {"values": {"f0": step2_pw1}})
        assert st_s2a == 200 and resp_s2a["status"] == "filled", (st_s2a, resp_s2a)
        r_s2a_aw, o_s2a_aw, e_s2a_aw, rc_s2a_aw = h.finish(h.cli(
            s7g2, "await", r_s2a["id"], "--session", s7g2, "--submit", "--snapshot-i",
        ))
        cli_outputs.extend([o_s2a_aw, e_s2a_aw])
        assert rc_s2a_aw == 0 and r_s2a_aw["status"] == "filled" and r_s2a_aw.get("submitted") is True, (rc_s2a_aw, r_s2a_aw)
        assert "Signed in" in (r_s2a_aw.get("headings") or []), r_s2a_aw
        assert h.wait_fields("live-step2-nouser", {"pass": step2_pw1}).get("pass") == step2_pw1

        # 7g-3: Password-only step 2 WITH --username + --name offers vault save (vault: true) and fills via --no-wait + await
        s7g3 = h.new_session(h.site + "/login/step2?page=live-step2-vault")
        r_s2b, o_s2b, e_s2b, rc_s2b = h.finish(h.cli(
            s7g3, "login", "--session", s7g3, "--force-handoff",
            "--username", step2_user, "--name", "twostep-vault", "--no-wait",
        ))
        cli_outputs.extend([o_s2b, e_s2b])
        assert rc_s2b == 0 and r_s2b["status"] == "handoff_ready" and r_s2b["vault"] is True, (rc_s2b, r_s2b)
        phone_s2b = Phone(h, r_s2b["url"])
        st_i2b, info_s2b = phone_s2b.post("info")
        assert st_i2b == 200 and info_s2b["vault"] is True and info_s2b["vaultName"] == "twostep-vault", (st_i2b, info_s2b)
        st_s2b, resp_s2b = phone_s2b.post("submit", {"values": {"f0": step2_pw2}, "save": False})
        assert st_s2b == 200 and resp_s2b["status"] == "filled", (st_s2b, resp_s2b)
        r_s2b_aw, o_s2b_aw, e_s2b_aw, rc_s2b_aw = h.finish(h.cli(s7g3, "await", r_s2b["id"], "--session", s7g3))
        cli_outputs.extend([o_s2b_aw, e_s2b_aw])
        assert rc_s2b_aw == 0 and r_s2b_aw["status"] == "filled", (rc_s2b_aw, r_s2b_aw)
        assert h.wait_fields("live-step2-vault", {"pass": step2_pw2}).get("pass") == step2_pw2
        passed.append("handoff:no-wait+await+redirect+two-step-vault")

        # 7h. Non-blocking verify --no-wait + await + automatic relay stream disable
        s7h = h.new_session(h.site + "/verify/box?page=live-verify-nw", viewport=(430, 840))
        h.ab(s7h, "stream", "disable")
        assert h.ab(s7h, "stream", "status").get("enabled") is False
        r_vnw, o_vnw, e_vnw, rc_vnw = h.finish(h.cli(s7h, "verify", "--session", s7h, "--no-wait"))
        cli_outputs.extend([o_vnw, e_vnw])
        assert rc_vnw == 0 and r_vnw["status"] == "handoff_ready" and r_vnw.get("id") and r_vnw.get("url"), (rc_vnw, r_vnw)
        st_stream_on = h.ab(s7h, "stream", "status")
        assert st_stream_on.get("enabled") is True, st_stream_on
        phone_vnw = Phone(h, r_vnw["url"]).open_view()
        try:
            phone_vnw.fresh_frame()
            hit_vnw = phone_vnw.find_color((0x22, 0xBB, 0x66))
            assert hit_vnw is not None, "box not visible in --no-wait verify stream"
            phone_vnw.tap(hit_vnw[0], hit_vnw[1])
            assert h.wait_event("live-verify-nw", "success") is not None
            st_done, resp_done = phone_vnw.post("done")
            assert st_done == 200 and resp_done["status"] == "done", (st_done, resp_done)
        finally:
            phone_vnw.close_view()
        r_vnw_aw, o_vnw_aw, e_vnw_aw, rc_vnw_aw = h.finish(h.cli(
            s7h, "await", r_vnw["id"], "--session", s7h, "--snapshot-i",
        ))
        cli_outputs.extend([o_vnw_aw, e_vnw_aw])
        assert rc_vnw_aw == 0 and r_vnw_aw["status"] == "done" and "Verified" in (r_vnw_aw.get("snapshot") or ""), (rc_vnw_aw, r_vnw_aw)
        st_stream_off = h.ab(s7h, "stream", "status")
        assert st_stream_off.get("enabled") is False, st_stream_off
        passed.append("verify:no-wait+await+auto-stream-disable")

        # 7i. `state`: chips, field values (password redacted), files, dialogs; `--brief`; default settle on `open`
        s7i = "abh-state-" + secrets.token_hex(3)
        h.sessions.append(s7i)
        r_o, o_o, e_o, rc_o = h.finish(h.cli(s7i, "--brief", "open", "--session", s7i, h.site + "/verify/compose?page=live-compose"))
        cli_outputs.extend([o_o, e_o])
        assert rc_o == 0 and r_o["status"] == "open" and "headings" not in r_o and not r_o.get("timed_out"), (rc_o, r_o)
        att = Path(h.root) / "attach-me.txt"
        att.write_text("attachment body")
        h.ab(s7i, "upload", "#att", str(att))
        r_st, o_st, e_st, rc_st = h.finish(h.cli(s7i, "state", "--session", s7i))
        cli_outputs.extend([o_st, e_st])
        assert rc_st == 0 and r_st["status"] == "state", (rc_st, r_st)
        byl = {f["label"]: f for f in r_st["fields"]}
        assert byl["Subject"]["value"] == "Quarterly update", r_st["fields"]
        assert byl["Message Body"]["value"] == "Hello team", r_st["fields"]
        assert byl["Pin"]["value"].startswith("<redacted") and "hunter2" not in o_st, byl["Pin"]
        assert any(f.get("checked") is True for f in r_st["fields"]), r_st["fields"]
        assert any("attach-me.txt" in x for f in r_st["files"] for x in f["files"]), r_st["files"]
        assert any("Recipient: casey@example.test" in s for s in r_st["selected"]), r_st["selected"]
        dlg = r_st["dialogs"][0]
        assert "Casey Doe" in dlg["text"] and any("Recipient: casey@example.test" in x for x in dlg.get("labelled", [])), dlg
        assert {"label": "Discard", "disabled": True} in r_st["buttons"], r_st["buttons"]
        r_sc, o_sc, e_sc, rc_sc = h.finish(h.cli(s7i, "state", "--session", s7i, "--scope", "#to"))
        assert rc_sc == 0 and "Casey Doe" in r_sc["dialogs"][0]["text"], r_sc
        r_bad, _, _, rc_bad2 = h.finish(h.cli(s7i, "state", "--session", s7i, "--scope", "#nope"))
        assert rc_bad2 != 0 and r_bad["error"] == "scope_not_found", r_bad
        passed.append("state:fields+chips+files+dialogs+redaction+brief")

        # 7j. `download` creates the folder, verifies the file, rejects directories; `recover` reports healthy
        s7j = h.new_session(h.site + "/verify/download?page=live-download")
        dl_dir = Path(h.root) / "new" / "nested" / "dir"
        dl_path = dl_dir / "report.txt"
        r_dl, o_dl, e_dl, rc_dl = h.finish(h.cli(s7j, "download", "--session", s7j, "#dl", str(dl_path)))
        cli_outputs.extend([o_dl, e_dl])
        assert rc_dl == 0 and r_dl["status"] == "downloaded" and dl_path.read_text() == "report contents\n", (rc_dl, r_dl, o_dl, e_dl)
        r_dd, _, _, rc_dd = h.finish(h.cli(s7j, "download", "--session", s7j, "#dl", str(dl_dir) + "/"))
        assert rc_dd != 0 and r_dd["error"] == "download_path_is_directory", r_dd
        r_rc, _, _, rc_rc = h.finish(h.cli(s7j, "recover", "--session", s7j))
        assert rc_rc == 0 and r_rc["status"] == "healthy", (rc_rc, r_rc)
        passed.append("download:mkdir+verify+recover:healthy")

        # 8. Persistent agent profile: state survives across sessions, lock refuses concurrent session, --ephemeral clones agent profile
        p_dir = h.root / "persistent-agent"
        p_cfg = h.root / "persistent-cfg.json"
        p_cfg_obj = {"headed": False, "profile": str(p_dir)}
        if CHROME:
            p_cfg_obj["executablePath"] = CHROME
        p_cfg.write_text(json.dumps(p_cfg_obj))
        p_ab_args = ["--config", str(p_cfg), "--no-auto-connect"]

        def run_cli_p(*cli_args):
            argv = [sys.executable, str(HANDOFF / "handoff-cli.py"), "--ab-args", shlex.join(p_ab_args), *cli_args]
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=h.env)
            lines = [l for l in proc.stdout.splitlines() if l.strip()]
            return json.loads(lines[-1]), proc.returncode

        def run_ab_p(sess, *cmd, extra_args=()):
            argv = [h.ab_bin, *p_ab_args, *extra_args, "--session", sess, "--json", *cmd]
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=h.env)
            return json.loads(proc.stdout or "{}")

        s8a = "abh-pers-a-" + secrets.token_hex(3)
        s8b = "abh-pers-b-" + secrets.token_hex(3)
        s8c = "abh-pers-c-" + secrets.token_hex(3)
        h.sessions.extend([s8a, s8b, s8c])
        eph_dir = None
        try:
            r8a, rc8a = run_cli_p("open", "--session", s8a, h.site + "/login/plain?page=live-p1")
            assert rc8a == 0 and r8a["status"] == "open", (rc8a, r8a)
            ev1 = run_ab_p(s8a, "eval", "localStorage.setItem('persist_k', 'v42'); document.cookie='p_tok=ok99; path=/; max-age=3600'; 'set'")
            assert ev1.get("success") and (ev1.get("data") or {}).get("result") == "set", ev1

            # Concurrent session on same persistent profile must be refused cleanly while s8a stays healthy
            r_busy, rc_busy = run_cli_p("open", "--session", s8b, h.site + "/login/plain?page=live-p-busy")
            assert rc_busy != 0 and r_busy.get("error") == "persistent_profile_in_use", (rc_busy, r_busy)
            still_ok = run_ab_p(s8a, "eval", "localStorage.getItem('persist_k')")
            assert still_ok.get("success") and (still_ok.get("data") or {}).get("result") == "v42", still_ok

            # Close s8a, reopen with fresh session s8b, verify storage + cookie persisted
            run_ab_p(s8a, "close")
            r8b, rc8b = run_cli_p("open", "--session", s8b, h.site + "/login/plain?page=live-p2")
            assert rc8b == 0 and r8b["status"] == "open", (rc8b, r8b)
            ev2 = run_ab_p(s8b, "eval", "JSON.stringify({ls: localStorage.getItem('persist_k'), ck: document.cookie})")
            got2 = json.loads((ev2.get("data") or {}).get("result") or "{}")
            assert got2.get("ls") == "v42" and "p_tok=ok99" in (got2.get("ck") or ""), got2

            # While s8b holds the lock, --ephemeral clones the persistent agent profile without conflict
            r8c, rc8c = run_cli_p("open", "--session", s8c, h.site + "/login/plain?page=live-eph", "--ephemeral")
            assert rc8c == 0 and r8c["status"] == "open" and r8c.get("ephemeral") is True and r8c.get("profile"), (rc8c, r8c)
            eph_dir = Path(r8c["profile"])
            ev3 = run_ab_p(s8c, "eval", "localStorage.getItem('persist_k')", extra_args=("--profile", str(eph_dir)))
            assert (ev3.get("data") or {}).get("result") == "v42", ev3
        finally:
            for sess in (s8c, s8b, s8a):
                run_ab_p(sess, "close")
            if eph_dir and eph_dir.exists():
                shutil.rmtree(eph_dir, ignore_errors=True)
        passed.append("profile:persistent+lock-guard+ephemeral")

        # Secret hygiene check
        secrets_list = [secret_pw, secret_user, iframe_pw, otp_code, clerk_code, spa_pw, spa_user, lwc_pw, lwc_user, v_pw, v_user, step2_pw1, step2_pw2]
        for text in cli_outputs:
            for s in secrets_list:
                assert s not in text, "secret leaked in CLI output"
        hits = h.scan_for(secrets_list)
        assert not hits, "secret leaked on disk: " + str(hits)
        passed.append("hygiene:no_secret_leak")

        print(json.dumps({"ok": True, "passed": passed}, indent=2))
    finally:
        h.stop()
        h.cleanup()


if __name__ == "__main__":
    main()
