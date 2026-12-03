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

        # 6. Protected in-daemon email-OTP extraction + open --new-tab --wait + status --session
        s6 = "abh-otp-" + secrets.token_hex(3)
        h.sessions.append(s6)
        otp_code = str(secrets.randbelow(900000) + 100000)
        req = urllib.request.Request(
            h.site + "/mail/set",
            data=json.dumps({"sender": "Acme", "code": otp_code}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            assert r.status == 200
        p_open0 = h.cli(s6, "open", "--session", s6, h.site + "/mail?page=live-mail", "--wait")
        r_open0, out0, err0, rc0 = h.finish(p_open0)
        cli_outputs.extend([out0, err0])
        assert rc0 == 0 and r_open0["status"] == "open" and r_open0["viewport"] == [430, 840], (rc0, r_open0)

        p_open1 = h.cli(s6, "open", "--session", s6, h.site + "/login/otp?page=live-otp", "--new-tab", "--wait")
        r_open1, out1, err1, rc1 = h.finish(p_open1)
        cli_outputs.extend([out1, err1])
        assert rc1 == 0 and r_open1["status"] == "open", (rc1, r_open1)

        p_stat = h.cli(s6, "status", "--session", s6)
        out_st, err_st = p_stat.communicate(timeout=30)
        cli_outputs.extend([out_st, err_st])
        st_json = json.loads(out_st)
        assert len(st_json.get("tabs") or []) == 2, st_json

        p_otp = h.cli(s6, "otp", "--session", s6, "--sender", "acme", "--wait", "5", "--submit", "--no-fallback-handoff")
        r_otp, out_otp, err_otp, rc_otp = h.finish(p_otp)
        cli_outputs.extend([out_otp, err_otp])
        assert rc_otp == 0 and r_otp["status"] == "filled" and r_otp.get("source") == "mail_tab", (rc_otp, r_otp)
        assert r_otp.get("submitted") is True and r_otp.get("headings") == ["Signed in"], r_otp
        assert r_otp.get("hasOtpInput") is False, r_otp
        got_otp = h.wait_fields("live-otp", {"otp": otp_code})
        assert got_otp.get("otp") == otp_code, got_otp
        ev_otp = h.wait_event("live-otp", "success")
        assert ev_otp is not None and ev_otp["data"].get("value") == otp_code, ev_otp
        passed.append("otp:mail-tab-protected+new-tab+status")

        # 6b. Clerk opacity:0 input-otp widget + auto-submit
        s6b = "abh-clerk-" + secrets.token_hex(3)
        h.sessions.append(s6b)
        clerk_code = str(secrets.randbelow(900000) + 100000)
        req_c = urllib.request.Request(
            h.site + "/mail/set",
            data=json.dumps({"sender": "ClerkApp", "code": clerk_code}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_c, timeout=10) as r:
            assert r.status == 200
        r_c0, o_c0, e_c0, rc_c0 = h.finish(h.cli(s6b, "open", "--session", s6b, h.site + "/mail?page=live-cmail", "--wait"))
        assert rc_c0 == 0, (rc_c0, r_c0)
        r_c1, o_c1, e_c1, rc_c1 = h.finish(h.cli(s6b, "open", "--session", s6b, h.site + "/login/otp-clerk?page=live-clerk", "--new-tab", "--wait"))
        assert rc_c1 == 0, (rc_c1, r_c1)
        r_co, o_co, e_co, rc_co = h.finish(h.cli(s6b, "otp", "--session", s6b, "--sender", "ClerkApp", "--wait", "5", "--submit", "--no-fallback-handoff"))
        cli_outputs.extend([o_c0, e_c0, o_c1, e_c1, o_co, e_co])
        assert rc_co == 0 and r_co["status"] == "filled" and r_co.get("source") == "mail_tab", (rc_co, r_co)
        assert r_co.get("submitted") is True and "Your new key" in (r_co.get("headings") or []), r_co
        ev_c = h.wait_event("live-clerk", "success")
        assert ev_c is not None and ev_c["data"].get("value") == clerk_code, ev_c
        passed.append("otp:clerk-input-otp+auto-submit")

        # 6c. 8-digit bank identification code + --from-tab t<N> + --snapshot-i
        s6c = "abh-bank-" + secrets.token_hex(3)
        h.sessions.append(s6c)
        bank_code = str(secrets.randbelow(90000000) + 10000000)
        req_b = urllib.request.Request(
            h.site + "/mail/set",
            data=json.dumps({"sender": "AcmeBank", "code": bank_code, "kind": "bank"}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_b, timeout=10) as r:
            assert r.status == 200
        r_b0, o_b0, e_b0, rc_b0 = h.finish(h.cli(s6c, "open", "--session", s6c, h.site + "/mail?page=live-bmail", "--wait"))
        assert rc_b0 == 0 and r_b0.get("tabId"), (rc_b0, r_b0)
        mail_tab_id = r_b0["tabId"]
        r_b1, o_b1, e_b1, rc_b1 = h.finish(h.cli(s6c, "open", "--session", s6c, h.site + "/login/otp?page=live-botp", "--new-tab", "--wait"))
        assert rc_b1 == 0, (rc_b1, r_b1)
        r_bo, o_bo, e_bo, rc_bo = h.finish(h.cli(
            s6c, "otp", "--session", s6c, "--sender", "AcmeBank",
            "--from-tab", mail_tab_id, "--wait", "5", "--submit", "--snapshot-i", "--no-fallback-handoff",
        ))
        cli_outputs.extend([o_b0, e_b0, o_b1, e_b1, o_bo, e_bo])
        assert rc_bo == 0 and r_bo["status"] == "filled" and r_bo.get("source") == "mail_tab", (rc_bo, r_bo)
        assert r_bo.get("submitted") is True and "Signed in" in (r_bo.get("headings") or []), r_bo
        assert isinstance(r_bo.get("snapshot"), str), r_bo
        ev_b = h.wait_event("live-botp", "success")
        assert ev_b is not None and ev_b["data"].get("value") == bank_code, ev_b
        passed.append("otp:8digit-bank+from-tab-id+snapshot")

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
        secrets_list = [secret_pw, secret_user, iframe_pw, otp_code, clerk_code, bank_code, spa_pw, spa_user, lwc_pw, lwc_user, v_pw, v_user]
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
