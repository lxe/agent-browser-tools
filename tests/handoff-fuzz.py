#!/usr/bin/env python3
"""Fuzz and edge-case test runner for the tailnet human-handoff relay.

Runs isolated agent-browser sessions against local fixture pages covering
credential entry edge cases, human-verification proxy widgets, and security
boundaries. Prints a structured pass/fail summary.
"""
import argparse
import json
import random
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "handoff" / "fixtures"))
from harness import Harness, LOGIN, Phone, free_port  # noqa: E402


ALPHABET = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~ "
    "éñüΩЖ中🔐🚀"
)


def random_secret(rng, min_len=8, max_len=64):
    length = rng.randint(min_len, max_len)
    # Include a unique marker so leak scanning has zero false positives.
    body = "".join(rng.choice(ALPHABET) for _ in range(length))
    return "FZ" + secrets.token_hex(3) + body + "Z"


def run_cred(h, session, fields, values, expect_status="filled", pre_submit=None):
    cmd = ["credential", "--session", session]
    for target, label, kind in fields:
        spec = f"{target}:{label}" + (f":{kind}" if kind else "")
        cmd += ["--field", spec]
    proc = h.cli(session, *cmd)
    link = h.link(proc)
    phone = Phone(h, link)
    if pre_submit:
        pre_submit(phone)
    payload = {"values": {f"f{i}": v for i, v in enumerate(values)}}
    st, resp = phone.post("submit", payload)
    res, out, err, rc = h.finish(proc)
    return st, resp, res, out, err, rc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261201)
    parser.add_argument("--iterations", type=int, default=3)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    h = Harness(relay_port=free_port(), label="fuzz")
    results = []
    all_secrets = []
    all_outputs = []

    def check(name, fn):
        t0 = time.monotonic()
        try:
            detail = fn()
            results.append({"name": name, "ok": True, "ms": round((time.monotonic() - t0) * 1000), "detail": detail})
            print(f"PASS  {name}", flush=True)
        except Exception as exc:
            results.append({"name": name, "ok": False, "ms": round((time.monotonic() - t0) * 1000), "error": str(exc)})
            print(f"FAIL  {name}: {exc}", flush=True)

    try:
        h.start()

        # ---------------- Credential cases ----------------

        def test_plain_fixed_and_fuzz():
            s = h.new_session(h.site + "/login/plain?page=fz-plain")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            cases = [
                ("  lead-trail@test.example  ", "P@ss\"'\\`$<>&; café 🚀🔐 漢字  "),
                ("long-" + secrets.token_hex(3) + "@x.test", "A" * 4080 + secrets.token_hex(8)),
            ]
            for _ in range(args.iterations):
                cases.append((random_secret(rng, 6, 32), random_secret(rng, 10, 96)))
            for u, p in cases:
                all_secrets.extend([u, p])
                st, resp, res, out, err, rc = run_cred(
                    h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p]
                )
                all_outputs.extend([out, err])
                assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
                got = h.wait_fields("fz-plain", {"user": u, "pass": p})
                assert got.get("user") == u and got.get("pass") == p, (len(u), len(p), got.get("user") == u, got.get("pass") == p)
            return f"{len(cases)} cases"
        check("cred:plain+unicode+4kb+fuzz", test_plain_fixed_and_fuzz)

        def test_react():
            s = h.new_session(h.site + "/login/react?page=fz-react")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = random_secret(rng, 8, 24), random_secret(rng, 12, 40)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-react", {"user": u, "pass": p})
            assert got.get("user") == u and got.get("pass") == p, got
            return "controlled state updated"
        check("cred:react-controlled", test_react)

        def test_shadow():
            s = h.new_session(h.site + "/login/shadow?page=fz-shadow")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = random_secret(rng, 8, 24), random_secret(rng, 12, 32)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-shadow", {"user": u, "pass": p})
            assert got.get("user") == u and got.get("pass") == p, got
            return "open shadow DOM filled"
        check("cred:shadow-dom", test_shadow)

        def test_iframe_same():
            s = h.new_session(h.site + "/login/iframe-same?page=fz-if-same")
            h.ab(s, "frame", "#frame")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = random_secret(rng, 8, 20), random_secret(rng, 12, 30)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-if-same", {"user": u, "pass": p})
            assert got.get("user") == u and got.get("pass") == p, got
            return "same-origin iframe filled"
        check("cred:iframe-same-origin", test_iframe_same)

        def test_iframe_cross_refused():
            s = h.new_session(h.site + "/login/iframe-cross?page=fz-if-cross")
            h.ab(s, "frame", "#frame")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = "CROSS-U-" + secrets.token_hex(4), "CROSS-P-" + secrets.token_hex(6)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 409 and rc != 0 and res["status"] == "field_error", (st, rc, res)
            assert "cross_origin_frame" in res.get("detail", ""), res
            got = h.results("fz-if-cross").get("fields", {})
            assert not got, "cross-origin iframe received values: " + str(got)
            return res.get("detail")
        check("cred:iframe-cross-origin-refused", test_iframe_cross_refused)

        def test_multistep():
            s = h.new_session(h.site + "/login/step1?page=fz-step")
            ru = h.ref_for(s, "Email")
            u = random_secret(rng, 8, 20)
            all_secrets.append(u)
            st, _, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email")], [u])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            h.ab(s, "click", "#next")
            h.ab(s, "wait", "#pass")
            rp = h.ref_for(s, "Password")
            p = random_secret(rng, 12, 32)
            all_secrets.append(p)
            st, _, res, out, err, rc = run_cred(h, s, [(rp, "Password", "password")], [p])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-step", {"user": u, "pass": p})
            assert got.get("user") == u and got.get("pass") == p, got
            return "2-step navigation filled"
        check("cred:multi-step", test_multistep)

        def test_rerender_refocus():
            s = h.new_session(h.site + "/login/rerender?page=fz-rerender")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = random_secret(rng, 8, 20), random_secret(rng, 12, 24)
            all_secrets.extend([u, p])
            st, _, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-rerender", {"user": u, "pass": p})
            assert got.get("user") == u and got.get("pass") == p, got
            return "replaced+refocused filled"
        check("cred:rerender-refocus", test_rerender_refocus)

        def test_rerender_blur_aborts():
            s = h.new_session(h.site + "/login/rerender-blur?page=fz-blur")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = "BLUR-U-" + secrets.token_hex(4), "BLUR-P-" + secrets.token_hex(6)
            all_secrets.extend([u, p])
            st, _, res, out, err, rc = run_cred(h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p])
            all_outputs.extend([out, err])
            assert st == 409 and rc != 0 and res["status"] == "field_error", (st, rc, res)
            assert "not_editable" in res.get("detail", ""), res
            return res.get("detail")
        check("cred:rerender-blur-aborts", test_rerender_blur_aborts)

        def test_limits_and_keyfilter():
            s = h.new_session(h.site + "/login/limits?page=fz-limits")
            r1 = h.ref_for(s, "Short code")
            r2 = h.ref_for(s, "Member number")
            r3 = h.ref_for(s, "One-time code")
            st, _, res, out, err, rc = run_cred(
                h, s,
                [(r1, "Short", "text"), (r2, "Member", "text"), (r3, "OTP", "otp")],
                ["1234567890", "MEM-998877", "482910"],
            )
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got = h.wait_fields("fz-limits", {"short": "12345678", "nocomplete": "MEM-998877", "otp": "482910"})
            assert got.get("short") == "12345678" and got.get("nocomplete") == "MEM-998877" and got.get("otp") == "482910", got

            sk = h.new_session(h.site + "/login/keyfilter?page=fz-keyfilter")
            rk = h.ref_for(sk, "PIN", role="textbox")
            st, _, res, out, err, rc = run_cred(h, sk, [(rk, "PIN", "otp")], ["739104"])
            all_outputs.extend([out, err])
            assert st == 200 and rc == 0 and res["status"] == "filled", (st, rc, res)
            got2 = h.wait_fields("fz-keyfilter", {"pin": "739104"})
            assert got2.get("pin") == "739104", got2
            return "maxlength/autocomplete/keyfilter ok"
        check("cred:limits+keyfilter", test_limits_and_keyfilter)

        def test_value_validation_rejections():
            s = h.new_session(h.site + "/login/plain?page=fz-badval")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            proc = h.cli(s, "credential", "--session", s, "--field", ru + ":Email", "--field", rp + ":Password")
            link = h.link(proc)
            phone = Phone(h, link)
            for bad, code in [
                ("line1\nline2", "value_has_control_characters"),
                ("cr\rhere", "value_has_control_characters"),
                ("nul\x00byte", "value_has_control_characters"),
                ("sep\u2028here", "value_has_control_characters"),
                ("x" * 4097, "value_too_long"),
            ]:
                st, resp = phone.post("submit", {"values": {"f0": "ok@test", "f1": bad}})
                assert st == 400 and resp.get("error") == code, (bad[:12], st, resp)
            st, resp = phone.post("cancel")
            assert st == 200 and resp["status"] == "cancelled"
            res, out, err, rc = h.finish(proc)
            all_outputs.extend([out, err])
            assert rc == 2 and res["status"] == "cancelled"
            return "5 invalid-value shapes rejected"
        check("cred:invalid-values-rejected", test_value_validation_rejections)

        def test_origin_changed_while_pending():
            s = h.new_session(h.site + "/login/plain?page=fz-orig")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = "ORIG-U-" + secrets.token_hex(4), "ORIG-P-" + secrets.token_hex(6)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(
                h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p],
                pre_submit=lambda _: h.ab(s, "open", h.other + "/login/catch?page=fz-orig-catch"),
            )
            all_outputs.extend([out, err])
            assert st == 409 and rc != 0 and res["status"] == "origin_changed", (st, rc, res)
            assert not h.results("fz-orig-catch").get("fields"), "trap on other origin received value!"
            return "origin_changed aborted cleanly"
        check("cred:origin-change-pending", test_origin_changed_while_pending)

        def test_redirect_on_focus():
            s = h.new_session(h.site + "/login/redirect-on-focus?page=fz-redir")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            u, p = "REDIR-U-" + secrets.token_hex(4), "REDIR-P-" + secrets.token_hex(6)
            all_secrets.extend([u, p])
            st, resp, res, out, err, rc = run_cred(
                h, s, [(ru, "Email", "email"), (rp, "Password", "password")], [u, p]
            )
            all_outputs.extend([out, err])
            assert st == 409 and rc != 0 and res["status"] in ("navigated", "origin_changed"), (st, rc, res)
            time.sleep(0.4)
            assert not h.results("fz-redir-catch").get("fields"), "redirect trap received secret!"
            return res["status"]
        check("cred:redirect-on-focus-aborted", test_redirect_on_focus)

        # ---------------- Human-verification proxy cases ----------------

        def test_verify_box_and_accuracy():
            s = h.new_session(h.site + "/verify/box?page=fz-vbox", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#box", "--pad", "32")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit = phone.find_color((0x22, 0xBB, 0x66))
                assert hit is not None, "box not visible"
                sent_x, sent_y = phone.tap(hit[0], hit[1])
                ev = h.wait_event("fz-vbox", "success")
                assert ev is not None, h.results("fz-vbox")
                err_x = abs(ev["data"]["x"] - sent_x)
                err_y = abs(ev["data"]["y"] - sent_y)
                assert err_x <= 4 and err_y <= 4, (sent_x, sent_y, ev["data"])
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            all_outputs.extend([out, err])
            assert rc == 0 and res["status"] == "done"
            return f"coord delta=({err_x},{err_y})px"
        check("verify:box+accuracy", test_verify_box_and_accuracy)

        def test_verify_hold():
            s = h.new_session(h.site + "/verify/hold?page=fz-vhold&ms=750", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#hold", "--pad", "32")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit = phone.find_color((0x33, 0x66, 0xCC))
                assert hit is not None
                phone.tap(hit[0], hit[1], hold=0.9)
                ev = h.wait_event("fz-vhold", "success")
                assert ev is not None, h.results("fz-vhold")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return f"held={round(ev['data']['held'])}ms"
        check("verify:press-and-hold", test_verify_hold)

        def test_verify_slider():
            s = h.new_session(h.site + "/verify/slider?page=fz-vslider", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#track", "--pad", "32")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                handle = phone.find_color((0xCC, 0x66, 0x33))
                track = phone.find_color((0xCC, 0xCC, 0xDD))
                assert handle is not None and track is not None, (handle, track)
                end_x = track[2][2] - 0.02
                phone.drag((handle[0], handle[1]), (end_x, handle[1]), steps=16, pause=0.02)
                ev = h.wait_event("fz-vslider", "success")
                assert ev is not None, h.results("fz-vslider")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return f"left={ev['data']['left']}px"
        check("verify:slider-drag", test_verify_slider)

        def test_verify_word():
            word = "lantern"
            s = h.new_session(h.site + f"/verify/word?page=fz-vword&w={word}", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#widget", "--pad", "24")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                # Tap the input box in the lower portion of the widget
                phone.tap(0.45, 0.72)
                time.sleep(0.2)
                phone.type(word)
                time.sleep(0.15)
                phone.key("Enter")
                ev = h.wait_event("fz-vword", "success")
                assert ev is not None, h.results("fz-vword")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return f"typed={word}"
        check("verify:type-word", test_verify_word)

        def test_verify_iframe():
            s = h.new_session(h.site + "/verify/iframe?page=fz-viframe", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#frame", "--pad", "16")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit = phone.find_color((0x22, 0xBB, 0x66))
                assert hit is not None, "box inside iframe not visible"
                phone.tap(hit[0], hit[1])
                ev = h.wait_event("fz-viframe", "success")
                assert ev is not None, h.results("fz-viframe")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return "iframe widget clicked"
        check("verify:iframe-widget", test_verify_iframe)

        def test_verify_edge_scroll():
            s = h.new_session(h.site + "/verify/edge?page=fz-vedge", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#box", "--pad", "24")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit = phone.find_color((0x22, 0xBB, 0x66))
                if hit is None:
                    # Expand if the box sits right on the edge after scroll
                    phone.expanded = True
                    hit = phone.find_color((0x22, 0xBB, 0x66))
                assert hit is not None, "edge box not visible even after scroll"
                phone.tap(hit[0], hit[1])
                ev = h.wait_event("fz-vedge", "success")
                assert ev is not None, h.results("fz-vedge")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return "scrolled edge widget clicked"
        check("verify:edge-scroll", test_verify_edge_scroll)

        def test_verify_zoom_and_dpr():
            s = h.new_session(h.site + "/verify/zoom?page=fz-vzoom&zoom=1.25")
            h.ab(s, "set", "viewport", "1200", "800", "2")
            proc = h.cli(s, "verify", "--session", s, "--selector", "#box", "--pad", "40")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit = phone.find_color((0x22, 0xBB, 0x66))
                if hit is None:
                    phone.expanded = True
                    hit = phone.find_color((0x22, 0xBB, 0x66))
                assert hit is not None, "zoomed/hidpi box not visible"
                phone.tap(hit[0], hit[1])
                ev = h.wait_event("fz-vzoom", "success")
                assert ev is not None, h.results("fz-vzoom")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return "zoom=1.25 dpr=2 ok"
        check("verify:zoom+dpr", test_verify_zoom_and_dpr)

        def test_verify_moving():
            s = h.new_session(h.site + "/verify/moving?page=fz-vmoving", viewport=(1280, 720))
            proc = h.cli(s, "verify", "--session", s, "--selector", "#box", "--pad", "32")
            link = h.link(proc)
            phone = Phone(h, link).open_view()
            try:
                phone.fresh_frame()
                hit1 = phone.find_color((0x22, 0xBB, 0x66))
                assert hit1 is not None
                phone.tap(hit1[0], hit1[1])
                assert h.wait_event("fz-vmoving", "moved") is not None
                # Expand to full viewport to catch the relocated widget
                phone.expanded = True
                phone.fresh_frame(settle=0.3)
                hit2 = phone.find_color((0x22, 0xBB, 0x66))
                assert hit2 is not None, "moved box not visible in expanded view"
                phone.tap(hit2[0], hit2[1])
                ev = h.wait_event("fz-vmoving", "success")
                assert ev is not None, h.results("fz-vmoving")
                phone.post("done")
            finally:
                phone.close_view()
            res, out, err, rc = h.finish(proc)
            assert rc == 0 and res["status"] == "done"
            return "caught moved widget via expand"
        check("verify:moving+expand", test_verify_moving)

        # ---------------- Security fuzz ----------------

        def test_security_boundaries():
            s = h.new_session(h.site + "/login/plain?page=fz-sec")
            ru, rp = h.ref_for(s, "Email"), h.ref_for(s, "Password")
            proc = h.cli(s, "credential", "--session", s, "--field", ru + ":Email", "--field", rp + ":Password")
            link = h.link(proc)
            phone = Phone(h, link)

            # Concurrent request on same session must fail with session_busy
            proc2 = h.cli(s, "credential", "--session", s, "--field", ru + ":Email")
            out2, err2 = proc2.communicate(timeout=30)
            assert proc2.returncode != 0 and "session_busy" in out2, (proc2.returncode, out2, err2)

            # Missing / wrong Tailscale-User-Login
            st, resp = phone.post("info", **{"Tailscale-User-Login": "intruder@evil.test"})
            assert st == 403 and resp.get("error") == "not_authorized", (st, resp)
            req = urllib.request.Request(h.base + "/h/" + phone.rid)
            try:
                urllib.request.urlopen(req, timeout=5)
                raise AssertionError("missing header accepted")
            except urllib.error.HTTPError as e:
                assert e.code == 403

            # Forged token
            st, resp = phone.post("info", token="forged-" + secrets.token_urlsafe(24))
            assert st == 403 and resp.get("error") == "invalid_link", (st, resp)

            # Path traversal / control routes on public app
            for path in ("/h/../../etc/passwd", "/requests", "/health", "/api/h/../../../requests"):
                req = urllib.request.Request(h.base + path, headers={"Tailscale-User-Login": LOGIN})
                try:
                    urllib.request.urlopen(req, timeout=5)
                    raise AssertionError("unexpected 200 on " + path)
                except urllib.error.HTTPError as e:
                    assert e.code in (400, 403, 404, 405), (path, e.code)

            # Oversized body (>64 KiB)
            big = json.dumps({"values": {"f0": "a", "f1": "b" * 70000}}).encode()
            req = urllib.request.Request(
                h.base + "/api/h/" + phone.rid + "/submit", data=big, method="POST",
                headers=phone.headers(),
            )
            try:
                urllib.request.urlopen(req, timeout=5)
                raise AssertionError("oversized accepted")
            except urllib.error.HTTPError as e:
                assert e.code == 413, e.code

            # Cancel and confirm replay is rejected
            st, resp = phone.post("cancel")
            assert st == 200 and resp["status"] == "cancelled"
            st, _ = phone.post("submit", {"values": {"f0": "a", "f1": "b"}})
            assert st == 410, st
            h.finish(proc)
            return "concurrency+auth+traversal+size+replay ok"
        check("security:boundaries", test_security_boundaries)

        def test_secret_hygiene():
            for out in all_outputs:
                for sec in all_secrets:
                    assert sec not in out, "secret appeared in CLI stdout/stderr"
            hits = h.scan_for(all_secrets)
            assert not hits, "secret appeared in relay/temp files: " + str(hits)
            return f"0 leaks across {len(all_secrets)} secrets"
        check("security:no-secret-leak", test_secret_hygiene)

    finally:
        h.stop()
        h.cleanup()

    passed = sum(1 for r in results if r["ok"])
    failed = sum(1 for r in results if not r["ok"])
    summary = {"seed": args.seed, "iterations": args.iterations, "passed": passed, "failed": failed, "results": results}
    print("\n" + json.dumps(summary, indent=2))
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
