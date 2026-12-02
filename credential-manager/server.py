#!/usr/bin/env python3
"""Loopback-only credential entry into the Agent Browser auth vault."""

import argparse
import base64
import fcntl
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def validate(payload):
    if not isinstance(payload, dict):
        raise ValueError("Enter the required fields.")
    limits = {"name": 64, "url": 2048, "username": 512, "password": 4096}
    for field, limit in limits.items():
        value = payload.get(field)
        if not isinstance(value, str) or not value or len(value) > limit:
            raise ValueError("Enter a valid " + field + ".")
        if any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("Fields cannot contain line breaks or null characters.")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", payload["name"]):
        raise ValueError("Use letters, numbers, underscores or hyphens for the entry name.")
    parsed = urlsplit(payload["url"])
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Enter the website's HTTPS login URL without embedded credentials.")
    if parsed.fragment:
        raise ValueError("Use the login URL without a fragment after #.")
    _ = parsed.port
    return {
        "name": payload["name"],
        "url": urlunsplit(parsed),
        "username": payload["username"],
        "password": payload["password"],
    }


class Vault:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root.chmod(0o700)
        self.auth = self.root / "auth"
        self.auth.mkdir(mode=0o700, exist_ok=True)
        self.auth.chmod(0o700)
        self.lock = threading.Lock()

    def save(self, payload):
        profile = validate(payload)
        destination = self.auth / (profile["name"] + ".json")
        with self.lock, open(self.root / ".credential-entry.lock", "a") as lock:
            os.chmod(lock.name, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            if destination.exists() and payload.get("replace") is not True:
                raise ValueError("This entry already exists. Select Replace saved entry to update it.")
            key_path = self.root / ".encryption-key"
            if not key_path.exists():
                fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    stream.write(secrets.token_hex(32) + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
            key_stat = key_path.lstat()
            if not stat.S_ISREG(key_stat.st_mode) or key_stat.st_uid != os.getuid():
                raise RuntimeError("Invalid vault key file.")
            key_path.chmod(0o600)
            key_text = key_path.read_text().strip()
            if not re.fullmatch(r"[0-9a-fA-F]{64}", key_text):
                raise RuntimeError("Invalid vault key.")
            key = bytes.fromhex(key_text)
            nonce = secrets.token_bytes(12)
            ciphertext = AESGCM(key).encrypt(nonce, json.dumps(profile).encode(), None)
            encoded = lambda value: base64.b64encode(value).decode("ascii")
            envelope = {
                "version": 1,
                "encrypted": True,
                "iv": encoded(nonce),
                "authTag": encoded(ciphertext[-16:]),
                "data": encoded(ciphertext[:-16]),
            }
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(mode="w", dir=self.auth, delete=False) as stream:
                    temp_path = stream.name
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump(envelope, stream)
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp_path, destination)
                directory_fd = os.open(self.auth, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                if temp_path and os.path.exists(temp_path):
                    os.unlink(temp_path)
        return profile["name"]


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Save a sign-in</title><style nonce="NONCE">
:root{font-family:system-ui,sans-serif;color-scheme:dark;background:#111820;color:#eaf0f5}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:28px}main{width:min(100%,570px);background:#19232e;border:1px solid #324354;border-radius:18px;padding:34px}
h1{font-size:29px;margin:0 0 14px;font-weight:650;letter-spacing:-.7px}p{line-height:1.55;color:#b7c5d2;margin:0 0 22px}
label{display:block;font-size:14px;margin:18px 0 7px;font-weight:550}input:not([type=checkbox]){width:100%;padding:12px 13px;border:1px solid #4b6175;border-radius:7px;background:#101923;color:#f2f6fa;font:inherit}
input:focus{outline:2px solid #87b8f1;outline-offset:2px}.hint{font-size:12px;color:#9db0c1;margin:6px 0 0;line-height:1.5}
.check{display:flex;align-items:center;gap:9px;margin:20px 0;font-weight:400}.check input{width:17px;height:17px;margin:0}
button{width:100%;margin:6px 0 0;padding:13px;border:0;border-radius:7px;background:#a1c9f8;color:#0e2135;font:inherit;font-weight:650;cursor:pointer}button:disabled{opacity:.6;cursor:wait}
#status{margin:18px 0 0;min-height:22px;font-size:14px;color:#c7e2cc}footer{margin-top:25px;border-top:1px solid #324354;padding-top:18px;font-size:12px;color:#9db0c1;line-height:1.6}
@media(max-width:550px){body{padding:14px}main{padding:24px}}
</style></head><body><main>
<h1>Save a sign-in</h1>
<p>Enter credentials here to save them in the local Agent Browser vault. The password is encrypted before it is written to disk.</p>
<a id="manage" href="/manage" style="color:#a1c9f8">Manage saved sign-ins and import passwords</a>
<form id="entry" autocomplete="off">
<label for="name">Entry name</label><input id="name" name="name" required pattern="[a-zA-Z0-9_-]{1,64}" placeholder="acme" maxlength="64" spellcheck="false" autocapitalize="none">
<div class="hint">The name the assistant will use to select this sign-in.</div>
<label for="url">Website login URL</label><input id="url" name="url" type="url" required placeholder="https://example.com/login" maxlength="2048" spellcheck="false" autocapitalize="none">
<label for="username">Username or email</label><input id="username" name="username" required maxlength="512" autocomplete="off" spellcheck="false" autocapitalize="none">
<label for="password">Password</label><input id="password" name="password" type="password" required maxlength="4096" autocomplete="off">
<label class="check"><input id="replace" type="checkbox">Replace an existing entry with this name</label>
<button id="save" type="submit">Save securely</button><p id="status" role="status" aria-live="polite"></p>
</form><footer>This page sends credentials only to a service on this computer. It does not sign in to the website or send the password to chat. Stored credentials can be used by agents and programs running under your local account.</footer>
</main><script nonce="NONCE">
let token=location.hash.slice(1);history.replaceState(null,'',location.pathname+location.search);
document.getElementById('manage').href='/manage#'+token;
const params=new URLSearchParams(location.search);for(const key of ['name','url']){const value=params.get(key);if(value)document.getElementById(key).value=value}
if(!token){document.getElementById('status').textContent='Open the private credential-entry link supplied by the assistant.';document.getElementById('save').disabled=true}
document.getElementById('entry').addEventListener('submit',async event=>{
 event.preventDefault();const button=document.getElementById('save');const status=document.getElementById('status');button.disabled=true;status.textContent='Saving…';
 let payload={};for(const key of ['name','url','username','password'])payload[key]=document.getElementById(key).value;
 payload.replace=document.getElementById('replace').checked;
 try{const response=await fetch('/api/save',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify(payload),cache:'no-store',credentials:'omit'});const result=await response.json();if(!response.ok)throw new Error(result.error||'Unable to save.');document.getElementById('password').value='';document.getElementById('replace').checked=false;status.textContent='Saved. You can close this page and tell the assistant the entry name.'}
 catch(error){status.textContent=error.message}finally{payload.password='';payload=null;button.disabled=false}
});
</script></body></html>"""


class CredentialServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, vault, token):
        self.vault = vault
        self.token = token
        super().__init__(address, Handler)
        self.origin = "http://127.0.0.1:" + str(self.server_port)

    def handle_error(self, request, client_address):
        # Never log request bodies, exception details, or authentication material.
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "CredentialEntry"
    sys_version = ""

    def log_message(self, *args):
        pass

    def respond(self, status, body, content_type="application/json", nonce=None):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        policy = "default-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        if nonce:
            policy += "; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'"
        self.send_header("Content-Security-Policy", policy)
        self.end_headers()
        self.wfile.write(data)

    def valid_host(self):
        return self.headers.get("Host") == "127.0.0.1:" + str(self.server.server_port)

    def do_GET(self):
        if not self.valid_host():
            return self.respond(403, {"error": "Invalid host."})
        path = urlsplit(self.path).path
        if path not in ("/", "/manage"):
            return self.respond(404, {"error": "Not found."})
        if path == "/manage":
            nonce = secrets.token_urlsafe(24)
            page = Path(__file__).with_name("manager-page.html").read_text()
            return self.respond(200, page.replace("NONCE", nonce), "text/html", nonce)
        if path != "/":
            return self.respond(404, {"error": "Not found."})
        nonce = secrets.token_urlsafe(24)
        return self.respond(200, PAGE.replace("NONCE", nonce), "text/html", nonce)

    def do_POST(self):
        if not self.valid_host() or self.headers.get("Origin") != self.server.origin:
            return self.respond(403, {"error": "Open the local credential-entry page."})
        authorization = self.headers.get("Authorization", "")
        if not hmac.compare_digest(authorization, "Bearer " + self.server.token):
            return self.respond(403, {"error": "Open a fresh private credential-entry link."})
        if self.path not in ("/api/save", "/api/list", "/api/import", "/api/delete"):
            return self.respond(404, {"error": "Not found."})
        if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json":
            return self.respond(415, {"error": "JSON required."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 6 * 1024 * 1024:
                return self.respond(413, {"error": "Invalid request size."})
            self.connection.settimeout(10)
            payload = json.loads(self.rfile.read(length))
            import manager
            if self.path == "/api/list":
                return self.respond(200, {"entries": manager.entries(self.server.vault)})
            if self.path == "/api/import":
                return self.respond(200, manager.import_csv(self.server.vault, payload))
            if self.path == "/api/delete":
                if payload.get("confirm") is not True:
                    raise ValueError("Confirm removal first.")
                manager.delete(self.server.vault, payload.get("name"))
                return self.respond(200, {"deleted": True})
            self.server.vault.save(payload)
            return self.respond(200, {"saved": True})
        except (ValueError, UnicodeError, __import__("csv").Error):
            return self.respond(400, {"error": "Check the input format, HTTPS website URLs, and replacement checkbox."})
        except Exception:
            return self.respond(500, {"error": "Unable to save the entry. The assistant can check the service."})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=4849)
    args = parser.parse_args()
    os.umask(0o077)
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", "/run/user/" + str(os.getuid()))) / "agent-browser-credentials"
    runtime.mkdir(mode=0o700, exist_ok=True)
    runtime.chmod(0o700)
    token = secrets.token_urlsafe(32)
    token_file = runtime / "token"
    token_file.write_text(token)
    token_file.chmod(0o600)
    vault = Vault(Path.home() / ".agent-browser")
    CredentialServer(("127.0.0.1", args.port), vault, token).serve_forever()


if __name__ == "__main__":
    main()
