#!/usr/bin/env python3
"""Print the local credential-entry link; never accepts a password."""
import argparse
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlencode, urlsplit

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--name", default="")
parser.add_argument("--url", default="")
parser.add_argument("--find", metavar="HTTPS_URL", help="List saved sign-in metadata for this exact origin")
parser.add_argument("--manage", action="store_true", help="Open the password manager and CSV import page")
args = parser.parse_args()
if args.name and not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.name):
    parser.error("Use letters, numbers, underscores or hyphens in the entry name.")
if args.url:
    parsed = urlsplit(args.url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        parser.error("Use an HTTPS login URL without embedded credentials or a fragment.")
if args.find:
    import sys, json
    sys.path.insert(0, str(Path.home()/".local/share/agent-browser-credentials"))
    from server import Vault
    from manager import find_entries
    parsed = urlsplit(args.find)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        parser.error("Find requires an HTTPS URL without embedded credentials.")
    print(json.dumps(find_entries(Vault(Path.home()/".agent-browser"), args.find)))
    raise SystemExit(0)
subprocess.run(["systemctl", "--user", "start", "agent-browser-credentials.service"], check=True)
runtime = Path(os.environ.get("XDG_RUNTIME_DIR", "/run/user/" + str(os.getuid())))
token = (runtime / "agent-browser-credentials" / "token").read_text().strip()
query = urlencode({key: value for key, value in vars(args).items() if value and key not in ("manage", "find")})
print("http://127.0.0.1:4849/" + ("manage" if args.manage else "") + ("?" + query if query else "") + "#" + token)
