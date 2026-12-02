"""Password-free metadata and browser-export import for the local auth vault."""
import base64
import csv
import hashlib
import io
import json
import re
from urllib.parse import urlsplit, urlunsplit
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ROWS = 5000


def read_profile(vault, path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid entry.")
    envelope = json.loads(path.read_bytes())
    if envelope.get("encrypted") is not True or envelope.get("version") != 1:
        raise ValueError("Encrypted entries required.")
    key = bytes.fromhex((vault.root / ".encryption-key").read_text().strip())
    ciphertext = base64.b64decode(envelope["data"], validate=True) + base64.b64decode(envelope["authTag"], validate=True)
    return json.loads(AESGCM(key).decrypt(base64.b64decode(envelope["iv"], validate=True), ciphertext, None))


def entries(vault):
    result = []
    for path in sorted(vault.auth.glob("*.json")):
        try:
            p = read_profile(vault, path)
            result.append({"name": path.stem, "url": p["url"], "username": p["username"]})
        except Exception:
            result.append({"name": path.stem, "error": "Unable to read encrypted entry"})
    return result


def origin(url):
    p = urlsplit(url)
    return (p.scheme.lower(), (p.hostname or "").lower(), p.port or 443)


MULTI_LABEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.mx", "co.nz", "co.in",
    "com.sg", "com.hk", "co.kr", "com.cn", "com.tw",
}


def registrable_domain(hostname):
    host = (hostname or "").lower().rstrip(".")
    if not host or ":" in host or all(part.isdigit() for part in host.split(".")):
        return None
    parts = host.split(".")
    if len(parts) < 2:
        return None
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def find_entries(vault, url):
    target_origin = origin(url)
    target_domain = registrable_domain(target_origin[1])
    exact, same_site = [], []
    for item in entries(vault):
        if "url" not in item:
            continue
        item_origin = origin(item["url"])
        if item_origin == target_origin:
            exact.append(item)
        elif (target_domain and item_origin[0] == target_origin[0]
              and registrable_domain(item_origin[1]) == target_domain):
            same_site.append(item)
    return {"entries": exact, "same_site": same_site}


def import_csv(vault, payload):
    """Preview or import browser CSV. Return counts only, never row contents."""
    source = payload.get("csv")
    if not isinstance(source, str) or len(source.encode()) > MAX_IMPORT_BYTES:
        raise ValueError("Select a CSV export smaller than 5 MiB.")
    csv.field_size_limit(32768)
    reader = csv.DictReader(io.StringIO(source.lstrip("\ufeff"), newline=""), strict=True)
    if not {"url", "username", "password"}.issubset(reader.fieldnames or []):
        raise ValueError("Use a Chrome or Helium password export with url, username and password columns.")
    from server import validate
    prepared, seen, invalid, repeated = [], set(), 0, 0
    for index, row in enumerate(reader):
        if index >= MAX_IMPORT_ROWS:
            raise ValueError("A single import supports up to 5000 entries.")
        try:
            if None in row:
                raise ValueError("Invalid CSV row.")
            parsed = urlsplit(row["url"])
            # Export URLs can contain transient query tokens; retain the login path only.
            url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            identity = (origin(url), row["username"])
            name = re.sub(r"[^a-zA-Z0-9_-]", "-", parsed.hostname or "site")[:44]
            name += "-" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:12]
            profile = validate({"name": name, "url": url, "username": row["username"], "password": row["password"]})
            if identity in seen:
                repeated += 1
                continue
            seen.add(identity)
            prepared.append((identity, profile))
        except (ValueError, TypeError, KeyError):
            invalid += 1
    # Parse the whole export before any write, so malformed CSV cannot half-import.
    existing = {}
    for item in entries(vault):
        if "error" not in item:
            existing[(origin(item["url"]), item["username"])] = item["name"]
    counts = {"new": 0, "existing": 0, "invalid": invalid, "duplicates": repeated, "saved": 0, "skipped": 0}
    preview = payload.get("preview") is not False
    replace = payload.get("replace") is True
    for identity, profile in prepared:
        if identity in existing:
            counts["existing"] += 1
            if not replace:
                counts["skipped"] += 1
                continue
            profile["name"] = existing[identity]
            profile["replace"] = True
        else:
            counts["new"] += 1
        if not preview:
            vault.save(profile)
            counts["saved"] += 1
    return counts


def delete(vault, name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("Invalid entry name.")
    with vault.lock:
        (vault.auth / (name + ".json")).unlink(missing_ok=True)
