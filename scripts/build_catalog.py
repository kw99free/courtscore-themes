#!/usr/bin/env python3
"""Build and sign the CourtScore theme catalog into public/ (stdlib + the openssl CLI).

  python3 scripts/build_catalog.py            # then: git add -A && git commit && git push

Packs live in packs/theme/<id>/ (pack.json + optional webp/png/jpg/ttf/otf/mp3/ogg, 8 MB max).
Raise "version" whenever a pack changes. Output: public/catalog.json (signed) and public/<id>-v<N>.zip
for packs with files; apps fetch them from the GitLab raw URL in themes.json.

The private key (default ~/.courtscore/pack_signing_key.pem) is never committed. Back it up.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ALLOWED = {"json", "webp", "png", "jpg", "jpeg", "ttf", "otf", "mp3", "ogg"}
MAX_TOTAL = 8 * 1024 * 1024
KEY_ID = "cs-2026-1"


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def load_pack(folder):
    with open(os.path.join(folder, "pack.json"), encoding="utf-8") as f:
        pack = json.load(f)
    pid = pack.get("id", "")
    if pack.get("format") != "courtscore-pack-v1" or not re.fullmatch(r"[a-z0-9_]{1,40}", pid):
        sys.exit(f"{folder}: bad format or id")
    if pid != os.path.basename(folder):
        sys.exit(f"{folder}: folder name must equal id '{pid}'")
    files, total = [], 0
    for name in sorted(os.listdir(folder)):
        if name == "pack.json" or name.startswith("."):
            continue
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if not NAME.match(name) or ext not in ALLOWED:
            sys.exit(f"{folder}/{name}: file name or type not allowed")
        data = open(os.path.join(folder, name), "rb").read()
        total += len(data)
        files.append({"path": name, "sha256": sha256(data), "size": len(data)})
    if total > MAX_TOTAL:
        sys.exit(f"{folder}: {total} bytes is over the {MAX_TOTAL} limit")
    pack["files"] = files
    return pack


def sign(payload, key):
    with tempfile.NamedTemporaryFile() as tf:
        tf.write(payload.encode("utf-8"))
        tf.flush()
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, tf.name],
                             check=True, capture_output=True).stdout
        pub = subprocess.run(["openssl", "ec", "-in", key, "-pubout"], check=True, capture_output=True).stdout
        with tempfile.NamedTemporaryFile() as pf, tempfile.NamedTemporaryFile() as sf:
            pf.write(pub); pf.flush(); sf.write(sig); sf.flush()
            subprocess.run(["openssl", "dgst", "-sha256", "-verify", pf.name, "-signature", sf.name, tf.name],
                           check=True, capture_output=True)
    return sig.hex()


def pinned_matches(key):
    """Apps only trust the key pinned in the app (PackSigningKeys.java, mirrored in keys/); refuse others."""
    der = subprocess.run(["openssl", "ec", "-in", key, "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout.hex()
    with open(os.path.join(ROOT, "keys", KEY_ID + ".der.hex")) as f:
        return der == f.read().strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--packs", default=os.path.join(ROOT, "packs", "theme"))
    ap.add_argument("--out", default=os.path.join(ROOT, "public"))
    ap.add_argument("--key", default=os.path.expanduser("~/.courtscore/pack_signing_key.pem"))
    ap.add_argument("--urls", default=os.path.join(ROOT, "packs", "urls.json"))
    ap.add_argument("--base-url", default=json.load(open(os.path.join(ROOT, "themes.json")))["rawBase"],
                    help="where public/ is served (default: themes.json rawBase, the GitLab raw URL)")
    a = ap.parse_args()

    if not os.path.isfile(a.key):
        sys.exit(f"Signing key not found: {a.key}")
    if not pinned_matches(a.key):
        sys.exit("This key isn't the one pinned in PackSigningKeys.java; apps would reject the catalog.")
    urls = json.load(open(a.urls)) if os.path.isfile(a.urls) else {}
    os.makedirs(a.out, exist_ok=True)

    entries, missing = [], []
    for pid in sorted(os.listdir(a.packs)) if os.path.isdir(a.packs) else []:
        folder = os.path.join(a.packs, pid)
        if not os.path.isfile(os.path.join(folder, "pack.json")):
            continue
        pack = load_pack(folder)
        e = {"type": "theme", "id": pack["id"], "version": pack["version"],
             "minAppVersionCode": pack.get("minAppVersionCode", 0), "title": pack.get("title", pack["id"])}
        if not pack["files"]:
            e["pack"] = pack
        else:
            zname = f"{pack['id']}-v{pack['version']}.zip"
            zpath = os.path.join(a.out, zname)
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
                info = zipfile.ZipInfo("pack.json", date_time=(2026, 1, 1, 0, 0, 0))
                z.writestr(info, json.dumps(pack, ensure_ascii=False, indent=2))
                for f in pack["files"]:
                    z.writestr(zipfile.ZipInfo(f["path"], date_time=(2026, 1, 1, 0, 0, 0)),
                               open(os.path.join(folder, f["path"]), "rb").read())
            data = open(zpath, "rb").read()
            url = (a.base_url.rstrip("/") + "/" + zname) if a.base_url else urls.get(pack["id"], "")
            if not url:
                missing.append(zname)
            e.update({"url": url, "sha256": sha256(data), "size": len(data)})
        entries.append(e)

    if missing:
        print("Upload these to Google Drive (Anyone with the link), add their links to packs/urls.json, run again:")
        for m in missing:
            print("  ", os.path.join(a.out, m))
        sys.exit(1)

    issued = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = json.dumps({"format": "courtscore-catalog-v2", "issuedAt": issued, "packs": entries},
                         ensure_ascii=False, separators=(",", ":"))
    env = {"format": "courtscore-signed-v1", "keyId": KEY_ID, "payload": payload, "signature": sign(payload, a.key)}
    out = os.path.join(a.out, "catalog.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(env, f, ensure_ascii=False)
    print(f"Signed catalog with {len(entries)} pack(s), issued {issued}: {out}")


if __name__ == "__main__":
    main()
