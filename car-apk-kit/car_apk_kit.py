#!/usr/bin/env python3
"""
car_apk_kit.py — prepare a USB stick with verified Android apps for a car head unit
(e.g. BYD Leopard 7 / DiLink).

Sources (official only):
  * F-Droid       — APK SHA-256 and signer fingerprint come from the signed F-Droid index.
  * Google Play   — downloaded straight from Google via `apkeep` (optional, needs your
                    Google account email + AAS token), signer pinned in pins.json.

Every APK is checked before it is copied to the USB stick:
  1. SHA-256 of the file (F-Droid apps)                 -> detects corruption/tampering
  2. SHA-256 of the signing certificate vs. a pin       -> detects re-signed / fake APKs
  3. Optional full cryptographic check with `apksigner` (Android build-tools) if installed.
Android itself re-verifies the signature at install time, so an APK whose certificate
matches the pin cannot be modified without the installation failing.

Usage:
  python car_apk_kit.py E:\\              (Windows, USB stick on drive E:)
  python car_apk_kit.py /media/usb        (Linux/macOS)
  python car_apk_kit.py E:\\ --play       (also download Google Play apps, see README)
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

try:
    import requests
    from cryptography.hazmat.primitives.serialization import pkcs7
except ImportError:
    sys.exit("Missing packages. Run:  pip install requests cryptography")

HERE = Path(__file__).resolve().parent
FDROID_INDEX = "https://f-droid.org/repo/index-v2.json"
FDROID_REPO = "https://f-droid.org/repo"
ABI = "arm64-v8a"  # the head unit's CPU architecture

# --------------------------------------------------------------------------------------
# Signing-certificate extraction (APK Signature Scheme v3/v2, fallback to v1/JAR)
# --------------------------------------------------------------------------------------

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0


class ApkError(Exception):
    pass


def _lp(data, off):
    """Read a uint32 length-prefixed field; return (value, next_offset)."""
    if off + 4 > len(data):
        raise ApkError("truncated length-prefixed field")
    (n,) = struct.unpack_from("<I", data, off)
    end = off + 4 + n
    if end > len(data):
        raise ApkError("truncated length-prefixed field")
    return data[off + 4:end], end


def _lp_sequence(data):
    off, items = 0, []
    while off < len(data):
        item, off = _lp(data, off)
        items.append(item)
    return items


def _signing_block(f):
    """Return the APK Signing Block pairs {id: value} or {} if the APK has none."""
    f.seek(0, os.SEEK_END)
    size = f.tell()
    tail_len = min(size, 65535 + 22)
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise ApkError("not a zip file")
    (cd_offset,) = struct.unpack_from("<I", tail, eocd + 16)
    if cd_offset < 32:
        return {}
    f.seek(cd_offset - 24)
    footer = f.read(24)
    if footer[8:] != APK_SIG_BLOCK_MAGIC:
        return {}
    (block_size,) = struct.unpack_from("<Q", footer, 0)
    if block_size + 8 > cd_offset:
        raise ApkError("invalid APK Signing Block size")
    f.seek(cd_offset - block_size - 8)
    block = f.read(block_size + 8)
    if struct.unpack_from("<Q", block, 0)[0] != block_size:
        raise ApkError("APK Signing Block size mismatch")
    pairs, off, end = {}, 8, len(block) - 24
    while off < end:
        (plen,) = struct.unpack_from("<Q", block, off)
        (pid,) = struct.unpack_from("<I", block, off + 8)
        pairs[pid] = block[off + 12:off + 8 + plen]
        off += 8 + plen
    return pairs


def _certs_from_scheme_block(value):
    """First certificate of every signer in a v2/v3 scheme block."""
    certs = []
    signers, _ = _lp(value, 0)
    for signer in _lp_sequence(signers):
        signed_data, _ = _lp(signer, 0)
        _digests, off = _lp(signed_data, 0)
        cert_seq, _ = _lp(signed_data, off)
        cert_list = _lp_sequence(cert_seq)
        if not cert_list:
            raise ApkError("signer without certificate")
        certs.append(cert_list[0])
    return certs


def _certs_from_v1(path):
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.namelist()
                 if n.upper().startswith("META-INF/")
                 and n.upper().endswith((".RSA", ".DSA", ".EC"))]
        if not names:
            raise ApkError("APK is not signed")
        from cryptography.hazmat.primitives.serialization import Encoding
        certs = []
        for n in names:
            for c in pkcs7.load_der_pkcs7_certificates(z.read(n)):
                certs.append(c.public_bytes(Encoding.DER))
        return certs[:1]


def signer_fingerprints(path):
    """SHA-256 fingerprints (lowercase hex) of the APK's signing certificate(s)."""
    with open(path, "rb") as f:
        pairs = _signing_block(f)
    for block_id in (V3_BLOCK_ID, V2_BLOCK_ID):
        if block_id in pairs:
            certs = _certs_from_scheme_block(pairs[block_id])
            break
    else:
        certs = _certs_from_v1(path)
    return sorted({hashlib.sha256(c).hexdigest() for c in certs})


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def apksigner_ok(path):
    """Full cryptographic verification if Android's apksigner is available."""
    tool = shutil.which("apksigner") or shutil.which("apksigner.bat")
    if not tool:
        return None
    r = subprocess.run([tool, "verify", str(path)], capture_output=True, text=True)
    return r.returncode == 0


def verify_apk(path, expected_signers, expected_sha256=None):
    """Raise ApkError unless the APK matches the expected hash and signer."""
    if expected_sha256 and sha256_file(path) != expected_sha256.lower():
        raise ApkError("file SHA-256 does not match the official index")
    got = signer_fingerprints(path)
    want = {s.lower().replace(":", "") for s in expected_signers}
    if not want:
        raise ApkError("no pinned signer — refusing to trust this APK")
    if not set(got) <= want:
        raise ApkError(f"unexpected signing certificate {got}")
    if apksigner_ok(path) is False:
        raise ApkError("apksigner: signature is INVALID")


# --------------------------------------------------------------------------------------
# F-Droid
# --------------------------------------------------------------------------------------

def _localized(d):
    if isinstance(d, dict):
        return d.get("en-US") or next(iter(d.values()), "")
    return d or ""


def pick_fdroid_version(pkg):
    """Newest version that runs on ABI (or has no native code)."""
    versions = sorted(pkg["versions"].values(),
                      key=lambda v: v["manifest"].get("versionCode", 0), reverse=True)
    for v in versions:
        native = v["manifest"].get("nativecode") or []
        if not native or ABI in native:
            return v
    return None


def fetch_fdroid(apps, out_dir, session):
    print(f"Downloading F-Droid index ({FDROID_INDEX}) ...")
    index = session.get(FDROID_INDEX, timeout=120).json()
    results = []
    for app in apps:
        pkg_id, label = app["id"], app["name"]
        pkg = index.get("packages", {}).get(pkg_id)
        if not pkg:
            results.append((label, "FAILED", "not found in F-Droid"))
            continue
        v = pick_fdroid_version(pkg)
        if not v:
            results.append((label, "FAILED", f"no {ABI} build"))
            continue
        signers = v["manifest"].get("signer", {}).get("sha256", [])
        file_info = v["file"]
        name = f"{label} - {v['manifest'].get('versionName', '')}.apk".replace("/", "-")
        dest = out_dir / name
        tmp = dest.with_suffix(".part")
        try:
            download(session, FDROID_REPO + file_info["name"], tmp)
            verify_apk(tmp, signers, file_info["sha256"])
            tmp.replace(dest)
            results.append((label, "OK", dest.name))
        except (ApkError, requests.RequestException) as e:
            tmp.unlink(missing_ok=True)
            results.append((label, "FAILED", str(e)))
    return results


def download(session, url, dest):
    print(f"  -> {url}")
    with session.get(url, stream=True, timeout=120) as r:
        r.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in r.iter_content(1 << 16):
                f.write(chunk)


# --------------------------------------------------------------------------------------
# Google Play (via apkeep)
# --------------------------------------------------------------------------------------

def _collect_apks(path, work):
    """apkeep may produce an .apk, an .xapk/.apks archive or a folder of split APKs."""
    if path.is_dir():
        return sorted(path.rglob("*.apk"))
    if path.suffix.lower() in (".xapk", ".apks", ".apkm"):
        target = work / (path.stem + "_x")
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.lower().endswith(".apk") and ".." not in n:
                    z.extract(n, target)
        return sorted(target.rglob("*.apk"))
    return [path] if path.suffix.lower() == ".apk" else []


def fetch_play(apps, out_dir, pins_path):
    email, token = os.environ.get("GOOGLE_EMAIL"), os.environ.get("GOOGLE_AAS_TOKEN")
    apkeep = shutil.which("apkeep")
    if not (email and token and apkeep):
        msg = "needs apkeep + GOOGLE_EMAIL + GOOGLE_AAS_TOKEN (see README)"
        return [(a["name"], "SKIPPED", msg) for a in apps]

    pins = json.loads(pins_path.read_text("utf-8")) if pins_path.exists() else {}
    results = []
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        for app in apps:
            pkg_id, label = app["id"], app["name"]
            dl = work / pkg_id
            dl.mkdir()
            r = subprocess.run([apkeep, "-a", pkg_id, "-d", "google-play",
                                "-e", email, "-t", token, str(dl)],
                               capture_output=True, text=True)
            apks = [a for p in dl.iterdir() for a in _collect_apks(p, work)]
            if r.returncode != 0 or not apks:
                results.append((label, "FAILED", (r.stderr or "no APK produced").strip()[-200:]))
                continue
            try:
                fps = {fp for a in apks for fp in signer_fingerprints(a)}
                if len(fps) != 1:
                    raise ApkError(f"split APKs signed by different keys: {sorted(fps)}")
                fp = fps.pop()
                pinned = pins.get(pkg_id)
                if pinned is None:
                    # Trust on first use: Google Play is the official source; record the key
                    # so any later download signed by someone else is rejected.
                    pins[pkg_id] = fp
                    note = f"NEW PIN {fp[:16]}… (compare with APKMirror)"
                else:
                    note = ""
                for a in apks:
                    verify_apk(a, [pins[pkg_id]])
            except ApkError as e:
                results.append((label, "FAILED", str(e)))
                continue
            if len(apks) == 1:
                shutil.copy2(apks[0], out_dir / f"{label}.apk")
                results.append((label, "OK", note or f"{label}.apk"))
            else:
                split_dir = out_dir / f"{label} (split - install with SAI)"
                split_dir.mkdir(exist_ok=True)
                for a in apks:
                    shutil.copy2(a, split_dir / a.name)
                results.append((label, "OK", note or f"{len(apks)} split APKs"))
    pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", "utf-8")
    return results


# --------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("usb", type=Path, help="USB stick root, e.g. E:\\ or /media/usb")
    ap.add_argument("--apps", type=Path, default=HERE / "apps.json")
    ap.add_argument("--pins", type=Path, default=HERE / "pins.json")
    ap.add_argument("--play", action="store_true", help="also fetch Google Play apps")
    args = ap.parse_args()

    if not args.usb.is_dir():
        sys.exit(f"USB path not found: {args.usb}")
    out_dir = args.usb / "APK"
    out_dir.mkdir(exist_ok=True)
    apps = json.loads(args.apps.read_text("utf-8"))

    session = requests.Session()
    session.headers["User-Agent"] = "car-apk-kit/1.0"
    results = fetch_fdroid(apps.get("fdroid", []), out_dir, session)
    if args.play:
        results += fetch_play(apps.get("google_play", []), out_dir, args.pins)

    print("\n" + "=" * 70)
    for label, status, detail in results:
        print(f"{status:8} {label:28} {detail}")
    print("=" * 70)
    if not (shutil.which("apksigner") or shutil.which("apksigner.bat")):
        print("Note: apksigner not found — hash + certificate pin checks were used;"
              " Android verifies the full signature at install time.")
    print(f"APKs are in: {out_dir}")
    sys.exit(1 if any(s == "FAILED" for _, s, _ in results) else 0)


if __name__ == "__main__":
    main()
