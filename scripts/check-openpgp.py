#!/usr/bin/env python3
"""Check the PLDS OpenPGP keys in this repository and every place they are published.

The keys in openpgp/ are the reference. They are checked against the pinned primary fingerprints and the
registry (openpgp/registry.yaml): certify-only primaries, the Root certification of Research, the subkeys and
their dates, capabilities and status, and the pairs the registry marks as working or backup.

Each publication channel is then imported into its own empty GnuPG home and compared with the reference as
GnuPG reports it: fingerprints, dates, capabilities, user IDs, signatures and revocations. Byte equality is
not required. A channel that cannot be reached after retries is a warning when it is an external server and a
failure when it is ours; a channel that serves different key material is always a failure, with two
documented exceptions:

- keys.openpgp.org publishes third-party certifications only when attested, so it serves Research without the
  Root certification. Everything else must match.
- raw.githubusercontent.com caches for about five minutes; on push and pull request runs (RAW_MAY_LAG=1) a
  difference there is a warning, on scheduled runs a failure.

Exit status: 0 when nothing failed (warnings allowed), 1 otherwise.
"""

import calendar
import hashlib
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "openpgp" / "fingerprints.txt"
REGISTRY = ROOT / "openpgp" / "registry.yaml"
FILES = {"root": ROOT / "openpgp" / "plds-root.asc", "research": ROOT / "openpgp" / "plds-research.asc"}
README = ROOT / "profile" / "README.md"
ADDRESSES = {"root": "root@plds.lv", "research": "research@plds.lv"}

WARN_SUBKEY_DAYS = 90
WARN_PRIMARY_DAYS = 180
TIMEOUT = 30
RETRIES = 3
RETRY_DELAY = 5

# WKD (advanced method) is approved but not rolled out yet; switch to True once it serves the keys.
WKD_LIVE = False

CAPS = {"certify": "c", "sign": "s", "encrypt": "e", "authenticate": "a"}

results = []


def report(level, message):
    results.append(level)
    print(f"{level:4} {message}")
    if os.environ.get("GITHUB_ACTIONS") and level in ("FAIL", "WARN"):
        print(f"::{'error' if level == 'FAIL' else 'warning'}::{message}")


def check(condition, message, detail=""):
    report("PASS" if condition else "FAIL", message + ("" if condition or not detail else f" :: {detail}"))
    return condition


# Inputs.

def load_pins():
    pins = {}
    for line in PINS.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, fpr = line.split()
            pins[name] = fpr.upper()
    return pins


def load_registry():
    return yaml.safe_load(REGISTRY.read_text()) if REGISTRY.exists() else None


def epoch(value):
    """Registry timestamps (YAML may already have parsed them) as Unix time."""
    if hasattr(value, "timetuple"):
        return calendar.timegm(value.timetuple())
    return calendar.timegm(time.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ"))


def grouped(fpr):
    """GnuPG display form: ten groups of four, two spaces in the middle."""
    groups = [fpr[i:i + 4] for i in range(0, 40, 4)]
    return " ".join(groups[:5]) + "  " + " ".join(groups[5:])


def zbase32(data):
    alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
    bits = "".join(f"{b:08b}" for b in data)
    return "".join(alphabet[int(bits[i:i + 5].ljust(5, "0"), 2)] for i in range(0, len(bits), 5))


def wkd_url(address):
    local, domain = address.split("@")
    digest = zbase32(hashlib.sha1(local.lower().encode()).digest())
    return f"https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{digest}?l={local}"


class Unavailable(Exception):
    pass


def fetch(url):
    """GET with retries; raises Unavailable when every attempt failed."""
    error = None
    for attempt in range(RETRIES):
        if attempt:
            time.sleep(RETRY_DELAY)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "plds-openpgp-check/2"})
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return response.read()
        except (urllib.error.URLError, OSError) as e:
            error = e
    raise Unavailable(f"{url}: {error}")


# GnuPG facts.

def key_facts(blobs):
    """Import the given keys into an empty home and describe every key in it."""
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        base = ["gpg", "--homedir", home, "--batch", "--no-auto-key-locate"]

        for blob in blobs:
            subprocess.run(base + ["--import"], input=blob, check=True, capture_output=True)

        out = subprocess.run(base + ["--with-colons", "--fixed-list-mode", "--check-sigs"],
                             check=True, capture_output=True, text=True).stdout

    keys = {}
    key = current = None
    pending = None

    for line in out.splitlines():
        f = line.split(":")
        kind = f[0]

        if kind in ("pub", "sub"):
            pending = {"kind": kind, "validity": f[1], "created": f[5], "expires": f[6], "caps": f[11],
                       "curve": f[16] if len(f) > 16 else "", "sigs": [], "revocations": []}
            if kind == "pub":
                key = pending
                key["uids"] = []
                key["subkeys"] = []
            else:
                key["subkeys"].append(pending)
            current = pending

        elif kind == "fpr" and pending is not None:
            pending["fpr"] = f[9]
            if pending is key:
                keys[f[9]] = key
            pending = None

        elif kind == "uid":
            current = {"uid": f[9], "validity": f[1], "sigs": [], "revocations": []}
            key["uids"].append(current)

        elif kind in ("sig", "rev"):
            entry = (f[12], f[10], f[1], f[5])  # signer fingerprint, class, status, created
            (current["sigs"] if kind == "sig" else current["revocations"]).append(entry)

    for k in keys.values():
        k["subkeys"].sort(key=lambda s: s["fpr"])
        k["uids"].sort(key=lambda u: u["uid"])
        for item in [k] + k["uids"] + k["subkeys"]:
            item["sigs"].sort()
            item["revocations"].sort()

    return keys


def describe_key(k, drop_signer=None):
    """A comparable text form of one key; drop_signer removes that signer's certifications on user IDs."""
    head = f"pub {k['fpr']} created={k['created']} expires={k['expires']} caps={k['caps']} validity={k['validity']}"
    lines = [head]
    lines.extend(f"  keysig {s}" for s in k["sigs"] + k["revocations"])
    for u in k["uids"]:
        lines.append(f"  uid {u['uid']!r} validity={u['validity']}")
        lines.extend(f"    sig {s}" for s in u["sigs"] if s[0] != drop_signer)
        lines.extend(f"    rev {s}" for s in u["revocations"])
    for s in k["subkeys"]:
        lines.append(f"  sub {s['fpr']} created={s['created']} expires={s['expires']} caps={s['caps']} "
                     f"validity={s['validity']}")
        lines.extend(f"    sig {x}" for x in s["sigs"])
        lines.extend(f"    rev {x}" for x in s["revocations"])
    return "\n".join(lines)


def describe(keys):
    return "\n".join(describe_key(keys[fpr]) for fpr in sorted(keys))


def revoked(item):
    return item["validity"] == "r" or bool(item["revocations"])


def expired(item, now):
    return bool(item["expires"]) and int(item["expires"]) <= now


def usable(item, now):
    return not revoked(item) and not expired(item, now)


def days_left(item, now):
    return (int(item["expires"]) - now) / 86400 if item["expires"] else None


# Reference checks.

def check_keys(source, keys, pins, registry=None, now=None):
    """Integrity of one key set; with a registry, also its agreement with the registry."""
    now = now or int(time.time())
    root, research = pins["root"], pins["research"]

    check(set(keys) == {root, research}, f"{source}: exactly the pinned primary keys", " ".join(sorted(keys)))
    if not {root, research} <= set(keys):
        return

    for name, fpr in pins.items():
        k = keys[fpr]
        check(not revoked(k), f"{source}: {name} primary not revoked")
        check(not expired(k, now), f"{source}: {name} primary not expired")
        left = days_left(k, now)
        if left is not None and 0 < left < WARN_PRIMARY_DAYS:
            report("WARN", f"{source}: {name} primary expires in {left:.0f} days")
        check(k["caps"].startswith("c") and not set(k["caps"]) & set("sea"),
              f"{source}: {name} primary is certify-only", k["caps"])

        for u in k["uids"]:
            check(not revoked(u), f"{source}: {name} uid {u['uid']} not revoked")
            selfsig = [s for s in u["sigs"] if s[0] == fpr and s[1].startswith("13")]
            check(selfsig and all(s[2] == "!" for s in selfsig), f"{source}: {name} uid self-signature valid")

        for s in k["subkeys"]:
            binding = [x for x in s["sigs"] if x[1].startswith("18")]
            check(binding and all(x[2] == "!" for x in binding),
                  f"{source}: {name} subkey {s['fpr'][-16:]} binding signature valid")
            if not usable(s, now) and registry is None:
                state = "revoked" if revoked(s) else "expired"
                report("INFO", f"{source}: {name} subkey {s['fpr'][-16:]} is {state} (historical)")

    signing = [s for s in keys[research]["subkeys"] if "s" in s["caps"] and usable(s, now)]
    check(signing, f"{source}: research has a usable signing subkey")

    certs = [s for u in keys[research]["uids"] for s in u["sigs"]
             if s[0] == root and s[1][:2] in ("10", "11", "12", "13")]
    check(certs and all(s[2] == "!" for s in certs),
          f"{source}: research is certified by the Root Authority (sig!)", str(certs))

    if registry is not None:
        check_registry(source, keys, pins, registry, now)


def check_registry(source, keys, pins, registry, now):
    entries = {e["fingerprint"].upper(): e for e in registry.get("keys", [])}
    check(set(entries) == set(pins.values()), f"{source}: registry lists exactly the pinned keys")

    for fpr, entry in entries.items():
        k = keys.get(fpr)
        if k is None:
            continue
        name = entry["name"]

        check(epoch(entry["created"]) == int(k["created"]), f"registry: {name} created matches")
        check(epoch(entry["expires"]) == int(k["expires"]), f"registry: {name} expires matches")
        check("".join(sorted(CAPS[c] for c in entry["capabilities"])) == k["caps"][0:1],
              f"registry: {name} capabilities match", k["caps"])

        for cert in entry.get("certified_by") or []:
            signer = cert["fingerprint"].upper()
            cls = cert["signature_class"].lower().removeprefix("0x")
            found = [s for u in k["uids"] for s in u["sigs"] if s[0] == signer and s[1].startswith(cls)]
            check(found and all(s[2] == "!" for s in found), f"registry: {name} certified by {signer[-16:]}")

        published = {s["fpr"]: s for s in k["subkeys"]}
        listed = {s["fingerprint"].upper(): s for s in entry.get("subkeys") or []}
        check(set(published) == set(listed), f"registry: {name} subkeys are exactly the published ones",
              f"published {sorted(published)} registry {sorted(listed)}")

        for sfpr, sub in listed.items():
            s = published.get(sfpr)
            if s is None:
                continue
            label = f"registry: {name} subkey {sfpr[-16:]} (pair {sub.get('pair')})"
            check(epoch(sub["created"]) == int(s["created"]), f"{label} created matches")
            check(epoch(sub["expires"]) == int(s["expires"]), f"{label} expires matches")
            check("".join(sorted(CAPS[c] for c in sub["capabilities"])) == s["caps"],
                  f"{label} capabilities match", s["caps"])

            status = sub.get("status")
            actual = "revoked" if revoked(s) else "expired" if expired(s, now) else "active"
            check(status == actual, f"{label} status {status} matches the certificate", actual)

        for pair in entry.get("pairs") or []:
            members = [published[f] for f, sub in listed.items() if sub.get("pair") == pair["name"] and f in published]
            live = [s for s in members if usable(s, now)]
            caps = {c for s in live for c in s["caps"]}
            need = {CAPS[c] for c in pair["required_capabilities"]}
            check(need <= caps, f"registry: {name} pair {pair['name']} ({pair['role']}) has valid "
                  f"{'+'.join(sorted(pair['required_capabilities']))}", "".join(sorted(caps)) or "nothing")
            for s in live:
                left = days_left(s, now)
                if left is not None and left < WARN_SUBKEY_DAYS:
                    report("WARN", f"registry: {name} pair {pair['name']} subkey {s['fpr'][-16:]} "
                           f"expires in {left:.0f} days")


# Publication channels.

def channels(pins):
    """(channel, key name, url, ours, profile). profile: 'full' or 'no-root-cert'."""
    out = []
    for host in ("as214507.eu", "as214507.lv"):
        for name, fpr in pins.items():
            out.append((host, name, f"https://{host}/contacts/pgp/{fpr}.asc", True, "full"))
    raw = "https://raw.githubusercontent.com/plds-research/.github/main/openpgp"
    for name in pins:
        out.append(("github raw", name, f"{raw}/{FILES[name].name}", True, "full"))
    out.append(("github account", "research", "https://github.com/admincheg.gpg", True, "full"))
    if WKD_LIVE:
        for name in pins:
            out.append(("wkd", name, wkd_url(ADDRESSES[name]), True, "full"))
    kop = "https://keys.openpgp.org/vks/v1/by-fingerprint"
    out.append(("keys.openpgp.org", "root", f"{kop}/{pins['root']}", False, "full"))
    out.append(("keys.openpgp.org", "research", f"{kop}/{pins['research']}", False, "no-root-cert"))
    ubuntu = "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x"
    for name, fpr in pins.items():
        out.append(("keyserver.ubuntu.com", name, f"{ubuntu}{fpr}", False, "full"))
    return out


def check_channel(channel, name, url, ours, profile, pins, repo, repo_blobs):
    label = f"{channel}: {name}"
    fpr = pins[name]
    drop = pins["root"] if profile == "no-root-cert" else None
    expected = describe_key(repo[fpr], drop_signer=drop)
    lag_ok = channel == "github raw" and os.environ.get("RAW_MAY_LAG") == "1"

    got = None
    for attempt in range(RETRIES):
        if attempt:
            time.sleep(RETRY_DELAY)
        try:
            blob = fetch(url)
        except Unavailable as e:
            report("FAIL" if ours else "WARN", f"{label} unavailable :: {e}")
            return
        # Research is imported next to the repository Root, so that the Root certification can be validated
        # where the channel does not carry the Root; the Root is imported alone, so that the repository
        # copy cannot fill gaps in the channel copy.
        blobs = [repo_blobs["root"], blob] if name == "research" else [blob]
        keys = key_facts(blobs)
        got = describe_key(keys[fpr], drop_signer=drop) if fpr in keys else None
        if got == expected:
            break

    if got == expected:
        report("PASS", f"{label} matches the repository" + (" (Root certification not published there)"
                                                           if profile == "no-root-cert" else ""))
        return
    level = "WARN" if lag_ok else "FAIL"
    report(level, f"{label} differs from the repository" + (" (raw cache may lag)" if lag_ok else ""))
    print(f"--- repository\n{expected}\n--- {channel}\n{got}")


def main():
    pins = load_pins()
    registry = load_registry()
    check(set(pins) == {"root", "research"}, "pins file names root and research")
    if registry is None:
        report("WARN", "openpgp/registry.yaml not found; registry checks skipped")

    repo_blobs = {name: path.read_bytes() for name, path in FILES.items()}
    repo = key_facts(repo_blobs.values())
    check_keys("repository", repo, pins, registry)

    readme = README.read_text()
    for name, fpr in pins.items():
        check(grouped(fpr) in readme, f"profile README shows the {name} fingerprint")

    for host in ("as214507.eu", "as214507.lv"):
        try:
            page = " ".join(fetch(f"https://{host}/contacts/").decode().split())
        except Unavailable as e:
            check(False, f"{host}: contacts page downloaded", str(e))
            continue
        for name, fpr in pins.items():
            check(" ".join(grouped(fpr).split()) in page, f"{host}: contacts page shows the {name} fingerprint")

    if not WKD_LIVE:
        report("SKIP", "wkd: not live yet (WKD_LIVE = False)")
    for spec in channels(pins):
        check_channel(*spec, pins, repo, repo_blobs)

    failed = results.count("FAIL")
    print(f"{failed} failed, {results.count('WARN')} warnings, {results.count('PASS')} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
