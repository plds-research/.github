#!/usr/bin/env python3
"""Check that the OpenPGP keys published on the website match the ones in this repository.

Each source (this repository, as214507.eu, as214507.lv) is imported into its own empty
GnuPG home. For every key the script compares what GnuPG reports: primary and subkey
fingerprints, creation and expiry times, capabilities, user IDs, revocations and the
signatures that bind them, including the certification of PLDS Research by the Root
Authority. Byte equality of the files is reported but not required.

Exit status: 0 when all checks pass (warnings allowed), 1 otherwise.
"""

import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "openpgp" / "fingerprints.txt"
FILES = {"root": ROOT / "openpgp" / "plds-root.asc", "research": ROOT / "openpgp" / "plds-research.asc"}
README = ROOT / "profile" / "README.md"
HOSTS = ["as214507.eu", "as214507.lv"]

WARN_DAYS = 90
TIMEOUT = 30

results = []


def report(level, message):
    results.append(level)
    print(f"{level:4} {message}")
    if level == "FAIL" and os.environ.get("GITHUB_ACTIONS"):
        print(f"::error::{message}")
    elif level == "WARN" and os.environ.get("GITHUB_ACTIONS"):
        print(f"::warning::{message}")


def check(condition, message, detail=""):
    report("PASS" if condition else "FAIL", message + ("" if condition or not detail else f" :: {detail}"))
    return condition


def load_pins():
    pins = {}
    for line in PINS.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, fpr = line.split()
            pins[name] = fpr.upper()
    return pins


def grouped(fpr):
    """GnuPG display form: ten groups of four, two spaces in the middle."""
    groups = [fpr[i:i + 4] for i in range(0, 40, 4)]
    return " ".join(groups[:5]) + "  " + " ".join(groups[5:])


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "plds-openpgp-check/1"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def key_facts(blobs):
    """Import the given armored keys into an empty home and describe every key in it."""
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
                       "sigs": [], "revocations": []}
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


def describe(keys):
    """A comparable, order-independent text form of the facts."""
    lines = []
    for fpr in sorted(keys):
        k = keys[fpr]
        lines.append(f"pub {fpr} created={k['created']} expires={k['expires']} caps={k['caps']} validity={k['validity']}")
        for s in k["sigs"] + k["revocations"]:
            lines.append(f"  keysig {s}")
        for u in k["uids"]:
            lines.append(f"  uid {u['uid']!r} validity={u['validity']}")
            lines.extend(f"    sig {s}" for s in u["sigs"])
            lines.extend(f"    rev {s}" for s in u["revocations"])
        for s in k["subkeys"]:
            lines.append(f"  sub {s['fpr']} created={s['created']} expires={s['expires']} caps={s['caps']} "
                         f"validity={s['validity']}")
            lines.extend(f"    sig {x}" for x in s["sigs"])
            lines.extend(f"    rev {x}" for x in s["revocations"])
    return "\n".join(lines)


def check_lifetime(label, item, now):
    if not item["expires"]:
        report("WARN", f"{label} has no expiry")
        return
    days = (int(item["expires"]) - now) / 86400
    if check(days > 0, f"{label} not expired", f"expired {-days:.0f} days ago") and days < WARN_DAYS:
        report("WARN", f"{label} expires in {days:.0f} days")


def check_keys(source, keys, pins):
    now = int(time.time())
    root, research = pins["root"], pins["research"]

    check(set(keys) == {root, research}, f"{source}: exactly the pinned primary keys",
          " ".join(sorted(keys)))
    if not {root, research} <= set(keys):
        return

    for name, fpr in pins.items():
        k = keys[fpr]
        check(k["validity"] not in ("r", "e"), f"{source}: {name} key not revoked or expired", k["validity"])
        check(not k["revocations"], f"{source}: {name} key has no revocation signature")
        check(k["caps"].startswith("c") and set(k["caps"]) & set("sea") == set(),
              f"{source}: {name} primary is certify-only", k["caps"])
        check_lifetime(f"{source}: {name} primary", k, now)

        for u in k["uids"]:
            check(not u["revocations"] and u["validity"] != "r", f"{source}: {name} uid {u['uid']} not revoked")
            selfsig = [s for s in u["sigs"] if s[0] == fpr and s[1].startswith("13")]
            check(selfsig and all(s[2] == "!" for s in selfsig), f"{source}: {name} uid self-signature valid")

        for s in k["subkeys"]:
            label = f"{source}: {name} subkey {s['fpr'][-16:]} [{s['caps']}]"
            check(s["validity"] != "r" and not s["revocations"], f"{label} not revoked")
            binding = [x for x in s["sigs"] if x[1].startswith("18")]
            check(binding and all(x[2] == "!" for x in binding), f"{label} binding signature valid")
            check_lifetime(label, s, now)

    usable = [s for s in keys[research]["subkeys"]
              if "s" in s["caps"] and s["validity"] not in ("r", "e") and not s["revocations"]
              and (not s["expires"] or int(s["expires"]) > now)]
    check(usable, f"{source}: research has a usable signing subkey")

    certs = [s for u in keys[research]["uids"] for s in u["sigs"]
             if s[0] == root and s[1][:2] in ("10", "11", "12", "13")]
    check(certs and all(s[2] == "!" for s in certs),
          f"{source}: research is certified by the Root Authority (sig!)", str(certs))


def main():
    pins = load_pins()
    check(set(pins) == {"root", "research"}, "pins file names root and research")

    repo_blobs = {name: path.read_bytes() for name, path in FILES.items()}
    repo = key_facts(repo_blobs.values())
    check_keys("repo", repo, pins)

    readme = README.read_text()
    for name, fpr in pins.items():
        check(grouped(fpr) in readme, f"profile README shows the {name} fingerprint")

    for host in HOSTS:
        blobs = {}
        try:
            for name, fpr in pins.items():
                blobs[name] = fetch(f"https://{host}/contacts/pgp/{fpr}.asc")
            page = fetch(f"https://{host}/contacts/").decode()
        except OSError as error:
            check(False, f"{host}: keys and contacts page downloaded", str(error))
            continue

        site = key_facts(blobs.values())
        check_keys(host, site, pins)

        same = describe(site) == describe(repo)
        check(same, f"{host}: key facts equal the repository")
        if not same:
            print(f"--- repo\n{describe(repo)}\n--- {host}\n{describe(site)}")

        for name, fpr in pins.items():
            if blobs[name] != repo_blobs[name]:
                report("INFO", f"{host}: {name}.asc differs byte-wise from the repository file")

        text = re.sub(r"\s+", " ", page)
        for name, fpr in pins.items():
            check(re.sub(r"\s+", " ", grouped(fpr)) in text, f"{host}: contacts page shows the {name} fingerprint")

    failed = results.count("FAIL")
    print(f"{failed} failed, {results.count('WARN')} warnings, {results.count('PASS')} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
