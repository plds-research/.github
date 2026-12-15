#!/usr/bin/env python3
"""Negative and positive cases for check-openpgp.py, on throwaway keys made in a temporary GnuPG home.

Run: python3 -I scripts/test_check_openpgp.py
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("check", Path(__file__).with_name("check-openpgp.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

ROOT_UID = "Test Root <root@example.invalid>"
RESEARCH_UID = "Test Research <research@example.invalid>"
NAMES = {"s": "sign", "a": "authenticate", "c": "certify", "e": "encrypt"}


def past(days):
    return time.strftime("%Y%m%dT%H%M%S!", time.gmtime(time.time() - days * 86400))


def iso(value):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(value)))


class Keys:
    """A root and a research key in an isolated home; exported as armored blobs on demand."""

    def __init__(self, home):
        self.home = home
        self.gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]

    def run(self, *args, **kwargs):
        return subprocess.run(self.gpg + list(args), check=True, capture_output=True, text=True, **kwargs).stdout

    def fpr(self, uid):
        out = self.run("--with-colons", "--list-keys", uid)
        return next(line.split(":")[9] for line in out.splitlines() if line.startswith("fpr"))

    def subkeys(self, uid):
        out = self.run("--with-colons", "--fixed-list-mode", "--list-keys", uid).splitlines()
        return [out[i + 1].split(":")[9] for i, line in enumerate(out) if line.startswith("sub")]

    def make(self, certify=True, at=None, auth=False):
        """at: a --faked-system-time value; everything is created at that moment."""
        t = ["--faked-system-time", at] if at else []
        self.run(*t, "--quick-gen-key", ROOT_UID, "ed25519", "cert", "5y")
        self.run(*t, "--quick-gen-key", RESEARCH_UID, "ed25519", "cert", "5y")
        self.add("sign", "2y", at)
        if auth:
            self.add("auth", "2y", at)
        if certify:
            self.run(*t, "--default-key", self.fpr(ROOT_UID), "--quick-sign-key", self.fpr(RESEARCH_UID))
        return self

    def add(self, usage, expiry, at=None):
        t = ["--faked-system-time", at] if at else []
        self.run(*t, "--quick-add-key", self.fpr(RESEARCH_UID), "ed25519", usage, expiry)
        return self.subkeys(RESEARCH_UID)[-1]

    def revoke_subkey(self, sub):
        index = self.subkeys(RESEARCH_UID).index(sub) + 1
        self.run("--command-fd", "0", "--edit-key", self.fpr(RESEARCH_UID),
                 input=f"key {index}\nrevkey\ny\n0\n\ny\nsave\n")

    def export(self):
        return [subprocess.run(self.gpg + ["--armor", "--export", self.fpr(uid)], check=True,
                               capture_output=True).stdout for uid in (ROOT_UID, RESEARCH_UID)]

    def pins(self):
        return {"root": self.fpr(ROOT_UID), "research": self.fpr(RESEARCH_UID)}

    def facts(self):
        return check.key_facts(self.export())


def registry(facts, pins, pairs):
    """A registry built from the certificate itself; pairs maps a subkey fingerprint to its pair name."""
    now = int(time.time())
    keys = []
    for name, fpr in pins.items():
        k = facts[fpr]
        subs = []
        for s in k["subkeys"]:
            status = "revoked" if check.revoked(s) else "expired" if check.expired(s, now) else "active"
            subs.append({"fingerprint": s["fpr"], "pair": pairs.get(s["fpr"]), "created": iso(s["created"]),
                         "expires": iso(s["expires"]), "status": status,
                         "capabilities": [NAMES[c] for c in s["caps"]]})
        entry = {"name": name, "fingerprint": fpr, "created": iso(k["created"]), "expires": iso(k["expires"]),
                 "capabilities": ["certify"], "subkeys": subs,
                 "certified_by": [{"fingerprint": pins["root"], "signature_class": "0x10"}] if name == "research"
                 else []}
        if name == "research":
            entry["pairs"] = [{"name": p, "role": "working", "required_capabilities": ["sign", "authenticate"]}
                              for p in sorted(set(pairs.values()) - {None})]
        keys.append(entry)
    return {"keys": keys}


def failures(facts, pins, reg=None):
    check.results.clear()
    check.check_keys("t", facts, pins, reg)
    return check.results.count("FAIL")


class CheckKeys(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.keys = Keys(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_good_set_passes(self):
        k = self.keys.make()
        self.assertEqual(failures(k.facts(), k.pins()), 0)

    def test_missing_root_certification_fails(self):
        k = self.keys.make(certify=False)
        self.assertGreater(failures(k.facts(), k.pins()), 0)

    def test_revoked_only_signing_subkey_fails(self):
        k = self.keys.make()
        k.revoke_subkey(k.subkeys(RESEARCH_UID)[0])
        self.assertGreater(failures(k.facts(), k.pins()), 0)

    def test_expired_only_signing_subkey_fails(self):
        at = past(30)
        k = self.keys.make(at=at)
        k.revoke_subkey(k.subkeys(RESEARCH_UID)[0])
        k.add("sign", "1d", at)
        self.assertGreater(failures(k.facts(), k.pins()), 0)

    def test_historical_expired_subkey_is_not_a_failure(self):
        at = past(30)
        k = self.keys.make(at=at)
        k.add("sign", "1d", at)
        self.assertEqual(failures(k.facts(), k.pins()), 0)
        self.assertIn("INFO", check.results)

    def test_revoked_root_fails(self):
        k = self.keys.make()
        # GnuPG writes a revocation certificate on key creation; its armor line is masked with a colon.
        rev = Path(self.tmp.name, "openpgp-revocs.d", k.fpr(ROOT_UID) + ".rev").read_text()
        k.run("--import", input=rev.replace(":-----BEGIN", "-----BEGIN"))
        self.assertGreater(failures(k.facts(), k.pins()), 0)

    def test_wrong_pin_fails(self):
        k = self.keys.make()
        self.assertGreater(failures(k.facts(), dict(k.pins(), root="0" * 40)), 0)


class CheckRegistry(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.k = Keys(self.tmp.name).make(auth=True)
        self.pairs = dict.fromkeys(self.k.subkeys(RESEARCH_UID), "A")

    def tearDown(self):
        self.tmp.cleanup()

    def test_matching_registry_passes(self):
        facts = self.k.facts()
        self.assertEqual(failures(facts, self.k.pins(), registry(facts, self.k.pins(), self.pairs)), 0)

    def test_status_mismatch_fails(self):
        facts = self.k.facts()
        reg = registry(facts, self.k.pins(), self.pairs)
        self.k.revoke_subkey(self.k.subkeys(RESEARCH_UID)[1])  # registry still says active
        self.k.add("auth", "2y")
        reg["keys"][1]["subkeys"].append(registry(self.k.facts(), self.k.pins(), {})["keys"][1]["subkeys"][-1])
        self.assertGreater(failures(self.k.facts(), self.k.pins(), reg), 0)

    def test_revoked_subkey_recorded_in_registry_passes(self):
        old_auth = self.k.subkeys(RESEARCH_UID)[1]
        self.k.revoke_subkey(old_auth)
        new_auth = self.k.add("auth", "2y")
        pairs = dict(self.pairs, **{new_auth: "A"})
        pairs[old_auth] = None
        facts = self.k.facts()
        self.assertEqual(failures(facts, self.k.pins(), registry(facts, self.k.pins(), pairs)), 0)

    def test_pair_without_required_capability_fails(self):
        self.k.revoke_subkey(self.k.subkeys(RESEARCH_UID)[1])  # the pair's only auth subkey
        facts = self.k.facts()
        self.assertGreater(failures(facts, self.k.pins(), registry(facts, self.k.pins(), self.pairs)), 0)

    def test_unlisted_subkey_fails(self):
        facts = self.k.facts()
        reg = registry(facts, self.k.pins(), self.pairs)
        self.k.add("sign", "2y")
        self.assertGreater(failures(self.k.facts(), self.k.pins(), reg), 0)

    def test_wrong_expiry_fails(self):
        facts = self.k.facts()
        reg = registry(facts, self.k.pins(), self.pairs)
        reg["keys"][1]["subkeys"][0]["expires"] = "2099-01-01T00:00:00Z"
        self.assertGreater(failures(facts, self.k.pins(), reg), 0)


class Channels(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.k = Keys(self.tmp.name).make()

    def tearDown(self):
        self.tmp.cleanup()

    def test_extra_subkey_on_one_side_is_a_difference(self):
        before = check.describe(self.k.facts())
        self.k.add("sign", "2y")
        self.assertNotEqual(before, check.describe(self.k.facts()))

    def test_no_root_cert_profile_ignores_only_the_root_certification(self):
        pins = self.k.pins()
        certified = self.k.facts()[pins["research"]]
        # export-minimal keeps only the self-signatures, as keys.openpgp.org does without attestation.
        minimal = subprocess.run(self.k.gpg + ["--export", "--export-options", "export-minimal", pins["research"]],
                                 check=True, capture_output=True).stdout
        stripped = check.key_facts([self.k.export()[0], minimal])[pins["research"]]
        self.assertNotEqual(check.describe_key(certified), check.describe_key(stripped))
        self.assertEqual(check.describe_key(certified, drop_signer=pins["root"]),
                         check.describe_key(stripped, drop_signer=pins["root"]))


class Helpers(unittest.TestCase):

    def test_grouped_matches_gpg(self):
        self.assertEqual(check.grouped("CA6CA0B57148A292895B82993C56514521AE51F5"),
                         "CA6C A0B5 7148 A292 895B  8299 3C56 5145 21AE 51F5")

    def test_wkd_url_matches_gpg_wks_client(self):
        # Hashes printed by gpg-wks-client --print-wkd-hash.
        self.assertTrue(check.wkd_url("root@plds.lv").endswith("/hu/5t5quhgyybze9rc6bteia3s5zehaf7hf?l=root"))
        self.assertTrue(check.wkd_url("research@plds.lv").endswith("/hu/ft79dp5zospzn3d5djj6714ry8e9uzji?l=research"))


if __name__ == "__main__":
    sys.exit(unittest.main())
