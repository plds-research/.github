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

    def make(self, certify=True, past=None):
        """past: a --faked-system-time value; everything is created at that moment."""
        at = ["--faked-system-time", past] if past else []
        self.run(*at, "--quick-gen-key", ROOT_UID, "ed25519", "cert", "5y")
        self.run(*at, "--quick-gen-key", RESEARCH_UID, "ed25519", "cert", "5y")
        self.run(*at, "--quick-add-key", self.fpr(RESEARCH_UID), "ed25519", "sign", "2y")
        if certify:
            self.run(*at, "--default-key", self.fpr(ROOT_UID), "--quick-sign-key", self.fpr(RESEARCH_UID))
        return self

    def export(self):
        return [subprocess.run(self.gpg + ["--armor", "--export", self.fpr(uid)], check=True,
                               capture_output=True).stdout for uid in (ROOT_UID, RESEARCH_UID)]

    def pins(self):
        return {"root": self.fpr(ROOT_UID), "research": self.fpr(RESEARCH_UID)}


def failures(source_keys, pins):
    check.results.clear()
    check.check_keys("t", source_keys, pins)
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
        self.assertEqual(failures(check.key_facts(k.export()), k.pins()), 0)

    def test_missing_root_certification_fails(self):
        k = self.keys.make(certify=False)
        self.assertGreater(failures(check.key_facts(k.export()), k.pins()), 0)

    def test_revoked_subkey_fails(self):
        k = self.keys.make()
        sub = k.subkeys(RESEARCH_UID)[0]
        k.run("--command-fd", "0", "--edit-key", k.fpr(RESEARCH_UID), input=f"key {sub}\nrevkey\ny\n0\n\ny\nsave\n")
        self.assertGreater(failures(check.key_facts(k.export()), k.pins()), 0)

    def test_expired_subkey_fails(self):
        past = time.strftime("%Y%m%dT%H%M%S!", time.gmtime(time.time() - 30 * 86400))
        k = self.keys.make(past=past)
        k.run("--faked-system-time", past, "--quick-add-key", k.fpr(RESEARCH_UID), "ed25519", "sign", "1d")
        self.assertGreater(failures(check.key_facts(k.export()), k.pins()), 0)

    def test_revoked_root_fails(self):
        k = self.keys.make()
        # GnuPG writes a revocation certificate on key creation; its armor line is masked with a colon.
        rev = Path(self.tmp.name, "openpgp-revocs.d", k.fpr(ROOT_UID) + ".rev").read_text()
        k.run("--import", input=rev.replace(":-----BEGIN", "-----BEGIN"))
        self.assertGreater(failures(check.key_facts(k.export()), k.pins()), 0)

    def test_wrong_pin_fails(self):
        k = self.keys.make()
        pins = dict(k.pins(), root="0" * 40)
        self.assertGreater(failures(check.key_facts(k.export()), pins), 0)

    def test_extra_subkey_on_one_side_is_a_difference(self):
        k = self.keys.make()
        before = check.describe(check.key_facts(k.export()))
        k.run("--quick-add-key", k.fpr(RESEARCH_UID), "ed25519", "sign", "2y")
        after = check.describe(check.key_facts(k.export()))
        self.assertNotEqual(before, after)

    def test_grouped_matches_gpg(self):
        self.assertEqual(check.grouped("CA6CA0B57148A292895B82993C56514521AE51F5"),
                         "CA6C A0B5 7148 A292 895B  8299 3C56 5145 21AE 51F5")


if __name__ == "__main__":
    sys.exit(unittest.main())
