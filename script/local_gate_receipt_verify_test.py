#!/usr/bin/env python3
"""Tests for the trust store embedded in local-gate-receipt-verify.py (CORE-0505, CORE-0787)."""

import base64
import copy
import datetime as dt
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

VERIFIER_PATH = Path(__file__).resolve().parent / "local-gate-receipt-verify.py"
SPEC = importlib.util.spec_from_file_location("local_gate_receipt_verify", VERIFIER_PATH)
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)

CURRENT = "2026-12-12.1"
PREVIOUS = "2026-12-11.1"
BOOTSTRAP = "2026-07-28.1"
ISSUER_ID = "beamfall-mac-operator"
ISSUER_KEY_ID = "beamfall-mac-operator-2026-12"
SCOPE_ID = "android-ui-release-gate"
RELAY_SCOPE_ID = "relay-release-gate"
UPLOAD_ID = "beamfall-receipt-uploader"
UPLOAD_KEY_ID = "beamfall-receipt-uploader-2026-12"
ISSUER_PUBLIC_KEY = (
    "BLLwI9XamzlWhK5Hh5OYhCJXNnlgz6i59fd43EzfDe2aGjVfH7O3M-G-dRlZbgwP8OxX681_HUglikZPEQ-FXD0"
)
UPLOAD_PUBLIC_KEY = (
    "BKbfF3bhmXlGM8SociUMu0w5VFeijGbBbhsAHe1GX75IdjaAya0RBOrfFdDMO5InxYVlaDhegfKZyLFgQYQYhqw"
)
# Throwaway scalar for tests only. It is not enrolled anywhere.
TEST_SCALAR = int.from_bytes(hashlib.sha256(b"CORE-0505 unenrolled test key").digest(), "big")
ENDED_AT = dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=dt.timezone.utc)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def public_key_text(scalar: int) -> str:
    x, y = verifier.scalar_multiply(scalar, verifier.P256_G)
    return b64url(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))


def der_integer(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def sign(scalar: int, message: bytes) -> str:
    n = verifier.P256_N
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    nonce = int.from_bytes(
        hashlib.sha256(scalar.to_bytes(32, "big") + message).digest(), "big"
    ) % (n - 1) + 1
    r = verifier.scalar_multiply(nonce, verifier.P256_G)[0] % n
    s = pow(nonce, -1, n) * (digest + r * scalar) % n
    if s > n // 2:
        s = n - s
    body = der_integer(r) + der_integer(s)
    return b64url(b"\x30" + bytes([len(body)]) + body)


def timestamp(value: dt.datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def expected_tuple(**overrides):
    expected = {
        "repository": "beamfall/android-ui",
        "commit": "1" * 40,
        "tree": "2" * 40,
        "command": ["/usr/bin/make", "gate"],
        "outputSHA256": "3" * 64,
        "result": "success",
        "host": {"os": "Darwin 27.2.0 arm64", "architecture": "arm64", "hardware": "Mac16,1"},
        "toolchain": "test toolchain",
        "issuerId": ISSUER_ID,
        "issuerScope": SCOPE_ID,
        "policyVersion": CURRENT,
    }
    expected.update(overrides)
    return expected


def signed_receipt(scalar: int, expected, ended: dt.datetime = ENDED_AT) -> bytes:
    receipt = dict(expected)
    receipt.update(
        {
            "schemaVersion": verifier.RECEIPT_VERSION,
            "startedAt": timestamp(ended - dt.timedelta(minutes=20)),
            "endedAt": timestamp(ended),
            "keyId": ISSUER_KEY_ID,
        }
    )
    receipt["signature"] = sign(scalar, verifier.canonical_json(receipt))
    return verifier.canonical_json(receipt, newline=True)


def current_policy(registry):
    return verifier.find_unique(registry["policies"], "policyVersion", CURRENT, "policy")


class EmbeddedTrustStoreTest(unittest.TestCase):
    def test_registry_and_revocations_validate_and_are_provisioned(self):
        registry = verifier.validate_policy(verifier.ISSUER_REGISTRY)
        verifier.require_provisioned_trust_store(registry)
        revocations = verifier.validate_revocations(verifier.REVOCATIONS)
        self.assertEqual(registry["currentPolicyVersion"], CURRENT)
        self.assertEqual(revocations["policyVersion"], CURRENT)
        self.assertEqual(revocations["issuers"], [])
        self.assertEqual(revocations["keys"], [])
        self.assertEqual(revocations["receiptDigests"], [])

    def test_previous_policy_is_retained_unchanged(self):
        previous = verifier.find_unique(
            verifier.ISSUER_REGISTRY["policies"], "policyVersion", PREVIOUS, "policy"
        )
        self.assertEqual(
            [scope["scopeId"] for scope in previous["issuers"][0]["scopes"]], [SCOPE_ID]
        )
        self.assertEqual(previous["issuers"][0]["keys"][0]["publicKey"], ISSUER_PUBLIC_KEY)

    def test_bootstrap_snapshot_is_retained_unchanged(self):
        bootstrap = verifier.find_unique(
            verifier.ISSUER_REGISTRY["policies"], "policyVersion", BOOTSTRAP, "policy"
        )
        self.assertEqual(bootstrap["issuers"], [])
        self.assertEqual(bootstrap["uploadAuthorities"], [])
        self.assertEqual(len(verifier.ISSUER_REGISTRY["policies"]), 3)

    def test_enrolled_identities_are_exact(self):
        policy = current_policy(verifier.ISSUER_REGISTRY)
        self.assertEqual(
            (policy["maxAgeSeconds"], policy["maxGateDurationSeconds"], policy["clockSkewSeconds"]),
            (604800, 14400, 300),
        )
        self.assertEqual([issuer["issuerId"] for issuer in policy["issuers"]], [ISSUER_ID])
        issuer = policy["issuers"][0]
        self.assertEqual(
            [(key["keyId"], key["publicKey"]) for key in issuer["keys"]],
            [(ISSUER_KEY_ID, ISSUER_PUBLIC_KEY)],
        )
        self.assertEqual(
            issuer["scopes"],
            [
                {
                    "scopeId": SCOPE_ID,
                    "repositories": ["beamfall/android-ui"],
                    "commands": [["/usr/bin/make", "gate"]],
                },
                {
                    "scopeId": RELAY_SCOPE_ID,
                    "repositories": ["beamfall/relay"],
                    "commands": [["/usr/bin/make", "gate"]],
                },
            ],
        )
        self.assertEqual(issuer["allowedUploadAuthorityIds"], [UPLOAD_ID])
        self.assertEqual([item["authorityId"] for item in policy["uploadAuthorities"]], [UPLOAD_ID])
        self.assertEqual(
            [(key["keyId"], key["publicKey"]) for key in policy["uploadAuthorities"][0]["keys"]],
            [(UPLOAD_KEY_ID, UPLOAD_PUBLIC_KEY)],
        )
        self.assertNotEqual(
            verifier.decode_public_key(ISSUER_PUBLIC_KEY),
            verifier.decode_public_key(UPLOAD_PUBLIC_KEY),
        )

    def test_preflight_accepts_only_the_enrolled_scope(self):
        registry = verifier.validate_policy(verifier.ISSUER_REGISTRY)
        revocations = verifier.validate_revocations(verifier.REVOCATIONS)
        verifier.preflight_expected(expected_tuple(), registry, revocations)
        verifier.preflight_expected(
            expected_tuple(repository="beamfall/relay", issuerScope=RELAY_SCOPE_ID),
            registry,
            revocations,
        )
        refused = {
            "relay receipt claiming the android-ui scope": expected_tuple(
                repository="beamfall/relay"
            ),
            "android-ui receipt claiming the relay scope": expected_tuple(
                issuerScope=RELAY_SCOPE_ID
            ),
            "relay scope with a non-gate command": expected_tuple(
                repository="beamfall/relay",
                issuerScope=RELAY_SCOPE_ID,
                command=["/usr/bin/make", "gate-fast"],
            ),
            "repository is outside issuer scope": expected_tuple(repository="beamfall/core"),
            "command is outside issuer scope": expected_tuple(
                command=["/usr/bin/make", "gate-fast"]
            ),
            "unknown issuer scope": expected_tuple(issuerScope="core-release-gate"),
            "unknown issuer": expected_tuple(issuerId="someone-else"),
            "unknown retained policy version": expected_tuple(policyVersion=BOOTSTRAP),
        }
        for message, expected in refused.items():
            with self.subTest(message):
                with self.assertRaises(verifier.VerificationError):
                    verifier.preflight_expected(expected, registry, revocations)

    def test_unenrolled_key_is_refused_under_enrolled_identity(self):
        expected = expected_tuple()
        receipt = signed_receipt(TEST_SCALAR, expected)
        now = ENDED_AT + dt.timedelta(minutes=1)
        with self.assertRaisesRegex(verifier.VerificationError, "signature is invalid"):
            verifier.verify_receipt(
                receipt, expected, verifier.ISSUER_REGISTRY, verifier.REVOCATIONS, now
            )

    def test_same_receipt_verifies_when_its_key_is_enrolled(self):
        registry = copy.deepcopy(verifier.ISSUER_REGISTRY)
        current_policy(registry)["issuers"][0]["keys"][0]["publicKey"] = public_key_text(
            TEST_SCALAR
        )
        expected = expected_tuple()
        receipt = signed_receipt(TEST_SCALAR, expected)
        result = verifier.verify_receipt(
            receipt, expected, registry, verifier.REVOCATIONS, ENDED_AT + dt.timedelta(minutes=1)
        )
        self.assertTrue(result["authorized"])
        self.assertEqual(result["repository"], "beamfall/android-ui")

    def test_relay_scope_receipt_verifies_and_cross_scope_is_refused(self):
        registry = copy.deepcopy(verifier.ISSUER_REGISTRY)
        current_policy(registry)["issuers"][0]["keys"][0]["publicKey"] = public_key_text(
            TEST_SCALAR
        )
        now = ENDED_AT + dt.timedelta(minutes=1)
        expected = expected_tuple(repository="beamfall/relay", issuerScope=RELAY_SCOPE_ID)
        result = verifier.verify_receipt(
            signed_receipt(TEST_SCALAR, expected), expected, registry, verifier.REVOCATIONS, now
        )
        self.assertTrue(result["authorized"])
        self.assertEqual(result["repository"], "beamfall/relay")
        for crossed in (
            expected_tuple(repository="beamfall/relay"),
            expected_tuple(issuerScope=RELAY_SCOPE_ID),
            expected_tuple(repository="beamfall/relay", issuerScope="unknown-release-gate"),
        ):
            with self.subTest(crossed["repository"], scope=crossed["issuerScope"]):
                with self.assertRaises(verifier.VerificationError):
                    verifier.verify_receipt(
                        signed_receipt(TEST_SCALAR, crossed),
                        crossed,
                        registry,
                        verifier.REVOCATIONS,
                        now,
                    )

    def test_receipt_before_key_validity_is_refused(self):
        registry = copy.deepcopy(verifier.ISSUER_REGISTRY)
        current_policy(registry)["issuers"][0]["keys"][0]["publicKey"] = public_key_text(
            TEST_SCALAR
        )
        expected = expected_tuple()
        ended = dt.datetime(2026, 12, 10, 23, 0, 0, tzinfo=dt.timezone.utc)
        early = signed_receipt(TEST_SCALAR, expected, ended)
        with self.assertRaisesRegex(verifier.VerificationError, "not valid at receipt endedAt"):
            verifier.verify_receipt(
                early, expected, registry, verifier.REVOCATIONS, ended + dt.timedelta(minutes=1)
            )

    def test_cli_denies_unenrolled_signature(self):
        expected = expected_tuple()
        with tempfile.TemporaryDirectory() as directory:
            receipt_path = Path(directory) / "receipt.json"
            expected_path = Path(directory) / "expected.json"
            receipt_path.write_bytes(signed_receipt(TEST_SCALAR, expected))
            expected_path.write_bytes(verifier.canonical_json(expected))
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(VERIFIER_PATH),
                    "--receipt",
                    str(receipt_path),
                    "--expected",
                    str(expected_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn("unprovisioned", completed.stderr)
        self.assertIn("local-gate-receipt: denied:", completed.stderr)


if __name__ == "__main__":
    unittest.main()
