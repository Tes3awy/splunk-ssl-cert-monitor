#!/usr/bin/env python3
"""
Live TLS integration test suite for TA-cert-monitor against https://badssl.com/.

Validates check_endpoint_certificate() across:
1. Valid cryptographic baselines (SHA-256/384/512, ECC-256, RSA-4096)
2. Certificate validation failures (verify_cert=False vs verify_cert=True)
3. Edge-case X.509 certificate structures (no CN, empty Subject, 1000 SANs)
4. Legacy & modern TLS protocol negotiation (audit_legacy_protocols=True)

Run on demand:
    pytest tests/test_badssl_integration.py -m integration -v -s
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import sys
import time
import types
import warnings
from typing import Iterable

# Pre-import native cryptography and Splunk SDK modules from the active Python
# environment before cert_checker_helper prepends package/lib to sys.path.
import cryptography.hazmat.backends  # noqa: F401
import cryptography.x509  # noqa: F401
import pytest
from solnlib import log as solnlib_log

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO_ROOT, "TA-cert-monitor", "package", "bin")
LIB_DIR = os.path.join(REPO_ROOT, "TA-cert-monitor", "package", "lib")

if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)
if LIB_DIR not in sys.path:
    sys.path.append(LIB_DIR)

# Stub import_declare_test and Splunk-home-dependent file logger for standalone pytest runs.
sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))
_test_logger = logging.getLogger("ta-cert-monitor-badssl-integration")
_test_logger.addHandler(logging.NullHandler())
_test_logger.propagate = False
solnlib_log.Logs.get_logger = lambda self, name: _test_logger
solnlib_log.Logs.set_context = lambda self, **kwargs: None

import cert_checker_helper as helper  # noqa: E402

pytestmark = pytest.mark.integration

DEFAULT_TIMEOUT = 12.0
INTER_PROBE_DELAY_SEC = 0.4
MAX_TRANSIENT_RETRIES = 3

REQUIRED_RECORD_KEYS = {
    "dest",
    "dest_port",
    "sni",
    "time",
    "status",
    "days_remaining",
    "san_list",
    "san_count",
    "has_wildcard_san",
    "negotiated_tls_version",
    "cipher",
    "signature_algorithm",
    "fingerprint_sha256",
    "issuer",
    "issuer_cn",
    "subject",
    "subject_cn",
    "serial_number",
    "valid_from",
    "valid_to",
    "is_self_signed",
    "revocation_status",
    "revocation_reason",
    "error",
    "legacy_protocols_supported",
    "has_legacy_tls",
    "security_compliance_status",
}


@dataclasses.dataclass(frozen=True)
class BadSSLCase:
    id: str
    host: str
    port: int = 443
    verify_cert: bool = True
    audit_legacy_protocols: bool = False
    expected_status: str = "VALID"
    allow_upstream_expired: bool = False
    expected_self_signed: bool | None = False
    expected_days_sign: str = "positive"  # "positive" | "negative" | "none"
    expect_subject_cn: bool | None = True  # True=present, False=None, None=unparsed
    expect_empty_subject: bool = False
    min_san_count: int = 1
    exact_san_count: int | None = None
    expected_sig_algs: tuple[str, ...] = ("sha256",)
    expected_tls_versions: tuple[str, ...] = ("TLSv1.2", "TLSv1.3")
    expected_has_legacy_tls: bool = False
    is_revocation_case: bool = False


@dataclasses.dataclass
class SummaryRow:
    endpoint: str
    verify_cert: bool
    expected_status: str
    actual_status: str
    tls_version: str
    passed: bool
    note: str = ""


_SUMMARY_ROWS: list[SummaryRow] = []


def _format_summary_table(rows: Iterable[SummaryRow]) -> str:
    lines = [
        "",
        "### BadSSL Live Integration Summary",
        "",
        "| FQDN:Port | verify_cert | Expected Status | Actual Status | TLS Version | Pass/Fail |",
        "| :--- | :---: | :--- | :--- | :--- | :---: |",
    ]
    for row in rows:
        verdict = "PASS" if row.passed else "FAIL"
        if row.note:
            verdict = f"{verdict} ({row.note})"
        lines.append(
            f"| `{row.endpoint}` | `{row.verify_cert}` | `{row.expected_status}` | "
            f"`{row.actual_status}` | `{row.tls_version}` | {verdict} |"
        )
    lines.append("")
    return "\n".join(lines)


@pytest.fixture(scope="module", autouse=True)
def _badssl_summary_reporter():
    _SUMMARY_ROWS.clear()
    yield
    if _SUMMARY_ROWS:
        print(_format_summary_table(_SUMMARY_ROWS))


def _is_transient_network_drop(record: dict) -> bool:
    """Detects upstream rate-limit TCP resets or transient packet drops from badssl.com."""
    status = record.get("status")
    err = str(record.get("error") or "")
    if status == "TIMEOUT":
        return True
    if status == "ERROR" and (
        "10054" in err
        or "ConnectionResetError" in err
        or "forcibly closed" in err
        or "Connection reset by peer" in err
        or "EOF occurred in violation of protocol" in err
    ):
        return True
    return False


def _probe_with_transient_retry(case: BadSSLCase) -> dict:
    time.sleep(INTER_PROBE_DELAY_SEC)
    record: dict = {}
    for attempt in range(1, MAX_TRANSIENT_RETRIES + 1):
        record = helper.check_endpoint_certificate(
            target_host=case.host,
            port=case.port,
            verify_cert=case.verify_cert,
            timeout=DEFAULT_TIMEOUT,
            audit_legacy_protocols=case.audit_legacy_protocols,
        )
        if not _is_transient_network_drop(record) or attempt == MAX_TRANSIENT_RETRIES:
            return record
        time.sleep(0.75 * attempt)
    return record


def _is_revocation_timeout_error(rev_status: str | None, rev_reason: str) -> bool:
    if rev_status != "ERROR":
        return False
    lowered = rev_reason.lower()
    return any(
        token in lowered
        for token in (
            "timed out",
            "timeout",
            "urlopen error",
            "connection",
            "temporary failure",
        )
    )


def _execute_and_assert(case: BadSSLCase) -> dict:
    endpoint_label = f"{case.host}:{case.port}"
    record = _probe_with_transient_retry(case)

    expected_label = (
        f"{case.expected_status} / EXPIRED"
        if case.allow_upstream_expired and case.expected_status == "VALID"
        else case.expected_status
    )

    row = SummaryRow(
        endpoint=endpoint_label,
        verify_cert=case.verify_cert,
        expected_status=expected_label,
        actual_status=str(record.get("status")),
        tls_version=str(record.get("negotiated_tls_version") or "N/A"),
        passed=False,
    )
    _SUMMARY_ROWS.append(row)

    mismatches: list[str] = []

    # 1. Every returned dict must be JSON-serializable and expose a uniform schema.
    try:
        serialized = json.dumps(record)
        if not isinstance(serialized, str) or len(serialized) <= 2:
            mismatches.append(
                "json.dumps(record) did not produce a valid JSON object string"
            )
    except Exception as exc:
        mismatches.append(f"Record is not JSON-serializable: {exc}")

    missing_keys = REQUIRED_RECORD_KEYS.difference(record.keys())
    if missing_keys:
        mismatches.append(f"Missing expected record keys: {sorted(missing_keys)}")

    rev_reason_str = str(record.get("revocation_reason") or "")
    if (
        "Non-200 response (200)" in rev_reason_str
        or "Non-200 HTTP response (200)" in rev_reason_str
    ):
        mismatches.append(f"Misleading HTTP 200 OCSP error reason: {rev_reason_str!r}")

    # 2. Revocation handling for revoked.badssl.com:443:
    #    Emit a clear warning (not a flaky crash) if the external OCSP/CRL responder times out.
    revocation_timed_out = False
    if case.is_revocation_case and record.get("status") != "UNTRUSTED_OR_EXPIRED":
        rev_status = record.get("revocation_status")
        if _is_revocation_timeout_error(rev_status, rev_reason_str):
            revocation_timed_out = True
            row.note = "revocation responder timeout"
            warnings.warn(
                f"External revocation responder timed out for {endpoint_label} "
                f"(verify_cert={case.verify_cert}): revocation_status={rev_status!r}, "
                f"reason={rev_reason_str!r}",
                UserWarning,
                stacklevel=2,
            )
        elif rev_status != "REVOKED":
            row.note = f"revocation_status={rev_status}"
            mismatches.append(
                f"revocation_status: expected 'REVOKED', got {rev_status!r} "
                f"(revocation_reason={rev_reason_str!r})"
            )

    # 3. Expected status & days_remaining sign checks.
    days = record.get("days_remaining")
    actual_status = record.get("status")

    if revocation_timed_out and case.expected_status == "REVOKED":
        if actual_status not in (
            "REVOKED",
            "VALID",
            "EXPIRING_WARNING",
            "EXPIRING_CRITICAL",
        ):
            mismatches.append(
                f"status during revocation timeout: unexpected {actual_status!r}"
            )
    elif case.allow_upstream_expired and actual_status == "EXPIRED":
        row.note = "upstream BadSSL cert expired"
        if not (isinstance(days, (int, float)) and days < 0):
            mismatches.append(
                f"days_remaining for EXPIRED cert: expected < 0, got {days!r}"
            )
    else:
        if actual_status != case.expected_status:
            mismatches.append(
                f"status: expected {case.expected_status!r}, got {actual_status!r} "
                f"(days_remaining={days!r}, "
                f"revocation_status={record.get('revocation_status')!r}, "
                f"revocation_reason={record.get('revocation_reason')!r}, "
                f"error={record.get('error')!r})"
            )
        if case.expected_days_sign == "positive":
            if not (isinstance(days, (int, float)) and days > 0):
                mismatches.append(f"days_remaining: expected > 0, got {days!r}")
        elif case.expected_days_sign == "negative":
            if not (isinstance(days, (int, float)) and days < 0):
                mismatches.append(f"days_remaining: expected < 0, got {days!r}")
        elif case.expected_days_sign == "none":
            if days is not None:
                mismatches.append(f"days_remaining: expected None, got {days!r}")

    # 4. Self-signed check.
    if case.expected_self_signed is None:
        if record.get("is_self_signed") is not None:
            mismatches.append(
                f"is_self_signed: expected None, got {record.get('is_self_signed')!r}"
            )
    elif record.get("is_self_signed") is not case.expected_self_signed:
        mismatches.append(
            f"is_self_signed: expected {case.expected_self_signed}, "
            f"got {record.get('is_self_signed')!r}"
        )

    # 5. subject_cn, subject, and san_count checks.
    if case.expect_subject_cn is True:
        cn = record.get("subject_cn")
        if not (isinstance(cn, str) and cn.endswith("badssl.com")):
            mismatches.append(f"subject_cn: expected '*badssl.com', got {cn!r}")
    elif case.expect_subject_cn is False:
        if record.get("subject_cn") is not None:
            mismatches.append(
                f"subject_cn: expected None, got {record.get('subject_cn')!r}"
            )
    else:
        if record.get("subject_cn") is not None:
            mismatches.append(
                f"subject_cn: expected None, got {record.get('subject_cn')!r}"
            )

    if case.expect_empty_subject and record.get("subject") != "":
        mismatches.append(
            f"subject: expected empty string '', got {record.get('subject')!r}"
        )

    if case.exact_san_count is not None:
        if record.get("san_count") != case.exact_san_count:
            mismatches.append(
                f"san_count: expected {case.exact_san_count}, got {record.get('san_count')!r}"
            )
    elif record.get("san_count", 0) < case.min_san_count:
        mismatches.append(
            f"san_count: expected >= {case.min_san_count}, got {record.get('san_count')!r}"
        )

    # 6. signature_algorithm check.
    if case.expected_sig_algs:
        if record.get("signature_algorithm") not in case.expected_sig_algs:
            mismatches.append(
                f"signature_algorithm: expected one of {case.expected_sig_algs}, "
                f"got {record.get('signature_algorithm')!r}"
            )
    elif record.get("signature_algorithm") is not None:
        mismatches.append(
            f"signature_algorithm: expected None, got {record.get('signature_algorithm')!r}"
        )

    # 7. negotiated_tls_version and has_legacy_tls checks.
    if case.expected_tls_versions:
        if record.get("negotiated_tls_version") not in case.expected_tls_versions:
            mismatches.append(
                f"negotiated_tls_version: expected one of {case.expected_tls_versions}, "
                f"got {record.get('negotiated_tls_version')!r}"
            )
    elif record.get("negotiated_tls_version") is not None:
        mismatches.append(
            f"negotiated_tls_version: expected None, got {record.get('negotiated_tls_version')!r}"
        )

    if record.get("has_legacy_tls") is not case.expected_has_legacy_tls:
        mismatches.append(
            f"has_legacy_tls: expected {case.expected_has_legacy_tls}, "
            f"got {record.get('has_legacy_tls')!r} "
            f"(legacy_protocols_supported={record.get('legacy_protocols_supported')!r})"
        )

    if mismatches:
        formatted = "\n  - ".join(mismatches)
        pytest.fail(
            f"{endpoint_label} (verify_cert={case.verify_cert}, "
            f"audit_legacy={case.audit_legacy_protocols}) had {len(mismatches)} mismatch(es):\n"
            f"  - {formatted}",
            pytrace=False,
        )

    row.passed = True
    return record


# ---------------------------------------------------------------------------
# 1. Valid & Signature-Algorithm Baselines
#    Note: sha384.badssl.com and sha512.badssl.com use verify_cert=False with
#    allow_upstream_expired=True because BadSSL's DigiCert SHA-384/SHA-512 test
#    certificates are expired upstream, while still validating X.509 signature
#    hash parsing ('sha384' / 'sha512').
# ---------------------------------------------------------------------------
VALID_BASELINE_CASES = [
    BadSSLCase(
        id="badssl-root",
        host="badssl.com",
        expected_sig_algs=("sha256",),
    ),
    BadSSLCase(
        id="sha256",
        host="sha256.badssl.com",
        expected_sig_algs=("sha256",),
    ),
    BadSSLCase(
        id="sha384",
        host="sha384.badssl.com",
        verify_cert=False,
        allow_upstream_expired=True,
        expected_sig_algs=("sha384",),
    ),
    BadSSLCase(
        id="sha512",
        host="sha512.badssl.com",
        verify_cert=False,
        allow_upstream_expired=True,
        expected_sig_algs=("sha512",),
    ),
    BadSSLCase(
        id="ecc256",
        host="ecc256.badssl.com",
        expected_sig_algs=("sha256", "sha384"),
    ),
    BadSSLCase(
        id="rsa4096",
        host="rsa4096.badssl.com",
        expected_sig_algs=("sha256",),
    ),
]


@pytest.mark.integration
@pytest.mark.parametrize("case", VALID_BASELINE_CASES, ids=lambda c: c.id)
def test_badssl_valid_baselines(case: BadSSLCase):
    _execute_and_assert(case)


# ---------------------------------------------------------------------------
# 2. Certificate Failures (verify_cert=False vs verify_cert=True)
# ---------------------------------------------------------------------------
CERT_FAILURE_CASES = [
    # expired.badssl.com
    BadSSLCase(
        id="expired-verify-true",
        host="expired.badssl.com",
        verify_cert=True,
        expected_status="UNTRUSTED_OR_EXPIRED",
        expected_self_signed=None,
        expected_days_sign="none",
        expect_subject_cn=None,
        min_san_count=0,
        expected_sig_algs=(),
        expected_tls_versions=(),
    ),
    BadSSLCase(
        id="expired-verify-false",
        host="expired.badssl.com",
        verify_cert=False,
        expected_status="EXPIRED",
        expected_self_signed=False,
        expected_days_sign="negative",
        expected_sig_algs=("sha256",),
    ),
    # wrong.host.badssl.com
    BadSSLCase(
        id="wrong-host-verify-true",
        host="wrong.host.badssl.com",
        verify_cert=True,
        expected_status="UNTRUSTED_OR_EXPIRED",
        expected_self_signed=None,
        expected_days_sign="none",
        expect_subject_cn=None,
        min_san_count=0,
        expected_sig_algs=(),
        expected_tls_versions=(),
    ),
    BadSSLCase(
        id="wrong-host-verify-false",
        host="wrong.host.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
    ),
    # self-signed.badssl.com
    BadSSLCase(
        id="self-signed-verify-true",
        host="self-signed.badssl.com",
        verify_cert=True,
        expected_status="UNTRUSTED_OR_EXPIRED",
        expected_self_signed=None,
        expected_days_sign="none",
        expect_subject_cn=None,
        min_san_count=0,
        expected_sig_algs=(),
        expected_tls_versions=(),
    ),
    BadSSLCase(
        id="self-signed-verify-false",
        host="self-signed.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        expected_self_signed=True,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
    ),
    # untrusted-root.badssl.com
    BadSSLCase(
        id="untrusted-root-verify-true",
        host="untrusted-root.badssl.com",
        verify_cert=True,
        expected_status="UNTRUSTED_OR_EXPIRED",
        expected_self_signed=None,
        expected_days_sign="none",
        expect_subject_cn=None,
        min_san_count=0,
        expected_sig_algs=(),
        expected_tls_versions=(),
    ),
    BadSSLCase(
        id="untrusted-root-verify-false",
        host="untrusted-root.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
    ),
    # incomplete-chain.badssl.com
    BadSSLCase(
        id="incomplete-chain-verify-true",
        host="incomplete-chain.badssl.com",
        verify_cert=True,
        expected_status="UNTRUSTED_OR_EXPIRED",
        expected_self_signed=None,
        expected_days_sign="none",
        expect_subject_cn=None,
        min_san_count=0,
        expected_sig_algs=(),
        expected_tls_versions=(),
    ),
    BadSSLCase(
        id="incomplete-chain-verify-false",
        host="incomplete-chain.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
    ),
    # revoked.badssl.com
    BadSSLCase(
        id="revoked-verify-true",
        host="revoked.badssl.com",
        verify_cert=True,
        expected_status="REVOKED",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256", "sha384"),
        is_revocation_case=True,
    ),
    BadSSLCase(
        id="revoked-verify-false",
        host="revoked.badssl.com",
        verify_cert=False,
        expected_status="REVOKED",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256", "sha384"),
        is_revocation_case=True,
    ),
]


@pytest.mark.integration
@pytest.mark.parametrize("case", CERT_FAILURE_CASES, ids=lambda c: c.id)
def test_badssl_certificate_failures(case: BadSSLCase):
    _execute_and_assert(case)


# ---------------------------------------------------------------------------
# 3. Edge-Case X.509 Parsing
#    Note: BadSSL's static edge-case certificates (no-common-name, no-subject,
#    1000-sans) are expired upstream; allow_upstream_expired=True accepts
#    EXPIRED (or VALID if renewed) while enforcing strict X.509 field checks.
# ---------------------------------------------------------------------------
EDGE_X509_CASES = [
    BadSSLCase(
        id="no-common-name",
        host="no-common-name.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        allow_upstream_expired=True,
        expected_self_signed=False,
        expected_days_sign="positive",
        expect_subject_cn=False,
        min_san_count=1,
        expected_sig_algs=("sha256",),
    ),
    BadSSLCase(
        id="no-subject",
        host="no-subject.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        allow_upstream_expired=True,
        expected_self_signed=False,
        expected_days_sign="positive",
        expect_subject_cn=False,
        expect_empty_subject=True,
        min_san_count=1,
        expected_sig_algs=("sha256",),
    ),
    BadSSLCase(
        id="1000-sans",
        host="1000-sans.badssl.com",
        verify_cert=False,
        expected_status="VALID",
        allow_upstream_expired=True,
        expected_self_signed=False,
        expected_days_sign="positive",
        expect_subject_cn=True,
        exact_san_count=1000,
        expected_sig_algs=("sha256",),
    ),
]


@pytest.mark.integration
@pytest.mark.parametrize("case", EDGE_X509_CASES, ids=lambda c: c.id)
def test_badssl_edge_x509_parsing(case: BadSSLCase):
    _execute_and_assert(case)


# ---------------------------------------------------------------------------
# 4. TLS Protocol Negotiation (audit_legacy_protocols=True)
# ---------------------------------------------------------------------------
TLS_PROTOCOL_CASES = [
    BadSSLCase(
        id="tls-v1-0",
        host="tls-v1-0.badssl.com",
        port=1010,
        verify_cert=False,
        audit_legacy_protocols=True,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
        expected_tls_versions=("TLSv1", "TLSv1.0"),
        expected_has_legacy_tls=True,
    ),
    BadSSLCase(
        id="tls-v1-1",
        host="tls-v1-1.badssl.com",
        port=1011,
        verify_cert=False,
        audit_legacy_protocols=True,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
        expected_tls_versions=("TLSv1.1",),
        expected_has_legacy_tls=True,
    ),
    BadSSLCase(
        id="tls-v1-2",
        host="tls-v1-2.badssl.com",
        port=1012,
        verify_cert=False,
        audit_legacy_protocols=True,
        expected_status="VALID",
        expected_self_signed=False,
        expected_days_sign="positive",
        expected_sig_algs=("sha256",),
        expected_tls_versions=("TLSv1.2",),
        expected_has_legacy_tls=False,
    ),
]


@pytest.mark.integration
@pytest.mark.parametrize("case", TLS_PROTOCOL_CASES, ids=lambda c: c.id)
def test_badssl_tls_protocol_negotiation(case: BadSSLCase):
    _execute_and_assert(case)
