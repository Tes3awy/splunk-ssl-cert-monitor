#!/usr/bin/env python3
"""
Standalone benchmark for TA-cert-monitor's concurrent stream_events() pipeline.

Mocks 100 endpoint stanzas (healthy, expiring, expired, self-signed, OCSP GOOD,
OCSP REVOKED, OCSP timeouts, TCP timeouts, and TCP connection refusals) at the
socket/HTTP boundary so the full X.509 parsing, OCSP request/response handling,
LRU issuer caching, legacy TLS probing, and XML EventWriter paths execute.

Usage:
    python tests/bench_probe.py
"""

from __future__ import annotations

import argparse
import cProfile
import datetime
import io
import logging
import os
import pstats
import socket
import ssl
import sys
import threading
import time
import tracemalloc
import types
import urllib.request
from unittest import mock

# Pre-import native cryptography and Splunk SDK packages from the active Python
# environment before cert_checker_helper prepends package/lib (which may hold
# Linux wheels from packaging builds).
import cryptography.hazmat.backends  # noqa: F401
import cryptography.x509  # noqa: F401
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.ocsp import (
    OCSPCertStatus,
    OCSPResponseBuilder,
)
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID
from solnlib import log as solnlib_log
from splunklib import modularinput as smi

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO_ROOT, "TA-cert-monitor", "package", "bin")
LIB_DIR = os.path.join(REPO_ROOT, "TA-cert-monitor", "package", "lib")

if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)
if LIB_DIR not in sys.path:
    sys.path.append(LIB_DIR)

# Stub import_declare_test and Splunk-home-dependent file logger for standalone runs.
sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))
_bench_logger = logging.getLogger("ta-cert-monitor-bench")
_bench_logger.addHandler(logging.NullHandler())
_bench_logger.propagate = False
solnlib_log.Logs.get_logger = lambda self, name: _bench_logger
solnlib_log.Logs.set_context = lambda self, **kwargs: None

import cert_checker_helper as helper  # noqa: E402


class _StreamingSink(io.TextIOBase):
    """
    Non-retaining TextIOBase stream mimicking sys.stdout pipe behavior to splunkd
    so tracemalloc measures TA runtime heap rather than an in-memory StringIO log.
    """

    def __init__(self) -> None:
        super().__init__()
        self.events_written = 0
        self.bytes_written = 0
        self.opened_stream = False
        self.closed_stream = False

    def write(self, data: str) -> int:
        n = len(data)
        self.bytes_written += n
        if "<stream>" in data:
            self.opened_stream = True
        if "</stream>" in data:
            self.closed_stream = True
        self.events_written += data.count("</event>")
        return n

    def flush(self) -> None:
        return


class _BytesHTTPResponse:
    """Minimal context-managed HTTP response stub for mocked urllib openers."""

    def __init__(self, payload: bytes, status: int = 200) -> None:
        self._stream = io.BytesIO(payload)
        self.status = status

    def read(self, amt: int | None = None) -> bytes:
        return self._stream.read(amt)

    def close(self) -> None:
        self._stream.close()

    def __enter__(self) -> _BytesHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _FakeRawSocket:
    """Lightweight TCP socket stub tracking target endpoint metadata."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeSSLSocket:
    """Lightweight TLS socket stub returning pre-built DER certs and cipher metadata."""

    def __init__(self, der_cert: bytes, tls_version: str, cipher_name: str) -> None:
        self._der_cert = der_cert
        self._tls_version = tls_version
        self._cipher = (cipher_name, tls_version, 256)
        self.closed = False

    def version(self) -> str:
        return self._tls_version

    def cipher(self) -> tuple[str, str, int]:
        return self._cipher

    def getpeercert(self, binary_form: bool = False) -> bytes | dict:
        return self._der_cert if binary_form else {}

    def close(self) -> None:
        self.closed = True


def _build_pki_fixtures() -> dict[str, object]:
    """Generates 4 intermediate CAs, leaf certificates, and DER OCSP responses."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_Certs_der: dict[str, bytes] = {}
    ca_objs: list[tuple[str, x509.Certificate, ec.EllipticCurvePrivateKey]] = []

    for idx in range(4):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bench Root PKI"),
                x509.NameAttribute(NameOID.COMMON_NAME, f"Bench Intermediate CA {idx}"),
            ]
        )
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=365))
            .not_valid_after(now + datetime.timedelta(days=1825))
            .sign(ca_key, hashes.SHA256())
        )
        ca_url = f"http://pki.bench.internal/ca-{idx}.der"
        ca_Certs_der[ca_url] = ca_cert.public_bytes(serialization.Encoding.DER)
        ca_objs.append((ca_url, ca_cert, ca_key))

    leaf_key = ec.generate_private_key(ec.SECP256R1())

    def make_leaf(
        cn: str,
        days_valid: int,
        ca_idx: int = 0,
        self_signed: bool = False,
        ocsp_url: str = "http://ocsp.bench.internal/status",
    ) -> tuple[x509.Certificate, bytes]:
        ca_url, ca_cert, ca_key = ca_objs[ca_idx]
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        issuer = subject if self_signed else ca_cert.subject
        signer = leaf_key if self_signed else ca_key

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=30))
            .not_valid_after(now + datetime.timedelta(days=days_valid))
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(cn), x509.DNSName(f"*.{cn}")]
                ),
                critical=False,
            )
        )
        if not self_signed:
            builder = builder.add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.OCSP,
                            x509.UniformResourceIdentifier(ocsp_url),
                        ),
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.CA_ISSUERS,
                            x509.UniformResourceIdentifier(ca_url),
                        ),
                    ]
                ),
                critical=False,
            )
        cert = builder.sign(signer, hashes.SHA256())
        return cert, cert.public_bytes(serialization.Encoding.DER)

    def make_ocsp_der(
        leaf_cert: x509.Certificate,
        ca_idx: int,
        revoked: bool = False,
    ) -> bytes:
        _, ca_cert, ca_key = ca_objs[ca_idx]
        cert_status = OCSPCertStatus.REVOKED if revoked else OCSPCertStatus.GOOD
        rev_time = now - datetime.timedelta(hours=2) if revoked else None
        rev_reason = x509.ReasonFlags.key_compromise if revoked else None
        resp = (
            OCSPResponseBuilder()
            .add_response(
                cert=leaf_cert,
                issuer=ca_cert,
                algorithm=hashes.SHA1(),  # nosec B303
                cert_status=cert_status,
                this_update=now - datetime.timedelta(minutes=5),
                next_update=now + datetime.timedelta(hours=12),
                revocation_time=rev_time,
                revocation_reason=rev_reason,
            )
            .responder_id(x509.ocsp.OCSPResponderEncoding.HASH, ca_cert)
            .sign(ca_key, hashes.SHA256())
        )
        return resp.public_bytes(serialization.Encoding.DER)

    # Pre-build representative certificate profiles across the 4 intermediate CAs
    profiles: dict[str, dict[str, object]] = {}
    ocsp_responses: dict[str, bytes] = {}

    for i in range(4):
        healthy_cert, healthy_der = make_leaf(
            f"healthy-{i}.bench.internal",
            days_valid=120,
            ca_idx=i,
            ocsp_url=f"http://ocsp.bench.internal/good-{i}",
        )
        profiles[f"healthy_{i}"] = {"der": healthy_der, "tls": "TLSv1.3"}
        ocsp_responses[f"http://ocsp.bench.internal/good-{i}"] = make_ocsp_der(
            healthy_cert, i, revoked=False
        )

    expiring_cert, expiring_der = make_leaf(
        "expiring.bench.internal",
        days_valid=12,
        ca_idx=1,
        ocsp_url="http://ocsp.bench.internal/good-1",
    )
    profiles["expiring"] = {"der": expiring_der, "tls": "TLSv1.2"}

    expired_cert, expired_der = make_leaf(
        "expired.bench.internal",
        days_valid=-5,
        ca_idx=2,
        ocsp_url="http://ocsp.bench.internal/good-2",
    )
    profiles["expired"] = {"der": expired_der, "tls": "TLSv1.2"}

    revoked_cert, revoked_der = make_leaf(
        "revoked.bench.internal",
        days_valid=90,
        ca_idx=3,
        ocsp_url="http://ocsp.bench.internal/revoked",
    )
    profiles["revoked"] = {"der": revoked_der, "tls": "TLSv1.2"}
    ocsp_responses["http://ocsp.bench.internal/revoked"] = make_ocsp_der(
        revoked_cert, 3, revoked=True
    )

    _, ocsp_timeout_der = make_leaf(
        "ocsp-slow.bench.internal",
        days_valid=60,
        ca_idx=0,
        ocsp_url="http://ocsp.bench.internal/timeout",
    )
    profiles["ocsp_timeout"] = {"der": ocsp_timeout_der, "tls": "TLSv1.3"}

    _, legacy_v1_der = make_leaf(
        "legacy-v1.bench.internal",
        days_valid=75,
        ca_idx=0,
        ocsp_url="http://ocsp.bench.internal/good-0",
    )
    profiles["legacy_v1"] = {"der": legacy_v1_der, "tls": "TLSv1"}

    _, self_signed_der = make_leaf(
        "selfsigned.bench.internal", days_valid=180, self_signed=True
    )
    profiles["self_signed"] = {"der": self_signed_der, "tls": "TLSv1.3"}

    return {
        "ca_certs_der": ca_Certs_der,
        "profiles": profiles,
        "ocsp_responses": ocsp_responses,
    }


def _build_100_stanzas(total: int = 100) -> tuple[smi.InputDefinition, dict[str, str]]:
    """
    Constructs `total` modular input stanzas covering:
      - 60% healthy/expiring/expired endpoints with OCSP GOOD (across 4 CAs)
      - 10% legacy-TLS-audited endpoints (some negotiating TLSv1 directly)
      -  5% OCSP REVOKED endpoints
      -  5% OCSP responder timeout endpoints
      -  5% self-signed endpoints
      - 10% primary TCP timeout endpoints
      -  5% primary TCP connection-refused endpoints
    """
    inp = smi.InputDefinition()
    inp.metadata = {"session_key": "bench_session_key"}
    inp.inputs = {}
    host_behavior: dict[str, str] = {}

    for i in range(total):
        host = f"ep-{i:03d}.bench.internal"
        mod = i % 20
        audit_legacy = "false"
        verify_cert = "true" if (i % 3 == 0) else "false"

        if mod in (0, 1):
            # 10%: Primary TCP connection timeout
            host_behavior[host] = "tcp_timeout"
            audit_legacy = "true"
        elif mod == 2:
            # 5%: Primary TCP connection refused
            host_behavior[host] = "tcp_refused"
            audit_legacy = "true"
        elif mod == 3:
            # 5%: OCSP REVOKED
            host_behavior[host] = "revoked"
        elif mod == 4:
            # 5%: OCSP responder timeout
            host_behavior[host] = "ocsp_timeout"
        elif mod == 5:
            # 5%: Self-signed certificate
            host_behavior[host] = "self_signed"
            verify_cert = "false"
        elif mod in (6, 7):
            # 10%: Legacy TLS audit enabled (half negotiate TLSv1 in primary handshake)
            host_behavior[host] = "legacy_v1" if mod == 6 else f"healthy_{i % 4}"
            audit_legacy = "true"
            verify_cert = "false"
        elif mod == 8:
            host_behavior[host] = "expiring"
        elif mod == 9:
            host_behavior[host] = "expired"
        else:
            host_behavior[host] = f"healthy_{i % 4}"

        inp.inputs[f"cert_checker://bench_{i:03d}"] = {
            "target_host": host,
            "port": "443",
            "sni": host,
            "timeout": "2",
            "verify_cert": verify_cert,
            "audit_legacy_protocols": audit_legacy,
            "index": "ssl_cert",
            "sourcetype": "cert:ssl:json",
        }

    return inp, host_behavior


def run_benchmark(num_stanzas: int = 100) -> None:
    fixtures = _build_pki_fixtures()
    ca_certs_der: dict[str, bytes] = fixtures["ca_certs_der"]  # type: ignore[assignment]
    profiles: dict[str, dict[str, object]] = fixtures["profiles"]  # type: ignore[assignment]
    ocsp_responses: dict[str, bytes] = fixtures["ocsp_responses"]  # type: ignore[assignment]

    inputs_def, host_behavior = _build_100_stanzas(num_stanzas)

    # Simulated network latencies (seconds) to model realistic concurrent I/O
    TCP_CONNECT_DELAY = 0.004
    TLS_HANDSHAKE_DELAY = 0.003
    OCSP_HTTP_DELAY = 0.006
    TIMEOUT_DELAY = 0.025

    def mock_create_connection(
        address: tuple[str, int], timeout: float | None = None
    ) -> _FakeRawSocket:
        host, port = address
        behavior = host_behavior.get(host, "healthy_0")
        if behavior == "tcp_timeout":
            time.sleep(TIMEOUT_DELAY)
            raise socket.timeout(f"Simulated TCP timeout connecting to {host}:{port}")
        if behavior == "tcp_refused":
            time.sleep(0.001)
            raise ConnectionRefusedError(f"Simulated TCP refusal from {host}:{port}")
        time.sleep(TCP_CONNECT_DELAY)
        return _FakeRawSocket(host, port)

    def mock_wrap_socket(
        self_ctx: ssl.SSLContext,
        sock: _FakeRawSocket,
        server_hostname: str | None = None,
    ) -> _FakeSSLSocket:
        time.sleep(TLS_HANDSHAKE_DELAY)
        behavior = host_behavior.get(sock.host, "healthy_0")

        # Check if this is a pinned legacy TLS 1.0 / 1.1 context probe
        if hasattr(ssl, "TLSVersion") and self_ctx.maximum_version in (
            getattr(ssl.TLSVersion, "TLSv1", None),
            getattr(ssl.TLSVersion, "TLSv1_1", None),
        ):
            if behavior == "legacy_v1":
                prof = profiles["legacy_v1"]
                return _FakeSSLSocket(
                    prof["der"],  # type: ignore[arg-type]
                    "TLSv1.1",
                    "ECDHE-RSA-AES128-SHA",
                )
            raise ssl.SSLError("Endpoint rejected deprecated TLS protocol")

        prof = profiles[behavior]
        tls_ver = str(prof["tls"])
        cipher = (
            "ECDHE-RSA-AES128-SHA" if tls_ver == "TLSv1" else "TLS_AES_256_GCM_SHA384"
        )
        return _FakeSSLSocket(prof["der"], tls_ver, cipher)  # type: ignore[arg-type]

    def mock_opener_open(
        self_opener: urllib.request.OpenerDirector,
        fullurl: urllib.request.Request | str,
        data: bytes | None = None,
        timeout: float | None = None,
    ) -> _BytesHTTPResponse:
        url = (
            fullurl.full_url if isinstance(fullurl, urllib.request.Request) else fullurl
        )
        if url in ca_certs_der:
            time.sleep(OCSP_HTTP_DELAY)
            return _BytesHTTPResponse(ca_certs_der[url], status=200)
        if url == "http://ocsp.bench.internal/timeout":
            time.sleep(TIMEOUT_DELAY)
            raise socket.timeout("Simulated OCSP responder timeout")
        if url in ocsp_responses:
            time.sleep(OCSP_HTTP_DELAY)
            return _BytesHTTPResponse(ocsp_responses[url], status=200)
        return _BytesHTTPResponse(b"", status=503)

    # In Python 3.12+, cProfile uses sys.monitoring which profiles all threads
    # process-wide (and forbids a second concurrent Profile.enable()). On older
    # Python (< 3.12), cProfile is per-thread so worker profiles are merged.
    use_per_worker_profile = not hasattr(sys, "monitoring")
    worker_profiles: list[cProfile.Profile] = []
    worker_prof_lock = threading.Lock()
    orig_process_stanza = helper._process_input_stanza

    def profiled_process_stanza(*args: object, **kwargs: object) -> None:
        if not use_per_worker_profile:
            orig_process_stanza(*args, **kwargs)  # type: ignore[arg-type]
            return
        wprof = cProfile.Profile()
        wprof.enable()
        try:
            orig_process_stanza(*args, **kwargs)  # type: ignore[arg-type]
        finally:
            wprof.disable()
            with worker_prof_lock:
                worker_profiles.append(wprof)

    out_stream = _StreamingSink()
    err_stream = _StreamingSink()
    ew = smi.EventWriter(output=out_stream, error=err_stream)

    settings_stub = {"logging": {"loglevel": "INFO"}, "proxy": {"proxy_enabled": "0"}}
    cache_stats_snapshot: dict[str, int] = {}
    orig_cache_clear = helper._get_cached_issuer_cert.cache_clear

    def snapshotting_cache_clear() -> None:
        info = helper._get_cached_issuer_cert.cache_info()
        cache_stats_snapshot["hits"] = info.hits
        cache_stats_snapshot["misses"] = info.misses
        cache_stats_snapshot["currsize"] = info.currsize
        orig_cache_clear()

    main_profile = cProfile.Profile()

    with (
        mock.patch.object(helper, "load_addon_settings", return_value=settings_stub),
        mock.patch.object(
            helper.socket, "create_connection", side_effect=mock_create_connection
        ),
        mock.patch.object(
            ssl.SSLContext, "wrap_socket", autospec=True, side_effect=mock_wrap_socket
        ),
        mock.patch.object(
            urllib.request.OpenerDirector,
            "open",
            autospec=True,
            side_effect=mock_opener_open,
        ),
        mock.patch.object(
            helper, "_process_input_stanza", side_effect=profiled_process_stanza
        ),
        mock.patch.object(helper, "events_ingested"),
        mock.patch.object(
            helper._get_cached_issuer_cert,
            "cache_clear",
            side_effect=snapshotting_cache_clear,
        ),
    ):
        tracemalloc.start()
        t_start = time.perf_counter()
        main_profile.enable()
        try:
            helper.stream_events(inputs_def, ew)
        finally:
            main_profile.disable()
        wall_seconds = time.perf_counter() - t_start
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    ew.close()
    if (
        out_stream.events_written != num_stanzas
        or not out_stream.opened_stream
        or not out_stream.closed_stream
    ):
        raise RuntimeError(
            f"Expected {num_stanzas} valid streamed events, got {out_stream.events_written}"
        )

    # Aggregate cProfile statistics across main thread + all worker executions
    merged_stats = pstats.Stats(main_profile)
    for wp in worker_profiles:
        merged_stats.add(wp)
    merged_stats.strip_dirs()
    merged_stats.sort_stats(pstats.SortKey.CUMULATIVE)

    peak_mb = peak_bytes / (1024 * 1024)
    current_mb = current_bytes / (1024 * 1024)

    print("=" * 78)
    print(
        f"TA-cert-monitor Benchmark ({num_stanzas} Endpoint Stanzas, MAX_WORKERS={helper.MAX_WORKERS})"
    )
    print("=" * 78)
    print(
        f"Events Emitted       : {out_stream.events_written}/{num_stanzas} "
        f"({out_stream.bytes_written / 1024:.1f} KiB streamed)"
    )
    print(
        f"Issuer LRU Cache     : hits={cache_stats_snapshot.get('hits', 0)}, "
        f"misses={cache_stats_snapshot.get('misses', 0)}, "
        f"retained_before_clear={cache_stats_snapshot.get('currsize', 0)}"
    )
    print(
        f"Total Wall-Clock Time: {wall_seconds:.4f} s ({num_stanzas / wall_seconds:.1f} stanzas/s)"
    )
    print(
        f"Peak Traced Memory   : {peak_mb:.3f} MB (retained after run: {current_mb:.3f} MB)"
    )
    print("-" * 78)
    print(
        "Top 10 Slowest Functions (merged main + worker threads, by cumulative time):"
    )
    print("-" * 78)
    print(f"{'Rank':<5} {'Calls':>10} {'TotTime(s)':>12} {'CumTime(s)':>12}  Function")

    # Extract top 10 entries by cumulative time directly from pstats.stats
    ranked = sorted(
        merged_stats.stats.items(),
        key=lambda item: item[1][3],  # item[1] = (cc, nc, tt, ct, callers)
        reverse=True,
    )[:10]

    for idx, ((filename, lineno, func_name), (cc, nc, tt, ct, _)) in enumerate(
        ranked, start=1
    ):
        call_str = str(nc) if cc == nc else f"{nc}/{cc}"
        loc = f"{filename}:{lineno}({func_name})"
        print(f"{idx:<5} {call_str:>10} {tt:>12.4f} {ct:>12.4f}  {loc}")
    print("=" * 78)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark TA-cert-monitor stream_events()"
    )
    parser.add_argument(
        "--stanzas",
        type=int,
        default=100,
        help="Number of mocked endpoint stanzas to benchmark (default: 100).",
    )
    args = parser.parse_args()
    run_benchmark(num_stanzas=args.stanzas)


if __name__ == "__main__":
    main()
