#!/usr/bin/env python3
"""
Splunk Add-on for SSL/TLS Certificate Monitoring (TA-cert-monitor)
Modular Input: cert_checker_helper
Version: 2.2.0
Description: Gathers certificate telemetry, validates validity lifecycles, parses Subject
Alternative Names (SAN), and optionally audits legacy TLS protocol support.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import functools
import json
import logging
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
import warnings
import weakref

BIN_DIR = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(BIN_DIR)
LIB_DIRS = [
    os.path.join(APP_DIR, "lib"),
    os.path.join(BIN_DIR, "lib"),
]

for lib_dir in LIB_DIRS:
    if os.path.isdir(lib_dir) and lib_dir not in sys.path:
        sys.path.insert(0, lib_dir)

import import_declare_test  # noqa: F401
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.ocsp import OCSPCertStatus, OCSPResponseStatus
from solnlib import conf_manager, log
from solnlib.log import events_ingested
from splunklib import modularinput as smi

ADDON_NAME = "TA-cert-monitor"
LOGGER_NAME = "ta-cert-monitor"
CONF_NAME = "ta_cert_monitor_settings"
MAX_WORKERS = 10
ISSUER_CACHE_MAXSIZE = 128
CRL_CACHE_MAXSIZE = 64
MAX_CERT_RESPONSE_BYTES = 65536
MAX_CRL_RESPONSE_BYTES = 10 * 1024 * 1024

_ISSUER_LOCK_STRIPES: tuple[threading.Lock, ...] = tuple(
    threading.Lock() for _ in range(32)
)
_CRL_LOCK_STRIPES: tuple[threading.Lock, ...] = tuple(
    threading.Lock() for _ in range(32)
)
_OCSP_FETCH_LOCAL = threading.local()
_CTX_ROOT_SUBJECTS_CACHE: weakref.WeakKeyDictionary[
    ssl.SSLContext, frozenset[x509.Name]
] = weakref.WeakKeyDictionary()
_CTX_ROOT_SUBJECTS_LOCK = threading.Lock()

# RFC 6960 / RFC 5019 OCSP responders mandate SHA-1 for CertID hashes.
_SHA1 = hashes.SHA1()  # nosec B303
_SHA256 = hashes.SHA256()

_LEGACY_PROTOCOL_ORDER: tuple[str, ...] = ("TLSv1.0", "TLSv1.1")
_NEGOTIATED_LEGACY_TLS_MAP: dict[str, str] = {
    "TLSv1": "TLSv1.0",
    "TLSv1.0": "TLSv1.0",
    "TLS 1.0": "TLSv1.0",
    "TLSv1.1": "TLSv1.1",
    "TLS 1.1": "TLSv1.1",
}

logger = log.Logs().get_logger(LOGGER_NAME)


def load_addon_settings(
    session_key: str, app_name: str = ADDON_NAME, conf_name: str = CONF_NAME
) -> dict:
    """
    Loads every stanza of the add-on settings conf (logging, proxy, ...) in a
    single solnlib.conf_manager round-trip. Encrypted fields such as
    proxy_password are decrypted using the UCC credential realm.

    Returns a dict keyed by stanza name, or an empty dict on failure.
    """
    if not session_key:
        return {}

    try:
        cfm = conf_manager.ConfManager(
            session_key,
            app_name,
            realm=f"__REST_CREDENTIAL__#{app_name}#configs/conf-{conf_name}",
        )
        return cfm.get_conf(conf_name).get_all()
    except Exception as exc:
        log.log_configuration_error(
            logger,
            exc,
            msg_before=f"Could not load add-on settings from {conf_name}.conf",
        )
        return {}


def update_log_level(settings: dict):
    """
    Applies the loglevel configured in UCC's Configuration -> Logging tab
    (from the pre-loaded settings) to the active logger.
    """
    try:
        logging_stanza = settings.get("logging") or {}
        level_name = str(logging_stanza.get("loglevel", "INFO")).upper()
        log.Logs().set_context(log_level=level_name)
        logger.setLevel(level_name)
        logger.debug(f"Log level synchronized to {level_name}")

    except Exception as exc:
        log.log_configuration_error(
            logger,
            exc,
            msg_before="Could not load custom log level from configuration; defaulting to INFO",
        )


def validate_input(definition: smi.ValidationDefinition):
    """
    Validates form parameters submitted in UCC Splunk Web.
    Raises ValueError to display user-facing validation errors in the UI modal.
    """
    params = definition.parameters

    target_host = params.get("target_host", "").strip()
    port = params.get("port", 443)
    timeout = params.get("timeout", 5)

    if not target_host:
        raise ValueError("Target Host / IP is required.")

    if port is not None:
        try:
            port_val = int(port)
            if not (1 <= port_val <= 65535):
                raise ValueError("Port must be an integer between 1 and 65535.")
        except ValueError:
            raise ValueError("Port must be a valid numeric integer.")

    if timeout is not None:
        try:
            timeout_val = float(timeout)
            if timeout_val <= 0:
                raise ValueError("Timeout must be a positive number.")
        except ValueError:
            raise ValueError("Timeout must be a valid numeric value.")


def get_proxy_url(settings: dict) -> str | None:
    """
    Builds a standard proxy URL (e.g. http://user:pass@proxy.corp:8080) from
    the pre-loaded UCC Configuration -> Proxy tab settings.
    Returns None if proxy is disabled or not configured.
    """
    try:
        proxy_stanza = settings.get("proxy")

        if not proxy_stanza:
            return None

        proxy_enabled = str(proxy_stanza.get("proxy_enabled", "0")).lower() in (
            "1",
            "true",
        )
        if not proxy_enabled:
            return None

        host = proxy_stanza.get("proxy_url", "").strip()
        if not host:
            return None

        port = proxy_stanza.get("proxy_port", "8080")
        proxy_type = proxy_stanza.get("proxy_type", "http").lower()
        username = proxy_stanza.get("proxy_username", "").strip()
        password = proxy_stanza.get("proxy_password", "").strip()

        # Build credentials string if authentication is configured
        auth = ""
        if username and password:
            user_enc = urllib.parse.quote(username, safe="")
            pass_enc = urllib.parse.quote(password, safe="")
            auth = f"{user_enc}:{pass_enc}@"

        # Strip any existing scheme from host if provided
        if "://" in host:
            host = host.split("://", 1)[-1]

        return f"{proxy_type}://{auth}{host}:{port}"

    except Exception as exc:
        logger.debug(f"Unable to resolve proxy URL: {exc}")
        return None


def create_ssl_context(verify_cert: bool) -> ssl.SSLContext:
    """
    Creates an immutable, thread-safe SSLContext for either verified or
    unverified TLS handshakes.

    - verify_cert=True loads the system CA bundle once via create_default_context().
    - verify_cert=False uses PROTOCOL_TLS_CLIENT with CERT_NONE, avoiding
      unnecessary disk/PEM parsing of the OS trust store.
    Callers MUST NOT mutate attributes on the returned SSLContext once shared
    across worker threads.
    """
    if verify_cert:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    # Disable storing one-shot TLS session tickets across hundreds of distinct hosts.
    ctx.options |= getattr(ssl, "OP_NO_TICKET", 0)

    if hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError as e:
            log.log_event(
                logger=logger,
                key_values={"action": "set_ciphers_fallback", "reason": str(e)},
            )

    return ctx


def _get_root_ca_subjects(ctx: ssl.SSLContext) -> frozenset[x509.Name]:
    """
    Returns cached X.509 Subject Names of self-signed Root CAs loaded in `ctx`.
    Used to distinguish true 1-tier Root-issued leaf certificates from servers
    that omit intermediate CA certificates (which Windows may otherwise mask via
    its local Intermediate CA cache).
    """
    with _CTX_ROOT_SUBJECTS_LOCK:
        try:
            cached = _CTX_ROOT_SUBJECTS_CACHE.get(ctx)
        except TypeError:
            cached = None
        if cached is not None:
            return cached

    roots: set[x509.Name] = set()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for der_bytes in ctx.get_ca_certs(binary_form=True):
                try:
                    ca_cert = x509.load_der_x509_certificate(
                        der_bytes, backend=default_backend()
                    )
                    if ca_cert.subject == ca_cert.issuer:
                        roots.add(ca_cert.subject)
                except Exception as parse_exc:
                    logger.debug(f"Skipping unparseable CA trust anchor: {parse_exc}")
    except Exception as exc:
        logger.debug(f"Unable to enumerate root CA subjects from SSLContext: {exc}")

    frozen = frozenset(roots)
    with _CTX_ROOT_SUBJECTS_LOCK:
        try:
            _CTX_ROOT_SUBJECTS_CACHE[ctx] = frozen
        except TypeError:
            pass
    return frozen


def create_legacy_tls_contexts() -> dict[str, ssl.SSLContext]:
    """
    Builds reusable, read-only SSLContext instances pinned to TLSv1.0 and
    TLSv1.1 (when supported by the runtime OpenSSL build) for legacy protocol
    auditing across endpoints.
    """
    contexts: dict[str, ssl.SSLContext] = {}
    if not hasattr(ssl, "TLSVersion"):
        return contexts

    for label, attr_name in (("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tls_ver = getattr(ssl.TLSVersion, attr_name, None)
            if tls_ver is None:
                continue
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.options |= getattr(ssl, "OP_NO_TICKET", 0)
                ctx.minimum_version = tls_ver
                ctx.maximum_version = tls_ver
                try:
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
                contexts[label] = ctx
            except (ssl.SSLError, ValueError):
                # Runtime OpenSSL disables this protocol version completely
                continue

    return contexts


def build_url_opener(
    proxy_url: str | None = None,
) -> urllib.request.OpenerDirector:
    """
    Constructs a reusable urllib OpenerDirector configured with optional proxy
    routing and a shared HTTPS verification context. Thread-safe across
    concurrent open() calls when each call passes a fresh Request instance.
    """
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=ssl.create_default_context())
    ]
    if proxy_url:
        handlers.append(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    return urllib.request.build_opener(*handlers)


def _close_quietly(sock_obj) -> None:
    """Deterministically closes a socket or SSLSocket, ignoring OS teardown errors."""
    if sock_obj is not None:
        try:
            sock_obj.close()
        except OSError:
            return


def _fetch_issuer_cert(opener, url, timeout):
    """Downloads and parses a bounded caIssuers certificate (DER or PEM). Returns None on failure."""
    try:
        req_issuer = urllib.request.Request(
            url, headers={"User-Agent": f"Splunk-{ADDON_NAME}"}
        )
        with opener.open(req_issuer, timeout=timeout) as resp:
            issuer_bytes = resp.read(MAX_CERT_RESPONSE_BYTES + 1)
        if len(issuer_bytes) > MAX_CERT_RESPONSE_BYTES:
            logger.debug(
                f"Rejected oversized caIssuers response (> {MAX_CERT_RESPONSE_BYTES} bytes) from {url}"
            )
            return None
        try:
            return x509.load_der_x509_certificate(
                data=issuer_bytes, backend=default_backend()
            )
        except Exception:
            return x509.load_pem_x509_certificate(
                data=issuer_bytes, backend=default_backend()
            )
    except Exception as exc:
        logger.debug(f"Failed to fetch issuer certificate from {url}: {exc}")
        return None


@functools.lru_cache(maxsize=ISSUER_CACHE_MAXSIZE)
def _get_cached_issuer_cert(
    ca_url: str, proxy_url: str | None = None
) -> x509.Certificate | None:
    """
    Bounded LRU cache of intermediate CA certificates keyed by (ca_url, proxy_url).
    Caps retained x509.Certificate objects at ISSUER_CACHE_MAXSIZE across large
    endpoint sweeps.
    """
    opener = getattr(_OCSP_FETCH_LOCAL, "opener", None)
    timeout = getattr(_OCSP_FETCH_LOCAL, "timeout", 5)
    if opener is None:
        opener = build_url_opener(proxy_url)
    return _fetch_issuer_cert(opener, ca_url, timeout)


def check_ocsp_status(
    leaf_cert,
    issuer_cert=None,
    proxy_url=None,
    timeout=5,
    issuer_cache=None,
    opener: urllib.request.OpenerDirector | None = None,
):
    """
    Query OCSP responder for revocation status.

    Uses the bounded @functools.lru_cache _get_cached_issuer_cert by default
    (or an optional caller-supplied issuer_cache dict, also capped at
    ISSUER_CACHE_MAXSIZE) so intermediate CA certificates are fetched at most
    once per URL without unbounded memory growth.
    """
    try:
        try:
            aia = leaf_cert.extensions.get_extension_for_oid(
                x509.ExtensionOID.AUTHORITY_INFORMATION_ACCESS
            ).value
        except x509.ExtensionNotFound as ex:
            return {
                "revocation_status": "NOT_CHECKED",
                "reason": f"No AIA extension in certificate - {ex}",
            }

        # Extract OCSP server URLs
        ocsp_servers = [
            desc.access_location.value
            for desc in aia
            if desc.access_method == x509.AuthorityInformationAccessOID.OCSP
            and isinstance(desc.access_location.value, str)
        ]
        if not ocsp_servers:
            return {"revocation_status": "NOT_CHECKED", "reason": "No OCSP URI in AIA"}

        if opener is None:
            opener = build_url_opener(proxy_url)

        # If issuer cert wasn't provided, attempt to fetch it from caIssuers in AIA
        if issuer_cert is None:
            ca_issuers = [
                desc.access_location.value
                for desc in aia
                if desc.access_method == x509.AuthorityInformationAccessOID.CA_ISSUERS
                and isinstance(desc.access_location.value, str)
            ]
            if ca_issuers:
                ca_url = ca_issuers[0]
                stripe_lock = _ISSUER_LOCK_STRIPES[
                    hash(ca_url) % len(_ISSUER_LOCK_STRIPES)
                ]
                with stripe_lock:
                    if issuer_cache is not None:
                        if ca_url in issuer_cache:
                            logger.debug(f"Issuer certificate cache hit for {ca_url}")
                            issuer_cert = issuer_cache[ca_url]
                        else:
                            if len(issuer_cache) >= ISSUER_CACHE_MAXSIZE:
                                issuer_cache.pop(next(iter(issuer_cache)), None)
                            fetched = _fetch_issuer_cert(opener, ca_url, timeout)
                            issuer_cache[ca_url] = fetched
                            issuer_cert = fetched
                    else:
                        _OCSP_FETCH_LOCAL.opener = opener
                        _OCSP_FETCH_LOCAL.timeout = timeout
                        try:
                            issuer_cert = _get_cached_issuer_cert(ca_url, proxy_url)
                        finally:
                            _OCSP_FETCH_LOCAL.opener = None

        if issuer_cert is None:
            return {
                "revocation_status": "NOT_CHECKED",
                "reason": "Issuer CA certificate unavailable for OCSP verification",
            }

        # Build OCSP Request
        ocsp_url = ocsp_servers[0]
        builder = x509.ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(leaf_cert, issuer_cert, _SHA1)
        req = builder.build()
        req_data = req.public_bytes(serialization.Encoding.DER)

        headers = {"Content-Type": "application/ocsp-request"}
        request = urllib.request.Request(
            ocsp_url, data=req_data, headers=headers, method="POST"
        )

        with opener.open(request, timeout=timeout) as response:
            status_code = response.status
            resp_bytes = (
                response.read(MAX_CERT_RESPONSE_BYTES + 1)
                if status_code == 200
                else b""
            )

        if status_code == 200:
            if len(resp_bytes) > MAX_CERT_RESPONSE_BYTES:
                return {
                    "revocation_status": "ERROR",
                    "reason": "OCSP response exceeded maximum allowed size",
                }
            ocsp_resp = x509.ocsp.load_der_ocsp_response(resp_bytes)
            if ocsp_resp.response_status == OCSPResponseStatus.SUCCESSFUL:
                if ocsp_resp.certificate_status == OCSPCertStatus.GOOD:
                    return {
                        "revocation_status": "GOOD",
                        "reason": "Certificate is valid according to OCSP",
                    }
                elif ocsp_resp.certificate_status == OCSPCertStatus.REVOKED:
                    revoked_reason = (
                        ocsp_resp.revocation_reason.name
                        if ocsp_resp.revocation_reason
                        else "UNSPECIFIED"
                    )
                    return {
                        "revocation_status": "REVOKED",
                        "reason": revoked_reason,
                    }
                else:
                    return {
                        "revocation_status": "UNKNOWN",
                        "reason": "OCSP responder returned status UNKNOWN",
                    }
            return {
                "revocation_status": "ERROR",
                "reason": (
                    "OCSP responder returned unsuccessful status: "
                    f"{ocsp_resp.response_status.name}"
                ),
            }
        return {
            "revocation_status": "ERROR",
            "reason": f"Non-200 response ({status_code}) from OCSP responder",
        }
    except Exception as exp:
        return {"revocation_status": "ERROR", "reason": str(exp)}


def _fetch_crl_revoked_serials(
    opener: urllib.request.OpenerDirector,
    crl_url: str,
    timeout: float,
    issuer_cert: x509.Certificate | None = None,
) -> dict[int, str] | None:
    """
    Downloads a bounded X.509 CRL (DER or PEM), optionally validates its issuer
    signature when `issuer_cert` is available, and extracts a compact mapping of
    `serial_number -> revocation_reason` without retaining raw CRL bytes.
    """
    req_crl = urllib.request.Request(
        crl_url, headers={"User-Agent": f"Splunk-{ADDON_NAME}"}
    )
    with opener.open(req_crl, timeout=timeout) as resp:
        if getattr(resp, "status", 200) != 200:
            raise ValueError(f"Non-200 response ({resp.status}) from CRL endpoint")
        crl_bytes = resp.read(MAX_CRL_RESPONSE_BYTES + 1)

    if len(crl_bytes) > MAX_CRL_RESPONSE_BYTES:
        raise ValueError(
            f"CRL response from {crl_url} exceeded {MAX_CRL_RESPONSE_BYTES} bytes"
        )

    try:
        crl = x509.load_der_x509_crl(crl_bytes)
    except Exception:
        crl = x509.load_pem_x509_crl(crl_bytes)
    finally:
        crl_bytes = b""

    if issuer_cert is not None and hasattr(crl, "is_signature_valid"):
        try:
            if not crl.is_signature_valid(issuer_cert.public_key()):
                raise ValueError("CRL signature verification failed against issuer CA")
        except TypeError:
            # Unsupported public key algorithm for direct CRL signature check
            pass

    revoked_map: dict[int, str] = {}
    for entry in crl:
        reason_str = "UNSPECIFIED"
        try:
            reason_ext = entry.extensions.get_extension_for_oid(
                x509.CRLEntryExtensionOID.CRL_REASON
            )
            if reason_ext.value.reason is not None:
                reason_str = reason_ext.value.reason.name.upper()
        except x509.ExtensionNotFound:
            pass
        revoked_map[entry.serial_number] = reason_str

    return revoked_map


@functools.lru_cache(maxsize=CRL_CACHE_MAXSIZE)
def _get_cached_crl_revoked_map(
    crl_url: str, proxy_url: str | None = None
) -> dict[int, str] | None:
    """Bounded LRU cache of parsed CRL serial maps keyed by (crl_url, proxy_url)."""
    opener = getattr(_OCSP_FETCH_LOCAL, "opener", None)
    timeout = getattr(_OCSP_FETCH_LOCAL, "timeout", 5)
    issuer_cert = getattr(_OCSP_FETCH_LOCAL, "issuer_cert", None)
    if opener is None:
        opener = build_url_opener(proxy_url)
    return _fetch_crl_revoked_serials(opener, crl_url, timeout, issuer_cert=issuer_cert)


def check_crl_status(
    leaf_cert: x509.Certificate,
    issuer_cert: x509.Certificate | None = None,
    proxy_url: str | None = None,
    timeout: float = 5,
    issuer_cache: dict | None = None,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, str]:
    """
    Fallback CRL revocation check using X.509 CRL Distribution Points when a
    certificate omits OCSP URIs from AIA (e.g., Let's Encrypt CRL-only certs).
    """
    try:
        try:
            cdp_ext = leaf_cert.extensions.get_extension_for_oid(
                x509.ExtensionOID.CRL_DISTRIBUTION_POINTS
            ).value
        except x509.ExtensionNotFound:
            return {
                "revocation_status": "NOT_CHECKED",
                "reason": "No OCSP URI in AIA and no CRL Distribution Points in certificate",
            }

        crl_urls: list[str] = []
        for dp in cdp_ext:
            for general_name in dp.full_name or []:
                val = getattr(general_name, "value", None)
                if isinstance(val, str) and val.lower().startswith(
                    ("http://", "https://")
                ):
                    crl_urls.append(val)

        if not crl_urls:
            return {
                "revocation_status": "NOT_CHECKED",
                "reason": "No HTTP(S) URI in CRL Distribution Points",
            }

        if opener is None:
            opener = build_url_opener(proxy_url)

        if issuer_cert is None:
            try:
                aia = leaf_cert.extensions.get_extension_for_oid(
                    x509.ExtensionOID.AUTHORITY_INFORMATION_ACCESS
                ).value
                ca_issuers = [
                    desc.access_location.value
                    for desc in aia
                    if desc.access_method
                    == x509.AuthorityInformationAccessOID.CA_ISSUERS
                    and isinstance(desc.access_location.value, str)
                ]
                if ca_issuers:
                    ca_url = ca_issuers[0]
                    stripe_lock = _ISSUER_LOCK_STRIPES[
                        hash(ca_url) % len(_ISSUER_LOCK_STRIPES)
                    ]
                    with stripe_lock:
                        if issuer_cache is not None:
                            if ca_url not in issuer_cache:
                                if len(issuer_cache) >= ISSUER_CACHE_MAXSIZE:
                                    issuer_cache.pop(next(iter(issuer_cache)), None)
                                issuer_cache[ca_url] = _fetch_issuer_cert(
                                    opener, ca_url, timeout
                                )
                            issuer_cert = issuer_cache[ca_url]
                        else:
                            _OCSP_FETCH_LOCAL.opener = opener
                            _OCSP_FETCH_LOCAL.timeout = timeout
                            try:
                                issuer_cert = _get_cached_issuer_cert(ca_url, proxy_url)
                            finally:
                                _OCSP_FETCH_LOCAL.opener = None
            except x509.ExtensionNotFound:
                pass

        crl_url = crl_urls[0]
        crl_lock = _CRL_LOCK_STRIPES[hash(crl_url) % len(_CRL_LOCK_STRIPES)]
        with crl_lock:
            _OCSP_FETCH_LOCAL.opener = opener
            _OCSP_FETCH_LOCAL.timeout = timeout
            _OCSP_FETCH_LOCAL.issuer_cert = issuer_cert
            try:
                revoked_map = _get_cached_crl_revoked_map(crl_url, proxy_url)
            finally:
                _OCSP_FETCH_LOCAL.opener = None
                _OCSP_FETCH_LOCAL.issuer_cert = None

        if revoked_map is None:
            return {
                "revocation_status": "ERROR",
                "reason": f"Unable to parse CRL from {crl_url}",
            }

        if leaf_cert.serial_number in revoked_map:
            return {
                "revocation_status": "REVOKED",
                "reason": revoked_map[leaf_cert.serial_number],
            }

        return {
            "revocation_status": "GOOD",
            "reason": "Certificate is valid according to CRL",
        }
    except Exception as exc:
        return {"revocation_status": "ERROR", "reason": str(exc)}


def probe_legacy_tls_protocols(
    host,
    port,
    sni=None,
    timeout=3.0,
    legacy_contexts: dict[str, ssl.SSLContext] | None = None,
    negotiated_version: str | None = None,
):
    """
    Actively probes whether the endpoint accepts deprecated TLS versions
    (TLSv1.0, TLSv1.1).

    - Avoids re-probing a legacy TLS version already negotiated during the
      primary handshake while still recording it as accepted.
    - Stops further network probes if TCP connection establishment itself
      times out or is refused.
    """
    legacy_accepted: list[str] = []
    target_sni = sni if sni else host
    already_negotiated = (
        _NEGOTIATED_LEGACY_TLS_MAP.get(negotiated_version.strip())
        if isinstance(negotiated_version, str)
        else None
    )
    contexts = (
        legacy_contexts if legacy_contexts is not None else create_legacy_tls_contexts()
    )

    tcp_failed = False
    for proto_label in _LEGACY_PROTOCOL_ORDER:
        if proto_label == already_negotiated:
            legacy_accepted.append(proto_label)
            continue

        if tcp_failed:
            continue

        proto_ctx = contexts.get(proto_label)
        if proto_ctx is None:
            continue

        sock = None
        ssock = None
        try:
            sock = socket.create_connection((host, int(port)), timeout=timeout)
        except OSError:
            tcp_failed = True
            _close_quietly(sock)
            sock = None
            continue

        try:
            ssock = proto_ctx.wrap_socket(sock, server_hostname=target_sni)
            legacy_accepted.append(proto_label)
        except (OSError, ssl.SSLError):
            continue
        finally:
            _close_quietly(ssock)
            _close_quietly(sock)
            ssock = None
            sock = None

    return legacy_accepted


def format_modular_inputname(stanza_name: str, prefix: str = "cert_checker") -> str:
    """
    Ensure the stanza is fully qualified as cert_checker://<name> for UCC telemetry.
    """
    if stanza_name.startswith(prefix):
        return stanza_name

    return f"{prefix}://{stanza_name}"


def check_endpoint_certificate(
    target_host: str,
    port: int = 443,
    sni: str | None = None,
    verify_cert: bool = True,
    timeout: int | float = 10,
    audit_legacy_protocols: bool = False,
    proxy_url: str | None = None,
    issuer_cache: dict | None = None,
    ssl_context: ssl.SSLContext | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    legacy_contexts: dict[str, ssl.SSLContext] | None = None,
):
    """Establishes a TLS session to retrieve and evaluate certificate telemetry."""
    target_sni = sni if sni else target_host
    now = datetime.datetime.now(datetime.timezone.utc)

    record = {
        "dest": target_host,
        "dest_port": int(port),
        "sni": target_sni,
        "time": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "status": "UNKNOWN",
        "days_remaining": None,
        "san_list": [],
        "san_count": 0,
        "has_wildcard_san": False,
        "negotiated_tls_version": None,
        "cipher": None,
        "signature_algorithm": None,
        "fingerprint_sha256": None,
        "issuer": None,
        "issuer_cn": None,
        "subject": None,
        "subject_cn": None,
        "serial_number": None,
        "valid_from": None,
        "valid_to": None,
        "is_self_signed": None,
        "revocation_status": "NOT_EVALUATED",
        "revocation_reason": None,
        "error": None,
    }

    ctx = ssl_context if ssl_context is not None else create_ssl_context(verify_cert)
    tcp_connected = False
    der_cert = None
    peer_chain = None
    x509_cert = None

    try:
        sock = None
        ssock = None
        try:
            sock = socket.create_connection(
                (target_host, int(port)), timeout=float(timeout)
            )
            tcp_connected = True
            ssock = ctx.wrap_socket(sock, server_hostname=target_sni)
            record["negotiated_tls_version"] = ssock.version()
            cipher_info = ssock.cipher()
            if cipher_info:
                record["cipher"] = cipher_info[0]

            # Always fetch binary cert and use cryptography for uniform parsing
            der_cert = ssock.getpeercert(binary_form=True)
            if verify_cert and hasattr(ssock, "get_unverified_chain"):
                peer_chain = ssock.get_unverified_chain()
        finally:
            _close_quietly(ssock)
            _close_quietly(sock)
            ssock = None
            sock = None

        if not der_cert:
            raise ValueError("Handshake completed but peer certificate was empty")

        # Parse certificate with cryptography.x509 and release raw DER bytes
        x509_cert = x509.load_der_x509_certificate(
            data=der_cert, backend=default_backend()
        )
        der_cert = None

        # Detect servers that omit required intermediate CA certificates even if
        # the host OS cached the intermediate CA locally (e.g., Windows CryptoAPI).
        if (
            verify_cert
            and isinstance(peer_chain, list)
            and len(peer_chain) == 1
            and x509_cert.subject != x509_cert.issuer
            and x509_cert.issuer not in _get_root_ca_subjects(ctx)
        ):
            record["negotiated_tls_version"] = None
            record["cipher"] = None
            raise ssl.SSLCertVerificationError(
                1,
                "certificate verify failed: unable to get local issuer certificate "
                "(server sent an incomplete certificate chain)",
            )

        # Subject and Issuer
        record["subject"] = x509_cert.subject.rfc4514_string()
        record["issuer"] = x509_cert.issuer.rfc4514_string()

        subject_cn = x509_cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        record["subject_cn"] = subject_cn[0].value if subject_cn else None

        issuer_cn = x509_cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        record["issuer_cn"] = issuer_cn[0].value if issuer_cn else None

        # SAN (Subject Alternative Names)
        try:
            san_ext = x509_cert.extensions.get_extension_for_oid(
                x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            record["san_list"] = san_ext.value.get_values_for_type(x509.DNSName)
        except Exception:
            record["san_list"] = []

        record["san_count"] = len(record["san_list"])
        record["has_wildcard_san"] = any(s.startswith("*.") for s in record["san_list"])

        # Serial Number and Fingerprints
        record["serial_number"] = f"{x509_cert.serial_number:X}"
        record["fingerprint_sha256"] = x509_cert.fingerprint(_SHA256).hex()
        record["signature_algorithm"] = (
            x509_cert.signature_hash_algorithm.name
            if x509_cert.signature_hash_algorithm
            else "unknown"
        )

        # Validity and Expiration Calculation
        not_after = (
            x509_cert.not_valid_after_utc
            if hasattr(x509_cert, "not_valid_after_utc")
            else x509_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        )
        not_before = (
            x509_cert.not_valid_before_utc
            if hasattr(x509_cert, "not_valid_before_utc")
            else x509_cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        )

        record["valid_to"] = not_after.strftime("%Y-%m-%d %H:%M:%S UTC")
        record["valid_from"] = not_before.strftime("%Y-%m-%d %H:%M:%S UTC")

        days_left = round((not_after - now).total_seconds() / 86400.0, 2)
        record["days_remaining"] = days_left
        if days_left < 0:
            record["status"] = "EXPIRED"
        elif days_left <= 15:
            record["status"] = "EXPIRING_CRITICAL"
        elif days_left <= 30:
            record["status"] = "EXPIRING_WARNING"
        else:
            record["status"] = "VALID"

        # Self-Signed Evaluation
        is_self_signed = x509_cert.subject == x509_cert.issuer
        record["is_self_signed"] = is_self_signed
        record["revocation_status"] = "NOT_EVALUATED"
        record["revocation_reason"] = None

        # Perform OCSP probe if not self-signed, falling back to CRL when OCSP is absent
        if not is_self_signed:
            ocsp_result = check_ocsp_status(
                leaf_cert=x509_cert,
                issuer_cert=None,
                proxy_url=proxy_url,
                timeout=timeout,
                issuer_cache=issuer_cache,
                opener=opener,
            )
            if ocsp_result.get("revocation_status") == "NOT_CHECKED":
                crl_result = check_crl_status(
                    leaf_cert=x509_cert,
                    issuer_cert=None,
                    proxy_url=proxy_url,
                    timeout=timeout,
                    issuer_cache=issuer_cache,
                    opener=opener,
                )
                if crl_result.get("revocation_status") != "NOT_CHECKED":
                    ocsp_result = crl_result
            record["revocation_status"] = ocsp_result.get("revocation_status")
            record["revocation_reason"] = ocsp_result.get("reason")
            if record["revocation_status"] == "REVOKED":
                record["status"] = "REVOKED"

    except ssl.SSLCertVerificationError as e:
        record["status"] = "UNTRUSTED_OR_EXPIRED"
        record["error"] = f"SSL Certificate Verification Error: {e!s}"
        log.log_connection_error(
            logger,
            e,
            msg_before=f"Certificate verification failed for {target_host}:{port}",
        )
    except ssl.SSLError as e:
        record["status"] = "HANDSHAKE_FAILURE"
        record["error"] = f"TLS handshake negotiation failed: {e!s}"
        log.log_connection_error(
            logger, e, msg_before=f"TLS handshake failure with {target_host}:{port}"
        )
    except socket.timeout as e:
        record["status"] = "TIMEOUT"
        record["error"] = f"Connection timed out after {timeout} seconds."
        log.log_connection_error(
            logger,
            e,
            msg_before=f"Connection timed out probing {target_host}:{port} after {timeout}s",
        )
    except ConnectionRefusedError as e:
        record["status"] = "CONNECTION_REFUSED"
        record["error"] = f"Connection refused on port {port}."
        log.log_connection_error(
            logger, e, msg_before=f"Connection refused by {target_host}:{port}"
        )
    except Exception as e:
        record["status"] = "ERROR"
        record["error"] = f"Unexpected connection error: {e!s}"
        log.log_connection_error(
            logger, e, msg_before=f"Failed to connect to {target_host}:{port}"
        )

    finally:
        der_cert = None
        peer_chain = None
        x509_cert = None

    # Optional: Active probe for legacy TLS (TLS 1.0 / 1.1)
    if not audit_legacy_protocols:
        record["legacy_protocols_supported"] = []
        record["has_legacy_tls"] = False
        record["security_compliance_status"] = "AUDIT_DISABLED"
    elif not tcp_connected or record["status"] in ("TIMEOUT", "CONNECTION_REFUSED"):
        logger.debug(
            f"Skipping legacy TLS probe for {target_host}:{port} "
            f"(primary connection status={record['status']})"
        )
        record["legacy_protocols_supported"] = []
        record["has_legacy_tls"] = False
        record["security_compliance_status"] = "UNKNOWN"
    else:
        legacy_supported = probe_legacy_tls_protocols(
            host=target_host,
            port=port,
            sni=target_sni,
            timeout=min(3.0, float(timeout)),
            legacy_contexts=legacy_contexts,
            negotiated_version=record["negotiated_tls_version"],
        )
        record["legacy_protocols_supported"] = legacy_supported
        record["has_legacy_tls"] = len(legacy_supported) > 0
        record["security_compliance_status"] = (
            "NON_COMPLIANT" if record["has_legacy_tls"] else "COMPLIANT"
        )

    return record


def _process_input_stanza(
    input_name: str,
    input_item: dict,
    ew: smi.EventWriter,
    write_lock: threading.Lock,
    proxy_url: str | None,
    ssl_contexts: dict[bool, ssl.SSLContext],
    opener: urllib.request.OpenerDirector,
    legacy_contexts: dict[str, ssl.SSLContext] | None = None,
    issuer_cache: dict | None = None,
) -> None:
    """
    Validates, probes, writes the event, and records UCC ingestion telemetry
    for a single modular input stanza. Safe for concurrent worker execution.
    """
    stanza_name = format_modular_inputname(input_name, prefix="cert_checker")
    target_host = str(input_item.get("target_host", "")).strip()

    if not target_host:
        err = ValueError(
            f"Input '{stanza_name}' is missing the mandatory parameter 'target_host'"
        )
        log.log_configuration_error(
            logger, err, full_msg=False, msg_before="Validation failed"
        )
        return

    try:
        port = int(input_item.get("port", 443))
        timeout = float(input_item.get("timeout", 10))
    except (TypeError, ValueError) as cfg_err:
        log.log_configuration_error(
            logger,
            cfg_err,
            full_msg=False,
            msg_before=f"Validation failed for '{stanza_name}'",
        )
        return

    sni = input_item.get("sni", target_host) or target_host
    index = input_item.get("index", "ssl_cert")
    sourcetype = input_item.get("sourcetype", "cert:ssl:json")
    verify_cert = str(input_item.get("verify_cert", "false")).lower() in (
        "true",
        "1",
    )
    audit_legacy = str(input_item.get("audit_legacy_protocols", "false")).lower() in (
        "true",
        "1",
    )

    events_written = 0

    try:
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                f"Auditing endpoint='{target_host}:{port}' (SNI: '{sni}') for stanza='{stanza_name}'"
            )

        payload = check_endpoint_certificate(
            target_host=target_host,
            port=port,
            sni=sni,
            timeout=timeout,
            verify_cert=verify_cert,
            audit_legacy_protocols=audit_legacy,
            proxy_url=proxy_url,
            issuer_cache=issuer_cache,
            ssl_context=ssl_contexts[verify_cert],
            opener=opener,
            legacy_contexts=legacy_contexts,
        )

        event = smi.Event(
            data=json.dumps(payload),
            stanza=stanza_name,
            time=time.time(),
            index=index,
            sourcetype=sourcetype,
            done=True,
            unbroken=True,
        )
        payload = None
        with write_lock:
            ew.write_event(event)
            events_written = 1
        event = None

        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                f"Successfully indexed certificate audit for {target_host}:{port}"
            )

    except Exception as unhandled_err:
        log.log_exception(logger, unhandled_err, exc_label="Certificate Probe Failure")

        error_payload = {
            "dest": target_host,
            "dest_port": port,
            "sni": sni,
            "time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "status": "CONNECTION_ERROR",
            "error": str(unhandled_err),
            "days_remaining": None,
            "negotiated_tls_version": None,
            "cipher": None,
            "is_self_signed": False,
            "revocation_status": "ERROR",
            "revocation_reason": str(unhandled_err),
            "legacy_protocols_supported": [],
            "has_legacy_tls": False,
        }
        error_event = smi.Event(
            data=json.dumps(error_payload),
            stanza=stanza_name,
            time=time.time(),
            index=index,
            sourcetype=sourcetype,
            done=True,
            unbroken=True,
        )
        with write_lock:
            ew.write_event(error_event)
            events_written = 1

    finally:
        if events_written:
            try:
                # Report ingestion metrics to UCC telemetry under the shared lock
                with write_lock:
                    events_ingested(
                        logger=logger,
                        modular_input_name=stanza_name,
                        sourcetype=sourcetype,
                        n_events=events_written,
                        index=index,
                        host=target_host,
                    )
            except Exception as log_err:
                logger.debug(f"Failed to record events_ingested telemetry: {log_err}")


def stream_events(inputs: smi.InputDefinition, ew: smi.EventWriter):
    """
    Processes scheduled polling executions concurrently across configured input
    stanzas using a bounded ThreadPoolExecutor.
    """
    session_key = inputs.metadata.get("session_key")

    # Single conf round-trip per run; shared by logging and proxy resolution.
    settings = load_addon_settings(session_key)
    update_log_level(settings)

    if not inputs.inputs:
        logger.debug("No input stanzas configured for polling; skipping execution.")
        return

    proxy_url = get_proxy_url(settings)
    if proxy_url:
        logger.info(f"Active proxy detected: {proxy_url.split('@')[-1]}")

    # Shared read-only SSLContexts (verified vs. unverified + legacy TLS) and
    # a single OpenerDirector initialized once in the main thread before workers
    # spawn, eliminating per-stanza trust-store loads and handler allocations.
    ssl_contexts: dict[bool, ssl.SSLContext] = {
        True: create_ssl_context(verify_cert=True),
        False: create_ssl_context(verify_cert=False),
    }
    any_legacy_audit = any(
        str(item.get("audit_legacy_protocols", "false")).lower() in ("true", "1")
        for item in inputs.inputs.values()
    )
    legacy_contexts = create_legacy_tls_contexts() if any_legacy_audit else {}
    opener = build_url_opener(proxy_url)

    write_lock = threading.Lock()
    total_stanzas = len(inputs.inputs)
    max_workers = min(MAX_WORKERS, total_stanzas)
    max_in_flight = max_workers * 2

    logger.info(
        f"Starting certificate polling cycle for {total_stanzas} stanza(s) "
        f"(max_workers={max_workers})"
    )

    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="cert-probe"
        ) as executor:
            stanza_iter = iter(inputs.inputs.items())
            in_flight: dict[concurrent.futures.Future, str] = {}

            def _submit_next() -> bool:
                try:
                    input_name, input_item = next(stanza_iter)
                except StopIteration:
                    return False
                fut = executor.submit(
                    _process_input_stanza,
                    input_name=input_name,
                    input_item=input_item,
                    ew=ew,
                    write_lock=write_lock,
                    proxy_url=proxy_url,
                    ssl_contexts=ssl_contexts,
                    opener=opener,
                    legacy_contexts=legacy_contexts,
                )
                in_flight[fut] = input_name
                return True

            for _ in range(max_in_flight):
                if not _submit_next():
                    break

            while in_flight:
                done, _ = concurrent.futures.wait(
                    in_flight,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for future in done:
                    stanza_key = in_flight.pop(future)
                    try:
                        future.result()
                    except Exception as worker_err:
                        log.log_exception(
                            logger,
                            worker_err,
                            exc_label="Certificate Probe Failure",
                            msg_before=f"Unhandled worker exception for stanza '{stanza_key}'",
                        )
                    _submit_next()

        logger.info(
            f"Completed certificate polling cycle for {total_stanzas} stanza(s)"
        )
    finally:
        _get_cached_issuer_cert.cache_clear()
        _get_cached_crl_revoked_map.cache_clear()
        _get_cached_crl_revoked_map.cache_clear()
