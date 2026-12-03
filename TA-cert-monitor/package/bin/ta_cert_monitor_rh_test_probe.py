import json
import os
import sys

import splunk.persistconn.application as application

BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)

import import_declare_test  # noqa: F401
from cert_checker_helper import (
    check_endpoint_certificate,
    get_proxy_url,
    load_addon_settings,
)

MAX_PROBE_TIMEOUT_SECONDS = 15.0


class TestProbeHandler(application.PersistentServerConnectionApplication):
    """Custom REST handler for live TLS probing from the UCC Input modal."""

    def __init__(self, command_line, command_arg):
        super().__init__()

    def handle(self, in_string):
        try:
            req = json.loads(in_string)
            session_key = req.get("session", {}).get("authtoken")
            raw_payload = req.get("payload") or "{}"

            try:
                body = (
                    json.loads(raw_payload)
                    if isinstance(raw_payload, str)
                    else raw_payload
                )
            except (TypeError, ValueError):
                return self._json_response(
                    400, {"status": "ERROR", "error": "Invalid JSON request payload."}
                )

            if not isinstance(body, dict):
                return self._json_response(
                    400, {"status": "ERROR", "error": "JSON body must be an object."}
                )

            target_host = str(body.get("target_host") or "").strip()
            if not target_host:
                return self._json_response(
                    400, {"status": "ERROR", "error": "Target Host / IP is required."}
                )

            raw_port = body.get("port")
            try:
                port = int(raw_port) if raw_port not in (None, "") else 443
                if not (1 <= port <= 65535):
                    raise ValueError("out of range")
            except (TypeError, ValueError):
                return self._json_response(
                    400,
                    {
                        "status": "ERROR",
                        "error": "Port must be an integer between 1 and 65535.",
                    },
                )

            raw_timeout = body.get("timeout")
            try:
                parsed_timeout = (
                    float(raw_timeout) if raw_timeout not in (None, "") else 10.0
                )
                if parsed_timeout <= 0:
                    raise ValueError("non-positive")
            except (TypeError, ValueError):
                return self._json_response(
                    400,
                    {
                        "status": "ERROR",
                        "error": "Timeout must be a positive number.",
                    },
                )

            timeout = min(parsed_timeout, MAX_PROBE_TIMEOUT_SECONDS)
            sni = str(body.get("sni") or "").strip() or target_host
            verify_cert = str(body.get("verify_cert", "false")).lower() in (
                "true",
                "1",
            )
            audit_legacy = str(body.get("audit_legacy_protocols", "false")).lower() in (
                "true",
                "1",
            )

            settings = load_addon_settings(session_key) if session_key else {}
            proxy_url = get_proxy_url(settings)
            result = check_endpoint_certificate(
                target_host=target_host,
                port=port,
                sni=sni,
                verify_cert=verify_cert,
                timeout=timeout,
                audit_legacy_protocols=audit_legacy,
                proxy_url=proxy_url,
            )
            return self._json_response(200, result)

        except Exception as exc:
            return self._json_response(500, {"status": "ERROR", "error": str(exc)})

    @staticmethod
    def _json_response(status: int, payload: dict) -> dict:
        return {
            "status": status,
            "headers": {"Content-Type": "application/json"},
            "payload": json.dumps(payload),
        }
