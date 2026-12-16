#!/usr/bin/env python3
"""Forward one Wazuh JSON alert file to the authenticated SOC triage webhook."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main() -> int:
    if len(sys.argv) < 2:
        print("Expected a Wazuh alert file and optional standard integration arguments", file=sys.stderr)
        return 2

    url = os.getenv("SOC_TRIAGE_WEBHOOK_URL", "")
    if not url:
        # Wazuh versions differ in whether they pass the optional api_key
        # argument, so accept the hook URL from any trailing argument.
        for argument in sys.argv[2:]:
            if argument.startswith(("http://", "https://")):
                url = argument
                break
    secret = os.getenv("SOC_TRIAGE_WEBHOOK_SECRET", "")
    ca_bundle = os.getenv("SOC_TRIAGE_WEBHOOK_CA_BUNDLE")
    if not url:
        print("SOC_TRIAGE_WEBHOOK_URL is not configured", file=sys.stderr)
        return 2
    try:
        parsed_url = urlsplit(url)
    except ValueError:
        print("SOC_TRIAGE_WEBHOOK_URL is invalid", file=sys.stderr)
        return 2
    is_loopback_http = (
        parsed_url.scheme == "http"
        and parsed_url.hostname in {"127.0.0.1", "localhost", "::1"}
    )
    if parsed_url.scheme != "https" and not is_loopback_http:
        print("SOC_TRIAGE_WEBHOOK_URL must use HTTPS except for a loopback receiver", file=sys.stderr)
        return 2
    if not parsed_url.hostname or parsed_url.username or parsed_url.password:
        print("SOC_TRIAGE_WEBHOOK_URL is invalid", file=sys.stderr)
        return 2
    if len(secret.encode("utf-8")) < 32:
        print("SOC_TRIAGE_WEBHOOK_SECRET must contain at least 32 bytes", file=sys.stderr)
        return 2

    try:
        if sys.argv[1] == "--sample":
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "rule": {
                    "id": "100001",
                    "description": "SIMULATED: Windows test alert for SOC triage",
                    "level": 8,
                    "groups": ["windows", "authentication_failed"],
                },
                "agent": {"id": "010", "name": "WIN10-LAB", "ip": "192.0.2.10"},
                "data": {"srcip": "198.51.100.20", "srcuser": "lab-user"},
                "full_log": "SIMULATED event; do not interpret as a real security incident.",
            }
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        else:
            body = Path(sys.argv[1]).read_bytes()
            payload = json.loads(body)
        if not isinstance(payload, dict):
            raise ValueError("alert must be a JSON object")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Unable to read Wazuh alert ({type(exc).__name__})", file=sys.stderr)
        return 1

    tls_context = ssl.create_default_context(cafile=ca_bundle or None)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_context),
        _NoRedirect(),
    )
    for attempt in range(3):
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        signature = hmac.new(
            secret.encode("utf-8"),
            timestamp.encode("ascii") + b"." + nonce.encode("ascii") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        try:
            request = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Wazuh-Timestamp": timestamp,
                    "X-Wazuh-Nonce": nonce,
                    "X-Wazuh-Signature": f"sha256={signature}",
                },
            )
            with opener.open(request, timeout=8) as response:
                if response.status in (200, 202):
                    return 0
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
            if status < 500 and status != 429:
                print(f"Wazuh webhook rejected alert (HTTP {status})", file=sys.stderr)
                return 1
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 2:
                print(f"Wazuh webhook delivery failed ({type(exc).__name__})", file=sys.stderr)
                return 1
            status = None
        if status is not None and status < 500 and status != 429:
            print(f"Wazuh webhook rejected alert (HTTP {status})", file=sys.stderr)
            return 1
        if attempt < 2:
            time.sleep(0.5 * (2**attempt))

    print("Wazuh webhook delivery failed after bounded retries", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
