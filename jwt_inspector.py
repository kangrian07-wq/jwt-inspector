#!/usr/bin/env python3
"""Inspect a JSON Web Token (JWT) locally — without sending it anywhere.

Pasting a live token into a website to see why auth fails is a bad habit.
This decodes the header and claims offline, explains the time claims
(iat / nbf / exp) in plain language, and flags common footguns such as
``alg: none`` or a missing expiry.

Important: decoding is NOT verification. Anyone can forge an unsigned
payload; only the issuer's signature proves a token is genuine. This tool
never claims a token is valid — it only shows what the token *says*.

Standard library only.
"""
import argparse
import base64
import json
import sys
import time
from datetime import datetime, timezone


def _b64url_decode(segment: str) -> bytes:
    segment = segment.strip()
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt(token: str) -> dict:
    """Return {'header': ..., 'payload': ..., 'signature_present': bool}.

    Raises ValueError with a human-readable message on malformed input.
    """
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(
            f"expected 3 dot-separated parts (header.payload.signature), got {len(parts)}"
        )
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as exc:  # base64 or JSON problem
        raise ValueError(f"could not decode header/payload: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must both be JSON objects")
    return {
        "header": header,
        "payload": payload,
        "signature_present": bool(parts[2].strip()),
    }


def _fmt_ts(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    except (TypeError, ValueError, OverflowError, OSError):
        return f"(unreadable timestamp: {ts!r})"


def _human_delta(seconds: float) -> str:
    seconds = abs(int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    if seconds < 86400:
        return f"{seconds // 3600}h {(seconds % 3600) // 60}m"
    return f"{seconds // 86400}d {(seconds % 86400) // 3600}h"


def inspect_token(token: str, now: float | None = None) -> dict:
    """Decode and annotate a token. ``now`` is injectable for tests."""
    if now is None:
        now = time.time()
    decoded = decode_jwt(token)
    header, payload = decoded["header"], decoded["payload"]
    warnings: list[str] = []
    notes: list[str] = []

    alg = str(header.get("alg", "")).lower()
    if not alg:
        warnings.append("header has no 'alg' — servers should reject this")
    elif alg == "none":
        warnings.append("alg is 'none': token is unsigned, anyone can forge it")
    if not decoded["signature_present"] and alg != "none":
        warnings.append("signature part is empty but alg is not 'none'")

    exp = payload.get("exp")
    if exp is None:
        warnings.append("no 'exp' claim: this token never expires")
        status = "no-expiry"
    else:
        try:
            exp_f = float(exp)
        except (TypeError, ValueError):
            warnings.append(f"'exp' is not a number: {exp!r}")
            status = "bad-exp"
        else:
            if exp_f <= now:
                status = "expired"
                notes.append(f"expired {_human_delta(now - exp_f)} ago ({_fmt_ts(exp_f)})")
            else:
                status = "not-yet-expired"
                notes.append(f"expires in {_human_delta(exp_f - now)} ({_fmt_ts(exp_f)})")

    nbf = payload.get("nbf")
    if nbf is not None:
        try:
            if float(nbf) > now:
                warnings.append(
                    f"not valid yet: 'nbf' is {_human_delta(float(nbf) - now)} in the future"
                )
        except (TypeError, ValueError):
            warnings.append(f"'nbf' is not a number: {nbf!r}")

    if payload.get("iat") is not None:
        notes.append(f"issued at {_fmt_ts(payload['iat'])}")

    return {
        **decoded,
        "status": status,
        "warnings": warnings,
        "notes": notes,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decode and inspect a JWT locally (no network, no verification)."
    )
    parser.add_argument(
        "token",
        nargs="?",
        help="the JWT (or omit / use - to read from stdin). "
        "Prefer stdin so the token stays out of shell history.",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)

    token = sys.stdin.read() if args.token in (None, "-") else args.token
    if not token.strip():
        print("error: no token given", file=sys.stderr)
        return 2
    try:
        result = inspect_token(token)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print("Header:")
        print(json.dumps(result["header"], indent=2, ensure_ascii=False))
        print("\nPayload (claims):")
        print(json.dumps(result["payload"], indent=2, ensure_ascii=False))
        print(f"\nStatus: {result['status']}")
        for note in result["notes"]:
            print(f"  - {note}")
        for warning in result["warnings"]:
            print(f"  ! {warning}")
        print("\nReminder: decoded is not verified — check the signature server-side.")
    # Exit 1 when expired or clearly unsafe, so scripts/CI can gate on it.
    return 1 if result["status"] == "expired" or result["warnings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
