import base64
import json
import unittest

from jwt_inspector import decode_jwt, inspect_token


def make_token(header, payload, signature="demo-signature"):
    def b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{b64(header)}.{b64(payload)}.{signature}"


NOW = 1_767_225_600  # 2026-01-01T00:00:00Z


class TestJwtInspector(unittest.TestCase):
    def test_decodes_header_and_payload(self):
        token = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "demo-user"})
        decoded = decode_jwt(token)
        self.assertEqual(decoded["header"]["alg"], "HS256")
        self.assertEqual(decoded["payload"]["sub"], "demo-user")
        self.assertTrue(decoded["signature_present"])

    def test_bearer_prefix_is_stripped(self):
        token = make_token({"alg": "HS256"}, {"sub": "x", "exp": NOW + 3600})
        result = inspect_token(f"Bearer {token}", now=NOW)
        self.assertEqual(result["status"], "not-yet-expired")
        self.assertEqual(result["warnings"], [])

    def test_expired_token_is_flagged(self):
        token = make_token({"alg": "HS256"}, {"sub": "x", "exp": NOW - 60})
        result = inspect_token(token, now=NOW)
        self.assertEqual(result["status"], "expired")
        self.assertTrue(any("expired" in note for note in result["notes"]))

    def test_alg_none_and_missing_expiry_warn(self):
        token = make_token({"alg": "none", "typ": "JWT"}, {"sub": "x"}, signature="")
        result = inspect_token(token, now=NOW)
        self.assertEqual(result["status"], "no-expiry")
        self.assertTrue(any("none" in w for w in result["warnings"]))
        self.assertTrue(any("never expires" in w for w in result["warnings"]))

    def test_not_yet_valid_warns(self):
        token = make_token(
            {"alg": "RS256"}, {"sub": "x", "nbf": NOW + 600, "exp": NOW + 3600}
        )
        result = inspect_token(token, now=NOW)
        self.assertTrue(any("not valid yet" in w for w in result["warnings"]))

    def test_malformed_tokens_raise(self):
        for bad in ["not-a-jwt", "a.b", "!!!.@@@.###", ""]:
            with self.assertRaises(ValueError):
                decode_jwt(bad)


if __name__ == "__main__":
    unittest.main()
