"""Vertex AI access tokens from a Google service-account JSON, with no Google libraries.

The JWT is signed (RS256) by the system `openssl`; the private key goes to openssl on stdin and is never written to
disk, logged, or put in a cassette. Tokens are cached and refreshed five minutes before they expire.
The credentials path comes from GOOGLE_APPLICATION_CREDENTIALS (keep the file outside the repo).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, Mapping

SCOPE = "https://www.googleapis.com/auth/cloud-platform"
VERTEX_BASE = "https://aiplatform.googleapis.com/v1/projects/{project}/locations/global/endpoints/openapi"


def _b64(b: bytes) -> bytes:
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def rs256_sign(msg: bytes, private_key_pem: str) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as f:   # the message only; the key goes through stdin
        f.write(msg)
        path = f.name
    try:
        return subprocess.run(["openssl", "dgst", "-sha256", "-sign", "/dev/stdin", path],
                              input=private_key_pem.encode(), capture_output=True, check=True).stdout
    finally:
        os.unlink(path)


def make_assertion(sa: Mapping[str, str], now: int, sign=rs256_sign) -> str:
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    claims = _b64(json.dumps({"iss": sa["client_email"], "scope": SCOPE, "aud": sa["token_uri"],
                              "iat": now, "exp": now + 3600}).encode())
    msg = header + b"." + claims
    return (msg + b"." + _b64(sign(msg, sa["private_key"]))).decode()


def _post_form(url: str, form: Mapping[str, str]) -> dict:
    data = urllib.parse.urlencode(form).encode()
    with urllib.request.urlopen(url, data, timeout=60) as r:  # noqa: S310 (Google token endpoint from the SA file)
        return json.load(r)


class TokenSource:
    def __init__(self, sa_path: str, post: Callable[[str, Mapping[str, str]], dict] = _post_form,
                 sign=rs256_sign, clock=time.time) -> None:
        with open(sa_path, encoding="utf-8") as f:
            self._sa = json.load(f)
        if self._sa.get("type") != "service_account":
            raise ValueError("GOOGLE_APPLICATION_CREDENTIALS must be a service-account JSON")
        self.project = self._sa["project_id"]
        self._post, self._sign, self._clock = post, sign, clock
        self._tok, self._exp = None, 0.0
        self._lock = threading.Lock()

    def token(self) -> str:
        with self._lock:
            now = self._clock()
            if self._tok is None or now > self._exp - 300:
                r = self._post(self._sa["token_uri"], {
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": make_assertion(self._sa, int(now), self._sign)})
                self._tok, self._exp = r["access_token"], now + float(r.get("expires_in", 3600))
            return self._tok

    def base_url(self) -> str:
        return VERTEX_BASE.format(project=self.project)
