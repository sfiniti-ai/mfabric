"""Dual-signed content-free execution receipts (`mfabric.receipt.v3`) and offline verifier."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .crypto_ca import (
    b64d,
    b64e,
    canonical_json,
    ed25519_private_from_b64,
    ed25519_public_from_b64,
    sha256_hex,
)

RECEIPT_SCHEMA = "mfabric.receipt.v3"
HELPER_ATTESTATION_SCHEMA = "mfabric.helper_attestation.v3"
FORBIDDEN_FIELDS = frozenset({"prompt", "messages", "output", "content", "api_key", "authorization", "endpoint_url"})


def build_and_sign_helper_attestation(
    *,
    request_id: str,
    peer_id: str,
    runtime_backend: str,
    model_id: str,
    model_digest: str = "",
    request_sha256: str,
    response_sha256: str,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    wall_ms: float = 0.0,
    peer_sign_private_b64: str,
    peer_sign_public_b64: str,
    created_at_s: float | None = None,
) -> dict[str, Any]:
    """Signed by the Helper's Ed25519 key to cryptographically prove remote execution."""
    tok_per_s = round((completion_tokens / (wall_ms / 1000.0)), 2) if wall_ms > 0 and completion_tokens > 0 else 0.0
    body = {
        "schema": HELPER_ATTESTATION_SCHEMA,
        "request_id": str(request_id)[:128],
        "peer_id": str(peer_id)[:64],
        "runtime_backend": str(runtime_backend)[:64],
        "model_id": str(model_id)[:128],
        "model_digest": str(model_digest)[:128],
        "request_sha256": str(request_sha256).lower(),
        "response_sha256": str(response_sha256).lower(),
        "prompt_tokens": max(0, int(prompt_tokens)),
        "completion_tokens": max(0, int(completion_tokens)),
        "wall_ms": round(max(0.0, float(wall_ms)), 2),
        "tok_per_s": tok_per_s,
        "created_at_s": float(time.time() if created_at_s is None else created_at_s),
        "helper_sign_public_b64": str(peer_sign_public_b64),
    }
    priv = ed25519_private_from_b64(peer_sign_private_b64)
    sig_b64 = b64e(priv.sign(canonical_json(body)))
    return {**body, "helper_signature_b64": sig_b64}


def verify_helper_attestation(
    attestation: Mapping[str, Any],
    *,
    expected_peer_id: str,
    expected_peer_sign_public_b64: str,
    expected_request_sha256: str | None = None,
    expected_response_sha256: str | None = None,
) -> tuple[bool, str]:
    if not isinstance(attestation, Mapping):
        return False, "attestation_not_object"
    if attestation.get("schema") != HELPER_ATTESTATION_SCHEMA:
        return False, "attestation_schema_mismatch"
    if str(attestation.get("peer_id") or "") != expected_peer_id:
        return False, "attestation_peer_mismatch"
    if str(attestation.get("helper_sign_public_b64") or "") != expected_peer_sign_public_b64:
        return False, "attestation_key_mismatch"
    if expected_request_sha256 and str(attestation.get("request_sha256") or "") != expected_request_sha256.lower():
        return False, "attestation_request_hash_mismatch"
    if expected_response_sha256 and str(attestation.get("response_sha256") or "") != expected_response_sha256.lower():
        return False, "attestation_response_hash_mismatch"
    sig_b64 = str(attestation.get("helper_signature_b64") or "")
    if not sig_b64:
        return False, "attestation_missing_signature"
    body = {k: v for k, v in attestation.items() if k != "helper_signature_b64"}
    try:
        pub = ed25519_public_from_b64(expected_peer_sign_public_b64)
        pub.verify(b64d(sig_b64), canonical_json(body))
    except Exception:
        return False, "attestation_signature_invalid"
    return True, "valid"


def build_dual_signed_receipt(
    *,
    fabric_id: str,
    request_id: str,
    execution_locus: str,  # "remote_peer" | "local_host"
    route_mode: str,       # "auto" | "fast" | "pinned" | "explicit_model"
    peer_id: str,
    runtime_backend: str,
    model_id: str,
    request_sha256: str,
    response_sha256: str,
    prompt_tokens: int,
    completion_tokens: int,
    wall_ms: float,
    tls_version: str,
    tls_cipher: str,
    helper_attestation: Mapping[str, Any] | None,
    helper_attestation_verified: bool,
    host_sign_private_b64: str,
    host_sign_public_b64: str,
    created_at_s: float | None = None,
) -> dict[str, Any]:
    receipt_id = "rcpt-" + secrets.token_urlsafe(14)
    tok_per_s = round((completion_tokens / (wall_ms / 1000.0)), 2) if wall_ms > 0 and completion_tokens > 0 else 0.0
    body: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "receipt_id": receipt_id,
        "fabric_id": str(fabric_id),
        "request_id": str(request_id)[:128],
        "created_at_s": float(time.time() if created_at_s is None else created_at_s),
        "execution_locus": execution_locus,
        "route_mode": str(route_mode)[:32],
        "peer_id": str(peer_id)[:64],
        "runtime_backend": str(runtime_backend)[:64],
        "model_id_sha256": sha256_hex(model_id) if model_id else "",
        "model_label": str(model_id)[:128],
        "request_sha256": str(request_sha256).lower(),
        "response_sha256": str(response_sha256).lower(),
        "prompt_tokens": max(0, int(prompt_tokens)),
        "completion_tokens": max(0, int(completion_tokens)),
        "wall_ms": round(max(0.0, float(wall_ms)), 2),
        "tok_per_s": tok_per_s,
        "transport": {
            "encrypted": execution_locus == "local_host" or bool(tls_version),
            "tls_version": str(tls_version),
            "tls_cipher": str(tls_cipher),
        },
        "contains_prompt": False,
        "contains_output": False,
        "dual_signed": bool(helper_attestation and helper_attestation_verified),
        "helper_attestation": dict(helper_attestation) if helper_attestation else None,
        "host_sign_public_b64": str(host_sign_public_b64),
    }
    priv = ed25519_private_from_b64(host_sign_private_b64)
    host_sig = b64e(priv.sign(canonical_json(body)))
    return {**body, "host_signature_b64": host_sig}


@dataclass(frozen=True)
class ReceiptVerificationResult:
    valid: bool
    code: str
    receipt_id: str = ""
    dual_signed: bool = False


def verify_receipt_offline(
    receipt: Mapping[str, Any],
    *,
    trusted_host_public_b64: str | None = None,
    trusted_peer_public_b64: str | None = None,
) -> ReceiptVerificationResult:
    """Offline cryptographic verifier checking both Host counter-signature and Helper attestation."""
    if not isinstance(receipt, Mapping):
        return ReceiptVerificationResult(False, "receipt_not_object")
    if receipt.get("schema") != RECEIPT_SCHEMA:
        return ReceiptVerificationResult(False, "receipt_schema_mismatch")
    if any(k in receipt for k in FORBIDDEN_FIELDS):
        return ReceiptVerificationResult(False, "receipt_contains_forbidden_field")
    if receipt.get("contains_prompt") is not False or receipt.get("contains_output") is not False:
        return ReceiptVerificationResult(False, "receipt_privacy_invariant_violated")

    host_pub_b64 = trusted_host_public_b64 or str(receipt.get("host_sign_public_b64") or "")
    if not host_pub_b64 or (trusted_host_public_b64 and str(receipt.get("host_sign_public_b64") or "") != trusted_host_public_b64):
        return ReceiptVerificationResult(False, "host_public_key_mismatch")

    host_sig = str(receipt.get("host_signature_b64") or "")
    body = {k: v for k, v in receipt.items() if k != "host_signature_b64"}
    try:
        host_pub = ed25519_public_from_b64(host_pub_b64)
        host_pub.verify(b64d(host_sig), canonical_json(body))
    except Exception:
        return ReceiptVerificationResult(False, "host_signature_invalid")

    locus = str(receipt.get("execution_locus") or "")
    att = receipt.get("helper_attestation")
    dual = False
    if locus == "remote_peer":
        if not isinstance(att, Mapping):
            return ReceiptVerificationResult(False, "missing_helper_attestation")
        peer_pub = trusted_peer_public_b64 or str(att.get("helper_sign_public_b64") or "")
        ok, code = verify_helper_attestation(
            att,
            expected_peer_id=str(receipt.get("peer_id") or ""),
            expected_peer_sign_public_b64=peer_pub,
            expected_request_sha256=str(receipt.get("request_sha256") or ""),
            expected_response_sha256=str(receipt.get("response_sha256") or ""),
        )
        if not ok:
            return ReceiptVerificationResult(False, code)
        dual = True

    return ReceiptVerificationResult(True, "valid", str(receipt.get("receipt_id") or ""), dual)


class ReceiptLedger:
    """Bounded SQLite store for dual-signed execution receipts."""

    def __init__(self, db_path: Path, *, max_rows: int = 2000) -> None:
        self.db_path = db_path
        self.max_rows = max_rows
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_id TEXT UNIQUE NOT NULL,
                    request_id TEXT NOT NULL,
                    created_at_s REAL NOT NULL,
                    peer_id TEXT NOT NULL,
                    model_label TEXT NOT NULL,
                    dual_signed INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_receipts_req ON receipts(request_id)")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path), timeout=5.0)

    def record(self, receipt: Mapping[str, Any]) -> None:
        raw = json.dumps(dict(receipt), sort_keys=True, separators=(",", ":"))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO receipts
                (receipt_id, request_id, created_at_s, peer_id, model_label, dual_signed, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(receipt["receipt_id"]),
                    str(receipt["request_id"]),
                    float(receipt["created_at_s"]),
                    str(receipt.get("peer_id") or "local"),
                    str(receipt.get("model_label") or ""),
                    int(bool(receipt.get("dual_signed"))),
                    raw,
                ),
            )
            conn.execute(
                """
                DELETE FROM receipts WHERE seq NOT IN (
                    SELECT seq FROM receipts ORDER BY seq DESC LIMIT ?
                )
                """,
                (self.max_rows,),
            )

    def list_recent(self, limit: int = 25) -> list[dict[str, Any]]:
        lim = max(1, min(200, int(limit)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM receipts ORDER BY seq DESC LIMIT ?",
                (lim,),
            ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def get(self, identifier: str) -> dict[str, Any] | None:
        key = str(identifier or "").strip()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM receipts WHERE receipt_id = ? OR request_id = ? ORDER BY seq DESC LIMIT 1",
                (key, key),
            ).fetchone()
        return json.loads(row[0]) if row else None
