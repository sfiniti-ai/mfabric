"""Host OpenAI `/v1` mesh router, loopback control API, peer registry, and LAN pairing server."""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import secrets
import select
import socket
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from . import __version__
from .crypto_ca import (
    ChallengeTable,
    FabricAuthority,
    b64d,
    b64e,
    build_host_client_ssl_context,
    canonical_json,
    ed25519_private_from_b64,
    load_or_create_authority,
    verify_pairing_request,
)
from .keystore import mfabric_home
from .network import (
    MFabricHTTPServer,
    PinnedMTLSConnection,
    announce_fabric_host,
    default_lan_ipv4,
    is_trusted_peer_ip,
    probe_reachback,
)
from .receipts import (
    ReceiptLedger,
    build_dual_signed_receipt,
    verify_helper_attestation,
    verify_receipt_offline,
)
from .router import PeerNodeSnapshot, RouteCandidate, select_routes
from .runtimes import (
    LocalRuntimeManager,
    SSEMetricsAccumulator,
    ServedModel,
    extract_openai_json_metrics,
    forward_loopback_openai,
)
from .telemetry import collect_node_telemetry
from .ui import DASHBOARD_HTML

MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024


class PeerRegistry:
    """Durable SQLite store of approved/revoked mTLS helper peers."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS peers (
                    peer_id TEXT PRIMARY KEY,
                    peer_label TEXT NOT NULL,
                    device_class TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    cert_sha256 TEXT NOT NULL,
                    serial_hex TEXT NOT NULL,
                    peer_sign_public_b64 TEXT NOT NULL,
                    approved_at_s REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at_s REAL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def upsert_approved(self, record: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO peers
                (peer_id, peer_label, device_class, host, port, cert_sha256, serial_hex,
                 peer_sign_public_b64, approved_at_s, revoked, revoked_at_s)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)
                ON CONFLICT(peer_id) DO UPDATE SET
                    peer_label=excluded.peer_label,
                    device_class=excluded.device_class,
                    host=excluded.host,
                    port=excluded.port,
                    cert_sha256=excluded.cert_sha256,
                    serial_hex=excluded.serial_hex,
                    peer_sign_public_b64=excluded.peer_sign_public_b64,
                    approved_at_s=excluded.approved_at_s,
                    revoked=0,
                    revoked_at_s=NULL
                """,
                (
                    str(record["peer_id"]),
                    str(record["peer_label"]),
                    str(record["device_class"]),
                    str(record["host"]),
                    int(record["port"]),
                    str(record["cert_sha256"]).lower(),
                    str(record["serial_hex"]),
                    str(record["peer_sign_public_b64"]),
                    float(record["approved_at_s"]),
                ),
            )

    def update_endpoint(self, peer_id: str, host: str, port: int) -> None:
        if not is_trusted_peer_ip(host) or not (1 <= int(port) <= 65535):
            return
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE peers SET host = ?, port = ? WHERE peer_id = ? AND revoked = 0",
                (host, int(port), peer_id),
            )

    def mark_revoked(self, peer_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM peers WHERE peer_id = ?", (peer_id,)).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE peers SET revoked = 1, revoked_at_s = ? WHERE peer_id = ?",
                (now, peer_id),
            )
            out = dict(row)
            out["revoked"] = 1
            out["revoked_at_s"] = now
            return out

    def get(self, peer_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM peers WHERE peer_id = ?", (peer_id,)).fetchone()
            return dict(row) if row else None

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM peers ORDER BY approved_at_s DESC").fetchall()
            return [dict(r) for r in rows]


class MeshHostController:
    """Coordinates local runtimes, mTLS peer health/routing, pairing approvals, and receipts."""

    def __init__(
        self,
        *,
        home: str | Path | None = None,
        console_host: str = "127.0.0.1",
        console_port: int = 8788,
        join_host: str = "",
        join_port: int = 8935,
        local_runtime: LocalRuntimeManager | None = None,
        telemetry_override_file: str | Path | None = None,
        api_key: str = "",
        enable_mdns: bool = True,
    ) -> None:
        self.home = mfabric_home(home)
        self.authority: FabricAuthority = load_or_create_authority(self.home)
        self.client_ssl = build_host_client_ssl_context(self.authority, home=self.home)
        self.peers = PeerRegistry(self.home / "peers.sqlite")
        self.receipts = ReceiptLedger(self.home / "receipts.sqlite")
        self.challenges = ChallengeTable()
        self.local_runtime = local_runtime or LocalRuntimeManager()
        self.telemetry_override_file = telemetry_override_file
        self.api_key = str(api_key or "").strip()
        self.enable_mdns = enable_mdns

        self.console_host = console_host
        self.console_port = int(console_port)
        self.advertise_ip = join_host or default_lan_ipv4()
        self.join_bind_host = join_host or "0.0.0.0"
        self.join_port = int(join_port)

        self._pending_lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._peer_status_lock = threading.Lock()
        self._peer_live_cache: dict[str, tuple[float, PeerNodeSnapshot]] = {}
        self._local_active_requests = 0
        self._local_ewma_tps = 0.0

        self.console_server: MFabricHTTPServer | None = None
        self.join_server: MFabricHTTPServer | None = None
        self._threads: list[threading.Thread] = []
        self._mdns_cm: Any = None

    @property
    def join_url(self) -> str:
        return f"http://{self.advertise_ip}:{self.join_port}"

    @property
    def openai_base_url(self) -> str:
        return f"http://127.0.0.1:{self.console_port}/v1"

    def start(self) -> None:
        console_srv = MFabricHTTPServer((self.console_host, self.console_port), HostConsoleHandler)
        console_srv.controller = self  # type: ignore[attr-defined]
        self.console_port = int(console_srv.server_address[1])
        self.console_server = console_srv

        join_srv = MFabricHTTPServer((self.join_bind_host, self.join_port), JoinPairingHandler)
        join_srv.controller = self  # type: ignore[attr-defined]
        self.join_port = int(join_srv.server_address[1])
        self.join_server = join_srv

        self._mdns_cm = announce_fabric_host(
            address=self.advertise_ip,
            port=self.join_port,
            fabric_id=self.authority.fabric_id,
            enabled=self.enable_mdns,
        )
        self._mdns_cm.__enter__()

        for srv, name in ((console_srv, "mfabric-console"), (join_srv, "mfabric-join")):
            t = threading.Thread(target=srv.serve_forever, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        if self._mdns_cm is not None:
            try:
                self._mdns_cm.__exit__(None, None, None)
            except Exception:
                pass
            self._mdns_cm = None
        for srv in (self.console_server, self.join_server):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()
        self.local_runtime.close()

    # ---- Pairing lifecycle ----

    def submit_pairing_request(self, payload: Any, *, client_ip: str) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "invalid_json"}
        nonce = str(payload.get("challenge_nonce") or "")
        if not self.challenges.consume(nonce):
            return 403, {"ok": False, "error": "challenge_invalid_or_expired"}
        ok, code = verify_pairing_request(
            payload,
            expected_fabric_id=self.authority.fabric_id,
            ca_cert_pem=self.authority.ca_cert_pem,
        )
        if not ok:
            return 400, {"ok": False, "error": code}

        ep = payload.get("endpoint") or {}
        reported_host = str(ep.get("host") or "").strip()
        # If peer connected from a LAN IP but reported loopback, prefer actual client IP
        effective_host = reported_host if is_trusted_peer_ip(reported_host) else client_ip
        if reported_host in {"127.0.0.1", "localhost"} and client_ip not in {"127.0.0.1", "::1"} and is_trusted_peer_ip(client_ip):
            effective_host = client_ip
        if not is_trusted_peer_ip(effective_host):
            return 403, {"ok": False, "error": "untrusted_peer_ip"}

        request_id = "pair-" + secrets.token_urlsafe(12)
        record = {
            "request_id": request_id,
            "status": "pending",
            "created_at_s": time.time(),
            "expires_at_s": time.time() + 300.0,
            "peer_id": str(payload["peer_id"]),
            "peer_label": str(payload["peer_label"]),
            "device_class": str(payload["device_class"]),
            "host": effective_host,
            "port": int(ep["port"]),
            "sas_phrase": str(payload["sas_phrase"]),
            "peer_tls_public_pem": str(payload["peer_tls_public_pem"]),
            "peer_sign_public_b64": str(payload["peer_sign_public_b64"]),
            "peer_cert_pem": "",
        }
        with self._pending_lock:
            self._prune_pending_locked()
            self._pending[request_id] = record
        return 200, {"ok": True, "request_id": request_id, "sas_phrase": record["sas_phrase"]}

    def _prune_pending_locked(self) -> None:
        now = time.time()
        for rid, rec in list(self._pending.items()):
            if rec["status"] == "pending" and now > rec["expires_at_s"]:
                rec["status"] = "expired"
            if now - rec["created_at_s"] > 900.0:
                self._pending.pop(rid, None)

    def list_pending(self) -> list[dict[str, Any]]:
        with self._pending_lock:
            self._prune_pending_locked()
            return [
                {
                    "request_id": r["request_id"],
                    "peer_id": r["peer_id"],
                    "peer_label": r["peer_label"],
                    "device_class": r["device_class"],
                    "host": r["host"],
                    "port": r["port"],
                    "sas_phrase": r["sas_phrase"],
                    "created_at_s": r["created_at_s"],
                }
                for r in self._pending.values()
                if r["status"] == "pending"
            ]

    def approve_pending(self, identifier: str = "") -> dict[str, Any]:
        clean = str(identifier or "").strip()
        norm_phrase = " ".join(clean.lower().split())
        with self._pending_lock:
            self._prune_pending_locked()
            pending_rows = [r for r in self._pending.values() if r["status"] == "pending"]
            if not pending_rows:
                raise ValueError("no_pending_pairing_requests")
            if clean in {"", "latest"}:
                if len(pending_rows) > 1:
                    raise ValueError(
                        "multiple_pending_pairing_requests: pass the exact request_id, peer_id, or 6-word phrase"
                    )
                target = pending_rows[0]
            else:
                matches = [
                    r
                    for r in pending_rows
                    if clean == r["request_id"]
                    or clean == r["peer_id"]
                    or norm_phrase == r["sas_phrase"]
                ]
                if not matches:
                    raise ValueError(f"pending_request_not_found:{clean}")
                if len(matches) > 1:
                    raise ValueError(
                        f"ambiguous_pending_request:{clean}: pass the exact request_id or 6-word phrase"
                    )
                target = matches[0]

            issued = self.authority.issue_peer_certificate(
                peer_id=target["peer_id"],
                peer_tls_public_pem=target["peer_tls_public_pem"],
                peer_sign_public_b64=target["peer_sign_public_b64"],
                ip_addresses=(target["host"],),
            )
            now = time.time()
            self.peers.upsert_approved(
                {
                    "peer_id": target["peer_id"],
                    "peer_label": target["peer_label"],
                    "device_class": target["device_class"],
                    "host": target["host"],
                    "port": target["port"],
                    "cert_sha256": issued["cert_sha256"],
                    "serial_hex": issued["serial_hex"],
                    "peer_sign_public_b64": target["peer_sign_public_b64"],
                    "approved_at_s": now,
                }
            )
            target["status"] = "approved"
            target["peer_cert_pem"] = issued["cert_pem"]
            with self._peer_status_lock:
                self._peer_live_cache.pop(target["peer_id"], None)
            return {
                "ok": True,
                "request_id": target["request_id"],
                "peer_id": target["peer_id"],
                "peer_label": target["peer_label"],
                "host": target["host"],
                "port": target["port"],
                "cert_sha256": issued["cert_sha256"],
            }

    def reject_pending(self, identifier: str) -> dict[str, Any]:
        clean = str(identifier or "").strip()
        norm_phrase = " ".join(clean.lower().split())
        with self._pending_lock:
            self._prune_pending_locked()
            matches = [
                r
                for r in self._pending.values()
                if r["status"] == "pending"
                and (clean == r["request_id"] or clean == r["peer_id"] or norm_phrase == r["sas_phrase"])
            ]
            if not matches:
                raise ValueError("pending_request_not_found")
            if len(matches) > 1:
                raise ValueError("ambiguous_pending_request: pass the exact request_id")
            target = matches[0]
            target["status"] = "rejected"
            return {"ok": True, "request_id": target["request_id"], "status": "rejected"}

    def pairing_result(self, request_id: str) -> dict[str, Any]:
        with self._pending_lock:
            self._prune_pending_locked()
            rec = self._pending.get(str(request_id or "").strip())
            if rec is None:
                return {"status": "unknown"}
            out: dict[str, Any] = {"status": rec["status"], "peer_id": rec["peer_id"]}
            if rec["status"] == "approved":
                out["peer_cert_pem"] = rec["peer_cert_pem"]
                out["host_sign_public_b64"] = self.authority.host_sign_public_b64
            return out

    def revoke_peer(self, peer_id: str) -> dict[str, Any]:
        rec = self.peers.mark_revoked(str(peer_id or "").strip())
        if rec is None:
            raise ValueError(f"peer_not_found:{peer_id}")
        with self._peer_status_lock:
            self._peer_live_cache.pop(rec["peer_id"], None)

        # Best-effort signed mTLS revocation push so an active helper shuts down immediately
        notified = False
        try:
            body = {
                "schema": "mfabric.revocation_notice.v3",
                "fabric_id": self.authority.fabric_id,
                "peer_id": rec["peer_id"],
                "revoked_at_s": rec["revoked_at_s"],
            }
            sig = b64e(ed25519_private_from_b64(self.authority.host_sign_private_b64).sign(canonical_json(body)))
            payload = json.dumps({**body, "host_signature_b64": sig}).encode("utf-8")
            conn = PinnedMTLSConnection(
                rec["host"],
                int(rec["port"]),
                ssl_context=self.client_ssl,
                expected_cert_sha256=rec["cert_sha256"],
                expected_peer_id=rec["peer_id"],
                timeout=2.0,
            )
            try:
                conn.request("POST", "/mesh/v1/revoked", body=payload, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                notified = resp.status == 200
            finally:
                conn.close()
        except Exception:
            notified = False
        return {"ok": True, "peer_id": rec["peer_id"], "revoked": True, "helper_notified": notified}

    # ---- Mesh node probing & routing ----

    def _probe_remote_peer(self, row: dict[str, Any], *, force: bool = False) -> PeerNodeSnapshot:
        peer_id = str(row["peer_id"])
        if bool(row.get("revoked")):
            return PeerNodeSnapshot(
                peer_id=peer_id,
                peer_label=str(row["peer_label"]),
                is_local=False,
                healthy=False,
                revoked=True,
                host=str(row["host"]),
                port=int(row["port"]),
                cert_sha256=str(row["cert_sha256"]),
                peer_sign_public_b64=str(row["peer_sign_public_b64"]),
                models=(),
                telemetry={},
            )

        now = time.monotonic()
        with self._peer_status_lock:
            cached = self._peer_live_cache.get(peer_id)
            if not force and cached is not None and (now - cached[0]) < 1.5:
                return cached[1]

        conn = PinnedMTLSConnection(
            str(row["host"]),
            int(row["port"]),
            ssl_context=self.client_ssl,
            expected_cert_sha256=str(row["cert_sha256"]),
            expected_peer_id=peer_id,
            timeout=2.0,
        )
        try:
            conn.request("GET", "/mesh/v1/status", headers={"Accept": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"status_{resp.status}")
            data = json.loads(resp.read(1024 * 1024).decode("utf-8"))
            models = tuple(
                ServedModel(
                    id=str(m["id"]),
                    backend=str(m.get("backend") or "remote"),
                    openai_base_url="",
                    loaded_in_vram=bool(m.get("loaded_in_vram")),
                    size_bytes=int(m.get("size_bytes") or 0),
                    model_digest=str(m.get("model_digest") or ""),
                    context_length=int(m.get("context_length") or 8192),
                )
                for m in (data.get("models") or [])
                if isinstance(m, dict) and m.get("id")
            )
            snap = PeerNodeSnapshot(
                peer_id=peer_id,
                peer_label=str(data.get("peer_label") or row["peer_label"]),
                is_local=False,
                healthy=bool(data.get("healthy", True)) and not bool(data.get("revoked")),
                revoked=bool(data.get("revoked")),
                host=str(row["host"]),
                port=int(row["port"]),
                cert_sha256=str(row["cert_sha256"]),
                peer_sign_public_b64=str(row["peer_sign_public_b64"]),
                models=models,
                telemetry=dict(data.get("telemetry") or {}),
                active_requests=int(data.get("active_requests") or 0),
                ewma_tok_per_s=float(data.get("ewma_tok_per_s") or 0.0),
            )
        except Exception:
            snap = PeerNodeSnapshot(
                peer_id=peer_id,
                peer_label=str(row["peer_label"]),
                is_local=False,
                healthy=False,
                revoked=False,
                host=str(row["host"]),
                port=int(row["port"]),
                cert_sha256=str(row["cert_sha256"]),
                peer_sign_public_b64=str(row["peer_sign_public_b64"]),
                models=(),
                telemetry={},
            )
        finally:
            conn.close()

        with self._peer_status_lock:
            self._peer_live_cache[peer_id] = (now, snap)
        return snap

    def snapshot_nodes(self, *, force: bool = False) -> list[PeerNodeSnapshot]:
        local_models = tuple(self.local_runtime.refresh(force=force))
        local_telem = collect_node_telemetry(override_file=self.telemetry_override_file)
        local_node = PeerNodeSnapshot(
            peer_id="local",
            peer_label="local-host",
            is_local=True,
            healthy=True,
            revoked=False,
            host="127.0.0.1",
            port=self.console_port,
            cert_sha256="",
            peer_sign_public_b64=self.authority.host_sign_public_b64,
            models=local_models,
            telemetry=local_telem,
            active_requests=self._local_active_requests,
            ewma_tok_per_s=self._local_ewma_tps,
        )
        rows = self.peers.list_all()
        if not rows:
            return [local_node]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(rows))) as pool:
            remote_snaps = list(pool.map(lambda r: self._probe_remote_peer(r, force=force), rows))
        return [local_node, *remote_snaps]

    def openai_models_payload(self) -> dict[str, Any]:
        nodes = self.snapshot_nodes()
        now_i = int(time.time())
        cards: list[dict[str, Any]] = []
        seen_canonical: set[str] = set()

        auto_routes = select_routes(nodes, "auto")
        if auto_routes:
            cards.append(
                {
                    "id": "auto",
                    "object": "model",
                    "created": now_i,
                    "owned_by": "mfabric-router",
                    "mfabric": auto_routes[0].public(),
                }
            )
            fast_routes = select_routes(nodes, "fast")
            if fast_routes:
                cards.append(
                    {
                        "id": "fast",
                        "object": "model",
                        "created": now_i,
                        "owned_by": "mfabric-router",
                        "mfabric": fast_routes[0].public(),
                    }
                )

        for cand in auto_routes:
            if cand.model.id not in seen_canonical:
                seen_canonical.add(cand.model.id)
                cards.append(
                    {
                        "id": cand.model.id,
                        "object": "model",
                        "created": now_i,
                        "owned_by": cand.node.peer_id,
                        "mfabric": cand.public(),
                    }
                )
            cards.append(
                {
                    "id": f"@{cand.node.peer_id}/{cand.model.id}",
                    "object": "model",
                    "created": now_i,
                    "owned_by": cand.node.peer_id,
                    "mfabric": {**cand.public(), "pinned": True},
                }
            )
        return {"object": "list", "data": cards}

    def status_payload(self) -> dict[str, Any]:
        nodes = self.snapshot_nodes(force=True)
        return {
            "schema": "mfabric.mesh_status.v3",
            "version": __version__,
            "fabric_id": self.authority.fabric_id,
            "host_sign_public_b64": self.authority.host_sign_public_b64,
            "openai_base_url": self.openai_base_url,
            "join_url": self.join_url,
            "pending_requests": self.list_pending(),
            "nodes": [
                {
                    "peer_id": n.peer_id,
                    "peer_label": n.peer_label,
                    "is_local": n.is_local,
                    "healthy": n.healthy,
                    "revoked": n.revoked,
                    "endpoint": f"{n.host}:{n.port}" if not n.is_local else "loopback",
                    "mtls_pinned_cert_sha256": n.cert_sha256[:16] if n.cert_sha256 else "",
                    "active_requests": n.active_requests,
                    "ewma_tok_per_s": n.ewma_tok_per_s,
                    "models": [m.public() for m in n.models],
                    "telemetry": n.telemetry,
                }
                for n in nodes
            ],
            "recent_receipts": self.receipts.list_recent(10),
        }


def _check_loopback_csrf_and_auth(handler: BaseHTTPRequestHandler, controller: MeshHostController, *, method: str) -> tuple[bool, int, str]:
    client_ip = str(handler.client_address[0] if handler.client_address else "")
    try:
        is_loopback = ipaddress.ip_address(client_ip.split("%", 1)[0]).is_loopback
    except ValueError:
        is_loopback = False

    port = controller.console_port
    allowed_hosts = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
    }
    if controller.console_host not in {"127.0.0.1", "localhost", "::1"}:
        allowed_hosts.add(f"{controller.console_host}:{port}")

    raw_host = str(handler.headers.get("Host") or "").strip().lower()
    if not raw_host or raw_host not in allowed_hosts:
        return False, 403, "host_header_rejected"

    auth_hdr = str(handler.headers.get("Authorization") or "")
    has_valid_bearer = bool(
        controller.api_key and hmac.compare_digest(auth_hdr, f"Bearer {controller.api_key}")
    )

    req_path = urllib.parse.urlsplit(handler.path).path
    if not is_loopback and not has_valid_bearer:
        return False, 401, "bearer_api_key_required"
    if controller.api_key and (req_path.startswith("/v1") or req_path.startswith("/api/")) and not has_valid_bearer:
        return False, 401, "bearer_api_key_required"

    # Protect BOTH /api/* and /v1/* against cross-origin browser CSRF (including Origin: null)
    raw_origin = str(handler.headers.get("Origin") or "").strip().lower()
    if raw_origin and not has_valid_bearer:
        allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}", f"http://[::1]:{port}"}
        if raw_origin not in allowed_origins:
            return False, 403, "origin_rejected"

    if method == "POST":
        ctype = str(handler.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return False, 415, "application_json_required"

    return True, 200, "ok"


class HostConsoleHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    @property
    def controller(self) -> MeshHostController:
        return self.server.controller  # type: ignore[attr-defined]

    def _drain_small_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
            if 0 < length <= 65536:
                prev_timeout = self.connection.gettimeout()
                self.connection.settimeout(0.25)
                try:
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(remaining, 16384))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                finally:
                    self.connection.settimeout(prev_timeout)
        except Exception:
            pass

    def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_openai_error(self, status: int, code: str, message: str) -> None:
        self._send_json(
            status,
            {
                "error": {
                    "message": message,
                    "type": "invalid_request_error" if status < 500 else "server_error",
                    "code": code,
                }
            },
        )

    def _read_json_body(self) -> tuple[bytes, dict[str, Any]]:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            raise ValueError("request_body_too_large")
        raw = self.rfile.read(length) if length else b"{}"
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("json_object_required")
        return raw, parsed

    def do_OPTIONS(self) -> None:  # noqa: N802
        ok, status, code = _check_loopback_csrf_and_auth(self, self.controller, method="OPTIONS")
        if not ok:
            self._send_json(status, {"ok": False, "error": code}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return
        self.send_response(204)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        ok, status, code = _check_loopback_csrf_and_auth(self, self.controller, method="GET")
        if not ok:
            self._send_json(status, {"ok": False, "error": code}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path in {"/", "/index.html"}:
            body = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "fabric_id": self.controller.authority.fabric_id,
                    "auth_required": bool(self.controller.api_key),
                },
            )
            return
        if path == "/api/status":
            self._send_json(200, self.controller.status_payload())
            return
        if path == "/api/pending":
            self._send_json(200, {"pending": self.controller.list_pending()})
            return
        if path == "/api/receipts":
            qs = urllib.parse.parse_qs(parsed.query)
            limit = int((qs.get("limit") or ["25"])[0])
            self._send_json(200, {"receipts": self.controller.receipts.list_recent(limit)})
            return
        if path.startswith("/api/receipts/"):
            ident = urllib.parse.unquote(path[len("/api/receipts/") :])
            rcpt = self.controller.receipts.get(ident)
            if rcpt is None:
                self._send_json(404, {"ok": False, "error": "receipt_not_found"})
                return
            ver = verify_receipt_offline(rcpt, trusted_host_public_b64=self.controller.authority.host_sign_public_b64)
            self._send_json(200, {"ok": True, "verification": {"valid": ver.valid, "code": ver.code, "dual_signed": ver.dual_signed}, "receipt": rcpt})
            return
        if path == "/v1/models":
            self._send_json(200, self.controller.openai_models_payload())
            return
        self._send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        ok, status, code = _check_loopback_csrf_and_auth(self, self.controller, method="POST")
        if not ok:
            self._drain_small_body()
            self._send_json(status, {"ok": False, "error": code}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return
        path = urllib.parse.urlsplit(self.path).path
        try:
            raw_body, payload = self._read_json_body()
        except ValueError as exc:
            self._send_openai_error(400, "invalid_request", str(exc))
            return

        if path == "/api/approve":
            try:
                res = self.controller.approve_pending(str(payload.get("identifier") or ""))
                self._send_json(200, res)
            except ValueError as exc:
                msg = str(exc)
                err_code = 409 if msg.startswith(("multiple_pending_", "ambiguous_pending_")) else 404
                self._send_json(err_code, {"ok": False, "error": msg})
            return
        if path == "/api/reject":
            try:
                res = self.controller.reject_pending(str(payload.get("identifier") or ""))
                self._send_json(200, res)
            except ValueError as exc:
                msg = str(exc)
                err_code = 409 if msg.startswith("ambiguous_pending_") else 404
                self._send_json(err_code, {"ok": False, "error": msg})
            return
        if path == "/api/revoke":
            try:
                res = self.controller.revoke_peer(str(payload.get("peer_id") or ""))
                self._send_json(200, res)
            except ValueError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            return
        if path == "/api/down":
            self._send_json(200, {"ok": True, "stopping": True})
            threading.Thread(target=self.controller.stop, daemon=True).start()
            return

        if path in {"/v1/chat/completions", "/v1/completions", "/v1/embeddings"}:
            self._handle_openai_proxy(path, raw_body, payload)
            return

        self._send_json(404, {"ok": False, "error": "not_found"})

    def _handle_openai_proxy(self, path: str, raw_body: bytes, payload: dict[str, Any]) -> None:
        requested_model = str(payload.get("model") or "auto").strip()
        nodes = self.controller.snapshot_nodes()
        candidates = select_routes(nodes, requested_model)
        if not candidates:
            # Force one fresh probe in case a helper just came online
            nodes = self.controller.snapshot_nodes(force=True)
            candidates = select_routes(nodes, requested_model)
        if not candidates:
            self._send_openai_error(
                404,
                "no_healthy_model_route",
                f"No healthy local or paired MFabric peer is currently serving '{requested_model}'.",
            )
            return

        request_id = "req-" + secrets.token_urlsafe(12)
        stream = bool(payload.get("stream")) and path != "/v1/embeddings"
        last_err = "upstream_unavailable"

        for idx, cand in enumerate(candidates):
            # Re-verify revocation immediately before dispatch
            if not cand.node.is_local:
                db_row = self.controller.peers.get(cand.node.peer_id)
                if db_row is None or bool(db_row.get("revoked")):
                    last_err = "peer_revoked"
                    if cand.pinned:
                        break
                    continue

            rewritten = dict(payload)
            rewritten["model"] = cand.model.id
            forward_bytes = json.dumps(rewritten, separators=(",", ":")).encode("utf-8")
            req_sha256 = hashlib.sha256(forward_bytes).hexdigest()

            try:
                if cand.node.is_local:
                    self._execute_local_candidate(
                        cand,
                        path=path,
                        forward_bytes=forward_bytes,
                        req_sha256=req_sha256,
                        request_id=request_id,
                        stream=stream,
                    )
                else:
                    self._execute_remote_candidate(
                        cand,
                        path=path,
                        forward_bytes=forward_bytes,
                        req_sha256=req_sha256,
                        request_id=request_id,
                        stream=stream,
                    )
                return
            except _PreFirstByteFailoverError as exc:
                last_err = str(exc)
                with self.controller._peer_status_lock:
                    self.controller._peer_live_cache.pop(cand.node.peer_id, None)
                if cand.pinned or idx == len(candidates) - 1:
                    break
                continue

        self._send_openai_error(502, last_err, f"MFabric route execution failed: {last_err}")

    def _execute_local_candidate(
        self,
        cand: RouteCandidate,
        *,
        path: str,
        forward_bytes: bytes,
        req_sha256: str,
        request_id: str,
        stream: bool,
    ) -> None:
        resolved = self.controller.local_runtime.resolve_model(cand.model.id)
        if resolved is None:
            raise _PreFirstByteFailoverError("local_model_unavailable")
        served, upstream_key = resolved
        started_ns = time.perf_counter_ns()
        self.controller._local_active_requests += 1
        try:
            try:
                status, ctype, result = forward_loopback_openai(
                    served,
                    api_key=upstream_key,
                    subpath=path[3:],
                    body_bytes=forward_bytes,
                    stream=stream,
                )
            except Exception as exc:
                raise _PreFirstByteFailoverError(f"local_connect_error:{type(exc).__name__}") from exc

            if status >= 500:
                raise _PreFirstByteFailoverError(f"local_upstream_{status}")

            if isinstance(result, bytes):
                wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                if status >= 400:
                    self.send_response(status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(result)))
                    self.end_headers()
                    self.wfile.write(result)
                    return
                metrics = extract_openai_json_metrics(result)
                rcpt = build_dual_signed_receipt(
                    fabric_id=self.controller.authority.fabric_id,
                    request_id=request_id,
                    execution_locus="local_host",
                    route_mode=cand.route_mode,
                    peer_id="local",
                    runtime_backend=served.backend,
                    model_id=served.id,
                    request_sha256=req_sha256,
                    response_sha256=metrics["response_sha256"],
                    prompt_tokens=metrics["prompt_tokens"],
                    completion_tokens=metrics["completion_tokens"],
                    wall_ms=wall_ms,
                    tls_version="loopback",
                    tls_cipher="",
                    helper_attestation=None,
                    helper_attestation_verified=False,
                    host_sign_private_b64=self.controller.authority.host_sign_private_b64,
                    host_sign_public_b64=self.controller.authority.host_sign_public_b64,
                )
                self.controller.receipts.record(rcpt)
                out_bytes = _inject_receipt_into_json(result, rcpt)
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("X-MFabric-Request-Id", request_id)
                self.send_header("X-MFabric-Receipt-Id", rcpt["receipt_id"])
                self.send_header("X-MFabric-Peer", "local")
                self.send_header("Content-Length", str(len(out_bytes)))
                self.end_headers()
                self.wfile.write(out_bytes)
                return

            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-MFabric-Request-Id", request_id)
            self.send_header("X-MFabric-Peer", "local")
            self.end_headers()
            acc = SSEMetricsAccumulator()
            try:
                for line in result:
                    if _tcp_peer_closed(self.connection):
                        if hasattr(result, "close"):
                            result.close()  # type: ignore[attr-defined]
                        return
                    acc.feed_line(line)
                    self.wfile.write(line)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                if hasattr(result, "close"):
                    result.close()  # type: ignore[attr-defined]
                return
            wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
            fin = acc.finalize()
            rcpt = build_dual_signed_receipt(
                fabric_id=self.controller.authority.fabric_id,
                request_id=request_id,
                execution_locus="local_host",
                route_mode=cand.route_mode,
                peer_id="local",
                runtime_backend=served.backend,
                model_id=served.id,
                request_sha256=req_sha256,
                response_sha256=fin["response_sha256"],
                prompt_tokens=fin["prompt_tokens"],
                completion_tokens=fin["completion_tokens"],
                wall_ms=wall_ms,
                tls_version="loopback",
                tls_cipher="",
                helper_attestation=None,
                helper_attestation_verified=False,
                host_sign_private_b64=self.controller.authority.host_sign_private_b64,
                host_sign_public_b64=self.controller.authority.host_sign_public_b64,
            )
            self.controller.receipts.record(rcpt)
        finally:
            self.controller._local_active_requests = max(0, self.controller._local_active_requests - 1)

    def _execute_remote_candidate(
        self,
        cand: RouteCandidate,
        *,
        path: str,
        forward_bytes: bytes,
        req_sha256: str,
        request_id: str,
        stream: bool,
    ) -> None:
        started_ns = time.perf_counter_ns()
        conn = PinnedMTLSConnection(
            cand.node.host,
            cand.node.port,
            ssl_context=self.controller.client_ssl,
            expected_cert_sha256=cand.node.cert_sha256,
            expected_peer_id=cand.node.peer_id,
            timeout=180.0,
        )
        try:
            try:
                conn.request(
                    "POST",
                    path,
                    body=forward_bytes,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream" if stream else "application/json",
                        "X-MFabric-Request-Id": request_id,
                        "X-MFabric-Request-Sha256": req_sha256,
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
            except Exception as exc:
                conn.close()
                raise _PreFirstByteFailoverError(f"peer_mtls_failed:{type(exc).__name__}") from exc

            status = int(resp.status)
            ctype = str(resp.getheader("Content-Type") or "application/json")
            if status >= 500 or status == 403:
                conn.close()
                raise _PreFirstByteFailoverError(f"peer_http_{status}")

            if not stream or status >= 400 or "text/event-stream" not in ctype.lower():
                raw = resp.read(16 * 1024 * 1024)
                att_b64 = str(resp.getheader("X-MFabric-Helper-Attestation") or "")
                conn.close()
                wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                if status >= 400:
                    self.send_response(status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                metrics = extract_openai_json_metrics(raw)
                att_obj = _decode_attestation(att_b64)
                att_ok = False
                if att_obj is not None:
                    att_ok, _ = verify_helper_attestation(
                        att_obj,
                        expected_peer_id=cand.node.peer_id,
                        expected_peer_sign_public_b64=cand.node.peer_sign_public_b64,
                        expected_request_sha256=req_sha256,
                        expected_response_sha256=metrics["response_sha256"],
                    )
                rcpt = build_dual_signed_receipt(
                    fabric_id=self.controller.authority.fabric_id,
                    request_id=request_id,
                    execution_locus="remote_peer",
                    route_mode=cand.route_mode,
                    peer_id=cand.node.peer_id,
                    runtime_backend=cand.model.backend,
                    model_id=cand.model.id,
                    request_sha256=req_sha256,
                    response_sha256=metrics["response_sha256"],
                    prompt_tokens=metrics["prompt_tokens"],
                    completion_tokens=metrics["completion_tokens"],
                    wall_ms=wall_ms,
                    tls_version=conn.negotiated_tls_version,
                    tls_cipher=conn.negotiated_cipher,
                    helper_attestation=att_obj if att_ok else None,
                    helper_attestation_verified=att_ok,
                    host_sign_private_b64=self.controller.authority.host_sign_private_b64,
                    host_sign_public_b64=self.controller.authority.host_sign_public_b64,
                )
                self.controller.receipts.record(rcpt)
                out_bytes = _inject_receipt_into_json(raw, rcpt)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("X-MFabric-Request-Id", request_id)
                self.send_header("X-MFabric-Receipt-Id", rcpt["receipt_id"])
                self.send_header("X-MFabric-Peer", cand.node.peer_id)
                self.send_header("Content-Length", str(len(out_bytes)))
                self.end_headers()
                self.wfile.write(out_bytes)
                return

            # Streaming SSE over mTLS with instant client-disconnect propagation & dual-signed receipt
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-MFabric-Request-Id", request_id)
            self.send_header("X-MFabric-Peer", cand.node.peer_id)
            self.end_headers()

            acc = SSEMetricsAccumulator()
            att_obj = None
            aborted = False
            try:
                while True:
                    if _tcp_peer_closed(self.connection):
                        aborted = True
                        break
                    line = resp.fp.readline(1024 * 1024)
                    if not line:
                        break
                    if line.startswith(b": mfabric-attestation "):
                        b64_part = line[len(b": mfabric-attestation ") :].strip().decode("ascii", errors="ignore")
                        att_obj = _decode_attestation(b64_part)
                        continue
                    if line.strip() == b"data: [DONE]":
                        # Persist dual-signed receipt BEFORE sending [DONE] so clients closing on [DONE] never race receipt storage
                        wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                        fin = acc.finalize()
                        att_ok = False
                        if att_obj is not None:
                            att_ok, _ = verify_helper_attestation(
                                att_obj,
                                expected_peer_id=cand.node.peer_id,
                                expected_peer_sign_public_b64=cand.node.peer_sign_public_b64,
                                expected_request_sha256=req_sha256,
                                expected_response_sha256=fin["response_sha256"],
                            )
                        rcpt = build_dual_signed_receipt(
                            fabric_id=self.controller.authority.fabric_id,
                            request_id=request_id,
                            execution_locus="remote_peer",
                            route_mode=cand.route_mode,
                            peer_id=cand.node.peer_id,
                            runtime_backend=cand.model.backend,
                            model_id=cand.model.id,
                            request_sha256=req_sha256,
                            response_sha256=fin["response_sha256"],
                            prompt_tokens=fin["prompt_tokens"],
                            completion_tokens=fin["completion_tokens"],
                            wall_ms=wall_ms,
                            tls_version=conn.negotiated_tls_version,
                            tls_cipher=conn.negotiated_cipher,
                            helper_attestation=att_obj if att_ok else None,
                            helper_attestation_verified=att_ok,
                            host_sign_private_b64=self.controller.authority.host_sign_private_b64,
                            host_sign_public_b64=self.controller.authority.host_sign_public_b64,
                        )
                        self.controller.receipts.record(rcpt)
                        self.wfile.write(b"data: [DONE]\n\n")
                        self.wfile.flush()
                        return
                    acc.feed_line(line)
                    self.wfile.write(line)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                aborted = True
            finally:
                try:
                    resp.close()
                finally:
                    conn.close()

            if aborted:
                return

            wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
            fin = acc.finalize()
            att_ok = False
            if att_obj is not None:
                att_ok, _ = verify_helper_attestation(
                    att_obj,
                    expected_peer_id=cand.node.peer_id,
                    expected_peer_sign_public_b64=cand.node.peer_sign_public_b64,
                    expected_request_sha256=req_sha256,
                    expected_response_sha256=fin["response_sha256"],
                )
            rcpt = build_dual_signed_receipt(
                fabric_id=self.controller.authority.fabric_id,
                request_id=request_id,
                execution_locus="remote_peer",
                route_mode=cand.route_mode,
                peer_id=cand.node.peer_id,
                runtime_backend=cand.model.backend,
                model_id=cand.model.id,
                request_sha256=req_sha256,
                response_sha256=fin["response_sha256"],
                prompt_tokens=fin["prompt_tokens"],
                completion_tokens=fin["completion_tokens"],
                wall_ms=wall_ms,
                tls_version=conn.negotiated_tls_version,
                tls_cipher=conn.negotiated_cipher,
                helper_attestation=att_obj if att_ok else None,
                helper_attestation_verified=att_ok,
                host_sign_private_b64=self.controller.authority.host_sign_private_b64,
                host_sign_public_b64=self.controller.authority.host_sign_public_b64,
            )
            self.controller.receipts.record(rcpt)
        except BaseException:
            conn.close()
            raise


class _PreFirstByteFailoverError(RuntimeError):
    pass


def _tcp_peer_closed(sock: socket.socket) -> bool:
    """Detect HTTP/1.1 client half-close (FIN) or reset immediately without waiting for 64 KB buffer fill."""
    try:
        readable, _, _ = select.select([sock], [], [], 0.0)
        if not readable:
            return False
        data = sock.recv(1, socket.MSG_PEEK)
        return len(data) == 0
    except BlockingIOError:
        return False
    except OSError:
        return True


def _decode_attestation(att_b64: str) -> dict[str, Any] | None:
    if not att_b64:
        return None
    try:
        obj = json.loads(b64d(att_b64).decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _inject_receipt_into_json(raw_body: bytes, receipt: dict[str, Any]) -> bytes:
    try:
        obj = json.loads(raw_body.decode("utf-8"))
        if isinstance(obj, dict):
            obj["mfabric_receipt"] = receipt
            return json.dumps(obj, separators=(",", ":")).encode("utf-8")
    except Exception:
        pass
    return raw_body


class JoinPairingHandler(BaseHTTPRequestHandler):
    """Public LAN pairing surface (exposes zero admin actions and zero model endpoints)."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    @property
    def controller(self) -> MeshHostController:
        return self.server.controller  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        client_ip = str(self.client_address[0] if self.client_address else "")
        if not is_trusted_peer_ip(client_ip):
            self._send_json(403, {"ok": False, "error": "lan_or_private_mesh_only"})
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/pair/info":
            ch = self.controller.challenges.mint()
            self._send_json(
                200,
                {
                    "schema": "mfabric.pair_info.v3",
                    "fabric_id": self.controller.authority.fabric_id,
                    "ca_cert_pem": self.controller.authority.ca_cert_pem,
                    "challenge_nonce": ch["nonce"],
                    "expires_at_s": ch["expires_at_s"],
                },
            )
            return

        if path == "/pair/result":
            qs = urllib.parse.parse_qs(parsed.query)
            rid = str((qs.get("request_id") or [""])[0])
            self._send_json(200, self.controller.pairing_result(rid))
            return

        if path == "/pair/reachback":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                port = int((qs.get("port") or ["0"])[0])
            except ValueError:
                self._send_json(400, {"reachable": False, "error": "invalid_port"})
                return
            peer_id = str((qs.get("peer_id") or [""])[0]).strip()
            res = probe_reachback(client_ip, port)
            # DHCP auto-heal: if an approved peer's IP changed, verify its pinned mTLS cert at the new IP before updating
            if res.get("reachable") and peer_id:
                rec = self.controller.peers.get(peer_id)
                if rec and not bool(rec.get("revoked")) and (rec["host"] != client_ip or int(rec["port"]) != port):
                    try:
                        conn = PinnedMTLSConnection(
                            client_ip,
                            port,
                            ssl_context=self.controller.client_ssl,
                            expected_cert_sha256=str(rec["cert_sha256"]),
                            expected_peer_id=peer_id,
                            timeout=2.0,
                        )
                        conn.request("GET", "/mesh/v1/status")
                        if conn.getresponse().status == 200:
                            self.controller.peers.update_endpoint(peer_id, client_ip, port)
                        conn.close()
                    except Exception:
                        pass
            self._send_json(200, res)
            return

        self._send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        client_ip = str(self.client_address[0] if self.client_address else "")
        if not is_trusted_peer_ip(client_ip):
            try:
                ln = int(self.headers.get("Content-Length") or "0")
                if 0 < ln <= 65536:
                    _ = self.rfile.read(ln)
            except Exception:
                pass
            self._send_json(403, {"ok": False, "error": "lan_or_private_mesh_only"})
            self.close_connection = True
            return
        if urllib.parse.urlsplit(self.path).path != "/pair/request":
            self._send_json(404, {"ok": False, "error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 256 * 1024:
                self._send_json(400, {"ok": False, "error": "invalid_content_length"})
                return
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return
        status, resp = self.controller.submit_pairing_request(payload, client_ip=client_ip)
        self._send_json(status, resp)
