"""mTLS 1.3 Helper Node server and zero-keyfile pairing/join client."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import secrets
import select
import socket
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from .crypto_ca import (
    b64d,
    b64e,
    build_helper_server_ssl_context,
    canonical_json,
    cert_pem_fingerprint_sha256,
    create_pairing_request,
    ed25519_public_from_b64,
    extract_cert_uri_sans,
    generate_ed25519_keypair_b64,
    generate_tls_keypair_pem,
)
from .keystore import PrivateSecretStore, SecretNotFound, mfabric_home
from .network import (
    MFabricHTTPServer,
    default_lan_ipv4,
    direct_json,
    firewall_remediation_hint,
    scan_fabric_hosts,
)
from .receipts import build_and_sign_helper_attestation
from .runtimes import (
    LocalRuntimeManager,
    SSEMetricsAccumulator,
    extract_openai_json_metrics,
    forward_loopback_openai,
)
from .telemetry import collect_node_telemetry

MAX_HELPER_BODY_BYTES = 8 * 1024 * 1024


class HelperMTLSServer(MFabricHTTPServer):
    """Strict TLS 1.3 mutual-TLS server exposing loopback runtimes only to the paired Fabric Host."""

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        enrollment: dict[str, Any],
        runtime_manager: LocalRuntimeManager,
        telemetry_override_file: str | Path | None = None,
        home: str | Path | None = None,
    ) -> None:
        super().__init__(server_address, HelperMTLSHandler)
        self.enrollment = dict(enrollment)
        self.fabric_id = str(enrollment["fabric_id"])
        self.peer_id = str(enrollment["peer_id"])
        self.peer_label = str(enrollment.get("peer_label") or socket.gethostname())
        self.host_sign_public_b64 = str(enrollment["host_sign_public_b64"])
        self.peer_sign_private_b64 = str(enrollment["peer_sign_private_b64"])
        self.peer_sign_public_b64 = str(enrollment["peer_sign_public_b64"])
        self.runtime_manager = runtime_manager
        self.telemetry_override_file = telemetry_override_file
        self.home = mfabric_home(home)
        self.revoked = False
        self.active_requests = 0
        self.ewma_tok_per_s = 0.0
        self._metrics_lock = threading.Lock()

        ssl_ctx = build_helper_server_ssl_context(
            ca_cert_pem=str(enrollment["ca_cert_pem"]),
            peer_cert_pem=str(enrollment["peer_cert_pem"]),
            peer_tls_private_pem=str(enrollment["peer_tls_private_pem"]),
            home=self.home,
        )
        self.socket = ssl_ctx.wrap_socket(self.socket, server_side=True)

    def record_speed(self, completion_tokens: int, wall_ms: float) -> None:
        if completion_tokens <= 0 or wall_ms <= 0:
            return
        tps = completion_tokens / (wall_ms / 1000.0)
        with self._metrics_lock:
            self.ewma_tok_per_s = round(tps if self.ewma_tok_per_s <= 0 else (0.35 * tps + 0.65 * self.ewma_tok_per_s), 2)

    def status_payload(self) -> dict[str, Any]:
        models = self.runtime_manager.refresh()
        telem = collect_node_telemetry(override_file=self.telemetry_override_file)
        with self._metrics_lock:
            active = self.active_requests
            tps = self.ewma_tok_per_s
        return {
            "schema": "mfabric.helper_status.v3",
            "fabric_id": self.fabric_id,
            "peer_id": self.peer_id,
            "peer_label": self.peer_label,
            "revoked": self.revoked,
            "healthy": not self.revoked,
            "active_requests": active,
            "ewma_tok_per_s": tps,
            "models": [m.public() for m in models],
            "telemetry": telem,
        }


class HelperMTLSHandler(BaseHTTPRequestHandler):
    server: HelperMTLSServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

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

    def _verify_host_client_cert(self, *, drain_body: bool = False) -> bool:
        if self.server.revoked:
            if drain_body:
                self._drain_small_body()
            self._send_json(403, {"error": "helper_revoked"}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return False
        if not isinstance(self.connection, ssl.SSLSocket):
            if drain_body:
                self._drain_small_body()
            self._send_json(403, {"error": "mtls_required"}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return False
        cert_der = self.connection.getpeercert(binary_form=True)
        if not cert_der:
            if drain_body:
                self._drain_small_body()
            self._send_json(403, {"error": "client_certificate_missing"}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return False
        sans = extract_cert_uri_sans(cert_der)
        if f"urn:mfabric:host:{self.server.fabric_id}" not in sans:
            if drain_body:
                self._drain_small_body()
            self._send_json(403, {"error": "client_not_fabric_host"}, extra_headers={"Connection": "close"})
            self.close_connection = True
            return False
        return True

    def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_HELPER_BODY_BYTES:
            raise ValueError("request_body_too_large")
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        if not self._verify_host_client_cert():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path == "/mesh/v1/status":
            self._send_json(200, self.server.status_payload())
            return
        if path == "/v1/models":
            models = self.server.runtime_manager.refresh()
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [{"id": m.id, "object": "model", "owned_by": self.server.peer_id} for m in models],
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._verify_host_client_cert(drain_body=True):
            return
        path = urllib.parse.urlsplit(self.path).path
        try:
            body_bytes = self._read_body()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        if path == "/mesh/v1/revoked":
            try:
                notice = json.loads(body_bytes.decode("utf-8"))
                sig = b64d(str(notice.get("host_signature_b64") or ""))
                unsigned = {k: v for k, v in notice.items() if k != "host_signature_b64"}
                if unsigned.get("fabric_id") != self.server.fabric_id or unsigned.get("peer_id") != self.server.peer_id:
                    raise ValueError("revocation_target_mismatch")
                ed25519_public_from_b64(self.server.host_sign_public_b64).verify(sig, canonical_json(unsigned))
                self.server.revoked = True
                self._send_json(200, {"ok": True, "revoked": True})
            except Exception:
                self._send_json(403, {"error": "invalid_revocation_notice"})
            return

        if path not in {"/v1/chat/completions", "/v1/completions", "/v1/embeddings"}:
            self._send_json(404, {"error": "not_found"})
            return

        try:
            payload = json.loads(body_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("json_object_required")
        except Exception:
            self._send_json(400, {"error": {"message": "Invalid JSON payload", "code": "invalid_json"}})
            return

        requested_model = str(payload.get("model") or "auto")
        resolved = self.server.runtime_manager.resolve_model(requested_model)
        if resolved is None:
            self._send_json(
                404,
                {"error": {"message": f"Model '{requested_model}' not available on helper {self.server.peer_id}", "code": "model_not_found"}},
            )
            return

        served_model, upstream_key = resolved
        # Rewrite model field to the exact upstream model ID in case host routed via alias
        if payload.get("model") != served_model.id:
            payload = dict(payload)
            payload["model"] = served_model.id
            upstream_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        else:
            upstream_bytes = body_bytes

        request_id = str(self.headers.get("X-MFabric-Request-Id") or ("req-" + secrets.token_urlsafe(12)))
        request_sha256 = str(self.headers.get("X-MFabric-Request-Sha256") or hashlib.sha256(body_bytes).hexdigest())
        stream = bool(payload.get("stream")) and path != "/v1/embeddings"
        subpath = path[3:]  # strip "/v1"

        with self.server._metrics_lock:
            self.server.active_requests += 1
        started_ns = time.perf_counter_ns()
        try:
            status, ctype, result = forward_loopback_openai(
                served_model,
                api_key=upstream_key,
                subpath=subpath,
                body_bytes=upstream_bytes,
                stream=stream,
            )
            if isinstance(result, bytes):
                wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                headers_out: dict[str, str] = {}
                if status < 400:
                    metrics = extract_openai_json_metrics(result)
                    self.server.record_speed(metrics["completion_tokens"], wall_ms)
                    att = build_and_sign_helper_attestation(
                        request_id=request_id,
                        peer_id=self.server.peer_id,
                        runtime_backend=served_model.backend,
                        model_id=served_model.id,
                        model_digest=served_model.model_digest,
                        request_sha256=request_sha256,
                        response_sha256=metrics["response_sha256"],
                        prompt_tokens=metrics["prompt_tokens"],
                        completion_tokens=metrics["completion_tokens"],
                        wall_ms=wall_ms,
                        peer_sign_private_b64=self.server.peer_sign_private_b64,
                        peer_sign_public_b64=self.server.peer_sign_public_b64,
                    )
                    headers_out["X-MFabric-Helper-Attestation"] = b64e(canonical_json(att))
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(result)))
                for k, v in headers_out.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(result)
                return

            # Streaming SSE path: forward lines immediately + emit signed attestation trailer comment
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            acc = SSEMetricsAccumulator()
            saw_done = False
            try:
                for line in result:
                    if _ssl_peer_closed(self.connection):
                        if hasattr(result, "close"):
                            result.close()  # type: ignore[attr-defined]
                        return
                    stripped = line.strip()
                    if stripped == b"data: [DONE]":
                        saw_done = True
                        break
                    acc.feed_line(line)
                    self.wfile.write(line)
                    self.wfile.flush()
                wall_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
                fin = acc.finalize()
                self.server.record_speed(fin["completion_tokens"], wall_ms)
                att = build_and_sign_helper_attestation(
                    request_id=request_id,
                    peer_id=self.server.peer_id,
                    runtime_backend=served_model.backend,
                    model_id=served_model.id,
                    model_digest=served_model.model_digest,
                    request_sha256=request_sha256,
                    response_sha256=fin["response_sha256"],
                    prompt_tokens=fin["prompt_tokens"],
                    completion_tokens=fin["completion_tokens"],
                    wall_ms=wall_ms,
                    peer_sign_private_b64=self.server.peer_sign_private_b64,
                    peer_sign_public_b64=self.server.peer_sign_public_b64,
                )
                att_b64 = base64.b64encode(canonical_json(att)).decode("ascii")
                # Emit helper attestation BEFORE data: [DONE] so host records receipt before client closes on [DONE]
                self.wfile.write(f": mfabric-attestation {att_b64}\n\n".encode("ascii"))
                if saw_done:
                    self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError, OSError):
                # Propagate disconnect immediately to upstream generator's finally block
                if hasattr(result, "close"):
                    result.close()  # type: ignore[attr-defined]
            finally:
                if hasattr(result, "close"):
                    result.close()  # type: ignore[attr-defined]
        except Exception as exc:
            self._send_json(502, {"error": {"message": f"Upstream runtime error: {type(exc).__name__}", "code": "upstream_error"}})
        finally:
            with self.server._metrics_lock:
                self.server.active_requests = max(0, self.server.active_requests - 1)


def _ssl_peer_closed(sock: socket.socket) -> bool:
    """Detect mTLS client disconnect (TLS close_notify or TCP FIN/RST) immediately between SSE frames."""
    try:
        readable, _, _ = select.select([sock], [], [], 0.0)
        if not readable:
            return False
        was_blocking = sock.getblocking()
        sock.setblocking(False)
        try:
            data = sock.recv(1)
            return len(data) == 0
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            return False
        finally:
            sock.setblocking(was_blocking)
    except (ssl.SSLError, OSError):
        return True


def save_helper_enrollment(enrollment: dict[str, Any], *, home: str | Path | None = None) -> None:
    store = PrivateSecretStore(home)
    store.set_secret("helper_enrollment.v3", json.dumps(enrollment, separators=(",", ":")))


def load_helper_enrollment(*, home: str | Path | None = None) -> dict[str, Any] | None:
    store = PrivateSecretStore(home)
    try:
        return json.loads(store.get_secret("helper_enrollment.v3"))
    except (SecretNotFound, ValueError, TypeError):
        return None


def join_fabric_interactive_or_url(
    *,
    host_url: str = "",
    peer_id: str = "",
    peer_label: str = "",
    advertise_ip: str = "",
    mtls_port: int = 8789,
    allow_discovery: bool = True,
    expected_fabric_id: str = "",
    poll_interval_s: float = 0.5,
    timeout_s: float = 300.0,
    home: str | Path | None = None,
    log: Any = print,
) -> dict[str, Any]:
    """Perform zero-keyfile 6-word SAS pairing and receive a Fabric-signed mTLS 1.3 certificate."""
    import sys

    want_fab = str(expected_fabric_id or "").strip()
    discovered_fab = ""
    target_url = str(host_url or "").strip().rstrip("/")
    if not target_url:
        if not allow_discovery:
            raise RuntimeError(
                "no_discovery_host_url_required: pass the host URL or IP explicitly (e.g. 'mfab join http://192.0.2.10:8935')"
            )
        log("Scanning local network for MFabric hosts...")
        hosts = scan_fabric_hosts(duration_s=2.0)
        if want_fab:
            hosts = [h for h in hosts if h.fabric_id == want_fab]
        if not hosts:
            raise RuntimeError(
                "no_host_discovered: pass the host URL or IP explicitly (e.g. 'mfab join http://192.0.2.10:8935')"
            )
        if len(hosts) == 1:
            chosen = hosts[0]
        else:
            if sys.stdin is not None and sys.stdin.isatty():
                log("Multiple MFabric hosts discovered on LAN:")
                for idx, h in enumerate(hosts, 1):
                    log(f"  [{idx}] {h.label} ({h.fabric_id}) at {h.base_url}")
                raw_choice = input(f"Select host [1-{len(hosts)}]: ").strip()
                if not raw_choice.isdigit() or not (1 <= int(raw_choice) <= len(hosts)):
                    raise RuntimeError("host_selection_cancelled")
                chosen = hosts[int(raw_choice) - 1]
            else:
                raise RuntimeError(
                    "multiple_hosts_discovered: pass the exact host Join URL or --fabric-id"
                )
        discovered_fab = str(chosen.fabric_id or "").strip()
        target_url = chosen.base_url
        log(f"Found MFabric host '{chosen.label}' ({chosen.fabric_id}) at {target_url}")
    elif "://" not in target_url:
        target_url = f"http://{target_url}" if ":" in target_url else f"http://{target_url}:8935"

    info = direct_json(f"{target_url}/pair/info", timeout=8.0)
    fabric_id = str(info["fabric_id"])
    if want_fab and fabric_id != want_fab:
        raise RuntimeError(
            f"host_fabric_id_mismatch: expected '{want_fab}', host at {target_url} reported '{fabric_id}'"
        )
    if discovered_fab and fabric_id != discovered_fab:
        raise RuntimeError(
            f"discovered_fabric_id_mismatch: mDNS advertised '{discovered_fab}', host at {target_url} reported '{fabric_id}'"
        )
    ca_cert_pem = str(info["ca_cert_pem"])
    challenge_nonce = str(info["challenge_nonce"])

    clean_label = peer_label or socket.gethostname() or "helper"
    slug = "".join(c.lower() if c.isalnum() else "-" for c in clean_label).strip("-")[:24] or "peer"
    resolved_peer_id = peer_id or f"{slug}-{secrets.token_hex(2)}"
    local_ip = advertise_ip or ("127.0.0.1" if "127.0.0.1" in target_url or "localhost" in target_url else default_lan_ipv4())
    telem = collect_node_telemetry()

    tls_priv_pem, tls_pub_pem = generate_tls_keypair_pem()
    sign_priv_b64, sign_pub_b64 = generate_ed25519_keypair_b64()

    req_payload = create_pairing_request(
        fabric_id=fabric_id,
        ca_cert_pem=ca_cert_pem,
        challenge_nonce=challenge_nonce,
        peer_id=resolved_peer_id,
        peer_label=clean_label,
        device_class=str(telem.get("device_class") or "desktop"),
        host_ip=local_ip,
        mtls_port=int(mtls_port),
        peer_tls_private_pem=tls_priv_pem,
        peer_tls_public_pem=tls_pub_pem,
        peer_sign_private_b64=sign_priv_b64,
        peer_sign_public_b64=sign_pub_b64,
    )
    sas_phrase = req_payload["sas_phrase"]
    sub = direct_json(f"{target_url}/pair/request", method="POST", payload=req_payload, timeout=8.0)
    if not sub.get("ok"):
        raise RuntimeError(f"pairing_rejected:{sub.get('error')}")
    request_id = str(sub["request_id"])

    log("")
    log(f"  Host Fabric: {fabric_id} ({target_url})")
    log(f"  Request ID : {request_id}")
    log(f"  Pairing ID : {resolved_peer_id}")
    log(f"  6-Word Code: {sas_phrase}")
    log(f'  Approve on the host with: mfab approve "{sas_phrase}"  (or at http://127.0.0.1:8788)')

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = direct_json(
            f"{target_url}/pair/result?" + urllib.parse.urlencode({"request_id": request_id}),
            timeout=6.0,
        )
        status = str(res.get("status") or "")
        if status == "approved":
            if str(res.get("peer_id") or "") and str(res.get("peer_id")) != resolved_peer_id:
                raise RuntimeError("approved_peer_id_mismatch")
            peer_cert_pem = str(res["peer_cert_pem"])
            host_sign_pub = str(res["host_sign_public_b64"])
            # Verify issued cert matches our exact public key, CA signature, & fabric ID URI SAN
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec

            ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode("ascii"))
            cert = x509.load_pem_x509_certificate(peer_cert_pem.encode("ascii"))
            ca_pub = ca_cert.public_key()
            if not isinstance(ca_pub, ec.EllipticCurvePublicKey):
                raise RuntimeError("invalid_ca_public_key")
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
            cert_pub_pem = cert.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("ascii").strip()
            if cert_pub_pem != tls_pub_pem.strip():
                raise RuntimeError("issued_certificate_public_key_mismatch")
            sans = extract_cert_uri_sans(cert.public_bytes(serialization.Encoding.DER))
            if f"urn:mfabric:peer:{resolved_peer_id}" not in sans or f"urn:mfabric:fabric:{fabric_id}" not in sans:
                raise RuntimeError("issued_certificate_san_mismatch")
            enrollment = {
                "schema": "mfabric.helper_enrollment.v3",
                "fabric_id": fabric_id,
                "host_join_url": target_url,
                "peer_id": resolved_peer_id,
                "peer_label": clean_label,
                "host_ip": local_ip,
                "mtls_port": int(mtls_port),
                "ca_cert_pem": ca_cert_pem,
                "peer_cert_pem": peer_cert_pem,
                "peer_cert_sha256": cert_pem_fingerprint_sha256(peer_cert_pem),
                "peer_tls_private_pem": tls_priv_pem,
                "peer_sign_private_b64": sign_priv_b64,
                "peer_sign_public_b64": sign_pub_b64,
                "host_sign_public_b64": host_sign_pub,
                "approved_at_s": time.time(),
            }
            save_helper_enrollment(enrollment, home=home)
            log(f"  Approved! mTLS 1.3 certificate pinned ({enrollment['peer_cert_sha256'][:12]}...).")
            return enrollment
        if status in {"rejected", "expired"}:
            raise RuntimeError(f"pairing_{status}")
        time.sleep(poll_interval_s)

    raise TimeoutError("pairing_approval_timeout")


def check_host_reachback(enrollment: dict[str, Any], *, log: Any = print) -> dict[str, Any]:
    """Ask the Host to verify TCP reachability to our mTLS listener and print exact OS firewall help if blocked."""
    host_url = str(enrollment.get("host_join_url") or "").rstrip("/")
    port = int(enrollment["mtls_port"])
    if not host_url:
        return {"reachable": True}
    try:
        res = direct_json(f"{host_url}/pair/reachback?port={port}&peer_id={urllib.parse.quote(str(enrollment['peer_id']))}", timeout=5.0)
        if not res.get("reachable"):
            hint = firewall_remediation_hint(port, error_code=str(res.get("error") or ""))
            log(f"Warning: Host could not reach helper port {port} ({res.get('error')}).\n{hint}")
        return res
    except Exception as exc:
        return {"reachable": False, "error": type(exc).__name__}
