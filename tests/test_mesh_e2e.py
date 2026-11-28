"""Full live end-to-end MFabric v0.3 mesh tests: zero-keyfile pairing, mTLS 1.3, multi-turn /v1, SSE streaming, tool calls, disconnect cancel, failover, dual-signed receipts, and revocation."""

from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from mfabric.helper_node import HelperMTLSServer, join_fabric_interactive_or_url
from mfabric.host_server import MeshHostController
from mfabric.network import MFabricHTTPServer, direct_json
from mfabric.receipts import verify_receipt_offline
from mfabric.runtimes import LocalRuntimeManager, LoopbackUpstream


class MockOpenAIBackend:
    """Real HTTP server speaking OpenAI /v1/models, /v1/chat/completions (JSON + SSE + tools + slow cancel), and /v1/embeddings."""

    def __init__(self, model_id: str, tag: str) -> None:
        self.model_id = model_id
        self.tag = tag
        self.last_messages: list[dict[str, Any]] = []
        self.last_tools: list[dict[str, Any]] = []
        self.abort_observed = threading.Event()
        self.chunks_generated = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/v1/models":
                    raw = json.dumps({"object": "list", "data": [{"id": parent.model_id, "object": "model", "max_model_len": 32768}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                payload = json.loads(self.rfile.read(length).decode("utf-8"))

                if self.path == "/v1/embeddings":
                    raw = json.dumps(
                        {
                            "object": "list",
                            "model": parent.model_id,
                            "data": [{"object": "embedding", "index": 0, "embedding": [0.25, -0.5, 0.75]}],
                            "usage": {"prompt_tokens": 5, "total_tokens": 5},
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                parent.last_messages = list(payload.get("messages") or [])
                parent.last_tools = list(payload.get("tools") or [])
                last_content = str((parent.last_messages[-1] if parent.last_messages else {}).get("content") or "")

                if payload.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    if last_content == "SLOW_ABORT_TEST":
                        import select
                        import socket

                        try:
                            for idx in range(60):
                                rdy, _, _ = select.select([self.connection], [], [], 0.0)
                                if rdy:
                                    try:
                                        if len(self.connection.recv(1, socket.MSG_PEEK)) == 0:
                                            parent.abort_observed.set()
                                            return
                                    except OSError:
                                        parent.abort_observed.set()
                                        return
                                parent.chunks_generated = idx + 1
                                frame = json.dumps(
                                    {"id": "cmpl-slow", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": f"tok{idx} "}}]}
                                )
                                self.wfile.write(f"data: {frame}\n\n".encode("utf-8"))
                                self.wfile.flush()
                                time.sleep(0.04)
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                            parent.abort_observed.set()
                        return

                    tokens = [f"[{parent.tag}] ", "Multi-turn ", f"count={len(parent.last_messages)}!"]
                    for piece in tokens:
                        frame = json.dumps(
                            {
                                "id": "chatcmpl-stream1",
                                "object": "chat.completion.chunk",
                                "model": parent.model_id,
                                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
                            }
                        )
                        self.wfile.write(f"data: {frame}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    usage_frame = json.dumps(
                        {
                            "id": "chatcmpl-stream1",
                            "object": "chat.completion.chunk",
                            "model": parent.model_id,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 14, "completion_tokens": 3, "total_tokens": 17},
                        }
                    )
                    self.wfile.write(f"data: {usage_frame}\n\ndata: [DONE]\n\n".encode("utf-8"))
                    self.wfile.flush()
                    return

                # Non-streaming response (supports tool calls & reasoning_content)
                msg_out: dict[str, Any] = {
                    "role": "assistant",
                    "content": f"Answered by {parent.tag} (turns={len(parent.last_messages)})",
                    "reasoning_content": "Checked context carefully.",
                }
                if parent.last_tools:
                    fn_name = parent.last_tools[0]["function"]["name"]
                    msg_out["tool_calls"] = [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": fn_name, "arguments": '{"city":"Boston"}'},
                        }
                    ]
                raw = json.dumps(
                    {
                        "id": "chatcmpl-json1",
                        "object": "chat.completion",
                        "model": parent.model_id,
                        "choices": [{"index": 0, "message": msg_out, "finish_reason": "tool_calls" if parent.last_tools else "stop"}],
                        "usage": {"prompt_tokens": 18, "completion_tokens": 9, "total_tokens": 27},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = MFabricHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _pair_and_start_helper(
    *,
    host_ctrl: MeshHostController,
    helper_home: Path,
    peer_id: str,
    backend_port: int,
    telemetry_override: Path | None = None,
) -> tuple[HelperMTLSServer, dict[str, Any]]:
    result_holder: dict[str, Any] = {}

    # Bind an ephemeral port expectation by letting HelperMTLSServer pick port after pairing, or reserve free port first
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        mtls_port = int(s.getsockname()[1])

    def _join_worker() -> None:
        result_holder["enrollment"] = join_fabric_interactive_or_url(
            host_url=f"http://127.0.0.1:{host_ctrl.join_port}",
            peer_id=peer_id,
            peer_label=peer_id,
            advertise_ip="127.0.0.1",
            mtls_port=mtls_port,
            poll_interval_s=0.08,
            timeout_s=10.0,
            home=helper_home,
            log=lambda *_a: None,
        )

    jt = threading.Thread(target=_join_worker, daemon=True)
    jt.start()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if host_ctrl.list_pending():
            host_ctrl.approve_pending(peer_id)
            break
        time.sleep(0.05)
    jt.join(timeout=5.0)
    enrollment = result_holder["enrollment"]

    rt = LocalRuntimeManager(
        upstreams=(LoopbackUpstream("vllm", "Mock vLLM", f"http://127.0.0.1:{backend_port}", f"http://127.0.0.1:{backend_port}/v1"),)
    )
    srv = HelperMTLSServer(
        ("127.0.0.1", mtls_port),
        enrollment=enrollment,
        runtime_manager=rt,
        telemetry_override_file=telemetry_override,
        home=helper_home,
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, enrollment


def test_full_mesh_mtls_multiturn_streaming_tools_failover_and_revocation(tmp_path: Path) -> None:
    backend1 = MockOpenAIBackend("qwen2.5-coder:32b", "GPU-PEER-1")
    backend2 = MockOpenAIBackend("qwen2.5-coder:32b", "GPU-PEER-2")

    host_ctrl = MeshHostController(
        home=tmp_path / "host_home",
        console_host="127.0.0.1",
        console_port=0,
        join_host="127.0.0.1",
        join_port=0,
        local_runtime=LocalRuntimeManager(upstreams=()),  # Host itself has ZERO local models!
        enable_mdns=False,
    )
    host_ctrl.start()

    telem1 = tmp_path / "telem1.json"
    telem1.write_text(json.dumps({"device_class": "desktop", "state": "idle", "on_battery": False, "vram_total_mb": 24576}), encoding="utf-8")
    telem2 = tmp_path / "telem2.json"
    telem2.write_text(json.dumps({"device_class": "laptop", "state": "foreground", "charging": False, "on_battery": True, "battery_percent": 60, "vram_total_mb": 16384}), encoding="utf-8")

    helper1 = helper2 = None
    try:
        helper1, enroll1 = _pair_and_start_helper(
            host_ctrl=host_ctrl,
            helper_home=tmp_path / "h1",
            peer_id="rtx-desktop",
            backend_port=backend1.port,
            telemetry_override=telem1,
        )
        helper2, enroll2 = _pair_and_start_helper(
            host_ctrl=host_ctrl,
            helper_home=tmp_path / "h2",
            peer_id="mac-laptop",
            backend_port=backend2.port,
            telemetry_override=telem2,
        )

        base_api = f"http://127.0.0.1:{host_ctrl.console_port}"

        # 1. /v1/models lists auto, canonical model, and both @peer/model aliases, ranking idle desktop above battery laptop
        models_resp = direct_json(f"{base_api}/v1/models")
        ids = [m["id"] for m in models_resp["data"]]
        assert "auto" in ids
        assert "qwen2.5-coder:32b" in ids
        assert "@rtx-desktop/qwen2.5-coder:32b" in ids
        assert "@mac-laptop/qwen2.5-coder:32b" in ids
        auto_card = next(m for m in models_resp["data"] if m["id"] == "auto")
        assert auto_card["mfabric"]["peer_id"] == "rtx-desktop"

        # 2. Multi-turn + Tool-Call + Reasoning passthrough over mTLS 1.3 + Dual-Signed Receipt verification
        chat_res = direct_json(
            f"{base_api}/v1/chat/completions",
            method="POST",
            payload={
                "model": "auto",
                "messages": [
                    {"role": "system", "content": "You are a coding assistant."},
                    {"role": "user", "content": "Hi"},
                    {"role": "assistant", "content": "Hello!"},
                    {"role": "user", "content": "Check weather"},
                ],
                "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}}],
            },
        )
        msg = chat_res["choices"][0]["message"]
        assert "GPU-PEER-1 (turns=4)" in msg["content"]
        assert msg["reasoning_content"] == "Checked context carefully."
        assert msg["tool_calls"][0]["function"]["name"] == "get_weather"

        rcpt = chat_res["mfabric_receipt"]
        assert rcpt["dual_signed"] is True
        assert rcpt["peer_id"] == "rtx-desktop"
        assert rcpt["transport"]["tls_version"] == "TLSv1.3"
        ver = verify_receipt_offline(
            rcpt,
            trusted_host_public_b64=host_ctrl.authority.host_sign_public_b64,
            trusted_peer_public_b64=enroll1["peer_sign_public_b64"],
        )
        assert ver.valid is True and ver.dual_signed is True

        # Tampering with 1 character of response_sha256 invalidates both signatures
        tampered = {**rcpt, "response_sha256": "0" * 64}
        assert verify_receipt_offline(tampered).valid is False

        # 3. Real-time SSE Streaming (`stream: true`) + clean OpenAI SSE frames + Dual-Signed Streaming Receipt
        conn = http.client.HTTPConnection("127.0.0.1", host_ctrl.console_port, timeout=10.0)
        conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps(
                {
                    "model": "qwen2.5-coder:32b",
                    "messages": [{"role": "user", "content": "Turn 1"}, {"role": "assistant", "content": "Ack"}, {"role": "user", "content": "Turn 2"}],
                    "stream": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        assert resp.status == 200
        stream_req_id = resp.getheader("X-MFabric-Request-Id")
        assert stream_req_id
        raw_sse = resp.read().decode("utf-8")
        conn.close()

        # Internal `: mfabric-attestation` trailer must NOT leak to strict SSE clients
        assert "mfabric-attestation" not in raw_sse
        assert "[GPU-PEER-1]" in raw_sse and "count=3!" in raw_sse and "data: [DONE]" in raw_sse

        # Streaming receipt is persisted and dual-signed!
        deadline = time.monotonic() + 2.0
        stream_rcpt = None
        while time.monotonic() < deadline:
            stream_rcpt = host_ctrl.receipts.get(stream_req_id)
            if stream_rcpt is not None:
                break
            time.sleep(0.05)
        assert stream_rcpt is not None
        assert stream_rcpt["dual_signed"] is True
        assert verify_receipt_offline(stream_rcpt, trusted_host_public_b64=host_ctrl.authority.host_sign_public_b64).valid is True

        # 4. Embeddings passthrough over mTLS 1.3
        emb_res = direct_json(
            f"{base_api}/v1/embeddings",
            method="POST",
            payload={"model": "qwen2.5-coder:32b", "input": "hello mesh"},
        )
        assert emb_res["data"][0]["embedding"] == [0.25, -0.5, 0.75]
        assert emb_res["mfabric_receipt"]["dual_signed"] is True

        # 5. Client TCP Disconnect Cancellation propagates through Host -> mTLS Helper -> Upstream Backend
        abort_conn = http.client.HTTPConnection("127.0.0.1", host_ctrl.console_port, timeout=10.0)
        abort_conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({"model": "@rtx-desktop/qwen2.5-coder:32b", "messages": [{"role": "user", "content": "SLOW_ABORT_TEST"}], "stream": True}).encode(),
            headers={"Content-Type": "application/json"},
        )
        abort_resp = abort_conn.getresponse()
        _ = abort_resp.fp.readline()
        _ = abort_resp.fp.readline()
        abort_resp.close()
        abort_conn.close()
        assert backend1.abort_observed.wait(timeout=3.0) is True
        assert backend1.chunks_generated < 30

        # 6. Automatic Pre-First-Token Failover when primary GPU peer goes offline, while @pinned fails closed
        helper1.shutdown()
        helper1.server_close()
        failover_res = direct_json(
            f"{base_api}/v1/chat/completions",
            method="POST",
            payload={"model": "qwen2.5-coder:32b", "messages": [{"role": "user", "content": "Still alive?"}]},
        )
        assert "GPU-PEER-2" in failover_res["choices"][0]["message"]["content"]
        assert failover_res["mfabric_receipt"]["peer_id"] == "mac-laptop"

        # Pinned @rtx-desktop/... must NOT silently reroute to mac-laptop
        pin_conn = http.client.HTTPConnection("127.0.0.1", host_ctrl.console_port, timeout=5.0)
        pin_conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({"model": "@rtx-desktop/qwen2.5-coder:32b", "messages": [{"role": "user", "content": "Pin check"}]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert pin_conn.getresponse().status in {404, 502, 503}
        pin_conn.close()

        # 7. Instant Cryptographic Revocation (`POST /api/revoke`) shuts down mac-laptop & blocks all future routing
        rev = direct_json(f"{base_api}/api/revoke", method="POST", payload={"peer_id": "mac-laptop"})
        assert rev["ok"] is True and rev["helper_notified"] is True
        assert helper2.revoked is True

        post_rev_conn = http.client.HTTPConnection("127.0.0.1", host_ctrl.console_port, timeout=5.0)
        post_rev_conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({"model": "auto", "messages": [{"role": "user", "content": "After revoke"}]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert post_rev_conn.getresponse().status in {404, 502}
        post_rev_conn.close()

    finally:
        if helper1 is not None:
            try:
                helper1.shutdown()
                helper1.server_close()
            except Exception:
                pass
        if helper2 is not None:
            try:
                helper2.shutdown()
                helper2.server_close()
            except Exception:
                pass
        host_ctrl.stop()
        backend1.stop()
        backend2.stop()


def test_cli_multiprocess_journey(tmp_path: Path) -> None:
    """Exercise the real `mfab` CLI across separate OS processes: up -d -> join -d -> approve -> models -> chat -> receipts verify -> revoke -> down."""
    import os
    import socket
    import subprocess
    import sys

    backend = MockOpenAIBackend("llama3.3-70b", "SUBPROC-HELPER")
    host_home = tmp_path / "cli_host"
    helper_home = tmp_path / "cli_helper"

    def _free_ports(count: int) -> list[int]:
        socks: list[socket.socket] = []
        try:
            for _ in range(count):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", 0))
                socks.append(s)
            return [int(s.getsockname()[1]) for s in socks]
        finally:
            for s in socks:
                s.close()

    c_port, j_port, h_port = _free_ports(3)
    import mfabric

    pkg_parent = Path(mfabric.__file__).resolve().parent.parent
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    if "site-packages" not in str(pkg_parent).lower() and "dist-packages" not in str(pkg_parent).lower():
        env["PYTHONPATH"] = str(pkg_parent)

    def run_cli(home: Path, *args: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "mfabric.cli", "--home", str(home), *args],
            text=True,
            capture_output=True,
            env=env,
            timeout=timeout,
        )

    try:
        # 1. Start Host in detached background mode
        r_up = run_cli(host_home, "up", "-d", "--port", str(c_port), "--join-port", str(j_port), "--advertise-host", "127.0.0.1", "--no-mdns")
        assert r_up.returncode == 0, f"{r_up.stdout}\n{r_up.stderr}"

        # Wait until /health responds
        health_ok = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                if direct_json(f"http://127.0.0.1:{c_port}/health", timeout=1.0).get("ok"):
                    health_ok = True
                    break
            except Exception:
                time.sleep(0.1)
        assert health_ok is True, (host_home / "logs" / "host.log").read_text(encoding="utf-8", errors="replace")

        # 2. Launch `mfab join -d` in parallel and approve via `mfab approve`
        join_proc = subprocess.Popen(
            [
                sys.executable, "-m", "mfabric.cli", "--home", str(helper_home),
                "join", f"http://127.0.0.1:{j_port}",
                "--port", str(h_port),
                "--peer-id", "subproc-gpu",
                "--label", "subproc-gpu",
                "--advertise-host", "127.0.0.1",
                "--upstream", f"http://127.0.0.1:{backend.port}",
                "-d",
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        approved = False
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if join_proc.poll() is not None and not approved:
                out_early, err_early = join_proc.communicate(timeout=2.0)
                raise AssertionError(f"join_proc exited early ({join_proc.returncode}): {out_early}\n{err_early}")
            r_pend = run_cli(host_home, "pending", "--port", str(c_port))
            if "subproc-gpu" in r_pend.stdout:
                r_app = run_cli(host_home, "approve", "subproc-gpu", "--port", str(c_port))
                assert r_app.returncode == 0, r_app.stderr
                approved = True
                break
            time.sleep(0.15)
        assert approved is True

        out, err = join_proc.communicate(timeout=10.0)
        assert join_proc.returncode == 0, f"join failed: {out}\n{err}"

        # Wait briefly for detached helper mTLS listener to accept connections
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            r_mod = run_cli(host_home, "models", "--port", str(c_port), "--json")
            if r_mod.returncode == 0 and "llama3.3-70b" in r_mod.stdout:
                break
            time.sleep(0.2)

        # 3. Run real streaming `mfab chat`
        r_chat = run_cli(host_home, "chat", "--port", str(c_port), "Hello from CLI!")
        assert r_chat.returncode == 0, r_chat.stderr
        assert "[SUBPROC-HELPER]" in r_chat.stdout

        # 4. Verify Dual-Signed Receipt via `mfab receipts`
        r_list = run_cli(host_home, "receipts", "list", "--json")
        assert r_list.returncode == 0
        receipts = json.loads(r_list.stdout)
        assert len(receipts) >= 1 and receipts[0]["dual_signed"] is True
        r_ver = run_cli(host_home, "receipts", "verify", receipts[0]["receipt_id"])
        assert r_ver.returncode == 0
        assert json.loads(r_ver.stdout)["valid"] is True

        # 5. Revoke helper via `mfab revoke`
        r_rev = run_cli(host_home, "revoke", "subproc-gpu", "--port", str(c_port))
        assert r_rev.returncode == 0
    finally:
        run_cli(helper_home, "down")
        run_cli(host_home, "down")
        backend.stop()
