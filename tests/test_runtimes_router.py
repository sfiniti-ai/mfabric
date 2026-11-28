"""Runtime discovery, archive containment, argv secret hygiene, and smart router scoring tests."""

from __future__ import annotations

import io
import json
import tarfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from mfabric.llama_installer import LlamaInstallError, _safe_extract
from mfabric.network import MFabricHTTPServer
from mfabric.router import PeerNodeSnapshot, select_routes
from mfabric.runtimes import LocalRuntimeManager, LoopbackUpstream, ServedModel


def test_archive_containment_blocks_sibling_and_symlink_escapes(tmp_path: Path) -> None:
    bad_tar = tmp_path / "escape.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../bin-sibling/pwn.txt")
        data = b"nope"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(LlamaInstallError, match="archive_path_escape"):
        _safe_extract(bad_tar, tmp_path / "bin")
    assert not (tmp_path / "bin-sibling").exists()

    link_tar = tmp_path / "link_escape.tar.gz"
    with tarfile.open(link_tar, "w:gz") as tf:
        sym = tarfile.TarInfo("sub")
        sym.type = tarfile.SYMTYPE
        sym.linkname = ".."
        tf.addfile(sym)
        f = tarfile.TarInfo("sub/escaped.txt")
        f.size = 2
        tf.addfile(f, io.BytesIO(b"hi"))
    with pytest.raises(LlamaInstallError, match="archive_path_escape"):
        _safe_extract(link_tar, tmp_path / "bin2")


def test_universal_loopback_discovery_ollama_and_vllm() -> None:
    class FakeOllamaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/tags":
                body = json.dumps({"models": [{"name": "qwen2.5-coder:14b", "size": 9_000_000_000, "digest": "sha256:abc"}]}).encode()
            elif self.path == "/api/ps":
                body = json.dumps({"models": [{"name": "qwen2.5-coder:14b"}]}).encode()
            else:
                body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class FakeVLLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"object": "list", "data": [{"id": "llama-3.3-70b-instruct", "max_model_len": 131072}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    s_ollama = MFabricHTTPServer(("127.0.0.1", 0), FakeOllamaHandler)
    s_vllm = MFabricHTTPServer(("127.0.0.1", 0), FakeVLLMHandler)
    t1 = threading.Thread(target=s_ollama.serve_forever, daemon=True)
    t2 = threading.Thread(target=s_vllm.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        p1 = s_ollama.server_address[1]
        p2 = s_vllm.server_address[1]
        mgr = LocalRuntimeManager(
            upstreams=(
                LoopbackUpstream("ollama", "Ollama", f"http://127.0.0.1:{p1}", f"http://127.0.0.1:{p1}/v1"),
                LoopbackUpstream("vllm", "vLLM", f"http://127.0.0.1:{p2}", f"http://127.0.0.1:{p2}/v1"),
            )
        )
        models = {m.id: m for m in mgr.refresh(force=True)}
        assert "qwen2.5-coder:14b" in models
        assert models["qwen2.5-coder:14b"].loaded_in_vram is True
        assert models["qwen2.5-coder:14b"].backend == "ollama"
        assert "llama-3.3-70b-instruct" in models
        assert models["llama-3.3-70b-instruct"].context_length == 131072
    finally:
        s_ollama.shutdown()
        s_ollama.server_close()
        s_vllm.shutdown()
        s_vllm.server_close()


def test_router_steers_away_from_battery_laptop_and_gaming_desktop() -> None:
    model_a = ServedModel("qwen2.5-coder:32b", "ollama", "http://127.0.0.1:11434/v1", loaded_in_vram=True)
    laptop_on_battery = PeerNodeSnapshot(
        peer_id="macbook",
        peer_label="MacBook Pro",
        is_local=False,
        healthy=True,
        revoked=False,
        host="10.0.0.20",
        port=8789,
        cert_sha256="aa" * 32,
        peer_sign_public_b64="bb",
        models=(model_a,),
        telemetry={"device_class": "laptop", "on_battery": True, "battery_percent": 55, "state": "foreground", "vram_total_mb": 24576},
        ewma_tok_per_s=45.0,
    )
    gaming_pc_busy = PeerNodeSnapshot(
        peer_id="gaming-pc",
        peer_label="RTX 4080",
        is_local=False,
        healthy=True,
        revoked=False,
        host="10.0.0.30",
        port=8789,
        cert_sha256="cc" * 32,
        peer_sign_public_b64="dd",
        models=(model_a,),
        telemetry={"device_class": "desktop", "on_battery": False, "state": "foreground", "gpu_util_percent": 92, "vram_total_mb": 16384},
        ewma_tok_per_s=60.0,
    )
    idle_workstation = PeerNodeSnapshot(
        peer_id="workstation",
        peer_label="Studio GPU",
        is_local=False,
        healthy=True,
        revoked=False,
        host="10.0.0.40",
        port=8789,
        cert_sha256="ee" * 32,
        peer_sign_public_b64="ff",
        models=(model_a,),
        telemetry={"device_class": "desktop", "on_battery": False, "state": "idle", "gpu_util_percent": 5, "vram_total_mb": 24576},
        ewma_tok_per_s=50.0,
    )
    critical_battery = PeerNodeSnapshot(
        peer_id="low-batt",
        peer_label="Dying Laptop",
        is_local=False,
        healthy=True,
        revoked=False,
        host="10.0.0.50",
        port=8789,
        cert_sha256="11" * 32,
        peer_sign_public_b64="22",
        models=(model_a,),
        telemetry={"device_class": "laptop", "on_battery": True, "battery_percent": 12, "state": "idle", "vram_total_mb": 16384},
        ewma_tok_per_s=40.0,
    )

    routes = select_routes([laptop_on_battery, gaming_pc_busy, idle_workstation, critical_battery], "auto")
    peer_order = [r.node.peer_id for r in routes]
    assert peer_order[0] == "workstation"
    assert "low-batt" not in peer_order  # critical <20% battery excluded automatically on auto

    # Explicit @low-batt/... pin still works when deliberately requested by owner
    pinned = select_routes([critical_battery], "@low-batt/qwen2.5-coder:32b")
    assert len(pinned) == 1 and pinned[0].node.peer_id == "low-batt" and pinned[0].pinned is True
