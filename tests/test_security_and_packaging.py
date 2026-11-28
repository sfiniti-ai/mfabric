"""Security boundary, Bearer auth, pairing approval binding, discovery safety, and package hygiene tests."""

from __future__ import annotations

import http.client
import json
import os
import ssl
import sysconfig
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

import mfabric
from mfabric.cli import main as cli_main
from mfabric.crypto_ca import (
    build_host_client_ssl_context,
    create_pairing_request,
    generate_ed25519_keypair_b64,
    generate_tls_keypair_pem,
    load_or_create_authority,
)
from mfabric.helper_node import HelperMTLSServer, join_fabric_interactive_or_url
from mfabric.host_server import MeshHostController
from mfabric.network import DiscoveredHost, MFabricHTTPServer, direct_json
from mfabric.runtimes import LocalRuntimeManager, LoopbackUpstream


def test_loopback_csrf_blocked_on_both_api_and_v1_endpoints(tmp_path: Path) -> None:
    ctrl = MeshHostController(
        home=tmp_path / "csrf_host",
        console_host="127.0.0.1",
        console_port=0,
        join_host="127.0.0.1",
        join_port=0,
        enable_mdns=False,
    )
    ctrl.start()
    port = ctrl.console_port
    try:
        for path in ("/api/approve", "/v1/chat/completions"):
            for evil_origin in ("https://evil.example", "null"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request(
                    "POST",
                    path,
                    body=b'{"model":"auto","messages":[{"role":"user","content":"hi"}]}',
                    headers={"Content-Type": "application/json", "Origin": evil_origin},
                )
                resp = conn.getresponse()
                assert resp.status == 403
                data = json.loads(resp.read().decode("utf-8"))
                assert data["error"] == "origin_rejected"
                conn.close()

        for path in ("/api/approve", "/v1/chat/completions"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request(
                "POST",
                path,
                body=b'{"identifier":""}',
                headers={"Content-Type": "text/plain"},
            )
            resp = conn.getresponse()
            assert resp.status == 415
            _ = resp.read()
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        conn.request("GET", "/api/status", headers={"Host": "rebind.attacker.tld:8788"})
        resp = conn.getresponse()
        assert resp.status == 403
        _ = resp.read()
        conn.close()
    finally:
        ctrl.stop()


def test_bearer_api_key_enforced_across_v1_api_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from http.server import BaseHTTPRequestHandler

    class MiniBackend(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            raw = b'{"object":"list","data":[{"id":"auth-model-7b","object":"model"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            _ = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
            raw = json.dumps(
                {
                    "id": "cmpl-auth",
                    "object": "chat.completion",
                    "model": "auth-model-7b",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "AUTH_OK"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    backend_srv = MFabricHTTPServer(("127.0.0.1", 0), MiniBackend)
    threading.Thread(target=backend_srv.serve_forever, daemon=True).start()
    b_port = int(backend_srv.server_address[1])

    host_home = tmp_path / "auth_host"
    ctrl = MeshHostController(
        home=host_home,
        console_host="127.0.0.1",
        console_port=0,
        join_host="127.0.0.1",
        join_port=0,
        local_runtime=LocalRuntimeManager(
            upstreams=(LoopbackUpstream("vllm", "Mock", f"http://127.0.0.1:{b_port}", f"http://127.0.0.1:{b_port}/v1"),)
        ),
        api_key="super-secret-mesh-token",
        enable_mdns=False,
    )
    ctrl.start()
    port = ctrl.console_port
    try:
        # Both /v1/* and /api/* reject unauthenticated or wrong-key callers with 401
        for check_path in ("/v1/models", "/api/status", "/api/pending"):
            c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            c1.request("GET", check_path)
            r1 = c1.getresponse()
            assert r1.status == 401
            _ = r1.read()
            c1.close()

            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            c2.request("GET", check_path, headers={"Authorization": "Bearer wrong-token"})
            r2 = c2.getresponse()
            assert r2.status == 401
            _ = r2.read()
            c2.close()

        # Without MFABRIC_API_KEY set, CLI commands fail closed with exit code 1 (no traceback)
        monkeypatch.delenv("MFABRIC_API_KEY", raising=False)
        assert cli_main(["--home", str(host_home), "models", "--port", str(port)]) == 1
        assert cli_main(["--home", str(host_home), "status", "--port", str(port)]) == 1
        assert cli_main(["--home", str(host_home), "chat", "--port", str(port), "--no-stream", "hello"]) == 1
        _ = capsys.readouterr()

        # With MFABRIC_API_KEY set, `mfab status`, `mfab models`, and `mfab chat` succeed!
        monkeypatch.setenv("MFABRIC_API_KEY", "super-secret-mesh-token")
        assert cli_main(["--home", str(host_home), "status", "--port", str(port), "--json"]) == 0
        st_out = json.loads(capsys.readouterr().out)
        assert st_out["fabric_id"] == ctrl.authority.fabric_id

        assert cli_main(["--home", str(host_home), "models", "--port", str(port), "--json"]) == 0
        mod_out = json.loads(capsys.readouterr().out)
        assert any(m["id"] == "auth-model-7b" for m in mod_out["data"])

        assert cli_main(["--home", str(host_home), "chat", "--port", str(port), "--no-stream", "hello"]) == 0
        chat_out = capsys.readouterr().out
        assert "AUTH_OK" in chat_out
    finally:
        ctrl.stop()
        backend_srv.shutdown()
        backend_srv.server_close()


def test_approve_binds_exact_verified_helper_and_refuses_ambiguity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    host_home = tmp_path / "pair_host"
    ctrl = MeshHostController(
        home=host_home,
        console_host="127.0.0.1",
        console_port=0,
        join_host="127.0.0.1",
        join_port=0,
        enable_mdns=False,
    )
    ctrl.start()
    try:
        submitted: list[dict[str, str]] = []
        for idx, pid in enumerate(("helper-alpha", "helper-beta"), start=1):
            info = direct_json(f"{ctrl.join_url}/pair/info")
            t_priv, t_pub = generate_tls_keypair_pem()
            s_priv, s_pub = generate_ed25519_keypair_b64()
            req = create_pairing_request(
                fabric_id=info["fabric_id"],
                ca_cert_pem=info["ca_cert_pem"],
                challenge_nonce=info["challenge_nonce"],
                peer_id=pid,
                peer_label=pid,
                device_class="desktop",
                host_ip="127.0.0.1",
                mtls_port=8790 + idx,
                peer_tls_private_pem=t_priv,
                peer_tls_public_pem=t_pub,
                peer_sign_private_b64=s_priv,
                peer_sign_public_b64=s_pub,
            )
            res = direct_json(f"{ctrl.join_url}/pair/request", method="POST", payload=req)
            assert res["ok"] is True
            submitted.append({"peer_id": pid, "request_id": res["request_id"], "sas_phrase": res["sas_phrase"]})

        # 1. With 2 requests pending, bare `mfab approve` (and identifier="latest") MUST fail closed (HTTP 409)
        assert cli_main(["--home", str(host_home), "approve", "--port", str(ctrl.console_port)]) == 1
        err_txt = capsys.readouterr().err
        assert "409" in err_txt and "multiple_pending_pairing_requests" in err_txt
        assert len(ctrl.list_pending()) == 2

        # 2. A 1-word prefix of helper-alpha's 6-word SAS phrase MUST NOT match
        first_word = submitted[0]["sas_phrase"].split()[0]
        assert cli_main(["--home", str(host_home), "approve", first_word, "--port", str(ctrl.console_port)]) == 1
        _ = capsys.readouterr()
        assert len(ctrl.list_pending()) == 2

        # 3. Approving helper-alpha's exact 6-word SAS phrase (even passed as 6 separate CLI words) approves ONLY helper-alpha
        six_words = submitted[0]["sas_phrase"].split()
        assert cli_main(["--home", str(host_home), "approve", *six_words, "--port", str(ctrl.console_port)]) == 0
        out_txt = capsys.readouterr().out
        assert "helper-alpha" in out_txt
        remaining = ctrl.list_pending()
        assert [r["peer_id"] for r in remaining] == ["helper-beta"]
    finally:
        ctrl.stop()


def test_join_no_discovery_multiple_hosts_and_fabric_id_verification(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="no_discovery_host_url_required"):
        join_fabric_interactive_or_url(host_url="", allow_discovery=False, home=tmp_path / "nd")

    fake_hosts = [
        DiscoveredHost(label="Host A", fabric_id="fab-1111", address="10.0.0.11", port=8935),
        DiscoveredHost(label="Host B", fabric_id="fab-2222", address="10.0.0.12", port=8935),
    ]
    with patch("mfabric.helper_node.scan_fabric_hosts", return_value=fake_hosts):
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            with pytest.raises(RuntimeError, match="multiple_hosts_discovered"):
                join_fabric_interactive_or_url(host_url="", allow_discovery=True, home=tmp_path / "mh")

    # Verify `--fabric-id` is enforced against the actual host `/pair/info` even when an explicit URL is passed
    ctrl = MeshHostController(
        home=tmp_path / "real_host",
        console_host="127.0.0.1",
        console_port=0,
        join_host="127.0.0.1",
        join_port=0,
        enable_mdns=False,
    )
    ctrl.start()
    try:
        with pytest.raises(RuntimeError, match="host_fabric_id_mismatch"):
            join_fabric_interactive_or_url(
                host_url=f"http://127.0.0.1:{ctrl.join_port}",
                expected_fabric_id="fab-000000000000",
                home=tmp_path / "wrong_fab",
                log=lambda *_a: None,
            )
        assert ctrl.list_pending() == []

        # Also verify spoofed mDNS fabric_id mismatch against `/pair/info` is rejected before pairing
        spoofed = [DiscoveredHost(label="Spoof", fabric_id="fab-spoofed999", address="127.0.0.1", port=ctrl.join_port)]
        with patch("mfabric.helper_node.scan_fabric_hosts", return_value=spoofed):
            with pytest.raises(RuntimeError, match="discovered_fabric_id_mismatch"):
                join_fabric_interactive_or_url(
                    host_url="",
                    allow_discovery=True,
                    home=tmp_path / "spoof_fab",
                    log=lambda *_a: None,
                )
        assert ctrl.list_pending() == []
    finally:
        ctrl.stop()


def test_rogue_client_certificate_rejected_by_helper_mtls(tmp_path: Path) -> None:
    legit_auth = load_or_create_authority(tmp_path / "legit_ca")
    rogue_auth = load_or_create_authority(tmp_path / "rogue_ca")
    from mfabric.crypto_ca import _load_cert_chain_into_context

    tls_priv, tls_pub = generate_tls_keypair_pem()
    ed_priv, ed_pub = generate_ed25519_keypair_b64()
    issued = legit_auth.issue_peer_certificate(
        peer_id="secure-helper",
        peer_tls_public_pem=tls_pub,
        peer_sign_public_b64=ed_pub,
        ip_addresses=("127.0.0.1",),
    )
    enrollment = {
        "fabric_id": legit_auth.fabric_id,
        "peer_id": "secure-helper",
        "peer_label": "secure-helper",
        "ca_cert_pem": legit_auth.ca_cert_pem,
        "peer_cert_pem": issued["cert_pem"],
        "peer_tls_private_pem": tls_priv,
        "peer_sign_private_b64": ed_priv,
        "peer_sign_public_b64": ed_pub,
        "host_sign_public_b64": legit_auth.host_sign_public_b64,
    }
    srv = HelperMTLSServer(
        ("127.0.0.1", 0),
        enrollment=enrollment,
        runtime_manager=LocalRuntimeManager(upstreams=()),
        home=tmp_path / "helper_home",
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = int(srv.server_address[1])
    try:
        rogue_ctx = build_host_client_ssl_context(rogue_auth, home=tmp_path / "rogue_ca")
        rogue_ctx.verify_mode = ssl.CERT_NONE
        with pytest.raises((ssl.SSLError, OSError, http.client.RemoteDisconnected)):
            c = http.client.HTTPSConnection("127.0.0.1", port, context=rogue_ctx, timeout=3.0)
            c.request("GET", "/mesh/v1/status")
            c.getresponse()

        sib_priv, sib_pub = generate_tls_keypair_pem()
        _, sib_ed = generate_ed25519_keypair_b64()
        sib_cert = legit_auth.issue_peer_certificate(peer_id="compromised-peer", peer_tls_public_pem=sib_pub, peer_sign_public_b64=sib_ed)
        sib_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        sib_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        sib_ctx.check_hostname = False
        sib_ctx.load_verify_locations(cadata=legit_auth.ca_cert_pem)
        _load_cert_chain_into_context(sib_ctx, cert_pem=sib_cert["cert_pem"], key_pem=sib_priv, work_dir=tmp_path / "sib_tmp")
        c2 = http.client.HTTPSConnection("127.0.0.1", port, context=sib_ctx, timeout=3.0)
        c2.request("GET", "/mesh/v1/status")
        r2 = c2.getresponse()
        assert r2.status == 403
        assert json.loads(r2.read().decode())["error"] == "client_not_fabric_host"
        c2.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_doctor_and_package_assets_present(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["--home", str(tmp_path / "doc_home"), "doctor", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["version"] == "0.3.0"

    pkg_dir = Path(mfabric.__file__).resolve().parent
    if os.environ.get("MFABRIC_ASSERT_INSTALLED_WHEEL") == "1":
        site_dir = Path(sysconfig.get_path("purelib")).resolve()
        assert pkg_dir.is_relative_to(site_dir), f"Expected wheel import inside {site_dir}, got {pkg_dir}"

    assert (pkg_dir / "py.typed").is_file()
    assert (pkg_dir / "wordlists" / "eff_large_wordlist.txt").is_file()
    for p in pkg_dir.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".txt"}:
            txt = p.read_text(encoding="utf-8")
            assert ("-----BEGIN " + "PRIVATE KEY-----") not in txt
            assert ("-----BEGIN EC " + "PRIVATE KEY-----") not in txt
