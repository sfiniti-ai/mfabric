"""`mfab` - Clean, zero-ceremony CLI for MFabric v0.3."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

import psutil

from . import __version__
from .crypto_ca import load_or_create_authority
from .helper_node import (
    HelperMTLSServer,
    check_host_reachback,
    join_fabric_interactive_or_url,
    load_helper_enrollment,
)
from .host_server import MeshHostController
from .keystore import mfabric_home
from .llama_installer import detect_platform, find_llama_server, install_llama_server
from .network import default_lan_ipv4, direct_json, lan_ipv4_interfaces
from .receipts import ReceiptLedger, verify_receipt_offline
from .runtimes import (
     DEFAULT_LOOPBACK_PROBES,
    LocalRuntimeManager,
    LoopbackUpstream,
    ManagedLlamaServer,
    scan_local_gguf_files,
)
from .service_manager import install_user_service, uninstall_user_service
from .telemetry import collect_node_telemetry


def _pid_file(home: Path, role: str) -> Path:
    return home / "run" / f"{role}.json"


def _write_pid(home: Path, role: str, meta: dict[str, Any]) -> None:
    p = _pid_file(home, role)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"pid": os.getpid(), "role": role, **meta}, indent=2), encoding="utf-8")


def _stop_pid(home: Path, role: str) -> bool:
    p = _pid_file(home, role)
    if not p.is_file():
        return False
    try:
        info = json.loads(p.read_text(encoding="utf-8"))
        pid = int(info.get("pid") or 0)
    except Exception:
        p.unlink(missing_ok=True)
        return False
    stopped = False
    if pid > 0 and psutil.pid_exists(pid):
        try:
            proc = psutil.Process(pid)
            cmdline = " ".join(proc.cmdline()).lower()
            if "mfabric" in cmdline or "mfab" in cmdline:
                proc.terminate()
                try:
                    proc.wait(timeout=6)
                except psutil.TimeoutExpired:
                    proc.kill()
                stopped = True
        except psutil.Error:
            pass
    p.unlink(missing_ok=True)
    return stopped


def _build_runtime_manager(args: argparse.Namespace, home: Path) -> LocalRuntimeManager:
    upstreams = list(DEFAULT_LOOPBACK_PROBES)
    for raw_up in getattr(args, "upstream", None) or []:
        clean = str(raw_up).strip().rstrip("/")
        if clean:
            oa = clean if clean.endswith("/v1") else f"{clean}/v1"
            base = clean[:-3] if clean.endswith("/v1") else clean
            upstreams.append(LoopbackUpstream("custom_openai", "Custom Loopback", base, oa))

    managed: ManagedLlamaServer | None = None
    model_arg = str(getattr(args, "model", "") or "").strip()
    if model_arg:
        candidate = Path(model_arg).expanduser()
        if not candidate.is_file():
            matches = [g for g in scan_local_gguf_files(getattr(args, "model_dir", None) or ()) if model_arg in {g["id"], g["filename"]}]
            if not matches:
                raise SystemExit(f"Error: GGUF model '{model_arg}' not found.")
            candidate = Path(matches[0]["path"])
        managed = ManagedLlamaServer(
            model_path=candidate,
            context_size=int(getattr(args, "ctx_size", 8192)),
            gpu_layers=int(getattr(args, "gpu_layers", 99)),
            home=home,
        )
        print(f"Starting managed llama-server on loopback for {candidate.name}...", flush=True)
        managed.start()
    return LocalRuntimeManager(upstreams=upstreams, managed_llama=managed)


def _spawn_detached(sub_args: list[str], home: Path, role: str) -> int:
    log_dir = home / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{role}.log"
    pid_path = _pid_file(home, role)
    pid_path.unlink(missing_ok=True)
    cmd = [sys.executable, "-m", "mfabric.cli", *sub_args]
    with log_path.open("ab") as log_file:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": log_file,
            "stderr": log_file,
            "env": {**os.environ, "MFABRIC_HOME": str(home)},
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = ""
            try:
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-600:].strip()
            except Exception:
                pass
            detail = f": {tail}" if tail else f" (see {log_path})"
            print(f"Error: {role} exited immediately{detail}", file=sys.stderr)
            return 1
        if pid_path.is_file():
            return 0
        time.sleep(0.05)

    print(f"Error: {role} did not become ready within 15s (see {log_path}).", file=sys.stderr)
    return 1


def cmd_up(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    if args.detach:
        forwarded = ["up", "--port", str(args.port), "--join-port", str(args.join_port), "--api-key-env", str(args.api_key_env)]
        if args.advertise_host:
            forwarded += ["--advertise-host", args.advertise_host]
        if args.no_mdns:
            forwarded.append("--no-mdns")
        if args.model:
            forwarded += ["--model", args.model, "--ctx-size", str(args.ctx_size), "--gpu-layers", str(args.gpu_layers)]
        for up in args.upstream or []:
            forwarded += ["--upstream", up]
        rc = _spawn_detached(forwarded, home, "host")
        if rc == 0:
            print(f"MFabric host running in background -> http://127.0.0.1:{args.port}/v1")
            print(f"Dashboard: http://127.0.0.1:{args.port}  |  Stop with: mfab down")
        return rc

    api_key_env_name = str(getattr(args, "api_key_env", "") or "MFABRIC_API_KEY").strip()
    api_key_val = os.environ.get(api_key_env_name, "").strip() if api_key_env_name else ""
    rt = _build_runtime_manager(args, home)
    ctrl = MeshHostController(
        home=home,
        console_port=args.port,
        join_host=args.advertise_host,
        join_port=args.join_port,
        local_runtime=rt,
        api_key=api_key_val,
        enable_mdns=not args.no_mdns,
    )
    ctrl.start()
    _write_pid(
        home,
        "host",
        {
            "console_port": ctrl.console_port,
            "join_url": ctrl.join_url,
            "api_key_env": api_key_env_name,
        },
    )
    print(f"MFabric v{__version__} Host Ready ({ctrl.authority.fabric_id})")
    print(f"  OpenAI API : {ctrl.openai_base_url}")
    print(f"  Web Console: http://127.0.0.1:{ctrl.console_port}")
    print(f"  Join URL   : {ctrl.join_url}  (run 'mfab join' on your other computers)")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        ctrl.stop()
        _pid_file(home, "host").unlink(missing_ok=True)
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    stopped_host = _stop_pid(home, "host")
    stopped_helper = _stop_pid(home, "helper")
    if not stopped_host and not stopped_helper:
        print("No running MFabric background processes found.")
    else:
        print(f"Stopped: host={stopped_host}, helper={stopped_helper}")
    return 0


def cmd_join(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    enrollment = join_fabric_interactive_or_url(
        host_url=args.host_url or "",
        peer_id=args.peer_id,
        peer_label=args.label,
        advertise_ip=args.advertise_host,
        mtls_port=args.port,
        allow_discovery=not getattr(args, "no_discovery", False),
        expected_fabric_id=getattr(args, "fabric_id", ""),
        home=home,
    )
    if args.detach:
        forwarded = ["serve-helper", "--port", str(args.port)]
        if args.model:
            forwarded += ["--model", args.model, "--ctx-size", str(args.ctx_size), "--gpu-layers", str(args.gpu_layers)]
        for up in args.upstream or []:
            forwarded += ["--upstream", up]
        rc = _spawn_detached(forwarded, home, "helper")
        if rc == 0:
            print(f"Helper '{enrollment['peer_id']}' serving over mTLS 1.3 on port {args.port} in background.")
        return rc
    return _serve_helper_foreground(args, home, enrollment)


def cmd_serve_helper(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    enrollment = load_helper_enrollment(home=home)
    if enrollment is None:
        print("Error: Helper is not paired yet. Run 'mfab join' first.", file=sys.stderr)
        return 1
    return _serve_helper_foreground(args, home, enrollment)


def _serve_helper_foreground(args: argparse.Namespace, home: Path, enrollment: dict[str, Any]) -> int:
    rt = _build_runtime_manager(args, home)
    port = int(args.port or enrollment.get("mtls_port") or 8789)
    enrollment = {**enrollment, "mtls_port": port}
    srv = HelperMTLSServer(("0.0.0.0", port), enrollment=enrollment, runtime_manager=rt, home=home)
    import threading

    thread_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    thread_srv.start()
    _write_pid(home, "helper", {"peer_id": enrollment["peer_id"], "mtls_port": port})
    check_host_reachback(enrollment)
    models = [m.id for m in rt.refresh(force=True)]
    print(f"Helper '{enrollment['peer_id']}' online (mTLS 1.3 port {port}) | Models: {', '.join(models) or 'auto-discovering on 127.0.0.1'}")
    try:
        while not srv.revoked:
            time.sleep(1.0)
        if srv.revoked:
            print("Host revoked this helper's certificate. Shutting down.")
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
        rt.close()
        _pid_file(home, "helper").unlink(missing_ok=True)
    return 0


def _host_api_base(home: Path, port_override: int | None = None) -> str:
    if port_override:
        return f"http://127.0.0.1:{int(port_override)}"
    p = _pid_file(home, "host")
    if p.is_file():
        try:
            port = int(json.loads(p.read_text(encoding="utf-8")).get("console_port") or 8788)
            return f"http://127.0.0.1:{port}"
        except Exception:
            pass
    return "http://127.0.0.1:8788"


def _resolve_api_key(home: Path, args: argparse.Namespace) -> str:
    candidates: list[str] = []
    for attr_val in (getattr(args, "api_key_env", ""), getattr(args, "root_api_key_env", "")):
        clean = str(attr_val or "").strip()
        if clean and clean not in candidates:
            candidates.append(clean)
    p = _pid_file(home, "host")
    if p.is_file():
        try:
            saved_env = str(json.loads(p.read_text(encoding="utf-8")).get("api_key_env") or "").strip()
            if saved_env and saved_env not in candidates:
                candidates.append(saved_env)
        except Exception:
            pass
    if "MFABRIC_API_KEY" not in candidates:
        candidates.append("MFABRIC_API_KEY")
    for env_name in candidates:
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return ""


def _host_auth_headers(home: Path, args: argparse.Namespace) -> dict[str, str]:
    token = _resolve_api_key(home, args)
    return {"Authorization": f"Bearer {token}"} if token else {}


def _host_json(
    home: Path,
    args: argparse.Namespace,
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[bool, int, dict[str, Any]]:
    try:
        data = direct_json(
            url,
            method=method,
            payload=payload,
            headers=_host_auth_headers(home, args),
            timeout=timeout,
        )
        return True, 200, data
    except urllib.error.HTTPError as exc:
        raw = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            err_obj = json.loads(raw) if raw else {}
        except Exception:
            err_obj = {"error": raw or str(exc)}
        return False, int(exc.code), err_obj if isinstance(err_obj, dict) else {"error": str(err_obj)}
    except OSError as exc:
        return False, 0, {"error": f"host_unreachable:{exc}"}


def _print_host_api_error(status: int, err_obj: dict[str, Any]) -> int:
    err_msg = err_obj.get("error")
    if isinstance(err_msg, dict):
        err_msg = err_msg.get("message") or err_msg.get("code") or json.dumps(err_msg)
    prefix = f"Error ({status})" if status else "Error"
    hint = " (set MFABRIC_API_KEY in your environment)" if status == 401 else ""
    print(f"{prefix}: {err_msg or 'request_failed'}{hint}", file=sys.stderr)
    return 1


def cmd_status(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    ok, status, st = _host_json(home, args, f"{base}/api/status", timeout=5.0)
    if not ok:
        return _print_host_api_error(status, st)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print(f"Fabric     : {st['fabric_id']} (v{st['version']})")
    print(f"OpenAI API : {st['openai_base_url']}")
    print(f"Join URL   : {st['join_url']}")
    if st.get("pending_requests"):
        print("\nPending Approvals:")
        for p in st["pending_requests"]:
            print(f"  - {p['request_id']} | {p['peer_id']} ({p['peer_label']}) | Code: {p['sas_phrase']}")
    print("\nNodes:")
    for n in st.get("nodes") or []:
        t = n.get("telemetry") or {}
        state = "REVOKED" if n["revoked"] else ("ONLINE" if n["healthy"] else "OFFLINE")
        batt = f", battery {t.get('battery_percent')}%" if t.get("on_battery") else ""
        models = ", ".join(m["id"] for m in (n.get("models") or [])) or "none"
        print(f"  [{state:7}] {n['peer_id']:20} | {t.get('gpu_name') or t.get('gpu_backend') or 'cpu'}{batt} | models: {models}")
    return 0


def cmd_pending(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    ok, status, res = _host_json(home, args, f"{base}/api/pending", timeout=5.0)
    if not ok:
        return _print_host_api_error(status, res)
    rows = res.get("pending") or []
    if not rows:
        print("No pending pairing requests.")
        return 0
    for r in rows:
        print(f"{r['request_id']}  peer={r['peer_id']}  host={r['host']}:{r['port']}")
        print(f"  6-Word Code: {r['sas_phrase']}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    raw_ident = getattr(args, "identifier", "")
    ident = " ".join(raw_ident).strip() if isinstance(raw_ident, list) else str(raw_ident or "").strip()
    ok, status, res = _host_json(home, args, f"{base}/api/approve", method="POST", payload={"identifier": ident}, timeout=5.0)
    if not ok or not res.get("ok"):
        return _print_host_api_error(status, res)
    print(f"Approved '{res['peer_id']}' ({res['host']}:{res['port']}) -> mTLS cert {res['cert_sha256'][:16]}...")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    ok, status, res = _host_json(home, args, f"{base}/api/revoke", method="POST", payload={"peer_id": args.peer_id}, timeout=5.0)
    if not ok or not res.get("ok"):
        return _print_host_api_error(status, res)
    print(f"Revoked '{res['peer_id']}' (helper_notified={res.get('helper_notified')}).")
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    ok, status, res = _host_json(home, args, f"{base}/v1/models", timeout=5.0)
    if not ok:
        return _print_host_api_error(status, res)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    for item in res.get("data") or []:
        mf = item.get("mfabric") or {}
        print(f"  {item['id']:36} -> peer={mf.get('peer_id','?'):16} score={mf.get('score',0):6} ({', '.join(mf.get('reasons') or [])})")
    return 0


def cmd_chat(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    base = _host_api_base(home, args.port)
    auth_hdrs = _host_auth_headers(home, args)
    parsed = urllib.parse.urlsplit(base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8788
    messages: list[dict[str, str]] = []
    if args.system:
        messages.append({"role": "system", "content": args.system})

    def send_turn(user_text: str) -> int:
        messages.append({"role": "user", "content": user_text})
        body = json.dumps(
            {
                "model": args.model,
                "messages": messages,
                "max_tokens": args.max_tokens,
                "stream": not args.no_stream,
            }
        ).encode("utf-8")
        conn = http.client.HTTPConnection(host, port, timeout=180.0)
        try:
            conn.request(
                "POST",
                "/v1/chat/completions",
                body=body,
                headers={"Content-Type": "application/json", **auth_hdrs},
            )
            resp = conn.getresponse()
            if resp.status >= 400:
                err = resp.read().decode("utf-8", errors="replace")
                print(f"Error ({resp.status}): {err}", file=sys.stderr)
                return 1
            peer_used = resp.getheader("X-MFabric-Peer") or "unknown"
            req_id = resp.getheader("X-MFabric-Request-Id") or ""
            if args.no_stream:
                data = json.loads(resp.read().decode("utf-8"))
                ans = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
                print(ans)
                messages.append({"role": "assistant", "content": ans})
            else:
                chunks: list[str] = []
                while True:
                    line = resp.fp.readline()
                    if not line:
                        break
                    txt = line.decode("utf-8", errors="replace").strip()
                    if not txt.startswith("data:"):
                        continue
                    payload = txt[5:].strip()
                    if payload == "[DONE]":
                        break
                    try:
                        delta = ((json.loads(payload).get("choices") or [{}])[0].get("delta") or {})
                        piece = delta.get("content") or ""
                        if piece:
                            sys.stdout.write(piece)
                            sys.stdout.flush()
                            chunks.append(piece)
                    except Exception:
                        pass
                print()
                messages.append({"role": "assistant", "content": "".join(chunks)})
            if args.show_receipt and req_id:
                print(f"[routed via {peer_used} · request {req_id}]", file=sys.stderr)
            return 0
        finally:
            conn.close()

    if args.prompt:
        return send_turn(" ".join(args.prompt))
    print(f"MFabric Interactive Multi-Turn Chat (model={args.model}, Ctrl+C to exit)")
    try:
        while True:
            user_in = input("\n> ").strip()
            if not user_in:
                continue
            if user_in in {"/exit", "/quit"}:
                break
            send_turn(user_in)
    except (KeyboardInterrupt, EOFError):
        print()
    return 0


def cmd_receipts(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    auth = load_or_create_authority(home)
    ledger = ReceiptLedger(home / "receipts.sqlite")
    if args.action == "list":
        rows = ledger.list_recent(args.limit)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        for r in rows:
            sig = "DUAL-SIGNED" if r.get("dual_signed") else "HOST-SIGNED"
            print(f"{r['receipt_id']}  [{sig}]  peer={r['peer_id']}  model={r['model_label']}  {r['tok_per_s']} tok/s")
        return 0
    rcpt = ledger.get(args.id)
    if rcpt is None:
        print(f"Error: Receipt '{args.id}' not found.", file=sys.stderr)
        return 1
    ver = verify_receipt_offline(rcpt, trusted_host_public_b64=auth.host_sign_public_b64)
    print(json.dumps({"valid": ver.valid, "code": ver.code, "dual_signed": ver.dual_signed, "receipt": rcpt}, indent=2))
    return 0 if ver.valid else 2


def cmd_doctor(args: argparse.Namespace) -> int:
    home = mfabric_home(args.home)
    auth = load_or_create_authority(home)
    rt = LocalRuntimeManager()
    models = rt.refresh(force=True)
    ggufs = scan_local_gguf_files()
    llama_bin = find_llama_server()
    telem = collect_node_telemetry()
    report = {
        "ok": True,
        "version": __version__,
        "python": sys.version.split()[0],
        "fabric_id": auth.fabric_id,
        "lan_interfaces": [{"interface": k, "ip": v} for k, v in lan_ipv4_interfaces()],
        "default_lan_ip": default_lan_ipv4(),
        "telemetry": telem,
        "llama_server_binary": str(llama_bin) if llama_bin else "",
        "active_loopback_models": [m.public() for m in models],
        "cached_gguf_models": ggufs,
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"[OK] MFabric v{__version__} ({report['fabric_id']}) on Python {report['python']}")
    print(f"[OK] LAN IP      : {report['default_lan_ip']}")
    print(f"[OK] Hardware    : {telem.get('gpu_name') or telem.get('gpu_backend')} ({telem.get('vram_total_mb')} MB VRAM, {telem.get('ram_total_gb')} GB RAM)")
    print(f"[OK] llama-server: {report['llama_server_binary'] or 'not installed (optional: mfab install-llama)'}")
    print(f"[OK] Live Models : {', '.join(m.id for m in models) or 'none currently running on 127.0.0.1'}")
    print(f"[OK] GGUF Files  : {len(ggufs)} found")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mfab", description="MFabric v0.3 - Zero-config mTLS OpenAI mesh router.")
    p.add_argument("--home", default="", help="Override MFabric state directory")
    p.add_argument("--api-key-env", dest="root_api_key_env", default="", help="Env var holding optional Bearer API key")
    p.add_argument("--version", action="version", version=f"mfab {__version__}")
    sub = p.add_subparsers(dest="command")

    up = sub.add_parser("up", help="Start the local MFabric OpenAI /v1 router and pairing host")
    up.add_argument("--port", type=int, default=8788)
    up.add_argument("--join-port", type=int, default=8935)
    up.add_argument("--advertise-host", default="")
    up.add_argument("--no-mdns", action="store_true")
    up.add_argument("--api-key-env", default="MFABRIC_API_KEY", help="Env var holding optional Bearer API key")
    up.add_argument("--detach", "-d", action="store_true")
    up.add_argument("--model", default="", help="Optional GGUF path/name to launch via managed llama-server")
    up.add_argument("--model-dir", action="append", default=[])
    up.add_argument("--ctx-size", type=int, default=8192)
    up.add_argument("--gpu-layers", type=int, default=99)
    up.add_argument("--upstream", action="append", default=[], help="Additional loopback OpenAI URL")
    up.set_defaults(func=cmd_up)

    down = sub.add_parser("down", help="Stop background MFabric host/helper daemons")
    down.set_defaults(func=cmd_down)

    join = sub.add_parser("join", help="Pair this machine as an mTLS compute helper (zero key files)")
    join.add_argument("host_url", nargs="?", default="")
    join.add_argument("--port", type=int, default=8789, help="Local mTLS 1.3 helper port")
    join.add_argument("--peer-id", default="")
    join.add_argument("--label", default="")
    join.add_argument("--advertise-host", default="")
    join.add_argument("--no-discovery", action="store_true", help="Disable mDNS scan and require explicit host URL")
    join.add_argument("--fabric-id", default="", help="Require exact Fabric ID from host during discovery and enrollment")
    join.add_argument("--detach", "-d", action="store_true")
    join.add_argument("--model", default="")
    join.add_argument("--model-dir", action="append", default=[])
    join.add_argument("--ctx-size", type=int, default=8192)
    join.add_argument("--gpu-layers", type=int, default=99)
    join.add_argument("--upstream", action="append", default=[])
    join.set_defaults(func=cmd_join)

    sh = sub.add_parser("serve-helper", help="Run an already-paired helper node")
    sh.add_argument("--port", type=int, default=0)
    sh.add_argument("--model", default="")
    sh.add_argument("--model-dir", action="append", default=[])
    sh.add_argument("--ctx-size", type=int, default=8192)
    sh.add_argument("--gpu-layers", type=int, default=99)
    sh.add_argument("--upstream", action="append", default=[])
    sh.set_defaults(func=cmd_serve_helper)

    st = sub.add_parser("status", help="Show live mesh status, nodes, and models")
    st.add_argument("--port", type=int, default=None)
    st.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)

    prs = sub.add_parser("peers", help="List local and paired mesh compute peers")
    prs.add_argument("action", nargs="?", choices=["list"], default="list")
    prs.add_argument("--port", type=int, default=None)
    prs.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    prs.add_argument("--json", action="store_true")
    prs.set_defaults(func=cmd_status)

    pe = sub.add_parser("pending", help="List pending 6-word SAS pairing requests")
    pe.add_argument("--port", type=int, default=None)
    pe.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    pe.set_defaults(func=cmd_pending)

    ap = sub.add_parser("approve", help="Approve the verified pending helper and issue its mTLS 1.3 certificate")
    ap.add_argument("identifier", nargs="*", default=[], help="Request ID, peer ID, or exact 6-word SAS phrase")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    ap.set_defaults(func=cmd_approve)

    rv = sub.add_parser("revoke", help="Revoke a peer's mTLS certificate immediately")
    rv.add_argument("peer_id")
    rv.add_argument("--port", type=int, default=None)
    rv.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    rv.set_defaults(func=cmd_revoke)

    mo = sub.add_parser("models", help="List available mesh models and smart routing scores")
    mo.add_argument("--port", type=int, default=None)
    mo.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    mo.add_argument("--json", action="store_true")
    mo.set_defaults(func=cmd_models)

    ch = sub.add_parser("chat", help="Multi-turn streaming chat through the MFabric /v1 router")
    ch.add_argument("prompt", nargs="*")
    ch.add_argument("-m", "--model", default="auto")
    ch.add_argument("--system", default="")
    ch.add_argument("--max-tokens", type=int, default=1024)
    ch.add_argument("--no-stream", action="store_true")
    ch.add_argument("--show-receipt", action="store_true", default=True)
    ch.add_argument("--port", type=int, default=None)
    ch.add_argument("--api-key-env", default="", help="Env var holding optional Bearer API key")
    ch.set_defaults(func=cmd_chat)

    rc = sub.add_parser("receipts", help="Inspect and verify dual-signed execution receipts")
    rc.add_argument("action", nargs="?", choices=["list", "verify"], default="list")
    rc.add_argument("id", nargs="?", default="")
    rc.add_argument("--limit", type=int, default=20)
    rc.add_argument("--json", action="store_true")
    rc.set_defaults(func=cmd_receipts)

    il = sub.add_parser("install-llama", help="Download SHA-256 verified official llama-server for this GPU/OS")
    il.add_argument("--tag", default="latest")
    il.add_argument("--variant", default="auto", choices=["auto", "cuda", "metal", "vulkan", "cpu"])
    il.set_defaults(func=lambda a: (install_llama_server(tag=a.tag, variant=a.variant), 0)[1])

    sv = sub.add_parser("service", help="Install or remove user-level background autostart")
    sv.add_argument("op", choices=["install", "uninstall"])
    sv.add_argument("--role", choices=["host", "helper"], default="helper")
    sv.set_defaults(
        func=lambda a: (
            print(json.dumps(install_user_service(role=a.role) if a.op == "install" else uninstall_user_service(role=a.role), indent=2)),
            0,
        )[1]
    )

    doc = sub.add_parser("doctor", help="Diagnose local runtimes, GPUs, GGUFs, and network")
    doc.add_argument("--json", action="store_true")
    doc.set_defaults(func=cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
