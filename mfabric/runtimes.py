"""Universal loopback runtime wrapper: Ollama, LM Studio, vLLM/OpenAI, and managed llama-server."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from .keystore import mfabric_home, write_private_file
from .llama_installer import find_llama_server
from .network import direct_json


@dataclass(frozen=True)
class ServedModel:
    id: str
    backend: str          # "ollama" | "lm_studio" | "vllm" | "llama_server" | "custom_openai"
    openai_base_url: str  # loopback only: http://127.0.0.1:<port>/v1
    loaded_in_vram: bool = False
    size_bytes: int = 0
    model_digest: str = ""
    context_length: int = 8192

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "backend": self.backend,
            "loaded_in_vram": self.loaded_in_vram,
            "size_bytes": self.size_bytes,
            "model_digest": self.model_digest,
            "context_length": self.context_length,
        }


@dataclass(frozen=True)
class LoopbackUpstream:
    backend: str
    label: str
    base_url: str        # e.g. http://127.0.0.1:11434
    openai_base_url: str # e.g. http://127.0.0.1:11434/v1
    api_key: str = ""


DEFAULT_LOOPBACK_PROBES: tuple[LoopbackUpstream, ...] = (
    LoopbackUpstream("ollama", "Ollama", "http://127.0.0.1:11434", "http://127.0.0.1:11434/v1"),
    LoopbackUpstream("lm_studio", "LM Studio", "http://127.0.0.1:1234", "http://127.0.0.1:1234/v1"),
    LoopbackUpstream("vllm", "vLLM / Local OpenAI", "http://127.0.0.1:8000", "http://127.0.0.1:8000/v1"),
)


def _validate_loopback_url(url: str) -> tuple[str, int, str]:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme != "http":
        raise ValueError("upstream_must_use_loopback_http")
    host = (parsed.hostname or "").strip("[]").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("upstream_must_be_loopback")
    port = parsed.port
    if port is None or not (1 <= port <= 65535):
        raise ValueError("upstream_invalid_port")
    path = parsed.path.rstrip("/")
    return ("127.0.0.1" if host == "localhost" else host), port, path


def scan_local_gguf_files(extra_dirs: Iterable[str | Path] = ()) -> list[dict[str, Any]]:
    roots = [
        Path.home() / ".mfabric" / "models",
        Path.home() / "Downloads",
        Path.home() / ".lmstudio" / "models",
        Path.home() / ".cache" / "llama.cpp",
        Path.home() / ".cache" / "huggingface" / "hub",
        *(Path(p).expanduser() for p in extra_dirs if str(p).strip()),
    ]
    found: dict[str, dict[str, Any]] = {}
    for root in roots:
        if not root.is_dir():
            continue
        try:
            for gguf in root.rglob("*.gguf"):
                if not gguf.is_file() or gguf.name.startswith("ggml-vocab"):
                    continue
                resolved = str(gguf.resolve())
                if resolved in found:
                    continue
                size = gguf.stat().st_size
                if size < 10 * 1024 * 1024:
                    continue
                found[resolved] = {
                    "id": gguf.stem,
                    "filename": gguf.name,
                    "path": resolved,
                    "size_bytes": size,
                }
        except OSError:
            continue
    return sorted(found.values(), key=lambda r: (str(r["id"]).casefold(), str(r["path"])))


def _windows_kill_on_close_job() -> tuple[Any, Any] | None:
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("r1", "w1", "o1", "r2", "w2", "o2")]

        class BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BASIC_LIMIT),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = EXTENDED_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            kernel32.CloseHandle(job)
            return None
        return kernel32, job
    except Exception:
        return None


def _ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ManagedLlamaServer:
    """Loopback-only `llama-server` child with `--api-key-file` (no secret in process `argv`)."""

    def __init__(
        self,
        *,
        model_path: Path,
        context_size: int = 8192,
        gpu_layers: int = 99,
        home: str | Path | None = None,
    ) -> None:
        self.model_path = model_path.expanduser().resolve()
        if not self.model_path.is_file():
            raise FileNotFoundError(f"gguf_not_found:{self.model_path}")
        self.context_size = max(512, int(context_size))
        self.gpu_layers = max(0, int(gpu_layers))
        self.home = mfabric_home(home)
        self.model_id = self.model_path.stem
        self.size_bytes = self.model_path.stat().st_size
        # Fast file-identity digest (size + mtime + first/last 64KB) so startup never stalls hashing 40GB.
        self.model_digest = self._fast_digest()
        self.port = 0
        self.api_key = ""
        self._key_file: Path | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._job: tuple[Any, Any] | None = None
        self._log_handle: Any = None
        self._lock = threading.Lock()

    def _fast_digest(self) -> str:
        h = hashlib.sha256()
        h.update(f"{self.size_bytes}:".encode("ascii"))
        with self.model_path.open("rb") as fh:
            h.update(fh.read(65536))
            if self.size_bytes > 131072:
                fh.seek(max(0, self.size_bytes - 65536))
                h.update(fh.read(65536))
        return "gguf-fast-" + h.hexdigest()[:24]

    def start(self, *, timeout_s: float = 240.0) -> ServedModel:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.served_model()
            binary = find_llama_server()
            if binary is None:
                raise RuntimeError("llama_server_not_installed: run 'mfab install-llama'")
            self.port = _ephemeral_loopback_port()
            self.api_key = secrets.token_urlsafe(32)
            run_dir = self.home / "run"
            self._key_file = write_private_file(run_dir / f"llama-key-{self.port}.secret", self.api_key + "\n")
            log_dir = self.home / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            self._log_handle = (log_dir / f"llama_server_{self.port}.log").open("ab")

            cmd = [
                str(binary),
                "-m", str(self.model_path),
                "--host", "127.0.0.1",
                "--port", str(self.port),
                "--api-key-file", str(self._key_file),
                "-ngl", str(self.gpu_layers),
                "-c", str(self.context_size),
                "--alias", self.model_id,
                "--no-webui",
            ]
            kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": self._log_handle,
                "stderr": self._log_handle,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._job = _windows_kill_on_close_job()
            self._proc = subprocess.Popen(cmd, **kwargs)
            if self._job is not None:
                try:
                    self._job[0].AssignProcessToJobObject(self._job[1], int(self._proc._handle))  # type: ignore[attr-defined]
                except Exception:
                    pass

            deadline = time.monotonic() + timeout_s
            base = f"http://127.0.0.1:{self.port}"
            hdrs = {"Authorization": f"Bearer {self.api_key}"}
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    rc = self._proc.returncode
                    self.stop()
                    raise RuntimeError(f"llama_server_exited:{rc}")
                try:
                    st = direct_json(base + "/health", headers=hdrs, timeout=2.0)
                    if str(st.get("status") or "").lower() == "ok":
                        return self.served_model()
                except Exception:
                    pass
                time.sleep(0.4)
            self.stop()
            raise TimeoutError("llama_server_health_timeout")

    def served_model(self) -> ServedModel:
        return ServedModel(
            id=self.model_id,
            backend="llama_server",
            openai_base_url=f"http://127.0.0.1:{self.port}/v1",
            loaded_in_vram=True,
            size_bytes=self.size_bytes,
            model_digest=self.model_digest,
            context_length=self.context_size,
        )

    def stop(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=5)
            self._proc = None
            if self._job is not None:
                try:
                    self._job[0].CloseHandle(self._job[1])
                except Exception:
                    pass
                self._job = None
            if self._key_file is not None:
                self._key_file.unlink(missing_ok=True)
                self._key_file = None
            if self._log_handle is not None:
                try:
                    self._log_handle.close()
                except Exception:
                    pass
                self._log_handle = None


class LocalRuntimeManager:
    """Discovers and bridges loopback Ollama, LM Studio, vLLM/OpenAI, and managed llama-server."""

    def __init__(
        self,
        *,
        upstreams: Iterable[LoopbackUpstream] | None = None,
        managed_llama: ManagedLlamaServer | None = None,
        probe_timeout_s: float = 0.45,
    ) -> None:
        self.upstreams = tuple(upstreams) if upstreams is not None else DEFAULT_LOOPBACK_PROBES
        self.managed_llama = managed_llama
        self.probe_timeout_s = probe_timeout_s
        self._lock = threading.Lock()
        self._models: dict[str, tuple[ServedModel, str]] = {}  # model_id -> (ServedModel, api_key)
        self._last_refresh_s = 0.0

    def refresh(self, *, force: bool = False) -> list[ServedModel]:
        now = time.monotonic()
        with self._lock:
            if not force and self._models and (now - self._last_refresh_s) < 2.0:
                return [m for m, _ in self._models.values()]

        discovered: dict[str, tuple[ServedModel, str]] = {}
        if self.managed_llama is not None and self.managed_llama._proc is not None and self.managed_llama._proc.poll() is None:
            sm = self.managed_llama.served_model()
            discovered[sm.id] = (sm, self.managed_llama.api_key)

        for up in self.upstreams:
            try:
                _validate_loopback_url(up.base_url)
                hdrs = {"Authorization": f"Bearer {up.api_key}"} if up.api_key else {}
                if up.backend == "ollama":
                    tags = direct_json(up.base_url.rstrip("/") + "/api/tags", headers=hdrs, timeout=self.probe_timeout_s)
                    ps_names: set[str] = set()
                    try:
                        ps_data = direct_json(up.base_url.rstrip("/") + "/api/ps", headers=hdrs, timeout=self.probe_timeout_s)
                        for r in ps_data.get("models") or []:
                            if isinstance(r, dict):
                                ps_names.add(str(r.get("name") or r.get("model") or ""))
                    except Exception:
                        pass
                    for row in tags.get("models") or []:
                        if not isinstance(row, dict):
                            continue
                        mid = str(row.get("name") or row.get("model") or "").strip()
                        if not mid or mid in discovered:
                            continue
                        discovered[mid] = (
                            ServedModel(
                                id=mid,
                                backend="ollama",
                                openai_base_url=up.openai_base_url.rstrip("/"),
                                loaded_in_vram=mid in ps_names,
                                size_bytes=int(row.get("size") or 0),
                                model_digest=str(row.get("digest") or "")[:64],
                            ),
                            up.api_key,
                        )
                else:
                    models_resp = direct_json(up.openai_base_url.rstrip("/") + "/models", headers=hdrs, timeout=self.probe_timeout_s)
                    for row in models_resp.get("data") or []:
                        if not isinstance(row, dict):
                            continue
                        mid = str(row.get("id") or "").strip()
                        if not mid or mid in discovered:
                            continue
                        discovered[mid] = (
                            ServedModel(
                                id=mid,
                                backend=up.backend,
                                openai_base_url=up.openai_base_url.rstrip("/"),
                                loaded_in_vram=True,
                                context_length=int(row.get("max_model_len") or 8192),
                            ),
                            up.api_key,
                        )
            except Exception:
                continue

        with self._lock:
            self._models = discovered
            self._last_refresh_s = now
            return [m for m, _ in self._models.values()]

    def resolve_model(self, requested_model: str) -> tuple[ServedModel, str] | None:
        models = self.refresh()
        with self._lock:
            table = dict(self._models)
        if requested_model in {"", "auto", "mfabric", "fast"} and models:
            # Prefer warm VRAM models, then largest available
            best = max(models, key=lambda m: (m.loaded_in_vram, m.size_bytes, m.id))
            return table[best.id]
        if requested_model in table:
            return table[requested_model]
        # Case-insensitive fallback
        lowered = requested_model.lower()
        for mid, pair in table.items():
            if mid.lower() == lowered:
                return pair
        return None

    def close(self) -> None:
        if self.managed_llama is not None:
            self.managed_llama.stop()


def extract_openai_json_metrics(raw_body: bytes) -> dict[str, Any]:
    """Extract content/reasoning/tool hash + token usage from a non-streaming OpenAI JSON body."""
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return {
            "response_sha256": hashlib.sha256(raw_body).hexdigest(),
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }
    if not isinstance(data, dict):
        return {
            "response_sha256": hashlib.sha256(raw_body).hexdigest(),
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    p_tok = int(usage.get("prompt_tokens") or 0)
    c_tok = int(usage.get("completion_tokens") or 0)
    h = hashlib.sha256()
    choices = data.get("choices")
    if isinstance(choices, list) and choices:
        for ch in choices:
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message") if isinstance(ch.get("message"), dict) else {}
            if msg:
                h.update(str(msg.get("content") or "").encode("utf-8"))
                h.update(str(msg.get("reasoning_content") or msg.get("reasoning") or "").encode("utf-8"))
                if msg.get("tool_calls"):
                    h.update(json.dumps(msg["tool_calls"], sort_keys=True, separators=(",", ":")).encode("utf-8"))
            elif "text" in ch:
                h.update(str(ch.get("text") or "").encode("utf-8"))
    elif isinstance(data.get("data"), list):
        # Embeddings response
        h.update(json.dumps(data["data"], sort_keys=True, separators=(",", ":")).encode("utf-8"))
    else:
        h.update(raw_body)
    return {
        "response_sha256": h.hexdigest(),
        "prompt_tokens": p_tok,
        "completion_tokens": c_tok,
    }


class SSEMetricsAccumulator:
    """Tracks semantic output hash and token counts incrementally across OpenAI SSE lines."""

    def __init__(self) -> None:
        self._hasher = hashlib.sha256()
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.chunk_events = 0

    def feed_line(self, raw_line: bytes) -> None:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line.startswith("data:"):
            return
        payload_str = line[5:].strip()
        if not payload_str or payload_str == "[DONE]":
            return
        try:
            obj = json.loads(payload_str)
        except Exception:
            self._hasher.update(raw_line)
            return
        if not isinstance(obj, dict):
            return
        usage = obj.get("usage")
        if isinstance(usage, dict):
            if usage.get("prompt_tokens"):
                self.prompt_tokens = int(usage["prompt_tokens"])
            if usage.get("completion_tokens"):
                self.completion_tokens = int(usage["completion_tokens"])
        choices = obj.get("choices")
        if isinstance(choices, list):
            for ch in choices:
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta") if isinstance(ch.get("delta"), dict) else {}
                piece = str(delta.get("content") or ch.get("text") or "")
                reason_piece = str(delta.get("reasoning_content") or delta.get("reasoning") or "")
                tools = delta.get("tool_calls")
                if piece or reason_piece or tools:
                    self.chunk_events += 1
                if piece:
                    self._hasher.update(piece.encode("utf-8"))
                if reason_piece:
                    self._hasher.update(reason_piece.encode("utf-8"))
                if tools:
                    self._hasher.update(json.dumps(tools, sort_keys=True, separators=(",", ":")).encode("utf-8"))

    def finalize(self) -> dict[str, Any]:
        return {
            "response_sha256": self._hasher.hexdigest(),
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens or self.chunk_events,
        }


def forward_loopback_openai(
    served: ServedModel,
    *,
    api_key: str,
    subpath: str,          # e.g. "/chat/completions", "/completions", "/embeddings"
    body_bytes: bytes,
    stream: bool,
    timeout_s: float = 180.0,
) -> tuple[int, str, bytes | Iterator[bytes]]:
    """Forward a request to a loopback OpenAI-compatible server with disconnect propagation."""
    host, port, base_path = _validate_loopback_url(served.openai_base_url)
    target_path = f"{base_path}/{subpath.lstrip('/')}"
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if stream else "application/json",
        "Connection": "close",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        conn.request("POST", target_path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        status = int(resp.status)
        ctype = str(resp.getheader("Content-Type") or "application/json")
        if not stream or status >= 400 or "text/event-stream" not in ctype.lower():
            raw = resp.read(16 * 1024 * 1024)
            resp.close()
            conn.close()
            return status, ctype, raw

        def _stream_lines() -> Iterator[bytes]:
            try:
                while True:
                    line = resp.fp.readline(1024 * 1024)
                    if not line:
                        break
                    yield line
            finally:
                try:
                    resp.close()
                finally:
                    conn.close()

        return status, ctype, _stream_lines()
    except BaseException:
        conn.close()
        raise
