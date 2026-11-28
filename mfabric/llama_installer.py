"""SHA-256 verified official ggml-org/llama.cpp release downloader and atomic activator."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

RELEASES_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases"
INSTALL_ROOT = Path.home() / ".cache" / "llama.cpp"
MAX_ASSET_BYTES = 1_200 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 20_000
MAX_EXPANDED_BYTES = 8 * 1024 * 1024 * 1024
MANIFEST_NAME = "MFABRIC_LLAMA_SERVER_INSTALL.json"
ACTIVE_FILE = "ACTIVE.json"


class LlamaInstallError(RuntimeError):
    pass


def detect_platform() -> dict[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = "arm64" if machine in {"arm64", "aarch64"} else "x64"
    gpu = "cpu"
    if system in {"windows", "linux"} and shutil.which("nvidia-smi"):
        try:
            probe = subprocess.run(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                gpu = "cuda"
        except (OSError, subprocess.TimeoutExpired):
            pass
    elif system == "darwin" and arch == "arm64":
        gpu = "metal"
    return {"system": system, "arch": arch, "gpu": gpu}


def choose_assets(names: list[str], plat: dict[str, str], *, variant: str = "auto") -> list[str]:
    system, arch, gpu = plat["system"], plat["arch"], plat["gpu"]
    want_gpu = gpu if variant == "auto" else variant

    def first(pred: Any) -> str | None:
        return next((n for n in names if pred(n)), None)

    if system == "windows":
        if want_gpu == "cuda":
            main = first(lambda n: n.startswith("llama-") and f"bin-win-cuda-12.4-{arch}" in n)
            if main:
                rt = first(lambda n: n.startswith("cudart-") and f"bin-win-cuda-12.4-{arch}" in n)
                return [main, rt] if rt else [main]
        if want_gpu == "vulkan":
            main = first(lambda n: n.startswith("llama-") and f"bin-win-vulkan-{arch}" in n)
            if main:
                return [main]
        main = first(lambda n: n.startswith("llama-") and f"bin-win-cpu-{arch}" in n)
        return [main] if main else []

    if system == "darwin":
        main = first(lambda n: n.startswith("llama-") and f"bin-macos-{arch}" in n)
        return [main] if main else []

    if want_gpu == "cuda":
        cuda = "13.3" if arch == "arm64" else "12.8"
        main = first(lambda n: n.startswith("llama-") and f"bin-ubuntu-cuda-{cuda}-{arch}" in n)
        if main:
            rt = first(lambda n: n.startswith("cudart-") and f"bin-ubuntu-cuda-{cuda}-{arch}" in n)
            return [main, rt] if rt else [main]
    if want_gpu == "vulkan":
        main = first(lambda n: n.startswith("llama-") and f"bin-ubuntu-vulkan-{arch}" in n)
        if main:
            return [main]
    main = first(lambda n: n.startswith("llama-") and n.endswith(f"bin-ubuntu-{arch}.tar.gz"))
    return [main] if main else []


def _member_parts(name: str, *, allow_root: bool = False) -> list[str]:
    clean = name.replace("\\", "/")
    if clean.startswith("/") or (len(clean) > 1 and clean[1] == ":"):
        raise LlamaInstallError("archive_path_escape")
    parts = [p for p in clean.split("/") if p not in ("", ".")]
    if ".." in parts or (not parts and not allow_root):
        raise LlamaInstallError("archive_path_escape")
    return parts


def _safe_extract(archive: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS or sum(i.file_size for i in infos) > MAX_EXPANDED_BYTES:
                raise LlamaInstallError("archive_budget_exceeded")
            for info in infos:
                parts = _member_parts(info.filename, allow_root=info.is_dir())
                if parts and not (root / Path(*parts)).resolve().is_relative_to(root):
                    raise LlamaInstallError("archive_path_escape")
            zf.extractall(target)
        return

    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS or sum(m.size for m in members if m.isfile()) > MAX_EXPANDED_BYTES:
            raise LlamaInstallError("archive_budget_exceeded")
        links: set[str] = set()
        files: set[str] = set()
        for member in members:
            parts = _member_parts(member.name, allow_root=member.isdir())
            key = "/".join(parts)
            if any("/".join(parts[:i]) in links for i in range(1, len(parts))):
                raise LlamaInstallError("archive_path_escape")
            if parts and not (root / Path(*parts)).resolve().is_relative_to(root):
                raise LlamaInstallError("archive_path_escape")
            if member.issym():
                _member_parts(member.linkname)
                links.add(key)
            elif member.islnk():
                if "/".join(_member_parts(member.linkname)) not in files:
                    raise LlamaInstallError("archive_path_escape")
            elif member.isfile():
                files.add(key)
            elif not member.isdir():
                raise LlamaInstallError("archive_unsupported_member")
        if hasattr(tarfile, "data_filter"):
            tf.extractall(target, filter="data")
        else:
            tf.extractall(target)


def _download_verified(asset: dict[str, Any], dest: Path, *, opener: Any) -> str:
    digest = str(asset.get("digest") or "")
    if not digest.startswith("sha256:"):
        raise LlamaInstallError(f"asset_without_digest:{asset.get('name')}")
    expected = digest.split(":", 1)[1].lower()
    size = int(asset.get("size") or 0)
    if size <= 0 or size > MAX_ASSET_BYTES:
        raise LlamaInstallError(f"asset_size_out_of_bounds:{asset.get('name')}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    h = hashlib.sha256()
    written = 0
    req = urllib.request.Request(str(asset["browser_download_url"]), headers={"Accept": "application/octet-stream"})
    with opener(req, timeout=90) as resp, tmp.open("wb") as out:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_ASSET_BYTES:
                raise LlamaInstallError("asset_exceeds_size_bound")
            h.update(chunk)
            out.write(chunk)
    actual = h.hexdigest()
    if actual != expected:
        tmp.unlink(missing_ok=True)
        raise LlamaInstallError(f"sha256_mismatch:{asset.get('name')}")
    os.replace(tmp, dest)
    return actual


def _arrange_bin(bin_dir: Path, system: str) -> Path:
    binary_name = "llama-server.exe" if system == "windows" else "llama-server"
    found = next((p.parent for p in bin_dir.rglob(binary_name) if p.is_file()), None)
    if found is None:
        raise LlamaInstallError("llama_server_not_in_archive")
    if found != bin_dir:
        for item in list(found.iterdir()):
            shutil.move(str(item), str(bin_dir / item.name))
    for sub in [p for p in bin_dir.iterdir() if p.is_dir() and not p.is_symlink()]:
        for item in list(sub.rglob("*")):
            if item.is_file() or item.is_symlink():
                dst = bin_dir / item.name
                if not dst.exists():
                    shutil.move(str(item), str(dst))
        shutil.rmtree(sub, ignore_errors=True)
    server = bin_dir / binary_name
    if not server.is_file():
        raise LlamaInstallError("llama_server_not_in_archive")
    if system != "windows":
        server.chmod(server.stat().st_mode | 0o111)
    return server


def install_llama_server(
    *,
    tag: str = "latest",
    variant: str = "auto",
    root: Path = INSTALL_ROOT,
    opener: Any = urllib.request.urlopen,
    plat: dict[str, str] | None = None,
    log: Any = print,
) -> dict[str, Any]:
    plat = plat or detect_platform()
    if tag == "latest":
        req = urllib.request.Request(RELEASES_API + "?per_page=10", headers={"Accept": "application/vnd.github+json"})
        with opener(req, timeout=30) as resp:
            releases = json.loads(resp.read(4_000_000))
        release = next(
            (r for r in releases if len(r.get("assets") or []) > 5 and any(str(a.get("name", "")).startswith("llama-b") for a in r["assets"])),
            None,
        )
        if release is None:
            raise LlamaInstallError("no_release_with_binaries")
    else:
        req = urllib.request.Request(f"{RELEASES_API}/tags/{tag}", headers={"Accept": "application/vnd.github+json"})
        with opener(req, timeout=30) as resp:
            release = json.loads(resp.read(4_000_000))

    assets = {str(a["name"]): a for a in release.get("assets") or []}
    picks = choose_assets(sorted(assets), plat, variant=variant)
    if not picks:
        raise LlamaInstallError(f"no_asset_for_platform:{plat['system']}-{plat['arch']}-{plat['gpu']}")
    real_tag = str(release.get("tag_name") or tag)
    _member_parts(real_tag)
    root.mkdir(parents=True, exist_ok=True)
    dest_dir = root / real_tag
    staging = root / f".staging-{real_tag}-{os.getpid()}"
    shutil.rmtree(staging, ignore_errors=True)
    bin_dir = staging / "bin"
    fetched: dict[str, str] = {}
    try:
        for name in picks:
            log(f"Downloading {name} ({int(assets[name].get('size') or 0) // (1024 * 1024)} MB)...")
            archive = staging / name
            fetched[name] = _download_verified(assets[name], archive, opener=opener)
            _safe_extract(archive, bin_dir)
            archive.unlink(missing_ok=True)
        server = _arrange_bin(bin_dir, plat["system"])
        manifest = {
            "schema": "mfabric.llama_server_install.v3",
            "tag": real_tag,
            "platform": plat,
            "variant": variant,
            "assets_sha256": fetched,
            "llama_server": str(dest_dir / "bin" / server.name),
        }
        (staging / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        prev = dest_dir.with_name(f".previous-{dest_dir.name}-{os.getpid()}")
        if dest_dir.exists():
            os.replace(dest_dir, prev)
        try:
            os.replace(staging, dest_dir)
        except OSError:
            if prev.exists():
                os.replace(prev, dest_dir)
            raise
        shutil.rmtree(prev, ignore_errors=True)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    (root / ACTIVE_FILE).write_text(
        json.dumps({"tag": real_tag, "llama_server": manifest["llama_server"]}),
        encoding="utf-8",
    )
    log(f"Installed llama-server {real_tag} ({plat['gpu']}) -> {manifest['llama_server']}")
    return manifest


def find_llama_server() -> Path | None:
    forced = os.environ.get("MFABRIC_LLAMA_SERVER", "").strip()
    if forced:
        p = Path(forced).expanduser()
        return p if p.is_file() else None
    names = ("llama-server.exe", "llama-server") if os.name == "nt" else ("llama-server",)
    for name in names:
        hit = shutil.which(name)
        if hit:
            return Path(hit)
    for root in (INSTALL_ROOT, Path.home() / ".local" / "share" / "llama.cpp"):
        if not root.is_dir():
            continue
        try:
            active = json.loads((root / ACTIVE_FILE).read_text(encoding="utf-8"))
            chosen = Path(str(active.get("llama_server") or ""))
            if chosen.is_file() and chosen.resolve().is_relative_to(root.resolve()):
                return chosen
        except Exception:
            pass
        candidates = [c for n in names for c in root.rglob(n) if c.is_file() and not any(pt.startswith(".") for pt in c.relative_to(root).parts)]
        if candidates:
            def _ver(p: Path) -> tuple[int, str]:
                for pt in p.parts:
                    if len(pt) > 1 and pt[0] == "b" and pt[1:].isdigit():
                        return int(pt[1:]), str(p)
                return -1, str(p)
            return max(candidates, key=_ver)
    return None
