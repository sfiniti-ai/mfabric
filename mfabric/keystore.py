"""Symlink-safe private state and secret storage for MFabric v0.3."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import stat
from pathlib import Path


class KeyStoreError(RuntimeError):
    pass


class SecretNotFound(KeyStoreError):
    pass


def mfabric_home(explicit: str | Path | None = None) -> Path:
    """Resolve the active MFabric v0.3 state directory (`MFABRIC_HOME` or `~/.mfabric/v3`)."""
    if explicit is not None and str(explicit).strip():
        raw = Path(explicit).expanduser()
    elif os.environ.get("MFABRIC_HOME", "").strip():
        raw = Path(os.environ["MFABRIC_HOME"].strip()).expanduser()
    elif platform.system().lower() == "windows":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        raw = base / "mfabric" / "v3"
    else:
        raw = Path.home() / ".mfabric" / "v3"
    if raw.exists() and raw.is_symlink():
        raise KeyStoreError("mfabric_home_must_not_be_symlink")
    resolved = raw.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    try:
        resolved.chmod(0o700)
    except OSError:
        pass
    return resolved


def _safe_file_name(name: str) -> str:
    value = str(name or "")
    if not value or len(value) > 256 or any(ord(ch) < 32 for ch in value):
        raise KeyStoreError("invalid_secret_name")
    slug = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value).strip(". ") or "secret"
    if slug.upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        slug = "_" + slug
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{slug[:120]}.{digest}.json"


class PrivateSecretStore:
    """Atomic 0600 regular-file secret store scoped to an MFabric home directory."""

    def __init__(self, home: str | Path | None = None) -> None:
        self.home = mfabric_home(home)
        self.root = self.home / "secrets"
        if self.root.exists() and self.root.is_symlink():
            raise KeyStoreError("secret_root_must_not_be_symlink")
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass

    def _path(self, name: str) -> Path:
        return self.root / _safe_file_name(name)

    def set_secret(self, name: str, value: str) -> None:
        path = self._path(name)
        if path.exists() and path.is_symlink():
            raise KeyStoreError("secret_path_must_not_be_symlink")
        payload = (json.dumps({"name": name, "value": str(value)}, separators=(",", ":")) + "\n").encode("utf-8")
        tmp = self.root / f".{path.name}.{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            try:
                path.chmod(0o600)
            except OSError:
                pass
        finally:
            tmp.unlink(missing_ok=True)

    def get_secret(self, name: str) -> str:
        path = self._path(name)
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise SecretNotFound(name) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise KeyStoreError("secret_path_not_regular_file")
        if os.name != "nt" and (info.st_mode & 0o077):
            raise KeyStoreError("secret_permissions_too_open")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise KeyStoreError("secret_unreadable") from exc
        if not isinstance(data, dict) or data.get("name") != name or not isinstance(data.get("value"), str):
            raise KeyStoreError("secret_corrupted")
        return data["value"]

    def delete_secret(self, name: str) -> None:
        path = self._path(name)
        if path.exists() and path.is_symlink():
            raise KeyStoreError("secret_path_must_not_be_symlink")
        path.unlink(missing_ok=True)


def write_private_file(path: Path, content: bytes | str) -> Path:
    """Write a private 0600 file atomically (for temporary SSLContext cert/key files)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    tmp = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        tmp.unlink(missing_ok=True)
    return path
