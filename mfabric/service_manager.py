"""User-level background service installer (Windows Startup, macOS LaunchAgent, Linux systemd)."""

from __future__ import annotations

import os
import platform
import shlex
import sys
from pathlib import Path
from typing import Any


def _service_cmd(role: str) -> list[str]:
    return [sys.executable, "-m", "mfabric.cli", "up" if role == "host" else "serve-helper"]


def install_user_service(*, role: str = "helper") -> dict[str, Any]:
    if role not in {"host", "helper"}:
        raise ValueError("role_must_be_host_or_helper")
    sys_name = platform.system().lower()
    cmd = _service_cmd(role)

    if sys_name == "darwin":
        plist_dir = Path.home() / "Library" / "LaunchAgents"
        plist_dir.mkdir(parents=True, exist_ok=True)
        label = f"ai.sfiniti.mfabric.{role}"
        plist_path = plist_dir / f"{label}.plist"
        args_xml = "\n".join(f"    <string>{a}</string>" for a in cmd)
        content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"""
        plist_path.write_text(content, encoding="utf-8")
        return {"ok": True, "platform": "macos", "path": str(plist_path), "activate_hint": f"launchctl load -w {plist_path}"}

    if sys_name == "linux":
        unit_dir = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        unit_path = unit_dir / f"mfabric-{role}.service"
        exec_line = " ".join(shlex.quote(a) for a in cmd)
        content = f"""[Unit]
Description=MFabric v0.3 ({role})
After=network-online.target

[Service]
Type=simple
ExecStart={exec_line}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""
        unit_path.write_text(content, encoding="utf-8")
        return {
            "ok": True,
            "platform": "linux",
            "path": str(unit_path),
            "activate_hint": f"systemctl --user daemon-reload && systemctl --user enable --now mfabric-{role}.service",
        }

    if sys_name == "windows":
        startup_dir = (
            Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
        startup_dir.mkdir(parents=True, exist_ok=True)
        cmd_path = startup_dir / f"mfabric-{role}.cmd"
        pyw = Path(sys.executable).with_name("pythonw.exe")
        exe = str(pyw if pyw.is_file() else sys.executable)
        sub = "up" if role == "host" else "serve-helper"
        cmd_path.write_text(f'@echo off\r\nstart "" "{exe}" -m mfabric.cli {sub}\r\n', encoding="utf-8")
        return {"ok": True, "platform": "windows", "path": str(cmd_path), "activate_hint": "Runs automatically at user sign-in."}

    raise RuntimeError(f"unsupported_platform:{sys_name}")


def uninstall_user_service(*, role: str = "helper") -> dict[str, Any]:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        target = Path.home() / "Library" / "LaunchAgents" / f"ai.sfiniti.mfabric.{role}.plist"
    elif sys_name == "linux":
        target = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "systemd" / "user" / f"mfabric-{role}.service"
    elif sys_name == "windows":
        target = (
            Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
            / f"mfabric-{role}.cmd"
        )
    else:
        raise RuntimeError(f"unsupported_platform:{sys_name}")
    existed = target.is_file()
    target.unlink(missing_ok=True)
    return {"ok": True, "removed": existed, "path": str(target)}
