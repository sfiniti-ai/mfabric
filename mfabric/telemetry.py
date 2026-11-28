"""Cross-OS presence, battery/AC, memory, and GPU/VRAM telemetry probes."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import psutil

_GPU_CACHE_LOCK = threading.Lock()
_GPU_CACHE: tuple[float, dict[str, Any]] = (0.0, {})
_GPU_CACHE_TTL_S = 3.0
_TELEM_CACHE_LOCK = threading.Lock()
_TELEM_CACHE: tuple[float, dict[str, Any]] = (0.0, {})
_TELEM_CACHE_TTL_S = 1.5


def _windows_idle_seconds() -> float | None:
    try:
        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        info = LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            return None
        tick = ctypes.windll.kernel32.GetTickCount64()
        return max(0.0, (int(tick) - int(info.dwTime)) / 1000.0)
    except Exception:
        return None


def _windows_power() -> tuple[bool | None, int | None, bool]:
    try:
        class SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [
                ("ACLineStatus", ctypes.c_ubyte),
                ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte),
                ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", ctypes.c_uint),
                ("BatteryFullLifeTime", ctypes.c_uint),
            ]

        st = SYSTEM_POWER_STATUS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st)):
            return None, None, False
        # BatteryFlag 128 = No system battery (desktop)
        has_battery = (int(st.BatteryFlag) & 128) == 0 and int(st.BatteryFlag) != 255
        charging = int(st.ACLineStatus) == 1 if int(st.ACLineStatus) in {0, 1} else None
        pct = None if int(st.BatteryLifePercent) == 255 else int(st.BatteryLifePercent)
        return charging, pct, has_battery
    except Exception:
        return None, None, False


def _mac_idle_seconds() -> float | None:
    try:
        proc = subprocess.run(
            ["ioreg", "-r", "-c", "IOHIDSystem", "-d", "4"],
            text=True,
            capture_output=True,
            timeout=0.6,
        )
        if proc.returncode != 0:
            return None
        m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', proc.stdout)
        return int(m.group(1)) / 1_000_000_000.0 if m else None
    except Exception:
        return None


def _mac_power() -> tuple[bool | None, int | None, bool]:
    try:
        proc = subprocess.run(["pmset", "-g", "batt"], text=True, capture_output=True, timeout=0.6)
        if proc.returncode != 0:
            return None, None, False
        has_batt = "InternalBattery" in proc.stdout
        charging = "AC Power" in proc.stdout
        m = re.search(r"(\d+)%", proc.stdout)
        return charging, (int(m.group(1)) if m else None), has_batt
    except Exception:
        return None, None, False


def _linux_idle_seconds() -> float | None:
    if not shutil.which("xprintidle"):
        return None
    try:
        proc = subprocess.run(["xprintidle"], text=True, capture_output=True, timeout=0.8)
        return int(proc.stdout.strip()) / 1000.0 if proc.returncode == 0 else None
    except Exception:
        return None


def _linux_power() -> tuple[bool | None, int | None, bool]:
    root = Path("/sys/class/power_supply")
    if not root.is_dir():
        return True, None, False
    try:
        bats = [p for p in root.iterdir() if (p / "capacity").exists()]
        if not bats:
            return True, None, False
        b = bats[0]
        pct = int((b / "capacity").read_text(encoding="utf-8").strip())
        status = (b / "status").read_text(encoding="utf-8").strip().lower()
        charging = status in {"charging", "full", "not charging"}
        return charging, pct, True
    except Exception:
        return None, None, False


def idle_seconds() -> float | None:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return _windows_idle_seconds()
    if sys_name == "darwin":
        return _mac_idle_seconds()
    if sys_name == "linux":
        return _linux_idle_seconds()
    return None


def power_state() -> tuple[bool | None, int | None, bool]:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return _windows_power()
    if sys_name == "darwin":
        return _mac_power()
    if sys_name == "linux":
        return _linux_power()
    return None, None, False


def gpu_telemetry(*, force_refresh: bool = False) -> dict[str, Any]:
    global _GPU_CACHE
    now = time.monotonic()
    with _GPU_CACHE_LOCK:
        if not force_refresh and _GPU_CACHE[1] and (now - _GPU_CACHE[0]) < _GPU_CACHE_TTL_S:
            return dict(_GPU_CACHE[1])

    sys_name = platform.system().lower()
    arch = platform.machine().lower()
    result: dict[str, Any] = {
        "gpu_name": "",
        "gpu_backend": "cpu",
        "vram_total_mb": 0,
        "vram_free_mb": 0,
        "gpu_util_percent": None,
    }

    if sys_name in {"windows", "linux"} and shutil.which("nvidia-smi"):
        try:
            proc = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=name,memory.total,memory.free,utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                text=True,
                capture_output=True,
                timeout=3.0,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                best_line = ""
                best_mem = -1
                for line in proc.stdout.strip().splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 4:
                        try:
                            mem_tot = int(float(parts[1]))
                        except ValueError:
                            mem_tot = 0
                        if mem_tot > best_mem:
                            best_mem = mem_tot
                            best_line = line
                if best_line:
                    parts = [p.strip() for p in best_line.split(",")]
                    result = {
                        "gpu_name": parts[0][:96],
                        "gpu_backend": "cuda",
                        "vram_total_mb": int(float(parts[1])),
                        "vram_free_mb": int(float(parts[2])),
                        "gpu_util_percent": int(float(parts[3])) if parts[3].replace(".", "").isdigit() else None,
                    }
        except Exception:
            pass
    elif sys_name == "darwin" and arch in {"arm64", "aarch64"}:
        vm = psutil.virtual_memory()
        # Apple Silicon unified memory typically allows ~75% wired GPU allocation by default.
        result = {
            "gpu_name": "Apple Silicon Metal",
            "gpu_backend": "metal",
            "vram_total_mb": int((vm.total * 0.75) / (1024 * 1024)),
            "vram_free_mb": int((vm.available * 0.75) / (1024 * 1024)),
            "gpu_util_percent": None,
        }

    with _GPU_CACHE_LOCK:
        _GPU_CACHE = (now, dict(result))
    return result


def collect_node_telemetry(
    *,
    foreground_idle_threshold_s: float = 30.0,
    override_file: str | Path | None = None,
) -> dict[str, Any]:
    global _TELEM_CACHE
    now_mono = time.monotonic()
    if not override_file:
        with _TELEM_CACHE_LOCK:
            if _TELEM_CACHE[1] and (now_mono - _TELEM_CACHE[0]) < _TELEM_CACHE_TTL_S:
                return dict(_TELEM_CACHE[1])

    idle = idle_seconds()
    charging, battery_pct, is_laptop = power_state()
    vm = psutil.virtual_memory()
    gpu = gpu_telemetry()

    state = "idle"
    if idle is not None and idle <= foreground_idle_threshold_s:
        state = "foreground"

    data: dict[str, Any] = {
        "os": platform.system().lower() or "unknown",
        "arch": platform.machine().lower() or "unknown",
        "device_class": "laptop" if is_laptop else "desktop",
        "state": state,
        "idle_seconds": round(idle, 1) if idle is not None else None,
        "charging": charging,
        "on_battery": bool(is_laptop and charging is False),
        "battery_percent": battery_pct,
        "ram_total_gb": round(vm.total / (1024**3), 2),
        "ram_avail_gb": round(vm.available / (1024**3), 2),
        "allow_compute": True,
        **gpu,
        "timestamp_s": time.time(),
    }

    if not override_file:
        with _TELEM_CACHE_LOCK:
            _TELEM_CACHE = (now_mono, dict(data))
        return data

    if override_file:
        p = Path(override_file)
        if p.is_file():
            try:
                ov = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(ov, dict):
                    for key in (
                        "device_class",
                        "state",
                        "idle_seconds",
                        "charging",
                        "on_battery",
                        "battery_percent",
                        "allow_compute",
                        "gpu_name",
                        "gpu_backend",
                        "vram_total_mb",
                        "vram_free_mb",
                        "gpu_util_percent",
                    ):
                        if key in ov:
                            data[key] = ov[key]
                    if "charging" in ov and "on_battery" not in ov:
                        data["on_battery"] = bool(data["device_class"] == "laptop" and ov["charging"] is False)
            except Exception:
                pass
    return data
