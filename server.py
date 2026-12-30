#!/usr/bin/env python3
"""Lightweight, zero-dependency server monitoring & control API.

Designed to pair with the distributable ServerPulse Android app.
Every /api/* endpoint requires Authorization: Bearer <token>.
No arbitrary shell execution; all actions are strictly allowlisted.
"""

from __future__ import annotations

import glob
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("CONTROL_API_CONFIG", APP_DIR / "config.json"))


def load_or_create_config() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    else:
        cfg = {
            "bind": "0.0.0.0",
            "port": 8787,
            "server_name": socket.gethostname(),
            "token": secrets.token_hex(24),
            "drives": [],
            "filesystems": ["/"],
            "backup": {"enabled": False},
            "remote_nas": {"enabled": False},
        }
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        os.chmod(CONFIG_PATH, 0o600)
    return cfg


CFG = load_or_create_config()
TOKEN = str(CFG["token"])
LOCK = threading.Lock()
CACHE: dict[str, tuple[float, Any]] = {}
CPU_PREV: tuple[int, int] | None = None
REMOTE_DF_CACHE: dict[str, Any] = {}
HISTORY_MAX_SAMPLES = int(CFG.get("history_max_samples", 60))
HISTORY_INTERVAL_SEC = max(1.0, float(CFG.get("history_interval_sec", 10.0)))
HISTORY: deque[dict[str, Any]] = deque(maxlen=max(10, min(HISTORY_MAX_SAMPLES, 360)))
LAST_HISTORY_SAMPLE = 0.0


def run_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def read_text(path: str | Path) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def get_cpu_percent() -> float:
    global CPU_PREV
    line = read_text("/proc/stat")
    if not line:
        return 0.0
    parts = line.splitlines()[0].split()[1:]
    vals = [int(x) for x in parts[:8]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    if CPU_PREV is None:
        CPU_PREV = (total, idle)
        time.sleep(0.15)
        line2 = read_text("/proc/stat")
        if not line2:
            return 0.0
        parts2 = line2.splitlines()[0].split()[1:]
        vals2 = [int(x) for x in parts2[:8]]
        idle2 = vals2[3] + (vals2[4] if len(vals2) > 4 else 0)
        total2 = sum(vals2)
        dt = total2 - total
        di = idle2 - idle
        CPU_PREV = (total2, idle2)
    else:
        dt = total - CPU_PREV[0]
        di = idle - CPU_PREV[1]
        if dt > 0:
            CPU_PREV = (total, idle)
    if dt <= 0:
        return 0.0
    return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)


def get_memory() -> dict[str, Any]:
    info: dict[str, int] = {}
    raw = read_text("/proc/meminfo") or ""
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        toks = v.strip().split()
        if toks and toks[0].isdigit():
            info[k] = int(toks[0]) * 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", 0)
    used = max(0, total - avail)
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    return {
        "total_bytes": total,
        "used_bytes": used,
        "available_bytes": avail,
        "used_percent": round(100.0 * used / total, 1) if total else 0.0,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": max(0, swap_total - swap_free),
    }


def get_uptime_and_load() -> tuple[int, list[float]]:
    up_raw = read_text("/proc/uptime") or "0 0"
    uptime_s = int(float(up_raw.split()[0]))
    load_raw = read_text("/proc/loadavg") or "0 0 0"
    loads = [float(x) for x in load_raw.split()[:3]]
    return uptime_s, loads


def get_thermals() -> list[dict[str, Any]]:
    temps: list[dict[str, Any]] = []
    for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        name = read_text(f"{hw}/name") or Path(hw).name
        if name == "acpitz":
            continue
        readings = []
        for tf in sorted(glob.glob(f"{hw}/temp*_input")):
            raw = read_text(tf)
            if raw and raw.lstrip("-").isdigit():
                c = int(raw) / 1000.0
                if -10.0 < c < 130.0:
                    readings.append(c)
        if not readings:
            continue
        label = name
        if name == "coretemp":
            label = "CPU"
        elif name == "k10temp":
            label = "CPU"
        elif name == "nvme":
            label = "NVMe"
        elif "wmi" in name:
            label = "Board"
        temps.append(
            {
                "name": label,
                "source": name,
                "temp_c": round(max(readings), 1),
            }
        )
    return temps


def get_gpu() -> dict[str, Any] | None:
    if not shutil.which("nvidia-smi"):
        return None
    rc, out, _ = run_cmd(
        [
            "nvidia-smi",
            "--query-gpu=name,temperature.gpu,fan.speed,utilization.gpu,power.draw,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ],
        timeout=4,
    )
    if rc != 0 or not out.strip():
        return None
    parts = [p.strip() for p in out.strip().splitlines()[0].split(",")]
    if len(parts) < 7:
        return None

    def num(s: str) -> float | None:
        try:
            return float(s)
        except ValueError:
            return None

    return {
        "name": parts[0],
        "temp_c": num(parts[1]),
        "fan_percent": num(parts[2]),
        "util_percent": num(parts[3]),
        "power_watts": num(parts[4]),
        "mem_used_mib": num(parts[5]),
        "mem_total_mib": num(parts[6]),
    }


def get_filesystems() -> list[dict[str, Any]]:
    result = []
    for path in CFG.get("filesystems", ["/"]):
        if not os.path.exists(path):
            continue
        try:
            du = shutil.disk_usage(path)
        except OSError:
            continue
        result.append(
            {
                "path": path,
                "total_bytes": du.total,
                "used_bytes": du.used,
                "free_bytes": du.free,
                "used_percent": round(100.0 * du.used / du.total, 1) if du.total else 0.0,
            }
        )
    return result


def get_drive_state(device: str) -> str:
    """Standby-safe power state check (hdparm -C never wakes sleeping SATA drives)."""
    if not os.path.exists(device):
        return "missing"
    rc, out, _ = run_cmd(["hdparm", "-C", device], timeout=4)
    if rc != 0:
        return "unknown"
    low = out.lower()
    if "standby" in low:
        return "standby"
    if "sleeping" in low:
        return "sleep"
    if "active/idle" in low or "active" in low:
        return "active"
    return "unknown"


def get_drives() -> list[dict[str, Any]]:
    drives = []
    for d in CFG.get("drives", []):
        dev = d.get("device", "")
        drives.append(
            {
                "label": d.get("label") or os.path.basename(dev),
                "device": dev,
                "model": d.get("model", ""),
                "state": get_drive_state(dev),
            }
        )
    return drives


def record_history_sample(status: dict[str, Any]) -> None:
    global LAST_HISTORY_SAMPLE
    now = time.monotonic()
    with LOCK:
        if now - LAST_HISTORY_SAMPLE < HISTORY_INTERVAL_SEC:
            return
        LAST_HISTORY_SAMPLE = now
        max_temp: float | None = None
        for t in status.get("thermals", []):
            tv = t.get("temp_c")
            if isinstance(tv, (int, float)):
                if max_temp is None or tv > max_temp:
                    max_temp = float(tv)
        HISTORY.append(
            {
                "ts": status.get("timestamp", int(time.time())),
                "cpu_percent": float(status.get("cpu_percent", 0.0)),
                "ram_percent": float(status.get("memory", {}).get("used_percent", 0.0)),
                "max_temp_c": round(max_temp, 1) if max_temp is not None else None,
            }
        )


def build_status() -> dict[str, Any]:
    uptime_s, loads = get_uptime_and_load()
    gpu = get_gpu()
    status = {
        "server_name": CFG.get("server_name", socket.gethostname()),
        "hostname": socket.gethostname(),
        "timestamp": int(time.time()),
        "uptime_seconds": uptime_s,
        "load_avg": loads,
        "cpu_percent": get_cpu_percent(),
        "memory": get_memory(),
        "thermals": get_thermals(),
        "gpu": gpu,
        "filesystems": get_filesystems(),
        "drives": get_drives(),
        "capabilities": {
            "gpu": gpu is not None,
            "standby": bool(CFG.get("drives")),
            "backup": bool(CFG.get("backup", {}).get("enabled")),
            "remote_nas": bool(get_remote_targets()),
            "docker": is_docker_available(),
            "links": bool(get_quick_links()),
            "power": bool(CFG.get("allow_power_actions", False)),
            "system_logs": bool(get_allowed_log_units()),
            "log_units": get_allowed_log_units(),
            "apps": is_apps_enabled(),
            "app_uninstall": is_app_uninstall_allowed(),
        },
    }
    record_history_sample(status)
    return status


APP_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.@+:-]{0,127}$")
CRITICAL_SERVICE_EXACT = {
    "nas-control-api",
    "serverpulse-api",
    "ssh",
    "sshd",
    "dbus",
    "dbus-broker",
    "networking",
    "networkmanager",
    "tailscaled",
    "cron",
    "crond",
    "rsyslog",
    "syslog",
    "polkit",
    "udev",
    "init",
    "snapd",
    "apparmor",
    "ufw",
    "firewalld",
    "fail2ban",
    "irqbalance",
    "thermald",
    "acpid",
    "multipathd",
    "unattended-upgrades",
}
CRITICAL_SERVICE_PREFIXES = (
    "systemd-",
    "user@",
    "getty@",
    "serial-getty@",
    "container-getty@",
    "dbus-",
    "wpa_supplicant",
    "modprobe@",
)
NOISE_SERVICE_PREFIXES = (
    "systemd-",
    "user@",
    "getty@",
    "serial-getty@",
    "container-getty@",
    "modprobe@",
    "plymouth-",
    "console-",
    "keyboard-",
    "setvtrgb",
    "kdump",
    "apport",
    "e2scrub",
    "fstrim",
    "logrotate",
    "man-db",
    "motd-",
    "dpkg-",
    "apt-daily",
    "sysstat",
    "ua-timer",
)
CRITICAL_PACKAGES = {
    "apt",
    "apt-utils",
    "dpkg",
    "systemd",
    "systemd-sysv",
    "libc6",
    "bash",
    "dash",
    "coreutils",
    "util-linux",
    "sudo",
    "openssh-server",
    "openssh-client",
    "python3",
    "python3-minimal",
    "snapd",
    "tailscale",
    "network-manager",
    "udev",
    "base-files",
    "base-passwd",
    "login",
    "init",
    "passwd",
    "findutils",
    "grep",
    "sed",
    "tar",
    "gzip",
    "openssl",
    "ca-certificates",
    "ubuntu-minimal",
    "ubuntu-standard",
}


def get_apps_cfg() -> dict[str, Any]:
    raw = CFG.get("apps")
    return raw if isinstance(raw, dict) else {}


def is_apps_enabled() -> bool:
    return bool(get_apps_cfg().get("enabled", True))


def is_app_start_stop_allowed() -> bool:
    return bool(get_apps_cfg().get("allow_start_stop", True))


def is_app_uninstall_allowed() -> bool:
    if bool(CFG.get("allow_app_uninstall", False)):
        return True
    return bool(get_apps_cfg().get("allow_uninstall", False))


def get_custom_app_denylist() -> set[str]:
    raw = get_apps_cfg().get("denylist", [])
    if not isinstance(raw, list):
        return set()
    return {str(x).strip().lower().removesuffix(".service") for x in raw if str(x).strip()}


def get_package_uninstall_allowlist() -> set[str] | None:
    raw = get_apps_cfg().get("package_allowlist")
    if isinstance(raw, list) and raw:
        return {str(x).strip() for x in raw if str(x).strip()}
    return None


def is_critical_service(unit_name: str) -> bool:
    base = unit_name.strip().lower().removesuffix(".service")
    if base in CRITICAL_SERVICE_EXACT or base in get_custom_app_denylist():
        return True
    return any(base.startswith(p) for p in CRITICAL_SERVICE_PREFIXES)


def is_critical_package(pkg_name: str) -> bool:
    base = pkg_name.strip().lower()
    return base in CRITICAL_PACKAGES or base in get_custom_app_denylist()


SYSTEM_SERVICE_NOISE_EXACT = {
    "accounts-daemon",
    "anacron",
    "avahi-daemon",
    "bluetooth",
    "chrony",
    "colord",
    "dmesg",
    "emergency",
    "fwupd",
    "fwupd-refresh",
    "gdm",
    "gdm3",
    "gpu-manager",
    "kerneloops",
    "kmod",
    "ldconfig",
    "lightdm",
    "lm-sensors",
    "modemmanager",
    "networkd-dispatcher",
    "packagekit",
    "power-profiles-daemon",
    "pulseaudio",
    "rescue",
    "rpcbind",
    "rtkit-daemon",
    "saned",
    "sddm",
    "smartmontools",
    "spice-vdagent",
    "switcheroo-control",
    "udisks2",
    "upower",
    "uuidd",
    "whoopsie",
}
SYSTEM_SERVICE_NOISE_PREFIXES = (
    "alsa-",
    "apt-",
    "cloud-",
    "cockpit-issue",
    "cockpit-session-",
    "cockpit-wsinstance-",
    "console-",
    "cups",
    "dpkg-",
    "dracut-",
    "e2scrub",
    "fstrim",
    "fwupd-",
    "getty",
    "grub",
    "initrd-",
    "kdump",
    "keyboard-",
    "kmod-",
    "logrotate",
    "lvm",
    "man-db",
    "mdmonitor",
    "mkinitcpio-",
    "motd-",
    "netplan",
    "networkmanager-",
    "nvidia-",
    "oem-config",
    "plymouth-",
    "rc-local",
    "rpc-",
    "secureboot-",
    "setvtrgb",
    "snap.",
    "snapd.",
    "sshd-",
    "ssl-cert",
    "sssd",
    "sysinit",
    "sysstat",
    "systemd-",
    "tpm-",
    "ua-",
    "ubuntu-advantage",
    "unattended-upgrades",
    "update-notifier",
    "user-runtime-dir",
    "user@",
    "zfs-",
    "zpool",
    "apport",
    "modprobe@",
)
SYSTEM_SNAP_EXACT = {
    "core",
    "core18",
    "core20",
    "core22",
    "core24",
    "bare",
    "snapd",
    "snapd-desktop-integration",
    "desktop-security-center",
    "firmware-updater",
    "prompting-client",
    "snap-store",
    "hwctl",
    "cups",
}
SYSTEM_SNAP_PREFIXES = ("gnome-", "gtk-", "mesa-", "kf5-", "kf6-", "qt", "ffmpeg-", "chromium-ffmpeg")
SYSTEM_APT_EXACT = {
    "ca-certificates",
    "diffutils",
    "hostname",
    "init",
    "cron",
    "curl",
    "wget",
    "jq",
    "mbuffer",
    "qrencode",
    "sqlite3",
    "flatpak",
    "smartmontools",
    "containerd.io",
    "docker-ce-cli",
    "docker-buildx-plugin",
    "docker-compose-plugin",
    "cockpit-packagekit",
    "cockpit-storaged",
    "zfsutils-linux",
    "m17n-db",
    "sg3-utils",
}
SYSTEM_APT_PREFIXES = (
    "lib",
    "linux-",
    "fonts-",
    "python3-",
    "ubuntu-",
    "debian-",
    "grub",
    "shim",
    "efibootmgr",
    "initramfs",
    "locales",
    "tzdata",
    "language-pack-",
    "hyphen-",
    "mythes-",
    "ibus-",
    "m17n-",
    "ncurses-",
    "nvidia-",
    "alsa-",
    "pulseaudio",
    "pipewire",
    "xserver-",
    "mesa-",
    "base-",
)
SYSTEM_APT_SUFFIXES = (
    "-locale-en",
    "-keyring",
    "-common",
    "-data",
    "-dev",
    "-doc",
    "-dbg",
    "-plugin",
    "-cli",
    "-utils",
    "-tools",
    "-base",
    "-minimal",
    "-standard",
)
SYSTEM_APT_SECTIONS = {
    "admin",
    "base",
    "libs",
    "oldlibs",
    "libdevel",
    "kernel",
    "localization",
    "fonts",
    "metapackages",
    "doc",
    "introspection",
    "gnu-r",
    "debug",
    "tasks",
}


def _list_systemd_services() -> list[dict[str, Any]]:
    if not shutil.which("systemctl"):
        return []
    allow_ss = is_app_start_stop_allowed()
    allow_uninst = is_app_uninstall_allowed()
    pkg_allow = get_package_uninstall_allowlist()
    show_system = bool(get_apps_cfg().get("show_system", False))

    apps: dict[str, dict[str, Any]] = {}
    rc, out, _ = run_cmd(
        ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend"],
        timeout=8,
    )
    if rc == 0:
        for line in out.splitlines():
            clean = line.lstrip("● ").strip()
            if not clean:
                continue
            parts = clean.split(None, 4)
            if len(parts) < 4:
                continue
            unit, load_state, active, sub = parts[0], parts[1], parts[2], parts[3]
            desc = parts[4].strip() if len(parts) >= 5 else ""
            if not unit.endswith(".service"):
                continue
            # Skip ghost/uninstalled systemd references (LOAD=not-found / masked).
            if load_state.lower() != "loaded":
                continue
            base = unit.removesuffix(".service")
            low = base.lower()
            critical = is_critical_service(unit)
            if not show_system:
                if critical:
                    continue
                if low in SYSTEM_SERVICE_NOISE_EXACT:
                    continue
                if any(low.startswith(p) for p in SYSTEM_SERVICE_NOISE_PREFIXES):
                    continue
                if low.startswith("systemd-"):
                    continue
            if "@" in base and active in {"inactive", "dead"}:
                continue
            can_uninst = allow_uninst and not critical and (pkg_allow is None or unit in pkg_allow or base in pkg_allow)
            apps[unit] = {
                "id": f"service:{unit}",
                "name": unit,
                "display_name": base,
                "type": "service",
                "state": active.lower(),
                "sub_state": sub.lower(),
                "description": desc,
                "can_start_stop": allow_ss and not critical,
                "can_uninstall": can_uninst,
                "is_system": critical,
            }
    return list(apps.values())


def _is_system_apt_package(pkg: str, priority: str, section: str) -> bool:
    low = pkg.lower()
    if is_critical_package(pkg):
        return True
    if low in SYSTEM_APT_EXACT:
        return True
    if any(low.startswith(p) for p in SYSTEM_APT_PREFIXES):
        return True
    if any(low.endswith(s) for s in SYSTEM_APT_SUFFIXES) or "-locale-" in low:
        return True
    if priority.lower() in {"required", "important", "standard"}:
        return True
    sec_base = section.lower().split("/")[-1]
    if sec_base in SYSTEM_APT_SECTIONS:
        return True
    return False


def _list_apt_packages() -> list[dict[str, Any]]:
    if not get_apps_cfg().get("show_packages", True):
        return []
    if not shutil.which("apt-mark") or not shutil.which("dpkg-query"):
        return []
    rc, out, _ = run_cmd(["apt-mark", "showmanual"], timeout=8)
    if rc != 0 or not out.strip():
        return []
    manual = sorted({line.strip() for line in out.splitlines() if line.strip()})
    if not manual:
        return []
    manual = manual[:250]
    rc_q, out_q, _ = run_cmd(
        [
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Status}\t${Version}\t${Priority}\t${Section}\t${binary:Summary}\n",
            *manual,
        ],
        timeout=10,
    )
    if rc_q != 0:
        return []
    allow_uninst = is_app_uninstall_allowed()
    pkg_allow = get_package_uninstall_allowlist()
    show_system = bool(get_apps_cfg().get("show_system", False))
    items: list[dict[str, Any]] = []
    for line in out_q.splitlines():
        parts = line.split("\t", 5)
        if len(parts) < 5:
            continue
        pkg, status, version, priority, section = (
            parts[0].strip(),
            parts[1].strip(),
            parts[2].strip(),
            parts[3].strip(),
            parts[4].strip(),
        )
        summary = parts[5].strip() if len(parts) >= 6 else ""
        if "install ok installed" not in status:
            continue
        is_sys = _is_system_apt_package(pkg, priority, section)
        if is_sys and not show_system:
            continue
        critical = is_critical_package(pkg)
        can_uninst = allow_uninst and not critical and (pkg_allow is None or pkg in pkg_allow)
        items.append(
            {
                "id": f"apt:{pkg}",
                "name": pkg,
                "display_name": pkg,
                "type": "apt",
                "state": "installed",
                "sub_state": version,
                "description": summary,
                "can_start_stop": False,
                "can_uninstall": can_uninst,
                "is_system": critical or is_sys,
            }
        )
    return items


def _list_snap_packages() -> list[dict[str, Any]]:
    if not get_apps_cfg().get("show_packages", True):
        return []
    if not shutil.which("snap"):
        return []
    rc, out, _ = run_cmd(["snap", "list"], timeout=8)
    if rc != 0:
        return []
    allow_uninst = is_app_uninstall_allowed()
    allow_ss = is_app_start_stop_allowed()
    pkg_allow = get_package_uninstall_allowlist()
    show_system = bool(get_apps_cfg().get("show_system", False))
    items: list[dict[str, Any]] = []
    for idx, line in enumerate(out.splitlines()):
        if idx == 0:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, version = parts[0].strip(), parts[1].strip()
        low = name.lower()
        is_sys_snap = low in SYSTEM_SNAP_EXACT or any(low.startswith(p) for p in SYSTEM_SNAP_PREFIXES)
        if is_sys_snap and not show_system:
            continue
        critical = is_critical_package(name)
        if critical and not show_system:
            continue
        can_uninst = allow_uninst and not critical and (pkg_allow is None or name in pkg_allow)
        items.append(
            {
                "id": f"snap:{name}",
                "name": name,
                "display_name": name,
                "type": "snap",
                "state": "installed",
                "sub_state": version,
                "description": "Snap package",
                "can_start_stop": allow_ss and not critical,
                "can_uninstall": can_uninst,
                "is_system": critical or is_sys_snap,
            }
        )
    return items


def build_apps_payload() -> dict[str, Any]:
    if not is_apps_enabled():
        return {
            "enabled": False,
            "allow_start_stop": False,
            "allow_uninstall": False,
            "apps": [],
        }
    apps = _list_systemd_services() + _list_snap_packages() + _list_apt_packages()
    if not bool(get_apps_cfg().get("show_system", False)):
        apps = [a for a in apps if not a.get("is_system", False)]

    # Sort: active services first, then snaps, then apt apps alphabetically.
    def sort_key(a: dict[str, Any]) -> tuple[int, int, str]:
        type_order = {"service": 0, "snap": 1, "apt": 2}.get(a["type"], 3)
        active_order = 0 if a["state"] == "active" else (1 if a["state"] == "failed" else 2)
        return (active_order, type_order, a["display_name"].lower())

    apps.sort(key=sort_key)
    return {
        "enabled": True,
        "allow_start_stop": is_app_start_stop_allowed(),
        "allow_uninstall": is_app_uninstall_allowed(),
        "apps": apps,
    }


def get_allowed_log_units() -> list[str]:
    raw = CFG.get("log_units")
    if isinstance(raw, list):
        return [str(u).strip() for u in raw if str(u).strip()]
    units = ["nas-control-api", "hd-idle"]
    b_svc = str(CFG.get("backup", {}).get("service", "")).strip()
    if b_svc:
        units.append(b_svc.removesuffix(".service"))
    return units


def get_remote_targets() -> list[dict[str, Any]]:
    targets = CFG.get("remote_targets")
    if isinstance(targets, list) and targets:
        return [t for t in targets if isinstance(t, dict) and t.get("enabled", True)]
    legacy = CFG.get("remote_nas", {})
    if isinstance(legacy, dict) and legacy.get("enabled"):
        return [legacy]
    return []


def is_docker_available() -> bool:
    d_cfg = CFG.get("docker", {})
    if not d_cfg.get("enabled", False):
        return False
    if not shutil.which("docker"):
        return False
    sock = d_cfg.get("socket", "/var/run/docker.sock")
    if sock and os.path.exists(sock):
        return True
    rc, _, _ = run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=4)
    return rc == 0


def get_quick_links() -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in CFG.get("services", []):
        if not isinstance(item, dict):
            continue
        url = str(item.get("url", "")).strip()
        name = str(item.get("name", "")).strip()
        if not name or not (url.startswith("http://") or url.startswith("https://")):
            continue
        out.append(
            {
                "name": name,
                "url": url,
                "category": str(item.get("category", "General")).strip() or "General",
            }
        )
    return out


def list_docker_containers() -> list[dict[str, Any]]:
    if not is_docker_available():
        return []
    rc, out, _ = run_cmd(
        ["docker", "ps", "-a", "--format", "{{json .}}"],
        timeout=8,
    )
    if rc != 0:
        return []

    stats_by_name: dict[str, tuple[float, str]] = {}
    rc_s, out_s, _ = run_cmd(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"],
        timeout=10,
    )
    if rc_s == 0:
        for line in out_s.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                cname = parts[0].strip()
                cpu_raw = parts[1].strip().rstrip("%")
                try:
                    cpu_val = float(cpu_raw)
                except ValueError:
                    cpu_val = 0.0
                stats_by_name[cname] = (cpu_val, parts[2].strip())

    containers: list[dict[str, Any]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = str(row.get("Names", "")).strip()
        if not name:
            continue
        status_str = str(row.get("Status", "")).strip()
        health = ""
        low = status_str.lower()
        if "(healthy)" in low:
            health = "healthy"
        elif "(unhealthy)" in low:
            health = "unhealthy"
        elif "(health: starting)" in low:
            health = "starting"
        cpu_pct, mem_usage = stats_by_name.get(name, (0.0, ""))
        containers.append(
            {
                "name": name,
                "image": str(row.get("Image", "")).strip(),
                "state": str(row.get("State", "unknown")).strip().lower(),
                "health": health,
                "status": status_str,
                "cpu_pct": cpu_pct,
                "mem_usage": mem_usage,
                "ports": str(row.get("Ports", "")).strip(),
            }
        )
    return containers


def get_valid_docker_names() -> set[str]:
    if not is_docker_available():
        return set()
    rc, out, _ = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=6)
    if rc != 0:
        return set()
    allowed_cfg = CFG.get("docker", {}).get("allowlist")
    existing = {line.strip() for line in out.splitlines() if line.strip()}
    if isinstance(allowed_cfg, list) and allowed_cfg:
        return existing & {str(x).strip() for x in allowed_cfg}
    return existing


def cached(key: str, ttl: float, fn) -> Any:
    now = time.monotonic()
    with LOCK:
        entry = CACHE.get(key)
        if entry and now - entry[0] < ttl:
            return entry[1]
    val = fn()
    with LOCK:
        CACHE[key] = (now, val)
    return val


def remote_ssh_cmd(
    host: str,
    command: str,
    timeout: int = 8,
    target: dict[str, Any] | None = None,
) -> tuple[int, str, str]:
    r = target if target is not None else CFG.get("remote_nas", {})
    user = r.get("user", "root")
    key = r.get("ssh_key", "")
    known = r.get("known_hosts", "")
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4"]
    if key:
        cmd += ["-i", key]
    if known:
        cmd += ["-o", f"UserKnownHostsFile={known}"]
    cmd += [f"{user}@{host}", command]
    return run_cmd(cmd, timeout=timeout)


def find_remote_host(target: dict[str, Any] | None = None) -> str | None:
    r = target if target is not None else CFG.get("remote_nas", {})
    for host in r.get("hosts", []):
        rc, _, _ = remote_ssh_cmd(host, "true", timeout=4, target=r)
        if rc == 0:
            return host
    return None


def probe_remote_target(r: dict[str, Any], target_id: str) -> dict[str, Any]:
    name = str(r.get("name", "Remote NAS"))
    host = find_remote_host(r)
    if not host:
        return {"id": target_id, "enabled": True, "online": False, "name": name}

    disk = r.get("disk", "/dev/sda")
    mnt = r.get("mount", "")
    probe = f"""
echo "HOSTNAME=$(uname -n)"
echo "UPTIME=$(cut -d. -f1 /proc/uptime)"
echo "SOC_TEMP=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo '')"
echo "BOARD_TEMP=$(cat /sys/class/hwmon/hwmon0/temp1_input 2>/dev/null || echo '')"
echo "HD_IDLE=$(ps | grep '[h]d-idle' >/dev/null && echo running || echo stopped)"
STATE=$(hdparm -C {disk} 2>/dev/null | grep -i 'drive state' | awk -F: '{{print $2}}' | tr -d ' \\t' || echo unknown)
echo "DISK_STATE=$STATE"
if [ -n "{mnt}" ] && [ "$STATE" = "active/idle" ]; then
  echo "DF=$(df -k {mnt} 2>/dev/null | awk 'NR==2 {{print $2,$3,$4,$5}}')"
fi
"""
    rc, out, _ = remote_ssh_cmd(host, probe, timeout=8, target=r)
    if rc != 0:
        return {"id": target_id, "enabled": True, "online": False, "name": name, "host": host}

    kv: dict[str, str] = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    def milli_to_c(raw: str) -> float | None:
        if raw.lstrip("-").isdigit():
            return round(int(raw) / 1000.0, 1)
        return None

    raw_state = kv.get("DISK_STATE", "unknown").lower()
    if "standby" in raw_state:
        disk_state = "standby"
    elif "sleep" in raw_state:
        disk_state = "sleep"
    elif "active" in raw_state:
        disk_state = "active"
    else:
        disk_state = "unknown"

    df_info = REMOTE_DF_CACHE.get(host)
    if kv.get("DF"):
        toks = kv["DF"].split()
        if len(toks) >= 4 and all(t.isdigit() for t in toks[:3]):
            total_b, used_b, free_b = int(toks[0]) * 1024, int(toks[1]) * 1024, int(toks[2]) * 1024
            df_info = {
                "path": mnt,
                "total_bytes": total_b,
                "used_bytes": used_b,
                "free_bytes": free_b,
                "used_percent": round(100.0 * used_b / total_b, 1) if total_b else 0.0,
                "cached": False,
            }
            REMOTE_DF_CACHE[host] = dict(df_info, cached=True)

    return {
        "id": target_id,
        "enabled": True,
        "online": True,
        "name": name,
        "hostname": kv.get("HOSTNAME", ""),
        "host": host,
        "uptime_seconds": int(kv["UPTIME"]) if kv.get("UPTIME", "").isdigit() else 0,
        "soc_temp_c": milli_to_c(kv.get("SOC_TEMP", "")),
        "board_temp_c": milli_to_c(kv.get("BOARD_TEMP", "")),
        "hd_idle": kv.get("HD_IDLE", "unknown"),
        "disk": disk,
        "disk_state": disk_state,
        "filesystem": df_info,
        "timestamp": int(time.time()),
    }


def build_remote_nas() -> dict[str, Any]:
    targets = get_remote_targets()
    if not targets:
        return {"enabled": False, "targets": []}
    results = [
        probe_remote_target(t, str(t.get("id") or f"remote-{idx}"))
        for idx, t in enumerate(targets)
    ]
    primary = dict(results[0])
    primary["targets"] = results
    return primary


def build_backup() -> dict[str, Any]:
    b = CFG.get("backup", {})
    if not b.get("enabled"):
        return {"enabled": False}
    svc = b.get("service", "")
    timer = b.get("timer", "")
    log_path = b.get("log_path", "")

    state = "unknown"
    result = ""
    if svc:
        rc, out, _ = run_cmd(
            ["systemctl", "show", svc, "-p", "ActiveState", "-p", "SubState", "-p", "Result"],
            timeout=5,
        )
        if rc == 0:
            kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
            state = kv.get("ActiveState", "unknown")
            result = kv.get("Result", "")

    next_run = ""
    last_run = ""
    if timer:
        rc, out, _ = run_cmd(
            ["systemctl", "show", timer, "-p", "NextElapseUSecRealtime", "-p", "LastTriggerUSec"],
            timeout=5,
        )
        if rc == 0:
            kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
            next_run = kv.get("NextElapseUSecRealtime", "")
            last_run = kv.get("LastTriggerUSec", "")

    log_tail = ""
    if log_path and os.path.isfile(log_path):
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-60:]
            log_tail = "".join(lines)
        except OSError:
            pass

    return {
        "enabled": True,
        "service": svc,
        "state": state,
        "result": result,
        "next_run": next_run,
        "last_run": last_run,
        "log_tail": log_tail,
    }


def invalidate(*keys: str) -> None:
    with LOCK:
        for k in keys:
            CACHE.pop(k, None)


class Handler(BaseHTTPRequestHandler):
    server_version = "ServerPulseAPI/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def send_json(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_json(401, {"error": "missing bearer token"})
            return False
        provided = auth[7:].strip()
        if not hmac.compare_digest(provided, TOKEN):
            self.send_json(403, {"error": "invalid token"})
            return False
        return True

    def do_GET(self) -> None:
        raw_path, _, query = self.path.partition("?")
        path = raw_path
        if path == "/health":
            self.send_json(200, {"ok": True, "api": "ServerPulseAPI/1.0"})
            return
        if not self.check_auth():
            return
        if path == "/api/status":
            self.send_json(200, cached("status", 2.0, build_status))
            return
        if path == "/api/remote":
            self.send_json(200, cached("remote", 15.0, build_remote_nas))
            return
        if path == "/api/backup":
            self.send_json(200, cached("backup", 3.0, build_backup))
            return
        if path == "/api/links":
            self.send_json(200, {"links": get_quick_links()})
            return
        if path == "/api/history":
            with LOCK:
                samples = list(HISTORY)
            self.send_json(200, {"samples": samples, "interval_sec": HISTORY_INTERVAL_SEC})
            return
        if path == "/api/docker":
            if not is_docker_available():
                self.send_json(200, {"enabled": False, "containers": []})
                return
            self.send_json(
                200,
                cached(
                    "docker",
                    4.0,
                    lambda: {"enabled": True, "containers": list_docker_containers()},
                ),
            )
            return
        if path.startswith("/api/docker/") and path.endswith("/logs"):
            if not is_docker_available():
                self.send_json(400, {"error": "docker not enabled"})
                return
            name = unquote(path[len("/api/docker/") : -len("/logs")]).strip("/")
            valid_names = get_valid_docker_names()
            if not name or name not in valid_names:
                self.send_json(404, {"error": "container not found"})
                return
            qs = parse_qs(query)
            try:
                lines = int(qs.get("lines", ["100"])[0])
            except ValueError:
                lines = 100
            lines = max(1, min(lines, 300))
            rc, out, err = run_cmd(
                ["docker", "logs", "--tail", str(lines), name],
                timeout=8,
            )
            if rc != 0:
                self.send_json(500, {"error": (err or out or "failed to fetch logs").strip()})
                return
            combined = (out + ("\n" + err if err else "")).strip()
            self.send_json(200, {"name": name, "lines": lines, "logs": combined})
            return
        if path == "/api/system/logs":
            allowed = get_allowed_log_units()
            qs = parse_qs(query)
            unit = qs.get("unit", [""])[0].strip()
            if not unit or unit not in allowed:
                self.send_json(403, {"error": "unit not allowlisted", "allowed_units": allowed})
                return
            try:
                lines = int(qs.get("lines", ["80"])[0])
            except ValueError:
                lines = 80
            lines = max(1, min(lines, 300))
            rc, out, err = run_cmd(
                ["journalctl", "-u", unit, "-n", str(lines), "--no-pager"],
                timeout=8,
            )
            if rc != 0:
                self.send_json(500, {"error": (err or out or "failed to read logs").strip()})
                return
            self.send_json(200, {"unit": unit, "lines": lines, "logs": out.strip()})
            return
        if path == "/api/apps":
            if not is_apps_enabled():
                self.send_json(200, {"enabled": False, "allow_start_stop": False, "allow_uninstall": False, "apps": []})
                return
            self.send_json(200, cached("apps", 15.0, build_apps_payload))
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        raw_path, _, query = self.path.partition("?")
        path = raw_path
        if not self.check_auth():
            return

        if path.startswith("/api/apps/"):
            if not is_apps_enabled():
                self.send_json(403, {"error": "apps management disabled"})
                return
            parts = path[len("/api/apps/") :].strip("/").split("/")
            if len(parts) != 3:
                self.send_json(400, {"error": "invalid app action path"})
                return
            app_type = unquote(parts[0]).strip().lower()
            name = unquote(parts[1]).strip()
            action = unquote(parts[2]).strip().lower()
            if app_type not in {"service", "apt", "snap"}:
                self.send_json(400, {"error": "invalid app type"})
                return
            if action not in {"start", "stop", "restart", "uninstall"}:
                self.send_json(400, {"error": "action not allowed"})
                return
            if not APP_NAME_RE.match(name):
                self.send_json(400, {"error": "invalid app name"})
                return

            if action == "uninstall":
                if not is_app_uninstall_allowed():
                    self.send_json(403, {"error": "app uninstall disabled in config.json"})
                    return
                if (app_type == "service" and is_critical_service(name)) or (
                    app_type in {"apt", "snap"} and is_critical_package(name)
                ):
                    self.send_json(403, {"error": f"refusing to uninstall protected system item '{name}'"})
                    return
                pkg_allow = get_package_uninstall_allowlist()
                if pkg_allow is not None and name not in pkg_allow and name.removesuffix(".service") not in pkg_allow:
                    self.send_json(403, {"error": f"'{name}' is not in package_allowlist"})
                    return
                if app_type == "apt":
                    cmd = ["apt-get", "remove", "-y", name]
                    ok_msg = f"Uninstalled {name}"
                elif app_type == "snap":
                    cmd = ["snap", "remove", name]
                    ok_msg = f"Uninstalled snap {name}"
                else:
                    cmd = ["systemctl", "disable", "--now", name]
                    ok_msg = f"Stopped and disabled {name}"
                rc, out, err = run_cmd(cmd, timeout=90)
                invalidate("apps")
                self.send_json(
                    200 if rc == 0 else 500,
                    {"ok": rc == 0, "message": ok_msg if rc == 0 else (err or out).strip()},
                )
                return

            # start / stop / restart
            if not is_app_start_stop_allowed():
                self.send_json(403, {"error": "app start/stop disabled in config.json"})
                return
            if app_type == "apt":
                self.send_json(400, {"error": "apt packages cannot be started or stopped directly"})
                return
            if app_type == "service" and is_critical_service(name):
                self.send_json(403, {"error": f"refusing to {action} protected system service '{name}'"})
                return
            if app_type == "snap" and is_critical_package(name):
                self.send_json(403, {"error": f"refusing to {action} protected snap '{name}'"})
                return

            cmd = ["systemctl", action, name] if app_type == "service" else ["snap", action, name]
            rc, out, err = run_cmd(cmd, timeout=20)
            invalidate("apps")
            self.send_json(
                200 if rc == 0 else 500,
                {
                    "ok": rc == 0,
                    "message": f"{action.capitalize()}ed {name}" if rc == 0 else (err or out).strip(),
                },
            )
            return

        if path == "/api/nas/power":
            if not CFG.get("allow_power_actions", False):
                self.send_json(403, {"error": "power actions disabled in config.json"})
                return
            qs = parse_qs(query)
            action = qs.get("action", [""])[0].strip().lower()
            if not action:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if 0 < length < 4096:
                    try:
                        body = json.loads(self.rfile.read(length).decode("utf-8"))
                        action = str(body.get("action", "")).strip().lower()
                    except (ValueError, UnicodeDecodeError):
                        pass
            if action not in {"reboot", "shutdown"}:
                self.send_json(400, {"error": "action must be 'reboot' or 'shutdown'"})
                return
            cmd = ["systemctl", "reboot"] if action == "reboot" else ["systemctl", "poweroff"]
            rc, out, err = run_cmd(cmd, timeout=10)
            self.send_json(
                200 if rc == 0 else 500,
                {"ok": rc == 0, "message": f"{action.capitalize()} initiated" if rc == 0 else (err or out).strip()},
            )
            return

        if path.startswith("/api/docker/"):
            if not is_docker_available():
                self.send_json(400, {"error": "docker not enabled"})
                return
            parts = path[len("/api/docker/") :].strip("/").split("/")
            if len(parts) != 2:
                self.send_json(400, {"error": "invalid docker action path"})
                return
            name = unquote(parts[0])
            action = parts[1]
            if action not in {"start", "stop", "restart"}:
                self.send_json(400, {"error": "action not allowed"})
                return
            valid_names = get_valid_docker_names()
            if not name or name not in valid_names:
                self.send_json(404, {"error": "container not found"})
                return
            rc, out, err = run_cmd(["docker", action, name], timeout=20)
            invalidate("docker")
            self.send_json(
                200 if rc == 0 else 500,
                {
                    "ok": rc == 0,
                    "message": f"{action.capitalize()}ed {name}" if rc == 0 else (err or out).strip(),
                },
            )
            return

        if path == "/api/nas/standby":
            devs = [d["device"] for d in CFG.get("drives", []) if os.path.exists(d.get("device", ""))]
            if not devs:
                self.send_json(400, {"error": "no drives configured"})
                return
            rc, out, err = run_cmd(["hdparm", "-y", *devs], timeout=10)
            invalidate("status")
            self.send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": (out + err).strip()})
            return

        if path == "/api/remote/standby" or (path.startswith("/api/remote/") and path.endswith("/standby")):
            targets = get_remote_targets()
            if not targets:
                self.send_json(400, {"error": "remote_nas not enabled"})
                return
            target = targets[0]
            if path != "/api/remote/standby":
                tid = unquote(path[len("/api/remote/") : -len("/standby")]).strip("/")
                matched = None
                for idx, t in enumerate(targets):
                    if str(t.get("id") or f"remote-{idx}") == tid:
                        matched = t
                        break
                if matched is None:
                    self.send_json(404, {"error": "remote target not found"})
                    return
                target = matched
            host = find_remote_host(target)
            if not host:
                self.send_json(503, {"error": "remote NAS unreachable"})
                return
            disk = target.get("disk", "/dev/sda")
            rc, out, err = remote_ssh_cmd(host, f"sync && hdparm -y {disk}", timeout=10, target=target)
            invalidate("remote")
            self.send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": (out + err).strip()})
            return

        if path == "/api/backup/run":
            b = CFG.get("backup", {})
            svc = b.get("service", "")
            if not b.get("enabled") or not svc:
                self.send_json(400, {"error": "backup not enabled"})
                return
            rc, out, err = run_cmd(["systemctl", "start", "--no-block", svc], timeout=10)
            invalidate("backup")
            self.send_json(
                200 if rc == 0 else 500,
                {"ok": rc == 0, "message": "Backup triggered" if rc == 0 else (out + err).strip()},
            )
            return

        self.send_json(404, {"error": "not found"})


def detect_pairing_urls(port: int) -> tuple[str, str]:
    """Best-effort detection of Tailscale (primary) and LAN (fallback) URLs."""
    ts_ip = ""
    if shutil.which("tailscale"):
        rc, out, _ = run_cmd(["tailscale", "ip", "-4"], timeout=3)
        if rc == 0 and out.strip():
            ts_ip = out.strip().splitlines()[0].strip()

    lan_ip = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            lan_ip = s.getsockname()[0]
    except OSError:
        lan_ip = ""

    if ts_ip and lan_ip and ts_ip != lan_ip:
        return f"http://{ts_ip}:{port}", f"http://{lan_ip}:{port}"
    if ts_ip:
        return f"http://{ts_ip}:{port}", ""
    if lan_ip:
        return f"http://{lan_ip}:{port}", ""
    return f"http://127.0.0.1:{port}", ""


def build_pairing_uri(
    primary: str | None = None,
    fallback: str | None = None,
) -> str:
    port = int(CFG.get("port", 8787))
    det_primary, det_fallback = detect_pairing_urls(port)
    p = (primary or det_primary).rstrip("/")
    f = (fallback if fallback is not None else det_fallback).rstrip("/")
    params: dict[str, str] = {
        "name": str(CFG.get("server_name", socket.gethostname())),
        "primary": p,
        "token": TOKEN,
    }
    if f and f != p:
        params["fallback"] = f
    return f"serverpulse://add?{urlencode(params)}"


def print_pairing_uri() -> None:
    uri = build_pairing_uri()
    print("ServerPulse Pairing URI:")
    print(uri)
    if shutil.which("qrencode"):
        print("\nScan with a QR reader to pair:")
        rc, out, _ = run_cmd(["qrencode", "-t", "ANSIUTF8", uri], timeout=5)
        if rc == 0 and out:
            print(out)
    else:
        print("\n(Install 'qrencode' to render an ASCII QR code here.)")


def main() -> None:
    if "--show-qr" in sys.argv or "--pairing-uri" in sys.argv:
        print_pairing_uri()
        return
    bind = str(CFG.get("bind", "0.0.0.0"))
    port = int(CFG.get("port", 8787))
    httpd = ThreadingHTTPServer((bind, port), Handler)
    print(f"ServerPulse API listening on {bind}:{port} (config: {CONFIG_PATH})", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
