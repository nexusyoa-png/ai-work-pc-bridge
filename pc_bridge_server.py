"""AI Work — Cross-Platform PC Companion Bridge Server (Windows 10/11 & Linux).

Provides a local WebSocket + HTTP `/health` + UDP LAN discovery + Bluetooth
RFCOMM bridge so the AI Work Exp mobile app can view the desktop, prevent sleep
("Keep Awake" on Windows), and control mouse, keyboard, windows & clipboard
securely over Wi-Fi, Bluetooth, or a Cloudflare Tunnel.

Dependencies (zero third-party native wrappers needed):
    - aiohttp
    - Pillow (PIL + optional PIL.ImageGrab)
    - Python standard library (ctypes, tkinter, asyncio, socket, subprocess, ...)
    - On Linux: standard CLI utilities (`xdotool`, `wmctrl`, `xclip`/`xsel`,
      optional `scrot`/`gnome-screenshot`) with graceful fallback when absent.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
from collections import OrderedDict
from contextlib import contextmanager
import ctypes
import difflib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import inspect
import io
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    BinaryIO,
    Callable,
    Iterator,
    Literal,
    Optional,
    Sequence,
)
import urllib.error
import urllib.parse
import urllib.request
import uuid

from aiohttp import WSMsgType, web
from PIL import Image, ImageDraw, ImageFont

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    x509 = None
    AESGCM = None

try:
    from PIL import ImageGrab
except Exception:  # pragma: no cover - optional on headless Linux builds
    ImageGrab = None  # type: ignore[assignment]

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover - portable Win32 type aliases when imported on Linux

    class _CompatWinTypes:
        LONG = ctypes.c_long
        DWORD = ctypes.c_uint32
        WORD = ctypes.c_uint16
        UINT = ctypes.c_uint
        BOOL = ctypes.c_int
        HWND = ctypes.c_void_p
        LPARAM = ctypes.c_ssize_t
        LPWSTR = ctypes.c_wchar_p
        HANDLE = ctypes.c_void_p
        HGLOBAL = ctypes.c_void_p

    wintypes = _CompatWinTypes  # type: ignore[assignment]

PROTOCOL_VERSION = "1.0"
ODP_PROTOCOL_VERSION = "odp/1.0"
ODP_DROP_DIR_NAME = "AIWorkbenchDrop"
ODP_MAX_FILE_BYTES = 25 * 1024 * 1024
ODP_CHUNK_BYTES = 512 * 1024
ODP_MAX_CHUNKS = 52
ODP_MAX_FILENAME_CHARS = 128
ODP_MAX_PENDING_TRANSFERS_PER_SESSION = 4
ODP_UPLOAD_IDLE_SECONDS = 10 * 60
ODP_HASH_CACHE_ENTRIES = 32
ODP_SHA256_PATTERN = re.compile(r"[0-9A-Fa-f]{64}")
BRIDGE_DATA_DIR_NAME = ".ai-work-bridge"

VAULT_MESH_MAX_FILES = 500
VAULT_MESH_MAX_FILE_BYTES = 512 * 1024
VAULT_MESH_MAX_BUNDLE_BYTES = 4 * 1024 * 1024
VAULT_MESH_PROJECT_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
VAULT_MESH_PEER_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
VAULT_MESH_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
VAULT_MESH_SHA256 = re.compile(r"^[0-9a-f]{64}$")
VAULT_MESH_META_DIR_NAME = "_vaultmesh_meta"
VAULT_MESH_EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
# Legacy wire names for supplemental VaultMesh envelopes (AES-256-GCM with
# HKDF-SHA256-derived keys and keyId-bound AAD).
VAULT_MESH_E2EE_AAD_V2_PREFIX = "vaultmesh-e2ee/2"
VAULT_MESH_E2EE_KEY_ID = "v1"
VAULT_MESH_E2EE_SECRET_BYTES = 32
DISCOVERY_PROBE = "AI_WORK_PC_DISCOVER"

DEFAULT_PORT = 8765
DEFAULT_DISCOVERY_PORT = 8766
DEFAULT_BT_CHANNEL = 4
BT_FALLBACK_CHANNELS: tuple[int, ...] = tuple(range(4, 11))
SPP_SERVICE_UUID = "00001101-0000-1000-8000-00805f9b34fb"

BT_FRAME_JSON = 0x01
BT_FRAME_BINARY = 0x02
BT_MAX_FRAME_BYTES = 8 * 1024 * 1024

DEFAULT_FPS = 15
DEFAULT_QUALITY = 65
DEFAULT_MAX_WIDTH = 1280
DEFAULT_CLIPBOARD_CHARS = 10_000
MAX_CLIPBOARD_CHARS = 50_000
_CORRELATED_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_CORRELATED_COMMANDS = (
    "focus_window",
    "clipboard_get",
    "clipboard_set",
    "list_windows",
    "screenshot",
    "get_system_health",
    "power_action",
    "abort_input",
)

SUPPORTED_CAPABILITIES: tuple[str, ...] = (
    "frame_ack",
    "cursor_seq",
    "system_health",
    "clients_update",
    "desktop_state",
    "file_confirm",
    "desktop_request_ids",
    "observation_request_ids",
    "system_request_ids",
    "input_abort_request_ids",
)
FRAME_ACK_TIMEOUT_SECONDS = 3.0
FRAME_HEARTBEAT_SECONDS = 2.0
CURSOR_ECHO_MIN_INTERVAL_SECONDS = 0.05
DESKTOP_STATE_POLL_SECONDS = 1.0
SYSTEM_HEALTH_PUSH_SECONDS = 6.0

# Adaptive perception (V3): bounded ROI diffing and lightweight UI-tree capture.
# The tile grid is intentionally coarse: a few small clock/cursor pixels must not
# invalidate the whole frame, while anything beyond 35% of tiles falls back to a
# full frame so the model never loses important context.
ROI_GRID_TILES = 8
ROI_MAX_CHANGED_RATIO = 0.35
ROI_PADDING_TILES = 1
UI_TREE_MAX_ELEMENTS = 40
UI_TREE_LABEL_CHARS = 96

AUTH_CLOSE_INVALID = 4001
AUTH_CLOSE_RATE_LIMITED = 4029

# Win32 desktop / process security constants
DESKTOP_READOBJECTS = 0x0001
UOI_NAME = 2
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_ELEVATION = 20
ERROR_ACCESS_DENIED = 5

# Win32 SetThreadExecutionState constants
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002

# Win32 Bluetooth Winsock SDP constants
NS_BTH = 16
RNRSERVICE_REGISTER = 0
RNRSERVICE_DELETE = 2

# Win32 SendInput constants
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_ABSOLUTE = 0x8000

WHEEL_DELTA = 120

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

SM_CXSCREEN = 0
SM_CYSCREEN = 1

SW_RESTORE = 9
GWL_STYLE = -16
ES_PASSWORD = 0x0020

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32

if sys.platform == "win32":
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
else:
    WNDENUMPROC = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_ssize_t)

logger = logging.getLogger("pc_bridge")


# ---------------------------------------------------------------------------
# Win32 ctypes structures (exact x86/x64 ABI layout for SendInput)
# ---------------------------------------------------------------------------


class POINT(ctypes.Structure):
    _fields_ = [
        ("x", wintypes.LONG),
        ("y", wintypes.LONG),
    ]


class RECT(ctypes.Structure):
    _fields_ = [
        ("left", wintypes.LONG),
        ("top", wintypes.LONG),
        ("right", wintypes.LONG),
        ("bottom", wintypes.LONG),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _anonymous_ = ("_union",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("_union", _INPUT_UNION),
    ]


# Virtual-Key mapping (lowercase key names & common aliases)
VK_MAP: dict[str, int] = {
    "backspace": 0x08,
    "back": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "return": 0x0D,
    "shift": 0x10,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "ctrl": 0x11,
    "control": 0x11,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "alt": 0x12,
    "menu": 0x12,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "capslock": 0x14,
    "caps": 0x14,
    "escape": 0x1B,
    "esc": 0x1B,
    "space": 0x20,
    " ": 0x20,
    "pageup": 0x21,
    "page_up": 0x21,
    "pgup": 0x21,
    "pagedown": 0x22,
    "page_down": 0x22,
    "pgdn": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "arrowleft": 0x25,
    "arrow_left": 0x25,
    "up": 0x26,
    "arrowup": 0x26,
    "arrow_up": 0x26,
    "right": 0x27,
    "arrowright": 0x27,
    "arrow_right": 0x27,
    "down": 0x28,
    "arrowdown": 0x28,
    "arrow_down": 0x28,
    "printscreen": 0x2C,
    "prtsc": 0x2C,
    "insert": 0x2D,
    "ins": 0x2D,
    "delete": 0x2E,
    "del": 0x2E,
    "win": 0x5B,
    "lwin": 0x5B,
    "meta": 0x5B,
    "super": 0x5B,
    "windows": 0x5B,
    "cmd": 0x5B,
    "rwin": 0x5C,
    "-": 0xBD,
    "=": 0xBB,
    "[": 0xDB,
    "]": 0xDD,
    "\\": 0xDC,
    ";": 0xBA,
    "'": 0xDE,
    ",": 0xBC,
    ".": 0xBE,
    "/": 0xBF,
    "`": 0xC0,
}

# Add F1..F12
for _fn in range(1, 13):
    VK_MAP[f"f{_fn}"] = 0x6F + _fn

# Extended keys that require KEYEVENTF_EXTENDEDKEY in SendInput
EXTENDED_VKS: frozenset[int] = frozenset(
    {
        0x21,  # VK_PRIOR (PageUp)
        0x22,  # VK_NEXT (PageDown)
        0x23,  # VK_END
        0x24,  # VK_HOME
        0x25,  # VK_LEFT
        0x26,  # VK_UP
        0x27,  # VK_RIGHT
        0x28,  # VK_DOWN
        0x2D,  # VK_INSERT
        0x2E,  # VK_DELETE
        0x5B,  # VK_LWIN
        0x5C,  # VK_RWIN
        0xA3,  # VK_RCONTROL
        0xA5,  # VK_RMENU
    }
)

BUTTON_FLAGS: dict[str, tuple[int, int]] = {
    "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
}

# All modifier virtual keys released by emergency input reset (abort_input)
MODIFIER_VKS: tuple[int, ...] = (
    0x11,  # VK_CONTROL
    0xA2,  # VK_LCONTROL
    0xA3,  # VK_RCONTROL
    0x12,  # VK_MENU
    0xA4,  # VK_LMENU
    0xA5,  # VK_RMENU
    0x10,  # VK_SHIFT
    0xA0,  # VK_LSHIFT
    0xA1,  # VK_RSHIFT
    0x5B,  # VK_LWIN
    0x5C,  # VK_RWIN
)

_dpi_initialized = False


def enable_dpi_awareness(*, force: bool = False) -> bool:
    """Make the process Per-Monitor DPI aware so screen metrics & ImageGrab match."""
    global _dpi_initialized
    if (not force and _dpi_initialized) or sys.platform != "win32":
        return _dpi_initialized
    _dpi_initialized = True
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return True
    except Exception:
        pass
    try:
        shcore = ctypes.windll.shcore
        shcore.SetProcessDpiAwareness.argtypes = [ctypes.c_int]
        shcore.SetProcessDpiAwareness.restype = ctypes.c_long
        hr = int(shcore.SetProcessDpiAwareness(2))
        if hr in (0, -2147024891):  # S_OK or E_ACCESSDENIED (already set)
            return True
    except Exception:
        pass
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDPIAware.argtypes = []
        user32.SetProcessDPIAware.restype = wintypes.BOOL
        return bool(user32.SetProcessDPIAware())
    except Exception:
        return False


if sys.platform == "win32":
    enable_dpi_awareness()


def generate_pin() -> str:
    """Generate a cryptographically random 6-digit numeric PIN."""
    return f"{secrets.randbelow(1_000_000):06d}"


def format_quick_code(
    host: str,
    port: int,
    pin: str,
    *,
    tls_port: int | None = None,
    tls_fingerprint: str | None = None,
) -> str:
    """Format a one-tap connection code for AI Work mobile app.

    The legacy form is ``host:port#pin``. When a TLS endpoint and its
    certificate fingerprint are both known, the additive pinned form is
    ``host:tls_port#pin#sha256_fingerprint``.
    """
    clean_host = str(host or "").strip()
    clean_pin = str(pin or "").strip()
    clean_fingerprint = str(tls_fingerprint or "").strip().lower()
    if clean_fingerprint:
        if not re.fullmatch(r"[0-9a-f]{64}", clean_fingerprint):
            raise ValueError("TLS fingerprint must be a SHA-256 hex digest.")
        chosen_tls_port = int(tls_port if tls_port is not None else port)
        if not 1 <= chosen_tls_port <= 65535:
            raise ValueError("TLS port must be between 1 and 65535.")
        return f"{clean_host}:{chosen_tls_port}#{clean_pin}#{clean_fingerprint}"
    return f"{clean_host}:{int(port)}#{clean_pin}"


def detect_pc_os() -> str:
    """Detect simplified PC OS identifier (`windows11`, `windows10`, or `linux`)."""
    if sys.platform == "win32":
        try:
            if sys.getwindowsversion().build >= 22000:
                return "windows11"
            return "windows10"
        except Exception:
            return "windows11"
    if sys.platform.startswith("linux"):
        return "linux"
    return "windows11"


def read_pair_url_from_file(
    path: str, max_bytes: int = 4096, *, remove_after_read: bool = False
) -> Optional[str]:
    """Read a pairing callback URL from a file, keeping secrets out of argv.

    Returns ``None`` on any error, empty content, or oversized file.
    When ``remove_after_read=True``, deletes the temporary file afterwards so
    the one-time pairing URL does not linger on disk.
    """
    clean = str(path or "").strip()
    if not clean:
        return None
    try:
        with open(clean, "r", encoding="utf-8") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        url = data.strip()
        return url or None
    except Exception:
        return None
    finally:
        if remove_after_read:
            try:
                Path(clean).unlink(missing_ok=True)
            except OSError:
                pass


def send_auto_pair_callback(
    pair_url: str,
    payload: dict[str, Any],
    timeout: float = 5.0,
) -> bool:
    """POST pairing details as JSON to the phone's installer callback URL.

    Only allows ``http://`` and ``https://`` URLs, returns ``True`` on HTTP
    200..299, and returns ``False`` on any error without raising.
    """
    try:
        clean_url = str(pair_url or "").strip()
        if not clean_url:
            return False
        parsed = urllib.parse.urlparse(clean_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        safe_payload = {
            key: value
            for key, value in payload.items()
            if str(key).strip().lower() != "pin"
        }
        body = json.dumps(safe_payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            clean_url,
            data=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=max(0.5, float(timeout))) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            return 200 <= int(status or 0) <= 299
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return False
    except Exception:
        return False


def build_windows_firewall_commands(
    port: int = DEFAULT_PORT,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
    *,
    program_path: Optional[str] = None,
) -> list[str]:
    """Build netsh firewall commands scoped to private/domain profiles and python."""
    tcp_port = _clamp_int(port, 1, 65535, DEFAULT_PORT)
    udp_port = _clamp_int(discovery_port, 1, 65535, DEFAULT_DISCOVERY_PORT)
    prog = str(program_path or sys.executable or "").strip()
    if any(ch in prog for ch in '&|<>^%"\r\n'):
        raise ValueError("Unsafe characters in program_path for Windows Firewall rule")
    prog_clause = f' program="{prog}"' if prog else ""
    return [
        f'netsh advfirewall firewall delete rule name="AI Work PC Bridge TCP {tcp_port}" >nul 2>&1',
        f'netsh advfirewall firewall add rule name="AI Work PC Bridge TCP {tcp_port}" '
        f"dir=in action=allow protocol=TCP localport={tcp_port}{prog_clause} "
        "profile=private,domain",
        f'netsh advfirewall firewall delete rule name="AI Work PC Bridge UDP {udp_port}" >nul 2>&1',
        f'netsh advfirewall firewall add rule name="AI Work PC Bridge UDP {udp_port}" '
        f"dir=in action=allow protocol=UDP localport={udp_port}{prog_clause} "
        "profile=private,domain",
    ]


def build_windows_firewall_cleanup_commands(
    port: int = DEFAULT_PORT,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
) -> list[str]:
    """Build netsh commands that remove AI Work PC Bridge firewall rules."""
    tcp_port = _clamp_int(port, 1, 65535, DEFAULT_PORT)
    udp_port = _clamp_int(discovery_port, 1, 65535, DEFAULT_DISCOVERY_PORT)
    return [
        f'netsh advfirewall firewall delete rule name="AI Work PC Bridge TCP {tcp_port}" >nul 2>&1',
        f'netsh advfirewall firewall delete rule name="AI Work PC Bridge UDP {udp_port}" >nul 2>&1',
    ]


def remove_windows_firewall_rules(
    port: int = DEFAULT_PORT,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
    *,
    runner: Optional[Callable[..., Any]] = None,
) -> bool:
    """Best-effort non-interactive removal of firewall rules on Windows stop.

    Only succeeds if the process already has permission (never pops a UAC prompt
    on shutdown). Returns True if both delete commands returned 0.
    """
    if sys.platform != "win32":
        return False
    run_fn = runner if runner is not None else subprocess.run
    tcp_port = _clamp_int(port, 1, 65535, DEFAULT_PORT)
    udp_port = _clamp_int(discovery_port, 1, 65535, DEFAULT_DISCOVERY_PORT)
    ok = True
    for rule_name in (
        f"AI Work PC Bridge TCP {tcp_port}",
        f"AI Work PC Bridge UDP {udp_port}",
    ):
        try:
            res = run_fn(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    f"name={rule_name}",
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
            if getattr(res, "returncode", 1) != 0:
                ok = False
        except Exception:
            ok = False
    return ok


def open_windows_firewall_ports(
    port: int = DEFAULT_PORT,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
    *,
    script_dir: Optional[Path] = None,
    runner: Optional[Callable[..., Any]] = None,
    program_path: Optional[str] = None,
) -> tuple[bool, str]:
    """Request UAC elevation on Windows to open TCP/UDP firewall rules (Private & Domain)."""
    tcp_port = _clamp_int(port, 1, 65535, DEFAULT_PORT)
    udp_port = _clamp_int(discovery_port, 1, 65535, DEFAULT_DISCOVERY_PORT)

    if sys.platform != "win32":
        return (
            False,
            f"На Linux выполните: sudo ufw allow {tcp_port}/tcp && sudo ufw allow {udp_port}/udp",
        )

    base_dir = (
        script_dir if script_dir is not None else Path(__file__).resolve().parent
    )
    bat_path = base_dir / "Fix_Windows_Firewall.bat"
    run_fn = runner if runner is not None else subprocess.run

    try:
        if (
            bat_path.is_file()
            and tcp_port == DEFAULT_PORT
            and udp_port == DEFAULT_DISCOVERY_PORT
        ):
            escaped = str(bat_path).replace("'", "''")
            ps_cmd = f"Start-Process -FilePath '{escaped}' -Verb RunAs"
            run_fn(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_cmd,
                ],
                check=False,
                timeout=15.0,
            )
            return (
                True,
                f"Запрос UAC отправлен: открываются порты TCP {tcp_port} и UDP {udp_port} (частная/доменная сеть).",
            )

        netsh_cmds = " & ".join(
            build_windows_firewall_commands(
                tcp_port, udp_port, program_path=program_path
            )
        )
        escaped_args = f"/c {netsh_cmds}".replace("'", "''")
        ps_cmd = (
            "Start-Process -FilePath 'cmd.exe' "
            f"-ArgumentList '{escaped_args}' -Verb RunAs"
        )
        run_fn(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_cmd,
            ],
            check=False,
            timeout=15.0,
        )
        return (
            True,
            f"Запрос UAC отправлен: открываются порты TCP {tcp_port} и UDP {udp_port} (частная/доменная сеть).",
        )
    except Exception as exc:
        logger.warning("Failed to trigger Windows Firewall UAC elevation: %s", exc)
        return False, f"Не удалось открыть Брандмауэр: {exc}"


def get_local_lan_ip() -> str:
    """Detect the primary LAN IPv4 address without sending network traffic."""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("0."):
            return ip
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("0."):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _load_or_create_bridge_id(data_dir: Path) -> str:
    """Load or atomically publish a random installation ID beside the TLS data."""
    data_dir.mkdir(mode=0o700, exist_ok=True)
    directory_info = data_dir.lstat()
    reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if not stat.S_ISDIR(directory_info.st_mode) or (
        getattr(directory_info, "st_file_attributes", 0) & reparse_point
    ):
        raise ValueError("Invalid Bridge data directory.")

    target = data_dir / "bridge-id"
    if not target.exists():
        fd, staged_name = tempfile.mkstemp(prefix=".bridge-id-", dir=data_dir)
        staged = Path(staged_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(secrets.token_hex(16).encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            if not os.path.samestat(directory_info, data_dir.lstat()):
                raise ValueError("Bridge data directory changed during access.")
            try:
                # Both operations publish the complete file without replacing
                # an identity another Bridge process has already published.
                if os.name == "nt":
                    staged.rename(target)
                else:
                    os.link(staged, target)
            except FileExistsError:
                pass
        finally:
            staged.unlink(missing_ok=True)
        _sync_directory(data_dir)

    if not os.path.samestat(directory_info, data_dir.lstat()):
        raise ValueError("Bridge data directory changed during access.")

    info = target.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & reparse_point
    ):
        raise ValueError("Invalid Bridge installation ID file.")
    flags = (
        os.O_RDONLY | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(os.open(target, flags), "rb") as handle:
        if not os.path.samestat(info, os.fstat(handle.fileno())):
            raise ValueError("Bridge installation ID file changed during access.")
        value = handle.read(33)
    if not re.fullmatch(rb"[0-9a-f]{32}", value):
        raise ValueError("Invalid Bridge installation ID.")
    return value.decode("ascii")


class TlsCertManager:
    """Create a persistent TLS identity and expose its leaf certificate pin."""

    def __init__(
        self,
        cert_path: str | Path | None = None,
        key_path: str | Path | None = None,
        *,
        lan_ips: Sequence[str] = (),
    ) -> None:
        tls_dir = Path.home() / BRIDGE_DATA_DIR_NAME / "tls"
        self.cert_path = Path(cert_path or tls_dir / "cert.pem").expanduser()
        self.key_path = Path(key_path or tls_dir / "key.pem").expanduser()
        self.lan_ips = lan_ips
        self.cert_fingerprint = ""

    @property
    def short_fingerprint(self) -> str:
        if not self.cert_fingerprint:
            return ""
        return ":".join(
            self.cert_fingerprint[i : i + 2].upper() for i in range(0, 8, 2)
        ) + ":..."

    def create_context(self) -> ssl.SSLContext | None:
        if self.cert_path.resolve() == self.key_path.resolve():
            raise ValueError("TLS certificate and key must have different paths")
        cert_exists = self.cert_path.exists()
        key_exists = self.key_path.exists()
        if cert_exists != key_exists:
            raise ValueError("TLS certificate and key must both exist or both be absent")
        if not cert_exists:
            if x509 is None:
                logger.warning(
                    "TLS is disabled: cryptography is required to generate a certificate. "
                    "An existing PEM certificate and key can be supplied with --tls-cert and --tls-key."
                )
                return None
            self._generate_pair()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(self.cert_path), str(self.key_path))
        pem = self.cert_path.read_text(encoding="ascii")
        begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
        leaf = begin + pem.split(begin, 1)[1].split(end, 1)[0] + end
        self.cert_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf)).hexdigest()
        return context

    def _generate_pair(self) -> None:
        addresses = {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
        candidates = {*self.lan_ips, get_local_lan_ip()}
        try:
            candidates.update(item[4][0] for item in socket.getaddrinfo(socket.gethostname(), None))
        except OSError:
            pass
        for candidate in candidates:
            try:
                address = ipaddress.ip_address(candidate.split("%", 1)[0])
            except ValueError:
                continue
            if not address.is_unspecified and not address.is_multicast:
                addresses.add(address)
        names = [x509.DNSName("localhost")]
        names.extend(x509.IPAddress(ip) for ip in sorted(addresses, key=str))
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256())
        )
        files = (
            (self.key_path, key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )),
            (self.cert_path, cert.public_bytes(serialization.Encoding.PEM)),
        )
        created = []
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            for path, data in files:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(path, flags, 0o600)
                created.append(path)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
        except OSError:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            raise


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        f = float(value)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError):
        return default


def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        v = int(round(float(value)))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, v))


def _parse_capabilities(value: Any) -> set[str]:
    """Return a bounded set of client-declared wire capability names."""
    if not isinstance(value, list):
        return set()
    capabilities: set[str] = set()
    for item in value[:64]:
        if isinstance(item, str) and 0 < len(item) <= 64:
            capabilities.add(item)
    return capabilities


def _valid_correlated_request_id(value: Any) -> bool:
    return isinstance(value, str) and _CORRELATED_REQUEST_ID.fullmatch(value) is not None


def _sanitize_button(button: Any) -> str:
    if isinstance(button, str):
        b = button.strip().lower()
        if b in BUTTON_FLAGS:
            return b
    return "left"


# ---------------------------------------------------------------------------
# WindowsInputController
# ---------------------------------------------------------------------------


class WindowsInputController:
    """Controls Windows mouse & keyboard via Win32 user32.SendInput.

    Supports dependency-injected low-level hooks (`send_inputs_fn`,
    `get_cursor_pos_fn`, `get_screen_size_fn`) for deterministic unit tests
    without touching the real desktop.
    """

    def __init__(
        self,
        *,
        wheel_scale: int = WHEEL_DELTA,
        double_click_delay: float = 0.03,
        send_inputs_fn: Optional[Callable[[list[INPUT]], int]] = None,
        get_cursor_pos_fn: Optional[Callable[[], tuple[int, int]]] = None,
        get_screen_size_fn: Optional[Callable[[], tuple[int, int]]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        self._wheel_scale = max(1, int(wheel_scale))
        self._double_click_delay = max(0.0, float(double_click_delay))
        self._send_inputs_fn = send_inputs_fn
        self._get_cursor_pos_fn = get_cursor_pos_fn
        self._get_screen_size_fn = get_screen_size_fn
        self._sleep_fn = sleep_fn

        self._user32: Any = None
        if sys.platform == "win32" and (
            send_inputs_fn is None
            or get_cursor_pos_fn is None
            or get_screen_size_fn is None
        ):
            enable_dpi_awareness()
            self._user32 = self._bind_user32()

        # Sub-pixel accumulator for smooth relative trackpad moves
        self._frac_x: float = 0.0
        self._frac_y: float = 0.0
        self._last_pos: Optional[tuple[int, int]] = None
        self._abort_seq: int = 0

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0.0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
        else:
            time.sleep(seconds)

    @staticmethod
    def _bind_user32() -> Any:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
        user32.SendInput.restype = wintypes.UINT
        user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
        user32.GetCursorPos.restype = wintypes.BOOL
        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int
        user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
        user32.MapVirtualKeyW.restype = wintypes.UINT
        return user32

    def _send_inputs(self, inputs: list[INPUT]) -> int:
        if not inputs:
            return 0
        if self._send_inputs_fn is not None:
            return self._send_inputs_fn(inputs)
        if self._user32 is None:
            return 0
        arr = (INPUT * len(inputs))(*inputs)
        return int(self._user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)))

    def get_screen_size(self) -> tuple[int, int]:
        if self._get_screen_size_fn is not None:
            w, h = self._get_screen_size_fn()
            return max(1, int(w)), max(1, int(h))
        if self._user32 is None:
            return (1920, 1080)
        w = int(self._user32.GetSystemMetrics(SM_CXSCREEN))
        h = int(self._user32.GetSystemMetrics(SM_CYSCREEN))
        return max(1, w), max(1, h)

    def get_cursor_pos(self) -> tuple[int, int]:
        if self._get_cursor_pos_fn is not None:
            x, y = self._get_cursor_pos_fn()
            return int(x), int(y)
        if self._user32 is None:
            return (0, 0)
        pt = POINT()
        if self._user32.GetCursorPos(ctypes.byref(pt)):
            return int(pt.x), int(pt.y)
        return (0, 0)

    def get_cursor_normalized(self) -> tuple[float, float]:
        w, h = self.get_screen_size()
        cx, cy = self.get_cursor_pos()
        nx = max(0.0, min(1.0, cx / max(1, w - 1)))
        ny = max(0.0, min(1.0, cy / max(1, h - 1)))
        return nx, ny

    @staticmethod
    def _make_mouse_input(
        *,
        dx: int = 0,
        dy: int = 0,
        mouse_data: int = 0,
        flags: int = 0,
    ) -> INPUT:
        inp = INPUT()
        inp.type = INPUT_MOUSE
        inp.mi.dx = int(dx)
        inp.mi.dy = int(dy)
        inp.mi.mouseData = ctypes.c_uint32(int(mouse_data)).value
        inp.mi.dwFlags = int(flags)
        inp.mi.time = 0
        inp.mi.dwExtraInfo = 0
        return inp

    def _make_key_input(
        self,
        *,
        vk: int = 0,
        scan: int = 0,
        flags: int = 0,
    ) -> INPUT:
        if vk and not scan and self._user32 is not None and not (flags & KEYEVENTF_UNICODE):
            try:
                scan = int(self._user32.MapVirtualKeyW(vk, 0))
            except Exception:
                scan = 0
        inp = INPUT()
        inp.type = INPUT_KEYBOARD
        inp.ki.wVk = int(vk)
        inp.ki.wScan = int(scan)
        inp.ki.dwFlags = int(flags)
        inp.ki.time = 0
        inp.ki.dwExtraInfo = 0
        return inp

    def move_delta(self, dx: float, dy: float) -> tuple[float, float]:
        """Move cursor smoothly relative to current GetCursorPos, clamped to screen bounds."""
        cur_x, cur_y = self.get_cursor_pos()
        if self._last_pos != (cur_x, cur_y):
            self._frac_x = 0.0
            self._frac_y = 0.0

        w, h = self.get_screen_size()
        max_x = max(1, w - 1)
        max_y = max(1, h - 1)

        raw_x = cur_x + self._frac_x + _safe_float(dx, 0.0)
        raw_y = cur_y + self._frac_y + _safe_float(dy, 0.0)

        clamped_x = max(0.0, min(float(max_x), raw_x))
        clamped_y = max(0.0, min(float(max_y), raw_y))

        target_x = int(round(clamped_x))
        target_y = int(round(clamped_y))
        self._frac_x = clamped_x - target_x
        self._frac_y = clamped_y - target_y
        self._last_pos = (target_x, target_y)

        abs_x = int(round(target_x * 65535 / max_x))
        abs_y = int(round(target_y * 65535 / max_y))
        self._send_inputs(
            [
                self._make_mouse_input(
                    dx=abs_x,
                    dy=abs_y,
                    flags=MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                )
            ]
        )
        return target_x / max_x, target_y / max_y

    def move_abs(self, nx: float, ny: float) -> tuple[float, float]:
        """Move cursor to normalized [0.0..1.0] screen coordinates."""
        cx = max(0.0, min(1.0, _safe_float(nx, 0.0)))
        cy = max(0.0, min(1.0, _safe_float(ny, 0.0)))
        abs_x = int(round(cx * 65535))
        abs_y = int(round(cy * 65535))

        w, h = self.get_screen_size()
        self._frac_x = 0.0
        self._frac_y = 0.0
        self._last_pos = (
            int(round(cx * max(1, w - 1))),
            int(round(cy * max(1, h - 1))),
        )
        self._send_inputs(
            [
                self._make_mouse_input(
                    dx=abs_x,
                    dy=abs_y,
                    flags=MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                )
            ]
        )
        return cx, cy

    def mouse_down(self, button: str = "left") -> None:
        down_flag, _ = BUTTON_FLAGS[_sanitize_button(button)]
        self._send_inputs([self._make_mouse_input(flags=down_flag)])

    def mouse_up(self, button: str = "left") -> bool:
        _, up_flag = BUTTON_FLAGS[_sanitize_button(button)]
        return self._send_inputs([self._make_mouse_input(flags=up_flag)]) == 1

    def click(self, button: str = "left", double: bool = False) -> None:
        down_flag, up_flag = BUTTON_FLAGS[_sanitize_button(button)]
        pair = [
            self._make_mouse_input(flags=down_flag),
            self._make_mouse_input(flags=up_flag),
        ]
        self._send_inputs(pair)
        if double:
            if self._double_click_delay > 0:
                time.sleep(self._double_click_delay)
            self._send_inputs(
                [
                    self._make_mouse_input(flags=down_flag),
                    self._make_mouse_input(flags=up_flag),
                ]
            )

    def scroll(self, dy: float = 0.0, dx: float = 0.0) -> None:
        """Scroll vertically (dy) and/or horizontally (dx).

        1.0 corresponds to one standard Win32 mouse wheel detent (WHEEL_DELTA=120).
        Positive dy scrolls up; negative dy scrolls down.
        """
        events: list[INPUT] = []
        fdy = _safe_float(dy, 0.0)
        fdx = _safe_float(dx, 0.0)

        if fdy != 0.0:
            delta_y = int(round(fdy * self._wheel_scale))
            if delta_y == 0:
                delta_y = 1 if fdy > 0 else -1
            delta_y = max(-2400, min(2400, delta_y))
            events.append(
                self._make_mouse_input(mouse_data=delta_y, flags=MOUSEEVENTF_WHEEL)
            )

        if fdx != 0.0:
            delta_x = int(round(fdx * self._wheel_scale))
            if delta_x == 0:
                delta_x = 1 if fdx > 0 else -1
            delta_x = max(-2400, min(2400, delta_x))
            events.append(
                self._make_mouse_input(mouse_data=delta_x, flags=MOUSEEVENTF_HWHEEL)
            )

        if events:
            self._send_inputs(events)

    def type_text(self, text: str) -> None:
        """Type arbitrary Unicode text (Russian Cyrillic, English, symbols, emoji)."""
        if not text:
            return
        # Normalize CRLF so Enter isn't triggered twice
        normalized = text.replace("\r\n", "\n")
        batch: list[INPUT] = []

        def flush() -> None:
            if batch:
                self._send_inputs(batch)
                batch.clear()

        for ch in normalized:
            if ch in ("\n", "\r"):
                batch.append(self._make_key_input(vk=VK_MAP["enter"], flags=0))
                batch.append(
                    self._make_key_input(vk=VK_MAP["enter"], flags=KEYEVENTF_KEYUP)
                )
            elif ch == "\t":
                batch.append(self._make_key_input(vk=VK_MAP["tab"], flags=0))
                batch.append(
                    self._make_key_input(vk=VK_MAP["tab"], flags=KEYEVENTF_KEYUP)
                )
            else:
                encoded = ch.encode("utf-16-le")
                for idx in range(0, len(encoded), 2):
                    code_unit = int.from_bytes(encoded[idx : idx + 2], "little")
                    batch.append(
                        self._make_key_input(
                            vk=0,
                            scan=code_unit,
                            flags=KEYEVENTF_UNICODE,
                        )
                    )
                    batch.append(
                        self._make_key_input(
                            vk=0,
                            scan=code_unit,
                            flags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        )
                    )
            if len(batch) >= 64:
                flush()
        flush()

    @staticmethod
    def resolve_vk(key: str) -> Optional[int]:
        """Resolve a key name or single ASCII character to a Win32 Virtual-Key code."""
        if not key:
            return None
        if key == " ":
            return VK_MAP["space"]
        lower = key.strip().lower()
        if lower in VK_MAP:
            return VK_MAP[lower]
        if len(lower) == 1:
            code = ord(lower)
            if ord("a") <= code <= ord("z"):
                return ord(lower.upper())
            if ord("0") <= code <= ord("9"):
                return code
        return None

    def _key_event(self, vk: int, key_up: bool = False) -> INPUT:
        flags = KEYEVENTF_EXTENDEDKEY if vk in EXTENDED_VKS else 0
        if key_up:
            flags |= KEYEVENTF_KEYUP
        return self._make_key_input(vk=vk, flags=flags)

    def press_key(
        self,
        key: str,
        ctrl: bool = False,
        alt: bool = False,
        shift: bool = False,
        win: bool = False,
    ) -> None:
        """Press a single key with optional modifier flags."""
        if not key:
            return
        vk = self.resolve_vk(key)
        if vk is None:
            # Fallback for non-ASCII single characters without modifiers
            if not (ctrl or alt or win) and len(key) == 1:
                self.type_text(key)
            return

        mod_vks: list[int] = []
        if ctrl and vk not in (VK_MAP["ctrl"], VK_MAP["lctrl"], VK_MAP["rctrl"]):
            mod_vks.append(VK_MAP["ctrl"])
        if alt and vk not in (VK_MAP["alt"], VK_MAP["lalt"], VK_MAP["ralt"]):
            mod_vks.append(VK_MAP["alt"])
        if shift and vk not in (VK_MAP["shift"], VK_MAP["lshift"], VK_MAP["rshift"]):
            mod_vks.append(VK_MAP["shift"])
        if win and vk not in (VK_MAP["win"], VK_MAP["rwin"]):
            mod_vks.append(VK_MAP["win"])

        events: list[INPUT] = [self._key_event(m, key_up=False) for m in mod_vks]
        events.append(self._key_event(vk, key_up=False))
        events.append(self._key_event(vk, key_up=True))
        events.extend(self._key_event(m, key_up=True) for m in reversed(mod_vks))
        self._send_inputs(events)

    def hotkey(self, keys: Sequence[str]) -> None:
        """Press all keys in forward order, then release them in reverse order."""
        vks: list[int] = []
        for raw_key in keys:
            vk = self.resolve_vk(str(raw_key))
            if vk is not None and vk not in vks:
                vks.append(vk)
        if not vks:
            return
        events = [self._key_event(vk, key_up=False) for vk in vks]
        events.extend(self._key_event(vk, key_up=True) for vk in reversed(vks))
        self._send_inputs(events)

    def drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        button: str = "left",
        steps: int = 18,
        duration_ms: int = 260,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[float, float] | Literal[False] | None:
        """Drag to normalized coordinates and report an unconfirmed button release."""
        if cancel_event is not None and cancel_event.is_set():
            return None
        sx1 = max(0.0, min(1.0, _safe_float(x1, 0.0)))
        sy1 = max(0.0, min(1.0, _safe_float(y1, 0.0)))
        sx2 = max(0.0, min(1.0, _safe_float(x2, 0.0)))
        sy2 = max(0.0, min(1.0, _safe_float(y2, 0.0)))
        btn = _sanitize_button(button)
        step_count = _clamp_int(steps, 1, 120, 18)
        dur_ms = _clamp_int(duration_ms, 0, 10000, 260)
        step_delay = (dur_ms / 1000.0) / step_count if dur_ms > 0 else 0.0

        start_abort_seq = self._abort_seq
        reached = (sx1, sy1)
        self.move_abs(sx1, sy1)
        if cancel_event is not None and cancel_event.is_set():
            return None
        self.mouse_down(btn)
        try:
            for idx in range(1, step_count + 1):
                if self._abort_seq != start_abort_seq:
                    break
                if cancel_event is None:
                    self._sleep(step_delay)
                elif cancel_event.wait(step_delay):
                    break
                if self._abort_seq != start_abort_seq:
                    break
                t = idx / step_count
                nx = sx1 + (sx2 - sx1) * t
                ny = sy1 + (sy2 - sy1) * t
                self.move_abs(nx, ny)
                reached = (nx, ny)
        finally:
            released = self.mouse_up(btn)
        return reached if released else False

    def release_all_inputs(
        self, buttons: Optional[Sequence[str]] = None
    ) -> bool:
        """Release mouse buttons and modifiers, checking the native send count."""
        self._abort_seq += 1
        target_buttons: list[str]
        if buttons is None:
            target_buttons = ["left", "right", "middle"]
        else:
            seen: list[str] = []
            for raw_btn in buttons:
                clean = _sanitize_button(raw_btn)
                if clean not in seen:
                    seen.append(clean)
            target_buttons = seen

        events: list[INPUT] = []
        for btn in target_buttons:
            _, up_flag = BUTTON_FLAGS[btn]
            events.append(self._make_mouse_input(flags=up_flag))
        for vk in MODIFIER_VKS:
            events.append(self._key_event(vk, key_up=True))
        return self._send_inputs(events) == len(events)


# ---------------------------------------------------------------------------
# WindowsWindowManager (Active Window / Window List / Window Focus)
# ---------------------------------------------------------------------------


class WindowsWindowManager:
    """Inspects and focuses visible Windows top-level windows via Win32 user32.

    Supports pluggable callbacks for deterministic testing without touching
    real desktop windows.
    """

    def __init__(
        self,
        *,
        get_active_window_title_fn: Optional[Callable[[], str]] = None,
        list_windows_fn: Optional[Callable[[int], list[dict[str, Any]]]] = None,
        focus_window_fn: Optional[Callable[[str], dict[str, Any]]] = None,
        focus_hwnd_fn: Optional[Callable[[int], bool]] = None,
        enumerate_ui_tree_fn: Optional[
            Callable[..., list[dict[str, Any]]]
        ] = None,
    ) -> None:
        self._get_active_window_title_fn = get_active_window_title_fn
        self._list_windows_fn = list_windows_fn
        self._focus_window_fn = focus_window_fn
        self._focus_hwnd_fn = focus_hwnd_fn
        self._enumerate_ui_tree_fn = enumerate_ui_tree_fn

        self._user32: Any = None
        needs_native = (
            get_active_window_title_fn is None
            or list_windows_fn is None
            or (focus_window_fn is None and focus_hwnd_fn is None)
        )
        if sys.platform == "win32" and needs_native:
            enable_dpi_awareness()
            self._user32 = self._bind_user32()

    @staticmethod
    def _bind_user32() -> Any:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [
            wintypes.HWND,
            wintypes.LPWSTR,
            ctypes.c_int,
        ]
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.BringWindowToTop.argtypes = [wintypes.HWND]
        user32.BringWindowToTop.restype = wintypes.BOOL
        user32.EnumChildWindows.argtypes = [wintypes.HWND, WNDENUMPROC, wintypes.LPARAM]
        user32.EnumChildWindows.restype = wintypes.BOOL
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
        user32.GetWindowRect.restype = wintypes.BOOL
        user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetClassNameW.restype = ctypes.c_int
        user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.GetWindowLongW.restype = ctypes.c_long
        user32.IsWindowEnabled.argtypes = [wintypes.HWND]
        user32.IsWindowEnabled.restype = wintypes.BOOL
        return user32

    def _get_window_title(self, hwnd: int) -> str:
        if not hwnd or self._user32 is None:
            return ""
        try:
            length = int(self._user32.GetWindowTextLengthW(hwnd))
            if length <= 0:
                return ""
            buf = ctypes.create_unicode_buffer(length + 1)
            copied = int(self._user32.GetWindowTextW(hwnd, buf, length + 1))
            if copied <= 0:
                return ""
            return buf.value.strip()
        except Exception:
            return ""

    def _get_window_class(self, hwnd: int) -> str:
        if not hwnd or self._user32 is None:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(128)
            copied = int(self._user32.GetClassNameW(hwnd, buf, len(buf)))
            return buf.value.strip() if copied > 0 else ""
        except Exception:
            return ""

    def _get_window_rect(self, hwnd: int) -> Optional[tuple[int, int, int, int]]:
        if not hwnd or self._user32 is None:
            return None
        try:
            rect = RECT()
            if not self._user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                return None
            return (
                int(rect.left),
                int(rect.top),
                int(rect.right),
                int(rect.bottom),
            )
        except Exception:
            return None

    @staticmethod
    def _ui_role_for_class(class_name: str) -> str:
        folded = class_name.casefold()
        if "button" in folded or folded in {"button", "commandlink"}:
            return "button"
        if "edit" in folded or "richedit" in folded or "textbox" in folded:
            return "edit"
        if "combo" in folded:
            return "combobox"
        if "treeview" in folded or "systreeview" in folded:
            return "tree"
        if "listview" in folded or "listbox" in folded or "syslistview" in folded:
            return "list"
        if "tab" in folded:
            return "tab"
        if "toolbar" in folded or "menu" in folded:
            return "menu"
        if folded in {"static", "text"} or "static" in folded:
            return "text"
        if folded.startswith("#32770"):
            return "dialog"
        if "scroll" in folded:
            return "scrollbar"
        return "control"

    def get_foreground_hwnd(self) -> int:
        """Return the current authoritative foreground window handle."""
        if self._list_windows_fn is not None:
            try:
                for item in self.list_windows(limit=200):
                    if item.get("active") is True:
                        return max(0, int(item.get("hwnd", 0) or 0))
            except Exception:
                logger.debug("Injected foreground hwnd lookup failed", exc_info=True)
                return 0
        if self._user32 is None:
            return 0
        try:
            return int(self._user32.GetForegroundWindow() or 0)
        except Exception:
            return 0

    def get_foreground_window_snapshot(self) -> tuple[int, str, str]:
        """Capture hwnd, title and process from one foreground observation."""
        hwnd = self.get_foreground_hwnd()
        if self._get_active_window_title_fn is None and self._user32 is not None:
            return hwnd, self._get_window_title(hwnd), self._get_window_process(hwnd)

        title = ""
        if self._get_active_window_title_fn is not None:
            try:
                title = str(self._get_active_window_title_fn() or "")
            except Exception:
                return hwnd, "", ""
        process = ""
        if hwnd and self._list_windows_fn is not None:
            try:
                for item in self.list_windows(limit=200):
                    if int(item.get("hwnd", 0) or 0) != hwnd:
                        continue
                    process = str(item.get("process", "") or "")
                    if not title:
                        title = str(item.get("title", "") or "")
                    break
            except Exception:
                return hwnd, "", ""
        return hwnd, title, process

    def enumerate_ui_tree(
        self,
        screen_width: int,
        screen_height: int,
        max_items: int = UI_TREE_MAX_ELEMENTS,
        redact_text: bool = False,
        target_hwnd: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Return a bounded Win32 control list for the foreground window.

        This is deliberately a lightweight Win32 enumeration, not a full UI
        Automation accessibility tree. Edit-control contents are never exported:
        a Win32 Edit label is the user's typed text rather than a harmless
        caption, and ES_PASSWORD is additionally marked for defense-in-depth
        server-side redaction. Coordinates use the same 0..1000 normalized
        screen space as the agent's coordinate grid.
        """
        max_items = _clamp_int(max_items, 1, UI_TREE_MAX_ELEMENTS, UI_TREE_MAX_ELEMENTS)
        if self._enumerate_ui_tree_fn is not None:
            try:
                kwargs = (
                    {"target_hwnd": int(target_hwnd)}
                    if target_hwnd is not None
                    else {}
                )
                return list(
                    self._enumerate_ui_tree_fn(
                        int(screen_width),
                        int(screen_height),
                        max_items,
                        bool(redact_text),
                        **kwargs,
                    )
                )[:max_items]
            except Exception:
                logger.debug("Injected UI-tree enumeration failed", exc_info=True)
                return []
        return self._enumerate_ui_tree_win32(
            screen_width,
            screen_height,
            max_items=max_items,
            redact_text=redact_text,
            target_hwnd=target_hwnd,
        )

    def _enumerate_ui_tree_win32(
        self,
        screen_width: int,
        screen_height: int,
        max_items: int = UI_TREE_MAX_ELEMENTS,
        redact_text: bool = False,
        target_hwnd: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        if self._user32 is None:
            return []

        width = max(1, int(screen_width))
        height = max(1, int(screen_height))
        nodes: list[dict[str, Any]] = []
        try:
            foreground = (
                int(target_hwnd)
                if target_hwnd is not None
                else int(self._user32.GetForegroundWindow() or 0)
            )
        except Exception:
            foreground = 0
        if not foreground:
            return []

        def normalized_rect(rect: tuple[int, int, int, int]) -> Optional[tuple[int, int, int, int]]:
            left, top, right, bottom = rect
            x0 = max(0, min(1000, int(round(left * 1000 / width))))
            y0 = max(0, min(1000, int(round(top * 1000 / height))))
            x1 = max(0, min(1000, int(round(right * 1000 / width))))
            y1 = max(0, min(1000, int(round(bottom * 1000 / height))))
            w = x1 - x0
            h = y1 - y0
            if w <= 0 or h <= 0:
                return None
            return x0, y0, w, h

        def append_window(hwnd: int, *, root_fallback: bool = False) -> bool:
            if len(nodes) >= max_items:
                return False
            try:
                if not root_fallback and not self._user32.IsWindowVisible(hwnd):
                    return True
                raw_rect = self._get_window_rect(int(hwnd))
                if raw_rect is None:
                    return True
                rect = normalized_rect(raw_rect)
                if rect is None:
                    return True
                class_name = self._get_window_class(int(hwnd))
                role = "window" if root_fallback else self._ui_role_for_class(class_name)
                try:
                    style = int(self._user32.GetWindowLongW(hwnd, GWL_STYLE))
                except Exception:
                    style = 0
                class_has_password = "password" in class_name.casefold()
                password = bool(style & ES_PASSWORD) or class_has_password
                raw_label = self._get_window_title(int(hwnd))[:UI_TREE_LABEL_CHARS]
                interactive = role in {
                    "button", "edit", "combobox", "tree", "list", "tab", "menu", "scrollbar",
                }
                if not root_fallback and not interactive and not raw_label:
                    return True
                label = "" if redact_text or password or role == "edit" else raw_label
                x, y, w, h = rect
                nodes.append(
                    {
                        "role": role,
                        "label": label,
                        "x": x,
                        "y": y,
                        "w": w,
                        "h": h,
                        "password": password,
                    }
                )
            except Exception:
                pass
            return len(nodes) < max_items

        def _enum_child_cb(hwnd: int, _lparam: int) -> bool:
            return append_window(int(hwnd))

        cb = WNDENUMPROC(_enum_child_cb)
        try:
            self._user32.EnumChildWindows(foreground, cb, 0)
        except Exception:
            logger.debug("EnumChildWindows failed", exc_info=True)
        if not nodes:
            append_window(foreground, root_fallback=True)
        return nodes[:max_items]

    def get_active_window_title(self) -> str:
        """Return the title of the currently focused foreground window."""
        if self._get_active_window_title_fn is not None:
            return str(self._get_active_window_title_fn() or "")
        if self._user32 is None:
            return ""
        try:
            hwnd = int(self._user32.GetForegroundWindow() or 0)
            return self._get_window_title(hwnd)
        except Exception:
            return ""

    def get_active_window_process(self) -> str:
        if self._user32 is None:
            return ""
        return self._get_window_process(self._user32.GetForegroundWindow())

    def _get_window_process(self, hwnd: int) -> str:
        if self._user32 is None:
            return ""
        if not hwnd:
            return ""
        get_pid = self._user32.GetWindowThreadProcessId
        get_pid.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        get_pid.restype = wintypes.DWORD
        pid = wintypes.DWORD()
        get_pid(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        process = kernel32.OpenProcess(0x1000, False, pid)
        if not process:
            return ""
        try:
            path = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(path))
            if kernel32.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(size)):
                return Path(path.value).name
            return ""
        finally:
            kernel32.CloseHandle(process)

    def list_windows(self, limit: int = 25) -> list[dict[str, Any]]:
        """Enumerate visible top-level windows with non-empty titles."""
        max_items = _clamp_int(limit, 1, 200, 25)
        if self._list_windows_fn is not None:
            items = list(self._list_windows_fn(max_items))
            return [
                {
                    "hwnd": int(item.get("hwnd", 0)),
                    "title": str(item.get("title", "")),
                    "active": bool(item.get("active", False)),
                    **({"process": item["process"]} if "process" in item else {}),
                }
                for item in items[:max_items]
            ]
        if self._user32 is None:
            return []

        results: list[dict[str, Any]] = []
        try:
            fg_hwnd = int(self._user32.GetForegroundWindow() or 0)
        except Exception:
            fg_hwnd = 0

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if len(results) >= max_items:
                return False
            try:
                if not self._user32.IsWindowVisible(hwnd):
                    return True
                title = self._get_window_title(int(hwnd))
                if not title:
                    return True
                results.append(
                    {
                        "hwnd": int(hwnd),
                        "title": title,
                        "active": int(hwnd) == fg_hwnd,
                    }
                )
            except Exception:
                pass
            return len(results) < max_items

        cb = WNDENUMPROC(_enum_cb)
        try:
            self._user32.EnumWindows(cb, 0)
        except Exception:
            pass
        return results

    def focus_window(
        self, title_query: str, *,
        allows_target: Optional[Callable[[str, str], bool]] = None,
    ) -> dict[str, Any]:
        """Find best case-insensitive substring match and bring it to foreground."""
        if self._focus_window_fn is not None:
            if allows_target is not None:
                return {"ok": False, "title": "", "blocked": True}
            res = self._focus_window_fn(title_query)
            return {
                "ok": bool(res.get("ok", False)),
                "title": str(res.get("title", "")),
            }

        query = str(title_query or "").strip().lower()
        if not query:
            return {"ok": False, "title": "", "not_executed": True}

        windows = self.list_windows(limit=200)
        best_key: Optional[tuple[int, int, int]] = None
        best_win: Optional[dict[str, Any]] = None
        for idx, win in enumerate(windows):
            title = str(win.get("title", ""))
            lower = title.lower()
            if query not in lower:
                continue
            if lower == query:
                rank = 0
            elif lower.startswith(query):
                rank = 1
            else:
                rank = 2
            key = (rank, len(lower), idx)
            if best_key is None or key < best_key:
                best_key = key
                best_win = win

        if best_win is None:
            return {"ok": False, "title": "", "not_executed": True}

        hwnd = int(best_win.get("hwnd", 0))
        title = str(best_win.get("title", ""))
        if allows_target is not None:
            process = str(best_win.get("process") or self._get_window_process(hwnd))
            if not allows_target(title, process):
                return {"ok": False, "title": "", "blocked": True}
        if self._focus_hwnd_fn is not None:
            return {"ok": bool(self._focus_hwnd_fn(hwnd)), "title": title}
        if self._user32 is None or not hwnd:
            return {"ok": False, "title": title, "not_executed": True}

        try:
            if self._user32.IsIconic(hwnd):
                self._user32.ShowWindow(hwnd, SW_RESTORE)
            ok = bool(self._user32.SetForegroundWindow(hwnd))
            if not ok:
                try:
                    self._user32.BringWindowToTop(hwnd)
                    ok = bool(self._user32.SetForegroundWindow(hwnd))
                except Exception:
                    pass
            return {"ok": ok, "title": title}
        except Exception:
            return {"ok": False, "title": title}


# ---------------------------------------------------------------------------
# WindowsClipboard (Unicode Read / Write via user32 + kernel32)
# ---------------------------------------------------------------------------


class _ClipboardReadError(OSError):
    """The platform clipboard could not be read."""


class WindowsClipboard:
    """Reads and writes UTF-16 Unicode text on the Windows clipboard.

    Supports pluggable callbacks (`clipboard_get_fn`, `clipboard_set_fn`)
    for deterministic unit tests without altering the host clipboard.
    """

    def __init__(
        self,
        *,
        clipboard_get_fn: Optional[Callable[[], str]] = None,
        clipboard_set_fn: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self._clipboard_get_fn = clipboard_get_fn
        self._clipboard_set_fn = clipboard_set_fn
        self._user32: Any = None
        self._kernel32: Any = None
        if sys.platform == "win32" and (
            clipboard_get_fn is None or clipboard_set_fn is None
        ):
            self._user32, self._kernel32 = self._bind_win32()

    @staticmethod
    def _bind_win32() -> tuple[Any, Any]:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = wintypes.BOOL
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = wintypes.BOOL
        user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
        user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
        user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterClipboardFormatW.restype = wintypes.UINT
        user32.GetClipboardData.argtypes = [wintypes.UINT]
        user32.GetClipboardData.restype = wintypes.HANDLE
        user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        user32.SetClipboardData.restype = wintypes.HANDLE

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.restype = wintypes.BOOL
        kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalFree.restype = wintypes.HGLOBAL
        kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalSize.restype = ctypes.c_size_t
        return user32, kernel32

    def _open_clipboard_with_retry(
        self, retries: int = 3, delay: float = 0.015
    ) -> bool:
        if self._user32 is None:
            return False
        for attempt in range(retries):
            if self._user32.OpenClipboard(0):
                return True
            if attempt + 1 < retries:
                time.sleep(delay)
        return False

    def _contains_sensitive_content(self) -> bool:
        # Called with the clipboard open, so the marker and text are from one item.
        register = self._user32.RegisterClipboardFormatW
        available = self._user32.IsClipboardFormatAvailable
        excluded = register("ExcludeClipboardContentFromMonitorProcessing")
        if excluded and available(excluded):
            return True
        history = register("CanIncludeInClipboardHistory")
        if not history or not available(history):
            return False
        handle = self._user32.GetClipboardData(history)
        if not handle or self._kernel32.GlobalSize(handle) < 4:
            return True
        ptr = self._kernel32.GlobalLock(handle)
        if not ptr:
            return True
        try:
            return ctypes.c_uint32.from_address(ptr).value != 1
        finally:
            self._kernel32.GlobalUnlock(handle)

    def clipboard_get(self, max_chars: int = DEFAULT_CLIPBOARD_CHARS) -> str:
        """Read UTF-16 Unicode text from the Windows clipboard."""
        return self.read_clipboard(max_chars)[0]

    def read_clipboard(self, max_chars: int) -> tuple[str, bool]:
        try:
            return self.read_clipboard_checked(max_chars)
        except _ClipboardReadError:
            return "", False

    def read_clipboard_checked(self, max_chars: int) -> tuple[str, bool]:
        """Read text or a protected item marker, raising if the read failed."""
        limit = _clamp_int(max_chars, 1, MAX_CLIPBOARD_CHARS, DEFAULT_CLIPBOARD_CHARS)
        if self._clipboard_get_fn is not None:
            return str(self._clipboard_get_fn() or "")[:limit], False
        if self._user32 is None or self._kernel32 is None:
            raise _ClipboardReadError("Clipboard backend is unavailable.")
        if not self._open_clipboard_with_retry():
            raise _ClipboardReadError("Could not open the clipboard.")
        try:
            if self._contains_sensitive_content():
                return "", True
            if not self._user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
                return "", False
            handle = self._user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                raise _ClipboardReadError("Could not get clipboard data.")
            ptr = self._kernel32.GlobalLock(handle)
            if not ptr:
                raise _ClipboardReadError("Could not lock clipboard data.")
            try:
                byte_size = int(self._kernel32.GlobalSize(handle) or 0)
                if byte_size < 2:
                    raise _ClipboardReadError("Clipboard text has no UTF-16 storage.")
                code_units = min(byte_size // 2, limit * 2)
                raw = ctypes.string_at(ptr, code_units * 2)
                text = raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
                return text[:limit], False
            finally:
                self._kernel32.GlobalUnlock(handle)
        except _ClipboardReadError:
            raise
        except Exception as exc:
            raise _ClipboardReadError("Could not read clipboard text.") from exc
        finally:
            self._user32.CloseClipboard()

    def clipboard_set(self, text: str) -> bool:
        """Write UTF-16LE Unicode text to the Windows clipboard."""
        clean_text = str(text) if text is not None else ""
        if self._clipboard_set_fn is not None:
            return bool(self._clipboard_set_fn(clean_text))
        if self._user32 is None or self._kernel32 is None:
            return False
        if not self._open_clipboard_with_retry():
            return False
        h_mem = None
        try:
            if not self._user32.EmptyClipboard():
                return False
            encoded = clean_text.replace("\x00", "").encode("utf-16-le") + b"\x00\x00"
            h_mem = self._kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
            if not h_mem:
                return False
            ptr = self._kernel32.GlobalLock(h_mem)
            if not ptr:
                self._kernel32.GlobalFree(h_mem)
                h_mem = None
                return False
            try:
                ctypes.memmove(ptr, encoded, len(encoded))
            finally:
                self._kernel32.GlobalUnlock(h_mem)
            if not self._user32.SetClipboardData(CF_UNICODETEXT, h_mem):
                self._kernel32.GlobalFree(h_mem)
                h_mem = None
                return False
            # Ownership of h_mem transfers to Windows on SetClipboardData success.
            h_mem = None
            return True
        except Exception:
            if h_mem:
                try:
                    self._kernel32.GlobalFree(h_mem)
                except Exception:
                    pass
            return False
        finally:
            self._user32.CloseClipboard()


# ---------------------------------------------------------------------------
# LinuxInputController (xdotool / wmctrl / xclip / xsel with soft fallbacks)
# ---------------------------------------------------------------------------

LINUX_BUTTON_MAP: dict[str, str] = {
    "left": "1",
    "middle": "2",
    "right": "3",
}

LINUX_KEY_MAP: dict[str, str] = {
    "backspace": "BackSpace",
    "back": "BackSpace",
    "tab": "Tab",
    "enter": "Return",
    "return": "Return",
    "shift": "shift",
    "lshift": "Shift_L",
    "rshift": "Shift_R",
    "ctrl": "ctrl",
    "control": "ctrl",
    "lctrl": "Control_L",
    "rctrl": "Control_R",
    "alt": "alt",
    "menu": "alt",
    "lalt": "Alt_L",
    "ralt": "Alt_R",
    "capslock": "Caps_Lock",
    "caps": "Caps_Lock",
    "escape": "Escape",
    "esc": "Escape",
    "space": "space",
    " ": "space",
    "pageup": "Page_Up",
    "page_up": "Page_Up",
    "pgup": "Page_Up",
    "pagedown": "Page_Down",
    "page_down": "Page_Down",
    "pgdn": "Page_Down",
    "end": "End",
    "home": "Home",
    "left": "Left",
    "arrowleft": "Left",
    "arrow_left": "Left",
    "up": "Up",
    "arrowup": "Up",
    "arrow_up": "Up",
    "right": "Right",
    "arrowright": "Right",
    "arrow_right": "Right",
    "down": "Down",
    "arrowdown": "Down",
    "arrow_down": "Down",
    "printscreen": "Print",
    "prtsc": "Print",
    "insert": "Insert",
    "ins": "Insert",
    "delete": "Delete",
    "del": "Delete",
    "win": "super",
    "lwin": "Super_L",
    "meta": "super",
    "super": "super",
    "windows": "super",
    "cmd": "super",
    "rwin": "Super_R",
    "-": "minus",
    "=": "equal",
    "[": "bracketleft",
    "]": "bracketright",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "period",
    "/": "slash",
    "`": "grave",
}

for _lfn in range(1, 13):
    LINUX_KEY_MAP[f"f{_lfn}"] = f"F{_lfn}"

LINUX_MODIFIER_KEYSYMS: tuple[str, ...] = (
    "Control_L",
    "Control_R",
    "Alt_L",
    "Alt_R",
    "Shift_L",
    "Shift_R",
    "Super_L",
    "Super_R",
)


class LinuxInputController:
    """Lightweight Linux desktop controller built on xdotool, wmctrl, and xclip/xsel.

    Accepts an injectable `runner` (defaults to `subprocess.run`) for
    deterministic unit testing. Every external command degrades gracefully
    without raising if a CLI utility is not installed or unavailable.
    """

    def __init__(
        self,
        *,
        runner: Optional[Callable[..., Any]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        double_click_delay: float = 0.03,
        default_screen_size: tuple[int, int] = (1920, 1080),
        command_timeout: float = 3.0,
    ) -> None:
        self._runner = runner
        self._sleep_fn = sleep_fn
        self._double_click_delay = max(0.0, float(double_click_delay))
        self._default_screen_size = (
            max(1, int(default_screen_size[0])),
            max(1, int(default_screen_size[1])),
        )
        self._command_timeout = max(0.2, float(command_timeout))
        self._frac_x: float = 0.0
        self._frac_y: float = 0.0
        self._last_pos: Optional[tuple[int, int]] = None
        self._abort_seq: int = 0

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0.0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
        else:
            time.sleep(seconds)

    def _run_cmd(
        self,
        args: Sequence[str],
        *,
        input_text: Optional[str] = None,
        capture_output: bool = True,
    ) -> Optional[Any]:
        run_fn = self._runner if self._runner is not None else subprocess.run
        kwargs: dict[str, Any] = {
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": self._command_timeout,
            "check": False,
        }
        if capture_output:
            kwargs["capture_output"] = True
        else:
            kwargs["stdout"] = subprocess.DEVNULL
            kwargs["stderr"] = subprocess.DEVNULL
        if input_text is not None:
            kwargs["input"] = input_text
        try:
            return run_fn(list(args), **kwargs)
        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError):
            logger.debug("Linux CLI utility unavailable/failed: %s", args)
            return None
        except Exception:
            logger.debug("Linux CLI command failed: %s", args, exc_info=True)
            return None

    def get_screen_size(self) -> tuple[int, int]:
        res = self._run_cmd(["xdotool", "getdisplaygeometry"])
        if res is not None and getattr(res, "returncode", 1) == 0:
            parts = str(getattr(res, "stdout", "") or "").strip().split()
            if len(parts) >= 2:
                try:
                    w = int(parts[0])
                    h = int(parts[1])
                    if w > 0 and h > 0:
                        return (w, h)
                except ValueError:
                    pass
        return self._default_screen_size

    def get_cursor_pos(self) -> tuple[int, int]:
        res = self._run_cmd(["xdotool", "getmouselocation", "--shell"])
        if res is not None and getattr(res, "returncode", 1) == 0:
            out = str(getattr(res, "stdout", "") or "")
            parsed_x: Optional[int] = None
            parsed_y: Optional[int] = None
            for token in out.replace("\n", " ").split():
                if token.startswith("X=") or token.startswith("x:"):
                    try:
                        parsed_x = int(token[2:])
                    except ValueError:
                        pass
                elif token.startswith("Y=") or token.startswith("y:"):
                    try:
                        parsed_y = int(token[2:])
                    except ValueError:
                        pass
            if parsed_x is not None and parsed_y is not None:
                return (parsed_x, parsed_y)
        return self._last_pos if self._last_pos is not None else (0, 0)

    def get_cursor_normalized(self) -> tuple[float, float]:
        w, h = self.get_screen_size()
        cx, cy = self.get_cursor_pos()
        nx = max(0.0, min(1.0, cx / max(1, w - 1)))
        ny = max(0.0, min(1.0, cy / max(1, h - 1)))
        return nx, ny

    def move_delta(self, dx: float, dy: float) -> tuple[float, float]:
        cur_x, cur_y = self.get_cursor_pos()
        if self._last_pos != (cur_x, cur_y):
            self._frac_x = 0.0
            self._frac_y = 0.0

        w, h = self.get_screen_size()
        max_x = max(1, w - 1)
        max_y = max(1, h - 1)

        raw_x = cur_x + self._frac_x + _safe_float(dx, 0.0)
        raw_y = cur_y + self._frac_y + _safe_float(dy, 0.0)

        clamped_x = max(0.0, min(float(max_x), raw_x))
        clamped_y = max(0.0, min(float(max_y), raw_y))

        target_x = int(round(clamped_x))
        target_y = int(round(clamped_y))
        self._frac_x = clamped_x - target_x
        self._frac_y = clamped_y - target_y
        self._last_pos = (target_x, target_y)

        self._run_cmd(["xdotool", "mousemove", str(target_x), str(target_y)])
        return target_x / max_x, target_y / max_y

    def move_abs(self, nx: float, ny: float) -> tuple[float, float]:
        cx = max(0.0, min(1.0, _safe_float(nx, 0.0)))
        cy = max(0.0, min(1.0, _safe_float(ny, 0.0)))
        w, h = self.get_screen_size()
        tx = int(round(cx * max(1, w - 1)))
        ty = int(round(cy * max(1, h - 1)))
        self._frac_x = 0.0
        self._frac_y = 0.0
        self._last_pos = (tx, ty)
        self._run_cmd(["xdotool", "mousemove", str(tx), str(ty)])
        return cx, cy

    def mouse_down(self, button: str = "left") -> None:
        btn_code = LINUX_BUTTON_MAP[_sanitize_button(button)]
        self._run_cmd(["xdotool", "mousedown", btn_code])

    def mouse_up(self, button: str = "left") -> bool:
        btn_code = LINUX_BUTTON_MAP[_sanitize_button(button)]
        result = self._run_cmd(["xdotool", "mouseup", btn_code])
        return getattr(result, "returncode", 1) == 0

    def click(self, button: str = "left", double: bool = False) -> None:
        btn_code = LINUX_BUTTON_MAP[_sanitize_button(button)]
        if double:
            delay_ms = max(1, int(round(self._double_click_delay * 1000)))
            self._run_cmd(
                ["xdotool", "click", "--repeat", "2", "--delay", str(delay_ms), btn_code]
            )
        else:
            self._run_cmd(["xdotool", "click", btn_code])

    def scroll(self, dy: float = 0.0, dx: float = 0.0) -> None:
        fdy = _safe_float(dy, 0.0)
        fdx = _safe_float(dx, 0.0)

        if fdy != 0.0:
            btn = "4" if fdy > 0 else "5"
            count = max(1, min(20, int(round(abs(fdy)))))
            if count > 1:
                self._run_cmd(["xdotool", "click", "--repeat", str(count), btn])
            else:
                self._run_cmd(["xdotool", "click", btn])

        if fdx != 0.0:
            btn = "7" if fdx > 0 else "6"
            count = max(1, min(20, int(round(abs(fdx)))))
            if count > 1:
                self._run_cmd(["xdotool", "click", "--repeat", str(count), btn])
            else:
                self._run_cmd(["xdotool", "click", btn])

    def type_text(self, text: str) -> None:
        if not text:
            return
        normalized = text.replace("\r\n", "\n")
        self._run_cmd(
            ["xdotool", "type", "--clearmodifiers", "--delay", "1", "--", normalized]
        )

    @staticmethod
    def resolve_x11_key(key: str) -> Optional[str]:
        if not key:
            return None
        if key == " ":
            return "space"
        lower = key.strip().lower()
        if lower in LINUX_KEY_MAP:
            return LINUX_KEY_MAP[lower]
        if len(lower) == 1:
            code = ord(lower)
            if ord("a") <= code <= ord("z") or ord("0") <= code <= ord("9"):
                return lower
        return None

    def press_key(
        self,
        key: str,
        ctrl: bool = False,
        alt: bool = False,
        shift: bool = False,
        win: bool = False,
    ) -> None:
        if not key:
            return
        xkey = self.resolve_x11_key(key)
        if xkey is None:
            if not (ctrl or alt or win) and len(key) == 1:
                self.type_text(key)
            return

        mods: list[str] = []
        if ctrl and xkey not in ("ctrl", "Control_L", "Control_R"):
            mods.append("ctrl")
        if alt and xkey not in ("alt", "Alt_L", "Alt_R"):
            mods.append("alt")
        if shift and xkey not in ("shift", "Shift_L", "Shift_R"):
            mods.append("shift")
        if win and xkey not in ("super", "Super_L", "Super_R"):
            mods.append("super")

        combo = "+".join([*mods, xkey])
        self._run_cmd(["xdotool", "key", "--clearmodifiers", combo])

    def hotkey(self, keys: Sequence[str]) -> None:
        resolved: list[str] = []
        for raw_key in keys:
            xkey = self.resolve_x11_key(str(raw_key))
            if xkey is not None and xkey not in resolved:
                resolved.append(xkey)
        if not resolved:
            return
        combo = "+".join(resolved)
        self._run_cmd(["xdotool", "key", "--clearmodifiers", combo])

    def drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        button: str = "left",
        steps: int = 18,
        duration_ms: int = 260,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[float, float] | Literal[False] | None:
        if cancel_event is not None and cancel_event.is_set():
            return None
        sx1 = max(0.0, min(1.0, _safe_float(x1, 0.0)))
        sy1 = max(0.0, min(1.0, _safe_float(y1, 0.0)))
        sx2 = max(0.0, min(1.0, _safe_float(x2, 0.0)))
        sy2 = max(0.0, min(1.0, _safe_float(y2, 0.0)))
        btn = _sanitize_button(button)
        step_count = _clamp_int(steps, 1, 120, 18)
        dur_ms = _clamp_int(duration_ms, 0, 10000, 260)
        step_delay = (dur_ms / 1000.0) / step_count if dur_ms > 0 else 0.0

        w, h = self.get_screen_size()
        max_x = max(1, w - 1)
        max_y = max(1, h - 1)

        def _move_norm(nx: float, ny: float) -> None:
            tx = int(round(nx * max_x))
            ty = int(round(ny * max_y))
            self._frac_x = 0.0
            self._frac_y = 0.0
            self._last_pos = (tx, ty)
            self._run_cmd(["xdotool", "mousemove", str(tx), str(ty)])

        start_abort_seq = self._abort_seq
        reached = (sx1, sy1)
        _move_norm(sx1, sy1)
        if cancel_event is not None and cancel_event.is_set():
            return None
        self.mouse_down(btn)
        try:
            for idx in range(1, step_count + 1):
                if self._abort_seq != start_abort_seq:
                    break
                if cancel_event is None:
                    self._sleep(step_delay)
                elif cancel_event.wait(step_delay):
                    break
                if self._abort_seq != start_abort_seq:
                    break
                t = idx / step_count
                reached = (sx1 + (sx2 - sx1) * t, sy1 + (sy2 - sy1) * t)
                _move_norm(*reached)
        finally:
            released = self.mouse_up(btn)
        return reached if released else False

    def release_all_inputs(
        self, buttons: Optional[Sequence[str]] = None
    ) -> bool:
        self._abort_seq += 1
        if buttons is None:
            target_buttons = ["left", "right", "middle"]
        else:
            seen: list[str] = []
            for raw_btn in buttons:
                clean = _sanitize_button(raw_btn)
                if clean not in seen:
                    seen.append(clean)
            target_buttons = seen
        # Still attempt each release when an earlier one failed.
        buttons_released = True
        for btn in target_buttons:
            buttons_released = self.mouse_up(btn) and buttons_released
        modifiers = self._run_cmd(["xdotool", "keyup", *LINUX_MODIFIER_KEYSYMS])
        return buttons_released and getattr(modifiers, "returncode", 1) == 0

    def get_active_window_title(self) -> str:
        res = self._run_cmd(["xdotool", "getactivewindow", "getwindowname"])
        if res is not None and getattr(res, "returncode", 1) == 0:
            return str(getattr(res, "stdout", "") or "").strip()
        return ""

    def _get_active_window_id(self) -> Optional[int]:
        res = self._run_cmd(["xdotool", "getactivewindow"])
        if res is not None and getattr(res, "returncode", 1) == 0:
            raw = str(getattr(res, "stdout", "") or "").strip()
            if raw:
                try:
                    return int(raw, 0)
                except ValueError:
                    return None
        return None

    def get_foreground_window_snapshot(self) -> tuple[int, str, str]:
        hwnd = self._get_active_window_id()
        if not hwnd:
            return 0, "", ""
        window_id = str(hwnd)
        result = self._run_cmd(["xdotool", "getwindowname", window_id])
        title = ""
        if result is not None and result.returncode == 0:
            title = str(result.stdout or "").strip()
        return hwnd, title, self._get_window_process(window_id)

    def get_active_window_process(self) -> str:
        return self._get_window_process()

    def _get_window_process(self, window_id: Optional[str] = None) -> str:
        command = (["getactivewindow", "getwindowpid"] if window_id is None
                   else ["getwindowpid", window_id])
        res = self._run_cmd(["xdotool", *command])
        if res is None or getattr(res, "returncode", 1) != 0:
            return ""
        pid = str(getattr(res, "stdout", "") or "").strip()
        if not pid.isdecimal():
            return ""
        try:
            return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return ""

    def list_windows(self, limit: int = 25) -> list[dict[str, Any]]:
        max_items = _clamp_int(limit, 1, 200, 25)
        res = self._run_cmd(["wmctrl", "-l"])
        if res is None or getattr(res, "returncode", 1) != 0:
            return []

        active_id = self._get_active_window_id()
        windows: list[dict[str, Any]] = []
        for line in str(getattr(res, "stdout", "") or "").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split(None, 3)
            if len(parts) < 4:
                continue
            wid_str = parts[0]
            title = parts[3].strip()
            if not title:
                continue
            try:
                wid_int = int(wid_str, 0)
            except ValueError:
                wid_int = 0
            windows.append(
                {
                    "hwnd": wid_int,
                    "id": wid_str,
                    "title": title,
                    "active": active_id is not None and wid_int == active_id,
                }
            )
            if len(windows) >= max_items:
                break
        return windows

    def focus_window(
        self, title_query: str, *,
        allows_target: Optional[Callable[[str, str], bool]] = None,
    ) -> dict[str, Any]:
        query = str(title_query or "").strip().lower()
        if not query:
            return {"ok": False, "title": "", "not_executed": True}

        windows = self.list_windows(limit=200)
        best_key: Optional[tuple[int, int, int]] = None
        best_win: Optional[dict[str, Any]] = None
        for idx, win in enumerate(windows):
            title = str(win.get("title", ""))
            lower = title.lower()
            if query not in lower:
                continue
            if lower == query:
                rank = 0
            elif lower.startswith(query):
                rank = 1
            else:
                rank = 2
            key = (rank, len(lower), idx)
            if best_key is None or key < best_key:
                best_key = key
                best_win = win

        if best_win is None:
            return {"ok": False, "title": "", "not_executed": True}

        wid_str = str(best_win.get("id") or hex(int(best_win.get("hwnd", 0))))
        title = str(best_win.get("title", ""))
        if allows_target is not None and not allows_target(
            title, self._get_window_process(str(int(best_win.get("hwnd", 0))))
        ):
            return {"ok": False, "title": "", "blocked": True}
        res = self._run_cmd(["wmctrl", "-i", "-a", wid_str])
        if res is not None and getattr(res, "returncode", 1) == 0:
            return {"ok": True, "title": title}

        hwnd = int(best_win.get("hwnd", 0))
        if hwnd:
            res_alt = self._run_cmd(["xdotool", "windowactivate", str(hwnd)])
            if res_alt is not None and getattr(res_alt, "returncode", 1) == 0:
                return {"ok": True, "title": title}
        return {"ok": False, "title": title}

    def clipboard_get(self, max_chars: int = DEFAULT_CLIPBOARD_CHARS) -> str:
        try:
            return self.read_clipboard_checked(max_chars)[0]
        except _ClipboardReadError:
            return ""

    def read_clipboard_checked(self, max_chars: int) -> tuple[str, bool]:
        limit = _clamp_int(max_chars, 1, MAX_CLIPBOARD_CHARS, DEFAULT_CLIPBOARD_CHARS)
        for cmd in (
            ["xclip", "-selection", "clipboard", "-o"],
            ["xsel", "--clipboard", "--output"],
        ):
            res = self._run_cmd(cmd)
            if res is not None and getattr(res, "returncode", 1) == 0:
                return str(getattr(res, "stdout", "") or "")[:limit], False
        raise _ClipboardReadError("Could not read clipboard text.")

    def clipboard_set(self, text: str) -> bool:
        clean_text = str(text) if text is not None else ""
        for cmd in (
            ["xclip", "-selection", "clipboard", "-i"],
            ["xsel", "--clipboard", "--input"],
        ):
            res = self._run_cmd(cmd, input_text=clean_text, capture_output=False)
            if res is not None and getattr(res, "returncode", 1) == 0:
                return True
        return False


_default_window_manager: Optional[Any] = None
_default_clipboard: Optional[Any] = None


def _ensure_default_window_manager() -> Any:
    global _default_window_manager
    if _default_window_manager is None:
        _default_window_manager = (
            LinuxInputController()
            if sys.platform.startswith("linux")
            else WindowsWindowManager()
        )
    return _default_window_manager


def _ensure_default_clipboard() -> Any:
    global _default_clipboard
    if _default_clipboard is None:
        _default_clipboard = (
            LinuxInputController()
            if sys.platform.startswith("linux")
            else WindowsClipboard()
        )
    return _default_clipboard


def get_active_window_title() -> str:
    return _ensure_default_window_manager().get_active_window_title()


def list_windows(limit: int = 25) -> list[dict[str, Any]]:
    return _ensure_default_window_manager().list_windows(limit=limit)


def focus_window(title_query: str) -> dict[str, Any]:
    return _ensure_default_window_manager().focus_window(title_query)


def clipboard_get(max_chars: int = DEFAULT_CLIPBOARD_CHARS) -> str:
    return _ensure_default_clipboard().clipboard_get(max_chars=max_chars)


def clipboard_set(text: str) -> bool:
    return _ensure_default_clipboard().clipboard_set(text)


# ---------------------------------------------------------------------------
# ScreenCapturer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapturedFrame:
    jpeg_bytes: bytes
    width: int
    height: int
    source_width: int
    source_height: int
    frame_sig: str = ""
    skipped: bool = False
    is_roi: bool = False
    # Normalized 0..1000 bounding box of the JPEG payload inside the full frame.
    # x1/y1 are exclusive, matching normal rectangle/bounding-box semantics.
    roi_bounds: Optional[tuple[int, int, int, int]] = None
    full_bytes_estimate: int = 0


class ScreenCapturer:
    """Captures the desktop (Windows ImageGrab or Linux ImageGrab/scrot/gnome-screenshot) to JPEG."""

    def __init__(
        self,
        *,
        max_width: int = DEFAULT_MAX_WIDTH,
        quality: int = DEFAULT_QUALITY,
        draw_cursor: bool = False,
        capture_fn: Optional[Callable[[], Image.Image]] = None,
        cursor_pos_fn: Optional[Callable[[], tuple[int, int]]] = None,
        linux_capture_runner: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.max_width = max(320, int(max_width))
        self.quality = max(15, min(95, int(quality)))
        self.draw_cursor = bool(draw_cursor)
        self._linux_capture_runner = linux_capture_runner
        self._capture_fn = capture_fn or self._default_grab
        self._cursor_pos_fn = cursor_pos_fn
        self._frame_state_lock = threading.Lock()
        self._previous_frame_image: Optional[Image.Image] = None
        self._previous_frame_sig = ""

    @staticmethod
    def _make_placeholder_image(
        reason: str = "Install scrot or gnome-screenshot (X11)",
        width: int = 1280,
        height: int = 720,
    ) -> Image.Image:
        """Return a clean dark Graphite & Ink placeholder frame instead of crashing."""
        img = Image.new("RGB", (width, height), color=(20, 20, 20))
        draw = ImageDraw.Draw(img)
        card_w, card_h = min(width - 80, 680), min(height - 80, 220)
        x0 = (width - card_w) // 2
        y0 = (height - card_h) // 2
        draw.rectangle(
            [x0, y0, x0 + card_w, y0 + card_h],
            fill=(28, 28, 30),
            outline=(52, 52, 55),
            width=2,
        )
        try:
            title_font = ImageFont.load_default(size=22)
            body_font = ImageFont.load_default(size=15)
        except (TypeError, OSError):
            title_font = ImageFont.load_default()
            body_font = ImageFont.load_default()
        draw.text(
            (x0 + 28, y0 + 40),
            "AI Work - PC Bridge",
            fill=(243, 242, 239),
            font=title_font,
        )
        draw.text(
            (x0 + 28, y0 + 96),
            "Screen capture is unavailable in this session.",
            fill=(161, 161, 170),
            font=body_font,
        )
        draw.text(
            (x0 + 28, y0 + 132),
            reason[:90],
            fill=(224, 154, 114),
            font=body_font,
        )
        return img

    def _grab_linux_cli(self) -> Optional[Image.Image]:
        run_fn = (
            self._linux_capture_runner
            if self._linux_capture_runner is not None
            else subprocess.run
        )
        with tempfile.TemporaryDirectory(prefix="ai_work_shot_") as tmp_dir:
            shot_path = Path(tmp_dir) / "screen.png"
            commands = (
                ["scrot", str(shot_path)],
                ["gnome-screenshot", "-f", str(shot_path)],
            )
            for cmd in commands:
                try:
                    if shot_path.exists():
                        shot_path.unlink()
                    res = run_fn(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=4.0,
                        check=False,
                    )
                    if (
                        res is not None
                        and getattr(res, "returncode", 1) == 0
                        and shot_path.is_file()
                        and shot_path.stat().st_size > 0
                    ):
                        with Image.open(shot_path) as captured:
                            return captured.convert("RGB")
                except (
                    FileNotFoundError,
                    PermissionError,
                    subprocess.TimeoutExpired,
                    OSError,
                ):
                    continue
                except Exception:
                    logger.debug("Linux screenshot tool failed: %s", cmd, exc_info=True)
                    continue
        return None

    def _default_grab(self) -> Image.Image:
        if sys.platform == "win32":
            enable_dpi_awareness()
            if ImageGrab is not None:
                return ImageGrab.grab()
            return self._make_placeholder_image("Pillow ImageGrab is unavailable")

        if ImageGrab is not None:
            try:
                img = ImageGrab.grab()
                if img is not None:
                    return img
            except Exception:
                logger.debug("PIL.ImageGrab.grab() unavailable on %s", sys.platform)

        if sys.platform.startswith("linux"):
            cli_img = self._grab_linux_cli()
            if cli_img is not None:
                return cli_img
            return self._make_placeholder_image(
                "Linux fallback: install scrot or gnome-screenshot"
            )

        return self._make_placeholder_image(
            f"Screen capture unavailable on {sys.platform}"
        )

    @staticmethod
    def _draw_cursor_indicator(
        img: Image.Image,
        cx: int,
        cy: int,
        source_w: int,
        source_h: int,
    ) -> None:
        if source_w <= 0 or source_h <= 0:
            return
        scale_x = img.width / source_w
        scale_y = img.height / source_h
        x = max(0, min(img.width - 1, int(round(cx * scale_x))))
        y = max(0, min(img.height - 1, int(round(cy * scale_y))))
        # Crisp arrow pointer polygon
        poly = [
            (x, y),
            (x, y + 16),
            (x + 4, y + 12),
            (x + 7, y + 18),
            (x + 9, y + 17),
            (x + 6, y + 11),
            (x + 12, y + 11),
        ]
        draw = ImageDraw.Draw(img)
        draw.polygon(poly, fill=(248, 248, 248), outline=(20, 20, 20))

    @staticmethod
    def _draw_coordinate_grid(img: Image.Image) -> Image.Image:
        """Draw a subtle translucent 10x10 (0..1000) coordinate grid with edge labels."""
        w, h = img.size
        if w < 40 or h < 40:
            return img

        try:
            font = ImageFont.load_default(size=11)
        except (TypeError, OSError):
            font = ImageFont.load_default()

        overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        shadow_color = (0, 0, 0, 56)
        line_color = (0, 224, 255, 92)
        badge_bg = (14, 16, 20, 175)
        badge_border = (0, 224, 255, 115)
        text_color = (245, 248, 252, 240)
        pad_x, pad_y = 3, 2

        for step in range(100, 1000, 100):
            # Vertical grid line & top edge label
            x = max(1, min(w - 2, int(round(w * step / 1000.0))))
            draw.line([(x + 1, 0), (x + 1, h - 1)], fill=shadow_color, width=1)
            draw.line([(x, 0), (x, h - 1)], fill=line_color, width=1)

            label = str(step)
            bbox = draw.textbbox((0, 0), label, font=font)
            tw = bbox[2] - bbox[0]
            th = bbox[3] - bbox[1]
            box_w = tw + pad_x * 2
            box_h = th + pad_y * 2
            bx0 = max(2, min(w - box_w - 2, x - box_w // 2))
            by0 = 2
            draw.rectangle(
                [bx0, by0, bx0 + box_w, by0 + box_h],
                fill=badge_bg,
                outline=badge_border,
            )
            draw.text(
                (bx0 + pad_x - bbox[0], by0 + pad_y - bbox[1]),
                label,
                fill=text_color,
                font=font,
            )

            # Horizontal grid line & left edge label
            y = max(1, min(h - 2, int(round(h * step / 1000.0))))
            draw.line([(0, y + 1), (w - 1, y + 1)], fill=shadow_color, width=1)
            draw.line([(0, y), (w - 1, y)], fill=line_color, width=1)

            lx0 = 2
            ly0 = max(2, min(h - box_h - 2, y - box_h // 2))
            draw.rectangle(
                [lx0, ly0, lx0 + box_w, ly0 + box_h],
                fill=badge_bg,
                outline=badge_border,
            )
            draw.text(
                (lx0 + pad_x - bbox[0], ly0 + pad_y - bbox[1]),
                label,
                fill=text_color,
                font=font,
            )

        return Image.alpha_composite(img.convert("RGBA"), overlay).convert("RGB")

    @staticmethod
    def _frame_signature(img: Image.Image) -> str:
        """Fast content fingerprint used only to detect a static desktop."""
        thumb = img.resize((64, 36), Image.Resampling.BILINEAR).convert("L")
        return hashlib.blake2b(thumb.tobytes(), digest_size=16).hexdigest()

    @staticmethod
    def _changed_tile_bounds(
        previous: Image.Image,
        current: Image.Image,
        *,
        grid_tiles: int = ROI_GRID_TILES,
    ) -> Optional[tuple[int, int, int, int, float]]:
        """Return the dirty pixel bbox and tile ratio on an 8x8 luma grid.

        The diff is computed before JPEG compression, so a tiny absolute luma
        threshold is safe from codec noise while still catching small text and
        control changes. The returned bbox is tile-aligned and exclusive; the
        ratio is the fraction of dirty tiles, not the bbox area.
        """
        if previous.size != current.size or previous.width <= 0 or previous.height <= 0:
            return None
        grid = max(2, int(grid_tiles))
        sample_w = grid * 8
        sample_h = grid * 8
        prev = previous.resize((sample_w, sample_h), Image.Resampling.BILINEAR).convert("L")
        cur = current.resize((sample_w, sample_h), Image.Resampling.BILINEAR).convert("L")
        prev_bytes = prev.tobytes()
        cur_bytes = cur.tobytes()
        tile_w = sample_w // grid
        tile_h = sample_h // grid
        dirty: list[tuple[int, int]] = []
        for ty in range(grid):
            for tx in range(grid):
                max_diff = 0
                for sy in range(ty * tile_h, (ty + 1) * tile_h):
                    row = sy * sample_w
                    for sx in range(tx * tile_w, (tx + 1) * tile_w):
                        diff = abs(cur_bytes[row + sx] - prev_bytes[row + sx])
                        if diff > max_diff:
                            max_diff = diff
                            if max_diff >= 6:
                                break
                    if max_diff >= 6:
                        break
                if max_diff >= 6:
                    dirty.append((tx, ty))
        if not dirty:
            return (0, 0, 0, 0, 0.0)
        min_tx = min(tx for tx, _ in dirty)
        max_tx = max(tx for tx, _ in dirty)
        min_ty = min(ty for _, ty in dirty)
        max_ty = max(ty for _, ty in dirty)
        width, height = current.size
        x0 = int(math.floor(min_tx * width / grid))
        y0 = int(math.floor(min_ty * height / grid))
        x1 = int(math.ceil((max_tx + 1) * width / grid))
        y1 = int(math.ceil((max_ty + 1) * height / grid))
        return x0, y0, min(width, x1), min(height, y1), len(dirty) / float(grid * grid)

    def capture_jpeg(
        self,
        *,
        max_width: Optional[int] = None,
        quality: Optional[int] = None,
        draw_cursor: Optional[bool] = None,
        cursor_pos: Optional[tuple[int, int]] = None,
        high_quality: bool = False,
        grid: bool = False,
        skip_signature: Optional[str] = None,
        allow_roi: bool = False,
        roi_reference_sig: Optional[str] = None,
    ) -> CapturedFrame:
        img = self._capture_fn()
        source_w, source_h = img.size
        if img.mode != "RGB":
            img = img.convert("RGB")
        else:
            img = img.copy()

        target_max_w = self.max_width if max_width is None else max(320, int(max_width))
        if target_max_w > 0 and img.width > target_max_w:
            scale = target_max_w / img.width
            new_h = max(1, int(round(img.height * scale)))
            resample = (
                Image.Resampling.LANCZOS if high_quality else Image.Resampling.BILINEAR
            )
            img = img.resize((target_max_w, new_h), resample)

        if grid:
            img = self._draw_coordinate_grid(img)

        should_draw = self.draw_cursor if draw_cursor is None else bool(draw_cursor)
        if should_draw:
            pos = cursor_pos
            if pos is None and self._cursor_pos_fn is not None:
                pos = self._cursor_pos_fn()
            if pos is not None:
                self._draw_cursor_indicator(img, pos[0], pos[1], source_w, source_h)

        frame_sig = self._frame_signature(img)
        if skip_signature is not None and frame_sig == skip_signature:
            return CapturedFrame(
                jpeg_bytes=b"",
                width=img.width,
                height=img.height,
                source_width=source_w,
                source_height=source_h,
                frame_sig=frame_sig,
                skipped=True,
            )

        target_q = (
            self.quality
            if quality is None
            else max(15, min(95, int(quality)))
        )
        full_buf = io.BytesIO()
        img.save(full_buf, format="JPEG", quality=target_q, optimize=high_quality)
        full_jpeg = full_buf.getvalue()
        payload = full_jpeg
        is_roi = False
        roi_bounds: Optional[tuple[int, int, int, int]] = None

        with self._frame_state_lock:
            previous_img = self._previous_frame_image
            previous_sig = self._previous_frame_sig

        # ROI is only computed against the exact frame the client says it already
        # has. If another client or stream settings changed the server-side frame
        # in between, the signature mismatch conservatively falls back to a full
        # frame instead of producing an incorrect partial observation.
        if (
            allow_roi
            and roi_reference_sig
            and previous_img is not None
            and previous_sig == roi_reference_sig
            and previous_img.size == img.size
        ):
            dirty = self._changed_tile_bounds(previous_img, img)
            if dirty is not None:
                x0, y0, x1, y1, changed_ratio = dirty
                if 0.0 < changed_ratio <= ROI_MAX_CHANGED_RATIO:
                    pad_x = max(1, int(round(img.width / ROI_GRID_TILES))) * ROI_PADDING_TILES
                    pad_y = max(1, int(round(img.height / ROI_GRID_TILES))) * ROI_PADDING_TILES
                    x0 = max(0, x0 - pad_x)
                    y0 = max(0, y0 - pad_y)
                    x1 = min(img.width, x1 + pad_x)
                    y1 = min(img.height, y1 + pad_y)
                    if x1 > x0 and y1 > y0 and (x0, y0, x1, y1) != (0, 0, img.width, img.height):
                        crop = img.crop((x0, y0, x1, y1))
                        roi_buf = io.BytesIO()
                        crop.save(roi_buf, format="JPEG", quality=target_q, optimize=high_quality)
                        roi_jpeg = roi_buf.getvalue()
                        # A tiny crop can occasionally contain more high-frequency
                        # detail per pixel than the full frame. Never pay more for
                        # the "optimization" than for the honest full JPEG.
                        if 0 < len(roi_jpeg) < len(full_jpeg):
                            payload = roi_jpeg
                            is_roi = True
                            roi_bounds = (
                                max(0, min(1000, int(round(x0 * 1000 / img.width)))),
                                max(0, min(1000, int(round(y0 * 1000 / img.height)))),
                                max(0, min(1000, int(round(x1 * 1000 / img.width)))),
                                max(0, min(1000, int(round(y1 * 1000 / img.height)))),
                            )

        with self._frame_state_lock:
            # img is already a private post-scale/post-overlay copy, so retaining
            # it cannot mutate the caller's capture surface. One frame is a small
            # bounded memory cost compared with re-capturing solely for diffing.
            self._previous_frame_image = img
            self._previous_frame_sig = frame_sig

        return CapturedFrame(
            jpeg_bytes=payload,
            width=img.width,
            height=img.height,
            source_width=source_w,
            source_height=source_h,
            frame_sig=frame_sig,
            is_roi=is_roi,
            roi_bounds=roi_bounds,
            full_bytes_estimate=len(full_jpeg),
        )

    async def capture_jpeg_async(
        self,
        *,
        max_width: Optional[int] = None,
        quality: Optional[int] = None,
        draw_cursor: Optional[bool] = None,
        cursor_pos: Optional[tuple[int, int]] = None,
        high_quality: bool = False,
        grid: bool = False,
        skip_signature: Optional[str] = None,
        allow_roi: bool = False,
        roi_reference_sig: Optional[str] = None,
    ) -> CapturedFrame:
        return await asyncio.to_thread(
            self.capture_jpeg,
            max_width=max_width,
            quality=quality,
            draw_cursor=draw_cursor,
            cursor_pos=cursor_pos,
            high_quality=high_quality,
            grid=grid,
            skip_signature=skip_signature,
            allow_roi=allow_roi,
            roi_reference_sig=roi_reference_sig,
        )


# ---------------------------------------------------------------------------
# UdpDiscoveryResponder
# ---------------------------------------------------------------------------


class UdpDiscoveryResponder(asyncio.DatagramProtocol):
    """Responds to AI_WORK_PC_DISCOVER UDP probes with PC connection details."""

    def __init__(
        self,
        *,
        ws_port: int | Callable[[], int],
        host_name: Optional[str] = None,
        local_ip_fn: Callable[[], str] = get_local_lan_ip,
        tls_metadata_fn: Optional[Callable[[], dict[str, Any]]] = None,
    ) -> None:
        self._ws_port = ws_port
        self.host_name = host_name or socket.gethostname()
        self._local_ip_fn = local_ip_fn
        self._tls_metadata_fn = tls_metadata_fn
        self.transport: Optional[asyncio.DatagramTransport] = None

    def _current_port(self) -> int:
        return int(self._ws_port() if callable(self._ws_port) else self._ws_port)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def build_announce_payload(self) -> dict[str, Any]:
        return {
            "type": "pc_announce",
            "name": self.host_name,
            "host": self._local_ip_fn(),
            "port": self._current_port(),
            "version": PROTOCOL_VERSION,
            **(self._tls_metadata_fn() if self._tls_metadata_fn else {
                "tls_port": 0, "tls_fingerprint": "",
            }),
        }

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        try:
            text = data.decode("utf-8", errors="ignore").strip()
        except Exception:
            return
        if text != DISCOVERY_PROBE:
            return
        reply = json.dumps(self.build_announce_payload(), ensure_ascii=False).encode(
            "utf-8"
        )
        try:
            self.transport.sendto(reply, addr)
        except OSError:
            pass

    def error_received(self, exc: Exception) -> None:
        logger.debug("UDP discovery socket error: %s", exc)


# ---------------------------------------------------------------------------
# Auth Rate Limiter
# ---------------------------------------------------------------------------


class AuthRateLimiter:
    """Экспоненциальная блокировка неудачных попыток авторизации.

    - после `max_failures` неудач IP блокируется на 60 с → 5 мин → 30 мин;
    - есть глобальный счётчик неудач по серверу (не только по IP);
    - успешный вход НЕ сбрасывает ни лимит IP, ни глобальную эскалацию:
      иначе каждый вход владельца давал бы атакующему новое окно попыток;
    - глобальный уровень снижается только после часа без неудач.
    """

    #: Множители базового интервала (60 с → 300 с → 1800 с).
    LOCKOUT_MULTIPLIERS = (1.0, 5.0, 30.0)
    #: Порог глобального счётчика неудач по всем IP.
    GLOBAL_MAX_FAILURES = 20
    #: Уровень блокировки снижается только после долгого затишья (по времени).
    LEVEL_DECAY_SECONDS = 3600.0

    def __init__(
        self,
        *,
        max_failures: int = 5,
        lockout_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max(1, int(max_failures))
        self.lockout_seconds = max(1.0, float(lockout_seconds))
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._levels: dict[str, int] = {}
        self._last_failure: dict[str, float] = {}
        self._locked_until: dict[str, float] = {}
        self._global_failures = 0
        self._global_locked_until = 0.0
        self._global_level = 0
        self._global_last_failure = 0.0

    def _lockout_for_level(self, level: int) -> float:
        index = min(max(int(level), 0), len(self.LOCKOUT_MULTIPLIERS) - 1)
        return self.lockout_seconds * self.LOCKOUT_MULTIPLIERS[index]

    def _expire_if_needed(self, ip: str) -> None:
        """Сброс окна попыток после истечения блокировки.

        Уровень эскалации сохраняется (иначе 60 с → 5 мин → 30 мин никогда не
        сработает) и снижается только после долгого затишья по времени.
        """
        now = self._clock()
        until = self._locked_until.get(ip, 0.0)
        if until and now >= until:
            self._locked_until.pop(ip, None)
            self._failures.pop(ip, None)
        last = self._last_failure.get(ip, 0.0)
        if last and now - last >= self.LEVEL_DECAY_SECONDS:
            self._levels.pop(ip, None)

    def remaining_lockout(self, ip: str) -> float:
        self._expire_if_needed(ip)
        until = self._locked_until.get(ip, 0.0)
        return max(0.0, until - self._clock())

    def global_remaining_lockout(self) -> float:
        now = self._clock()
        until = self._global_locked_until
        if until and now >= until:
            self._global_locked_until = 0.0
            self._global_failures = 0
            return 0.0
        return max(0.0, until - now)

    def record_failure(self, ip: str) -> int:
        now = self._clock()
        self._expire_if_needed(ip)
        if (
            self._global_last_failure
            and now - self._global_last_failure >= self.LEVEL_DECAY_SECONDS
        ):
            self._global_level = 0
        self._global_last_failure = now
        self._last_failure[ip] = now
        count = self._failures.get(ip, 0) + 1
        self._failures[ip] = count
        if count >= self.max_failures:
            level = self._levels.get(ip, 0)
            self._locked_until[ip] = self._clock() + self._lockout_for_level(level)
            self._levels[ip] = min(level + 1, len(self.LOCKOUT_MULTIPLIERS) - 1)
            # Новое окно попыток после снятия блокировки.
            self._failures[ip] = 0

        if self.global_remaining_lockout() > 0:
            return count
        self._global_failures += 1
        if self._global_failures >= self.GLOBAL_MAX_FAILURES:
            self._global_locked_until = now + self._lockout_for_level(self._global_level)
            self._global_level = min(
                self._global_level + 1, len(self.LOCKOUT_MULTIPLIERS) - 1
            )
            self._global_failures = 0
        return count

    def record_success(self, ip: str) -> None:
        """Успех ничего не сбрасывает (см. описание класса)."""
        _ = ip

    def reset(self) -> None:
        self._failures.clear()
        self._levels.clear()
        self._last_failure.clear()
        self._locked_until.clear()
        self._global_failures = 0
        self._global_locked_until = 0.0
        self._global_level = 0
        self._global_last_failure = 0.0


# ---------------------------------------------------------------------------
# KeepAwakeController (Win32 SetThreadExecutionState)
# ---------------------------------------------------------------------------


class KeepAwakeController:
    """Prevents Windows display and system sleep via SetThreadExecutionState.

    IMPORTANT: Must be called on the long-lived asyncio event loop thread (not
    inside a disposable thread-pool worker), because SetThreadExecutionState is
    per-thread on Windows.
    """

    def __init__(
        self,
        *,
        set_execution_state_fn: Optional[Callable[[int], Any]] = None,
    ) -> None:
        self._set_execution_state_fn = set_execution_state_fn
        self._enabled: bool = False
        self._kernel32: Any = None
        if sys.platform == "win32" and set_execution_state_fn is None:
            self._kernel32 = self._bind_kernel32()

    @staticmethod
    def _bind_kernel32() -> Any:
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
            kernel32.SetThreadExecutionState.restype = wintypes.DWORD
            return kernel32
        except Exception:
            logger.debug(
                "Unable to bind kernel32.SetThreadExecutionState", exc_info=True
            )
            return None

    @property
    def enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, enabled: bool) -> bool:
        """Enable or disable display+system keep-awake state safely."""
        target = bool(enabled)
        flags = (
            ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
            if target
            else ES_CONTINUOUS
        )
        if self._set_execution_state_fn is not None:
            try:
                res = self._set_execution_state_fn(flags)
                if res is False or (
                    isinstance(res, int) and not isinstance(res, bool) and res == 0
                ):
                    if not target:
                        self._enabled = False
                    return False
                self._enabled = target
                return True
            except Exception:
                logger.warning("KeepAwake callback failed", exc_info=True)
                if not target:
                    self._enabled = False
                return False

        if sys.platform == "win32" and self._kernel32 is not None:
            try:
                prev = int(self._kernel32.SetThreadExecutionState(flags))
                if prev == 0:
                    logger.warning(
                        "SetThreadExecutionState(0x%08x) returned 0", flags
                    )
                    if not target:
                        self._enabled = False
                    return False
                self._enabled = target
                return True
            except Exception:
                logger.warning(
                    "SetThreadExecutionState(0x%08x) failed", flags, exc_info=True
                )
                if not target:
                    self._enabled = False
                return False

        self._enabled = target
        return True


# ---------------------------------------------------------------------------
# Bluetooth RFCOMM Framing, Win32 SPP SDP & Server
# ---------------------------------------------------------------------------


def encode_bt_frame(
    kind: int,
    payload: bytes | bytearray | memoryview,
    *,
    max_frame_bytes: int = BT_MAX_FRAME_BYTES,
) -> bytes:
    """Encode a length-prefixed Bluetooth RFCOMM frame.

    Wire format (shared with Android RemotePcBluetoothChannel.kt):
        [4-byte uint32 big-endian payload length][1-byte kind][payload]
    where kind == 0x01 is UTF-8 JSON and kind == 0x02 is raw JPEG bytes.
    """
    if kind not in (BT_FRAME_JSON, BT_FRAME_BINARY):
        raise ValueError(f"Unsupported Bluetooth frame kind: 0x{kind:02x}")
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError("Bluetooth frame payload must be bytes-like")
    data = bytes(payload)
    if len(data) > max_frame_bytes:
        raise ValueError(
            f"Bluetooth frame payload too large: {len(data)} > {max_frame_bytes}"
        )
    return struct.pack(">IB", len(data), kind) + data


def _read_chunk_sync(reader: Any, size: int) -> bytes:
    recv_fn = getattr(reader, "recv", None)
    if callable(recv_fn):
        return bytes(recv_fn(size))
    read_fn = getattr(reader, "read", None)
    if callable(read_fn):
        return bytes(read_fn(size))
    if callable(reader):
        return bytes(reader(size))
    raise TypeError(f"Unsupported Bluetooth frame reader: {type(reader)!r}")


def _read_exact_sync(reader: Any, size: int) -> Optional[bytes]:
    if size <= 0:
        return b""
    buf = bytearray()
    while len(buf) < size:
        chunk = _read_chunk_sync(reader, size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_bt_frame(
    reader: Any,
    *,
    max_frame_bytes: int = BT_MAX_FRAME_BYTES,
) -> Optional[tuple[int, bytes]]:
    """Read one framed message from a synchronous socket/stream reader.

    Returns `(kind, payload)` or `None` on clean EOF. Raises `ValueError` if
    the declared payload length exceeds `max_frame_bytes` or `kind` is invalid.
    """
    header = _read_exact_sync(reader, 5)
    if header is None:
        return None
    length, kind = struct.unpack(">IB", header)
    if length > max_frame_bytes:
        raise ValueError(
            f"Bluetooth frame exceeds max size ({length} > {max_frame_bytes})"
        )
    if kind not in (BT_FRAME_JSON, BT_FRAME_BINARY):
        raise ValueError(f"Unknown Bluetooth frame kind: 0x{kind:02x}")
    if length == 0:
        return (kind, b"")
    payload = _read_exact_sync(reader, length)
    if payload is None:
        return None
    return (kind, payload)


async def _read_exact_async(reader: Any, size: int) -> Optional[bytes]:
    if size <= 0:
        return b""
    readexactly_fn = getattr(reader, "readexactly", None)
    if callable(readexactly_fn) and inspect.iscoroutinefunction(readexactly_fn):
        try:
            return bytes(await readexactly_fn(size))
        except asyncio.IncompleteReadError:
            return None

    async_read = getattr(reader, "recv", None)
    if not (callable(async_read) and inspect.iscoroutinefunction(async_read)):
        async_read = getattr(reader, "read", None)
    if not (callable(async_read) and inspect.iscoroutinefunction(async_read)):
        raise TypeError(f"Reader does not expose async read: {type(reader)!r}")

    buf = bytearray()
    while len(buf) < size:
        chunk = bytes(await async_read(size - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


async def read_bt_frame_async(
    reader: Any,
    *,
    max_frame_bytes: int = BT_MAX_FRAME_BYTES,
) -> Optional[tuple[int, bytes]]:
    """Read one framed message from an async StreamReader or blocking socket."""
    has_async = any(
        callable(getattr(reader, name, None))
        and inspect.iscoroutinefunction(getattr(reader, name))
        for name in ("readexactly", "recv", "read")
    )
    if not has_async:
        return await asyncio.to_thread(
            read_bt_frame, reader, max_frame_bytes=max_frame_bytes
        )

    header = await _read_exact_async(reader, 5)
    if header is None:
        return None
    length, kind = struct.unpack(">IB", header)
    if length > max_frame_bytes:
        raise ValueError(
            f"Bluetooth frame exceeds max size ({length} > {max_frame_bytes})"
        )
    if kind not in (BT_FRAME_JSON, BT_FRAME_BINARY):
        raise ValueError(f"Unknown Bluetooth frame kind: 0x{kind:02x}")
    if length == 0:
        return (kind, b"")
    payload = await _read_exact_async(reader, length)
    if payload is None:
        return None
    return (kind, payload)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid_str(cls, uuid_str: str) -> "_GUID":
        return cls.from_buffer_copy(uuid.UUID(uuid_str).bytes_le)


class _SOCKADDR_BTH(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("addressFamily", ctypes.c_ushort),
        ("btAddr", ctypes.c_uint64),
        ("serviceClassId", _GUID),
        ("port", ctypes.c_ulong),
    ]


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class _CSADDR_INFO(ctypes.Structure):
    _fields_ = [
        ("LocalAddr", _SOCKET_ADDRESS),
        ("RemoteAddr", _SOCKET_ADDRESS),
        ("iSocketType", ctypes.c_int),
        ("iProtocol", ctypes.c_int),
    ]


class _WSAQUERYSETW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("lpszServiceInstanceName", wintypes.LPWSTR),
        ("lpServiceClassId", ctypes.POINTER(_GUID)),
        ("lpVersion", ctypes.c_void_p),
        ("lpszComment", wintypes.LPWSTR),
        ("dwNameSpace", wintypes.DWORD),
        ("lpNSProviderId", ctypes.c_void_p),
        ("lpszContext", wintypes.LPWSTR),
        ("dwNumberOfProtocols", wintypes.DWORD),
        ("lpafpProtocols", ctypes.c_void_p),
        ("lpszQueryString", wintypes.LPWSTR),
        ("dwNumberOfCsAddrs", wintypes.DWORD),
        ("lpcsaBuffer", ctypes.POINTER(_CSADDR_INFO)),
        ("dwOutputFlags", wintypes.DWORD),
        ("lpBlob", ctypes.c_void_p),
    ]


def _parse_bt_addr_int(address: str) -> int:
    clean = str(address or "").strip().replace(":", "").replace("-", "")
    if len(clean) == 12:
        try:
            return int(clean, 16)
        except ValueError:
            return 0
    return 0


class _Win32SppSdpRegistrar:
    """Best-effort Win32 WSASetServiceW SPP SDP advertiser (never fatal)."""

    def __init__(self) -> None:
        self._ws2_32: Any = None
        self._registered: bool = False
        self._keepalive: Optional[tuple[Any, ...]] = None
        self._queryset: Optional[_WSAQUERYSETW] = None

    def register(
        self,
        channel: int,
        local_addr: str = "",
        service_name: str = "AI Work PC Bridge",
        service_uuid: str = SPP_SERVICE_UUID,
    ) -> bool:
        if sys.platform != "win32":
            return False
        self.unregister()
        try:
            ws2_32 = ctypes.WinDLL("ws2_32", use_last_error=True)
            ws2_32.WSASetServiceW.argtypes = [
                ctypes.POINTER(_WSAQUERYSETW),
                ctypes.c_int,
                wintypes.DWORD,
            ]
            ws2_32.WSASetServiceW.restype = ctypes.c_int

            guid = _GUID.from_uuid_str(service_uuid)
            sa = _SOCKADDR_BTH()
            sa.addressFamily = int(getattr(socket, "AF_BLUETOOTH", 32))
            sa.btAddr = _parse_bt_addr_int(local_addr)
            sa.serviceClassId = guid
            sa.port = int(channel)

            sa_ptr = ctypes.cast(ctypes.pointer(sa), ctypes.c_void_p)
            sa_len = ctypes.sizeof(_SOCKADDR_BTH)

            csa = _CSADDR_INFO()
            csa.LocalAddr.lpSockaddr = sa_ptr
            csa.LocalAddr.iSockaddrLength = sa_len
            csa.RemoteAddr.lpSockaddr = sa_ptr
            csa.RemoteAddr.iSockaddrLength = sa_len
            csa.iSocketType = int(socket.SOCK_STREAM)
            csa.iProtocol = int(getattr(socket, "BTPROTO_RFCOMM", 3))

            qs = _WSAQUERYSETW()
            qs.dwSize = ctypes.sizeof(_WSAQUERYSETW)
            qs.lpszServiceInstanceName = service_name
            qs.lpServiceClassId = ctypes.pointer(guid)
            qs.lpszComment = "AI Work Remote PC Bridge (RFCOMM)"
            qs.dwNameSpace = NS_BTH
            qs.dwNumberOfCsAddrs = 1
            qs.lpcsaBuffer = ctypes.pointer(csa)

            rc = int(ws2_32.WSASetServiceW(ctypes.byref(qs), RNRSERVICE_REGISTER, 0))
            if rc == 0:
                self._ws2_32 = ws2_32
                self._queryset = qs
                self._keepalive = (guid, sa, csa, qs)
                self._registered = True
                return True
            logger.debug(
                "WSASetServiceW SPP registration returned %s (err=%s); continuing on RFCOMM channel %s",
                rc,
                ctypes.get_last_error(),
                channel,
            )
            return False
        except Exception:
            logger.debug(
                "SPP SDP registration unavailable; continuing on RFCOMM channel %s",
                channel,
                exc_info=True,
            )
            return False

    def unregister(self) -> None:
        if not self._registered or self._ws2_32 is None or self._queryset is None:
            self._registered = False
            self._keepalive = None
            self._queryset = None
            return
        try:
            self._ws2_32.WSASetServiceW(
                ctypes.byref(self._queryset), RNRSERVICE_DELETE, 0
            )
        except Exception:
            logger.debug("WSASetServiceW SPP unregister failed", exc_info=True)
        finally:
            self._registered = False
            self._keepalive = None
            self._queryset = None


# Winsock ws2bth.h and Linux bluetooth.h socket option values.
_WIN_SO_BTH_ENCRYPT = 0x00000002
_LINUX_SOL_BLUETOOTH = 274
_LINUX_BT_SECURITY = 4
_LINUX_BT_SECURITY_MEDIUM = 2


def _require_rfcomm_encryption(sock: Any) -> bool:
    family = getattr(socket, "AF_BLUETOOTH", None)
    if family is None or getattr(sock, "family", None) != family:
        return False
    try:
        if sys.platform == "win32":
            # Winsock exposes a write-only policy. Setting it before listen
            # makes a successful accept conditional on link encryption.
            sock.setsockopt(socket.BTPROTO_RFCOMM, _WIN_SO_BTH_ENCRYPT, 1)
        elif sys.platform.startswith("linux"):
            sock.setsockopt(
                _LINUX_SOL_BLUETOOTH, _LINUX_BT_SECURITY,
                bytes((_LINUX_BT_SECURITY_MEDIUM, 0)),
            )
        else:
            return False
    except OSError:
        logger.warning("Could not set the RFCOMM encryption policy")
        return False
    return True


def _rfcomm_encryption_status(sock: Any, policy_set: bool) -> Optional[bool]:
    """Fail-closed encryption verdict for one accepted socket.

    Returns True only when link encryption is confirmed enforced, False when
    the socket IS a Bluetooth radio link whose encryption cannot be confirmed
    (the connection must be rejected), or None when the socket is not a
    Bluetooth radio link at all (e.g. a local socketpair in tests — there is
    no radio to encrypt, so the question is not applicable). A peer cannot
    influence the family of a socket accepted from an AF_BLUETOOTH listener,
    so the None escape hatch is unreachable for real radio links.
    """
    family = getattr(socket, "AF_BLUETOOTH", None)
    if family is None or getattr(sock, "family", None) != family:
        return None
    if sys.platform == "win32":
        # The Winsock policy is write-only: once setsockopt succeeded, the
        # stack itself refuses unencrypted peers before accept() completes
        # (WSAEHOSTDOWN). If the policy was never installed, nothing confirms
        # encryption — fail closed instead of serving a plaintext radio link.
        return True if policy_set else False
    if sys.platform.startswith("linux"):
        # BlueZ reports the accepted socket's security policy, not the raw
        # radio state. MEDIUM or higher requires link encryption on accept.
        # A kernel that cannot answer the query cannot confirm encryption —
        # that is a rejection, not an "unknown" pass.
        try:
            security = sock.getsockopt(_LINUX_SOL_BLUETOOTH, _LINUX_BT_SECURITY, 2)
        except OSError:
            return False
        return len(security) == 2 and security[0] >= _LINUX_BT_SECURITY_MEDIUM
    # A Bluetooth socket on a platform whose encryption policy can neither
    # be installed nor verified must not be trusted either.
    return False


class _BluetoothSocketTransport:
    """Async adapter over a blocking RFCOMM (or socketpair) socket."""

    transport_kind = "bluetooth"

    def __init__(
        self,
        sock: Any,
        *,
        max_frame_bytes: int = BT_MAX_FRAME_BYTES,
        encrypted: bool = False,
    ) -> None:
        self._sock = sock
        self.encrypted = encrypted
        self._max_frame_bytes = max_frame_bytes
        self._closed = False
        self._write_lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self._closed

    def _send_all_sync(self, frame: bytes) -> None:
        with self._write_lock:
            if self._closed:
                raise ConnectionResetError("Bluetooth transport closed")
            try:
                self._sock.sendall(frame)
            except OSError:
                self._closed = True
                raise

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self._closed:
            raise ConnectionResetError("Bluetooth transport closed")
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        frame = encode_bt_frame(
            BT_FRAME_JSON, raw, max_frame_bytes=self._max_frame_bytes
        )
        await asyncio.to_thread(self._send_all_sync, frame)

    async def send_bytes(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionResetError("Bluetooth transport closed")
        frame = encode_bt_frame(
            BT_FRAME_BINARY, data, max_frame_bytes=self._max_frame_bytes
        )
        await asyncio.to_thread(self._send_all_sync, frame)

    def _recv_frame_sync(
        self, timeout: Optional[float] = None
    ) -> Optional[tuple[int, bytes]]:
        if self._closed:
            return None
        try:
            if hasattr(self._sock, "settimeout"):
                self._sock.settimeout(timeout)
        except OSError:
            self._closed = True
            return None
        try:
            return read_bt_frame(self._sock, max_frame_bytes=self._max_frame_bytes)
        except (TimeoutError, socket.timeout) as exc:
            raise asyncio.TimeoutError() from exc
        except ValueError:
            raise
        except OSError:
            self._closed = True
            return None

    async def recv_frame(
        self, *, timeout: Optional[float] = None
    ) -> Optional[tuple[int, bytes]]:
        if self._closed:
            return None
        return await asyncio.to_thread(self._recv_frame_sync, timeout)

    def close_sync(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if hasattr(self._sock, "shutdown"):
                self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    async def close(self, *, code: int = 1000, message: bytes = b"") -> None:
        del code, message
        self.close_sync()


class BluetoothRfcommServer:
    """Native Python socket.AF_BLUETOOTH / BTPROTO_RFCOMM server listener."""

    def __init__(
        self,
        *,
        channel: int = DEFAULT_BT_CHANNEL,
        service_name: str = "AI Work PC Bridge",
        on_client: Optional[
            Callable[[_BluetoothSocketTransport, str], Awaitable[None]]
        ] = None,
        socket_factory: Optional[Callable[[], Any]] = None,
        sdp_registrar: Optional[Any] = None,
    ) -> None:
        self.preferred_channel = _clamp_int(channel, 0, 30, DEFAULT_BT_CHANNEL)
        self.service_name = service_name
        self._on_client = on_client
        self._socket_factory = socket_factory
        self._sdp_registrar = (
            sdp_registrar if sdp_registrar is not None else _Win32SppSdpRegistrar()
        )

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server_sock: Optional[Any] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self.actual_channel: Optional[int] = None
        self.local_address: Optional[str] = None
        self.sdp_registered: bool = False
        self.available: bool = False
        self.status_text: str = "Bluetooth: отключён"

    def _candidate_channels(self) -> list[int]:
        channels: list[int] = [self.preferred_channel]
        for ch in BT_FALLBACK_CHANNELS:
            if ch not in channels:
                channels.append(ch)
        return channels

    def _create_rfcomm_socket(self) -> Any:
        if self._socket_factory is not None:
            return self._socket_factory()
        af_bt = getattr(socket, "AF_BLUETOOTH", None)
        bt_rfcomm = getattr(socket, "BTPROTO_RFCOMM", None)
        if af_bt is None or bt_rfcomm is None:
            raise OSError("Python build does not support AF_BLUETOOTH/BTPROTO_RFCOMM")
        return socket.socket(af_bt, socket.SOCK_STREAM, bt_rfcomm)

    def start(self, loop: asyncio.AbstractEventLoop) -> bool:
        """Bind RFCOMM channel (with fallback 4..10) and start accept thread.

        Never raises on unavailable/disabled Bluetooth adapters — degrades
        gracefully so Wi-Fi/Tunnel continues working.
        """
        if self.available and self._server_sock is not None:
            return True

        self._loop = loop
        self._stop_event.clear()

        bind_addr = getattr(
            socket,
            "BDADDR_ANY",
            getattr(socket, "BTADDR_ANY", "00:00:00:00:00:00"),
        )
        last_error: Optional[Exception] = None
        bound_sock: Optional[Any] = None
        bound_addr = ""
        bound_channel: Optional[int] = None

        for ch in self._candidate_channels():
            sock: Optional[Any] = None
            try:
                sock = self._create_rfcomm_socket()
                try:
                    sock.bind((bind_addr, ch))
                except (TypeError, ValueError):
                    if bind_addr != "":
                        sock.bind(("", ch))
                    else:
                        raise
                encryption_required = _require_rfcomm_encryption(sock)
                sock.listen(4)
                sockname = sock.getsockname()
                if isinstance(sockname, tuple) and len(sockname) >= 2:
                    bound_addr = str(sockname[0])
                    bound_channel = int(sockname[1])
                else:
                    bound_channel = ch
                bound_sock = sock
                break
            except OSError as exc:
                last_error = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            except Exception as exc:
                last_error = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                break

        if bound_sock is None or bound_channel is None:
            logger.warning("Bluetooth RFCOMM unavailable: %s", last_error)
            self.available = False
            self.actual_channel = None
            self.local_address = None
            self.sdp_registered = False
            self.status_text = "Bluetooth: недоступен"
            return False

        try:
            bound_sock.settimeout(0.5)
        except OSError:
            pass

        self._server_sock = bound_sock
        self.actual_channel = bound_channel
        self.local_address = bound_addr
        self.available = True

        self.sdp_registered = False
        if self._sdp_registrar is not None:
            try:
                self.sdp_registered = bool(
                    self._sdp_registrar.register(
                        bound_channel,
                        bound_addr,
                        self.service_name,
                        SPP_SERVICE_UUID,
                    )
                )
            except Exception:
                self.sdp_registered = False

        self.status_text = f"Bluetooth RFCOMM: канал {self.actual_channel}"
        logger.info(
            "Bluetooth RFCOMM listening on channel %s (local=%s, spp_sdp=%s)",
            self.actual_channel,
            self.local_address or "any",
            self.sdp_registered,
        )

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            args=(encryption_required,),
            name="PcBridgeBtAccept",
            daemon=True,
        )
        self._accept_thread.start()
        return True

    def _accept_loop(self, encryption_required: bool) -> None:
        while not self._stop_event.is_set():
            sock = self._server_sock
            if sock is None:
                break
            try:
                client_sock, peer = sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError as exc:
                # Winsock rejects a peer that cannot establish encryption with
                # WSAEHOSTDOWN. Keep listening for other peers.
                if encryption_required and getattr(exc, "winerror", None) == 10064:
                    continue
                break
            except Exception:
                logger.debug("Bluetooth accept loop error", exc_info=True)
                continue

            if self._stop_event.is_set() or self._loop is None or self._loop.is_closed():
                try:
                    client_sock.close()
                except OSError:
                    pass
                break

            if isinstance(peer, tuple) and peer:
                peer_id = f"bt:{peer[0]}"
            else:
                peer_id = "bt:unknown"

            # Fail closed: a Bluetooth radio link without confirmed encryption
            # is refused. None means the socket is not a radio link at all
            # (test socketpair); only explicit confirmation marks it encrypted.
            encrypted = _rfcomm_encryption_status(client_sock, encryption_required)
            transport = _BluetoothSocketTransport(client_sock, encrypted=encrypted is True)
            if encrypted is False or self._on_client is None:
                if encrypted is False:
                    logger.info(
                        "Bluetooth client %s rejected: link encryption is not enforced",
                        peer_id,
                    )
                transport.close_sync()
                continue

            try:
                fut = asyncio.run_coroutine_threadsafe(
                    self._on_client(transport, peer_id),
                    self._loop,
                )

                def _log_exc(f: Any) -> None:
                    try:
                        exc = f.exception()
                        if exc is not None and not isinstance(
                            exc, asyncio.CancelledError
                        ):
                            logger.debug("Bluetooth client handler failed: %s", exc)
                    except Exception:
                        pass

                fut.add_done_callback(_log_exc)
            except RuntimeError:
                transport.close_sync()
                break

    def stop(self) -> None:
        self._stop_event.set()
        if self._sdp_registrar is not None:
            try:
                self._sdp_registrar.unregister()
            except Exception:
                pass
        sock = self._server_sock
        self._server_sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._accept_thread
        self._accept_thread = None
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=1.5)
        self.available = False
        self.actual_channel = None
        self.local_address = None
        self.sdp_registered = False
        self.status_text = "Bluetooth: отключён"


# ---------------------------------------------------------------------------
# Desktop security state, hardware health, and power actions
# ---------------------------------------------------------------------------


class DesktopStateDetector:
    """Honest Windows UAC / secure-desktop / UIPI probe with safe fallbacks."""

    def is_bridge_elevated(self) -> bool:
        if sys.platform == "win32":
            try:
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                logger.debug("Unable to determine Windows administrator state", exc_info=True)
                return False
        geteuid = getattr(os, "geteuid", None)
        if callable(geteuid):
            try:
                return geteuid() == 0
            except Exception:
                logger.debug("Unable to determine POSIX effective user", exc_info=True)
        return False

    def is_secure_desktop(self) -> bool:
        if sys.platform != "win32":
            return False
        desktop_handle: int | None = None
        user32: Any = None
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            dword_ptr = ctypes.POINTER(wintypes.DWORD)
            user32.OpenInputDesktop.argtypes = [
                wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
            ]
            user32.OpenInputDesktop.restype = ctypes.c_void_p
            user32.GetUserObjectInformationW.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                wintypes.DWORD, dword_ptr,
            ]
            user32.GetUserObjectInformationW.restype = wintypes.BOOL
            user32.CloseDesktop.argtypes = [ctypes.c_void_p]
            user32.CloseDesktop.restype = wintypes.BOOL

            ctypes.set_last_error(0)
            desktop_handle = user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
            if not desktop_handle:
                # Access denied (5) here means the UAC/Winlogon secure desktop is active.
                last_error = ctypes.get_last_error()
                return last_error in (0, ERROR_ACCESS_DENIED)
            name_buffer = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD(0)
            ok = user32.GetUserObjectInformationW(
                desktop_handle, UOI_NAME, name_buffer,
                ctypes.sizeof(name_buffer), ctypes.byref(needed),
            )
            if not ok:
                return True
            return name_buffer.value.casefold() != "default"
        except Exception:
            logger.debug("Unable to inspect the input desktop", exc_info=True)
            return False
        finally:
            if desktop_handle and user32 is not None:
                try:
                    user32.CloseDesktop(desktop_handle)
                except Exception:
                    logger.debug("CloseDesktop failed", exc_info=True)

    def is_foreground_elevated(self) -> bool:
        if sys.platform != "win32" or self.is_bridge_elevated():
            return False
        process_handle: int | None = None
        token_handle: int | None = None
        kernel32: Any = None
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            dword_ptr = ctypes.POINTER(wintypes.DWORD)

            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, dword_ptr]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = wintypes.BOOL
            advapi32.OpenProcessToken.argtypes = [
                ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            advapi32.GetTokenInformation.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                wintypes.DWORD, dword_ptr,
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL

            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return False
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value == 0 or pid.value == os.getpid():
                return False

            ctypes.set_last_error(0)
            process_handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value
            )
            if not process_handle:
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED

            token_value = ctypes.c_void_p()
            ctypes.set_last_error(0)
            if not advapi32.OpenProcessToken(
                process_handle, TOKEN_QUERY, ctypes.byref(token_value)
            ):
                # On Windows 10/11, OpenProcess(QUERY_LIMITED) succeeds for an
                # elevated foreground process, and OpenProcessToken fails with
                # ERROR_ACCESS_DENIED (5) — meaning UIPI will block our input.
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED
            token_handle = token_value.value
            elevation = wintypes.DWORD(0)
            returned = wintypes.DWORD(0)
            ok = advapi32.GetTokenInformation(
                token_handle, TOKEN_ELEVATION, ctypes.byref(elevation),
                ctypes.sizeof(elevation), ctypes.byref(returned),
            )
            return bool(ok and elevation.value)
        except Exception:
            logger.debug("Unable to inspect foreground process elevation", exc_info=True)
            return False
        finally:
            if token_handle and kernel32 is not None:
                try:
                    kernel32.CloseHandle(token_handle)
                except Exception:
                    logger.debug("CloseHandle(token) failed", exc_info=True)
            if process_handle and kernel32 is not None:
                try:
                    kernel32.CloseHandle(process_handle)
                except Exception:
                    logger.debug("CloseHandle(process) failed", exc_info=True)


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("Reserved1", ctypes.c_ubyte),
        ("BatteryLifeTime", wintypes.DWORD),
        ("BatteryFullLifeTime", wintypes.DWORD),
    ]


class SystemHealthCollector:
    """Collect real laptop health without ever inventing missing sensor data."""

    _VALID_TEMPERATURE_SOURCES = {"lhm", "ohm", "wmi_acpi", "sysfs", "unavailable"}

    def __init__(
        self,
        *,
        platform: Optional[str] = None,
        cpu_times_provider: Optional[Callable[[], tuple[int, int]]] = None,
        memory_provider: Optional[Callable[[], tuple[int, int]]] = None,
        power_status_provider: Optional[
            Callable[[], tuple[Optional[int], Optional[bool], Optional[bool]]]
        ] = None,
        temperature_provider: Optional[Callable[[], tuple[Optional[float], str]]] = None,
        uptime_provider: Optional[Callable[[], int]] = None,
        wmi_runner: Optional[Callable[..., Any]] = None,
        thermal_cache_seconds: float = 8.0,
        thermal_unavailable_base_seconds: float = 300.0,
        thermal_unavailable_max_seconds: float = 900.0,
        proc_stat_path: str | Path | None = None,
        meminfo_path: str | Path | None = None,
        uptime_path: str | Path | None = None,
        power_supply_root: str | Path | None = None,
        thermal_root: str | Path | None = None,
    ) -> None:
        self._platform = platform or sys.platform
        self._cpu_times_provider = cpu_times_provider
        self._memory_provider = memory_provider
        self._power_status_provider = power_status_provider
        self._temperature_provider = temperature_provider
        self._uptime_provider = uptime_provider
        self._wmi_runner = wmi_runner
        self._thermal_cache_seconds = max(
            0.0, self._finite_float(thermal_cache_seconds, 8.0)
        )
        self._thermal_unavailable_base_seconds = max(
            self._thermal_cache_seconds,
            max(0.0, self._finite_float(thermal_unavailable_base_seconds, 300.0)),
        )
        self._thermal_unavailable_max_seconds = max(
            self._thermal_unavailable_base_seconds,
            max(0.0, self._finite_float(thermal_unavailable_max_seconds, 900.0)),
        )
        self._proc_stat_path = Path(proc_stat_path or "/proc/stat")
        self._meminfo_path = Path(meminfo_path or "/proc/meminfo")
        self._uptime_path = Path(uptime_path or "/proc/uptime")
        self._power_supply_root = Path(power_supply_root or "/sys/class/power_supply")
        self._thermal_root = Path(thermal_root or "/sys/class/thermal")
        self._last_cpu_times: tuple[int, int] | None = None
        self._temperature_cache: tuple[Optional[float], str] = (None, "unavailable")
        self._temperature_cache_until = 0.0
        self._consecutive_temp_failures: int = 0
        self._lock = threading.Lock()

    @staticmethod
    def _finite_float(value: Any, default: float = 0.0) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return default
        return number if math.isfinite(number) else default

    @staticmethod
    def _valid_temperature(value: Any) -> Optional[float]:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(number) or number < 5.0 or number > 125.0:
            return None
        return number

    @staticmethod
    def _filetime_ticks(value: _FILETIME) -> int:
        return (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)

    def _windows_cpu_times(self) -> tuple[int, int]:
        idle = _FILETIME()
        kernel = _FILETIME()
        user = _FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            raise OSError("GetSystemTimes failed")
        idle_ticks = self._filetime_ticks(idle)
        total_ticks = self._filetime_ticks(kernel) + self._filetime_ticks(user)
        return idle_ticks, total_ticks

    def _linux_cpu_times(self) -> tuple[int, int]:
        first = self._proc_stat_path.read_text(encoding="ascii").splitlines()[0]
        parts = first.split()
        if not parts or parts[0] != "cpu" or len(parts) < 5:
            raise ValueError("Unexpected /proc/stat format")
        values = [int(part) for part in parts[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return idle, sum(values)

    def _cpu_percent_from_times(self, provider: Callable[[], tuple[int, int]]) -> float:
        idle, total = provider()
        current = (max(0, int(idle)), max(0, int(total)))
        previous = self._last_cpu_times
        self._last_cpu_times = current
        if previous is None:
            return 0.0
        idle_delta = current[0] - previous[0]
        total_delta = current[1] - previous[1]
        if total_delta <= 0 or idle_delta < 0 or idle_delta > total_delta:
            return 0.0
        return max(0.0, min(100.0, (1.0 - idle_delta / total_delta) * 100.0))

    @staticmethod
    def _psutil_cpu_percent() -> float:
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            return 0.0
        try:
            value = float(psutil.cpu_percent(interval=None))
        except Exception:
            logger.debug("psutil cpu_percent failed", exc_info=True)
            return 0.0
        return max(0.0, min(100.0, value)) if math.isfinite(value) else 0.0

    def _read_cpu_percent(self) -> float:
        provider: Optional[Callable[[], tuple[int, int]]] = self._cpu_times_provider
        if provider is None:
            if self._platform == "win32":
                provider = self._windows_cpu_times
            elif self._platform.startswith("linux"):
                provider = self._linux_cpu_times
        if provider is not None:
            try:
                return self._cpu_percent_from_times(provider)
            except Exception:
                logger.debug("Native CPU time provider failed", exc_info=True)
        return self._psutil_cpu_percent()

    def _windows_memory(self) -> tuple[int, int]:
        status = _MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed")
        total = int(status.ullTotalPhys)
        available = int(status.ullAvailPhys)
        return max(0, total - available), total

    def _linux_memory(self) -> tuple[int, int]:
        values: dict[str, int] = {}
        for line in self._meminfo_path.read_text(encoding="ascii").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].rstrip(":") in {"MemTotal", "MemAvailable"}:
                values[parts[0].rstrip(":")] = int(parts[1]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", 0)
        if total <= 0:
            raise ValueError("MemTotal is unavailable")
        return max(0, total - available), total

    @staticmethod
    def _psutil_memory() -> tuple[int, int]:
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            return 0, 0
        try:
            memory = psutil.virtual_memory()
            return int(memory.used), int(memory.total)
        except Exception:
            logger.debug("psutil virtual_memory failed", exc_info=True)
            return 0, 0

    def _read_memory(self) -> tuple[int, int]:
        provider = self._memory_provider
        if provider is None:
            if self._platform == "win32":
                provider = self._windows_memory
            elif self._platform.startswith("linux"):
                provider = self._linux_memory
        if provider is not None:
            try:
                used, total = provider()
                return max(0, int(used)), max(0, int(total))
            except Exception:
                logger.debug("Native memory provider failed", exc_info=True)
        return self._psutil_memory()

    def _windows_power_status(self) -> tuple[Optional[int], Optional[bool], Optional[bool]]:
        status = _SYSTEM_POWER_STATUS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            raise OSError("GetSystemPowerStatus failed")
        if status.ACLineStatus == 0:
            on_ac: Optional[bool] = False
        elif status.ACLineStatus == 1:
            on_ac = True
        else:
            on_ac = None

        no_battery = bool(status.BatteryFlag & 128)
        unknown_battery = status.BatteryFlag == 255
        if no_battery or unknown_battery or status.BatteryLifePercent == 255:
            battery_percent: Optional[int] = None
        else:
            battery_percent = max(0, min(100, int(status.BatteryLifePercent)))
        if no_battery or unknown_battery:
            is_charging: Optional[bool] = None
        else:
            is_charging = bool(status.BatteryFlag & 8)
        return battery_percent, on_ac, is_charging

    @staticmethod
    def _read_power_supply_text(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""

    def _linux_power_status(self) -> tuple[Optional[int], Optional[bool], Optional[bool]]:
        root = self._power_supply_root
        if not root.is_dir():
            return None, None, None
        battery_percent: Optional[int] = None
        is_charging: Optional[bool] = None
        ac_values: list[bool] = []
        for supply in sorted(root.iterdir(), key=lambda item: item.name):
            if not supply.is_dir():
                continue
            supply_type = self._read_power_supply_text(supply / "type").casefold()
            online_raw = self._read_power_supply_text(supply / "online")
            if online_raw in {"0", "1"} and supply_type != "battery":
                ac_values.append(online_raw == "1")
            if supply_type == "battery" and battery_percent is None:
                capacity_raw = self._read_power_supply_text(supply / "capacity")
                try:
                    capacity = int(capacity_raw)
                    battery_percent = capacity if 0 <= capacity <= 100 else None
                except ValueError:
                    battery_percent = None
                status = self._read_power_supply_text(supply / "status").casefold()
                is_charging = status == "charging"
        on_ac = any(ac_values) if ac_values else None
        return battery_percent, on_ac, is_charging

    @staticmethod
    def _psutil_power_status() -> tuple[Optional[int], Optional[bool], Optional[bool]]:
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            return None, None, None
        try:
            battery = psutil.sensors_battery()
        except Exception:
            logger.debug("psutil sensors_battery failed", exc_info=True)
            return None, None, None
        if battery is None:
            return None, None, None
        try:
            percent = int(round(float(battery.percent)))
        except (TypeError, ValueError):
            percent = None
        if percent is not None and not 0 <= percent <= 100:
            percent = None
        plugged = bool(battery.power_plugged) if battery.power_plugged is not None else None
        # psutil knows whether AC is attached, but not whether the battery is
        # actively charging; None is the honest value instead of a guessed one.
        return percent, plugged, None

    def _read_power_status(self) -> tuple[Optional[int], Optional[bool], Optional[bool]]:
        provider = self._power_status_provider
        if provider is None:
            if self._platform == "win32":
                provider = self._windows_power_status
            elif self._platform.startswith("linux"):
                provider = self._linux_power_status
        if provider is not None:
            try:
                return provider()
            except Exception:
                logger.debug("Native power-status provider failed", exc_info=True)
        return self._psutil_power_status()

    @staticmethod
    def _wmi_temperature_command() -> list[str]:
        script = r"""
function Write-TempValue($prefix, $value) {
  try {
    if ($null -ne $value) {
      $number = [double]$value
      [Console]::Out.WriteLine($prefix + ":" + $number.ToString([Globalization.CultureInfo]::InvariantCulture))
    }
  } catch {}
}
try {
  Get-CimInstance -Namespace 'root\LibreHardwareMonitor' -ClassName 'Sensor' -ErrorAction Stop |
    Where-Object { $_.SensorType -eq 'Temperature' } |
    ForEach-Object { Write-TempValue 'LHM' $_.Value }
} catch {}
try {
  Get-CimInstance -Namespace 'root\OpenHardwareMonitor' -ClassName 'Sensor' -ErrorAction Stop |
    Where-Object { $_.SensorType -eq 'Temperature' } |
    ForEach-Object { Write-TempValue 'OHM' $_.Value }
} catch {}
try {
  Get-CimInstance -Namespace 'root\WMI' -ClassName 'MSAcpi_ThermalZoneTemperature' -ErrorAction Stop |
    ForEach-Object { Write-TempValue 'ACPI' $_.CurrentTemperature }
} catch {}
"""
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        return [
            "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
            "Bypass", "-EncodedCommand", encoded,
        ]

    @staticmethod
    def _parse_wmi_temperature_output(output: str) -> tuple[Optional[float], str]:
        values: dict[str, list[float]] = {"LHM": [], "OHM": [], "ACPI": []}
        for raw_line in output.splitlines():
            line = raw_line.strip()
            prefix, separator, raw_value = line.partition(":")
            if not separator or prefix not in values:
                continue
            try:
                number = float(raw_value.strip())
            except ValueError:
                continue
            if prefix == "ACPI":
                number = number / 10.0 - 273.15
            valid = SystemHealthCollector._valid_temperature(number)
            if valid is not None:
                values[prefix].append(valid)
        for prefix, source in (("LHM", "lhm"), ("OHM", "ohm"), ("ACPI", "wmi_acpi")):
            if values[prefix]:
                return max(values[prefix]), source
        return None, "unavailable"

    def _windows_temperature(self) -> tuple[Optional[float], str]:
        runner = self._wmi_runner or subprocess.run
        kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "timeout": 2.5,
            "check": False,
        }
        if self._wmi_runner is None:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            result = runner(self._wmi_temperature_command(), **kwargs)
        except Exception:
            logger.debug("WMI temperature probe failed", exc_info=True)
            return None, "unavailable"
        raw_output = getattr(result, "stdout", "") or ""
        if isinstance(raw_output, bytes):
            output = raw_output.decode("utf-8", errors="replace")
        else:
            output = str(raw_output)
        return self._parse_wmi_temperature_output(output)

    def _linux_temperature(self) -> tuple[Optional[float], str]:
        readings: list[float] = []
        try:
            paths = sorted(self._thermal_root.glob("thermal_zone*/temp"))
        except OSError:
            paths = []
        for path in paths:
            try:
                raw = path.read_text(encoding="ascii").strip()
                value = float(raw) / 1000.0
            except (OSError, ValueError):
                continue
            valid = self._valid_temperature(value)
            if valid is not None:
                readings.append(valid)
        if readings:
            return max(readings), "sysfs"
        return None, "unavailable"

    def _unavailable_temperature_cache_ttl(self) -> float:
        if self._consecutive_temp_failures <= 1:
            return self._thermal_cache_seconds
        if self._consecutive_temp_failures == 2:
            return max(
                self._thermal_cache_seconds,
                self._thermal_unavailable_base_seconds,
            )
        if self._consecutive_temp_failures == 3:
            return min(
                self._thermal_unavailable_max_seconds,
                self._thermal_unavailable_base_seconds * 2.0,
            )
        return self._thermal_unavailable_max_seconds

    def _read_temperature(self) -> tuple[Optional[float], str]:
        now = time.monotonic()
        with self._lock:
            if now < self._temperature_cache_until:
                return self._temperature_cache
        provider = self._temperature_provider
        if provider is None:
            if self._platform == "win32":
                provider = self._windows_temperature
            elif self._platform.startswith("linux"):
                provider = self._linux_temperature
        temperature: Optional[float] = None
        source = "unavailable"
        if provider is not None:
            try:
                raw_temperature, raw_source = provider()
                temperature = self._valid_temperature(raw_temperature)
                if temperature is not None and raw_source in self._VALID_TEMPERATURE_SOURCES - {"unavailable"}:
                    source = raw_source
            except Exception:
                logger.debug("Temperature provider failed", exc_info=True)
        with self._lock:
            if temperature is not None:
                self._consecutive_temp_failures = 0
                cache_ttl = self._thermal_cache_seconds
            else:
                self._consecutive_temp_failures += 1
                cache_ttl = self._unavailable_temperature_cache_ttl()
            self._temperature_cache = (temperature, source)
            self._temperature_cache_until = time.monotonic() + cache_ttl
            return self._temperature_cache

    def _windows_uptime(self) -> int:
        kernel32 = ctypes.windll.kernel32
        get_tick_count64 = getattr(kernel32, "GetTickCount64", None)
        if callable(get_tick_count64):
            get_tick_count64.restype = ctypes.c_uint64
            return max(0, int(get_tick_count64()) // 1000)
        kernel32.GetTickCount.restype = wintypes.DWORD
        return max(0, int(kernel32.GetTickCount()) // 1000)

    def _linux_uptime(self) -> int:
        raw = self._uptime_path.read_text(encoding="ascii").split()[0]
        return max(0, int(float(raw)))

    def _read_uptime(self) -> int:
        provider = self._uptime_provider
        if provider is None:
            if self._platform == "win32":
                provider = self._windows_uptime
            elif self._platform.startswith("linux"):
                provider = self._linux_uptime
        if provider is None:
            return 0
        try:
            return max(0, int(provider()))
        except Exception:
            logger.debug("Uptime provider failed", exc_info=True)
            return 0

    @staticmethod
    def _advisory(
        *,
        temperature_c: Optional[float],
        battery_percent: Optional[int],
        on_ac_power: Optional[bool],
        cpu_percent: float,
        ram_percent: float,
    ) -> tuple[str, str]:
        if temperature_c is not None and temperature_c >= 90:
            return "critical", "critical_temp"
        if battery_percent is not None and battery_percent <= 10 and on_ac_power is False:
            return "critical", "critical_battery"
        if temperature_c is not None and temperature_c >= 80:
            return "warn", "high_temp"
        if battery_percent is not None and battery_percent <= 20 and on_ac_power is False:
            return "warn", "low_battery"
        if cpu_percent >= 92 or ram_percent >= 92:
            return "warn", "high_load"
        return "ok", "ok"

    def collect(self) -> dict[str, Any]:
        """Return the exact wire schema; unavailable sensors stay honestly empty."""
        with self._lock:
            try:
                cpu_percent = self._read_cpu_percent()
            except Exception:
                logger.debug("CPU collection failed", exc_info=True)
                cpu_percent = 0.0
        try:
            ram_used, ram_total = self._read_memory()
        except Exception:
            logger.debug("Memory collection failed", exc_info=True)
            ram_used, ram_total = 0, 0
        try:
            battery_percent, on_ac_power, is_charging = self._read_power_status()
        except Exception:
            logger.debug("Power-status collection failed", exc_info=True)
            battery_percent, on_ac_power, is_charging = None, None, None
        try:
            temperature_c, temperature_source = self._read_temperature()
        except Exception:
            logger.debug("Temperature collection failed", exc_info=True)
            temperature_c, temperature_source = None, "unavailable"
        uptime_seconds = self._read_uptime()

        cpu_percent = max(0.0, min(100.0, self._finite_float(cpu_percent)))
        ram_total = max(0, int(ram_total))
        ram_used = max(0, min(int(ram_used), ram_total if ram_total else int(ram_used)))
        ram_percent = (ram_used / ram_total * 100.0) if ram_total > 0 else 0.0
        ram_percent = max(0.0, min(100.0, ram_percent))
        if battery_percent is not None:
            try:
                battery_percent = int(round(float(battery_percent)))
            except (TypeError, ValueError):
                battery_percent = None
            if battery_percent is not None and not 0 <= battery_percent <= 100:
                battery_percent = None
        on_ac_power = on_ac_power if type(on_ac_power) is bool else None
        is_charging = is_charging if type(is_charging) is bool else None
        temperature_c = self._valid_temperature(temperature_c)
        if temperature_c is None or temperature_source not in self._VALID_TEMPERATURE_SOURCES:
            temperature_source = "unavailable"
        advisory_level, advisory = self._advisory(
            temperature_c=temperature_c,
            battery_percent=battery_percent,
            on_ac_power=on_ac_power,
            cpu_percent=cpu_percent,
            ram_percent=ram_percent,
        )
        gib = 1024.0 ** 3
        return {
            "cpu_percent": round(cpu_percent, 2),
            "ram_percent": round(ram_percent, 2),
            "ram_used_gb": round(ram_used / gib, 2),
            "ram_total_gb": round(ram_total / gib, 2),
            "battery_percent": battery_percent,
            "on_ac_power": on_ac_power,
            "is_charging": is_charging,
            "temperature_c": temperature_c,
            "temperature_source": temperature_source,
            "uptime_seconds": max(0, int(uptime_seconds)),
            "advisory_level": advisory_level,
            "advisory": advisory,
        }


def _run_power_command(command: list[str], action: str) -> tuple[bool, str]:
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": 5.0,
        "check": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(command, **kwargs)
    except Exception as exc:
        logger.warning("Power action %s failed to start: %s", action, exc)
        return False, str(exc)[:240]
    raw_output = result.stderr or result.stdout or b""
    if isinstance(raw_output, bytes):
        output = raw_output.decode("utf-8", errors="replace").strip()
    else:
        output = str(raw_output).strip()
    message = output[:240] if output else f"{action} command exited with {result.returncode}"
    return result.returncode == 0, message


def default_power_runner(action: str) -> tuple[bool, str]:
    """Execute one explicitly confirmed OS power action without a shell."""
    if sys.platform == "win32":
        try:
            if action == "lock":
                user32 = ctypes.windll.user32
                user32.LockWorkStation.argtypes = []
                user32.LockWorkStation.restype = wintypes.BOOL
                ok = bool(user32.LockWorkStation())
                return ok, "LockWorkStation accepted" if ok else "LockWorkStation failed"
            if action == "sleep":
                powrprof = ctypes.windll.powrprof
                powrprof.SetSuspendState.argtypes = [
                    wintypes.BOOL, wintypes.BOOL, wintypes.BOOL,
                ]
                powrprof.SetSuspendState.restype = wintypes.BOOLEAN
                ok = bool(powrprof.SetSuspendState(False, False, False))
                return ok, "Sleep requested" if ok else "SetSuspendState failed"
        except Exception as exc:
            logger.warning("Windows power action %s failed: %s", action, exc)
            return False, str(exc)[:240]
        if action in ("shutdown", "restart"):
            flag = "/s" if action == "shutdown" else "/r"
            return _run_power_command(["shutdown", flag, "/t", "5"], action)
        return False, f"Unsupported power action: {action}"

    if sys.platform.startswith("linux"):
        commands = {
            "lock": ["loginctl", "lock-session"],
            "sleep": ["systemctl", "suspend"],
            "shutdown": ["systemctl", "poweroff"],
            "restart": ["systemctl", "reboot"],
        }
        command = commands.get(action)
        if command is None:
            return False, f"Unsupported power action: {action}"
        return _run_power_command(command, action)
    return False, f"Power actions are unsupported on {sys.platform}"


# ---------------------------------------------------------------------------
# PcBridgeServer
# ---------------------------------------------------------------------------


@dataclass
class ServerStatus:
    running: bool
    pin: str
    lan_ip: str
    port: int
    discovery_port: Optional[int]
    connected_clients: list[str] = field(default_factory=list)
    keep_awake: bool = False
    local_keep_awake: bool = False
    bt_channel: Optional[int] = None
    bt_sdp_registered: bool = False
    bt_status: str = "Bluetooth: отключён"
    host_name: str = ""
    tls_port: int = 0
    tls_fingerprint: str = ""
    tls_display: str = ""
    clipboard_audit: str = ""

    @property
    def quick_code(self) -> str:
        if self.tls_port and self.tls_fingerprint:
            return format_quick_code(
                self.lan_ip,
                self.port,
                self.pin,
                tls_port=self.tls_port,
                tls_fingerprint=self.tls_fingerprint,
            )
        return format_quick_code(self.lan_ip, self.port, self.pin)


_TERMINAL_NAMES = {
    "cmd", "powershell", "pwsh", "windowsterminal", "windowsterminalpreview",
    "bash", "wsl", "wslhost", "conhost", "wt", "gnome-terminal", "gnome-terminal-server",
    "konsole", "xterm", "alacritty", "kitty", "wezterm", "xfce4-terminal",
}
_TERMINAL_TITLE = re.compile(
    r"\b(?:command prompt|windows terminal|powershell|pwsh|cmd|bash|wsl|conhost|terminal|xterm)\b",
    re.IGNORECASE,
)
_SENSITIVE_FOREGROUND = re.compile(
    r"(?:password|passwd|credential|1password|bitwarden|keepass|lastpass|dashlane|"
    r"authenticator|парол|удостоверен)",
    re.IGNORECASE,
)
_FRAME_SIG_RE = re.compile(r"^[0-9a-fA-F]{8,128}$")
_DESTRUCTIVE_SHELL = re.compile(
    r"\b(?:rm|del|erase|rmdir|rd|remove-item|clear-disk|format-volume|format|diskpart|"
    r"mkfs(?:\.\w+)?|dd|shutdown|reboot|poweroff)(?=$|[\s;&|])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ServerSecurityPolicy:
    """Input restrictions supplied by an authenticated client for its session."""

    blocked_apps: tuple[str, ...] = ()
    blocked_keywords: tuple[str, ...] = ()
    permission_level: str = "auto"

    @classmethod
    def from_payload(cls, payload: Any) -> ServerSecurityPolicy:
        if not isinstance(payload, dict):
            raise ValueError("security_policy must be an object")
        level = payload.get("permission_level", "auto")
        if level not in ("strict", "auto", "full"):
            raise ValueError("permission_level must be strict, auto or full")

        def terms(name: str) -> tuple[str, ...]:
            items = payload.get(name, [])
            if not isinstance(items, list) or len(items) > 256 or any(
                not isinstance(item, str) or len(item) > 256 for item in items
            ):
                raise ValueError(f"{name} must be a list of up to 256 short strings")
            return tuple(item.strip().casefold() for item in items if item.strip())

        return cls(terms("blocked_apps"), terms("blocked_keywords"), level)

    def blocks(
        self, title: str, process: str, text: str, *, terminal: bool, confirmed: bool
    ) -> bool:
        if self.blocks_app(title, process):
            return True
        folded = text.casefold()
        return any(word in folded for word in self.blocked_keywords) or (
            terminal and not confirmed and _DESTRUCTIVE_SHELL.search(text) is not None
        )

    def blocks_app(self, title: str, process: str) -> bool:
        title, process = title.casefold(), process.casefold()
        return any(app in title or app in process for app in self.blocked_apps)

    @classmethod
    def merge_monotonic(
        cls,
        current: ServerSecurityPolicy | None,
        incoming: ServerSecurityPolicy,
    ) -> ServerSecurityPolicy:
        """Tighten policy monotonically within a session; never drop prior restrictions."""
        if current is None:
            return incoming
        rank = {"strict": 0, "auto": 1, "full": 2}
        level = (
            current.permission_level
            if rank[current.permission_level] <= rank[incoming.permission_level]
            else incoming.permission_level
        )
        apps = tuple(dict.fromkeys((*current.blocked_apps, *incoming.blocked_apps)))[:256]
        keywords = tuple(
            dict.fromkeys((*current.blocked_keywords, *incoming.blocked_keywords))
        )[:256]
        return cls(apps, keywords, level)


class OdpSandboxFileStore:
    """Read and atomically replace regular files in the flat ODP drop directory."""

    _filename = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}")
    _device_name = re.compile(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", re.IGNORECASE)
    _credential_names = frozenset({
        "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys",
        "credentials", "secrets", "passwords",
    })
    _credential_extensions = frozenset({
        ".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".ppk", ".env",
    })

    def __init__(self, drop_dir: Optional[Path] = None) -> None:
        if drop_dir is None:
            drop_dir = Path.home() / ODP_DROP_DIR_NAME
        self.drop_dir = drop_dir.absolute()
        self._hash_cache: OrderedDict[tuple[int, int, int, int, int], str] = OrderedDict()
        self._hash_cache_lock = threading.Lock()
        # Only POSIX st_ctime is the unforgeable metadata-change time.
        # Everywhere else (notably Windows, where st_ctime is the creation
        # time) the digest is recomputed from the bytes on every request.
        self._hash_cache_enabled = os.name == "posix"

    @classmethod
    def sanitize_filename(cls, raw_name: Any) -> str:
        if (
            not isinstance(raw_name, str)
            or not 1 <= len(raw_name) <= ODP_MAX_FILENAME_CHARS
            or ".." in raw_name
            or raw_name.endswith((".", " "))
            or not cls._filename.fullmatch(raw_name)
        ):
            raise ValueError("Invalid file name; use a safe ASCII basename.")
        stem = raw_name.partition(".")[0].rstrip().lower()
        if cls._device_name.fullmatch(stem):
            raise ValueError("Reserved device names are blocked.")
        if stem in cls._credential_names or Path(raw_name).suffix.lower() in cls._credential_extensions:
            raise ValueError("Credential file names are blocked.")
        return raw_name

    def _ensure_safe_drop_dir(self, *, create: bool = False) -> Path:
        expected = Path(os.path.realpath(self.drop_dir.parent)) / self.drop_dir.name
        if self.drop_dir.is_symlink() or Path(os.path.realpath(self.drop_dir)) != expected:
            raise ValueError("The drop directory must not be a link.")
        if create:
            expected.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.drop_dir.is_symlink() or Path(os.path.realpath(self.drop_dir)) != expected:
                raise ValueError("The drop directory changed during access.")
        if not expected.is_dir():
            raise FileNotFoundError("The drop directory is unavailable.")
        return expected

    def _resolve_safe_target(self, name: str, *, create: bool = False) -> Path:
        name = self.sanitize_filename(name)
        real_drop = self._ensure_safe_drop_dir(create=create)
        target = real_drop / name
        if os.path.islink(target):
            raise ValueError("Symbolic links are blocked.")
        real_target = Path(os.path.realpath(target))
        if (
            Path(os.path.commonpath([real_drop, real_target])) != real_drop
            or real_target.parent != real_drop
        ):
            raise ValueError("The file must be inside the drop directory.")
        return target

    def list_files(self) -> list[dict[str, Any]]:
        try:
            drop_dir = self._ensure_safe_drop_dir(create=False)
        except FileNotFoundError:
            if self.drop_dir.exists():
                raise
            return []
        entries: list[dict[str, Any]] = []
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        scanned = 0
        with os.scandir(drop_dir) as children:
            for entry in children:
                scanned += 1
                if scanned > 2000:
                    break
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    safe_name = self.sanitize_filename(name)
                except ValueError:
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    info = os.lstat(entry.path)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if reparse_point and int(getattr(info, "st_file_attributes", 0)) & reparse_point:
                    continue
                if info.st_nlink > 1:
                    continue
                size = int(info.st_size)
                if size > ODP_MAX_FILE_BYTES:
                    continue
                entries.append({
                    "name": safe_name,
                    "size_bytes": size,
                    "modified_ms": int(info.st_mtime_ns // 1_000_000),
                })
        entries.sort(
            key=lambda item: (-item["modified_ms"], item["name"].lower(), item["name"])
        )
        return entries[:200]

    @staticmethod
    def _hash_cache_key(info: os.stat_result) -> tuple[int, int, int, int, int]:
        # Threat-model note (security audit): a digest keyed only on
        # (dev, ino, mtime, size) goes stale when bytes are rewritten in
        # place with the mtime forged back. st_ctime closes that hole on
        # POSIX, where the metadata-change time cannot be rolled back by
        # the writer — any write, chmod or link change bumps it. Windows
        # instead exposes the creation time as st_ctime, so the same
        # in-place rewrite is invisible in this tuple. Consequently this
        # tuple is used as a digest-cache key only on POSIX; on platforms
        # without that unforgeable change signal read_chunk recomputes the
        # digest from the file bytes on every request. The tuple is still
        # compared before and after each read everywhere as a best-effort
        # race check.
        return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size

    @contextmanager
    def _open_safe_read(
        self, name: str
    ) -> Iterator[tuple[BinaryIO, Path, os.stat_result]]:
        target = self._resolve_safe_target(name)
        target_stat = target.lstat()
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if not stat.S_ISREG(target_stat.st_mode) or (
            getattr(target_stat, "st_file_attributes", 0) & reparse_point
        ):
            raise ValueError("Only regular files can be downloaded.")
        flags = (
            os.O_RDONLY | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(target, flags), "rb") as source:
            opened_stat = os.fstat(source.fileno())
            if not stat.S_ISREG(opened_stat.st_mode) or not os.path.samestat(target_stat, opened_stat):
                raise ValueError("The download target changed during access.")
            if self._resolve_safe_target(name) != target:
                raise ValueError("The download target changed during access.")
            # Hard links are not symlinks: a link inside the drop directory
            # passes every basename/symlink/realpath check while its inode
            # (and therefore its bytes) belongs to a file outside the
            # containment. No realpath+inode comparison can tell the link
            # direction apart without scanning the whole filesystem, so the
            # only sound enforcement is the link count itself: every file
            # the bridge places is a fresh inode with exactly one link
            # (commit_bytes writes a new temporary file and atomically
            # replaces, which never follows links and even severs an existing
            # hard link in the drop directory). Anything above one link is
            # foreign and is not served.
            if opened_stat.st_nlink > 1:
                raise ValueError("Hard-linked files are not served.")
            if opened_stat.st_size > ODP_MAX_FILE_BYTES:
                raise ValueError("File exceeds the 25 MiB limit.")
            yield source, target, opened_stat

    def confirm_digest(self, name: str, expected_sha256: str) -> bool:
        if not isinstance(expected_sha256, str) or not ODP_SHA256_PATTERN.fullmatch(expected_sha256):
            return False
        try:
            with self._open_safe_read(name) as (source, target, opened_stat):
                digest = hashlib.sha256()
                remaining = opened_stat.st_size
                while remaining:
                    block = source.read(min(ODP_CHUNK_BYTES, remaining))
                    if not block:
                        return False
                    digest.update(block)
                    remaining -= len(block)
                if source.read(1) or self._resolve_safe_target(name) != target:
                    return False
                info = target.lstat()
                # On Windows lstat and fstat can report different ctimes
                # for the same file. Compare the path identity to the open
                # handle and compare changes using the same handle.
                current = os.fstat(source.fileno())
                if (
                    info.st_nlink != 1
                    or not os.path.samestat(info, opened_stat)
                    or self._hash_cache_key(current) != self._hash_cache_key(opened_stat)
                ):
                    return False
                return hmac.compare_digest(digest.hexdigest(), expected_sha256.lower())
        except (ValueError, OSError):
            return False

    def read_chunk(self, name: str, chunk_index: int) -> tuple[bytes, int, int, str]:
        if type(chunk_index) is not int or chunk_index < 0:
            raise ValueError("Invalid chunk_index.")
        with self._open_safe_read(name) as (source, _, opened_stat):
            size = opened_stat.st_size
            total_chunks = max(1, (size + ODP_CHUNK_BYTES - 1) // ODP_CHUNK_BYTES)
            if chunk_index >= total_chunks:
                raise ValueError("chunk_index is out of range.")
            start = chunk_index * ODP_CHUNK_BYTES
            chunk_size = min(ODP_CHUNK_BYTES, size - start)
            key = self._hash_cache_key(opened_stat)
            cache_enabled = self._hash_cache_enabled
            digest = None
            if cache_enabled:
                with self._hash_cache_lock:
                    digest = self._hash_cache.get(key)
                    if digest is not None:
                        self._hash_cache.move_to_end(key)

            if digest is None:
                data = source.read(size + 1)
                chunk = data[start:start + chunk_size]
                read_expected = len(data) == size
                digest = hashlib.sha256(data).hexdigest()
            else:
                source.seek(start)
                chunk = source.read(chunk_size)
                read_expected = len(chunk) == chunk_size

            if not read_expected or self._hash_cache_key(os.fstat(source.fileno())) != key:
                raise ValueError("The download file changed during access.")
            if cache_enabled:
                with self._hash_cache_lock:
                    self._hash_cache[key] = digest
                    self._hash_cache.move_to_end(key)
                    if len(self._hash_cache) > ODP_HASH_CACHE_ENTRIES:
                        self._hash_cache.popitem(last=False)
        return chunk, total_chunks, size, digest

    def commit_bytes(self, name: str, data: bytes, expected_sha256: str) -> str:
        if len(data) > ODP_MAX_FILE_BYTES:
            raise ValueError("File exceeds the 25 MiB limit.")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected_sha256.lower():
            raise ValueError("SHA-256 mismatch.")
        target = self._resolve_safe_target(name, create=True)
        tmp_path = target.parent / f".odp-{secrets.token_hex(16)}.tmp"
        flags = (
            os.O_CREAT | os.O_EXCL | os.O_WRONLY
            | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(tmp_path, flags, 0o600)
        try:
            try:
                if self._ensure_safe_drop_dir() != target.parent:
                    raise ValueError("The drop directory changed during access.")
                temp_stat = os.fstat(fd)
                with os.fdopen(fd, "wb", closefd=False) as temp_file:
                    temp_file.write(data)
            finally:
                os.close(fd)
            if not os.path.samestat(temp_stat, tmp_path.lstat()):
                raise ValueError("The temporary file changed during access.")
            if self._resolve_safe_target(name) != target:
                raise ValueError("The upload target changed during access.")
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return digest


# ---------------------------------------------------------------------------
# VaultMesh deterministic offline project synchronization
# ---------------------------------------------------------------------------


def _vm_utf8_key(path: str) -> bytes:
    return path.encode("utf-8")


def _vm_validate_peer_id(peer_id: Any) -> str:
    if not isinstance(peer_id, str) or not VAULT_MESH_PEER_ID.fullmatch(peer_id):
        raise ValueError("Invalid VaultMesh peer id.")
    return peer_id


def _vm_validate_key_id(key_id: Any) -> str:
    if not isinstance(key_id, str) or not VAULT_MESH_KEY_ID.fullmatch(key_id):
        raise ValueError("Invalid VaultMesh key id.")
    return key_id


def _vm_validate_project_id(project_id: Any) -> str:
    if (
        not isinstance(project_id, str)
        or not VAULT_MESH_PROJECT_ID.fullmatch(project_id)
        # Windows/NTFS ignores case and strips trailing dots/spaces:
        # "_VAULTMESH_META." resolves to "_vaultmesh_meta", and "foo." aliases "foo".
        or project_id.endswith(".")
        or not project_id.rstrip(".")
        or project_id.rstrip(".").casefold() == VAULT_MESH_META_DIR_NAME.casefold()
    ):
        raise ValueError("Invalid VaultMesh project id.")
    return project_id


def _vm_sensitive_path(path: str) -> bool:
    parts = path.split("/")
    lowered = [part.lower() for part in parts]
    if any(part in (".ssh", ".aws", ".gnupg", "secrets") for part in lowered):
        return True
    name = lowered[-1] if lowered else ""
    if name in (
        ".env", "id_rsa", "id_ed25519", "key.properties", ".netrc",
        ".pgpass", "credentials.json",
    ) or name.startswith(".env."):
        return True
    return name.endswith((".pem", ".key", ".jks", ".p12", ".pfx"))


def _vm_normalize_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError("Invalid VaultMesh path.")
    if len(raw) > 240 or raw.startswith("/") or "\\" in raw or ":" in raw:
        raise ValueError("VaultMesh path must be a relative POSIX path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("VaultMesh path contains control characters.")
    out: list[str] = []
    reserved = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
    for segment in raw.split("/"):
        if not segment or segment == "..":
            raise ValueError("VaultMesh traversal or empty segment is blocked.")
        if segment == ".":
            continue
        if segment.endswith((" ", ".")) or segment.split(".", 1)[0].lower() in reserved:
            raise ValueError("VaultMesh path is not portable.")
        out.append(segment)
    if not out:
        raise ValueError("VaultMesh path must name a file.")
    normalized = "/".join(out)
    if len(normalized) > 240:
        raise ValueError("VaultMesh path exceeds 240 characters.")
    if _vm_sensitive_path(normalized):
        raise ValueError("Credential files are blocked from VaultMesh sync.")
    return normalized


def _vm_validate_vector(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict) or not raw or len(raw) > 32:
        raise ValueError("Invalid VaultMesh version vector.")
    result: dict[str, int] = {}
    for peer in sorted(raw):
        _vm_validate_peer_id(peer)
        counter = raw[peer]
        if type(counter) is not int or counter < 0 or counter > (1 << 40):
            raise ValueError("Invalid VaultMesh vector counter.")
        result[peer] = counter
    if not any(counter > 0 for counter in result.values()):
        raise ValueError("VaultMesh vector must have a positive tick.")
    return result


def _vm_canonical_vector(vector: dict[str, int]) -> str:
    return "|".join(f"{peer}:{vector[peer]}" for peer in sorted(vector))


def _vm_leaf_hash(entry: dict[str, Any]) -> str:
    canonical = (
        f"{entry['path']}\n"
        f"{'DEL' if entry['deleted'] else 'PUT'}\n"
        f"{entry['content_hash']}\n"
        f"{_vm_canonical_vector(entry['version_vector'])}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _vm_merkle_root(entries: dict[str, dict[str, Any]]) -> str:
    if not entries:
        return VAULT_MESH_EMPTY_ROOT
    level = [bytes.fromhex(_vm_leaf_hash(entries[path])) for path in sorted(entries, key=_vm_utf8_key)]
    while len(level) > 1:
        next_level: list[bytes] = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(hashlib.sha256(left + right).digest())
        level = next_level
    return level[0].hex()


def _vm_validate_entry(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Invalid VaultMesh entry.")
    path = _vm_normalize_path(raw.get("path"))
    content_hash = raw.get("content_hash", raw.get("contentHash"))
    deleted = raw.get("deleted")
    vector = _vm_validate_vector(raw.get("version_vector", raw.get("versionVector")))
    updated = raw.get("updated_at_ms", raw.get("updatedAtMs"))
    writer = _vm_validate_peer_id(raw.get("last_writer_peer_id", raw.get("lastWriterPeerId")))
    if (
        not isinstance(content_hash, str)
        or not re.fullmatch(r"(?:[0-9a-f]{64})?", content_hash)
        or type(deleted) is not bool
        or type(updated) is not int
        or updated < 0
        or updated > (1 << 62)
    ):
        raise ValueError("Invalid VaultMesh entry shape.")
    content_hash = content_hash.lower()
    if deleted and content_hash:
        raise ValueError("A VaultMesh tombstone has no content hash.")
    if not deleted and not content_hash:
        raise ValueError("A live VaultMesh entry needs a content hash.")
    return {
        "path": path,
        "content_hash": content_hash,
        "deleted": deleted,
        "version_vector": vector,
        "updated_at_ms": updated,
        "last_writer_peer_id": writer,
    }


def _vm_entry_map(entry: dict[str, Any]) -> dict[str, Any]:
    vector = entry["version_vector"]
    return {
        "path": entry["path"],
        "content_hash": entry["content_hash"],
        "deleted": entry["deleted"],
        "version_vector": {peer: vector[peer] for peer in sorted(vector)},
        "updated_at_ms": entry["updated_at_ms"],
        "last_writer_peer_id": entry["last_writer_peer_id"],
    }


def _vm_manifest(entries: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "format": "vaultmesh-manifest-v1",
        "merkle_root": _vm_merkle_root(entries),
        "entries": [
            _vm_entry_map(entries[path])
            for path in sorted(entries, key=_vm_utf8_key)
        ],
    }


def _vm_validate_manifest(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ValueError("Invalid VaultMesh manifest.")
    if raw.get("format") not in (None, "vaultmesh-manifest-v1"):
        raise ValueError("Unsupported VaultMesh manifest format.")
    entries_raw = raw.get("entries")
    if not isinstance(entries_raw, list) or len(entries_raw) > VAULT_MESH_MAX_FILES:
        raise ValueError("Invalid VaultMesh manifest entries.")
    entries: dict[str, dict[str, Any]] = {}
    seen_folded: set[str] = set()
    for item in entries_raw:
        entry = _vm_validate_entry(item)
        folded = entry["path"].casefold()
        # On case-insensitive filesystems (Windows/macOS), "Makefile" and
        # "makefile" collide on disk and silently overwrite each other.
        if entry["path"] in entries or folded in seen_folded:
            raise ValueError("Duplicate VaultMesh path.")
        seen_folded.add(folded)
        entries[entry["path"]] = entry
    declared = raw.get("merkle_root", raw.get("merkleRoot"))
    actual = _vm_merkle_root(entries)
    if declared is not None and declared != actual:
        raise ValueError("VaultMesh Merkle root mismatch.")
    return entries


def _vm_compare_vectors(local: dict[str, int], remote: dict[str, int]) -> str:
    local_greater = False
    remote_greater = False
    for peer in set(local) | set(remote):
        a = local.get(peer, 0)
        b = remote.get(peer, 0)
        local_greater = local_greater or a > b
        remote_greater = remote_greater or b > a
    if local_greater and remote_greater:
        return "concurrent"
    if local_greater:
        return "local"
    if remote_greater:
        return "remote"
    return "equal"


def _vm_merge_vectors(local: dict[str, int], remote: dict[str, int]) -> dict[str, int]:
    return {
        peer: max(local.get(peer, 0), remote.get(peer, 0))
        for peer in sorted(set(local) | set(remote))
    }


def _vm_same_state(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return (
        left["deleted"] == right["deleted"]
        and left["content_hash"] == right["content_hash"]
    )


def _vm_copy_entry(entry: dict[str, Any], vector: Optional[dict[str, int]] = None) -> dict[str, Any]:
    copied = dict(entry)
    copied["version_vector"] = dict(vector if vector is not None else entry["version_vector"])
    return copied


def _vm_winner_key(entry: dict[str, Any]) -> str:
    return (
        f"{entry['content_hash']}|{entry['last_writer_peer_id']}|"
        f"{entry['updated_at_ms']:020d}|{1 if entry['deleted'] else 0}"
    )


def _vm_deterministic_winner(local: dict[str, Any], remote: dict[str, Any]) -> dict[str, Any]:
    left_key = _vm_winner_key(local)
    right_key = _vm_winner_key(remote)
    if left_key != right_key:
        return local if left_key > right_key else remote
    # Keep manifest field insertion order here. Dart's jsonEncode preserves the
    # VaultMeshEntry.toMap order; sorting keys would break cross-platform ties.
    left_json = json.dumps(_vm_entry_map(local), separators=(",", ":"))
    right_json = json.dumps(_vm_entry_map(remote), separators=(",", ":"))
    return local if left_json >= right_json else remote


def _vm_merge_one(path: str, local: dict[str, Any], remote: dict[str, Any], conflicts: list[dict[str, Any]]) -> dict[str, Any]:
    causality = _vm_compare_vectors(local["version_vector"], remote["version_vector"])
    same = _vm_same_state(local, remote)
    if causality == "remote":
        return _vm_copy_entry(remote)
    if causality == "local":
        return _vm_copy_entry(local)
    if same:
        winner = _vm_deterministic_winner(local, remote)
        merged = _vm_copy_entry(winner, _vm_merge_vectors(local["version_vector"], remote["version_vector"]))
        merged["updated_at_ms"] = max(local["updated_at_ms"], remote["updated_at_ms"])
        return merged

    winner = _vm_deterministic_winner(local, remote)
    loser = remote if winner is local else local
    vector = _vm_merge_vectors(local["version_vector"], remote["version_vector"])
    resolved = _vm_copy_entry(winner, vector)
    resolved["updated_at_ms"] = max(local["updated_at_ms"], remote["updated_at_ms"])
    conflicts.append({
        "path": path,
        "winner": _vm_entry_map(resolved),
        "loser": _vm_entry_map(loser),
    })
    return resolved


def _vm_merge_entries(
    local: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    merged: dict[str, dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []
    for path in sorted(set(local) | set(remote), key=_vm_utf8_key):
        left = local.get(path)
        right = remote.get(path)
        if left is None:
            merged[path] = _vm_copy_entry(right)  # type: ignore[arg-type]
        elif right is None:
            merged[path] = _vm_copy_entry(left)
        else:
            merged[path] = _vm_merge_one(path, left, right, conflicts)
    return merged, conflicts


def _vm_select_conflict_artifact_path(
    path: str,
    loser_peer_id: str,
    artifact_hash: str,
    merged: dict[str, dict[str, Any]],
) -> tuple[Optional[str], bool]:
    """Choose a deterministic conflict-artifact path inside manifest limits."""
    base_path = f"{path}.conflict.{loser_peer_id}"
    candidates = (base_path, f"{base_path}.{artifact_hash[:12]}")
    for candidate in candidates:
        try:
            normalized = _vm_normalize_path(candidate)
        except ValueError:
            continue
        existing = merged.get(normalized)
        if existing is not None and existing["content_hash"] != artifact_hash:
            continue
        if existing is None and len(merged) >= VAULT_MESH_MAX_FILES:
            return None, True
        return normalized, False
    return None, True


def _vm_remote_should_win(local: Optional[dict[str, Any]], remote: dict[str, Any]) -> bool:
    if local is None:
        return True
    if _vm_same_state(local, remote):
        return True
    causality = _vm_compare_vectors(local["version_vector"], remote["version_vector"])
    if causality == "remote":
        return True
    if causality == "local":
        return False
    return _vm_deterministic_winner(local, remote) is remote


def _vm_refresh_pc_entries(
    previous: dict[str, dict[str, Any]],
    scanned: dict[str, tuple[str, str]],
    *,
    peer_id: str = "pc",
    now_ms: Optional[int] = None,
) -> dict[str, dict[str, Any]]:
    """Fold current PC bytes into stored causality without inventing edits."""
    now = int(now_ms if now_ms is not None else time.time() * 1000)
    result: dict[str, dict[str, Any]] = {}
    for path, (_text, digest) in sorted(scanned.items(), key=lambda item: _vm_utf8_key(item[0])):
        old = previous.get(path)
        if old is not None and not old["deleted"] and old["content_hash"] == digest:
            result[path] = _vm_copy_entry(old)
            continue
        vector = dict(old["version_vector"]) if old is not None else {}
        vector[peer_id] = vector.get(peer_id, 0) + 1
        result[path] = {
            "path": path,
            "content_hash": digest,
            "deleted": False,
            "version_vector": vector,
            "updated_at_ms": now,
            "last_writer_peer_id": peer_id,
        }
    for path, old in sorted(previous.items(), key=lambda item: _vm_utf8_key(item[0])):
        if path in scanned:
            continue
        if old["deleted"]:
            result[path] = _vm_copy_entry(old)
            continue
        vector = dict(old["version_vector"])
        vector[peer_id] = vector.get(peer_id, 0) + 1
        result[path] = {
            "path": path,
            "content_hash": "",
            "deleted": True,
            "version_vector": vector,
            "updated_at_ms": now,
            "last_writer_peer_id": peer_id,
        }
    return result


def _vm_strict_b64(value: Any, *, allow_empty: bool = False) -> bytes:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise ValueError("Invalid VaultMesh base64 field.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise ValueError("Invalid VaultMesh base64 field.") from None


def _vm_stat(path: Path) -> Optional[os.stat_result]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        raise ValueError("Links and reparse points are blocked in VaultMesh.")
    return info


def _vm_read_regular(path: Path, limit: int) -> Optional[bytes]:
    info = _vm_stat(path)
    if info is None:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        raise ValueError("VaultMesh transaction target is not a supported regular file.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not os.path.samestat(info, opened) or opened.st_nlink != 1:
            raise ValueError("VaultMesh transaction target changed during access.")
        data = handle.read(limit + 1)
    if len(data) != info.st_size or len(data) > limit:
        raise ValueError("VaultMesh transaction target changed during access.")
    return data


def _vm_digest(data: Optional[bytes]) -> Optional[str]:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _vm_stage_file(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, mode), "wb") as handle:
        if hasattr(os, "fchmod"):
            os.fchmod(handle.fileno(), mode)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _vm_replace_durable(source: Path, target: Path) -> None:
    if os.name == "nt":
        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
        move.restype = wintypes.BOOL
        if not move(str(source), str(target), 0x1 | 0x8):  # REPLACE_EXISTING | WRITE_THROUGH
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(source, target)
    _sync_directory(target.parent)
    if source.parent != target.parent:
        _sync_directory(source.parent)


async def _finish_thread_call(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Wait for a blocking operation before releasing the caller's lock."""
    worker = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not worker.cancelled():
            worker.exception()
        raise


class VaultMeshProjectStore:
    """Sandboxed project tree plus causality metadata for the PC bridge peer."""

    pc_peer_id = "pc"

    def __init__(self, root: Optional[Path] = None) -> None:
        self.root = (root or (Path.home() / "AIWorkbenchVaultMesh")).expanduser().absolute()

    def _real_root(self, *, create: bool = False) -> Path:
        if create:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        real = Path(os.path.realpath(self.root))
        if create and not real.is_dir():
            raise ValueError("VaultMesh root is unavailable.")
        return real

    def project_dir(self, project_id: str, *, create: bool = False) -> Path:
        project_id = _vm_validate_project_id(project_id)
        root = self._real_root(create=create)
        candidate = root / project_id
        _vm_stat(candidate)
        real = Path(os.path.realpath(candidate))
        meta_real = Path(os.path.realpath(root / VAULT_MESH_META_DIR_NAME))
        if (
            Path(os.path.commonpath([root, real])) != root
            or real.parent != root
            or os.path.normcase(str(real)) == os.path.normcase(str(meta_real))
        ):
            raise ValueError("VaultMesh project escapes its sandbox.")
        if create:
            candidate.mkdir(mode=0o700, exist_ok=True)
            _vm_stat(candidate)
            real = Path(os.path.realpath(candidate))
            if real.parent != root:
                raise ValueError("VaultMesh project changed during access.")
        return real

    def _meta_path(self, project_id: str) -> Path:
        root = self._real_root(create=True)
        meta_dir = root / VAULT_MESH_META_DIR_NAME
        _vm_stat(meta_dir)
        meta_dir.mkdir(mode=0o700, exist_ok=True)
        _vm_stat(meta_dir)
        real = Path(os.path.realpath(meta_dir))
        if real.parent != root:
            raise ValueError("VaultMesh metadata escapes its sandbox.")
        return real / f"{project_id}.json"

    def scan(self, project_dir: Path) -> dict[str, tuple[str, str]]:
        if not project_dir.exists():
            return {}
        if project_dir.is_symlink() or not project_dir.is_dir():
            raise ValueError("VaultMesh project directory is invalid.")
        result: dict[str, tuple[str, str]] = {}
        stack: list[tuple[Path, str]] = [(project_dir, "")]
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        scanned_entries = 0
        while stack:
            current, prefix = stack.pop()
            try:
                children = list(os.scandir(current))
            except OSError:
                continue
            for child in children:
                scanned_entries += 1
                if scanned_entries > 5000:
                    raise ValueError("VaultMesh project scan is too large.")
                rel = f"{prefix}/{child.name}" if prefix else child.name
                try:
                    path = _vm_normalize_path(rel)
                except ValueError:
                    continue
                try:
                    info = os.lstat(child.path)
                except OSError:
                    continue
                if reparse_point and int(getattr(info, "st_file_attributes", 0)) & reparse_point:
                    continue
                if stat.S_ISLNK(info.st_mode):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    stack.append((Path(child.path), path))
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                    continue
                if info.st_size > VAULT_MESH_MAX_FILE_BYTES:
                    continue
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                try:
                    with os.fdopen(os.open(child.path, flags), "rb") as handle:
                        opened = os.fstat(handle.fileno())
                        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
                            continue
                        data = handle.read(VAULT_MESH_MAX_FILE_BYTES + 1)
                    if len(data) != info.st_size or len(data) > VAULT_MESH_MAX_FILE_BYTES:
                        continue
                    text = data.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                if len(result) >= VAULT_MESH_MAX_FILES and path not in result:
                    raise ValueError("VaultMesh project exceeds 500 files.")
                result[path] = (text, hashlib.sha256(data).hexdigest())
        return dict(sorted(result.items(), key=lambda item: _vm_utf8_key(item[0])))

    def load(self, project_id: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        project_id = _vm_validate_project_id(project_id)
        path = self._meta_path(project_id)
        active = path.with_suffix(".txn")
        if _vm_stat(active) is not None:
            self._rollback(self.project_dir(project_id), path, active)
        for abandoned in path.parent.glob(f"{self._stage_prefix(path)}*"):
            self._discard_stage(abandoned)
        data = _vm_read_regular(path, self._meta_limit)
        if data is None:
            return {}, {}
        try:
            raw = json.loads(data.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid VaultMesh metadata.") from None
        if not isinstance(raw, dict) or raw.get("format") != "vaultmesh-pc-state-v1":
            raise ValueError("Invalid VaultMesh metadata.")
        entries = _vm_validate_manifest({"format": "vaultmesh-manifest-v1", "entries": raw.get("entries")})
        envelopes = raw.get("envelopes", {})
        if not isinstance(envelopes, dict) or len(envelopes) > 8:
            raise ValueError("Invalid VaultMesh metadata envelopes.")
        for peer, stored_envelope in envelopes.items():
            _vm_validate_peer_id(peer)
            if not isinstance(stored_envelope, dict):
                raise ValueError("Invalid VaultMesh metadata envelopes.")
            for field in ("nonce_b64", "ciphertext_b64", "mac_b64", "aad"):
                if not isinstance(stored_envelope.get(field), str):
                    raise ValueError("Invalid VaultMesh metadata envelopes.")
            if stored_envelope.get("key_id") is not None:
                _vm_validate_key_id(stored_envelope.get("key_id"))
        return entries, envelopes

    _meta_limit = 32 * 1024 * 1024
    _journal_limit = 16 * 1024 * 1024

    def _metadata_bytes(
        self, entries: dict[str, dict[str, Any]], envelopes: dict[str, Any]
    ) -> bytes:
        payload = {
            "format": "vaultmesh-pc-state-v1",
            "entries": _vm_manifest(entries)["entries"],
            "envelopes": envelopes,
        }
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(data) > self._meta_limit:
            raise ValueError("VaultMesh metadata exceeds its size limit.")
        return data

    def _safe_target(self, project_dir: Path, rel_path: str) -> Path:
        parts = _vm_normalize_path(rel_path).split("/")
        _vm_stat(project_dir)
        root = Path(os.path.realpath(project_dir))
        if root != project_dir:
            raise ValueError("VaultMesh project changed during access.")
        current = root
        for part in parts[:-1]:
            current /= part
            info = _vm_stat(current)
            if info is not None and not stat.S_ISDIR(info.st_mode):
                raise ValueError("VaultMesh file conflicts with a directory.")
            real = Path(os.path.realpath(current))
            if Path(os.path.commonpath([root, real])) != root:
                raise ValueError("VaultMesh path escapes its sandbox.")
        target = current / parts[-1]
        _vm_stat(target)
        if Path(os.path.commonpath([root, Path(os.path.realpath(target))])) != root:
            raise ValueError("VaultMesh path escapes its sandbox.")
        return target

    @staticmethod
    def _stage_prefix(meta: Path) -> str:
        key = hashlib.sha256(os.path.normcase(meta.name).encode("utf-8")).hexdigest()
        return f".vm-{key}-"

    @staticmethod
    def _discard_stage(stage: Path) -> None:
        info = _vm_stat(stage)
        if info is not None and stat.S_ISDIR(info.st_mode):
            shutil.rmtree(stage, ignore_errors=True)

    def _retire(self, meta: Path, active: Path) -> None:
        finished = meta.parent / f"{self._stage_prefix(meta)}{secrets.token_hex(16)}"
        _vm_replace_durable(active, finished)
        self._discard_stage(finished)

    @staticmethod
    def _verify_targets(entries: dict[str, dict[str, Any]], paths: set[str]) -> None:
        # Covers filesystem aliases and file/directory collisions in the final
        # manifest, including those for which no object exists on disk yet.
        live: set[str] = set()
        for path, entry in entries.items():
            if entry["deleted"]:
                continue
            key = os.path.normcase(path.replace("/", os.sep))
            if key in live:
                raise ValueError("VaultMesh paths alias the same file.")
            live.add(key)
        for path in live:
            parent = os.path.dirname(path)
            while parent:
                if parent in live:
                    raise ValueError("VaultMesh file conflicts with a directory.")
                parent = os.path.dirname(parent)
        if len({os.path.normcase(p) for p in paths}) != len(paths):
            raise ValueError("VaultMesh changes alias the same file.")

    @staticmethod
    def _install(source: Path, target: Path) -> None:
        _vm_replace_durable(source, target)

    @staticmethod
    def _remove(target: Path, destination: Path) -> None:
        _vm_replace_durable(target, destination)

    def _rollback(self, project_dir: Path, meta: Path, active: Path) -> None:
        info = _vm_stat(active)
        if info is None or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid VaultMesh recovery directory.")
        raw = _vm_read_regular(active / "record.json", self._journal_limit)
        if raw is None:
            raise ValueError("Missing VaultMesh recovery record.")
        try:
            record = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid VaultMesh recovery record.") from None
        if not isinstance(record, dict) or record.get("format") != "vaultmesh-rollback-v1":
            raise ValueError("Invalid VaultMesh recovery record.")
        files = record.get("files")
        directories = record.get("directories")
        if not isinstance(files, list) or len(files) > VAULT_MESH_MAX_FILES or not isinstance(directories, list):
            raise ValueError("Invalid VaultMesh recovery record.")

        restore = []
        seen = set()
        for index, item in enumerate([*files, record.get("metadata")]):
            if not isinstance(item, dict):
                raise ValueError("Invalid VaultMesh recovery target.")
            if index == len(files):
                target, limit = meta, self._meta_limit
            else:
                path = item.get("path")
                if path != _vm_normalize_path(path) or path in seen:
                    raise ValueError("Invalid VaultMesh recovery path.")
                seen.add(path)
                target, limit = self._safe_target(project_dir, path), VAULT_MESH_MAX_FILE_BYTES
            before, after, mode = item.get("before"), item.get("after"), item.get("mode")
            if any(digest is not None and (
                not isinstance(digest, str) or not VAULT_MESH_SHA256.fullmatch(digest)
            ) for digest in (before, after)) or type(mode) is not int or not 0 <= mode <= 0o777:
                raise ValueError("Invalid VaultMesh recovery target.")
            # Installs move the staged file out of the journal, while
            # deletions move the target in. Leave unapplied targets alone.
            if after is None:
                applied = _vm_stat(active / f"removed-{index}") is not None
            else:
                applied = _vm_stat(active / f"after-{index}") is None
            if not applied:
                continue
            actual = _vm_digest(_vm_read_regular(target, limit))
            if actual == before:
                continue
            if actual != after:
                if target == meta:
                    raise ValueError("VaultMesh metadata changed during recovery.")
                # Preserve a subsequent external file edit. The next scan
                # will observe it against the restored manifest.
                continue
            backup = active / f"before-{index}"
            if before is not None and _vm_digest(_vm_read_regular(backup, limit)) != before:
                raise ValueError("Invalid VaultMesh recovery backup.")
            restore.append((target, backup if before is not None else None, limit, mode))

        allowed_dirs = {
            parent.relative_to(project_dir).as_posix()
            for path in seen
            for parent in (project_dir / path).parents
            if parent != project_dir and parent.is_relative_to(project_dir)
        }
        if any(not isinstance(path, str) or path not in allowed_dirs for path in directories):
            raise ValueError("Invalid VaultMesh recovery directory path.")
        for target, backup, limit, mode in restore:
            if backup is None:
                self._remove(target, active / f"rollback-{secrets.token_hex(16)}")
            else:
                tmp = active / f"restore-{secrets.token_hex(16)}"
                data = _vm_read_regular(backup, limit)
                if data is None:
                    raise ValueError("Missing VaultMesh recovery backup.")
                _vm_stage_file(tmp, data, mode=mode)
                _vm_replace_durable(tmp, target)
        for path in sorted(set(directories), key=lambda value: value.count("/"), reverse=True):
            directory = self._safe_target(project_dir, path)
            info = _vm_stat(directory)
            if info is not None and stat.S_ISDIR(info.st_mode) and not any(directory.iterdir()):
                directory.rmdir()
                _sync_directory(directory.parent)
        self._retire(meta, active)

    def commit(
        self,
        project_id: str,
        project_dir: Path,
        scanned: dict[str, tuple[str, str]],
        writes: dict[str, str],
        deletes: set[str],
        entries: dict[str, dict[str, Any]],
        envelopes: dict[str, Any],
    ) -> int:
        """Stage input and undo data before publishing any project changes."""
        meta = self._meta_path(project_id)
        active = meta.with_suffix(".txn")
        if _vm_stat(active) is not None:
            raise ValueError("VaultMesh recovery must finish before syncing.")
        paths = set(writes) | deletes
        self._verify_targets(entries, paths)
        metadata = self._metadata_bytes(entries, envelopes)
        metadata_before = _vm_read_regular(meta, self._meta_limit)
        if not paths and metadata == metadata_before:
            return 0

        stage = Path(tempfile.mkdtemp(dir=meta.parent, prefix=self._stage_prefix(meta)))
        files = []
        directories: set[str] = set()
        deleted_count = 0
        try:
            for path in sorted(paths, key=_vm_utf8_key):
                target = self._safe_target(project_dir, path)
                old = _vm_read_regular(target, VAULT_MESH_MAX_FILE_BYTES)
                expected = scanned.get(path)
                before = _vm_digest(old)
                if before != (expected[1] if expected is not None else None):
                    raise ValueError("VaultMesh file changed since the scan.")
                new = writes[path].encode("utf-8") if path in writes else None
                if new is None and old is None:
                    continue
                if before == _vm_digest(new):
                    continue
                index = len(files)
                info = _vm_stat(target)
                mode = stat.S_IMODE(info.st_mode) & 0o777 if info is not None else 0o600
                if old is not None:
                    _vm_stage_file(stage / f"before-{index}", old)
                if new is not None:
                    if len(new) > VAULT_MESH_MAX_FILE_BYTES:
                        raise ValueError("VaultMesh file exceeds 512 KiB.")
                    _vm_stage_file(stage / f"after-{index}", new, mode=mode)
                    for parent in target.parents:
                        if parent == project_dir:
                            break
                        if _vm_stat(parent) is None:
                            directories.add(parent.relative_to(project_dir).as_posix())
                else:
                    deleted_count += 1
                files.append({"path": path, "before": before, "after": _vm_digest(new), "mode": mode})

            if metadata_before is not None:
                _vm_stage_file(stage / f"before-{len(files)}", metadata_before)
            _vm_stage_file(stage / f"after-{len(files)}", metadata)
            metadata_change = {
                "before": _vm_digest(metadata_before), "after": _vm_digest(metadata), "mode": 0o600,
            }
            journal = json.dumps({
                "format": "vaultmesh-rollback-v1",
                "files": files,
                "directories": sorted(directories),
                "metadata": metadata_change,
            }, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(journal) > self._journal_limit:
                raise ValueError("VaultMesh recovery record exceeds its size limit.")
            _vm_stage_file(stage / "record.json", journal)
            _sync_directory(stage)
            _vm_replace_durable(stage, active)

            for path in sorted(directories, key=lambda value: value.count("/")):
                directory = self._safe_target(project_dir, path)
                directory.mkdir(mode=0o700)
                _sync_directory(directory.parent)
            for index, item in enumerate([*files, metadata_change]):
                if index == len(files):
                    target, limit = meta, self._meta_limit
                else:
                    target = self._safe_target(project_dir, item["path"])
                    limit = VAULT_MESH_MAX_FILE_BYTES
                if _vm_digest(_vm_read_regular(target, limit)) != item["before"]:
                    raise ValueError("VaultMesh file changed during the transaction.")
                if item["after"] is None:
                    self._remove(target, active / f"removed-{index}")
                else:
                    self._install(active / f"after-{index}", target)
            self._retire(meta, active)
            return deleted_count
        except Exception:
            if _vm_stat(active) is not None:
                self._rollback(project_dir, meta, active)
            raise
        finally:
            self._discard_stage(stage)


@dataclass
class _OdpUpload:
    name: str
    total_chunks: int
    sha256: str
    chunks: list[bytes] = field(default_factory=list)
    size_bytes: int = 0
    last_activity: float = 0.0


@dataclass(eq=False)
class _ClientSession:
    ws: Any
    client_name: str
    client_ip: str
    fps: int
    quality: int
    max_width: int
    transport: str = "ws"
    keep_awake_requested: bool = False
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pressed_buttons: set[str] = field(default_factory=set)
    last_cursor: Optional[tuple[float, float]] = None
    had_input: bool = False
    recent_typed: str = ""
    security_policy: ServerSecurityPolicy | None = None
    odp_transfers: dict[str, _OdpUpload] = field(default_factory=dict)
    capabilities: set[str] = field(default_factory=set)
    in_flight_frames: int = 0
    last_frame_sent_mono: float = 0.0
    max_in_flight: int = 2
    client_rtt_ms: Optional[float] = None
    last_frame_sig: Optional[str] = None
    last_pointer_seq: int = 0
    last_cursor_echo_mono: float = 0.0
    auth_ok_sent: bool = False
    last_desktop_state: Optional[tuple[bool, bool, bool]] = None
    next_desktop_state_check_mono: float = 0.0
    next_system_health_push_mono: float = 0.0
    health_push_task: Optional[asyncio.Task[None]] = None
    # Supplemental envelope key, provisioned only over direct TLS or
    # confirmed Bluetooth link encryption. Base64 file payloads travel
    # separately and inherit the protection of the transport.
    vault_mesh_envelope_secret: Optional[str] = None
    vault_mesh_envelope_key_id: Optional[str] = None
    # Непредсказуемый идентификатор подключения для привязки worktree-сессий
    # (без CPython id(), который переиспользуется после GC).
    owner_id: str = field(default_factory=lambda: secrets.token_hex(16))

    @property
    def encrypted(self) -> bool:
        return self.transport == "wss" or (
            self.transport == "bluetooth" and getattr(self.ws, "encrypted", False) is True
        )


WORKTREE_MAX_SESSIONS = 4
WORKTREE_MAX_OUTPUT_BYTES = 64 * 1024
WORKTREE_MAX_DIFF_BYTES = 128 * 1024
WORKTREE_MAX_REVIEW_FILES = 200
# Правки файлов агента без shell: тот же лимит, что у ComputerAgent (128 КБ).
WORKTREE_MAX_FILE_WRITE_BYTES = 128 * 1024
WORKTREE_MIN_TIMEOUT_S = 5
WORKTREE_DEFAULT_TIMEOUT_S = 180
WORKTREE_MAX_TIMEOUT_S = 900
WORKTREE_MAX_COPY_BYTES = 100 * 1024 * 1024
WORKTREE_MAX_COPY_FILES = 2000
# Файл больше этого не читается в память целиком (чтение, сравнение, новые файлы).
WORKTREE_MAX_READ_BYTES = 8 * 1024 * 1024
# Все новые (неотслеживаемые) файлы копии вместе — иначе diff не собрать на телефоне.
WORKTREE_MAX_PENDING_TOTAL_BYTES = 32 * 1024 * 1024
# Сессия без единой команды дольше этого считается брошенной и удаляется.
WORKTREE_IDLE_TTL_S = 60 * 60
# Сколько долгих команд проектов (exec/diff/apply/start) клиент держит одновременно.
WORKTREE_MAX_BACKGROUND_PER_CLIENT = 4
# Сколько строк выдаёт встроенный ls/dir, прежде чем обрезать список.
WORKTREE_MAX_LIST_ENTRIES = 3000

_WT_SECRET_NAME_RE = re.compile(
    r"(?:^|[\\/])(?:\.env(?:\.[^\\/]+)?|\.dev\.vars(?:\.[^\\/]+)?|key\.properties|"
    r"id_(?:rsa|ed25519|ecdsa)[^\\/\s'\"`]*|authorized_keys|"
    r"credentials(?:\.[^\\/]+)?|secrets?(?:\.[^\\/]+)?|passwords?(?:\.[^\\/]+)?|"
    r"\.npmrc|\.pypirc|[._]netrc|\.git-credentials|"
    r"\.(?:ssh|aws|azure|kube|gnupg|docker)(?=$|[\\/])|"
    r"[^\\/]+\.(?:jks|keystore|pem|key|p12|pfx|p8|kdbx|ppk))(?=$|[\\/\s'\"`])",
    re.IGNORECASE,
)
_WT_BLOCKED_COMMAND_RE = re.compile(
    r"(?:key\.properties|\.env(?:\b|\.)|\.dev\.vars\b|\.jks\b|\.keystore\b|\.pem\b|\.key\b|"
    r"\.p12\b|\.pfx\b|\.p8\b|\.kdbx\b|\.ppk\b|\.ssh\b|"
    r"id_(?:rsa|ed25519|ecdsa)[^\s'\"/\\:]*|authorized_keys\b|wrangler\b|"
    r"(?:^|[\s'\"=/\\:])(?:secrets?|passwords?|credentials)(?:\.[^\s'\"/\\:]+)?(?=$|[\s'\"/\\:])|"
    r"appdata[\\/]|\.aws(?=$|[\\/\s'\"])|\.azure(?=$|[\\/\s'\"])|"
    r"\.kube(?=$|[\\/\s'\"])|\.docker[\\/]config|\.git-credentials|\.npmrc\b|"
    r"\.pypirc\b|[._]netrc\b|\.gnupg\b|gcloud[\\/]|"
    r"[\\/](?:credentials(?:\.[^\s'\"/\\:]+)?|login data|cookies|local state|web data|"
    r"key4\.db|logins\.json)(?=$|[\\/\s'\"]))",
    re.IGNORECASE,
)
# Бинарные исполняемые/нативные расширения: запрещаем записывать или править их
# через project_file (защита от DLL/модульного sideloading в work_dir).
_WT_BINARY_EXT_RE = re.compile(
    r"\.(?:dll|exe|com|scr|cpl|ocx|sys|drv|pyd|node|so(?:\.\d+)*|dylib|msi|msp|lnk)$",
    re.IGNORECASE,
)
# Кавычки и ^ cmd.exe склеивает: key.""properties == key.properties.
_WT_QUOTE_NOISE_RE = re.compile(r"[\"'^`]")
# Правка git-конфига или служебной папки .git даёт агенту постоянный запуск кода:
# у linked worktree общие с основным репозиторием config и hooks.
_WT_GIT_TAMPER_RE = re.compile(
    r"\bgit(?:\.exe)?\b[^;&|\r\n]*?\sconfig(?=$|[\s;&|])|"
    r"(?:^|[\s'\"=/\\:])\.git(?=$|[\\/\s'\"])|"
    r"hookspath|fsmonitor|core\.(?:sshcommand|askpass|editor|pager)|"
    r"filter\.[^\s.]+\.(?:clean|smudge|process)|diff\.[^\s.]+\.textconv|diff\.external",
    re.IGNORECASE,
)
_WT_SHELL_META_RE = re.compile(r"[;&|<>`$%^!\r\n]")
_WT_OUTSIDE_PATH_RE = re.compile(
    r"^(?:[\\/~]|[a-z]:|.*://)|(?:^|[\\/])\.\.(?:[\\/]|$)",
    re.IGNORECASE,
)

# «Зелёные» команды (без подтверждения) — строгий белый список. Мост запускает их
# САМ, без cmd.exe: никаких кавычек, глобов (*?[]) и метасимволов, только флаги из
# списка. Чтение файлов (cat/type/head/tail/wc/ls/dir/pwd/echo) мост делает своим
# кодом через ту же проверку путей, что и project_file. git/rg/grep/findstr ищутся
# только в системном PATH: файл «rg.bat» в папке проекта не может подменить rg.
_WT_GREEN_TOKEN_RE = re.compile(r"[\w.,+@#=/\\~:-]+")
_WT_NUMBER_RE = re.compile(r"\d{1,7}")
_WT_TYPE_NAME_RE = re.compile(r"[A-Za-z0-9_]{1,32}")


@dataclass(frozen=True)
class _WtGreenSpec:
    native: bool = False
    exact_flags: frozenset[str] = frozenset()
    flag_patterns: tuple[re.Pattern[str], ...] = ()
    cluster: str = ""  # буквы, разрешённые в склейке «-abc»
    # Флаг + следующий токен-значение; значение проверяется своим шаблоном.
    value_flags: tuple[tuple[str, Optional[re.Pattern[str]]], ...] = ()
    switches: str = ""  # однобуквенные ключи Windows «/x»
    switch_values: bool = False  # «/a:-d», «/o:n» (только встроенный dir)
    paths: bool = True  # позиционные аргументы — пути внутри копии
    pattern_first: bool = False  # первый позиционный — шаблон поиска, не путь
    max_args: int = 64


# Отдельный белый список флагов для каждой подкоманды git (вместо общей кучи):
# - `log` выводит только метаданные/статистику (без -p/--patch/-u/-U/--unified/-c);
# - `-e` как value-флаг разрешён только в `grep`, но не в `blame`;
# - `diff` и `grep` всегда получают case-insensitive исключения секретов.
_WT_GIT_GREEN_SPECS: dict[str, _WtGreenSpec] = {
    "status": _WtGreenSpec(
        exact_flags=frozenset({
            "--short", "-s", "-b", "--branch", "--porcelain", "--no-color",
            "--color=never", "-u", "-uno", "-unormal", "-uall",
            "--untracked-files=no", "--untracked-files=normal", "--untracked-files=all",
            "-sb", "-bs",
        }),
        paths=False,
    ),
    "log": _WtGreenSpec(
        exact_flags=frozenset({
            "--oneline", "--stat", "--shortstat", "--numstat", "--summary",
            "--name-only", "--name-status", "--graph", "--decorate", "--no-decorate",
            "--all", "--no-color", "--color=never", "--abbrev-commit", "--follow",
            "--reverse", "--first-parent", "--no-merges", "--merges",
            "--pretty=oneline", "--pretty=short", "--pretty=medium",
            "--pretty=full", "--pretty=fuller", "--format=oneline",
            "--date=short", "--date=iso", "--date=relative", "--root",
        }),
        flag_patterns=(
            re.compile(r"-\d{1,6}"),
            re.compile(r"-n\d{1,6}"),
            re.compile(
                r"--(?:max-count|skip|abbrev|since|until|after|before|author|"
                r"committer|grep)=[\w.:@+-]{1,100}"
            ),
        ),
        value_flags=(("-n", _WT_NUMBER_RE),),
        paths=False,
    ),
    "diff": _WtGreenSpec(
        exact_flags=frozenset({
            "--stat", "--shortstat", "--numstat", "--summary", "--name-only",
            "--name-status", "--cached", "--staged", "-w", "--ignore-all-space",
            "--ignore-space-change", "--no-color", "--color=never", "--minimal",
            "--patience", "--histogram", "--word-diff", "--no-renames",
            "--find-renames",
        }),
        flag_patterns=(
            re.compile(r"-U\d{1,6}"),
            re.compile(r"--unified=\d{1,6}"),
        ),
        paths=False,
    ),
    "grep": _WtGreenSpec(
        exact_flags=frozenset({
            "-n", "-i", "-l", "-L", "-c", "-v", "-E", "-F", "-I",
            "--line-number", "--ignore-case", "--files-with-matches", "--count",
            "--word-regexp", "--invert-match", "--fixed-strings",
            "--extended-regexp", "--no-color", "--color=never",
        }),
        flag_patterns=(
            re.compile(r"-[ABC]\d{1,6}"),
            re.compile(r"--(?:context|before-context|after-context)=\d{1,6}"),
        ),
        value_flags=(
            ("-A", _WT_NUMBER_RE), ("-B", _WT_NUMBER_RE),
            ("-C", _WT_NUMBER_RE), ("-e", None),
        ),
        paths=False,
    ),
    "blame": _WtGreenSpec(
        exact_flags=frozenset({
            "-w", "--porcelain", "--line-porcelain", "--no-color", "--color=never",
            "--date=short", "--date=iso", "--date=relative", "--root",
        }),
        flag_patterns=(re.compile(r"-L\d{1,6},\d{1,6}"),),
        paths=False,
    ),
    "ls-files": _WtGreenSpec(
        exact_flags=frozenset({
            "--others", "--modified", "--deleted", "--cached",
            "--exclude-standard", "--full-name",
        }),
        paths=False,
    ),
    "rev-parse": _WtGreenSpec(
        exact_flags=frozenset({
            "--abbrev-ref", "--show-toplevel", "--show-prefix", "--verify",
            "--short", "--is-inside-work-tree",
        }),
        paths=False,
    ),
    "describe": _WtGreenSpec(
        exact_flags=frozenset({"--tags", "--always", "--long", "--exact-match"}),
        flag_patterns=(re.compile(r"--abbrev=\d{1,6}"),),
        paths=False,
    ),
    "shortlog": _WtGreenSpec(
        exact_flags=frozenset({
            "-s", "-n", "-sn", "-ns", "--summary", "--numbered",
            "--all", "--no-merges", "--merges",
        }),
        paths=False,
    ),
}
_WT_GIT_GREEN_SUBCOMMANDS = frozenset(_WT_GIT_GREEN_SPECS.keys())
_WT_GREEN_SPECS: dict[str, _WtGreenSpec] = {
    "pwd": _WtGreenSpec(native=True, paths=False, max_args=0),
    "echo": _WtGreenSpec(native=True, paths=False),
    "cat": _WtGreenSpec(native=True, cluster="n"),
    "type": _WtGreenSpec(native=True),
    "head": _WtGreenSpec(
        native=True,
        flag_patterns=(re.compile(r"-\d{1,7}"), re.compile(r"-n\d{1,7}"),
                       re.compile(r"--lines=\d{1,7}")),
        value_flags=(("-n", _WT_NUMBER_RE),),
    ),
    "wc": _WtGreenSpec(native=True, cluster="lwcm"),
    "ls": _WtGreenSpec(native=True, cluster="1aAlhRFp"),
    "dir": _WtGreenSpec(native=True, switches="bsawoqlnd", switch_values=True),
    "grep": _WtGreenSpec(
        exact_flags=frozenset({
            "--line-number", "--ignore-case", "--files-with-matches",
            "--files-without-match", "--count", "--word-regexp", "--line-regexp",
            "--invert-match", "--fixed-strings", "--extended-regexp", "--basic-regexp",
            "--no-messages", "--with-filename", "--no-filename",
            "--only-matching", "--color=never", "--binary-files=without-match",
        }),
        flag_patterns=(
            re.compile(r"-[ABCm]\d{1,4}"),
            re.compile(r"--(?:max-count|context|before-context|after-context)=\d{1,4}"),
        ),
        cluster="nilLcwvxEFGHhosqI",  # без -r/-R: они игнорируют .gitignore и читают .git/секреты
        value_flags=(
            ("-A", _WT_NUMBER_RE), ("-B", _WT_NUMBER_RE), ("-C", _WT_NUMBER_RE),
            ("-m", _WT_NUMBER_RE), ("-e", None),
        ),
        pattern_first=True,
    ),
    "rg": _WtGreenSpec(
        exact_flags=frozenset({
            "--line-number", "--ignore-case", "--files-with-matches", "--count",
            "--word-regexp", "--invert-match", "--fixed-strings", "--smart-case",
            "--case-sensitive", "--no-heading", "--heading", "--with-filename",
            "--no-filename", "--no-messages", "--only-matching",
            "--vimgrep", "--color=never", "--sort=path", "--stats",
        }),
        flag_patterns=(re.compile(r"-[ABCmM]\d{1,4}"),),
        cluster="nilcwvFSsHNoI",  # без -L (ссылки), -u (игнор .gitignore), -z (распаковщики), --hidden, --files
        value_flags=(
            ("-A", _WT_NUMBER_RE), ("-B", _WT_NUMBER_RE), ("-C", _WT_NUMBER_RE),
            ("-m", _WT_NUMBER_RE), ("-M", _WT_NUMBER_RE), ("-e", None),
            ("-t", _WT_TYPE_NAME_RE), ("-T", _WT_TYPE_NAME_RE),
            ("--type", _WT_TYPE_NAME_RE), ("--type-not", _WT_TYPE_NAME_RE),
        ),
        pattern_first=True,
    ),
    # Без /s (обход папок идёт и по junction-ссылкам), /g: /f: /d: (чтение путей).
    "findstr": _WtGreenSpec(switches="inmlrxvbepo", pattern_first=True),
}
_WT_GREEN_SPECS["tail"] = _WT_GREEN_SPECS["head"]


@dataclass(frozen=True)
class _WtGreenPlan:
    program: str
    args: tuple[str, ...]  # проверенные аргументы (для git — после подкоманды)
    paths: tuple[str, ...]  # позиционные аргументы-пути (проверяются по сессии)
    native: bool
    git_subcommand: str = ""


def _wt_green_plan(clean: str) -> Optional[_WtGreenPlan]:
    """Разбор «зелёной» команды по белому списку. None — команда не зелёная."""
    if _WT_SHELL_META_RE.search(clean):
        return None
    tokens = clean.split()
    if not tokens or not all(_WT_GREEN_TOKEN_RE.fullmatch(tok) for tok in tokens):
        return None
    program = tokens[0].lower()
    if program.endswith(".exe"):
        program = program[:-4]
    args = tokens[1:]
    git_subcommand = ""
    if program == "git":
        if not args or args[0].lower() not in _WT_GIT_GREEN_SPECS:
            return None
        git_subcommand, args = args[0].lower(), args[1:]
        spec = _WT_GIT_GREEN_SPECS[git_subcommand]
    else:
        spec = _WT_GREEN_SPECS.get(program)
        if spec is None:
            return None
    if len(args) > spec.max_args:
        return None
    value_rules = dict(spec.value_flags)
    cluster_re = (
        re.compile(r"-[" + re.escape(spec.cluster) + r"]+") if spec.cluster else None
    )
    positional: list[str] = []
    pending_value: Optional[str] = None
    only_positional = False
    saw_pattern_flag = False
    for tok in args:
        if pending_value is not None:
            flag, pending_value = pending_value, None
            rule = value_rules[flag]
            # Значение не может выглядеть как флаг: «rg -e --pre=sh» не пройдёт.
            if not tok.startswith("-") and (rule is None or rule.fullmatch(tok)):
                continue
            # Флаг бывает и без значения («git grep -n TODO»): тогда токен
            # разбираем как обычный. Иначе значение не подходит — не зелёная.
            if flag not in spec.exact_flags:
                return None
        if not only_positional and tok == "--":
            # Windows-программы с /ключами (findstr, dir) НЕ поддерживают `--`
            # как конец флагов: findstr проигнорирует `--` и выполнит `/d:...`.
            if spec.switches:
                return None
            only_positional = True
            continue
        if not only_positional and tok.startswith("-") and tok != "-":
            if tok in value_rules:
                pending_value = tok
                saw_pattern_flag = saw_pattern_flag or tok == "-e"
                continue
            if tok in spec.exact_flags or any(p.fullmatch(tok) for p in spec.flag_patterns):
                continue
            if cluster_re is not None and cluster_re.fullmatch(tok):
                continue
            return None
        if not only_positional and spec.switches and tok.startswith("/"):
            letter = tok[1:2].lower()
            simple = len(tok) == 2 and letter in spec.switches
            valued = (
                spec.switch_values
                and letter in spec.switches
                and re.fullmatch(r"/[A-Za-z]:?-?[A-Za-z]{1,6}", tok) is not None
            )
            if simple or valued:
                continue
            return None
        positional.append(tok)
    if pending_value is not None and pending_value not in spec.exact_flags:
        return None
    paths: list[str] = []
    if program == "findstr":
        # findstr.exe разбирает /ключи и -ключи в ЛЮБОЙ позиции командной строки.
        if any(tok.startswith("/") or tok.startswith("-") for tok in positional):
            return None
    if spec.paths:
        candidates = positional
        if spec.pattern_first and not saw_pattern_flag:
            candidates = positional[1:]
        for tok in candidates:
            if tok == "-" or _WT_OUTSIDE_PATH_RE.search(tok) or ":" in tok:
                return None
            for part in tok.replace("\\", "/").split("/"):
                if part not in ("", ".") and _wt_path_part_error(part) is not None:
                    return None
            paths.append(tok)
    elif program == "git":
        # Без шаблона (-e или позиционного) git grep съест первый pathspec из
        # _WT_GIT_SECRET_EXCLUDES как шаблон поиска и распечатает .env при -v -F.
        if git_subcommand == "grep" and not saw_pattern_flag and not positional:
            return None
        for tok in positional:
            # Блокируем rev:path (HEAD:secret.key) и magic pathspec :(...) в зелёных git-командах.
            if _WT_OUTSIDE_PATH_RE.search(tok) or ":" in tok or _wt_is_secret_relpath(tok):
                return None
    return _WtGreenPlan(
        program=program,
        args=tuple(args),
        paths=tuple(paths),
        native=spec.native,
        git_subcommand=git_subcommand,
    )
_WT_ELEVATED_REFUSED_COMMANDS = frozenset(
    {"project_session_start", "project_exec", "project_apply", "project_file"}
)
# Команды проектов, которые могут идти долго: в _serve_commands — фоновыми задачами.
_WT_BACKGROUND_COMMANDS = frozenset(
    {"project_exec", "project_session_start", "project_diff", "project_apply"}
)
# Служебные вызовы git самого моста: конфиг копии не должен запускать код
# (fsmonitor/hooks/внешний diff), даже если его успели изменить.
_WT_GIT = [
    "git",
    "-c", "core.fsmonitor=false",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "core.untrackedCache=false",
]
_WT_RED_COMMAND_RE = re.compile(
    r"(?:^|[\s;&|()])(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|"
    r"ssh|scp|sftp|ftp|nc|ncat|netcat|sudo|runas|reg|netsh|sc|icacls|takeown|"
    r"winget|choco|apt|apt-get|brew|docker|shutdown|reboot|poweroff|diskpart|"
    r"format-volume|clear-disk)(?=$|[\s;&|()])|"
    r"\bgit\s+(?:push|fetch|pull|clone|remote\s+add|remote\s+set-url|submodule)\b|"
    r"\b(?:npm|pnpm|yarn|pip|pip3|uv)\s+(?:install|add|publish|upgrade)\b|"
    r"\bflutter\s+pub\s+add\b",
    re.IGNORECASE,
)
_WT_OUTPUT_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"hf_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|"
    r"(?i:(?:store|key)Password\s*[=:]\s*\S+)|"
    r"Bearer\s+[A-Za-z0-9._-]{16,})",
)
_WT_COPY_SKIP_DIRS = {
    ".git",
    ".dart_tool",
    "node_modules",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".gradle",
    "dist",
    ".ssh",
}
_WT_ENV_SECRET_KEY_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASS|CREDENTIAL|AUTH|COOKIE)",
    re.IGNORECASE,
)


def _wt_redact(text: str) -> str:
    return _WT_OUTPUT_SECRET_RE.sub("[REDACTED]", text)


def _wt_is_secret_relpath(rel_path: str) -> bool:
    # NTFS молча отрезает хвостовые точки/пробелы и понимает потоки «имя:поток»:
    # «key.properties.» и «.env::$DATA» — это те же секретные файлы.
    parts = [
        part.split(":", 1)[0].rstrip(" .")
        for part in rel_path.replace("\\", "/").split("/")
    ]
    norm = "/".join(part for part in parts if part)
    if not norm:
        return False
    return bool(_WT_SECRET_NAME_RE.search("/" + norm))


# Имена, которые Windows понимает не так, как написано: устройства (CON, NUL…),
# хвостовые точки/пробелы, потоки NTFS («:»), короткие имена 8.3 («GIT~1»).
_WT_WIN_RESERVED_NAME_RE = re.compile(
    r"^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|"
    r"conin\$|conout\$|clock\$)(?:\..*)?$",
    re.IGNORECASE,
)
_WT_BAD_NAME_CHARS_RE = re.compile(r'[\x00-\x1f<>:"|?*]')
_WT_SHORT_NAME_RE = re.compile(r"~\d")


def _wt_path_part_error(part: str) -> Optional[str]:
    """Почему эта часть пути небезопасна в Windows/NTFS (None — безопасна)."""
    if _WT_BAD_NAME_CHARS_RE.search(part):
        return "В имени недопустимые символы (: * ? < > | кавычки или управляющие)."
    if part.rstrip(" .") != part:
        return "Имя не может заканчиваться точкой или пробелом: Windows их молча отрезает."
    if _WT_WIN_RESERVED_NAME_RE.match(part):
        return "Зарезервированное имя устройства Windows (CON, NUL, COM1…) запрещено."
    if _WT_SHORT_NAME_RE.search(part):
        return "Короткие имена Windows вида NAME~1 запрещены: они могут указывать на другой файл."
    return None


def _wt_split_rel(rel_path: str) -> list[str]:
    """Проверенные части относительного пути внутри копии (ValueError — небезопасно)."""
    rel = (rel_path or "").strip().replace("\\", "/")
    if not rel or rel.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", rel):
        raise ValueError("Путь должен быть относительным, внутри копии проекта.")
    parts = [part for part in rel.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("Выход за пределы копии проекта запрещён.")
    for part in parts:
        error = _wt_path_part_error(part)
        if error is not None:
            raise ValueError(error)
    if any(part.lower() == ".git" for part in parts):
        raise ValueError("Папка .git недоступна агенту.")
    return parts


def _wt_is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


def _wt_has_link_in_chain(base: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(base)
    except ValueError:
        return True
    cur = base
    for part in rel.parts:
        cur = cur / part
        # lexists, а не exists: битая ссылка «не существует», но запись через
        # неё создаст файл там, куда она указывает.
        if os.path.lexists(cur) and _wt_is_reparse_or_symlink(cur):
            return True
    return False


def _wt_read_head(path: Path, limit: int) -> bytes:
    """Не больше limit байт с начала файла — без чтения всего файла в память."""
    with open(path, "rb") as handle:
        return handle.read(max(0, limit))


def _wt_same_content(a: Path, b: Path) -> bool:
    """Сравнение больших файлов по кускам, без загрузки целиком."""
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
        with open(a, "rb") as fa, open(b, "rb") as fb:
            while True:
                ca, cb = fa.read(1024 * 1024), fb.read(1024 * 1024)
                if ca != cb:
                    return False
                if not ca:
                    return True
    except OSError:
        return False


async def _wt_read_capped(stream: Optional[asyncio.StreamReader], limit: int) -> tuple[bytes, bool]:
    """Читает трубу до конца, но хранит не больше limit байт (остальное сливается)."""
    if stream is None:
        return b"", False
    kept = bytearray()
    truncated = False
    while True:
        chunk = await stream.read(64 * 1024)
        if not chunk:
            break
        room = limit - len(kept)
        if room > 0:
            kept.extend(chunk[:room])
        if len(chunk) > room:
            truncated = True
    return bytes(kept), truncated


if sys.platform == "win32":

    class _WtIoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_ulonglong)
            for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )
        ]

    class _WtJobBasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _WtJobExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _WtJobBasicLimits),
            ("IoInfo", _WtIoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


class _WtProcessTree:
    """Команда агента вместе со всеми потомками.

    Windows: Job Object с KILL_ON_JOB_CLOSE — «Стоп» гасит и cmd.exe, и всё, что
    он запустил (proc.kill() убивает только cmd.exe, дети живут и держат файлы).
    Если Job Object недоступен — taskkill /T /F. POSIX: своя группа процессов.
    """

    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.pid = proc.pid
        self._lock = threading.Lock()
        self._job: Optional[int] = None
        self._closed = False
        if sys.platform == "win32":
            self._job = self._attach_job(proc)

    @classmethod
    def _attach_job(cls, proc: asyncio.subprocess.Process) -> Optional[int]:
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.restype = ctypes.c_void_p
            kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            kernel32.SetInformationJobObject.restype = ctypes.c_int
            kernel32.SetInformationJobObject.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
            ]
            kernel32.AssignProcessToJobObject.restype = ctypes.c_int
            kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            popen = proc._transport.get_extra_info("subprocess")  # type: ignore[attr-defined]
            handle = int(getattr(popen, "_handle"))
            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                return None
            info = _WtJobExtendedLimits()
            info.BasicLimitInformation.LimitFlags = cls._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                job, cls._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info),
            ) and kernel32.AssignProcessToJobObject(job, handle)
            if not ok:
                kernel32.CloseHandle(job)
                return None
            return int(job)
        except Exception:
            return None

    def kill(self) -> None:
        """Синхронно гасит всё дерево. Безопасно звать из любого потока и повторно."""
        with self._lock:
            # После close() процесс уже завершён и Job Object закрыт: не дергаем
            # taskkill/killpg по потенциально переиспользованному OS PID.
            if self._closed:
                return
            if sys.platform == "win32":
                if self._job is not None:
                    try:
                        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                        kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
                        if kernel32.TerminateJobObject(self._job, 1):
                            return
                    except Exception:
                        pass
                taskkill = os.path.join(
                    os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe"
                )
                try:
                    subprocess.run(
                        [taskkill, "/T", "/F", "/PID", str(self.pid)],
                        capture_output=True,
                        timeout=10,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except Exception:
                    pass
                return
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except (OSError, AttributeError):
                pass

    def close(self) -> None:
        """Закрывает Job Object: с KILL_ON_JOB_CLOSE это гасит и брошенных потомков."""
        with self._lock:
            if self._closed:
                return
            if sys.platform == "win32":
                self._closed = True
                job = self._job
                self._job = None
                if job is not None:
                    try:
                        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                        kernel32.CloseHandle(job)
                    except Exception:
                        pass
            else:
                try:
                    os.killpg(self.pid, signal.SIGKILL)
                except (OSError, AttributeError):
                    pass
                self._closed = True


@dataclass
class _AllowedProject:
    project_id: str
    name: str
    root: Path
    is_git: bool


@dataclass
class _WorktreeSession:
    session_id: str
    project: _AllowedProject
    work_dir: Path
    branch_name: Optional[str]
    created_at: float
    active_proc: Optional[asyncio.subprocess.Process] = None
    # Команда занята с момента проверки «busy» — ещё до запуска процесса,
    # иначе две команды подряд проскочили бы проверку обе.
    running: bool = False
    # True во время apply_session: параллельный discard_session не снесёт work_dir.
    applying: bool = False
    # True после discard_session / cleanup: запоздавший exec не запустит процесс.
    discarded: bool = False
    cancel_requested: bool = False
    process_tree: Optional[_WtProcessTree] = None
    last_used: float = 0.0
    # Отпечаток служебных файлов git копии (.git-файл, config, attributes):
    # если их подменили во время работы агента, мост не запускает git на копии.
    git_guard: str = ""
    git_guard_paths: tuple[Path, ...] = ()
    # Идентификатор клиента-владельца (пусто — локальный вызов вне сетевого клиента).
    owner_id: str = ""


_WT_REVISION_RE = re.compile(r"[0-9a-f]{64}")


@dataclass
class _WorktreePending:
    """Снимок правок копии: ровно то, что запишет apply, и его ревизия (SHA-256).

    `apply_session` пишет байты из этого снимка, а не перечитывает диск, поэтому
    в основной проект попадает именно просмотренная ревизия.
    """

    revision: str
    patch: bytes = b""
    patch_paths: list[str] = field(default_factory=list)
    new_files: list[tuple[str, bytes]] = field(default_factory=list)
    writes: list[tuple[str, bytes]] = field(default_factory=list)
    deletes: list[str] = field(default_factory=list)
    changes: list[tuple[str, str]] = field(default_factory=list)
    originals: dict[str, bytes] = field(default_factory=dict)


# Файлы, через которые правка может сама запустить код (IDE, CI, сборка, скрипты):
# в diff их показываем отдельным предупреждением.
_WT_RISKY_PATH_RE = re.compile(
    r"(?:^|/)(?:\.vscode|\.idea|\.github|\.gitlab|\.husky|\.devcontainer|\.circleci)/|"
    r"(?:^|/)(?:\.git(?:attributes|modules|ignore)|\.npmrc|\.yarnrc(?:\.yml)?|Makefile|"
    r"CMakeLists\.txt|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|gradle\.properties|"
    r"gradlew(?:\.bat)?|package\.json|pyproject\.toml|setup\.py|conftest\.py|pubspec\.yaml|"
    r"Dockerfile|docker-compose\.ya?ml|\.pre-commit-config\.yaml|analysis_options\.yaml)$|"
    r"\.(?:bat|cmd|ps1|psm1|sh|bash|vbs|exe|dll|lnk|reg|scr|jar)$",
    re.IGNORECASE,
)


def _wt_subprocess_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


_WT_RG_SECRET_EXCLUDES: tuple[str, ...] = (
    "--iglob", "!.env",
    "--iglob", "!.env.*",
    "--iglob", "!.dev.vars",
    "--iglob", "!.dev.vars.*",
    "--iglob", "!key.properties",
    "--iglob", "!*.pem",
    "--iglob", "!*.key",
    "--iglob", "!*.p12",
    "--iglob", "!*.pfx",
    "--iglob", "!*.p8",
    "--iglob", "!*.jks",
    "--iglob", "!*.keystore",
    "--iglob", "!*.kdbx",
    "--iglob", "!*.ppk",
    "--iglob", "!*secret*",
    "--iglob", "!**/*secret*/**",
    "--iglob", "!*credential*",
    "--iglob", "!**/*credential*/**",
    "--iglob", "!*password*",
    "--iglob", "!**/*password*/**",
    "--iglob", "!id_rsa*",
    "--iglob", "!id_ed25519*",
    "--iglob", "!id_ecdsa*",
    "--iglob", "!authorized_keys",
    "--iglob", "!.npmrc",
    "--iglob", "!.pypirc",
    "--iglob", "!.netrc",
    "--iglob", "!_netrc",
    "--iglob", "!.git-credentials",
    "--iglob", "!.ssh",
    "--iglob", "!**/.ssh/**",
    "--iglob", "!.aws",
    "--iglob", "!**/.aws/**",
    "--iglob", "!.azure",
    "--iglob", "!**/.azure/**",
    "--iglob", "!.kube",
    "--iglob", "!**/.kube/**",
    "--iglob", "!.gnupg",
    "--iglob", "!**/.gnupg/**",
    "--iglob", "!.docker",
    "--iglob", "!**/.docker/**",
)

_WT_GIT_SECRET_EXCLUDES: tuple[str, ...] = (
    ":(top,exclude,icase,glob)**/.env",
    ":(top,exclude,icase,glob)**/.env/**",
    ":(top,exclude,icase,glob)**/.env.*",
    ":(top,exclude,icase,glob)**/.env.*/**",
    ":(top,exclude,icase,glob)**/.dev.vars",
    ":(top,exclude,icase,glob)**/.dev.vars/**",
    ":(top,exclude,icase,glob)**/.dev.vars.*",
    ":(top,exclude,icase,glob)**/.dev.vars.*/**",
    ":(top,exclude,icase,glob)**/key.properties",
    ":(top,exclude,icase,glob)**/*.pem",
    ":(top,exclude,icase,glob)**/*.key",
    ":(top,exclude,icase,glob)**/*.p12",
    ":(top,exclude,icase,glob)**/*.pfx",
    ":(top,exclude,icase,glob)**/*.p8",
    ":(top,exclude,icase,glob)**/*.jks",
    ":(top,exclude,icase,glob)**/*.keystore",
    ":(top,exclude,icase,glob)**/*.kdbx",
    ":(top,exclude,icase,glob)**/*.ppk",
    ":(top,exclude,icase,glob)**/*secret*",
    ":(top,exclude,icase,glob)**/*secret*/**",
    ":(top,exclude,icase,glob)**/*credential*",
    ":(top,exclude,icase,glob)**/*credential*/**",
    ":(top,exclude,icase,glob)**/*password*",
    ":(top,exclude,icase,glob)**/*password*/**",
    ":(top,exclude,icase,glob)**/id_rsa*",
    ":(top,exclude,icase,glob)**/id_ed25519*",
    ":(top,exclude,icase,glob)**/id_ecdsa*",
    ":(top,exclude,icase,glob)**/authorized_keys",
    ":(top,exclude,icase,glob)**/.npmrc",
    ":(top,exclude,icase,glob)**/.pypirc",
    ":(top,exclude,icase,glob)**/.netrc",
    ":(top,exclude,icase,glob)**/_netrc",
    ":(top,exclude,icase,glob)**/.git-credentials",
    ":(top,exclude,icase,glob)**/.ssh",
    ":(top,exclude,icase,glob)**/.ssh/**",
    ":(top,exclude,icase,glob)**/.aws",
    ":(top,exclude,icase,glob)**/.aws/**",
    ":(top,exclude,icase,glob)**/.azure",
    ":(top,exclude,icase,glob)**/.azure/**",
    ":(top,exclude,icase,glob)**/.kube",
    ":(top,exclude,icase,glob)**/.kube/**",
    ":(top,exclude,icase,glob)**/.gnupg",
    ":(top,exclude,icase,glob)**/.gnupg/**",
    ":(top,exclude,icase,glob)**/.docker",
    ":(top,exclude,icase,glob)**/.docker/**",
)


def _wt_decode_console(raw: bytes, *, truncated: bool = False) -> str:
    """Декодирует вывод консоли: UTF-8, а на Windows при OEM-байтах — кодовую страницу консоли."""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        # Обрезка ровно по лимиту WORKTREE_MAX_OUTPUT_BYTES может разрезать последний
        # многобайтовый UTF-8 символ (unexpected end of data на конце буфера).
        # Для необрезанного вывода (например, CP866 «OK: р» с 0xe0 на конце)
        # хвост НЕ отбрасываем — отдаём декодеру кодовой страницы Windows.
        if (
            truncated
            and exc.reason == "unexpected end of data"
            and exc.end == len(raw)
            and exc.start >= len(raw) - 3
            and exc.start > 0
        ):
            try:
                return raw[: exc.start].decode("utf-8")
            except UnicodeDecodeError:
                pass
        if sys.platform == "win32":
            try:
                kernel32 = ctypes.windll.kernel32
                cp = kernel32.GetConsoleOutputCP()
                if not cp:
                    cp = kernel32.GetOEMCP()
                if cp and cp > 0:
                    return raw.decode(f"cp{cp}", errors="replace")
            except Exception:
                pass
            try:
                import locale

                enc = locale.getpreferredencoding(False)
                if enc:
                    return raw.decode(enc, errors="replace")
            except Exception:
                pass
        return raw.decode("utf-8", errors="replace")


def _wt_run_git_capped(
    argv: Sequence[str],
    *,
    timeout: int = 30,
    max_bytes: int = WORKTREE_MAX_PENDING_TOTAL_BYTES,
) -> tuple[int, bytes, bytes]:
    """Запускает служебный git с жёстким потолком памяти на stdout/stderr."""
    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **_wt_subprocess_kwargs(),
    )
    out = bytearray()
    err = bytearray()
    overflow = False

    def _drain(pipe: Any, buf: bytearray, cap: int, *, fail_on_cap: bool) -> None:
        nonlocal overflow
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(65536)
                if not chunk:
                    break
                if len(buf) < cap:
                    buf.extend(chunk[: cap - len(buf)])
                if fail_on_cap and len(buf) >= cap:
                    overflow = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    t_out = threading.Thread(
        target=_drain, args=(proc.stdout, out, max_bytes + 1), kwargs={"fail_on_cap": True}, daemon=True
    )
    t_err = threading.Thread(
        target=_drain, args=(proc.stderr, err, 65536), kwargs={"fail_on_cap": False}, daemon=True
    )
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raise RuntimeError("Служебная команда git превысила таймаут.")
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    if overflow or len(out) > max_bytes:
        raise ValueError(
            "Объём diff/данных git превышает лимит памяти для просмотра на телефоне."
        )
    return rc, bytes(out), bytes(err)


def _wt_is_binary(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _wt_new_file_diff(rel: str, data: bytes) -> str:
    """Diff нового файла целиком: содержимое новых файлов тоже должно быть видно."""
    head = f"diff --git a/{rel} b/{rel}\nnew file\n--- /dev/null\n+++ b/{rel}\n"
    if _wt_is_binary(data):
        return head + f"Binary file, {len(data)} bytes\n"
    lines = data.decode("utf-8").splitlines()
    return head + "".join(f"+{line}\n" for line in lines)


def _wt_text_diff(rel: str, old: Optional[bytes], new: Optional[bytes]) -> str:
    if old is None and new is not None:
        return _wt_new_file_diff(rel, new)
    if new is None:
        return f"diff --git a/{rel} b/{rel}\ndeleted file\n"
    if _wt_is_binary(old or b"") or _wt_is_binary(new):
        return f"diff --git a/{rel} b/{rel}\nBinary file changed, {len(new)} bytes\n"
    return f"diff --git a/{rel} b/{rel}\n" + "".join(
        difflib.unified_diff(
            (old or b"").decode("utf-8").splitlines(keepends=True),
            new.decode("utf-8").splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
    )


def _wt_replace_once(text: str, old: str, new: str) -> str:
    """Та же замена, что в шаблоне ComputerAgent: точное совпадение, затем по строкам."""

    def unique(matches: Any) -> Optional[tuple[int, int]]:
        first: Optional[tuple[int, int]] = None
        lines: list[str] = []
        count = 0
        for start, end, line in matches:
            count += 1
            if first is None:
                first = start, end
            if len(lines) < 20:
                lines.append(str(line))
        if count > 1:
            shown = ", ".join(lines) + (", ..." if count > len(lines) else "")
            raise ValueError(
                f"OLD matched {count} times, starting on lines {shown}. Include more context."
            )
        return first

    def exact_matches() -> Any:
        previous, line = 0, 1
        for match in re.finditer("(?=" + re.escape(old) + ")", text):
            start = match.start()
            line += text.count("\n", previous, start)
            yield start, start + len(old), line
            previous = start

    location = unique(exact_matches())
    if location is None:
        lines = list(io.StringIO(text, newline=""))
        wanted = [line.strip() for line in io.StringIO(old, newline="")]
        trimmed = [line.strip() for line in lines]
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line))

        def trimmed_matches() -> Any:
            if any(wanted):
                for index in range(len(lines) - len(wanted) + 1):
                    if trimmed[index] == wanted[0] and trimmed[index:index + len(wanted)] == wanted:
                        end = index + len(wanted) - 1
                        ending = len(lines[end]) - len(lines[end].rstrip("\r\n"))
                        yield offsets[index], offsets[end + 1] - ending, index + 1

        location = unique(trimmed_matches())
    if location is None:
        total = text.count("\n") + bool(text and not text.endswith("\n"))
        raise ValueError(
            f"OLD was not found in {total} lines. Read the file again and copy the current text."
        )
    start, end = location
    return text[:start] + new + text[end:]


def _wt_hash_chunk(digest: Any, data: bytes) -> None:
    digest.update(len(data).to_bytes(8, "big"))
    digest.update(data)


def _wt_projects_config_path() -> Path:
    """Белый список проектов владельца (тесты подменяют его на пустой)."""
    return Path.home() / ".ai_workbench_pc_projects.json"


class _WtDirtyWriteError(OSError):
    """Частично записанный файл остался на диске после неудачного удаления."""


def _wt_unquote_git_path(raw: str) -> str:
    """Декодирует путь из заголовка git diff (в т.ч. C-экранированный в кавычках)."""
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        out = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if nxt in "01234567" and i + 3 < n and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                    oct_val = int(inner[i + 1 : i + 4], 8)
                    if oct_val <= 255:
                        out.append(oct_val)
                        i += 4
                        continue
                esc = {
                    "a": b"\a",
                    "b": b"\b",
                    "f": b"\f",
                    "n": b"\n",
                    "r": b"\r",
                    "t": b"\t",
                    "v": b"\v",
                    "\\": b"\\",
                    '"': b'"',
                }.get(nxt)
                if esc is not None:
                    out.extend(esc)
                    i += 2
                    continue
            out.extend(ch.encode("utf-8", errors="surrogateescape"))
            i += 1
        return out.decode("utf-8", errors="surrogateescape")
    return raw


def _wt_parse_git_patch(patch: bytes) -> tuple[list[str], bool]:
    """Извлекает пути и опасные режимы (120000/160000) непосредственно из байтов патча."""
    paths: list[str] = []
    seen: set[str] = set()
    unsafe_mode = False
    in_header = False
    section_header_paths: list[str] = []
    rename_from: Optional[str] = None
    rename_to: Optional[str] = None
    copy_from: Optional[str] = None
    copy_to: Optional[str] = None

    def _flush_section() -> None:
        nonlocal rename_from, rename_to, copy_from, copy_to
        if rename_from and rename_to:
            chosen = [rename_from, rename_to]
        elif copy_from and copy_to:
            chosen = [copy_from, copy_to]
        else:
            chosen = [
                *section_header_paths,
                *(p for p in (rename_from, rename_to, copy_from, copy_to) if p),
            ]
        for rel in chosen:
            if rel and rel not in seen:
                seen.add(rel)
                paths.append(rel)
        section_header_paths.clear()
        rename_from = None
        rename_to = None
        copy_from = None
        copy_to = None

    # Разбиваем строго по '\n' (как git apply), а не splitlines(): одиночный '\r'
    # внутри строки ханка не должен начинать фальшивый заголовок rename/copy.
    for raw_line in patch.split(b"\n"):
        if raw_line.startswith(b"diff --git "):
            _flush_section()
            in_header = True
            line = raw_line[len(b"diff --git ") :].decode("utf-8", errors="surrogateescape")
            tokens: list[str] = []
            # Самый частый случай (без переименования): «a/<p> b/<p>» — симметричная
            # середина точно разбирает даже имена с пробелами и подстрокой « b/».
            if (
                len(line) >= 5
                and len(line) % 2 == 1
                and line.startswith("a/")
                and not line.startswith('"')
            ):
                mid = len(line) // 2
                if line[mid] == " " and line[mid + 1 :].startswith("b/"):
                    left_rel = line[2:mid]
                    right_rel = line[mid + 3 :]
                    if left_rel == right_rel:
                        tokens = [f"a/{left_rel}", f"b/{right_rel}"]
            if not tokens:
                i = 0
                n = len(line)
                while i < n and len(tokens) < 2:
                    while i < n and line[i] == " ":
                        i += 1
                    if i >= n:
                        break
                    if line[i] == '"':
                        j = i + 1
                        while j < n:
                            if line[j] == "\\" and j + 1 < n:
                                j += 2
                                continue
                            if line[j] == '"':
                                j += 1
                                break
                            j += 1
                        tokens.append(_wt_unquote_git_path(line[i:j]))
                        i = j
                    else:
                        j = line.find(" b/", i) if not tokens else n
                        if not tokens and j < 0:
                            j = line.find(' "b/', i)
                        if j < 0:
                            j = n
                        tokens.append(line[i:j])
                        i = j
            for tok in tokens:
                rel = tok[2:] if tok.startswith(("a/", "b/")) else tok
                if rel:
                    section_header_paths.append(rel)
        elif in_header:
            if raw_line.startswith((b"--- ", b"+++ ", b"@@ ", b"Binary files ", b"GIT binary patch")):
                in_header = False
            elif raw_line.startswith(b"rename from "):
                rename_from = _wt_unquote_git_path(
                    raw_line[len(b"rename from ") :].decode("utf-8", errors="surrogateescape")
                )
            elif raw_line.startswith(b"rename to "):
                rename_to = _wt_unquote_git_path(
                    raw_line[len(b"rename to ") :].decode("utf-8", errors="surrogateescape")
                )
            elif raw_line.startswith(b"copy from "):
                copy_from = _wt_unquote_git_path(
                    raw_line[len(b"copy from ") :].decode("utf-8", errors="surrogateescape")
                )
            elif raw_line.startswith(b"copy to "):
                copy_to = _wt_unquote_git_path(
                    raw_line[len(b"copy to ") :].decode("utf-8", errors="surrogateescape")
                )
            elif raw_line.startswith(
                (
                    b"old mode 120000",
                    b"new mode 120000",
                    b"deleted file mode 120000",
                    b"new file mode 120000",
                    b"old mode 160000",
                    b"new mode 160000",
                    b"deleted file mode 160000",
                    b"new file mode 160000",
                )
            ):
                unsafe_mode = True
    _flush_section()
    return paths, unsafe_mode


def _wt_format_git_patch_preview(patch: bytes) -> str:
    """Форматирует байты `--binary` патча для показа человеку без мусора base85."""
    lines = patch.decode("utf-8", errors="replace").splitlines(keepends=True)
    out: list[str] = []
    in_bin = False
    for line in lines:
        if line.startswith("GIT binary patch"):
            in_bin = True
            out.append("[содержимое бинарного патча скрыто]\n")
            continue
        if in_bin:
            if line.startswith("diff --git "):
                in_bin = False
                out.append(line)
            continue
        out.append(line)
    return "".join(out)


class ProjectWorktreeManager:
    """Fail-closed local project whitelist + isolated git worktree / copy runner."""

    def __init__(
        self,
        project_roots: Optional[Sequence[str | Path]] = None,
        *,
        config_path: Optional[Path] = None,
        worktree_base: Optional[Path] = None,
    ) -> None:
        self._worktree_base = (
            worktree_base
            or Path(tempfile.gettempdir()) / "ai_workbench_pc_worktrees"
        )
        self._projects: dict[str, _AllowedProject] = {}
        self._sessions: dict[str, _WorktreeSession] = {}
        self._starting_count = 0
        self._shutdown_gen = 0
        # Блокировка защищает ТОЛЬКО словарь _sessions и флаги состояния;
        # под ней никогда не выполняются subprocess/дисковые операции.
        self._sessions_lock = threading.RLock()
        roots: list[str | Path] = []
        if project_roots is not None:
            roots.extend(project_roots)
        else:
            cfg = config_path or _wt_projects_config_path()
            if cfg.is_file():
                try:
                    raw = json.loads(cfg.read_text(encoding="utf-8"))
                    if isinstance(raw, dict) and isinstance(raw.get("roots"), list):
                        roots.extend(
                            item for item in raw["roots"] if isinstance(item, str)
                        )
                except Exception:
                    logger.warning("Failed to parse PC project whitelist: %s", cfg)
        home_real = Path(os.path.realpath(Path.home()))
        used_ids: set[str] = set()
        for raw_root in roots:
            try:
                candidate = Path(raw_root).expanduser()
                if not candidate.is_dir() or _wt_is_reparse_or_symlink(candidate):
                    continue
                real = Path(os.path.realpath(candidate))
                # Refuse filesystem root or entire home directory.
                if real == real.parent or real == home_real:
                    continue
                base_id = re.sub(r"[^A-Za-z0-9._-]", "-", real.name).strip("-") or "project"
                base_id = base_id[:48]
                pid = base_id
                suffix = 2
                while pid in used_ids:
                    pid = f"{base_id[:42]}-{suffix}"
                    suffix += 1
                used_ids.add(pid)
                self._projects[pid] = _AllowedProject(
                    project_id=pid,
                    name=real.name,
                    root=real,
                    is_git=(real / ".git").exists(),
                )
            except Exception:
                continue

    @property
    def has_projects(self) -> bool:
        return bool(self._projects)

    @staticmethod
    def _owner_allowed_locked(
        sess: _WorktreeSession,
        owner_id: str,
        active_owners: Optional[Any] = None,
        *,
        rebind: bool = False,
    ) -> bool:
        if not owner_id or not sess.owner_id or sess.owner_id == owner_id:
            return True
        # Если старое подключение-владелец уже отключилось (Wi-Fi переподключение),
        # авторизованный клиент, знающий 128-битный session_id, может вернуть сессию.
        # Поддерживаем live-проверку callable(owner_id) -> bool, чтобы проверять
        # актуальный статус подключения прямо внутри _sessions_lock.
        if active_owners is not None:
            owner_still_active = (
                bool(active_owners(sess.owner_id))
                if callable(active_owners)
                else (sess.owner_id in active_owners)
            )
            if not owner_still_active:
                if rebind:
                    sess.owner_id = owner_id
                return True
        return False

    def _get_session(
        self,
        session_id: str,
        owner_id: str = "",
        *,
        active_owners: Optional[Any] = None,
    ) -> Optional[_WorktreeSession]:
        with self._sessions_lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if not self._owner_allowed_locked(sess, owner_id, active_owners, rebind=True):
                return None
            return sess

    def _try_acquire_session(
        self,
        session_id: str,
        owner_id: str = "",
        *,
        active_owners: Optional[Any] = None,
        applying: bool = False,
    ) -> tuple[Optional[_WorktreeSession], Optional[str]]:
        with self._sessions_lock:
            sess = self._sessions.get(session_id)
            if (
                sess is None
                or sess.discarded
                or not self._owner_allowed_locked(sess, owner_id, active_owners, rebind=True)
            ):
                return None, "session_not_found"
            if self._is_busy(sess):
                return None, "busy"
            # Два параллельных apply_session разных сессий в один проект
            # обходят expected_revision и могут взаимно сломать откат.
            if applying and any(
                other.applying
                and (
                    other.project.project_id == sess.project.project_id
                    or other.project.root == sess.project.root
                )
                for other in self._sessions.values()
            ):
                return None, "busy"
            sess.running = True
            sess.cancel_requested = False
            if applying:
                sess.applying = True
            sess.last_used = time.monotonic()
            return sess, None

    def _release_session(self, sess: _WorktreeSession, *, clear_applying: bool = False) -> None:
        with self._sessions_lock:
            sess.running = False
            if clear_applying:
                sess.applying = False
            sess.last_used = time.monotonic()

    def list_projects(
        self,
        *,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> list[dict[str, Any]]:
        result = []
        with self._sessions_lock:
            # Не показываем другим клиентам 128-битный session_id отключившегося
            # владельца: законный клиент уже знает свой session_id и вернёт его напрямую.
            sessions_snapshot = [
                (sid, sess.project.project_id)
                for sid, sess in self._sessions.items()
                if not sess.discarded
                and (not owner_id or not sess.owner_id or sess.owner_id == owner_id)
            ]
        for proj in self._projects.values():
            branch = ""
            if proj.is_git:
                proc = subprocess.run(
                    [*_WT_GIT, "-C", str(proj.root), "rev-parse", "--abbrev-ref", "HEAD"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    **_wt_subprocess_kwargs(),
                )
                if proc.returncode == 0:
                    branch = proc.stdout.strip()
            active = [sid for sid, pid in sessions_snapshot if pid == proj.project_id]
            result.append(
                {
                    "id": proj.project_id,
                    "name": proj.name,
                    "is_git": proj.is_git,
                    "branch": branch,
                    "active_sessions": active,
                }
            )
        return result

    @staticmethod
    def classify_command(command: str) -> tuple[str, str]:
        """Traffic-light classifier: ('blocked' | 'red' | 'green', reason).

        Fail-closed: без подтверждения выполняются только команды из строгого
        белого списка (см. _wt_green_plan) — и мост запускает их сам, без shell.
        Всё остальное (интерпретаторы, сборка, запись, сеть) требует
        подтверждения владельца на телефоне.
        """
        clean = command.strip()
        if not clean or len(clean) > 19000:
            return "blocked", "Пустая или слишком длинная команда."
        # cmd.exe склеивает кавычки и ^: key.""properties — это key.properties.
        unquoted = _WT_QUOTE_NOISE_RE.sub("", clean)
        if _WT_BLOCKED_COMMAND_RE.search(clean) or _WT_BLOCKED_COMMAND_RE.search(unquoted):
            return "blocked", "Доступ к секретным файлам и системным хранилищам заблокирован."
        if _WT_GIT_TAMPER_RE.search(clean) or _WT_GIT_TAMPER_RE.search(unquoted):
            return (
                "blocked",
                "Изменение настроек git и папки .git заблокировано: так агент мог бы запускать код вне копии.",
            )
        if _wt_green_plan(clean) is not None:
            return "green", ""
        if _WT_RED_COMMAND_RE.search(clean) or _WT_RED_COMMAND_RE.search(unquoted):
            return (
                "red",
                "Команда обращается к сети, удалённому git или системе — требуется подтверждение на телефоне.",
            )
        return (
            "red",
            "Команда может менять файлы или запускать программы с правами вашего "
            "пользователя Windows — требуется подтверждение на телефоне.",
        )

    @staticmethod
    def _is_readonly_command(clean: str) -> bool:
        """Одна читающая команда из белого списка (мост выполнит её без shell)."""
        return _wt_green_plan(clean) is not None

    def _safe_cwd(self, session: _WorktreeSession, cwd_rel: str) -> Path:
        base = Path(os.path.realpath(session.work_dir))
        rel = (cwd_rel or "").strip().replace("\\", "/")
        if not rel or rel in (".", "./"):
            return base
        try:
            parts = _wt_split_rel(rel)
        except ValueError as exc:
            raise ValueError(f"Недопустимая рабочая папка: {exc}") from exc
        if not parts:
            return base
        if _wt_is_secret_relpath("/".join(parts)):
            raise ValueError("Доступ к секретным папкам заблокирован.")
        target = base.joinpath(*parts)
        # Сначала ссылки (lstat по каждой части), потом realpath — не наоборот.
        if _wt_has_link_in_chain(base, target):
            raise ValueError("Папка содержит символическую ссылку.")
        try:
            Path(os.path.realpath(target)).relative_to(base)
        except ValueError as exc:
            raise ValueError("Выход за пределы изолированной копии запрещён.") from exc
        if not target.is_dir():
            raise ValueError("Папка недоступна.")
        return target

    def _trusted_path_dirs(self) -> list[str]:
        """Папки системного PATH, где можно искать программы.

        Без относительных записей и без папок копий и проектов: программу
        «rg.exe», которую агент положил в проект, мост не запустит вместо rg.
        """
        excluded = [os.path.normcase(os.path.realpath(self._worktree_base))]
        excluded.extend(
            os.path.normcase(os.path.realpath(proj.root)) for proj in self._projects.values()
        )
        dirs: list[str] = []
        seen: set[str] = set()
        for raw in os.environ.get("PATH", "").split(os.pathsep):
            entry = raw.strip().strip('"')
            if not entry or not os.path.isabs(entry):
                continue
            try:
                real = os.path.normcase(os.path.realpath(entry))
            except (OSError, ValueError):
                continue
            if any(real == ex or real.startswith(ex.rstrip("\\/") + os.sep) for ex in excluded):
                continue
            if real in seen or not os.path.isdir(real):
                continue
            seen.add(real)
            dirs.append(entry)
        return dirs

    @staticmethod
    def _resolve_program(name: str, dirs: Sequence[str]) -> Optional[str]:
        """Абсолютный путь программы только из переданных папок (в Windows — .exe)."""
        exts = (".exe",) if sys.platform == "win32" else ("",)
        for directory in dirs:
            for ext in exts:
                candidate = os.path.join(directory, name + ext)
                if os.path.isfile(candidate) and (
                    sys.platform == "win32" or os.access(candidate, os.X_OK)
                ):
                    return candidate
        return None

    def _child_env(self) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not _WT_ENV_SECRET_KEY_RE.search(k)
            and not k.upper().startswith("GIT_")
            and k.upper() not in ("RIPGREP_CONFIG_PATH", "GREP_OPTIONS", "GREP_COLOR", "GREP_COLORS")
        }
        env["PATH"] = os.pathsep.join(self._trusted_path_dirs())
        # cmd.exe и CreateProcess не ищут программу в текущей папке (защита
        # от «flutter.bat», подложенного в проект, даже для подтверждённых команд).
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"
        return env

    @staticmethod
    def _spawn_kwargs() -> dict[str, Any]:
        if sys.platform == "win32":
            return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        return {"start_new_session": True}

    @staticmethod
    def _git_guard_paths(work_dir: Path) -> tuple[Path, ...]:
        proc = subprocess.run(
            [*_WT_GIT, "-C", str(work_dir), "rev-parse", "--git-dir", "--git-common-dir"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            **_wt_subprocess_kwargs(),
        )
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if proc.returncode != 0 or len(lines) != 2:
            raise RuntimeError("git не смог описать служебные папки копии.")
        git_dir, common = (
            Path(item) if os.path.isabs(item) else work_dir / item for item in lines
        )
        return (
            work_dir / ".git",
            work_dir / ".gitattributes",
            git_dir / "commondir",
            git_dir / "config.worktree",
            common / "config",
            common / "config.worktree",
            common / "info" / "attributes",
        )

    @staticmethod
    def _git_guard_digest(paths: Sequence[Path]) -> str:
        digest = hashlib.sha256(b"aiwb-git-guard-v1\0")
        for path in paths:
            _wt_hash_chunk(digest, str(path).encode("utf-8", errors="surrogateescape"))
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                _wt_hash_chunk(digest, b"-")
                continue
            except OSError:
                _wt_hash_chunk(digest, b"!error")
                continue
            if not stat.S_ISREG(st.st_mode) or _wt_is_reparse_or_symlink(path):
                _wt_hash_chunk(digest, b"!not-a-regular-file")
                continue
            if st.st_size > 1024 * 1024:
                _wt_hash_chunk(digest, b"!too-big")
                continue
            _wt_hash_chunk(digest, path.read_bytes())
        return digest.hexdigest()

    def _verify_git_guard(self, sess: _WorktreeSession) -> None:
        if not sess.project.is_git or not sess.git_guard:
            return
        if self._git_guard_digest(sess.git_guard_paths) != sess.git_guard:
            raise ValueError(
                "Служебные файлы git копии или проекта (.git, config) изменились во время "
                "работы агента. Ради безопасности мост больше не запускает git в этой копии: "
                "нажмите «Отменить» и начните заново."
            )

    def _cleanup_session_resources(self, sess: _WorktreeSession) -> None:
        """Останавливает дерево процессов и удаляет worktree/ветку строго ВНЕ _sessions_lock."""
        with self._sessions_lock:
            sess.cancel_requested = True
            tree = sess.process_tree
            proc = sess.active_proc
        if tree is not None:
            tree.kill()
        elif proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
        if sess.project.is_git:
            try:
                subprocess.run(
                    [
                        *_WT_GIT,
                        "-C",
                        str(sess.project.root),
                        "worktree",
                        "remove",
                        "--force",
                        str(sess.work_dir),
                    ],
                    capture_output=True,
                    timeout=30,
                    **_wt_subprocess_kwargs(),
                )
            except Exception:
                logger.debug("git worktree remove failed for %s", sess.session_id, exc_info=True)
            if sess.branch_name:
                try:
                    subprocess.run(
                        [
                            *_WT_GIT,
                            "-C",
                            str(sess.project.root),
                            "branch",
                            "-D",
                            sess.branch_name,
                        ],
                        capture_output=True,
                        timeout=15,
                        **_wt_subprocess_kwargs(),
                    )
                except Exception:
                    logger.debug("git branch -D failed for %s", sess.session_id, exc_info=True)
        shutil.rmtree(sess.work_dir, ignore_errors=True)

    def reap_idle(self, now: Optional[float] = None) -> list[str]:
        """Удаляет брошенные сессии (дольше часа без команд и без работающей команды)."""
        current = time.monotonic() if now is None else now
        stale_sessions: list[_WorktreeSession] = []
        with self._sessions_lock:
            stale_ids = [
                sid
                for sid, sess in self._sessions.items()
                if not self._is_busy(sess)
                and current - (sess.last_used or sess.created_at) > WORKTREE_IDLE_TTL_S
            ]
            for sid in stale_ids:
                sess = self._sessions.pop(sid, None)
                if sess is not None:
                    stale_sessions.append(sess)
        for sess in stale_sessions:
            try:
                self._cleanup_session_resources(sess)
            except Exception:
                logger.warning(
                    "Failed to reap idle worktree session %s", sess.session_id, exc_info=True
                )
        return [sess.session_id for sess in stale_sessions]

    def start_session(self, project_id: str, *, owner_id: str = "") -> dict[str, Any]:
        # Сначала чистим брошенные сессии ВНЕ блокировки.
        self.reap_idle()
        with self._sessions_lock:
            proj = self._projects.get(project_id)
            if proj is None:
                raise ValueError("Проект не найден в белом списке ПК.")
            if len(self._sessions) + self._starting_count >= WORKTREE_MAX_SESSIONS:
                raise ValueError(
                    "Достигнут лимит активных рабочих сессий на ПК. Закройте старые кнопкой "
                    "«Отменить» или подождите: брошенные сессии удаляются через час."
                )
            self._starting_count += 1
            start_gen = self._shutdown_gen
        session_id = f"wt_{secrets.token_hex(16)}"
        work_dir = self._worktree_base / session_id
        branch_name: Optional[str] = f"aiwb/{session_id}" if proj.is_git else None
        committed = False
        created_work_dir = False
        try:
            self._worktree_base.mkdir(parents=True, exist_ok=True)
            if proj.is_git:
                proc = subprocess.run(
                    [
                        *_WT_GIT,
                        "-C",
                        str(proj.root),
                        "worktree",
                        "add",
                        "-b",
                        branch_name or f"aiwb/{session_id}",
                        str(work_dir),
                        "HEAD",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                    **_wt_subprocess_kwargs(),
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        _wt_redact((proc.stderr or proc.stdout or "git worktree add failed").strip())[:400]
                    )
                created_work_dir = True
            else:
                self._copy_non_git_tree(proj.root, work_dir)
                created_work_dir = True
            now = time.monotonic()
            sess = _WorktreeSession(
                session_id=session_id,
                project=proj,
                work_dir=Path(os.path.realpath(work_dir)),
                branch_name=branch_name,
                created_at=now,
                last_used=now,
                owner_id=owner_id,
            )
            if proj.is_git:
                try:
                    sess.git_guard_paths = self._git_guard_paths(sess.work_dir)
                    sess.git_guard = self._git_guard_digest(sess.git_guard_paths)
                except Exception as exc:
                    raise RuntimeError("Не удалось проверить служебные файлы git копии.") from exc
            with self._sessions_lock:
                if self._shutdown_gen != start_gen:
                    raise RuntimeError("Мост остановлен — создание рабочей копии отменено.")
                self._sessions[session_id] = sess
                self._starting_count -= 1
                committed = True
            return {
                "session_id": session_id,
                "project_id": proj.project_id,
                "project_name": proj.name,
                "is_git": proj.is_git,
                "branch": branch_name or "",
                # Мост умеет читать и править файлы копии без shell (project_file).
                "file_ops": True,
            }
        except Exception:
            if not committed:
                with self._sessions_lock:
                    self._starting_count = max(0, self._starting_count - 1)
                if created_work_dir or work_dir.exists():
                    temp_sess = _WorktreeSession(
                        session_id=session_id,
                        project=proj,
                        work_dir=work_dir,
                        branch_name=branch_name,
                        created_at=0.0,
                    )
                    self._cleanup_session_resources(temp_sess)
            raise

    @staticmethod
    def _copy_non_git_tree(src: Path, dst: Path) -> None:
        dst.mkdir(parents=True, exist_ok=False)
        copied_files = 0
        copied_bytes = 0
        for root_str, dirnames, filenames in os.walk(src, followlinks=False):
            root_path = Path(root_str)
            rel_root = root_path.relative_to(src)
            dirnames[:] = [
                d
                for d in dirnames
                if d not in _WT_COPY_SKIP_DIRS
                and not _wt_is_reparse_or_symlink(root_path / d)
            ]
            target_dir = dst / rel_root
            target_dir.mkdir(parents=True, exist_ok=True)
            for fname in filenames:
                src_file = root_path / fname
                if _wt_is_reparse_or_symlink(src_file):
                    continue
                rel_file = (rel_root / fname).as_posix()
                if _wt_is_secret_relpath(rel_file):
                    continue
                try:
                    size = src_file.stat().st_size
                except OSError:
                    continue
                copied_files += 1
                copied_bytes += size
                if (
                    copied_files > WORKTREE_MAX_COPY_FILES
                    or copied_bytes > WORKTREE_MAX_COPY_BYTES
                ):
                    shutil.rmtree(dst, ignore_errors=True)
                    raise ValueError(
                        "Папка проекта превышает лимит локальной копии (100 МБ / 2000 файлов)."
                    )
                shutil.copy2(src_file, target_dir / fname)

    async def exec_command(
        self,
        session_id: str,
        command: str,
        *,
        cwd_rel: str = "",
        timeout_s: int = WORKTREE_DEFAULT_TIMEOUT_S,
        confirmed: bool = False,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> dict[str, Any]:
        sess = self._get_session(session_id, owner_id, active_owners=active_owners)
        if sess is None:
            return {"ok": False, "code": "session_not_found", "error": "Сессия worktree не найдена."}
        tier, reason = self.classify_command(command)
        if tier == "blocked":
            return {"ok": False, "code": "blocked", "error": reason}
        if tier == "red" and not confirmed:
            return {
                "ok": False,
                "code": "confirmation_required",
                "error": reason,
            }
        try:
            cwd = self._safe_cwd(sess, cwd_rel)
        except ValueError as exc:
            return {"ok": False, "code": "invalid_cwd", "error": str(exc)}
        clamped_timeout = max(
            WORKTREE_MIN_TIMEOUT_S, min(int(timeout_s), WORKTREE_MAX_TIMEOUT_S)
        )
        sess, err_code = self._try_acquire_session(
            session_id, owner_id, active_owners=active_owners
        )
        if err_code == "busy":
            return {"ok": False, "code": "busy", "error": "Другая команда уже выполняется."}
        if err_code == "session_not_found" or sess is None:
            return {"ok": False, "code": "session_not_found", "error": "Сессия worktree не найдена."}
        plan = _wt_green_plan(command.strip()) if tier == "green" else None
        try:
            with self._sessions_lock:
                if sess.discarded or sess.cancel_requested:
                    return self._exec_reply(tier, -1, b"", b"", False, cancelled=True)
            if plan is not None:
                base = Path(os.path.realpath(sess.work_dir))
                cwd_parts = [p for p in Path(os.path.relpath(cwd, base)).parts if p != "."]
                path_error = self._green_path_error(sess, cwd_parts, plan)
                if path_error is not None:
                    return self._exec_reply(tier, 1, b"", path_error.encode("utf-8"), False)
                if plan.native:
                    code, out, err = await asyncio.to_thread(
                        self._run_native, sess, cwd, cwd_parts, plan
                    )
                    truncated = (
                        len(out) > WORKTREE_MAX_OUTPUT_BYTES or len(err) > WORKTREE_MAX_OUTPUT_BYTES
                    )
                    return self._exec_reply(
                        tier, code, out, err, truncated, cancelled=sess.cancel_requested
                    )
                if plan.program == "git":
                    self._verify_git_guard(sess)
                argv = self._green_argv(plan)
                if argv is None:
                    message = (
                        f"Программа «{plan.program}» не найдена в системном PATH ПК. "
                        "Мост не ищет программы в папке проекта. Для чтения файлов есть "
                        "встроенные cat, head, tail, wc, ls и dir."
                    )
                    return self._exec_reply(tier, 127, b"", message.encode("utf-8"), False)
                with self._sessions_lock:
                    if sess.discarded or sess.cancel_requested:
                        return self._exec_reply(tier, -1, b"", b"", False, cancelled=True)
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=str(cwd),
                    env=self._child_env(),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    **self._spawn_kwargs(),
                )
            else:
                with self._sessions_lock:
                    if sess.discarded or sess.cancel_requested:
                        return self._exec_reply(tier, -1, b"", b"", False, cancelled=True)
                # Подтверждённая владельцем команда: shell нужен (пайпы, &&),
                # но и здесь текущая папка не участвует в поиске программ.
                proc = await asyncio.create_subprocess_shell(
                    command,
                    cwd=str(cwd),
                    env=self._child_env(),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    **self._spawn_kwargs(),
                )
            return await self._run_process(sess, proc, tier, clamped_timeout)
        except OSError:
            logger.warning("Worktree command failed to start", exc_info=True)
            return self._exec_reply(
                tier, 127, b"", "Не удалось запустить команду.".encode("utf-8"), False
            )
        finally:
            self._release_session(sess)
            # Если discard_session пришёл во время старта процесса и rmtree не смог
            # удалить открытую рабочую папку на Windows — дочищаем уже после выхода.
            if sess.discarded and sess.work_dir.exists():
                await asyncio.to_thread(self._cleanup_session_resources, sess)

    async def _run_process(
        self,
        sess: _WorktreeSession,
        proc: asyncio.subprocess.Process,
        tier: str,
        timeout_s: int,
    ) -> dict[str, Any]:
        tree = _WtProcessTree(proc)
        with self._sessions_lock:
            sess.active_proc = proc
            sess.process_tree = tree
            abort_now = sess.discarded or sess.cancel_requested
        out_task = asyncio.ensure_future(_wt_read_capped(proc.stdout, WORKTREE_MAX_OUTPUT_BYTES))
        err_task = asyncio.ensure_future(_wt_read_capped(proc.stderr, WORKTREE_MAX_OUTPUT_BYTES))
        timed_out = False
        try:
            if abort_now:
                await asyncio.to_thread(tree.kill)
            try:
                await asyncio.wait_for(proc.wait(), timeout=timeout_s)
            except asyncio.TimeoutError:
                timed_out = True
                await asyncio.to_thread(tree.kill)
                try:
                    proc.kill()
                except (ProcessLookupError, OSError):
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=10)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            # Клиент отключился или мост закрывается: команда не должна жить без хозяина.
            tree.kill()
            out_task.cancel()
            err_task.cancel()
            raise
        finally:
            # Снимаем ссылки под замком ДО tree.close(), чтобы параллельный cancel/discard
            # не звал kill() на закрываемом Job Object.
            with self._sessions_lock:
                if sess.active_proc is proc:
                    sess.active_proc = None
                    sess.process_tree = None
            # Потомки, пережившие команду, держат файлы копии и трубы вывода.
            # Закрываем на рабочем потоке, чтобы не блокировать event loop ожиданием
            # _WtProcessTree._lock во время taskkill.
            try:
                await asyncio.to_thread(tree.close)
            except asyncio.CancelledError:
                asyncio.get_running_loop().run_in_executor(None, tree.close)
                raise
        done, pending = await asyncio.wait({out_task, err_task}, timeout=5)
        for task in pending:
            task.cancel()

        def result_of(task: asyncio.Future[tuple[bytes, bool]]) -> tuple[bytes, bool]:
            if task in done and not task.cancelled() and task.exception() is None:
                return task.result()
            return b"", True

        raw_out, out_cut = result_of(out_task)
        raw_err, err_cut = result_of(err_task)
        exit_code = proc.returncode if proc.returncode is not None else -1
        return self._exec_reply(
            tier,
            exit_code,
            raw_out,
            raw_err,
            out_cut or err_cut,
            out_truncated=out_cut,
            err_truncated=err_cut,
            timed_out=timed_out,
            cancelled=sess.cancel_requested,
            timeout_s=timeout_s,
        )

    @staticmethod
    def _exec_reply(
        tier: str,
        exit_code: int,
        raw_out: bytes,
        raw_err: bytes,
        truncated: bool,
        *,
        out_truncated: Optional[bool] = None,
        err_truncated: Optional[bool] = None,
        timed_out: bool = False,
        cancelled: bool = False,
        timeout_s: int = 0,
    ) -> dict[str, Any]:
        out_cut = (
            out_truncated
            if out_truncated is not None
            else (len(raw_out) > WORKTREE_MAX_OUTPUT_BYTES)
        )
        err_cut = (
            err_truncated
            if err_truncated is not None
            else (len(raw_err) > WORKTREE_MAX_OUTPUT_BYTES)
        )
        stdout = _wt_redact(
            _wt_decode_console(raw_out[:WORKTREE_MAX_OUTPUT_BYTES], truncated=out_cut)
        )
        stderr = _wt_redact(
            _wt_decode_console(raw_err[:WORKTREE_MAX_OUTPUT_BYTES], truncated=err_cut)
        )
        if cancelled:
            return {
                "ok": False,
                "code": "cancelled",
                "error": "Команда остановлена.",
                "exit_code": -1,
                "status": "cancelled",
                "stdout": stdout,
                "stderr": stderr,
                "truncated": truncated,
                "tier": tier,
            }
        if timed_out:
            exit_code = -1
        status = f"timeout {timeout_s}s" if timed_out else f"exit {exit_code}"
        return {
            "ok": not timed_out,
            "exit_code": exit_code,
            "status": status,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": truncated,
            "tier": tier,
        }

    async def cancel_exec(
        self,
        session_id: str,
        *,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> bool:
        """«Стоп»: гасит команду сессии вместе со всеми её потомками."""
        sess = self._get_session(session_id, owner_id, active_owners=active_owners)
        if sess is None or not self._is_busy(sess):
            return False
        with self._sessions_lock:
            sess.cancel_requested = True
            tree = sess.process_tree
        if tree is not None:
            await asyncio.to_thread(tree.kill)
        return True

    def _green_argv(self, plan: _WtGreenPlan) -> Optional[list[str]]:
        exe = self._resolve_program(plan.program, self._trusted_path_dirs())
        if exe is None:
            return None
        if plan.program == "rg":
            return [exe, *_WT_RG_SECRET_EXCLUDES, *plan.args]
        if plan.program != "git":
            return [exe, *plan.args]
        extra = (
            ["--no-ext-diff", "--no-textconv"]
            if plan.git_subcommand in ("diff", "log")
            else []
        )
        argv = [
            exe,
            "--no-pager",
            "-c", "core.fsmonitor=false",
            "-c", f"core.hooksPath={os.devnull}",
            "-c", "core.untrackedCache=false",
            plan.git_subcommand,
            *extra,
            *plan.args,
        ]
        if plan.git_subcommand in ("grep", "diff"):
            if "--" in plan.args:
                argv.extend(_WT_GIT_SECRET_EXCLUDES)
            elif plan.git_subcommand == "diff" and not any(
                not tok.startswith("-") for tok in plan.args
            ):
                # :(top) сохраняет область всего репозитория при запуске из подпапки,
                # не теряя при этом :(top,exclude,icase,glob) на секретах.
                argv.extend(["--", ":(top)", *_WT_GIT_SECRET_EXCLUDES])
            else:
                argv.extend(_WT_GIT_SECRET_EXCLUDES)
        return argv

    def _green_target(
        self, sess: _WorktreeSession, cwd: Path, cwd_parts: list[str], token: str
    ) -> Path:
        parts = [p for p in token.replace("\\", "/").split("/") if p not in ("", ".")]
        if not cwd_parts and not parts:
            return cwd
        return self._safe_file(sess, "/".join([*cwd_parts, *parts]))

    def _green_path_error(
        self, sess: _WorktreeSession, cwd_parts: list[str], plan: _WtGreenPlan
    ) -> Optional[str]:
        """Те же проверки пути, что у project_file: ссылки, секреты, .git, NTFS."""
        if cwd_parts and _wt_is_secret_relpath("/".join(cwd_parts)):
            return "Доступ к секретным папкам заблокирован.\n"
        if plan.program == "git" and plan.git_subcommand == "blame":
            after_sep = False
            for token in plan.args:
                if not after_sep and token == "--":
                    after_sep = True
                    continue
                if not after_sep and token.startswith("-"):
                    continue
                parts = [p for p in token.replace("\\", "/").split("/") if p not in ("", ".")]
                if not parts:
                    continue
                joined = "/".join([*cwd_parts, *parts])
                if _wt_is_secret_relpath(joined):
                    return f"{token}: Доступ к секретным файлам заблокирован.\n"
                candidate = sess.work_dir.joinpath(*cwd_parts, *parts)
                if candidate.is_symlink() or candidate.exists():
                    try:
                        self._safe_file(sess, joined)
                    except ValueError as exc:
                        return f"{token}: {exc}\n"
        for token in plan.paths:
            parts = [p for p in token.replace("\\", "/").split("/") if p not in ("", ".")]
            if not cwd_parts and not parts:
                continue
            try:
                self._safe_file(sess, "/".join([*cwd_parts, *parts]))
            except ValueError as exc:
                return f"{token}: {exc}\n"
        return None

    # --- Встроенные читающие команды (без запуска программ) -------------------

    @staticmethod
    def _native_flags(plan: _WtGreenPlan) -> set[str]:
        letters: set[str] = set()
        for tok in plan.args:
            if tok == "--":
                break
            if tok.startswith("--"):
                continue
            if tok.startswith("-") and len(tok) > 1 and not tok[1:].isdigit():
                letters.update(tok[1:])
            elif tok.startswith("/") and len(tok) > 1:
                letters.add(tok[1].lower())
        return letters

    @staticmethod
    def _native_line_count(plan: _WtGreenPlan) -> int:
        count = 10
        tokens = list(plan.args)
        for index, tok in enumerate(tokens):
            if tok == "--":
                break
            if tok == "-n" and index + 1 < len(tokens):
                count = int(tokens[index + 1])
            elif re.fullmatch(r"-n\d+", tok):
                count = int(tok[2:])
            elif re.fullmatch(r"-\d+", tok):
                count = int(tok[1:])
            elif tok.startswith("--lines="):
                count = int(tok[len("--lines="):])
        return max(0, count)

    def _run_native(
        self,
        sess: _WorktreeSession,
        cwd: Path,
        cwd_parts: list[str],
        plan: _WtGreenPlan,
    ) -> tuple[int, bytes, bytes]:
        program = plan.program
        if program == "pwd":
            return 0, (str(cwd) + "\n").encode("utf-8"), b""
        if program == "echo":
            return 0, (" ".join(plan.args) + "\n").encode("utf-8"), b""
        targets = [
            (tok, self._green_target(sess, cwd, cwd_parts, tok)) for tok in plan.paths
        ]
        if program in ("ls", "dir"):
            return self._native_list(sess, cwd, plan, targets)
        out = bytearray()
        err = bytearray()
        code = 0
        flags = self._native_flags(plan)
        limit = WORKTREE_MAX_OUTPUT_BYTES + 1
        many = len(targets) > 1
        totals = [0, 0, 0, 0]
        for tok, target in targets:
            if target.is_dir():
                err += f"{program}: {tok}: это папка\n".encode("utf-8")
                code = 1
                continue
            if not target.is_file():
                err += f"{program}: {tok}: нет такого файла\n".encode("utf-8")
                code = 1
                continue
            if program in ("cat", "type"):
                room = limit - len(out)
                if room <= 0:
                    break
                data = _wt_read_head(target, room)
                if "n" in flags:
                    lines = data.splitlines(keepends=True)
                    data = b"".join(
                        f"{i:6}\t".encode("ascii") + line for i, line in enumerate(lines, 1)
                    )
                out += data
            elif program in ("head", "tail"):
                count = self._native_line_count(plan)
                if many:
                    out += f"==> {tok} <==\n".encode("utf-8")
                if program == "head":
                    with open(target, "rb") as handle:
                        for _ in range(count):
                            line = handle.readline(limit)
                            if not line or len(out) > limit:
                                break
                            out += line
                else:
                    room = limit - len(out)
                    if room <= 0:
                        break
                    size = os.path.getsize(target)
                    with open(target, "rb") as handle:
                        handle.seek(max(0, size - WORKTREE_MAX_READ_BYTES))
                        lines = handle.read(WORKTREE_MAX_READ_BYTES).splitlines(keepends=True)
                    tail_bytes = b"".join(lines[-count:] if count else [])
                    out += tail_bytes[:room]
            elif program == "wc":
                size = os.path.getsize(target)
                if size > 8 * WORKTREE_MAX_READ_BYTES:
                    err += f"wc: {tok}: файл больше 64 МБ\n".encode("utf-8")
                    code = 1
                    continue
                counts = [0, 0, 0, 0]  # строки, слова, байты, символы
                in_word = False
                with open(target, "rb") as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        counts[0] += chunk.count(b"\n")
                        words = len(re.findall(rb"\S+", chunk))
                        if in_word and not chunk[:1].isspace():
                            words -= 1
                        counts[1] += words
                        in_word = not chunk[-1:].isspace()
                        counts[2] += len(chunk)
                        counts[3] += len(chunk) - len(re.findall(rb"[\x80-\xbf]", chunk))
                totals = [a + b for a, b in zip(totals, counts)]
                out += self._wc_line(flags, counts, tok)
        if program == "wc" and many:
            out += self._wc_line(flags, totals, "итого")
        return code, bytes(out), bytes(err)

    @staticmethod
    def _wc_line(flags: set[str], counts: Sequence[int], name: str) -> bytes:
        chosen = [c for c in "lwcm" if c in flags] or ["l", "w", "c"]
        index = {"l": 0, "w": 1, "c": 2, "m": 3}
        cells = " ".join(f"{counts[index[c]]:>7}" for c in chosen)
        return f"{cells} {name}\n".encode("utf-8")

    def _native_list(
        self,
        sess: _WorktreeSession,
        cwd: Path,
        plan: _WtGreenPlan,
        targets: list[tuple[str, Path]],
    ) -> tuple[int, bytes, bytes]:
        flags = self._native_flags(plan)
        if plan.program == "ls":
            show_all = bool(flags & {"a", "A"})
            long_form = "l" in flags
            recursive = "R" in flags
            bare = False
        else:
            show_all = "a" in flags
            recursive = "s" in flags
            bare = "b" in flags
            long_form = not bare
        base = Path(os.path.realpath(sess.work_dir))
        lines: list[str] = []
        errors: list[str] = []
        shown = 0

        def visible(entry: os.DirEntry[str]) -> bool:
            if entry.name.lower() == ".git":
                return False
            if not show_all and entry.name.startswith("."):
                return False
            rel = Path(entry.path).relative_to(base).as_posix()
            return not _wt_is_secret_relpath(rel)

        def describe(entry: os.DirEntry[str], shown_name: str) -> str:
            is_link = entry.is_symlink() or _wt_is_reparse_or_symlink(Path(entry.path))
            is_dir = not is_link and entry.is_dir(follow_symlinks=False)
            if bare:
                return shown_name
            if plan.program == "dir":
                if is_dir:
                    return f"<DIR>          {shown_name}"
                size = entry.stat(follow_symlinks=False).st_size
                return f"{size:>14} {shown_name}{' [ссылка]' if is_link else ''}"
            suffix = "@" if is_link else ("/" if is_dir else "")
            if not long_form:
                return shown_name + suffix
            kind = "l" if is_link else ("d" if is_dir else "-")
            size = "-" if (is_dir or is_link) else str(entry.stat(follow_symlinks=False).st_size)
            return f"{kind} {size:>12}  {shown_name}{suffix}"

        roots = targets or [(".", cwd)]
        for token, root in roots:
            if root.is_file():
                lines.append(token)
                shown += 1
                continue
            if not root.is_dir():
                errors.append(f"{plan.program}: {token}: нет такой папки\n")
                continue
            stack: list[tuple[Path, str]] = [(root, "" if token == "." else token)]
            while stack and shown < WORKTREE_MAX_LIST_ENTRIES:
                directory, label = stack.pop(0)
                try:
                    with os.scandir(directory) as iterator:
                        entries = sorted(
                            (e for e in iterator if visible(e)), key=lambda e: e.name.lower()
                        )
                except OSError:
                    errors.append(f"{plan.program}: {label or '.'}: нет доступа\n")
                    continue
                if recursive and not bare:
                    lines.append(f"{label or '.'}:")
                for entry in entries:
                    if shown >= WORKTREE_MAX_LIST_ENTRIES:
                        break
                    shown_name = (
                        os.path.join(label, entry.name) if (bare and recursive and label) else entry.name
                    )
                    lines.append(describe(entry, shown_name))
                    shown += 1
                    is_link = entry.is_symlink() or _wt_is_reparse_or_symlink(Path(entry.path))
                    if recursive and not is_link and entry.is_dir(follow_symlinks=False):
                        stack.append(
                            (Path(entry.path), os.path.join(label, entry.name) if label else entry.name)
                        )
                if recursive and not bare:
                    lines.append("")
        if shown >= WORKTREE_MAX_LIST_ENTRIES:
            lines.append(f"… список обрезан: больше {WORKTREE_MAX_LIST_ENTRIES} записей")
        text = "\n".join(lines).rstrip("\n") + ("\n" if lines else "")
        return (1 if errors else 0), text.encode("utf-8"), "".join(errors).encode("utf-8")

    @staticmethod
    def _safe_file(sess: _WorktreeSession, rel_path: str) -> Path:
        """Путь строго внутри копии: без «..», абсолютных путей, .git, секретов,
        ссылок и имён, которые Windows понимает иначе (NUL, «a.», «a:поток», GIT~1)."""
        parts = _wt_split_rel(rel_path)
        if not parts:
            raise ValueError("Путь должен указывать на файл внутри копии проекта.")
        if _wt_is_secret_relpath("/".join(parts)):
            raise ValueError("Доступ к секретным файлам заблокирован.")
        base = Path(os.path.realpath(sess.work_dir))
        target = base.joinpath(*parts)
        if _wt_has_link_in_chain(base, target):
            raise ValueError("Путь содержит символическую ссылку.")
        try:
            Path(os.path.realpath(target)).relative_to(base)
        except ValueError as exc:
            raise ValueError("Выход за пределы копии проекта запрещён.") from exc
        return target

    @staticmethod
    def _write_atomic(target: Path, content: bytes, original: Optional[os.stat_result]) -> None:
        tmp: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
                tmp = output.name
                output.write(content)
            if original is not None:
                os.chmod(tmp, stat.S_IMODE(original.st_mode) & 0o777)
                current = os.stat(target)
                if (current.st_ino, current.st_size, current.st_mtime_ns) != (
                    original.st_ino, original.st_size, original.st_mtime_ns
                ):
                    raise ValueError("File changed while applying the edit. Read it again.")
            os.replace(tmp, target)
            tmp = None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def file_op(
        self,
        session_id: str,
        op: str,
        rel_path: str,
        data: dict[str, Any],
        *,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> dict[str, Any]:
        """Чтение и правка файла копии без shell: путь проверяется здесь, а не в команде."""
        sess, err_code = self._try_acquire_session(
            session_id, owner_id, active_owners=active_owners
        )
        if err_code == "busy":
            return {"ok": False, "code": "busy", "error": "Другая команда уже выполняется."}
        if err_code == "session_not_found" or sess is None:
            return {"ok": False, "code": "session_not_found", "error": "Сессия worktree не найдена."}
        try:
            target = self._safe_file(sess, rel_path)
            if op == "read":
                if not target.is_file():
                    raise ValueError("Файл не найден.")
                size = os.stat(target).st_size
                start, end = data.get("start"), data.get("end")
                if isinstance(start, int) and isinstance(end, int) and 1 <= start <= end:
                    if size > WORKTREE_MAX_READ_BYTES:
                        raise ValueError(
                            "Файл больше 8 МБ: чтение по строкам недоступно. "
                            "Найдите нужное место поиском (rg или git grep)."
                        )
                    lines = target.read_bytes().splitlines(keepends=True)
                    raw = b"".join(lines[start - 1:end])
                else:
                    # Целиком файл не нужен: в ответ уходит не больше лимита вывода.
                    raw = _wt_read_head(target, WORKTREE_MAX_OUTPUT_BYTES + 1)
                truncated = len(raw) > WORKTREE_MAX_OUTPUT_BYTES
                text = _wt_redact(
                    raw[:WORKTREE_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
                )
                return {"ok": True, "exit_code": 0, "status": "exit 0", "stdout": text, "truncated": truncated}
            if op == "write":
                if (
                    sess.project.is_git
                    and target == Path(os.path.realpath(sess.work_dir)) / ".gitattributes"
                ):
                    raise ValueError(
                        "Изменение корневого .gitattributes в изолированной копии не поддерживается."
                    )
                if _WT_BINARY_EXT_RE.search(target.name):
                    raise ValueError(
                        "Запись исполняемых бинарных файлов (.dll/.exe) через project_file запрещена."
                    )
                body = data.get("body")
                if not isinstance(body, str):
                    raise ValueError("Нет содержимого файла.")
                if len(body) > (WORKTREE_MAX_FILE_WRITE_BYTES * 4) // 3 + 8:
                    raise ValueError("Файл превышает лимит 128 КБ.")
                content = base64.b64decode(body, validate=True)
                if len(content) > WORKTREE_MAX_FILE_WRITE_BYTES:
                    raise ValueError("Файл превышает лимит 128 КБ.")
                if os.path.lexists(target) and not target.is_file():
                    raise ValueError("По этому пути лежит не обычный файл.")
                original = os.stat(target) if target.exists() else None
                target.parent.mkdir(parents=True, exist_ok=True)
                # Папки создали — ещё раз убеждаемся, что путь не увели ссылкой.
                self._safe_file(sess, rel_path)
                self._write_atomic(target, content, original)
                return {"ok": True, "exit_code": 0, "status": "exit 0", "stdout": ""}
            if op == "edit":
                if (
                    sess.project.is_git
                    and target == Path(os.path.realpath(sess.work_dir)) / ".gitattributes"
                ):
                    raise ValueError(
                        "Изменение корневого .gitattributes в изолированной копии не поддерживается."
                    )
                if _WT_BINARY_EXT_RE.search(target.name):
                    raise ValueError(
                        "Правка исполняемых бинарных файлов (.dll/.exe/.pyd) через project_file запрещена."
                    )
                old, new = data.get("old"), data.get("new")
                if not isinstance(old, str) or not isinstance(new, str):
                    raise ValueError("Нужны OLD и NEW.")
                if not target.is_file():
                    raise ValueError("File does not exist. Use @write_file: to create it.")
                original = os.stat(target)
                if original.st_size > WORKTREE_MAX_FILE_WRITE_BYTES * 8:
                    raise ValueError("Файл слишком большой для правки.")
                text = target.read_bytes().decode("utf-8")
                content = _wt_replace_once(text, old, new).encode("utf-8")
                if len(content) > WORKTREE_MAX_FILE_WRITE_BYTES * 8:
                    raise ValueError("Файл слишком большой для правки.")
                self._write_atomic(target, content, original)
                return {"ok": True, "exit_code": 0, "status": "exit 0", "stdout": ""}
            raise ValueError("Неизвестная операция с файлом.")
        except (ValueError, UnicodeDecodeError, OSError, binascii.Error) as exc:
            message = str(exc) if isinstance(exc, ValueError) else "Не удалось выполнить операцию с файлом."
            return {
                "ok": True,
                "exit_code": 1,
                "status": "exit 1",
                "stdout": "",
                "stderr": _wt_redact(message)[:400],
            }
        finally:
            self._release_session(sess)

    @staticmethod
    def _is_busy(sess: _WorktreeSession) -> bool:
        return (
            sess.running
            or sess.applying
            or (sess.active_proc is not None and sess.active_proc.returncode is None)
        )

    def _pending_changes(self, sess: _WorktreeSession) -> _WorktreePending:
        if sess.project.is_git:
            return self._git_pending(sess)
        return self._copy_pending(sess)

    def _git_pending(self, sess: _WorktreeSession) -> _WorktreePending:
        self._verify_git_guard(sess)
        work = str(sess.work_dir)
        head_rc, head_out, _ = _wt_run_git_capped(
            [*_WT_GIT, "-C", work, "rev-parse", "HEAD"],
            timeout=20,
            max_bytes=4096,
        )
        patch_rc, patch_out, _ = _wt_run_git_capped(
            [
                *_WT_GIT,
                "-c",
                "diff.noprefix=false",
                "-C",
                work,
                "diff",
                "--binary",
                "--no-ext-diff",
                "--no-textconv",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "HEAD",
            ],
            timeout=30,
            max_bytes=WORKTREE_MAX_PENDING_TOTAL_BYTES,
        )
        raw_rc, raw_out, _ = _wt_run_git_capped(
            [*_WT_GIT, "-C", work, "diff", "--raw", "-z", "--no-ext-diff", "HEAD"],
            timeout=20,
            max_bytes=4 * 1024 * 1024,
        )
        untracked_rc, untracked_out, _ = _wt_run_git_capped(
            [*_WT_GIT, "-C", work, "ls-files", "--others", "--exclude-standard", "-z"],
            timeout=20,
            max_bytes=4 * 1024 * 1024,
        )
        if head_rc != 0 or patch_rc != 0 or raw_rc != 0 or untracked_rc != 0:
            raise RuntimeError("git не смог прочитать изменения изолированной копии.")
        patch_paths: list[str] = []
        raw_path_set: set[str] = set()
        raw_parts = raw_out.split(b"\0")
        raw_idx = 0
        while raw_idx < len(raw_parts):
            meta_bytes = raw_parts[raw_idx]
            raw_idx += 1
            if not meta_bytes:
                continue
            meta = meta_bytes.decode("utf-8", errors="replace").lstrip(":")
            fields = meta.split()
            if len(fields) < 5 or raw_idx >= len(raw_parts):
                continue
            old_mode, new_mode, _, _, status = fields[:5]
            if old_mode in ("120000", "160000") or new_mode in ("120000", "160000"):
                raise ValueError(
                    "Патч содержит символическую ссылку или подмодуль (mode 120000/160000) — "
                    "применение в основной проект запрещено."
                )
            path1 = raw_parts[raw_idx].decode("utf-8", errors="surrogateescape")
            raw_idx += 1
            entry_paths = [path1]
            if status[:1] in ("R", "C") and raw_idx < len(raw_parts):
                path2 = raw_parts[raw_idx].decode("utf-8", errors="surrogateescape")
                raw_idx += 1
                entry_paths.append(path2)
            for rel in entry_paths:
                if "\\" in rel:
                    raise ValueError(
                        f"Неподдерживаемый обратный слэш в пути Git «{rel[:120]}»."
                    )
                if _wt_is_secret_relpath(rel):
                    raise ValueError(
                        f"Патч затрагивает секретный файл «{rel[:120]}» — применение запрещено."
                    )
                if rel not in raw_path_set:
                    raw_path_set.add(rel)
                    patch_paths.append(rel)
        parsed_patch_paths, patch_unsafe_mode = _wt_parse_git_patch(patch_out)
        if patch_unsafe_mode:
            raise ValueError(
                "Патч содержит символическую ссылку или подмодуль (mode 120000/160000) — "
                "применение в основной проект запрещено."
            )
        for rel in parsed_patch_paths:
            if "\\" in rel:
                raise ValueError(
                    f"Неподдерживаемый обратный слэш в пути Git «{rel[:120]}»."
                )
            if _wt_is_secret_relpath(rel):
                raise ValueError(
                    f"Патч затрагивает секретный файл «{rel[:120]}» — применение запрещено."
                )
        if set(parsed_patch_paths) != raw_path_set:
            raise ValueError(
                "Файлы рабочей копии изменились во время чтения diff — повторите попытку."
            )
        digest = hashlib.sha256(b"aiwb-worktree-v1\0git\0")
        _wt_hash_chunk(digest, head_out.strip())
        _wt_hash_chunk(digest, patch_out)
        untracked = sorted(
            raw.decode("utf-8", errors="surrogateescape")
            for raw in untracked_out.split(b"\0")
            if raw
        )
        base = Path(os.path.realpath(sess.work_dir))
        new_files: list[tuple[str, bytes]] = []
        total_bytes = len(patch_out)
        for rel in untracked:
            if _wt_is_secret_relpath(rel):
                continue
            if "\\" in rel:
                raise ValueError(
                    f"Неподдерживаемый обратный слэш в имени нового файла «{rel[:120]}»."
                )
            try:
                parts = _wt_split_rel(rel)
            except ValueError:
                continue
            if not parts or "/".join(parts) != rel:
                raise ValueError(
                    f"Некорректный путь нового файла «{rel[:120]}» — применение запрещено."
                )
            src = base.joinpath(*parts)
            if (
                not os.path.lexists(src)
                or _wt_has_link_in_chain(base, src)
                or not src.is_file()
            ):
                continue
            try:
                Path(os.path.realpath(src)).relative_to(base)
            except ValueError:
                continue
            size = os.stat(src).st_size
            total_bytes += size
            if size > WORKTREE_MAX_READ_BYTES or total_bytes > WORKTREE_MAX_PENDING_TOTAL_BYTES:
                raise ValueError(
                    f"Новый файл «{rel[:120]}» (или все новые файлы вместе) слишком большой "
                    "для просмотра на телефоне. Удалите лишние большие файлы из копии."
                )
            data = src.read_bytes()
            new_files.append((rel, data))
            _wt_hash_chunk(digest, rel.encode("utf-8", errors="surrogateescape"))
            _wt_hash_chunk(digest, data)
        return _WorktreePending(
            revision=digest.hexdigest(),
            patch=patch_out,
            patch_paths=patch_paths,
            new_files=new_files,
        )

    def _copy_pending(self, sess: _WorktreeSession) -> _WorktreePending:
        digest = hashlib.sha256(b"aiwb-worktree-v1\0copy\0")
        src_files = self._scan_rel_files(sess.project.root)
        wt_files = self._scan_rel_files(sess.work_dir)
        writes: list[tuple[str, bytes]] = []
        deletes: list[str] = []
        changes: list[tuple[str, str]] = []
        originals: dict[str, bytes] = {}
        pending_bytes = 0
        for rel in sorted(src_files | wt_files):
            if _wt_is_secret_relpath(rel):
                continue
            orig_p = sess.project.root / rel
            wt_p = sess.work_dir / rel
            orig_size = orig_p.stat().st_size if orig_p.is_file() else None
            wt_size = wt_p.stat().st_size if wt_p.is_file() else None
            if max(orig_size or 0, wt_size or 0) > WORKTREE_MAX_READ_BYTES:
                # Большие файлы сравниваем по кускам и в память не берём.
                if orig_size is not None and orig_size == wt_size and _wt_same_content(orig_p, wt_p):
                    continue
                raise ValueError(
                    f"Файл «{rel[:120]}» больше 8 МБ и изменён — такие правки нельзя "
                    "проверить на телефоне."
                )
            orig_b = orig_p.read_bytes() if orig_size is not None else None
            wt_b = wt_p.read_bytes() if wt_size is not None else None
            if orig_b == wt_b:
                continue
            pending_bytes += len(wt_b or b"") + len(orig_b or b"")
            if pending_bytes > WORKTREE_MAX_PENDING_TOTAL_BYTES:
                raise ValueError("Правки копии слишком большие для просмотра на телефоне.")
            if orig_b is not None:
                originals[rel] = orig_b
            _wt_hash_chunk(digest, rel.encode("utf-8", errors="surrogateescape"))
            # Хэш оригинала тоже входит в ревизию: если основной проект поменяли
            # после просмотра, применение не затрёт эти правки молча.
            _wt_hash_chunk(
                digest, b"-" if orig_b is None else hashlib.sha256(orig_b).digest()
            )
            if wt_b is None:
                deletes.append(rel)
                changes.append((rel, "D"))
                _wt_hash_chunk(digest, b"D")
            else:
                writes.append((rel, wt_b))
                changes.append((rel, "A" if orig_b is None else "M"))
                _wt_hash_chunk(digest, b"W")
                _wt_hash_chunk(digest, wt_b)
        return _WorktreePending(
            revision=digest.hexdigest(),
            writes=writes,
            deletes=deletes,
            changes=changes,
            originals=originals,
        )

    @staticmethod
    def _parse_status_z(raw: bytes) -> list[str]:
        entries = raw.split(b"\0")
        changed: list[str] = []
        index = 0
        while index < len(entries):
            entry = entries[index]
            index += 1
            if len(entry) < 4:
                continue
            status = entry[:2]
            rel = entry[3:].decode("utf-8", errors="replace")
            if status[:1] in (b"R", b"C"):
                index += 1  # следом идёт исходный путь переименования
            if not _wt_is_secret_relpath(rel):
                changed.append(rel)
        return changed

    def _review(self, sess: _WorktreeSession, pending: _WorktreePending) -> dict[str, Any]:
        """Что увидит человек: список файлов, полный текст diff и рискованные пути."""
        if sess.project.is_git:
            # Предпросмотр строится строго из того же снимка pending, который будет
            # проверен и применён в apply_session (без повторного чтения рабочей копии).
            seen_changed: set[str] = set()
            changed: list[str] = []
            for rel in [*pending.patch_paths, *(r for r, _ in pending.new_files)]:
                if rel not in seen_changed:
                    seen_changed.add(rel)
                    changed.append(rel)
            parts = [_wt_format_git_patch_preview(pending.patch)] if pending.patch else []
            parts.extend(_wt_new_file_diff(rel, data) for rel, data in pending.new_files)
        else:
            changed = [rel for rel, _ in pending.changes]
            writes = dict(pending.writes)
            parts = [
                _wt_text_diff(rel, pending.originals.get(rel), writes.get(rel))
                for rel, _ in pending.changes
            ]
        full_text = _wt_redact("".join(parts))
        too_large = (
            len(full_text) > WORKTREE_MAX_DIFF_BYTES
            or len(changed) > WORKTREE_MAX_REVIEW_FILES
        )
        risky = [rel for rel in changed if _WT_RISKY_PATH_RE.search(rel.replace("\\", "/"))]
        return {
            "changed_files": changed[:WORKTREE_MAX_REVIEW_FILES],
            "changed_total": len(changed),
            "diff": full_text[:WORKTREE_MAX_DIFF_BYTES],
            "truncated": too_large,
            "risky_files": risky[:50],
        }

    def compute_diff(
        self,
        session_id: str,
        *,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> dict[str, Any]:
        sess, err_code = self._try_acquire_session(
            session_id, owner_id, active_owners=active_owners
        )
        if err_code == "busy":
            raise ValueError("Команда агента ещё выполняется — загрузите diff после неё.")
        if err_code == "session_not_found" or sess is None:
            raise ValueError("Сессия worktree не найдена.")
        try:
            pending = self._pending_changes(sess)
            review = self._review(sess, pending)
            return {"session_id": session_id, **review, "revision": pending.revision}
        finally:
            self._release_session(sess)

    @staticmethod
    def _scan_rel_files(root: Path) -> set[str]:
        found: set[str] = set()
        for r, dirnames, filenames in os.walk(root, followlinks=False):
            rp = Path(r)
            dirnames[:] = [
                d
                for d in dirnames
                if d not in _WT_COPY_SKIP_DIRS
                and not _wt_is_reparse_or_symlink(rp / d)
            ]
            for fn in filenames:
                fp = rp / fn
                if _wt_is_reparse_or_symlink(fp):
                    continue
                rel = fp.relative_to(root).as_posix()
                if not _wt_is_secret_relpath(rel):
                    found.add(rel)
        return found

    def apply_session(
        self,
        session_id: str,
        *,
        confirmed: bool = False,
        expected_revision: str = "",
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> dict[str, Any]:
        if not confirmed:
            return {
                "ok": False,
                "code": "confirmation_required",
                "error": "Применение правок в основной проект требует подтверждения.",
            }
        expected = (expected_revision or "").strip().lower()
        if not expected:
            return {
                "ok": False,
                "code": "revision_required",
                "error": "Сначала загрузите и просмотрите diff: без ревизии правки не применяются.",
            }
        sess, err_code = self._try_acquire_session(
            session_id, owner_id, active_owners=active_owners, applying=True
        )
        if err_code == "busy":
            return {
                "ok": False,
                "code": "busy",
                "error": "Команда агента или применение правок ещё выполняется — дождитесь её окончания.",
            }
        if err_code == "session_not_found" or sess is None:
            return {"ok": False, "code": "session_not_found", "error": "Сессия worktree не найдена."}
        try:
            pending = self._pending_changes(sess)
            if not _WT_REVISION_RE.fullmatch(expected) or pending.revision != expected:
                return {
                    "ok": False,
                    "code": "revision_mismatch",
                    "error": "Файлы в копии изменились после просмотра diff. "
                    "Загрузите diff заново и проверьте правки — основной проект не изменён.",
                }
            # Применяем только то, что человек смог увидеть целиком.
            if self._review(sess, pending)["truncated"]:
                return {
                    "ok": False,
                    "code": "diff_too_large",
                    "error": "Правки слишком большие для просмотра на телефоне — "
                    "отсюда их принять нельзя. Основной проект не изменён.",
                }
            root = sess.project.root
            if sess.project.is_git:
                # Сначала проверяем все пути патча и новых файлов, потом пишем.
                for rel in pending.patch_paths:
                    refusal = self._apply_target_refusal(root, rel)
                    if refusal is not None:
                        return refusal
                if pending.patch:
                    try:
                        check = subprocess.run(
                            [*_WT_GIT, "-C", str(root), "apply", "--check", "-"],
                            input=pending.patch,
                            capture_output=True,
                            timeout=30,
                            **_wt_subprocess_kwargs(),
                        )
                    except (OSError, subprocess.SubprocessError):
                        return {
                            "ok": False,
                            "code": "apply_failed",
                            "error": "Не удалось проверить патч — основной проект не изменён.",
                        }
                    if check.returncode != 0:
                        return {
                            "ok": False,
                            "code": "apply_conflict",
                            "error": "Патч конфликтует с текущими файлами проекта — оригинал не изменён.",
                        }
                for rel, _ in pending.new_files:
                    refusal = self._apply_target_refusal(root, rel)
                    if refusal is not None:
                        return refusal
                    if os.path.lexists(root / rel):
                        return {
                            "ok": False,
                            "code": "apply_conflict",
                            "error": "В основном проекте уже существует файл с таким именем — оригинал не изменён.",
                        }
                patch_started = False
                patch_applied = False
                created: list[Path] = []
                try:
                    if pending.patch:
                        patch_started = True
                        apply_proc = subprocess.run(
                            [*_WT_GIT, "-C", str(root), "apply", "-"],
                            input=pending.patch,
                            capture_output=True,
                            timeout=30,
                            **_wt_subprocess_kwargs(),
                        )
                        if apply_proc.returncode != 0:
                            # После прохождения --check и начала записи git apply мог
                            # удалить/изменить часть файлов: переходим в ветку partial_apply.
                            raise subprocess.CalledProcessError(
                                apply_proc.returncode, "git apply"
                            )
                        patch_applied = True
                    for rel, data in pending.new_files:
                        dst = root / rel
                        self._write_reviewed_file(
                            root, sess.work_dir / rel, dst, data, create_only=True
                        )
                        created.append(dst)
                except (OSError, subprocess.SubprocessError) as exc:
                    # Если git apply прервался по таймауту/ошибке или частично записанный
                    # файл не удалось удалить, часть файлов могла остаться на диске.
                    rollback_ok = (
                        not (patch_started and not patch_applied)
                        and not isinstance(exc, _WtDirtyWriteError)
                    )
                    for dst in reversed(created):
                        try:
                            dst.unlink(missing_ok=True)
                        except OSError:
                            rollback_ok = False
                    if patch_applied:
                        try:
                            rev = subprocess.run(
                                [*_WT_GIT, "-C", str(root), "apply", "-R", "-"],
                                input=pending.patch,
                                capture_output=True,
                                timeout=30,
                                **_wt_subprocess_kwargs(),
                            )
                            if rev.returncode != 0:
                                rollback_ok = False
                        except (OSError, subprocess.SubprocessError):
                            rollback_ok = False
                    if rollback_ok:
                        return {
                            "ok": False,
                            "code": "apply_failed",
                            "error": "Сбой записи файла — изменения откатились, основной проект не изменён.",
                        }
                    return {
                        "ok": False,
                        "code": "partial_apply",
                        "error": "Сбой во время применения правок: часть файлов в основном проекте могла измениться. Проверьте git status на ПК.",
                    }
                with self._sessions_lock:
                    sess.discarded = True
                    self._sessions.pop(session_id, None)
                self._cleanup_session_resources(sess)
                return {"ok": True, "applied": True}

            # Non-git apply: validate all paths first, apply atomically with rollback.
            for rel in [rel for rel, _ in pending.writes] + pending.deletes:
                refusal = self._apply_target_refusal(root, rel)
                if refusal is not None:
                    return refusal
            written: list[tuple[Path, Optional[bytes]]] = []
            deleted: list[tuple[Path, bytes]] = []
            try:
                for rel, data in pending.writes:
                    dst = root / rel
                    prev = pending.originals.get(rel)
                    self._write_reviewed_file(root, sess.work_dir / rel, dst, data)
                    written.append((dst, prev))
                for rel in pending.deletes:
                    dst = root / rel
                    prev = pending.originals.get(rel)
                    dst.unlink(missing_ok=True)
                    if prev is not None:
                        deleted.append((dst, prev))
            except OSError:
                rollback_ok = True
                for dst, prev in reversed(deleted):
                    try:
                        self._write_reviewed_file(root, dst, dst, prev)
                    except OSError:
                        rollback_ok = False
                for dst, prev in reversed(written):
                    try:
                        if prev is None:
                            dst.unlink(missing_ok=True)
                        else:
                            self._write_reviewed_file(root, dst, dst, prev)
                    except OSError:
                        rollback_ok = False
                if rollback_ok:
                    return {
                        "ok": False,
                        "code": "apply_failed",
                        "error": "Сбой записи файла — изменения откатились, основной проект не изменён.",
                    }
                return {
                    "ok": False,
                    "code": "partial_apply",
                    "error": "Сбой во время применения правок: часть файлов в основном проекте могла измениться. Проверьте папку проекта на ПК.",
                }
            with self._sessions_lock:
                sess.discarded = True
                self._sessions.pop(session_id, None)
            self._cleanup_session_resources(sess)
            return {"ok": True, "applied": True}
        finally:
            self._release_session(sess, clear_applying=True)

    @staticmethod
    def _apply_target_refusal(root: Path, rel: str) -> Optional[dict[str, Any]]:
        """Путь записи в ОСНОВНОЙ проект: сначала по буквам и ссылкам, потом realpath."""
        try:
            parts = _wt_split_rel(rel)
        except ValueError as exc:
            return {"ok": False, "code": "invalid_path", "error": f"Небезопасный путь «{rel[:120]}»: {exc}"}
        if not parts:
            return {"ok": False, "code": "invalid_path", "error": "Пустой путь."}
        dst = root.joinpath(*parts)
        if _wt_has_link_in_chain(root, dst):
            return {"ok": False, "code": "invalid_path", "error": "Символическая ссылка в целевом пути."}
        try:
            Path(os.path.realpath(dst)).relative_to(root)
        except ValueError:
            return {"ok": False, "code": "invalid_path", "error": "Небезопасный путь."}
        return None

    @staticmethod
    def _write_reviewed_file(
        root: Path,
        src: Path,
        dst: Path,
        data: bytes,
        *,
        create_only: bool = False,
    ) -> None:
        """Атомарно пишет просмотренные байты и перепроверяет ссылки после mkdir."""
        dst.parent.mkdir(parents=True, exist_ok=True)
        if _wt_has_link_in_chain(root, dst):
            raise OSError("Symlink detected in target path after mkdir.")
        try:
            Path(os.path.realpath(dst.parent)).relative_to(root)
        except ValueError as exc:
            raise OSError("Target parent escaped project root.") from exc
        if create_only:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            fd = os.open(dst, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(data)
            except Exception as write_exc:
                cleanup_failed = False
                try:
                    dst.unlink(missing_ok=True)
                except OSError:
                    cleanup_failed = True
                if cleanup_failed or os.path.lexists(dst):
                    raise _WtDirtyWriteError(
                        "Failed to clean up partially written new file."
                    ) from write_exc
                raise
            if src != dst and src.exists():
                try:
                    shutil.copymode(src, dst, follow_symlinks=False)
                except (OSError, NotImplementedError):
                    pass
            return
        tmp: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as output:
                tmp = output.name
                output.write(data)
            if src != dst and src.exists():
                try:
                    shutil.copymode(src, tmp, follow_symlinks=False)
                except (OSError, NotImplementedError):
                    pass
            os.replace(tmp, dst)
            tmp = None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def discard_session(
        self,
        session_id: str,
        *,
        owner_id: str = "",
        active_owners: Optional[set[str]] = None,
    ) -> dict[str, Any]:
        with self._sessions_lock:
            existing = self._sessions.get(session_id)
            if existing is None or not self._owner_allowed_locked(
                existing, owner_id, active_owners, rebind=False
            ):
                return {"ok": True, "discarded": False}
            if existing.applying:
                return {
                    "ok": False,
                    "code": "busy",
                    "discarded": False,
                    "error": "Правки сейчас применяются в основной проект — дождитесь завершения.",
                }
            existing.discarded = True
            existing.cancel_requested = True
            sess = self._sessions.pop(session_id, None)
        if sess is None:
            return {"ok": True, "discarded": False}
        self._cleanup_session_resources(sess)
        return {"ok": True, "discarded": True}

    def cleanup_all(self) -> None:
        with self._sessions_lock:
            self._shutdown_gen += 1
            sessions = list(self._sessions.values())
            for sess in sessions:
                sess.discarded = True
                sess.cancel_requested = True
            self._sessions.clear()
        for sess in sessions:
            try:
                self._cleanup_session_resources(sess)
            except Exception:
                pass


class PcBridgeServer:
    """Async aiohttp WebSocket + HTTP + UDP discovery + Bluetooth RFCOMM server."""

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        enable_discovery: bool = True,
        enable_bluetooth: bool = True,
        bt_channel: int = DEFAULT_BT_CHANNEL,
        keep_awake: bool = False,
        pin: Optional[str] = None,
        fps: int = DEFAULT_FPS,
        quality: int = DEFAULT_QUALITY,
        max_width: int = DEFAULT_MAX_WIDTH,
        draw_cursor: bool = False,
        input_controller: Optional[Any] = None,
        screen_capturer: Optional[ScreenCapturer] = None,
        window_manager: Optional[Any] = None,
        clipboard_manager: Optional[Any] = None,
        keep_awake_controller: Optional[KeepAwakeController] = None,
        bluetooth_server: Optional[BluetoothRfcommServer] = None,
        host_name: Optional[str] = None,
        local_ip_fn: Callable[[], str] = get_local_lan_ip,
        max_auth_failures: int = 5,
        auth_lockout_seconds: float = 60.0,
        auth_timeout_seconds: float = 10.0,
        on_status_change: Optional[Callable[[ServerStatus], None]] = None,
        pair_url: Optional[str] = None,
        tls: bool = True,
        tls_port: int | None = None,
        tls_cert: str | Path | None = None,
        tls_key: str | Path | None = None,
        tls_only: bool = False,
        allow_lan_plaintext: bool = False,
        drop_dir: Optional[Path] = None,
        upload_reap_interval: float = 30.0,
        desktop_detector: Optional[DesktopStateDetector] = None,
        health_collector: Optional[SystemHealthCollector] = None,
        power_runner: Optional[Callable[[str], tuple[bool, str]]] = None,
        desktop_state_poll_interval: float = DESKTOP_STATE_POLL_SECONDS,
        system_health_push_interval: float = SYSTEM_HEALTH_PUSH_SECONDS,
        vault_mesh_root: Optional[Path] = None,
        project_roots: Optional[Sequence[str | Path]] = None,
        allow_plaintext_worktree: bool = False,
    ) -> None:
        self.host = host
        self._bridge_id: str | None = None
        self.odp_store = OdpSandboxFileStore(drop_dir)
        self.vault_mesh_store = VaultMeshProjectStore(vault_mesh_root)
        self.project_worktrees = ProjectWorktreeManager(project_roots)
        self._allow_plaintext_worktree = bool(allow_plaintext_worktree)
        self._vault_mesh_locks: dict[str, asyncio.Lock] = {}
        self._vault_mesh_max_locks: int = 256
        self.port = int(port)
        default_tls_port = self.port + 2 if self.port else 0
        self.tls_port = default_tls_port if tls_port is None else tls_port
        if tls and not 0 <= self.tls_port <= 65535:
            raise ValueError("TLS port must be between 0 and 65535")
        self.enable_tls = tls and tls_port != 0
        self.allow_lan_plaintext = allow_lan_plaintext and not tls_only
        self._tls_cert_path = tls_cert
        self._tls_key_path = tls_key
        self._tls_cert_manager: TlsCertManager | None = None
        self.actual_tls_port = 0
        self._clipboard_audit = ""
        self.discovery_port = int(discovery_port)
        self.enable_discovery = bool(enable_discovery)
        self.enable_bluetooth = bool(enable_bluetooth)
        self.bt_channel = _clamp_int(bt_channel, 0, 30, DEFAULT_BT_CHANNEL)
        self._local_keep_awake = bool(keep_awake)
        self.pin = str(pin).strip() if pin is not None else generate_pin()
        if len(self.pin) < 6:
            raise ValueError("PIN must be at least 6 characters long")
        self._pre_auth_connections = 0
        self.MAX_PRE_AUTH_CONNECTIONS = 16
        self.MAX_PRE_AUTH_BYTES = 16384
        self.default_fps = _clamp_int(fps, 1, 60, DEFAULT_FPS)
        self.default_quality = _clamp_int(quality, 15, 95, DEFAULT_QUALITY)
        self.default_max_width = _clamp_int(max_width, 320, 3840, DEFAULT_MAX_WIDTH)
        self.host_name = host_name or socket.gethostname()
        self._local_ip_fn = local_ip_fn
        self.auth_timeout_seconds = max(1.0, float(auth_timeout_seconds))
        self._on_status_change = on_status_change
        self.pair_url: Optional[str] = (
            pair_url.strip() if isinstance(pair_url, str) and pair_url.strip() else None
        )
        self._pair_future: Optional[asyncio.Future[bool]] = None

        is_linux = sys.platform.startswith("linux")
        if input_controller is not None:
            self.input_controller = input_controller
        elif is_linux:
            self.input_controller = LinuxInputController()
        else:
            self.input_controller = WindowsInputController()

        self.screen_capturer = screen_capturer or ScreenCapturer(
            max_width=self.default_max_width,
            quality=self.default_quality,
            draw_cursor=draw_cursor,
            cursor_pos_fn=self.input_controller.get_cursor_pos,
        )

        linux_fallback: Optional[LinuxInputController] = (
            self.input_controller
            if isinstance(self.input_controller, LinuxInputController)
            else None
        )
        if window_manager is not None:
            self.window_manager = window_manager
        elif is_linux:
            if linux_fallback is None:
                linux_fallback = LinuxInputController()
            self.window_manager = linux_fallback
        else:
            self.window_manager = WindowsWindowManager()

        if clipboard_manager is not None:
            self.clipboard_manager = clipboard_manager
        elif is_linux:
            if linux_fallback is None:
                linux_fallback = LinuxInputController()
            self.clipboard_manager = linux_fallback
        else:
            self.clipboard_manager = WindowsClipboard()

        self.keep_awake_controller = keep_awake_controller or KeepAwakeController()
        self.desktop_detector = desktop_detector or DesktopStateDetector()
        self.health_collector = health_collector or SystemHealthCollector()
        self.power_runner = power_runner or default_power_runner
        self.desktop_state_poll_interval = max(0.01, float(desktop_state_poll_interval))
        self.system_health_push_interval = max(0.05, float(system_health_push_interval))
        self.rate_limiter = AuthRateLimiter(
            max_failures=max_auth_failures,
            lockout_seconds=auth_lockout_seconds,
        )

        # Файрвол: правила удаляются при остановке только если их добавили мы.
        self._firewall_rules_added = False
        self._firewall_tcp_port: int | None = None
        self._firewall_cleanup_runner: Optional[Callable[..., Any]] = None

        self._app: Optional[web.Application] = None
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._udp_protocol: Optional[UdpDiscoveryResponder] = None
        self._bt_server: Optional[BluetoothRfcommServer] = bluetooth_server
        self._bt_tasks: set[asyncio.Task[Any]] = set()
        self._clients: set[_ClientSession] = set()
        self._clients_lock = threading.Lock()
        self._active_owner_ids: dict[str, int] = {}
        self._input_lock: Optional[asyncio.Lock] = None
        self._running = False
        # Periodic reaper for idle partial uploads: without it the TTL only
        # applies when the session speaks, so a silent client could hold
        # chunks in memory indefinitely. One lifecycle-bound asyncio task
        # (started in start(), cancelled in stop()) — no threads.
        self._upload_reap_interval = max(0.05, float(upload_reap_interval))
        self._upload_reaper: Optional[asyncio.Task[None]] = None
        self._worktree_reaper: Optional[asyncio.Task[None]] = None

        self.actual_port: int = self.port
        self.actual_discovery_port: Optional[int] = None
        self.actual_bt_channel: Optional[int] = None
        self.bt_sdp_registered: bool = False
        self.bt_status: str = (
            "Bluetooth: запуск..." if self.enable_bluetooth else "Bluetooth: отключён"
        )

    def _register_client(self, session: _ClientSession) -> None:
        self._clients.add(session)
        with self._clients_lock:
            oid = session.owner_id
            if oid:
                self._active_owner_ids[oid] = self._active_owner_ids.get(oid, 0) + 1

    def _unregister_client(self, session: _ClientSession) -> None:
        was_present = session in self._clients
        self._clients.discard(session)
        if was_present:
            with self._clients_lock:
                oid = session.owner_id
                if oid and oid in self._active_owner_ids:
                    left = self._active_owner_ids[oid] - 1
                    if left <= 0:
                        del self._active_owner_ids[oid]
                    else:
                        self._active_owner_ids[oid] = left

    def _clear_clients(self) -> None:
        self._clients.clear()
        with self._clients_lock:
            self._active_owner_ids.clear()

    def _is_owner_active(self, owner_id: str) -> bool:
        with self._clients_lock:
            return self._active_owner_ids.get(owner_id, 0) > 0

    def get_status(self) -> ServerStatus:
        return ServerStatus(
            running=self._running,
            pin=self.pin,
            lan_ip=self._local_ip_fn(),
            port=self.actual_port,
            discovery_port=self.actual_discovery_port,
            connected_clients=[c.client_name for c in self._clients],
            keep_awake=self.keep_awake_controller.enabled,
            local_keep_awake=self._local_keep_awake,
            bt_channel=self.actual_bt_channel,
            bt_sdp_registered=self.bt_sdp_registered,
            bt_status=self.bt_status,
            host_name=self.host_name,
            **self._tls_metadata(),
            tls_display=self._tls_display(),
            clipboard_audit=self._clipboard_audit,
        )

    def _emit_status(self) -> None:
        if self._on_status_change is not None:
            try:
                self._on_status_change(self.get_status())
            except Exception:
                logger.debug("Status callback raised an exception", exc_info=True)

    def _apply_keep_awake(self, enabled: bool, *, force: bool = False) -> bool:
        """Apply keep-awake directly on the asyncio event loop thread."""
        target = bool(enabled)
        if force or self.keep_awake_controller.enabled != target:
            self.keep_awake_controller.set_enabled(target)
            self._emit_status()
        return self.keep_awake_controller.enabled

    def _sync_keep_awake(self) -> bool:
        effective = self._local_keep_awake or any(
            c.keep_awake_requested for c in self._clients
        )
        return self._apply_keep_awake(effective)

    def set_local_keep_awake(self, enabled: bool) -> bool:
        """Pin or unpin keep-awake locally (from GUI checkbox or CLI flag)."""
        self._local_keep_awake = bool(enabled)
        changed = self._sync_keep_awake()
        self._emit_status()
        return changed

    def _revoke_active_clients(self, reason: bytes) -> None:
        """Close all authenticated client sessions (e.g. after PIN rotation)."""
        sessions = list(self._clients)
        if not sessions:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        for session in sessions:
            ws = session.ws
            if getattr(ws, "closed", False):
                continue

            async def _close_ws(target: Any = ws) -> None:
                try:
                    await target.close(code=AUTH_CLOSE_INVALID, message=reason)
                except TypeError:
                    try:
                        await target.close()
                    except Exception:
                        pass
                except Exception:
                    pass

            loop.create_task(_close_ws())

    def regenerate_pin(self) -> str:
        """Generate a fresh 6-digit PIN, revoke active sessions, and notify UI listeners."""
        self.pin = generate_pin()
        self.rate_limiter.reset()
        self._revoke_active_clients(b"PIN rotated")
        self._emit_status()
        return self.pin

    async def start(self) -> None:
        if self._running:
            return
        try:
            self._bridge_id = await asyncio.to_thread(
                _load_or_create_bridge_id, Path.home() / BRIDGE_DATA_DIR_NAME
            )
        except (ValueError, OSError, RuntimeError):
            self._bridge_id = None
            logger.warning("Persistent Bridge installation ID is unavailable.")
        self._input_lock = asyncio.Lock()
        self._app = web.Application()
        self._app.router.add_get("/health", self._handle_health)
        self._app.router.add_get("/ws", self._handle_ws)

        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        try:
            bind_host = (
                self.host if self.allow_lan_plaintext and self.host != "localhost"
                else "127.0.0.1"
            )
            self._site = web.TCPSite(self._runner, host=bind_host, port=self.port)
            await self._site.start()
            self.actual_port = self._site_port(self._site)
            # A specific LAN bind address doesn't cover loopback as a wildcard does.
            if bind_host not in {"0.0.0.0", "127.0.0.1"}:
                await web.TCPSite(
                    self._runner, host="127.0.0.1", port=self.actual_port
                ).start()
            if self.enable_tls:
                await self._start_tls()
        except (Exception, asyncio.CancelledError):
            await self._runner.cleanup()
            self._runner = None
            self._site = None
            self._app = None
            raise

        if self.enable_discovery:
            await self._start_discovery()

        if self._local_keep_awake:
            self._apply_keep_awake(True, force=True)

        if self.enable_bluetooth:
            self._start_bluetooth()
        else:
            self.actual_bt_channel = None
            self.bt_sdp_registered = False
            self.bt_status = "Bluetooth: отключён"

        self._running = True
        self._upload_reaper = asyncio.create_task(self._upload_reaper_loop())
        self._worktree_reaper = asyncio.create_task(self._worktree_reaper_loop())
        self._emit_status()

        if self.pair_url:
            st = self.get_status()
            payload = {
                "host": st.lan_ip,
                "port": st.port,
                "host_name": st.host_name,
                "os": detect_pc_os(),
                "bt_channel": st.bt_channel,
                **self._tls_metadata(),
            }
            loop = asyncio.get_running_loop()
            self._pair_future = loop.run_in_executor(
                None, send_auto_pair_callback, self.pair_url, payload
            )

    @staticmethod
    def _site_port(site: web.TCPSite) -> int:
        return int(site._server.sockets[0].getsockname()[1])

    async def _start_tls(self) -> None:
        manager = TlsCertManager(
            self._tls_cert_path, self._tls_key_path,
            lan_ips=(self._local_ip_fn(), self.host),
        )
        context = await asyncio.to_thread(manager.create_context)
        if context is None:
            return
        site = web.TCPSite(
            self._runner, host=self.host, port=self.tls_port, ssl_context=context
        )
        await site.start()
        self.actual_tls_port = self._site_port(site)
        self._tls_cert_manager = manager

    def _tls_metadata(self) -> dict[str, Any]:
        manager = self._tls_cert_manager
        return {
            "tls_port": self.actual_tls_port,
            "tls_fingerprint": manager.cert_fingerprint if manager else "",
        }

    def _tls_display(self) -> str:
        manager = self._tls_cert_manager
        if manager is None:
            if self.enable_tls and self.actual_tls_port == 0 and not self.allow_lan_plaintext:
                return (
                    "TLS: нет cryptography (LAN закрыт — установите cryptography "
                    "или --allow-lan-plaintext)"
                )
            return "TLS: выкл"
        return f"WSS :{self.actual_tls_port}  SHA-256 {manager.short_fingerprint}"

    def _start_bluetooth(self) -> None:
        loop = asyncio.get_running_loop()
        if self._bt_server is None:
            self._bt_server = BluetoothRfcommServer(
                channel=self.bt_channel,
                service_name=f"AI Work — {self.host_name}",
                on_client=self._on_bt_client,
            )
        elif self._bt_server._on_client is None:
            self._bt_server._on_client = self._on_bt_client

        started = self._bt_server.start(loop)
        self.actual_bt_channel = self._bt_server.actual_channel if started else None
        self.bt_sdp_registered = bool(started and self._bt_server.sdp_registered)
        self.bt_status = self._bt_server.status_text

    async def _on_bt_client(
        self, transport: _BluetoothSocketTransport, client_id: str
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._bt_tasks.add(task)
        try:
            await self.handle_bluetooth_connection(transport, client_id)
        finally:
            if task is not None:
                self._bt_tasks.discard(task)

    async def _start_discovery(self) -> None:
        loop = asyncio.get_running_loop()
        bind_host = "127.0.0.1" if self.host == "127.0.0.1" else "0.0.0.0"
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: UdpDiscoveryResponder(
                    ws_port=lambda: self.actual_port,
                    host_name=self.host_name,
                    local_ip_fn=self._local_ip_fn,
                    tls_metadata_fn=self._tls_metadata,
                ),
                local_addr=(bind_host, self.discovery_port),
                allow_broadcast=True,
            )
            self._udp_transport = transport  # type: ignore[assignment]
            self._udp_protocol = protocol  # type: ignore[assignment]
            sockname = transport.get_extra_info("sockname")
            if sockname:
                self.actual_discovery_port = int(sockname[1])
            else:
                self.actual_discovery_port = self.discovery_port
        except OSError as exc:
            logger.warning(
                "UDP discovery on port %s unavailable: %s", self.discovery_port, exc
            )
            self.actual_discovery_port = None

    def set_firewall_rules_added(
        self,
        added: bool,
        *,
        runner: Optional[Callable[..., Any]] = None,
        tcp_port: int | None = None,
    ) -> None:
        """Отметить, что правила файрвола добавили мы (для безопасной уборки)."""
        self._firewall_rules_added = bool(added)
        self._firewall_cleanup_runner = runner
        self._firewall_tcp_port = tcp_port

    async def stop(self) -> None:
        self._running = False
        self.project_worktrees.cleanup_all()

        for attr in ("_upload_reaper", "_worktree_reaper"):
            reaper = getattr(self, attr)
            setattr(self, attr, None)
            if reaper is not None:
                reaper.cancel()
                try:
                    await reaper
                except (asyncio.CancelledError, Exception):
                    pass

        # Удаляем правила, которые добавили именно мы (M3).
        if self._firewall_rules_added and sys.platform == "win32":
            self._firewall_rules_added = False
            try:
                remove_windows_firewall_rules(
                    self._firewall_tcp_port or self.actual_port or self.port,
                    self.discovery_port,
                    runner=self._firewall_cleanup_runner,
                )
            except Exception as exc:
                logger.debug("Firewall cleanup on stop failed: %s", exc)

        if self._bt_server is not None:
            try:
                self._bt_server.stop()
            except Exception:
                pass
            self.actual_bt_channel = None
            self.bt_sdp_registered = False
            self.bt_status = "Bluetooth: отключён"

        # Close active WebSocket & Bluetooth clients
        for session in list(self._clients):
            try:
                await session.ws.close(code=1001, message=b"Server shutting down")
            except Exception:
                pass

        if self._bt_tasks:
            tasks = list(self._bt_tasks)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._bt_tasks.clear()

        self._clear_clients()

        # Always release keep-awake execution state when server stops
        if self.keep_awake_controller.enabled:
            self.keep_awake_controller.set_enabled(False)

        if self._udp_transport is not None:
            try:
                self._udp_transport.close()
            except Exception:
                pass
            self._udp_transport = None
            self._udp_protocol = None
            self.actual_discovery_port = None

        if self._runner is not None:
            try:
                await self._runner.cleanup()
            except Exception:
                pass
            self._runner = None
            self._site = None
            self._app = None
        self.actual_tls_port = 0
        self._tls_cert_manager = None

        self._emit_status()

    def _build_health_payload(self, *, include_details: bool = False) -> dict[str, Any]:
        """M4: публично только проверочные поля; метаданные — после PIN."""
        payload: dict[str, Any] = {
            "ok": True,
            "status": "ok",
            "service": "ai-work-pc-bridge",
            "protocol": PROTOCOL_VERSION,
            "version": PROTOCOL_VERSION,
            **self._tls_metadata(),
        }
        if include_details:
            payload.update(
                {
                    "host_name": self.host_name,
                    "platform": sys.platform,
                    "port": self.actual_port,
                    "connected_clients": len(self._clients),
                    "keep_awake": self.keep_awake_controller.enabled,
                    "bluetooth_channel": self.actual_bt_channel,
                }
            )
        return payload

    @staticmethod
    def _is_allowed_host(host_header: str | None) -> bool:
        """Block DNS-rebinding hosts on /health and /ws (fail-closed)."""
        if not host_header:
            return False
        raw = host_header.strip()
        if not raw or "@" in raw or any(ch in raw for ch in ("/", "\\", "?", "#", " ", "\t")):
            return False
        try:
            parsed = urllib.parse.urlsplit(f"http://{raw}")
            hostname = (parsed.hostname or "").strip().lower()
            _ = parsed.port
        except ValueError:
            return False
        if (
            not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            return False
        if hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(".trycloudflare.com"):
            return True
        try:
            addr = ipaddress.ip_address(hostname)
            return addr.is_private or addr.is_loopback or addr.is_link_local
        except ValueError:
            return False

    async def _handle_health(self, request: web.Request) -> web.Response:
        if not self._is_allowed_host(request.headers.get("Host")):
            return web.Response(status=403, text="Forbidden host")
        # Метаданные отдаём только владельцу, подтвердившему PIN, и считаем
        # неверные попытки в rate limiter (иначе /health стал бы оракулом PIN).
        if "pin" in request.query:
            return web.json_response(
                {"ok": False, "error": "Send the PIN in X-AIWork-PIN"}, status=400
            )
        provided_pin = request.headers.get("X-AIWork-PIN", "").strip()
        authorized = False
        if provided_pin:
            client_ip = request.remote or "unknown"
            lockout_left = max(
                self.rate_limiter.remaining_lockout(client_ip),
                self.rate_limiter.global_remaining_lockout(),
            )
            if lockout_left <= 0:
                if secrets.compare_digest(
                    provided_pin.encode("utf-8"), self.pin.encode("utf-8")
                ):
                    authorized = True
                    self.rate_limiter.record_success(client_ip)
                else:
                    self.rate_limiter.record_failure(client_ip)
        return web.json_response(self._build_health_payload(include_details=authorized))

    @staticmethod
    async def _send_json_locked(session: _ClientSession, payload: dict[str, Any]) -> bool:
        if session.ws.closed:
            return False
        async with session.send_lock:
            if session.ws.closed:
                return False
            try:
                await session.ws.send_json(payload)
                return True
            except (ConnectionResetError, RuntimeError, OSError):
                return False

    @staticmethod
    async def _send_bytes_locked(session: _ClientSession, data: bytes) -> bool:
        if session.ws.closed:
            return False
        async with session.send_lock:
            if session.ws.closed:
                return False
            try:
                await session.ws.send_bytes(data)
                return True
            except (ConnectionResetError, RuntimeError, OSError):
                return False

    @staticmethod
    def _set_tcp_nodelay(transport: Any) -> bool:
        """Disable Nagle on the accepted TCP socket when asyncio exposes it."""
        try:
            if transport is None:
                return False
            sock = transport.get_extra_info("socket")
            if sock is None:
                return False
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return True
        except Exception:
            logger.debug("Unable to set TCP_NODELAY on bridge socket", exc_info=True)
            return False

    def _client_names(self) -> list[str]:
        return sorted(c.client_name for c in self._clients)

    def _clients_update_payload(self) -> dict[str, Any]:
        return {
            "type": "clients_update",
            "count": len(self._clients),
            "clients": self._client_names(),
        }

    async def _broadcast_clients_update(
        self, *, exclude: _ClientSession | None = None
    ) -> None:
        payload = self._clients_update_payload()
        for session in list(self._clients):
            # A session becomes a protocol client only after auth_ok is sent;
            # this preserves the legacy invariant that auth_ok is its first frame.
            if session is not exclude and session.auth_ok_sent:
                await self._send_json_locked(session, payload)

    def _desktop_state_snapshot(self) -> dict[str, bool]:
        def probe(method_name: str) -> bool:
            try:
                return bool(getattr(self.desktop_detector, method_name)())
            except Exception:
                logger.debug("Desktop state probe %s failed", method_name, exc_info=True)
                return False

        return {
            "bridge_elevated": probe("is_bridge_elevated"),
            "secure_desktop": probe("is_secure_desktop"),
            "elevated_window": probe("is_foreground_elevated"),
        }

    @staticmethod
    def _desktop_state_tuple(state: dict[str, bool]) -> tuple[bool, bool, bool]:
        return (
            bool(state.get("secure_desktop")),
            bool(state.get("elevated_window")),
            bool(state.get("bridge_elevated")),
        )

    def _auth_ok_payload(
        self,
        session: _ClientSession,
        screen_w: int,
        screen_h: int,
        *,
        include_encrypted: bool = False,
    ) -> dict[str, Any]:
        desktop_state = self._desktop_state_snapshot()
        session.last_desktop_state = self._desktop_state_tuple(desktop_state)
        payload: dict[str, Any] = {
            "type": "auth_ok",
            "host_name": self.host_name,
            "bridge_id": self._bridge_id,
            "width": screen_w,
            "height": screen_h,
            "fps": session.fps,
            "quality": session.quality,
            "capabilities": list(SUPPORTED_CAPABILITIES),
            "connected_clients": len(self._clients),
            "clients": self._client_names(),
            "bridge_elevated": desktop_state["bridge_elevated"],
            "secure_desktop": desktop_state["secure_desktop"],
            "elevated_window": desktop_state["elevated_window"],
        }
        if include_encrypted:
            payload["encrypted"] = session.encrypted
        return payload

    @staticmethod
    def _update_client_rtt(session: _ClientSession, data: dict[str, Any]) -> None:
        raw = data.get("last_rtt_ms", data.get("rtt_ms"))
        if raw is None:
            return
        try:
            rtt = float(raw)
        except (TypeError, ValueError):
            return
        if not math.isfinite(rtt) or not 0.0 <= rtt <= 60_000.0:
            return
        session.client_rtt_ms = rtt
        if session.transport in ("ws", "wss") and rtt < 120.0:
            session.max_in_flight = 3
        else:
            session.max_in_flight = 2

    @staticmethod
    def _effective_stream_params(session: _ClientSession) -> tuple[int, int, int]:
        fps = max(1, int(session.fps))
        quality = int(session.quality)
        max_width = int(session.max_width)
        rtt = session.client_rtt_ms
        if rtt is not None and rtt > 800.0:
            fps = min(fps, 5)
            quality = min(quality, 42)
            max_width = min(max_width, 960)
        elif rtt is not None and rtt > 300.0:
            fps = min(fps, 8)
            quality = min(quality, 52)
        return fps, quality, max_width

    @staticmethod
    def _note_pointer_seq(session: _ClientSession, data: dict[str, Any]) -> None:
        seq = data.get("seq")
        if type(seq) is int and seq > session.last_pointer_seq:
            session.last_pointer_seq = seq

    async def _cleanup_session(
        self,
        session: _ClientSession,
        stream_task: Optional[asyncio.Task[None]],
    ) -> None:
        session.odp_transfers.clear()
        if stream_task is not None:
            stream_task.cancel()
            try:
                await stream_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass

        if session.pressed_buttons or session.had_input:
            await self._release_session_inputs(session)

        session.keep_awake_requested = False
        self._unregister_client(session)
        await self._broadcast_clients_update()
        self._sync_keep_awake()
        self._emit_status()
        if not session.ws.closed:
            try:
                await session.ws.close()
            except Exception:
                pass

    async def _authenticate_payload(
        self,
        transport: Any,
        client_id: str,
        auth_data: Any,
    ) -> tuple[str, ServerSecurityPolicy | None] | None:
        """Validate PIN and optional policy before creating the client session."""
        if not isinstance(auth_data, dict) or auth_data.get("type") != "auth":
            try:
                await transport.send_json(
                    {"type": "auth_error", "message": "Требуется авторизация по PIN-коду"}
                )
            except Exception:
                pass
            try:
                await transport.close(code=AUTH_CLOSE_INVALID, message=b"Auth required")
            except Exception:
                pass
            return None

        # Учитываем и локальную (по IP), и глобальную (по серверу) блокировку.
        lockout_left = max(
            self.rate_limiter.remaining_lockout(client_id),
            self.rate_limiter.global_remaining_lockout(),
        )
        if lockout_left > 0:
            try:
                await transport.send_json(
                    {
                        "type": "auth_error",
                        "message": "Слишком много неверных попыток PIN. Повторите позже.",
                        "rate_limited": True,
                        "retry_after": max(1, int(math.ceil(lockout_left))),
                    }
                )
            except Exception:
                pass
            try:
                await transport.close(
                    code=AUTH_CLOSE_RATE_LIMITED, message=b"Rate limited"
                )
            except Exception:
                pass
            return None

        provided_pin = str(auth_data.get("pin", "")).strip()
        if not provided_pin or not secrets.compare_digest(
            provided_pin.encode("utf-8"), self.pin.encode("utf-8")
        ):
            self.rate_limiter.record_failure(client_id)
            try:
                await transport.send_json(
                    {"type": "auth_error", "message": "Неверный PIN-код"}
                )
            except Exception:
                pass
            try:
                await transport.close(code=AUTH_CLOSE_INVALID, message=b"Invalid PIN")
            except Exception:
                pass
            return None

        self.rate_limiter.record_success(client_id)
        policy = None
        if "security_policy" in auth_data:
            try:
                policy = ServerSecurityPolicy.from_payload(auth_data["security_policy"])
            except ValueError as exc:
                await transport.send_json({"type": "auth_error", "message": str(exc)})
                await transport.close(code=AUTH_CLOSE_INVALID, message=b"Invalid policy")
                return None
        raw_client = str(auth_data.get("client", "Телефон"))
        return self._sanitize_client_name(raw_client), policy

    _ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
    _CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

    @classmethod
    def _sanitize_client_name(cls, raw: str) -> str:
        cleaned = cls._ANSI_ESCAPE_RE.sub("", raw)
        cleaned = cls._CONTROL_CHARS_RE.sub("", cleaned).strip()
        return cleaned[:64] or "Телефон"

    def _get_vault_mesh_lock(self, project_id: str) -> asyncio.Lock:
        key = os.path.normcase(project_id)
        existing = self._vault_mesh_locks.get(key)
        if existing is not None:
            return existing
        if len(self._vault_mesh_locks) >= self._vault_mesh_max_locks:
            for stale_key, stale_lock in list(self._vault_mesh_locks.items()):
                if not stale_lock.locked():
                    del self._vault_mesh_locks[stale_key]
                    if len(self._vault_mesh_locks) < self._vault_mesh_max_locks:
                        break
        lock = asyncio.Lock()
        self._vault_mesh_locks[key] = lock
        return lock

    MAX_CONCURRENT_CLIENTS: int = 8

    async def handle_bluetooth_socket(
        self,
        client_sock: Any,
        client_id: str = "bt:client",
        *,
        start_stream: bool = True,
        policy_set: bool = False,
    ) -> None:
        """Serve one connected RFCOMM (or socketpair) socket.

        On Windows (Winsock), SO_BTH_ENCRYPT must be installed on the listener
        socket *before* listen()/accept(); calling setsockopt post-accept does
        not guarantee link encryption. Direct callers that did not prove
        pre-accept policy enforcement therefore default to policy_set=False
        (fail-closed).
        """
        encrypted = _rfcomm_encryption_status(client_sock, policy_set=policy_set)
        transport = _BluetoothSocketTransport(client_sock, encrypted=encrypted is True)
        if encrypted is False:
            await transport.close()
            return
        await self.handle_bluetooth_connection(
            transport, client_id, start_stream=start_stream
        )

    async def handle_bluetooth_connection(
        self,
        transport: Any,
        client_id: str = "bt:client",
        *,
        start_stream: bool = True,
    ) -> None:
        """Authenticate and serve one framed Bluetooth RFCOMM client transport."""
        # 1. Authenticate first framed JSON message
        try:
            first_frame = await transport.recv_frame(timeout=self.auth_timeout_seconds)
        except asyncio.TimeoutError:
            try:
                await transport.send_json(
                    {
                        "type": "auth_error",
                        "message": "Превышено время ожидания PIN-кода",
                    }
                )
            except Exception:
                pass
            await transport.close(code=AUTH_CLOSE_INVALID, message=b"Auth timeout")
            return
        except ValueError as exc:
            logger.warning("Bluetooth auth frame rejected (%s): %s", client_id, exc)
            await transport.close(code=AUTH_CLOSE_INVALID, message=b"Frame too large")
            return

        if first_frame is None:
            await transport.close()
            return

        kind, payload_bytes = first_frame
        if kind != BT_FRAME_JSON:
            try:
                await transport.send_json(
                    {"type": "auth_error", "message": "Ожидается сообщение авторизации"}
                )
            except Exception:
                pass
            await transport.close(code=AUTH_CLOSE_INVALID, message=b"Invalid auth frame")
            return

        try:
            auth_data = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            try:
                await transport.send_json(
                    {"type": "auth_error", "message": "Неверный формат авторизации"}
                )
            except Exception:
                pass
            await transport.close(code=AUTH_CLOSE_INVALID, message=b"Malformed JSON")
            return

        auth = await self._authenticate_payload(transport, client_id, auth_data)
        if auth is None:
            return
        if len(self._clients) >= self.MAX_CONCURRENT_CLIENTS:
            try:
                await transport.send_json(
                    {
                        "type": "auth_error",
                        "message": "Превышен лимит активных подключений к ПК",
                    }
                )
            except Exception:
                pass
            await transport.close(
                code=AUTH_CLOSE_INVALID, message=b"Too many clients"
            )
            return
        client_name, policy = auth

        session = _ClientSession(
            ws=transport,
            client_name=client_name,
            client_ip=client_id,
            fps=self.default_fps,
            quality=self.default_quality,
            max_width=self.default_max_width,
            transport="bluetooth",
            security_policy=policy,
            capabilities=_parse_capabilities(auth_data.get("capabilities")),
        )
        self._register_client(session)
        self._emit_status()
        await self._broadcast_clients_update(exclude=session)

        screen_w, screen_h = self.input_controller.get_screen_size()
        stream_task: Optional[asyncio.Task[None]] = None
        try:
            session.auth_ok_sent = await self._send_json_locked(
                session,
                self._auth_ok_payload(
                    session, screen_w, screen_h, include_encrypted=True
                ),
            )
            await self._send_cursor_update(session, force=True)

            if start_stream:
                stream_task = asyncio.create_task(
                    self._stream_loop(session, force_stream=True)
                )

            await self._serve_commands(session, self._bluetooth_commands(transport, client_id))
        finally:
            await self._cleanup_session(session, stream_task)

    @staticmethod
    async def _bluetooth_commands(
        transport: Any, client_id: str
    ) -> AsyncIterator[dict[str, Any]]:
        while not transport.closed:
            try:
                frame = await transport.recv_frame()
            except ValueError as exc:
                logger.warning(
                    "Closing Bluetooth session %s due to invalid frame: %s", client_id, exc
                )
                return
            if frame is None:
                return
            kind, data = frame
            if kind == BT_FRAME_JSON:
                try:
                    payload = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(payload, dict):
                    yield payload

    @staticmethod
    async def _websocket_commands(ws: Any) -> AsyncIterator[dict[str, Any]]:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    payload = json.loads(msg.data)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict):
                    yield payload
            elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE, WSMsgType.CLOSED):
                return

    async def _serve_commands(
        self, session: _ClientSession, commands: AsyncIterator[dict[str, Any]]
    ) -> None:
        # Keep dispatch ordered and allow a small read-ahead while input is busy.
        pending: asyncio.Queue[tuple[dict[str, Any], threading.Event | None] | None] = (
            asyncio.Queue(maxsize=4)
        )
        drag_epoch = threading.Event()
        closing = False

        def close_queue() -> None:
            nonlocal closing
            if closing:
                return
            closing = True
            drag_epoch.set()
            if not pending.full():
                pending.put_nowait(None)

        async def read_commands() -> None:
            nonlocal drag_epoch
            try:
                async for data in commands:
                    kind = data.get("type")
                    if kind == "abort_input" and (
                        "request_id" not in data
                        or _valid_correlated_request_id(data["request_id"])
                    ):
                        drag_epoch.set()
                        drag_epoch = threading.Event()
                    await pending.put((data, drag_epoch if kind == "drag" else None))
            finally:
                close_queue()

        # Долгие команды проектов (до 15 минут) идут фоновыми задачами: пока они
        # работают, «Стоп» (project_exec_cancel), ping и подтверждения кадров
        # обрабатываются сразу, а не ждут конца команды в общей очереди.
        background: set[asyncio.Task[None]] = set()

        reader = asyncio.create_task(read_commands())
        try:
            while not closing:
                entry = await pending.get()
                if entry is None or closing:
                    break
                data, drag_stop = entry
                if drag_stop is not None and drag_stop.is_set():
                    continue
                if data.get("type") in _WT_BACKGROUND_COMMANDS:
                    if len(background) >= WORKTREE_MAX_BACKGROUND_PER_CLIENT:
                        await self._send_project_busy(session, data)
                        continue
                    task = asyncio.create_task(self._handle_command(session, data))
                    background.add(task)
                    task.add_done_callback(background.discard)
                    continue
                await self._handle_command(session, data, drag_stop=drag_stop)
            await reader
        finally:
            close_queue()
            if not reader.done():
                reader.cancel()
            # Клиент ушёл: его команды на ПК гасятся вместе с потомками
            # (копия проекта остаётся до «Отменить» или часа простоя).
            for task in list(background):
                task.cancel()
            await asyncio.gather(reader, *background, return_exceptions=True)

    async def _send_project_busy(self, session: _ClientSession, data: dict[str, Any]) -> None:
        reply: dict[str, Any] = {
            "type": f"{data.get('type')}_result",
            "ok": False,
            "code": "busy",
            "error": "На ПК уже выполняется слишком много операций с проектами.",
        }
        raw_rid = data.get("request_id")
        if isinstance(raw_rid, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw_rid):
            reply["request_id"] = raw_rid
        await self._send_json_locked(session, reply)

    @staticmethod
    def _is_allowed_ws_origin(origin: str | None) -> bool:
        """Accept native clients and explicit loopback web origins."""
        if origin is None:
            return True
        try:
            parsed = urllib.parse.urlsplit(origin)
            port = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme in {"http", "https"}
            and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            and parsed.username is None
            and not (parsed.path or parsed.query or parsed.fragment)
            and port != 0
        )

    async def _handle_ws(self, request: web.Request) -> web.StreamResponse:
        if not self._is_allowed_host(request.headers.get("Host")):
            return web.Response(status=403, text="Forbidden host")
        # Проверяем Origin ДО auth и доUpgrade-а: иная страница не должна
        # даже открывать WebSocket для тихого перебора PIN.
        origin = request.headers.get("Origin")
        if len(request.headers.getall("Origin", [])) > 1 or not self._is_allowed_ws_origin(origin):
            return web.Response(status=403, text="Forbidden origin")
        if self._pre_auth_connections >= self.MAX_PRE_AUTH_CONNECTIONS:
            return web.Response(status=429, text="Too many pending connections")

        self._pre_auth_connections += 1
        pre_auth_held = True
        try:
            ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=4 * 1024 * 1024)
            await ws.prepare(request)
            self._set_tcp_nodelay(request.transport)

            client_ip = request.remote or "unknown"

            # 1. Authenticate first message
            try:
                first_msg = await asyncio.wait_for(
                    ws.receive(), timeout=self.auth_timeout_seconds
                )
            except asyncio.TimeoutError:
                await ws.send_json(
                    {"type": "auth_error", "message": "Превышено время ожидания PIN-кода"}
                )
                await ws.close(code=AUTH_CLOSE_INVALID, message=b"Auth timeout")
                return ws

            if first_msg.type != WSMsgType.TEXT or len(first_msg.data.encode("utf-8")) > self.MAX_PRE_AUTH_BYTES:
                await ws.send_json(
                    {"type": "auth_error", "message": "Ожидается сообщение авторизации"}
                )
                await ws.close(code=AUTH_CLOSE_INVALID, message=b"Invalid auth frame")
                return ws

            try:
                auth_data = json.loads(first_msg.data)
            except json.JSONDecodeError:
                await ws.send_json(
                    {"type": "auth_error", "message": "Неверный формат авторизации"}
                )
                await ws.close(code=AUTH_CLOSE_INVALID, message=b"Malformed JSON")
                return ws

            auth = await self._authenticate_payload(ws, client_ip, auth_data)
            if auth is None:
                return ws
            if len(self._clients) >= self.MAX_CONCURRENT_CLIENTS:
                await ws.send_json(
                    {
                        "type": "auth_error",
                        "message": "Превышен лимит активных подключений к ПК",
                    }
                )
                await ws.close(code=AUTH_CLOSE_INVALID, message=b"Too many clients")
                return ws
            client_name, policy = auth
        finally:
            if pre_auth_held:
                self._pre_auth_connections = max(0, self._pre_auth_connections - 1)

        session = _ClientSession(
            ws=ws,
            client_name=client_name,
            client_ip=client_ip,
            fps=self.default_fps,
            quality=self.default_quality,
            max_width=self.default_max_width,
            transport="wss" if request.secure else "ws",
            security_policy=policy,
            capabilities=_parse_capabilities(auth_data.get("capabilities")),
        )
        self._register_client(session)
        self._emit_status()
        await self._broadcast_clients_update(exclude=session)

        screen_w, screen_h = self.input_controller.get_screen_size()
        stream_task: Optional[asyncio.Task[None]] = None
        try:
            session.auth_ok_sent = await self._send_json_locked(
                session,
                self._auth_ok_payload(session, screen_w, screen_h),
            )
            await self._send_cursor_update(session, force=True)

            stream_task = asyncio.create_task(self._stream_loop(session))

            await self._serve_commands(session, self._websocket_commands(ws))
        finally:
            await self._cleanup_session(session, stream_task)

        return ws

    async def _run_input(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if self._input_lock is None:
            self._input_lock = asyncio.Lock()
        async with self._input_lock:
            return await _finish_thread_call(fn, *args, **kwargs)

    async def _release_session_inputs(
        self, session: _ClientSession, *, all_buttons: bool = False
    ) -> bool:
        buttons = None if all_buttons else sorted(session.pressed_buttons)

        def release() -> bool:
            reset = getattr(self.input_controller, "release_all_inputs", None)
            if callable(reset):
                if buttons is None:
                    return reset() is True
                try:
                    inspect.signature(reset).bind(buttons=buttons)
                except TypeError:
                    # Older adapters accept no button list.
                    return reset() is True
                except ValueError:
                    pass
                return reset(buttons=buttons) is True

            # Older mouse-only adapters can attempt button releases, but
            # cannot confirm that the modifier keys were released as well.
            for button in BUTTON_FLAGS if buttons is None else buttons:
                try:
                    self.input_controller.mouse_up(button)
                except Exception:
                    pass
            return False

        try:
            released = await self._run_input(release)
        except Exception:
            return False
        if released:
            session.pressed_buttons.clear()
            session.had_input = False
        return released

    def _set_clipboard_and_optional_paste(self, text: str, paste: bool) -> bool:
        ok = bool(self.clipboard_manager.clipboard_set(text))
        if ok and paste:
            self.input_controller.hotkey(["ctrl", "v"])
        return ok

    def _read_clipboard(self, max_chars: int) -> tuple[str, bool]:
        for name in ("read_clipboard_checked", "read_clipboard"):
            reader = getattr(self.clipboard_manager, name, None)
            if callable(reader):
                return reader(max_chars)
        return self.clipboard_manager.clipboard_get(max_chars), False

    def _guarded_input(
        self,
        policy: ServerSecurityPolicy | None,
        fn: Callable[..., Any],
        *args: Any,
        text: str = "",
        paste: bool = False,
        confirmed: bool = False,
        **kwargs: Any,
    ) -> tuple[str | None, Any]:
        # Run the check and its input operation under the same bridge input lock.
        if policy is not None or (paste and not confirmed):
            title, process = self._foreground_window()
            terminal = (
                (paste and not (title or process))
                or process.casefold().removesuffix(".exe") in _TERMINAL_NAMES
                or title.strip().casefold().removesuffix(".exe") in _TERMINAL_NAMES
                or _TERMINAL_TITLE.search(title) is not None
            )
            if policy is not None and (
                (policy.blocked_apps and not (title or process))
                or policy.blocks(title, process, text, terminal=terminal, confirmed=confirmed)
            ):
                return "policy_blocked", None
            if paste and terminal and not confirmed:
                return "terminal_paste_blocked", None
        return None, fn(*args, **kwargs)

    def _foreground_window(self) -> tuple[str, str]:
        title = self.window_manager.get_active_window_title()
        process_fn = getattr(self.window_manager, "get_active_window_process", None)
        return title, process_fn() if callable(process_fn) else ""

    def _foreground_window_identity(self) -> tuple[str, str, int]:
        snapshot_fn = getattr(self.window_manager, "get_foreground_window_snapshot", None)
        if callable(snapshot_fn):
            snapshot = snapshot_fn()
            if not isinstance(snapshot, (tuple, list)) or len(snapshot) < 3:
                raise ValueError("foreground snapshot must contain hwnd, title and process")
            hwnd = int(snapshot[0] or 0)
            return str(snapshot[1] or ""), str(snapshot[2] or ""), hwnd

        title, process = self._foreground_window()
        hwnd_fn = getattr(self.window_manager, "get_foreground_hwnd", None)
        hwnd = int(hwnd_fn() or 0) if callable(hwnd_fn) else 0
        return title, process, hwnd

    async def _foreground_blocked(self, session: _ClientSession) -> bool:
        policy = session.security_policy
        if policy is None or not policy.blocked_apps:
            return False
        title, process = await asyncio.to_thread(self._foreground_window)
        return self._blocks_foreground(policy, title, process)

    @staticmethod
    def _blocks_foreground(
        policy: ServerSecurityPolicy | None, title: str, process: str
    ) -> bool:
        return bool(
            policy is not None
            and policy.blocked_apps
            and (not (title or process) or policy.blocks_app(title, process))
        )

    @staticmethod
    def _sanitize_ui_tree(
        raw_tree: Any,
        *,
        policy: ServerSecurityPolicy | None,
        redact_all_text: bool,
    ) -> list[dict[str, Any]]:
        """Bound, normalize and redact an untrusted UI-tree enumeration result."""
        if not isinstance(raw_tree, list):
            return []
        nodes: list[dict[str, Any]] = []
        for item in raw_tree:
            if len(nodes) >= UI_TREE_MAX_ELEMENTS:
                break
            if not isinstance(item, dict):
                continue

            def norm_coord(name: str) -> Optional[int]:
                value = item.get(name)
                if not isinstance(value, (int, float)) or isinstance(value, bool):
                    return None
                if not math.isfinite(float(value)):
                    return None
                return max(0, min(1000, int(round(float(value)))))

            x = norm_coord("x")
            y = norm_coord("y")
            w = norm_coord("w")
            h = norm_coord("h")
            if x is None or y is None or w is None or h is None or w <= 0 or h <= 0:
                continue
            role_raw = str(item.get("role", "control"))[:32].casefold()
            role = re.sub(r"[^a-z0-9_-]+", "", role_raw) or "control"
            label_raw = str(item.get("label", ""))[:UI_TREE_LABEL_CHARS]
            label = re.sub(r"[\x00-\x1f\x7f]+", " ", label_raw).strip()
            password = (
                item.get("password") is True
                or item.get("secure") is True
                or role in {"password", "edit"}
            )
            if redact_all_text or password:
                label = ""
            elif policy is not None and policy.blocked_apps:
                folded = label.casefold()
                if any(term and term in folded for term in policy.blocked_apps):
                    label = ""
            nodes.append({"role": role, "label": label, "x": x, "y": y, "w": w, "h": h})
        return nodes

    async def _capture_ui_tree(
        self,
        session: _ClientSession,
        *,
        source_width: int,
        source_height: int,
        foreground: tuple[str, str, int],
    ) -> list[dict[str, Any]] | None:
        """Capture foreground controls with fail-closed privacy redaction.

        The tree is deliberately structural and bounded. Secure desktops return
        no controls at all; password/credential foregrounds keep only geometry
        and roles. Return None if the tree could not be tied to the captured
        foreground so the screenshot caller can discard the whole observation.
        """
        title, process, foreground_hwnd = foreground
        if foreground_hwnd <= 0:
            return []
        try:
            desktop_state = await asyncio.to_thread(self._desktop_state_snapshot)
        except Exception:
            return []
        if bool(desktop_state.get("secure_desktop")):
            return []

        try:
            before = await asyncio.to_thread(self._foreground_window_identity)
        except Exception:
            return None
        if before != foreground:
            return None
        policy = session.security_policy
        if self._blocks_foreground(policy, title, process):
            return None
        sensitive_foreground = bool(
            _SENSITIVE_FOREGROUND.search(f"{title}\n{process}")
        )
        enumerator = getattr(self.window_manager, "enumerate_ui_tree", None)
        if not callable(enumerator):
            return []
        try:
            raw_tree = await asyncio.to_thread(
                enumerator,
                max(1, int(source_width)),
                max(1, int(source_height)),
                UI_TREE_MAX_ELEMENTS,
                sensitive_foreground,
                target_hwnd=foreground_hwnd,
            )
        except Exception:
            logger.debug("UI-tree enumeration failed", exc_info=True)
            return []
        try:
            after = await asyncio.to_thread(self._foreground_window_identity)
        except Exception:
            return None
        if after != foreground or self._blocks_foreground(
            session.security_policy, after[0], after[1]
        ):
            return None
        return self._sanitize_ui_tree(
            raw_tree,
            policy=policy,
            redact_all_text=sensitive_foreground,
        )

    async def _send_input_block(
        self,
        session: _ClientSession,
        code: str,
        *,
        command: str | None = None,
        request_id: Any = None,
    ) -> None:
        message = {
            "terminal_paste_blocked": "Pasting into a terminal requires confirmation.",
            "policy_blocked": "Input blocked by the session security policy.",
        }[code]
        reply = {"type": "error", "code": code, "message": message}
        if command is not None:
            reply["command"] = command
        if request_id is not None:
            reply["request_id"] = request_id
        await self._send_json_locked(session, reply)

    async def _run_pointer_input(
        self,
        session: _ClientSession,
        fn: Callable[..., Any],
        *args: Any,
        drag_button: str | None = None,
        drag_stop: threading.Event | None = None,
        **kwargs: Any,
    ) -> bool:
        was_held = drag_button is not None and drag_button in session.pressed_buttons
        if drag_button is not None:
            session.pressed_buttons.add(drag_button)

        started = False
        cancellable_drag = drag_stop is not None and isinstance(
            self.input_controller, (WindowsInputController, LinuxInputController)
        )

        def perform() -> Any:
            nonlocal started
            if drag_stop is not None and drag_stop.is_set():
                return None
            started = True
            if cancellable_drag:
                result = fn(*args, **kwargs, cancel_event=drag_stop)
                started = result is not None
                return result
            return fn(*args, **kwargs)

        try:
            code, outcome = await self._run_input(
                self._guarded_input, session.security_policy, perform
            )
        finally:
            if drag_button is not None and not (was_held or started):
                session.pressed_buttons.discard(drag_button)
        if code:
            await self._send_input_block(session, code)
            return False
        if not started:
            return False
        session.had_input = True
        if outcome is False:
            return False
        if drag_button is not None:
            session.pressed_buttons.discard(drag_button)
        return True

    def _audit_clipboard(self, action: str, result: str) -> None:
        logger.info("Clipboard audit: %s %s", action, result)
        self._clipboard_audit = f"{action} · {result}"
        self._emit_status()

    async def _poll_desktop_state(
        self, session: _ClientSession, *, force: bool = False
    ) -> None:
        now = time.monotonic()
        if not force and now < session.next_desktop_state_check_mono:
            return
        session.next_desktop_state_check_mono = now + self.desktop_state_poll_interval
        try:
            state = await asyncio.to_thread(self._desktop_state_snapshot)
        except Exception:
            logger.debug("Desktop state polling failed", exc_info=True)
            return
        state_tuple = self._desktop_state_tuple(state)
        if session.last_desktop_state is None:
            # auth_ok already carries the initial booleans for real clients.
            session.last_desktop_state = state_tuple
            return
        if state_tuple == session.last_desktop_state:
            return
        session.last_desktop_state = state_tuple
        await self._send_json_locked(
            session,
            {
                "type": "desktop_state",
                "secure_desktop": state_tuple[0],
                "elevated_window": state_tuple[1],
                "bridge_elevated": state_tuple[2],
            },
        )

    async def _push_system_health_once(self, session: _ClientSession) -> None:
        try:
            health = await asyncio.to_thread(self.health_collector.collect)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("System health collection failed", exc_info=True)
            return
        if session.ws.closed:
            return
        payload = {"type": "system_health"}
        payload.update(health)
        await self._send_json_locked(session, payload)

    def _maybe_push_system_health(self, session: _ClientSession) -> None:
        now = time.monotonic()
        if session.next_system_health_push_mono == 0.0:
            # Capability-aware clients get one immediate snapshot. Legacy clients
            # are left untouched for the first regular period, preserving their
            # original frame ordering while still receiving periodic telemetry.
            if "system_health" in session.capabilities:
                session.next_system_health_push_mono = now
            else:
                session.next_system_health_push_mono = now + self.system_health_push_interval
        if now < session.next_system_health_push_mono:
            return
        if session.health_push_task is not None and not session.health_push_task.done():
            return
        session.next_system_health_push_mono = now + self.system_health_push_interval
        # Run health collection off the video frame tick so Windows WMI probes
        # (0.4-2.5s) never stall screen streaming.
        session.health_push_task = asyncio.create_task(
            self._push_system_health_once(session)
        )

    async def _send_cursor_update(
        self, session: _ClientSession, *, force: bool = False
    ) -> None:
        nx, ny = self.input_controller.get_cursor_normalized()
        rounded = (round(nx, 4), round(ny, 4))
        now = time.monotonic()
        if not force:
            if session.last_cursor == rounded:
                return
            if (
                session.last_cursor is not None
                and now - session.last_cursor_echo_mono < CURSOR_ECHO_MIN_INTERVAL_SECONDS
            ):
                return
        session.last_cursor = rounded
        session.last_cursor_echo_mono = now
        await self._send_json_locked(
            session,
            {
                "type": "cursor",
                "x": rounded[0],
                "y": rounded[1],
                "seq": session.last_pointer_seq,
            },
        )

    async def _stream_loop(
        self, session: _ClientSession, *, force_stream: bool = False
    ) -> None:
        """Stream JPEG frames with send, ACK-credit, static-frame, and RTT control."""
        send_task: Optional[asyncio.Task[bool]] = None
        privacy_notice_sent = False
        try:
            while (self._running or force_stream) and not session.ws.closed:
                tick_start = time.monotonic()
                effective_fps, effective_quality, effective_width = (
                    self._effective_stream_params(session)
                )

                # JSON health/security telemetry is deliberately not counted as
                # a video frame credit: it must continue even when video is congested.
                await self._poll_desktop_state(session)
                self._maybe_push_system_health(session)

                # Backpressure: skip capture & send if previous binary frame is still sending
                if send_task is not None:
                    if not send_task.done():
                        await asyncio.sleep(max(0.01, 1.0 / effective_fps))
                        continue
                    try:
                        sent_ok = send_task.result()
                    except Exception:
                        break
                    if not sent_ok:
                        break
                    send_task = None

                uses_frame_ack = "frame_ack" in session.capabilities
                if uses_frame_ack and session.in_flight_frames >= max(1, session.max_in_flight):
                    credit_wait = time.monotonic() - session.last_frame_sent_mono
                    if credit_wait >= FRAME_ACK_TIMEOUT_SECONDS:
                        # One lost ACK must never deadlock the video channel.
                        session.in_flight_frames = 0
                    else:
                        await asyncio.sleep(min(0.02, 1.0 / effective_fps))
                        continue

                try:
                    frame = None
                    now = time.monotonic()
                    skip_signature = session.last_frame_sig
                    if (
                        skip_signature is not None
                        and now - session.last_frame_sent_mono >= FRAME_HEARTBEAT_SECONDS
                    ):
                        # Static screens still receive a heartbeat frame about
                        # every two seconds so the client knows the stream is alive.
                        skip_signature = None
                    if not await self._foreground_blocked(session):
                        frame = await self.screen_capturer.capture_jpeg_async(
                            max_width=effective_width,
                            quality=effective_quality,
                            cursor_pos=self.input_controller.get_cursor_pos(),
                            skip_signature=skip_signature,
                        )
                    if frame is not None and await self._foreground_blocked(session):
                        frame = None
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.debug("Screen capture failed", exc_info=True)
                    # Capture suddenly failing on Windows is a strong UAC/secure
                    # desktop hint, so refresh that state without waiting a second.
                    await self._poll_desktop_state(session, force=True)
                    await asyncio.sleep(0.2)
                    continue

                if session.ws.closed:
                    break

                if frame is None:
                    if not privacy_notice_sent:
                        await self._send_input_block(
                            session, "policy_blocked", command="stream"
                        )
                        privacy_notice_sent = True
                else:
                    privacy_notice_sent = False
                    frame_sig = getattr(frame, "frame_sig", None)
                    if isinstance(frame_sig, str) and frame_sig:
                        session.last_frame_sig = frame_sig
                    skipped = getattr(frame, "skipped", False) is True
                    if not skipped:
                        session.last_frame_sent_mono = time.monotonic()
                        if uses_frame_ack:
                            session.in_flight_frames += 1
                        send_task = asyncio.create_task(
                            self._send_bytes_locked(session, frame.jpeg_bytes)
                        )
                    await self._send_cursor_update(session, force=False)

                target_interval = 1.0 / effective_fps
                elapsed = time.monotonic() - tick_start
                sleep_for = target_interval - elapsed
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
        except asyncio.CancelledError:
            raise
        finally:
            if session.health_push_task is not None and not session.health_push_task.done():
                session.health_push_task.cancel()
                try:
                    await session.health_push_task
                except (asyncio.CancelledError, Exception):
                    pass
            session.health_push_task = None
            if send_task is not None and not send_task.done():
                send_task.cancel()
                try:
                    await send_task
                except (asyncio.CancelledError, Exception):
                    pass

    @staticmethod
    def _reap_session_uploads(session: _ClientSession, cutoff: float) -> int:
        # Pending uploads only hold bytes in memory. commit_bytes owns its
        # temporary file and cleans it up if the final atomic write fails.
        reaped = 0
        for transfer_id, transfer in list(session.odp_transfers.items()):
            if transfer.last_activity <= cutoff:
                del session.odp_transfers[transfer_id]
                reaped += 1
        return reaped

    def reap_idle_uploads(self) -> int:
        """Drop expired partial uploads in every session, silent ones included."""
        cutoff = time.monotonic() - ODP_UPLOAD_IDLE_SECONDS
        return sum(self._reap_session_uploads(session, cutoff) for session in list(self._clients))

    async def _upload_reaper_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._upload_reap_interval)
            if not self._running:
                break
            try:
                self.reap_idle_uploads()
            except Exception:
                logger.debug("Upload reaper sweep failed", exc_info=True)

    async def _worktree_reaper_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._upload_reap_interval)
            if not self._running:
                break
            try:
                await asyncio.to_thread(self.project_worktrees.reap_idle)
            except Exception:
                logger.debug("Worktree idle reaper sweep failed", exc_info=True)

    async def _handle_vault_mesh_sync(self, session: _ClientSession, data: dict[str, Any]) -> None:
        reply = {"type": "vault_mesh_sync_result", "request_id": data.get("request_id")}
        try:
            project_id = _vm_validate_project_id(data.get("project_id"))
            manifest_raw = data.get("manifest")
            try:
                manifest_size = len(json.dumps(manifest_raw, separators=(",", ":")).encode("utf-8"))
            except (TypeError, ValueError):
                raise ValueError("Invalid VaultMesh manifest.") from None
            if manifest_size > VAULT_MESH_MAX_BUNDLE_BYTES:
                raise ValueError("VaultMesh manifest exceeds 4 MiB.")
            phone_entries = _vm_validate_manifest(manifest_raw)

            raw_uploads = data.get("upload_files", [])
            if not isinstance(raw_uploads, list) or len(raw_uploads) > VAULT_MESH_MAX_FILES:
                raise ValueError("Invalid VaultMesh upload files.")
            uploads: dict[str, str] = {}
            upload_deleted: set[str] = set()
            upload_total = 0
            for item in raw_uploads:
                if not isinstance(item, dict):
                    raise ValueError("Invalid VaultMesh upload file.")
                path = _vm_normalize_path(item.get("path"))
                if path in uploads or path in upload_deleted:
                    raise ValueError("Duplicate VaultMesh upload path.")
                deleted = item.get("deleted", False)
                if type(deleted) is not bool:
                    raise ValueError("Invalid VaultMesh upload deletion flag.")
                phone_entry = phone_entries.get(path)
                if phone_entry is None or phone_entry["deleted"] != deleted:
                    raise ValueError("VaultMesh upload does not match its manifest.")
                if deleted:
                    upload_deleted.add(path)
                    continue
                encoded = item.get("content_b64")
                payload = _vm_strict_b64(encoded, allow_empty=True)
                if len(payload) > VAULT_MESH_MAX_FILE_BYTES:
                    raise ValueError("VaultMesh file exceeds 512 KiB.")
                upload_total += len(payload)
                if upload_total > VAULT_MESH_MAX_BUNDLE_BYTES:
                    raise ValueError("VaultMesh upload bundle exceeds 4 MiB.")
                try:
                    text = payload.decode("utf-8")
                except UnicodeDecodeError:
                    raise ValueError("VaultMesh payload must be UTF-8 text.") from None
                digest = hashlib.sha256(payload).hexdigest()
                declared = item.get("content_hash")
                if declared is not None and declared != digest:
                    raise ValueError("VaultMesh upload SHA-256 mismatch.")
                if phone_entry["content_hash"] != digest:
                    raise ValueError("VaultMesh upload does not match its manifest.")
                uploads[path] = text

            envelope = None
            envelope_peer = None
            envelope_key_id = None
            envelope_crypto_verified = False
            if data.get("encrypted_envelope") is not None:
                raw_envelope = data.get("encrypted_envelope")
                if not isinstance(raw_envelope, dict):
                    raise ValueError("Invalid VaultMesh encrypted envelope.")
                nonce = _vm_strict_b64(raw_envelope.get("nonce_b64"))
                ciphertext = _vm_strict_b64(raw_envelope.get("ciphertext_b64"))
                mac = _vm_strict_b64(raw_envelope.get("mac_b64"))
                aad = raw_envelope.get("aad")
                if (
                    len(nonce) != 12
                    or len(mac) != 16
                    or not ciphertext
                    or len(ciphertext) > VAULT_MESH_MAX_BUNDLE_BYTES + 32
                ):
                    raise ValueError("Invalid VaultMesh encrypted envelope.")
                if not isinstance(aad, str) or len(aad) > 512:
                    raise ValueError("Invalid VaultMesh envelope AAD.")
                client_merkle_root = _vm_manifest(phone_entries)["merkle_root"]
                raw_key_id = raw_envelope.get("key_id", raw_envelope.get("keyId"))
                parts = aad.split("|")
                if raw_key_id is None:
                    # Legacy v1 envelope: no key id may ride along.
                    if (
                        len(parts) != 4
                        or parts[0] != "v1"
                        or parts[1] != project_id
                        or parts[3] != client_merkle_root
                    ):
                        raise ValueError("Invalid VaultMesh envelope AAD.")
                    envelope_peer = _vm_validate_peer_id(parts[2])
                else:
                    if not session.encrypted:
                        raise ValueError(
                            "VaultMesh v2 encrypted envelope requires an encrypted session."
                        )
                    envelope_key_id = _vm_validate_key_id(raw_key_id)
                    if (
                        len(parts) != 5
                        or parts[0] != VAULT_MESH_E2EE_AAD_V2_PREFIX
                        or parts[1] != project_id
                        or parts[3] != client_merkle_root
                        or parts[4] != envelope_key_id
                    ):
                        raise ValueError("Invalid VaultMesh envelope AAD.")
                    if (
                        AESGCM is None
                        or session.vault_mesh_envelope_secret is None
                        or envelope_key_id != session.vault_mesh_envelope_key_id
                    ):
                        raise ValueError("VaultMesh envelope session is unavailable.")
                    envelope_peer = _vm_validate_peer_id(parts[2])
                    prk = hmac.new(
                        b"ai-work-vaultmesh-hkdf-salt-v1",
                        session.vault_mesh_envelope_secret.encode("utf-8"),
                        hashlib.sha256,
                    ).digest()
                    info = f"ai-work-vaultmesh-e2ee-v2|{project_id}|{envelope_key_id}".encode("utf-8")
                    derived_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
                    try:
                        cleartext = AESGCM(derived_key).decrypt(
                            nonce, ciphertext + mac, aad.encode("utf-8")
                        )
                    except Exception:
                        raise ValueError("Invalid VaultMesh encrypted envelope MAC.") from None
                    try:
                        bundle = json.loads(cleartext.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise ValueError("Invalid VaultMesh encrypted delta.") from None
                    if (
                        not isinstance(bundle, dict)
                        or bundle.get("format") != "vaultmesh-delta-v1"
                        or _vm_validate_manifest(bundle.get("manifest")) != phone_entries
                        or bundle.get("files") != uploads
                    ):
                        raise ValueError("VaultMesh encrypted delta does not match the upload.")
                    envelope_crypto_verified = True
                envelope = {
                    "nonce_b64": raw_envelope.get("nonce_b64"),
                    "ciphertext_b64": raw_envelope.get("ciphertext_b64"),
                    "mac_b64": raw_envelope.get("mac_b64"),
                    "aad": aad,
                }
                if envelope_key_id is not None:
                    envelope["key_id"] = envelope_key_id

            lock = self._get_vault_mesh_lock(project_id)
            async with lock:
                store = self.vault_mesh_store
                project_dir = store.project_dir(project_id, create=True)
                previous, envelopes = await _finish_thread_call(store.load, project_id)
                scanned = await asyncio.to_thread(store.scan, project_dir)
                pc_entries = _vm_refresh_pc_entries(previous, scanned, peer_id=store.pc_peer_id)
                merged, conflicts = _vm_merge_entries(pc_entries, phone_entries)

                # Materialize conflict artifacts before overwriting either side. This
                # mirrors the deterministic Dart rule and prevents silent loss on PC.
                artifact_writes: dict[str, str] = {}
                for conflict in conflicts:
                    loser = conflict["loser"]
                    if loser.get("deleted"):
                        continue
                    losing_text = None
                    scanned_value = scanned.get(conflict["path"])
                    if scanned_value is not None and scanned_value[1] == loser["content_hash"]:
                        losing_text = scanned_value[0]
                    elif conflict["path"] in uploads:
                        candidate = uploads[conflict["path"]]
                        if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == loser["content_hash"]:
                            losing_text = candidate
                    if losing_text is None:
                        continue
                    artifact_bytes = losing_text.encode("utf-8")
                    if len(artifact_bytes) > VAULT_MESH_MAX_FILE_BYTES:
                        continue
                    artifact_hash = hashlib.sha256(artifact_bytes).hexdigest()
                    artifact_path, skipped_limit = _vm_select_conflict_artifact_path(
                        conflict["path"],
                        loser["last_writer_peer_id"],
                        artifact_hash,
                        merged,
                    )
                    if artifact_path is None:
                        if skipped_limit:
                            conflict["artifact_skipped_limit"] = True
                        continue
                    vector = _vm_merge_vectors(
                        conflict["winner"]["version_vector"], conflict["loser"]["version_vector"]
                    )
                    merged[artifact_path] = {
                        "path": artifact_path,
                        "content_hash": artifact_hash,
                        "deleted": False,
                        "version_vector": vector,
                        "updated_at_ms": max(
                            conflict["winner"]["updated_at_ms"], conflict["loser"]["updated_at_ms"]
                        ),
                        "last_writer_peer_id": conflict["winner"]["last_writer_peer_id"],
                    }
                    artifact_writes[artifact_path] = losing_text
                    conflict["artifact_path"] = artifact_path

                if len(merged) > VAULT_MESH_MAX_FILES:
                    raise ValueError("VaultMesh merged state exceeds 500 files.")

                writes: dict[str, str] = {}
                deletes: set[str] = set()
                missing_payload: list[str] = []
                for path, remote_entry in phone_entries.items():
                    local_entry = pc_entries.get(path)
                    if not _vm_remote_should_win(local_entry, remote_entry):
                        continue
                    merged_entry = merged.get(path)
                    if merged_entry is None or not _vm_same_state(merged_entry, remote_entry):
                        continue
                    if remote_entry["deleted"]:
                        deletes.add(path)
                        continue
                    scanned_value = scanned.get(path)
                    if scanned_value is not None and scanned_value[1] == remote_entry["content_hash"]:
                        continue
                    payload = uploads.get(path)
                    if payload is None:
                        missing_payload.append(path)
                    else:
                        writes[path] = payload
                if missing_payload:
                    raise ValueError("VaultMesh file payload is missing.")

                final_contents = {path: value[0] for path, value in scanned.items()}
                for path in deletes:
                    final_contents.pop(path, None)
                final_contents.update(writes)
                final_contents.update(artifact_writes)

                response_files: list[dict[str, Any]] = []
                response_bytes = 0
                for path, merged_entry in sorted(merged.items(), key=lambda item: _vm_utf8_key(item[0])):
                    if merged_entry["deleted"]:
                        continue
                    phone_entry = phone_entries.get(path)
                    if phone_entry is not None and _vm_same_state(phone_entry, merged_entry):
                        continue
                    if not _vm_remote_should_win(phone_entry, merged_entry):
                        continue
                    text = final_contents.get(path)
                    if text is None:
                        raise ValueError("VaultMesh PC payload is unavailable.")
                    payload = text.encode("utf-8")
                    response_bytes += len(payload)
                    if response_bytes > VAULT_MESH_MAX_BUNDLE_BYTES:
                        raise ValueError("VaultMesh response bundle exceeds 4 MiB.")
                    response_files.append({
                        "path": path,
                        "deleted": False,
                        "content_b64": base64.b64encode(payload).decode("ascii"),
                        "content_hash": merged_entry["content_hash"],
                    })

                if envelope is not None and envelope_peer is not None:
                    envelopes[envelope_peer] = envelope
                    while len(envelopes) > 8:
                        envelopes.pop(next(iter(envelopes)))
                deleted_count = await _finish_thread_call(
                    store.commit, project_id, project_dir, scanned,
                    {**writes, **artifact_writes}, deletes, merged, envelopes,
                )
                manifest = _vm_manifest(merged)
                other_envelopes = [
                    value for peer, value in envelopes.items() if peer != envelope_peer
                ]
                reply.update(
                    ok=True,
                    merkle_root=manifest["merkle_root"],
                    manifest=manifest,
                    files=response_files,
                    conflicts=conflicts,
                    encrypted_envelopes=other_envelopes,
                    uploaded_files=len(writes),
                    deleted_files=deleted_count,
                )
                if envelope_crypto_verified:
                    reply["envelope_authenticated"] = True
                    reply["envelope_key_id"] = envelope_key_id
                # Retain the legacy provision field for wire compatibility.
                if session.encrypted and AESGCM is not None:
                    if session.vault_mesh_envelope_secret is None:
                        session.vault_mesh_envelope_secret = secrets.token_hex(
                            VAULT_MESH_E2EE_SECRET_BYTES
                        )
                        session.vault_mesh_envelope_key_id = VAULT_MESH_E2EE_KEY_ID
                    reply["e2ee_provision"] = {
                        "secret": session.vault_mesh_envelope_secret,
                        "key_id": session.vault_mesh_envelope_key_id
                        or VAULT_MESH_E2EE_KEY_ID,
                    }
        except ValueError as exc:
            reply.update(ok=False, error=str(exc)[:220])
        except (OSError, RuntimeError):
            reply.update(ok=False, error="Unable to complete VaultMesh synchronization.")
        await self._send_json_locked(session, reply)

    async def _handle_file_put(self, session: _ClientSession, data: dict[str, Any]) -> None:
        raw_name = data.get("name", "")
        transfer_id = data.get("transfer_id")
        reply = {"type": "file_put_result", "request_id": data.get("request_id")}
        try:
            if not isinstance(transfer_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", transfer_id):
                raise ValueError("Invalid transfer_id.")
            name = self.odp_store.sanitize_filename(raw_name)
            total = data.get("total_chunks")
            index = data.get("chunk_index")
            if type(total) is not int or not 1 <= total <= ODP_MAX_CHUNKS:
                raise ValueError("Invalid total_chunks.")
            if type(index) is not int or not 0 <= index < total:
                raise ValueError("Invalid chunk_index.")
            sha256 = data.get("sha256")
            if not isinstance(sha256, str) or not ODP_SHA256_PATTERN.fullmatch(sha256):
                raise ValueError("Invalid SHA-256 digest.")
            sha256 = sha256.lower()
            encoded = data.get("data_b64")
            if not isinstance(encoded, str):
                raise ValueError("data_b64 must be a base64 string.")
            if len(encoded) > 4 * ((ODP_CHUNK_BYTES + 2) // 3):
                raise ValueError("Chunk exceeds the 512 KiB limit.")
            try:
                chunk = base64.b64decode(encoded, validate=True)
            except ValueError:
                raise ValueError("Invalid base64 data.") from None
            if len(chunk) > ODP_CHUNK_BYTES:
                raise ValueError("Chunk exceeds the 512 KiB limit.")

            transfer = session.odp_transfers.get(transfer_id)
            if transfer is None:
                if len(session.odp_transfers) >= ODP_MAX_PENDING_TRANSFERS_PER_SESSION:
                    raise ValueError("Too many active uploads.")
                transfer = _OdpUpload(name, total, sha256)
            elif (name, total, sha256) != (transfer.name, transfer.total_chunks, transfer.sha256):
                raise ValueError("Upload metadata changed during transfer.")
            if index != len(transfer.chunks):
                raise ValueError("Upload chunks must arrive in order.")
            size = transfer.size_bytes + len(chunk)
            if size > ODP_MAX_FILE_BYTES:
                raise ValueError("File exceeds the 25 MiB limit.")
            transfer.chunks.append(chunk)
            transfer.size_bytes = size

            complete = index == total - 1
            if complete:
                session.odp_transfers.pop(transfer_id, None)
                verified_sha = await asyncio.to_thread(
                    self.odp_store.commit_bytes, name, b"".join(transfer.chunks), sha256
                )
                reply.update(
                    size_bytes=size, sha256=verified_sha, saved_path=f"{ODP_DROP_DIR_NAME}/{name}"
                )
            else:
                transfer.last_activity = time.monotonic()
                session.odp_transfers[transfer_id] = transfer
            reply.update(ok=True, complete=complete, chunk_index=index, name=name)
        except (ValueError, OSError) as exc:
            if isinstance(transfer_id, str):
                session.odp_transfers.pop(transfer_id, None)
            error = str(exc) if isinstance(exc, ValueError) else "Unable to save the file."
            reply.update(ok=False, complete=False, name=str(raw_name), error=error)
        await self._send_json_locked(session, reply)

    async def _handle_file_list(self, session: _ClientSession, data: dict[str, Any]) -> None:
        reply = {
            "type": "file_list_result",
            "request_id": data.get("request_id"),
            "drop_dir": ODP_DROP_DIR_NAME,
            "max_bytes": ODP_MAX_FILE_BYTES,
        }
        try:
            files = await asyncio.to_thread(self.odp_store.list_files)
        except (ValueError, OSError):
            reply.update(ok=False, error="Unable to list files.", files=[])
        else:
            reply.update(ok=True, files=files)
        await self._send_json_locked(session, reply)

    async def _handle_file_get(self, session: _ClientSession, data: dict[str, Any]) -> None:
        raw_name = data.get("name", "")
        reply = {"type": "file_get_result", "request_id": data.get("request_id")}
        try:
            name = self.odp_store.sanitize_filename(raw_name)
            index = data.get("chunk_index")
            if type(index) is not int or index < 0:
                raise ValueError("Invalid chunk_index.")
            chunk, total_chunks, size, sha256 = await asyncio.to_thread(
                self.odp_store.read_chunk, name, index
            )
            reply.update(
                ok=True, name=name, chunk_index=index, total_chunks=total_chunks,
                size_bytes=size, sha256=sha256, data_b64=base64.b64encode(chunk).decode("ascii"),
            )
        except (ValueError, OSError) as exc:
            if isinstance(exc, ValueError):
                error = str(exc)
            elif isinstance(exc, FileNotFoundError):
                error = "File not found in the drop directory."
            else:
                error = "Unable to read the file."
            reply.update(ok=False, name=str(raw_name), error=error)
        await self._send_json_locked(session, reply)

    async def _handle_command(
        self,
        session: _ClientSession,
        data: dict[str, Any],
        *,
        drag_stop: threading.Event | None = None,
    ) -> None:
        cmd = data.get("type")
        if not isinstance(cmd, str):
            return

        correlated_request_id: str | None = None
        if cmd in _CORRELATED_COMMANDS and "request_id" in data:
            raw_request_id = data["request_id"]
            if not _valid_correlated_request_id(raw_request_id):
                return
            correlated_request_id = raw_request_id
        correlation = (
            {"request_id": correlated_request_id} if correlated_request_id is not None else {}
        )

        if session.odp_transfers:
            self._reap_session_uploads(session, time.monotonic() - ODP_UPLOAD_IDLE_SECONDS)

        confirmed = data.get("confirmed") is True

        if cmd == "odp_capabilities":
            actions = [
                "screenshot",
                "input",
                "windows",
                "clipboard",
                "file_put",
                "file_get",
                "file_list",
                "file_confirm",
                "vault_mesh_sync",
            ]
            if self.project_worktrees.has_projects:
                actions.append("project_worktree")
            reply = {
                "type": "odp_capabilities_result",
                "protocol": ODP_PROTOCOL_VERSION,
                "host_name": self.host_name,
                "os": {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux"),
                "transport": session.transport,
                "encrypted": session.encrypted,
                "drop_dir": ODP_DROP_DIR_NAME,
                "max_file_bytes": ODP_MAX_FILE_BYTES,
                "chunk_bytes": ODP_CHUNK_BYTES,
                "actions": actions,
            }
            if "request_id" in data:
                reply["request_id"] = data["request_id"]
            await self._send_json_locked(session, reply)

        elif cmd in (
            "project_list",
            "project_session_start",
            "project_exec",
            "project_exec_cancel",
            "project_diff",
            "project_apply",
            "project_discard",
            "project_file",
        ):
            await self._handle_project_worktree_command(session, cmd, data, confirmed)

        elif cmd == "vault_mesh_sync":
            if await self._foreground_blocked(session):
                return await self._send_input_block(
                    session, "policy_blocked", command=cmd, request_id=data.get("request_id")
                )
            await self._handle_vault_mesh_sync(session, data)

        elif cmd in ("file_put", "file_get", "file_list", "file_confirm"):
            request_id = data.get("request_id")
            if cmd == "file_confirm" and (
                not isinstance(request_id, str)
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", request_id)
            ):
                return
            if await self._foreground_blocked(session):
                if cmd == "file_put":
                    tid = data.get("transfer_id")
                    if isinstance(tid, str):
                        session.odp_transfers.pop(tid, None)
                return await self._send_input_block(
                    session, "policy_blocked", command=cmd, request_id=request_id
                )
            if cmd == "file_put":
                await self._handle_file_put(session, data)
            elif cmd == "file_get":
                await self._handle_file_get(session, data)
            elif cmd == "file_list":
                await self._handle_file_list(session, data)
            else:
                ok = await asyncio.to_thread(
                    self.odp_store.confirm_digest, data.get("name", ""), data.get("sha256")
                )
                await self._send_json_locked(
                    session, {"type": "file_confirm_result", "request_id": request_id, "ok": ok}
                )

        elif cmd == "set_policy":
            try:
                policy = ServerSecurityPolicy.from_payload(data)
            except ValueError as exc:
                await self._send_json_locked(
                    session, {"type": "policy_ack", "ok": False, "message": str(exc)}
                )
                return
            session.security_policy = ServerSecurityPolicy.merge_monotonic(
                session.security_policy, policy
            )
            await self._send_json_locked(session, {"type": "policy_ack", "ok": True})

        elif cmd == "move" or (
            cmd == "mouse_move" and ("dx" in data or "dy" in data)
        ):
            dx = _safe_float(data.get("dx"), 0.0)
            dy = _safe_float(data.get("dy"), 0.0)
            if await self._run_pointer_input(session, self.input_controller.move_delta, dx, dy):
                self._note_pointer_seq(session, data)
                await self._send_cursor_update(session, force=False)

        elif cmd in ("move_abs", "mouse_move"):
            x = _safe_float(data.get("x"), 0.0)
            y = _safe_float(data.get("y"), 0.0)
            if await self._run_pointer_input(session, self.input_controller.move_abs, x, y):
                self._note_pointer_seq(session, data)
                await self._send_cursor_update(session, force=True)

        elif cmd == "click":
            button = _sanitize_button(data.get("button"))
            double = bool(data.get("double", False))
            await self._run_pointer_input(
                session, self.input_controller.click, button=button, double=double
            )

        elif cmd == "mouse_down":
            button = _sanitize_button(data.get("button"))
            if await self._run_pointer_input(session, self.input_controller.mouse_down, button):
                session.pressed_buttons.add(button)

        elif cmd == "mouse_up":
            button = _sanitize_button(data.get("button"))
            if await self._run_pointer_input(session, self.input_controller.mouse_up, button):
                session.pressed_buttons.discard(button)

        elif cmd == "drag":
            x1 = _safe_float(data.get("x1"), 0.0)
            y1 = _safe_float(data.get("y1"), 0.0)
            x2 = _safe_float(data.get("x2"), 0.0)
            y2 = _safe_float(data.get("y2"), 0.0)
            button = _sanitize_button(data.get("button"))
            steps = _clamp_int(data.get("steps"), 1, 120, 18)
            duration_ms = _clamp_int(data.get("duration_ms"), 0, 10000, 260)
            moved = await self._run_pointer_input(
                session,
                self.input_controller.drag,
                x1,
                y1,
                x2,
                y2,
                button=button,
                steps=steps,
                duration_ms=duration_ms,
                drag_button=button,
                drag_stop=drag_stop,
            )
            if moved:
                self._note_pointer_seq(session, data)
                await self._send_cursor_update(session, force=True)

        elif cmd == "abort_input":
            released = await self._release_session_inputs(session, all_buttons=True)
            reply = {"type": "abort_ok", **correlation}
            if not released:
                reply["ok"] = False
            await self._send_json_locked(session, reply)

        elif cmd == "scroll":
            dy = _safe_float(data.get("dy"), 0.0)
            dx = _safe_float(data.get("dx"), 0.0)
            await self._run_pointer_input(session, self.input_controller.scroll, dy=dy, dx=dx)

        elif cmd in ("type_text", "text"):
            text = data.get("text")
            if isinstance(text, str) and text:
                text = text[:4096]
                combined_text = (session.recent_typed + text)[-256:]
                code, _ = await self._run_input(
                    self._guarded_input, session.security_policy,
                    self.input_controller.type_text, text,
                    text=combined_text, confirmed=confirmed,
                )
                if code:
                    await self._send_input_block(session, code)
                else:
                    session.recent_typed = "" if "\n" in text or "\r" in text else combined_text[-128:]
                    session.had_input = True

        elif cmd == "key":
            key = data.get("key")
            if isinstance(key, str) and key:
                ctrl = bool(data.get("ctrl", False))
                alt = bool(data.get("alt", False))
                shift = bool(data.get("shift", False))
                win = bool(data.get("win", False))
                key_lower = key.strip().lower()
                is_paste_key = (
                    (ctrl and key_lower == "v" and not alt and not win)
                    or (
                        shift and key_lower in ("insert", "ins")
                        and not ctrl and not alt and not win
                    )
                )
                typed_char = ""
                if not ctrl and not alt and not win:
                    if len(key) == 1:
                        typed_char = key
                    elif key_lower == "space":
                        typed_char = " "
                combined_key_text = (
                    (session.recent_typed + typed_char)[-256:] if typed_char else ""
                )
                code, _ = await self._run_input(
                    self._guarded_input, session.security_policy,
                    self.input_controller.press_key, key, ctrl, alt, shift, win,
                    text=combined_key_text, paste=is_paste_key, confirmed=confirmed,
                )
                if code:
                    return await self._send_input_block(session, code)
                if typed_char:
                    session.recent_typed = combined_key_text[-128:]
                elif key_lower in ("enter", "return", "escape", "esc", "tab"):
                    session.recent_typed = ""
                session.had_input = True

        elif cmd == "hotkey":
            keys = data.get("keys")
            if isinstance(keys, list):
                clean = [str(k) for k in keys if isinstance(k, str) and k.strip()]
                if clean:
                    aliases = {
                        "control": "ctrl",
                        "lctrl": "ctrl",
                        "rctrl": "ctrl",
                        "lshift": "shift",
                        "rshift": "shift",
                        "ins": "insert",
                    }
                    normalized = {k.strip().lower() for k in clean}
                    normalized = {aliases.get(k, k) for k in normalized}
                    is_paste_hotkey = normalized in (
                        {"ctrl", "v"}, {"ctrl", "shift", "v"}, {"shift", "insert"},
                    )
                    code, _ = await self._run_input(
                        self._guarded_input, session.security_policy,
                        self.input_controller.hotkey, clean,
                        paste=is_paste_hotkey, confirmed=confirmed,
                    )
                    if code:
                        await self._send_input_block(session, code)
                    else:
                        session.recent_typed = ""
                        session.had_input = True

        elif cmd == "list_windows":
            limit = _clamp_int(data.get("limit"), 1, 200, 25)
            try:
                before, windows, after = await asyncio.to_thread(
                    lambda: (
                        self._foreground_window_identity(),
                        self.window_manager.list_windows(limit=limit),
                        self._foreground_window_identity(),
                    )
                )
            except Exception:
                return await self._send_json_locked(session, {
                    "type": "windows_result", "ok": False,
                    "active_window": "", "windows": [], **correlation,
                })
            policy = session.security_policy
            title, process, _ = after
            blocked = self._blocks_foreground(policy, title, process)
            active_title = title if before == after and not blocked else ""
            if policy is not None and policy.blocked_apps:
                blocked_handles = {
                    hwnd for name, program, hwnd in (before, after)
                    if hwnd and self._blocks_foreground(policy, name, program)
                }
                windows = [
                    w for w in windows
                    if w.get("hwnd") not in blocked_handles and not policy.blocks_app(
                        str(w.get("title", "")), str(w.get("process", ""))
                    )
                ]
            if not active_title:
                windows = [{**w, "active": False} if w.get("active") else w for w in windows]
            await self._send_json_locked(
                session,
                {
                    "type": "windows_result",
                    "active_window": active_title,
                    "windows": windows,
                    **correlation,
                },
            )

        elif cmd == "focus_window":
            raw_title = data.get("title")
            query = raw_title if isinstance(raw_title, str) else ""
            policy = session.security_policy
            options = {}
            if policy is not None and policy.blocked_apps:
                options["allows_target"] = (
                    lambda title, process: not policy.blocks_app(title, process)
                )
            try:
                code, res = await self._run_input(
                    self._guarded_input, policy, self.window_manager.focus_window, query, **options
                )
            except Exception:
                code, res = None, {}
            if code or res.get("blocked"):
                return await self._send_input_block(
                    session, "policy_blocked", command=cmd, request_id=correlated_request_id
                )
            reply = {
                "type": "focus_result",
                "ok": bool(res.get("ok", False)),
                "title": str(res.get("title", "")),
            }
            if correlated_request_id is not None:
                reply["request_id"] = correlated_request_id
                if not reply["ok"] and res.get("not_executed") is True:
                    reply["not_executed"] = True
            await self._send_json_locked(session, reply)

        elif cmd == "clipboard_get":
            max_chars = _clamp_int(
                data.get("max_chars"), 1, MAX_CLIPBOARD_CHARS, DEFAULT_CLIPBOARD_CHARS
            )
            try:
                code, result = await self._run_input(
                    self._guarded_input, session.security_policy, self._read_clipboard, max_chars
                )
                if not code:
                    text, blocked = result
            except Exception:
                self._audit_clipboard("clipboard_get", "failed")
                reply = {"type": "clipboard_result", "text": ""}
                if correlated_request_id is not None:
                    reply["ok"] = False
            else:
                if code:
                    self._audit_clipboard("clipboard_get", code)
                    return await self._send_input_block(
                        session, code, command=cmd, request_id=correlated_request_id
                    )
                self._audit_clipboard("clipboard_get", "blocked_secret" if blocked else "ok")
                if blocked:
                    reply = {
                        "type": "clipboard_content", "text": "",
                        "truncated": False, "blocked_secret": True,
                    }
                else:
                    reply = {"type": "clipboard_result", "text": text[:max_chars]}
            reply.update(correlation)
            await self._send_json_locked(session, reply)

        elif cmd == "clipboard_set":
            raw_text = data.get("text")
            text = raw_text[:MAX_CLIPBOARD_CHARS] if isinstance(raw_text, str) else ""
            paste = bool(data.get("paste", False))
            try:
                code, ok = await self._run_input(
                    self._guarded_input, session.security_policy,
                    self._set_clipboard_and_optional_paste, text, paste,
                    text=text, paste=paste, confirmed=confirmed,
                )
            except Exception:
                code, ok = None, False
            if paste:
                self._audit_clipboard("clipboard_set(paste=True)", code or ("ok" if ok else "failed"))
            if code:
                return await self._send_input_block(
                    session, code,
                    command=cmd if correlated_request_id is not None else None,
                    request_id=correlated_request_id,
                )
            if ok and paste:
                session.had_input = True
            reply = {"type": "clipboard_set_ok", "ok": bool(ok), **correlation}
            await self._send_json_locked(session, reply)

        elif cmd == "set_stream":
            if data.get("fps") is not None:
                session.fps = _clamp_int(data["fps"], 1, 60, session.fps)
            if data.get("quality") is not None:
                session.quality = _clamp_int(data["quality"], 15, 95, session.quality)
            if data.get("max_width") is not None:
                session.max_width = _clamp_int(
                    data["max_width"], 320, 3840, session.max_width
                )

        elif cmd == "keep_awake":
            enabled = bool(data.get("enabled", False))
            session.keep_awake_requested = enabled
            effective = (
                self._local_keep_awake
                or enabled
                or any(c.keep_awake_requested for c in self._clients)
            )
            # Executed directly on the main asyncio event loop thread
            self._apply_keep_awake(effective)
            await self._send_json_locked(
                session,
                {
                    "type": "keep_awake_ok",
                    "enabled": self.keep_awake_controller.enabled,
                },
            )

        elif cmd == "screenshot":
            failed = {"type": "screenshot_result", "ok": False, **correlation}
            try:
                before = await asyncio.to_thread(self._foreground_window_identity)
            except Exception:
                return await self._send_json_locked(session, failed)
            if self._blocks_foreground(session.security_policy, before[0], before[1]):
                return await self._send_input_block(
                    session, "policy_blocked", command=cmd, request_id=correlated_request_id
                )
            req_grid = bool(data.get("grid", False))
            req_max_width = (
                _clamp_int(data["max_width"], 320, 3840, session.max_width)
                if data.get("max_width") is not None
                else session.max_width
            )
            req_quality = (
                _clamp_int(data["quality"], 15, 95, max(session.quality, 80))
                if data.get("quality") is not None
                else max(session.quality, 80)
            )
            raw_frame_sig = data.get("last_frame_sig")
            req_last_frame_sig = (
                raw_frame_sig.strip().lower()
                if isinstance(raw_frame_sig, str)
                and _FRAME_SIG_RE.fullmatch(raw_frame_sig.strip())
                else None
            )
            req_allow_roi = data.get("allow_roi") is True
            req_include_ui_tree = data.get("include_ui_tree") is True
            try:
                cursor_pos = self.input_controller.get_cursor_pos()
                cx_norm, cy_norm = self.input_controller.get_cursor_normalized()
                frame = await self.screen_capturer.capture_jpeg_async(
                    max_width=req_max_width,
                    quality=req_quality,
                    cursor_pos=cursor_pos,
                    high_quality=True,
                    grid=req_grid,
                    skip_signature=req_last_frame_sig,
                    allow_roi=req_allow_roi,
                    roi_reference_sig=req_last_frame_sig,
                )
                after = await asyncio.to_thread(self._foreground_window_identity)
                ui_tree: list[dict[str, Any]] | None = []
                if req_include_ui_tree and after == before:
                    ui_tree = await self._capture_ui_tree(
                        session,
                        source_width=int(getattr(frame, "source_width", frame.width)),
                        source_height=int(getattr(frame, "source_height", frame.height)),
                        foreground=before,
                    )
                    after = await asyncio.to_thread(self._foreground_window_identity)
            except Exception:
                return await self._send_json_locked(session, failed)
            if self._blocks_foreground(session.security_policy, after[0], after[1]):
                return await self._send_input_block(
                    session, "policy_blocked", command=cmd, request_id=correlated_request_id
                )
            if after != before or ui_tree is None:
                return await self._send_json_locked(session, failed)
            response = {
                "type": "screenshot_result",
                "width": frame.width,
                "height": frame.height,
                "active_window": before[0],
                "cursor_x": round(cx_norm, 4),
                "cursor_y": round(cy_norm, 4),
                "jpeg_b64": base64.b64encode(frame.jpeg_bytes).decode("ascii"),
                "frame_sig": getattr(frame, "frame_sig", ""),
                "unchanged": getattr(frame, "skipped", False) is True,
                "is_roi": getattr(frame, "is_roi", False) is True,
                "full_bytes_estimate": int(getattr(frame, "full_bytes_estimate", 0) or 0),
                **correlation,
            }
            roi_bounds = getattr(frame, "roi_bounds", None)
            if response["is_roi"] and roi_bounds is not None:
                x0, y0, x1, y1 = roi_bounds
                response["roi"] = {
                    "x0": int(x0),
                    "y0": int(y0),
                    "x1": int(x1),
                    "y1": int(y1),
                }
            if req_include_ui_tree:
                response["ui_tree"] = ui_tree
            await self._send_json_locked(session, response)

        elif cmd == "frame_ack":
            self._update_client_rtt(session, data)
            try:
                ack_count = int(data.get("count", 1))
            except (TypeError, ValueError):
                ack_count = 1
            ack_count = max(1, min(16, ack_count))
            session.in_flight_frames = max(0, session.in_flight_frames - ack_count)

        elif cmd == "get_system_health":
            try:
                health = await asyncio.to_thread(self.health_collector.collect)
                payload = {"type": "system_health", **health, **correlation}
            except Exception:
                logger.warning("System health collection failed", exc_info=True)
                payload = {
                    "type": "system_health_error",
                    "message": "System health is unavailable.",
                    **correlation,
                }
            await self._send_json_locked(session, payload)

        elif cmd == "power_action":
            raw_action = data.get("action")
            action = str(raw_action)[:64]
            refusal = {
                "type": "power_action_result",
                "ok": False,
                "action": action,
                **correlation,
            }
            if correlated_request_id is not None:
                refusal["not_executed"] = True
            if confirmed is not True:
                await self._send_json_locked(
                    session, {**refusal, "message": "Confirmation required."},
                )
                return
            if raw_action not in ("lock", "sleep", "shutdown", "restart"):
                await self._send_json_locked(
                    session, {**refusal, "message": "Unsupported power action."},
                )
                return
            try:
                blocked = await self._foreground_blocked(session)
            except Exception:
                blocked = True
            if blocked:
                await self._send_json_locked(
                    session, {**refusal, "code": "policy_blocked", "message": "policy_blocked"},
                )
                return
            try:
                runner_result = await asyncio.to_thread(self.power_runner, action)
                ok_raw, message_raw = runner_result
                ok = bool(ok_raw)
                message = str(message_raw)[:500] if message_raw is not None else ""
            except Exception:
                logger.warning("Power action %s failed", action, exc_info=True)
                ok = False
                message = "Power action failed."
            await self._send_json_locked(
                session,
                {
                    "type": "power_action_result",
                    "ok": ok,
                    "action": action,
                    "message": message,
                    **correlation,
                },
            )

        elif cmd == "ping":
            self._update_client_rtt(session, data)
            await self._send_json_locked(
                session,
                {"type": "pong", "ts": data.get("ts", 0)},
            )

    async def _handle_project_worktree_command(
        self,
        session: _ClientSession,
        cmd: str,
        data: dict[str, Any],
        confirmed: bool,
    ) -> None:
        correlation: dict[str, Any] = {}
        raw_rid = data.get("request_id")
        if isinstance(raw_rid, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw_rid):
            correlation["request_id"] = raw_rid
        reply_type = f"{cmd}_result"

        if not session.encrypted and not self._allow_plaintext_worktree:
            await self._send_json_locked(
                session,
                {
                    "type": reply_type,
                    "ok": False,
                    "code": "encryption_required",
                    "error": "Для работы с проектами на ПК нужно шифрованное соединение (WSS / Bluetooth).",
                    **correlation,
                },
            )
            return

        if await self._foreground_blocked(session):
            await self._send_json_locked(
                session,
                {
                    "type": reply_type,
                    "ok": False,
                    "code": "policy_blocked",
                    "error": "policy_blocked",
                    **correlation,
                },
            )
            return

        # Мост с правами администратора не запускает команды агента и не пишет
        # в проекты: иначе любая команда копии выполнялась бы от админа.
        if cmd in _WT_ELEVATED_REFUSED_COMMANDS and self.desktop_detector.is_bridge_elevated():
            await self._send_json_locked(
                session,
                {
                    "type": reply_type,
                    "ok": False,
                    "code": "elevated_refused",
                    "error": "Мост запущен от администратора — агент в проектах отключён. "
                    "Перезапустите мост обычным Start_PC_Bridge.bat.",
                    **correlation,
                },
            )
            return

        owner_id = session.owner_id
        active_owners = self._is_owner_active
        try:
            if cmd == "project_list":
                projects = await asyncio.to_thread(
                    self.project_worktrees.list_projects,
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
                payload: dict[str, Any] = {"ok": True, "projects": projects}
            elif cmd == "project_session_start":
                project_id = str(data.get("project_id", "")).strip()
                started = await asyncio.to_thread(
                    self.project_worktrees.start_session, project_id, owner_id=owner_id
                )
                payload = {"ok": True, **started}
            elif cmd == "project_exec":
                session_id = str(data.get("session_id", "")).strip()
                command = str(data.get("command", ""))
                cwd_rel = str(data.get("cwd_rel", ""))
                timeout_raw = data.get("timeout_s", WORKTREE_DEFAULT_TIMEOUT_S)
                timeout_s = (
                    int(timeout_raw)
                    if isinstance(timeout_raw, (int, float))
                    else WORKTREE_DEFAULT_TIMEOUT_S
                )
                payload = await self.project_worktrees.exec_command(
                    session_id,
                    command,
                    cwd_rel=cwd_rel,
                    timeout_s=timeout_s,
                    confirmed=confirmed,
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
            elif cmd == "project_exec_cancel":
                session_id = str(data.get("session_id", "")).strip()
                cancelled = await self.project_worktrees.cancel_exec(
                    session_id, owner_id=owner_id, active_owners=active_owners
                )
                payload = {"ok": True, "cancelled": cancelled}
            elif cmd == "project_diff":
                session_id = str(data.get("session_id", "")).strip()
                diff = await asyncio.to_thread(
                    self.project_worktrees.compute_diff,
                    session_id,
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
                payload = {"ok": True, **diff}
            elif cmd == "project_apply":
                session_id = str(data.get("session_id", "")).strip()
                payload = await asyncio.to_thread(
                    self.project_worktrees.apply_session,
                    session_id,
                    confirmed=confirmed,
                    expected_revision=str(data.get("expected_revision", ""))[:128],
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
            elif cmd == "project_file":
                session_id = str(data.get("session_id", "")).strip()
                op = str(data.get("op", "")).strip()
                rel_path = str(data.get("path", ""))
                file_data = {
                    key: data[key]
                    for key in ("start", "end", "body", "old", "new")
                    if key in data
                }
                payload = await asyncio.to_thread(
                    self.project_worktrees.file_op,
                    session_id,
                    op,
                    rel_path,
                    file_data,
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
            elif cmd == "project_discard":
                session_id = str(data.get("session_id", "")).strip()
                payload = await asyncio.to_thread(
                    self.project_worktrees.discard_session,
                    session_id,
                    owner_id=owner_id,
                    active_owners=active_owners,
                )
            else:
                payload = {"ok": False, "error": "Unsupported command."}
        except ValueError as exc:
            payload = {"ok": False, "code": "invalid_request", "error": str(exc)[:300]}
        except Exception:
            logger.warning("Project worktree command %s failed", cmd, exc_info=True)
            payload = {"ok": False, "code": "internal_error", "error": "Ошибка операции с проектом на ПК."}

        await self._send_json_locked(
            session,
            {"type": reply_type, **payload, **correlation},
        )


# ---------------------------------------------------------------------------
# Graphite & Ink tkinter GUI
# ---------------------------------------------------------------------------


def request_elevated_relaunch() -> tuple[bool, str]:
    """Ask Windows UAC to start this bridge again with administrator rights."""
    if sys.platform != "win32":
        return False, "Перезапуск от администратора доступен только в Windows"
    try:
        script = str(Path(__file__).resolve())
        arguments = subprocess.list2cmdline([script, *sys.argv[1:]])
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        result = shell32.ShellExecuteW(
            None, "runas", sys.executable, arguments, None, 1
        )
        if int(result or 0) > 32:
            return True, "Запрошен перезапуск от администратора"
        return False, "Перезапуск от администратора отменён или недоступен"
    except Exception as exc:
        logger.warning("Elevated relaunch failed", exc_info=True)
        return False, f"Не удалось запросить права администратора: {exc}"


def run_gui(server: PcBridgeServer) -> None:
    """Launch the sleek dark Graphite & Ink tkinter control window."""
    import tkinter as tk

    BG = "#141414"
    CARD = "#1C1C1E"
    SURFACE_HIGH = "#262629"
    BORDER = "#2F2F33"
    TEXT_PRIMARY = "#F3F2EF"
    TEXT_SECONDARY = "#A1A1AA"
    TEXT_MUTED = "#71717A"
    ACCENT_BG = "#F3F2EF"
    ACCENT_FG = "#141414"
    ACCENT_SOFT = "#E09A72"
    SUCCESS = "#22C55E"
    WAITING = "#A1A1AA"

    UI_FONT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
    MONO_FONT = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"

    status_queue: queue.Queue[ServerStatus] = queue.Queue()
    loop_holder: dict[str, Any] = {"loop": None, "error": None}
    ready_event = threading.Event()

    def on_status(st: ServerStatus) -> None:
        status_queue.put(st)

    server._on_status_change = on_status

    def server_thread_fn() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_holder["loop"] = loop
        try:
            loop.run_until_complete(server.start())
            ready_event.set()
            loop.run_forever()
        except Exception as exc:
            loop_holder["error"] = exc
            ready_event.set()
        finally:
            try:
                loop.run_until_complete(server.stop())
            except Exception:
                pass
            loop.close()

    thread = threading.Thread(target=server_thread_fn, daemon=True)
    thread.start()
    ready_event.wait(timeout=5.0)

    if loop_holder["error"] is not None:
        raise RuntimeError(
            f"Не удалось запустить сервер моста: {loop_holder['error']}"
        ) from loop_holder["error"]

    initial_status = server.get_status()
    print(
        f"[AI Work — Мост ПК] Wi-Fi: {initial_status.lan_ip}:{initial_status.port} "
        f"| {initial_status.bt_status} "
        f"| {initial_status.tls_display}",
        flush=True,
    )

    enable_dpi_awareness()
    root = tk.Tk()
    root.title("AI Work — Мост ПК")
    root.configure(bg=BG)
    root.resizable(False, False)

    # Center window cleanly on screen
    win_w, win_h = 480, 730
    screen_w = root.winfo_screenwidth()
    screen_h = root.winfo_screenheight()
    pos_x = max(0, (screen_w - win_w) // 2)
    pos_y = max(0, (screen_h - win_h) // 2)
    root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

    container = tk.Frame(root, bg=BG, padx=18, pady=14)
    container.pack(fill="both", expand=True)

    # Header
    header = tk.Frame(container, bg=BG)
    header.pack(fill="x", pady=(0, 10))

    tk.Label(
        header,
        text="AI Work — Мост ПК",
        bg=BG,
        fg=TEXT_PRIMARY,
        font=(UI_FONT, 15, "bold"),
        anchor="w",
    ).pack(side="left")

    status_var = tk.StringVar(value="● Ожидание телефона")
    status_label = tk.Label(
        header,
        textvariable=status_var,
        bg=BG,
        fg=WAITING,
        font=(UI_FONT, 9, "bold"),
        anchor="e",
    )
    status_label.pack(side="right", pady=(4, 0))

    def make_card(parent: tk.Widget) -> tk.Frame:
        outer = tk.Frame(parent, bg=BORDER, padx=1, pady=1)
        outer.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(outer, bg=CARD, padx=14, pady=11)
        inner.pack(fill="both", expand=True)
        return inner

    def make_button(
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        *,
        primary: bool = False,
    ) -> tk.Button:
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=ACCENT_BG if primary else SURFACE_HIGH,
            fg=ACCENT_FG if primary else TEXT_PRIMARY,
            activebackground="#E0DFDC" if primary else "#34343A",
            activeforeground=ACCENT_FG if primary else TEXT_PRIMARY,
            relief="flat",
            bd=0,
            padx=12,
            pady=6,
            cursor="hand2",
            font=(UI_FONT, 9, "bold"),
        )
        return btn

    def copy_to_clipboard(text: str, btn: tk.Button, default_label: str) -> None:
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update_idletasks()
        btn.configure(text="Скопировано ✓")
        root.after(1400, lambda: btn.configure(text=default_label))

    # Card 1: Quick Code (One-tap paste in mobile app)
    quick_card = make_card(container)
    tk.Label(
        quick_card,
        text="БЫСТРЫЙ КОД ПОДКЛЮЧЕНИЯ (ВСТАВЬТЕ В ТЕЛЕФОНЕ)",
        bg=CARD,
        fg=ACCENT_SOFT,
        font=(UI_FONT, 8, "bold"),
        anchor="w",
    ).pack(fill="x")

    quick_row = tk.Frame(quick_card, bg=CARD)
    quick_row.pack(fill="x", pady=(6, 0))

    quick_code_var = tk.StringVar(value=initial_status.quick_code)
    tk.Label(
        quick_row,
        textvariable=quick_code_var,
        bg=SURFACE_HIGH,
        fg=TEXT_PRIMARY,
        font=(MONO_FONT, 13, "bold"),
        padx=10,
        pady=6,
        anchor="w",
    ).pack(side="left", fill="x", expand=True, padx=(0, 8))

    copy_code_btn = make_button(
        quick_row,
        "Копировать код",
        lambda: copy_to_clipboard(quick_code_var.get(), copy_code_btn, "Копировать код"),
        primary=True,
    )
    copy_code_btn.pack(side="right")

    # Card 2: Wi-Fi Address, 6-digit PIN & Firewall button
    net_card = make_card(container)
    tk.Label(
        net_card,
        text="АДРЕС В WI-FI И PIN-КОД",
        bg=CARD,
        fg=TEXT_SECONDARY,
        font=(UI_FONT, 8, "bold"),
        anchor="w",
    ).pack(fill="x")

    addr_row = tk.Frame(net_card, bg=CARD)
    addr_row.pack(fill="x", pady=(6, 6))

    addr_var = tk.StringVar(value=f"{initial_status.lan_ip}:{initial_status.port}")
    tk.Label(
        addr_row,
        textvariable=addr_var,
        bg=CARD,
        fg=TEXT_PRIMARY,
        font=(MONO_FONT, 13, "bold"),
        anchor="w",
    ).pack(side="left", fill="x", expand=True)

    copy_addr_btn = make_button(
        addr_row,
        "Копировать",
        lambda: copy_to_clipboard(addr_var.get(), copy_addr_btn, "Копировать"),
    )
    copy_addr_btn.pack(side="right")

    tls_var = tk.StringVar(value=initial_status.tls_display)
    audit_var = tk.StringVar(value=initial_status.clipboard_audit)
    for info_var in (tls_var, audit_var):
        tk.Label(
            net_card, textvariable=info_var, bg=CARD, fg=TEXT_SECONDARY,
            font=(MONO_FONT, 9), anchor="w",
        ).pack(fill="x")

    lan_tcp_port = server.actual_tls_port or server.actual_port
    pin_row = tk.Frame(net_card, bg=CARD)
    pin_row.pack(fill="x", pady=(2, 8))

    pin_var = tk.StringVar(value=initial_status.pin)
    tk.Label(
        pin_row,
        textvariable=pin_var,
        bg=CARD,
        fg=TEXT_PRIMARY,
        font=(MONO_FONT, 22, "bold"),
        anchor="w",
    ).pack(side="left", fill="x", expand=True)

    def on_regen_pin() -> None:
        loop = loop_holder.get("loop")
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(server.regenerate_pin)

    regen_btn = make_button(pin_row, "Новый PIN", on_regen_pin)
    regen_btn.pack(side="right", pady=(4, 0))

    fw_divider = tk.Frame(net_card, bg=BORDER, height=1)
    fw_divider.pack(fill="x", pady=(0, 8))

    fw_status_var = tk.StringVar(
        value=(
            "Если телефон не видит ПК в Wi-Fi — откройте порты 8765/8766"
            if sys.platform == "win32"
            else f"Linux файрвол: sudo ufw allow {lan_tcp_port}/tcp && sudo ufw allow {server.discovery_port}/udp"
        )
    )
    fw_row = tk.Frame(net_card, bg=CARD)
    fw_row.pack(fill="x")

    if sys.platform == "win32":
        def on_open_firewall() -> None:
            fw_btn.configure(state="disabled", text="Открываем...")
            fw_status_var.set("Подтвердите запрос администратора (UAC)...")

            def _worker() -> None:
                ok, msg = open_windows_firewall_ports(
                    lan_tcp_port, server.discovery_port
                )

                def _finish() -> None:
                    fw_btn.configure(state="normal", text="Открыть порт (Брандмауэр)")
                    fw_status_var.set(msg)
                    fw_status_label.configure(fg=SUCCESS if ok else ACCENT_SOFT)
                    # При успехе помечаем правила нашими: stop() их уберёт.
                    server.set_firewall_rules_added(ok, tcp_port=lan_tcp_port)

                try:
                    root.after(0, _finish)
                except Exception:
                    pass

            threading.Thread(target=_worker, daemon=True).start()

        fw_btn = make_button(
            fw_row,
            "Открыть порт (Брандмауэр)",
            on_open_firewall,
        )
        fw_btn.pack(side="left")

        fw_status_label = tk.Label(
            net_card,
            textvariable=fw_status_var,
            bg=CARD,
            fg=TEXT_MUTED,
            font=(UI_FONT, 8),
            anchor="w",
            justify="left",
            wraplength=410,
        )
        fw_status_label.pack(fill="x", pady=(5, 0))
    else:
        linux_fw_cmd = (
            f"sudo ufw allow {lan_tcp_port}/tcp && "
            f"sudo ufw allow {server.discovery_port}/udp"
        )
        fw_status_label = tk.Label(
            fw_row,
            textvariable=fw_status_var,
            bg=CARD,
            fg=TEXT_SECONDARY,
            font=(MONO_FONT, 8),
            anchor="w",
        )
        fw_status_label.pack(side="left", fill="x", expand=True)
        copy_fw_btn = make_button(
            fw_row,
            "Копировать",
            lambda: copy_to_clipboard(linux_fw_cmd, copy_fw_btn, "Копировать"),
        )
        copy_fw_btn.pack(side="right")

    # Card 3: Bluetooth RFCOMM & Keep-Awake controls
    bt_power_card = make_card(container)
    tk.Label(
        bt_power_card,
        text="BLUETOOTH И ПИТАНИЕ",
        bg=CARD,
        fg=TEXT_SECONDARY,
        font=(UI_FONT, 8, "bold"),
        anchor="w",
    ).pack(fill="x")

    bt_var = tk.StringVar(value=server.bt_status)
    bt_label = tk.Label(
        bt_power_card,
        textvariable=bt_var,
        bg=CARD,
        fg=WAITING,
        font=(UI_FONT, 9, "bold"),
        anchor="w",
    )
    bt_label.pack(fill="x", pady=(5, 5))

    try:
        bridge_elevated = server.desktop_detector.is_bridge_elevated()
    except Exception:
        bridge_elevated = False
    privilege_var = tk.StringVar(
        value="Права: Администратор" if bridge_elevated else "Права: Обычный"
    )
    privilege_hint_var = tk.StringVar(
        value=(
            "Можно управлять окнами с теми же правами"
            if bridge_elevated or sys.platform != "win32"
            else "Окна администратора и экран UAC будут недоступны"
        )
    )
    privilege_row = tk.Frame(bt_power_card, bg=CARD)
    privilege_row.pack(fill="x", pady=(0, 4))
    privilege_label = tk.Label(
        privilege_row,
        textvariable=privilege_var,
        bg=CARD,
        fg=SUCCESS if bridge_elevated else ACCENT_SOFT,
        font=(UI_FONT, 8, "bold"),
        anchor="w",
    )
    privilege_label.pack(side="left")

    if sys.platform == "win32" and not bridge_elevated:
        def on_relaunch_admin() -> None:
            admin_btn.configure(state="disabled", text="Запрос UAC...")
            ok, message = request_elevated_relaunch()
            if ok:
                privilege_hint_var.set("Новая копия запускается, эта останавливается...")
                root.after(50, on_close)
            else:
                admin_btn.configure(state="normal", text="Перезапустить от администратора")
                privilege_hint_var.set(message)

        admin_btn = make_button(
            privilege_row,
            "Перезапустить от администратора",
            on_relaunch_admin,
        )
        admin_btn.pack(side="right")

    tk.Label(
        bt_power_card,
        textvariable=privilege_hint_var,
        bg=CARD,
        fg=TEXT_MUTED,
        font=(UI_FONT, 8),
        anchor="w",
        justify="left",
        wraplength=410,
    ).pack(fill="x", pady=(0, 5))

    keep_awake_var = tk.BooleanVar(value=server._local_keep_awake)
    keep_awake_badge_var = tk.StringVar(value="выкл")

    def on_toggle_keep_awake() -> None:
        loop = loop_holder.get("loop")
        desired = bool(keep_awake_var.get())
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(server.set_local_keep_awake, desired)

    ka_row = tk.Frame(bt_power_card, bg=CARD)
    ka_row.pack(fill="x")

    ka_check = tk.Checkbutton(
        ka_row,
        text="Не засыпать (экран и система)",
        variable=keep_awake_var,
        command=on_toggle_keep_awake,
        bg=CARD,
        fg=TEXT_PRIMARY,
        activebackground=CARD,
        activeforeground=TEXT_PRIMARY,
        selectcolor=SURFACE_HIGH,
        highlightthickness=0,
        bd=0,
        cursor="hand2",
        font=(UI_FONT, 9),
        anchor="w",
    )
    ka_check.pack(side="left", fill="x", expand=True)

    ka_badge_label = tk.Label(
        ka_row,
        textvariable=keep_awake_badge_var,
        bg=CARD,
        fg=TEXT_MUTED,
        font=(UI_FONT, 8, "bold"),
        anchor="e",
    )
    ka_badge_label.pack(side="right")

    # Card 4: 4G / 5G Remote Access Note (Cloudflare Tunnel)
    tunnel_card = make_card(container)
    tk.Label(
        tunnel_card,
        text="ДОСТУП ЧЕРЕЗ 4G / 5G (ВНЕ ДОМА)",
        bg=CARD,
        fg=TEXT_SECONDARY,
        font=(UI_FONT, 8, "bold"),
        anchor="w",
    ).pack(fill="x")

    tk.Label(
        tunnel_card,
        text="Запустите в терминале Cloudflare Tunnel и введите выданный https:// адрес:",
        bg=CARD,
        fg=TEXT_SECONDARY,
        font=(UI_FONT, 8),
        justify="left",
        anchor="w",
    ).pack(fill="x", pady=(4, 6))

    tunnel_cmd = f"cloudflared tunnel --url http://localhost:{server.actual_port}"
    cmd_row = tk.Frame(tunnel_card, bg=SURFACE_HIGH, padx=10, pady=6)
    cmd_row.pack(fill="x")

    tk.Label(
        cmd_row,
        text=tunnel_cmd,
        bg=SURFACE_HIGH,
        fg=TEXT_PRIMARY,
        font=(MONO_FONT, 9),
        anchor="w",
    ).pack(side="left", fill="x", expand=True)

    copy_cmd_btn = make_button(
        tunnel_card,
        "Скопировать команду",
        lambda: copy_to_clipboard(tunnel_cmd, copy_cmd_btn, "Скопировать команду"),
    )
    copy_cmd_btn.pack(anchor="e", pady=(6, 0))

    # Footer hint
    tk.Label(
        container,
        text="Не закрывайте это окно, пока управляете ПК с телефона.",
        bg=BG,
        fg=TEXT_MUTED,
        font=(UI_FONT, 8),
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    def apply_status(st: ServerStatus) -> None:
        addr_var.set(f"{st.lan_ip}:{st.port}")
        tls_var.set(st.tls_display)
        audit_var.set(st.clipboard_audit)
        pin_var.set(st.pin)
        quick_code_var.set(st.quick_code)
        if st.connected_clients:
            names = ", ".join(st.connected_clients[:2])
            extra = (
                f" (+{len(st.connected_clients) - 2})"
                if len(st.connected_clients) > 2
                else ""
            )
            status_var.set(f"● Подключён: {names}{extra}")
            status_label.configure(fg=SUCCESS)
        else:
            status_var.set("● Ожидание телефона")
            status_label.configure(fg=WAITING)

        if st.bt_channel is not None:
            bt_var.set(f"● {st.bt_status}")
            bt_label.configure(fg=SUCCESS)
        else:
            bt_var.set(f"● {st.bt_status}")
            bt_label.configure(fg=WAITING)

        if bool(keep_awake_var.get()) != st.local_keep_awake:
            keep_awake_var.set(st.local_keep_awake)

        if st.keep_awake:
            if st.local_keep_awake:
                keep_awake_badge_var.set("активно")
            else:
                keep_awake_badge_var.set("от телефона")
            ka_badge_label.configure(fg=SUCCESS)
        else:
            keep_awake_badge_var.set("выкл")
            ka_badge_label.configure(fg=TEXT_MUTED)

    apply_status(server.get_status())

    def poll_queue() -> None:
        try:
            while True:
                st = status_queue.get_nowait()
                apply_status(st)
        except queue.Empty:
            pass
        root.after(150, poll_queue)

    def on_close() -> None:
        loop = loop_holder.get("loop")
        if loop is not None and not loop.is_closed():
            try:
                fut = asyncio.run_coroutine_threadsafe(server.stop(), loop)
                fut.result(timeout=2.0)
            except Exception:
                pass
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.after(150, poll_queue)
    root.mainloop()


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI Work — PC Companion Bridge Server (Windows 10/11 & Linux)"
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help=f"WebSocket/HTTP port (default: {DEFAULT_PORT})"
    )
    tls_group = parser.add_mutually_exclusive_group()
    tls_group.add_argument("--tls", dest="tls", action="store_true", default=True)
    tls_group.add_argument("--no-tls", dest="tls", action="store_false")
    parser.add_argument("--tls-port", type=int, help="HTTPS/WSS port (default: --port + 2, 0 disables)")
    parser.add_argument("--tls-cert", help="TLS certificate PEM path")
    parser.add_argument("--tls-key", help="TLS private key PEM path")
    parser.add_argument("--tls-only", action="store_true", help="Keep HTTP/WS on loopback")
    parser.add_argument(
        "--project-root",
        action="append",
        dest="project_roots",
        default=None,
        help="Whitelisted local project directory for isolated git worktree agent runs (repeatable)",
    )
    parser.add_argument(
        "--allow-lan-plaintext", action="store_true",
        help="Allow HTTP/WS on --host in addition to loopback unless --tls-only is set",
    )
    parser.add_argument(
        "--discovery-port",
        type=int,
        default=DEFAULT_DISCOVERY_PORT,
        help=f"UDP LAN discovery port (default: {DEFAULT_DISCOVERY_PORT})",
    )
    parser.add_argument(
        "--no-discovery",
        action="store_true",
        help="Disable UDP LAN discovery responder",
    )
    parser.add_argument(
        "--bt-channel",
        type=int,
        default=DEFAULT_BT_CHANNEL,
        help=f"Bluetooth RFCOMM channel (default: {DEFAULT_BT_CHANNEL})",
    )
    parser.add_argument(
        "--no-bluetooth",
        action="store_true",
        help="Disable native Bluetooth RFCOMM server",
    )
    parser.add_argument(
        "--keep-awake",
        action="store_true",
        help="Keep Windows display and system awake while bridge is running",
    )
    parser.add_argument(
        "--pin",
        default=None,
        help="6-digit pairing PIN (default: random 6-digit PIN)",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run without tkinter GUI window",
    )
    parser.add_argument(
        "--fps", type=int, default=DEFAULT_FPS, help=f"Target FPS (default: {DEFAULT_FPS})"
    )
    parser.add_argument(
        "--quality",
        type=int,
        default=DEFAULT_QUALITY,
        help=f"JPEG quality 15..95 (default: {DEFAULT_QUALITY})",
    )
    parser.add_argument(
        "--max-width",
        type=int,
        default=DEFAULT_MAX_WIDTH,
        help=f"Max frame width in pixels (default: {DEFAULT_MAX_WIDTH})",
    )
    parser.add_argument(
        "--draw-cursor",
        action="store_true",
        help="Draw cursor indicator directly onto captured JPEG frames",
    )
    parser.add_argument(
        "--pair-url",
        default=None,
        help="Optional HTTP(S) callback URL on phone for automatic Wi-Fi pairing",
    )
    parser.add_argument(
        "--pair-url-file",
        default=None,
        help="Path to a file with the pairing URL (keeps the secret out of argv)",
    )
    return parser


async def run_headless(server: PcBridgeServer) -> None:
    await server.start()
    st = server.get_status()
    print("=" * 56)
    print("  AI Work — Мост ПК (headless)")
    # Show the pairing credential to the local operator only on a terminal.
    if sys.stdout.isatty():
        print(f"  Быстрый код:   {st.quick_code}")
    print(f"  Адрес в Wi-Fi: {st.lan_ip}:{st.port}")
    print(f"  {st.tls_display}")
    print(f"  Система:       {sys.platform}")
    if st.discovery_port is not None:
        print(f"  UDP поиск:     порт {st.discovery_port}")
    print(f"  Bluetooth:     {st.bt_status}")
    print(f"  Не засыпать:   {'включено' if st.keep_awake else 'выкл'}")
    if sys.platform == "win32":
        print(f"  Брандмауэр:    разрешите TCP {st.tls_port or st.port} в частном профиле")
    elif sys.platform.startswith("linux"):
        print(
            f"  Файрвол Linux: sudo ufw allow {st.tls_port or st.port}/tcp && "
            f"sudo ufw allow {server.discovery_port}/udp"
        )
    print(f"  4G туннель:    cloudflared tunnel --url http://localhost:{st.port}")
    print("  Нажмите Ctrl+C для остановки.")
    print("=" * 56, flush=True)

    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()


def main(argv: Optional[Sequence[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = build_arg_parser().parse_args(argv)
    pair_url = args.pair_url
    if args.pair_url_file:
        pair_url = read_pair_url_from_file(
            args.pair_url_file, remove_after_read=True
        )
    server = PcBridgeServer(
        host=args.host,
        port=args.port,
        discovery_port=args.discovery_port,
        enable_discovery=not args.no_discovery,
        enable_bluetooth=not args.no_bluetooth,
        bt_channel=args.bt_channel,
        keep_awake=args.keep_awake,
        pin=args.pin,
        fps=args.fps,
        quality=args.quality,
        max_width=args.max_width,
        draw_cursor=args.draw_cursor,
        pair_url=pair_url,
        tls=args.tls,
        tls_port=args.tls_port,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        tls_only=args.tls_only,
        allow_lan_plaintext=args.allow_lan_plaintext,
        project_roots=args.project_roots,
    )

    use_headless = args.headless
    if not use_headless:
        try:
            import tkinter  # noqa: F401
        except Exception:
            logger.warning(
                "tkinter недоступен — запускаем мост в консольном режиме (--headless)."
            )
            use_headless = True

    if use_headless:
        try:
            asyncio.run(run_headless(server))
        except KeyboardInterrupt:
            pass
        return 0

    run_gui(server)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
