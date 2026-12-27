"""Unit & integration tests for the Windows PC Companion Bridge."""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
import errno
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from typing import Any, Optional, Sequence
from unittest import mock

import aiohttp
from aiohttp import WSMsgType
from PIL import Image

_BRIDGE_DIR = str(Path(__file__).resolve().parent)
if _BRIDGE_DIR not in sys.path:
    sys.path.insert(0, _BRIDGE_DIR)

import pc_bridge_server as bridge  # noqa: E402

_HERMETIC_PROJECTS_PATCH: Any = None


def setUpModule() -> None:
    # Тесты не должны видеть настоящий белый список проектов этого ПК
    # (~/.ai_workbench_pc_projects.json): иначе ответы зависят от машины.
    global _HERMETIC_PROJECTS_PATCH
    missing = Path(tempfile.gettempdir()) / f"aiwb-no-projects-{os.getpid()}.json"
    _HERMETIC_PROJECTS_PATCH = mock.patch.object(
        bridge, "_wt_projects_config_path", return_value=missing
    )
    _HERMETIC_PROJECTS_PATCH.start()


def tearDownModule() -> None:
    if _HERMETIC_PROJECTS_PATCH is not None:
        _HERMETIC_PROJECTS_PATCH.stop()


class FakeInputController:
    """Recording stand-in for WindowsInputController used in server tests."""

    def __init__(self, width: int = 1920, height: int = 1080) -> None:
        self.width = width
        self.height = height
        self.cursor_x = width // 2
        self.cursor_y = height // 2
        self.events: list[tuple[str, dict[str, Any]]] = []

    def get_screen_size(self) -> tuple[int, int]:
        return (self.width, self.height)

    def get_cursor_pos(self) -> tuple[int, int]:
        return (self.cursor_x, self.cursor_y)

    def get_cursor_normalized(self) -> tuple[float, float]:
        return (
            self.cursor_x / max(1, self.width - 1),
            self.cursor_y / max(1, self.height - 1),
        )

    def move_delta(self, dx: float, dy: float) -> tuple[float, float]:
        self.cursor_x = max(0, min(self.width - 1, int(round(self.cursor_x + dx))))
        self.cursor_y = max(0, min(self.height - 1, int(round(self.cursor_y + dy))))
        self.events.append(("move_delta", {"dx": dx, "dy": dy}))
        return self.get_cursor_normalized()

    def move_abs(self, nx: float, ny: float) -> tuple[float, float]:
        cx = max(0.0, min(1.0, float(nx)))
        cy = max(0.0, min(1.0, float(ny)))
        self.cursor_x = int(round(cx * (self.width - 1)))
        self.cursor_y = int(round(cy * (self.height - 1)))
        self.events.append(("move_abs", {"nx": nx, "ny": ny}))
        return (cx, cy)

    def click(self, button: str = "left", double: bool = False) -> None:
        self.events.append(("click", {"button": button, "double": double}))

    def mouse_down(self, button: str = "left") -> None:
        self.events.append(("mouse_down", {"button": button}))

    def mouse_up(self, button: str = "left") -> None:
        self.events.append(("mouse_up", {"button": button}))

    def scroll(self, dy: float = 0.0, dx: float = 0.0) -> None:
        self.events.append(("scroll", {"dy": dy, "dx": dx}))

    def type_text(self, text: str) -> None:
        self.events.append(("type_text", {"text": text}))

    def press_key(
        self,
        key: str,
        ctrl: bool = False,
        alt: bool = False,
        shift: bool = False,
        win: bool = False,
    ) -> None:
        self.events.append(
            (
                "press_key",
                {"key": key, "ctrl": ctrl, "alt": alt, "shift": shift, "win": win},
            )
        )

    def hotkey(self, keys: Sequence[str]) -> None:
        self.events.append(("hotkey", {"keys": list(keys)}))

    def drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        button: str = "left",
        steps: int = 18,
        duration_ms: int = 260,
    ) -> tuple[float, float]:
        cx = max(0.0, min(1.0, float(x2)))
        cy = max(0.0, min(1.0, float(y2)))
        self.cursor_x = int(round(cx * (self.width - 1)))
        self.cursor_y = int(round(cy * (self.height - 1)))
        self.events.append(
            (
                "drag",
                {
                    "x1": x1,
                    "y1": y1,
                    "x2": x2,
                    "y2": y2,
                    "button": button,
                    "steps": steps,
                    "duration_ms": duration_ms,
                },
            )
        )
        return (cx, cy)

    def release_all_inputs(
        self, buttons: Optional[Sequence[str]] = None
    ) -> bool:
        released = (
            ["left", "right", "middle"]
            if buttons is None
            else list(buttons)
        )
        for btn in released:
            self.events.append(("mouse_up", {"button": btn}))
        self.events.append(("release_all_inputs", {"buttons": released}))
        return True


class FakeWindowManager:
    """In-memory window manager for deterministic tests."""

    def __init__(self) -> None:
        self.windows: list[dict[str, Any]] = [
            {"hwnd": 101, "title": "Visual Studio Code — ai-work-exp", "active": True},
            {"hwnd": 202, "title": "Google Chrome — Docs", "active": False},
            {"hwnd": 303, "title": "Chrome", "active": False},
            {"hwnd": 404, "title": "Блокнот — заметки.txt", "active": False},
        ]
        self.focused_hwnds: list[int] = []
        self.ui_tree: list[dict[str, Any]] = []
        self.ui_tree_redact_requests: list[bool] = []
        self.ui_tree_target_hwnds: list[Optional[int]] = []

    def get_active_window_title(self) -> str:
        for win in self.windows:
            if win.get("active"):
                return str(win["title"])
        return ""

    def get_foreground_window_snapshot(self) -> tuple[int, str, str]:
        for win in self.windows:
            if win.get("active"):
                return (
                    int(win.get("hwnd", 0) or 0),
                    str(win.get("title", "") or ""),
                    str(win.get("process", "") or ""),
                )
        return 0, "", ""

    def list_windows(self, limit: int = 25) -> list[dict[str, Any]]:
        return [dict(w) for w in self.windows[:limit]]

    def focus_window(
        self, title_query: str, *, allows_target: Any = None
    ) -> dict[str, Any]:
        mgr = bridge.WindowsWindowManager(
            get_active_window_title_fn=self.get_active_window_title,
            list_windows_fn=self.list_windows,
            focus_hwnd_fn=self._activate_hwnd,
        )
        return mgr.focus_window(title_query, allows_target=allows_target)

    def enumerate_ui_tree(
        self,
        screen_width: int,
        screen_height: int,
        max_items: int = 40,
        redact_text: bool = False,
        target_hwnd: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        self.ui_tree_redact_requests.append(bool(redact_text))
        self.ui_tree_target_hwnds.append(target_hwnd)
        return [dict(item) for item in self.ui_tree[:max_items]]

    def _activate_hwnd(self, hwnd: int) -> bool:
        self.focused_hwnds.append(hwnd)
        found = False
        for win in self.windows:
            is_target = int(win["hwnd"]) == hwnd
            win["active"] = is_target
            if is_target:
                found = True
        return found


class FakeClipboard:
    """In-memory clipboard double for deterministic tests."""

    def __init__(self, initial: str = "Привет из буфера!") -> None:
        self.text = initial
        self.set_calls: list[str] = []
        self.fail_set = False

    def clipboard_get(self, max_chars: int = 8000) -> str:
        return self.text[:max_chars]

    def clipboard_set(self, text: str) -> bool:
        self.set_calls.append(text)
        if self.fail_set:
            return False
        self.text = text
        return True


class _FakeWebSocket:
    """Minimal in-memory WebSocket double for socket-free command handler tests."""

    def __init__(self) -> None:
        self.closed = False
        self.sent_json: list[dict[str, Any]] = []
        self.sent_bytes: list[bytes] = []

    async def send_json(self, payload: dict[str, Any]) -> None:
        self.sent_json.append(payload)

    async def send_bytes(self, data: bytes) -> None:
        self.sent_bytes.append(data)

    async def close(self, *, code: int = 1000, message: bytes = b"") -> None:
        del code, message
        self.closed = True


def _make_fake_desktop_image(width: int = 1920, height: int = 1080) -> Image.Image:
    """Create a synthetic RGB image quickly without touching the real display."""
    return Image.new("RGB", (width, height), color=(24, 28, 36))


class WindowsInputControllerUnitTests(unittest.TestCase):
    """Verify Win32 ctypes struct layout and SendInput event synthesis safely."""

    @unittest.skipUnless(
        sys.platform == "win32",
        "Win32 LLP64 INPUT struct size check applies only on Windows",
    )
    def test_input_struct_size_matches_win32_abi(self) -> None:
        expected = 40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28
        self.assertEqual(ctypes.sizeof(bridge.INPUT), expected)

    def test_move_delta_clamping_and_subpixel_accumulation(self) -> None:
        sent: list[bridge.INPUT] = []
        pos = [100, 100]

        def fake_send(inputs: list[bridge.INPUT]) -> int:
            sent.extend(inputs)
            # Update simulated cursor from absolute 0..65535 back to pixels
            for inp in inputs:
                if inp.type == bridge.INPUT_MOUSE and (
                    inp.mi.dwFlags & bridge.MOUSEEVENTF_ABSOLUTE
                ):
                    pos[0] = int(round(inp.mi.dx * 1919 / 65535))
                    pos[1] = int(round(inp.mi.dy * 1079 / 65535))
            return len(inputs)

        ctrl = bridge.WindowsInputController(
            send_inputs_fn=fake_send,
            get_cursor_pos_fn=lambda: (pos[0], pos[1]),
            get_screen_size_fn=lambda: (1920, 1080),
        )

        # Accumulate three 0.4px steps -> should advance by 1px smoothly
        ctrl.move_delta(0.4, 0.0)
        ctrl.move_delta(0.4, 0.0)
        ctrl.move_delta(0.4, 0.0)
        self.assertEqual(pos[0], 101)

        # Clamp beyond screen boundaries
        ctrl.move_delta(99999, -99999)
        self.assertEqual(pos, [1919, 0])
        self.assertEqual(sent[-1].mi.dx, 65535)
        self.assertEqual(sent[-1].mi.dy, 0)

    def test_move_abs_normalized_coordinates(self) -> None:
        sent: list[bridge.INPUT] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        nx, ny = ctrl.move_abs(0.5, 0.25)
        self.assertAlmostEqual(nx, 0.5)
        self.assertAlmostEqual(ny, 0.25)
        self.assertEqual(len(sent), 1)
        self.assertEqual(
            sent[0].mi.dwFlags,
            bridge.MOUSEEVENTF_MOVE | bridge.MOUSEEVENTF_ABSOLUTE,
        )
        self.assertEqual(sent[0].mi.dx, int(round(0.5 * 65535)))
        self.assertEqual(sent[0].mi.dy, int(round(0.25 * 65535)))

    def test_type_text_unicode_cyrillic_and_latin(self) -> None:
        sent: list[bridge.INPUT] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        ctrl.type_text("приветA")
        self.assertEqual(len(sent), len("приветA") * 2)
        reconstructed = []
        for i in range(0, len(sent), 2):
            down, up = sent[i], sent[i + 1]
            self.assertEqual(down.type, bridge.INPUT_KEYBOARD)
            self.assertEqual(down.ki.wVk, 0)
            self.assertEqual(down.ki.dwFlags, bridge.KEYEVENTF_UNICODE)
            self.assertEqual(
                up.ki.dwFlags, bridge.KEYEVENTF_UNICODE | bridge.KEYEVENTF_KEYUP
            )
            self.assertEqual(down.ki.wScan, up.ki.wScan)
            reconstructed.append(chr(down.ki.wScan))
        self.assertEqual("".join(reconstructed), "приветA")

    def test_press_key_and_hotkey_order(self) -> None:
        sent: list[bridge.INPUT] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        ctrl.press_key("c", ctrl=True, shift=True)
        # Expected order: Ctrl down, Shift down, C down, C up, Shift up, Ctrl up
        seq = [(e.ki.wVk, bool(e.ki.dwFlags & bridge.KEYEVENTF_KEYUP)) for e in sent]
        self.assertEqual(
            seq,
            [
                (bridge.VK_MAP["ctrl"], False),
                (bridge.VK_MAP["shift"], False),
                (ord("C"), False),
                (ord("C"), True),
                (bridge.VK_MAP["shift"], True),
                (bridge.VK_MAP["ctrl"], True),
            ],
        )

        sent.clear()
        ctrl.hotkey(["win", "d"])
        hk_seq = [
            (
                e.ki.wVk,
                bool(e.ki.dwFlags & bridge.KEYEVENTF_KEYUP),
                bool(e.ki.dwFlags & bridge.KEYEVENTF_EXTENDEDKEY),
            )
            for e in sent
        ]
        self.assertEqual(
            hk_seq,
            [
                (bridge.VK_MAP["win"], False, True),
                (ord("D"), False, False),
                (ord("D"), True, False),
                (bridge.VK_MAP["win"], True, True),
            ],
        )

    def test_scroll_vertical_and_horizontal(self) -> None:
        sent: list[bridge.INPUT] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        ctrl.scroll(dy=-1.5, dx=0.5)
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0].mi.dwFlags, bridge.MOUSEEVENTF_WHEEL)
        self.assertEqual(
            ctypes.c_int32(sent[0].mi.mouseData).value,
            int(round(-1.5 * bridge.WHEEL_DELTA)),
        )
        self.assertEqual(sent[1].mi.dwFlags, bridge.MOUSEEVENTF_HWHEEL)
        self.assertEqual(
            ctypes.c_int32(sent[1].mi.mouseData).value,
            int(round(0.5 * bridge.WHEEL_DELTA)),
        )

    def test_drag_interpolates_steps_and_clamps_coordinates(self) -> None:
        sent: list[bridge.INPUT] = []
        sleeps: list[float] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
            sleep_fn=sleeps.append,
        )

        end_x, end_y = ctrl.drag(
            -0.5, 0.1, 1.5, 0.9, button="left", steps=5, duration_ms=100
        )
        self.assertAlmostEqual(end_x, 1.0)
        self.assertAlmostEqual(end_y, 0.9)
        self.assertEqual(len(sleeps), 5)
        for dt in sleeps:
            self.assertAlmostEqual(dt, 0.02, places=6)

        # Sequence: start move -> left down -> 5 interpolated moves -> left up
        self.assertEqual(len(sent), 8)
        move_flags = bridge.MOUSEEVENTF_MOVE | bridge.MOUSEEVENTF_ABSOLUTE
        self.assertEqual(sent[0].mi.dwFlags, move_flags)
        self.assertEqual(sent[0].mi.dx, 0)
        self.assertEqual(sent[0].mi.dy, int(round(0.1 * 65535)))
        self.assertEqual(sent[1].mi.dwFlags, bridge.MOUSEEVENTF_LEFTDOWN)

        prev_x, prev_y = sent[0].mi.dx, sent[0].mi.dy
        for move_ev in sent[2:7]:
            self.assertEqual(move_ev.mi.dwFlags, move_flags)
            self.assertGreater(move_ev.mi.dx, prev_x)
            self.assertGreater(move_ev.mi.dy, prev_y)
            prev_x, prev_y = move_ev.mi.dx, move_ev.mi.dy

        self.assertEqual(sent[6].mi.dx, 65535)
        self.assertEqual(sent[6].mi.dy, int(round(0.9 * 65535)))
        self.assertEqual(sent[7].mi.dwFlags, bridge.MOUSEEVENTF_LEFTUP)

    def test_drag_releases_button_even_on_mid_drag_failure(self) -> None:
        sent: list[bridge.INPUT] = []
        sleep_calls = 0

        def failing_sleep(_dt: float) -> None:
            nonlocal sleep_calls
            sleep_calls += 1
            if sleep_calls == 3:
                raise RuntimeError("simulated mid-drag failure")

        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
            sleep_fn=failing_sleep,
        )

        with self.assertRaises(RuntimeError):
            ctrl.drag(0.1, 0.1, 0.8, 0.8, button="right", steps=6, duration_ms=120)

        # Must have pressed right button and STILL released right button in finally!
        self.assertEqual(sent[1].mi.dwFlags, bridge.MOUSEEVENTF_RIGHTDOWN)
        self.assertEqual(sent[-1].mi.dwFlags, bridge.MOUSEEVENTF_RIGHTUP)

    def test_drag_reports_unconfirmed_windows_button_release(self) -> None:
        def send_inputs(events: list[bridge.INPUT]) -> int:
            if events[-1].mi.dwFlags == bridge.MOUSEEVENTF_LEFTUP:
                return 0
            return len(events)

        ctrl = bridge.WindowsInputController(
            send_inputs_fn=send_inputs,
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        self.assertIs(ctrl.drag(0.1, 0.2, 0.4, 0.5, duration_ms=0), False)

    def test_release_all_inputs_releases_mouse_buttons_and_all_modifiers(self) -> None:
        sent: list[bridge.INPUT] = []
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda items: sent.extend(items) or len(items),
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )

        self.assertTrue(ctrl.release_all_inputs())

        mouse_flags = [
            ev.mi.dwFlags for ev in sent if ev.type == bridge.INPUT_MOUSE
        ]
        self.assertEqual(
            mouse_flags,
            [
                bridge.MOUSEEVENTF_LEFTUP,
                bridge.MOUSEEVENTF_RIGHTUP,
                bridge.MOUSEEVENTF_MIDDLEUP,
            ],
        )

        kb_events = [ev for ev in sent if ev.type == bridge.INPUT_KEYBOARD]
        released_vks = [ev.ki.wVk for ev in kb_events]
        self.assertEqual(
            released_vks,
            [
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
            ],
        )

        for ev in kb_events:
            self.assertTrue(bool(ev.ki.dwFlags & bridge.KEYEVENTF_KEYUP))
            expected_ext = ev.ki.wVk in bridge.EXTENDED_VKS
            self.assertEqual(
                bool(ev.ki.dwFlags & bridge.KEYEVENTF_EXTENDEDKEY),
                expected_ext,
            )

    def test_mouse_up_reports_native_delivery(self) -> None:
        sent = []
        delivered_counts = iter((0, 1))

        def send_inputs(events: list[bridge.INPUT]) -> int:
            sent.extend(events)
            return next(delivered_counts)

        ctrl = bridge.WindowsInputController(
            send_inputs_fn=send_inputs,
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )

        self.assertIs(ctrl.mouse_up("right"), False)
        self.assertIs(ctrl.mouse_up("right"), True)
        self.assertEqual(
            [event.mi.dwFlags for event in sent],
            [bridge.MOUSEEVENTF_RIGHTUP, bridge.MOUSEEVENTF_RIGHTUP],
        )

    def test_release_all_inputs_reports_partial_win32_delivery(self) -> None:
        ctrl = bridge.WindowsInputController(
            send_inputs_fn=lambda events: len(events) - 1,
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        self.assertFalse(ctrl.release_all_inputs(["left"]))

    def test_enable_dpi_awareness_is_safe_and_idempotent(self) -> None:
        # Must never raise on Windows or non-Windows platforms
        bridge.enable_dpi_awareness()
        with mock.patch.object(bridge.sys, "platform", "linux"):
            bridge.enable_dpi_awareness(force=True)


class ScreenCapturerUnitTests(unittest.TestCase):
    """Verify resizing, JPEG encoding, and optional cursor & grid overlays."""

    def test_capture_resize_aspect_ratio_and_cursor_overlay(self) -> None:
        capturer = bridge.ScreenCapturer(
            max_width=640,
            quality=70,
            draw_cursor=True,
            capture_fn=lambda: _make_fake_desktop_image(1920, 1080),
            cursor_pos_fn=lambda: (960, 540),
        )
        frame = capturer.capture_jpeg()
        self.assertTrue(frame.jpeg_bytes.startswith(b"\xff\xd8"))
        self.assertEqual((frame.width, frame.height), (640, 360))
        self.assertEqual((frame.source_width, frame.source_height), (1920, 1080))

        decoded = Image.open(io.BytesIO(frame.jpeg_bytes))
        self.assertEqual(decoded.size, (640, 360))
        # Cursor indicator should brighten pixels near center (320, 180)
        center_px = decoded.getpixel((322, 188))
        bg_px = decoded.getpixel((10, 10))
        self.assertNotEqual(center_px, bg_px)

    def test_capture_with_coordinate_grid_overlay_draws_lines_and_labels(self) -> None:
        capturer = bridge.ScreenCapturer(
            max_width=1000,
            quality=80,
            draw_cursor=False,
            capture_fn=lambda: _make_fake_desktop_image(1280, 720),
        )
        plain = capturer.capture_jpeg(grid=False)
        gridded = capturer.capture_jpeg(grid=True)

        self.assertTrue(gridded.jpeg_bytes.startswith(b"\xff\xd8"))
        self.assertEqual((gridded.width, gridded.height), (1000, 562))
        self.assertNotEqual(plain.jpeg_bytes, gridded.jpeg_bytes)

        plain_img = Image.open(io.BytesIO(plain.jpeg_bytes))
        grid_img = Image.open(io.BytesIO(gridded.jpeg_bytes))
        self.assertEqual(grid_img.size, (1000, 562))

        # Interior cell center (250, 140) stays close to background, while grid
        # line at x=500 (500/1000) is visibly brighter due to the cyan overlay.
        bg_px = grid_img.getpixel((250, 140))
        line_px = grid_img.getpixel((500, 140))
        self.assertNotEqual(line_px, bg_px)
        self.assertGreater(line_px[2], bg_px[2])
        self.assertEqual(plain_img.getpixel((500, 140)), plain_img.getpixel((250, 140)))


class WindowAndClipboardUnitTests(unittest.TestCase):
    """Verify pluggable window management & clipboard logic safely."""

    def test_window_manager_matching_priority_and_focus(self) -> None:
        fake_windows = FakeWindowManager()
        self.assertEqual(
            fake_windows.get_active_window_title(),
            "Visual Studio Code — ai-work-exp",
        )
        limited = fake_windows.list_windows(limit=2)
        self.assertEqual(len(limited), 2)
        self.assertTrue(limited[0]["active"])
        self.assertFalse(limited[1]["active"])

        # Exact case-insensitive match ("Chrome") beats substring ("Google Chrome — Docs")
        res_exact = fake_windows.focus_window("chrome")
        self.assertEqual(res_exact, {"ok": True, "title": "Chrome"})
        self.assertEqual(fake_windows.focused_hwnds[-1], 303)
        self.assertEqual(fake_windows.get_active_window_title(), "Chrome")

        # Cyrillic substring match
        res_cyr = fake_windows.focus_window("ЗАМЕТКИ")
        self.assertEqual(res_cyr, {"ok": True, "title": "Блокнот — заметки.txt"})
        self.assertEqual(fake_windows.focused_hwnds[-1], 404)

        # Missing & empty queries
        for query in ("nonexistent-app", "   "):
            self.assertEqual(
                fake_windows.focus_window(query),
                {"ok": False, "title": "", "not_executed": True},
            )
        self.assertEqual(fake_windows.focused_hwnds, [303, 404])

    def test_clipboard_get_max_chars_and_set(self) -> None:
        backing = ["Начальный текст 🚀 1234567890"]

        def _get() -> str:
            return backing[0]

        def _set(val: str) -> bool:
            backing[0] = val
            return True

        cb = bridge.WindowsClipboard(clipboard_get_fn=_get, clipboard_set_fn=_set)
        self.assertEqual(cb.clipboard_get(max_chars=9), "Начальный")
        self.assertTrue(cb.clipboard_set("Привет, Владик!"))
        self.assertEqual(cb.clipboard_get(), "Привет, Владик!")

    def test_win32_ui_tree_target_hwnd_does_not_reread_foreground(self) -> None:
        calls: list[tuple[str, Any]] = []

        class _FakeUser32:
            def GetForegroundWindow(self) -> int:
                calls.append(("GetForegroundWindow", None))
                return 999

            def EnumChildWindows(self, hwnd: int, _cb: Any, _lparam: int) -> int:
                calls.append(("EnumChildWindows", hwnd))
                return 1

            def IsWindowVisible(self, _hwnd: int) -> int:
                return 1

            def GetWindowRect(self, _hwnd: int, rect_ptr: Any) -> int:
                rect = ctypes.cast(rect_ptr, ctypes.POINTER(bridge.RECT)).contents
                rect.left = 10
                rect.top = 20
                rect.right = 210
                rect.bottom = 120
                return 1

            def GetClassNameW(self, _hwnd: int, buf: Any, _size: int) -> int:
                buf.value = "Button"
                return len("Button")

            def GetWindowLongW(self, _hwnd: int, _index: int) -> int:
                return 0

            def GetWindowTextLengthW(self, _hwnd: int) -> int:
                return len("Save")

            def GetWindowTextW(self, _hwnd: int, buf: Any, _size: int) -> int:
                buf.value = "Save"
                return len("Save")

        mgr = bridge.WindowsWindowManager(
            get_active_window_title_fn=lambda: "App",
            list_windows_fn=lambda _limit: [
                {"hwnd": 777, "title": "App", "active": True}
            ],
            focus_hwnd_fn=lambda _hwnd: True,
        )
        mgr._user32 = _FakeUser32()
        nodes = mgr.enumerate_ui_tree(1920, 1080, target_hwnd=777)
        self.assertEqual(
            calls,
            [("EnumChildWindows", 777)],
        )
        self.assertTrue(nodes)
        self.assertFalse(any(name == "GetForegroundWindow" for name, _ in calls))

    def test_window_manager_win32_restores_minimized_window_before_focus(self) -> None:
        calls: list[tuple[str, Any]] = []

        class _FakeUser32:
            def IsIconic(self, hwnd: int) -> int:
                calls.append(("IsIconic", hwnd))
                return 1

            def ShowWindow(self, hwnd: int, cmd: int) -> int:
                calls.append(("ShowWindow", (hwnd, cmd)))
                return 1

            def SetForegroundWindow(self, hwnd: int) -> int:
                calls.append(("SetForegroundWindow", hwnd))
                return 1

            def BringWindowToTop(self, hwnd: int) -> int:
                calls.append(("BringWindowToTop", hwnd))
                return 1

        mgr = bridge.WindowsWindowManager(
            get_active_window_title_fn=lambda: "",
            list_windows_fn=lambda _limit: [
                {"hwnd": 777, "title": "Minimized App — Report", "active": False}
            ],
        )
        mgr._user32 = _FakeUser32()
        res = mgr.focus_window("report")
        self.assertEqual(res, {"ok": True, "title": "Minimized App — Report"})
        self.assertEqual(
            calls,
            [
                ("IsIconic", 777),
                ("ShowWindow", (777, bridge.SW_RESTORE)),
                ("SetForegroundWindow", 777),
            ],
        )

    def test_clipboard_win32_utf16_roundtrip_and_always_closes(self) -> None:
        state: dict[str, Any] = {
            "open": False,
            "close_count": 0,
            "unlock_count": 0,
            "freed": [],
            "allocs": {},
            "next_handle": 1000,
            "clip_handle": 0,
            "fail_set_data": False,
            "exclude": False,
            "history_handle": 0,
            "formats_read": [],
        }

        class _FakeUser32:
            def OpenClipboard(self, _hwnd: int) -> int:
                state["open"] = True
                return 1

            def CloseClipboard(self) -> int:
                state["open"] = False
                state["close_count"] += 1
                return 1

            def EmptyClipboard(self) -> int:
                state["clip_handle"] = 0
                return 1

            def IsClipboardFormatAvailable(self, fmt: int) -> int:
                if fmt == 100:
                    return int(state["exclude"])
                if fmt == 101:
                    return int(bool(state["history_handle"]))
                return 1 if (fmt == bridge.CF_UNICODETEXT and state["clip_handle"]) else 0

            def RegisterClipboardFormatW(self, name: str) -> int:
                return {
                    "ExcludeClipboardContentFromMonitorProcessing": 100,
                    "CanIncludeInClipboardHistory": 101,
                }[name]

            def GetClipboardData(self, fmt: int) -> int:
                assert state["open"]
                state["formats_read"].append(fmt)
                if fmt == 101:
                    return state["history_handle"]
                return state["clip_handle"] if fmt == bridge.CF_UNICODETEXT else 0

            def SetClipboardData(self, fmt: int, handle: int) -> int:
                if state["fail_set_data"] or fmt != bridge.CF_UNICODETEXT:
                    return 0
                state["clip_handle"] = handle
                return handle

        class _FakeKernel32:
            def GlobalAlloc(self, flags: int, size: int) -> int:
                assert flags == bridge.GMEM_MOVEABLE
                h = state["next_handle"]
                state["next_handle"] += 1
                state["allocs"][h] = ctypes.create_string_buffer(size)
                return h

            def GlobalLock(self, handle: int) -> int:
                buf = state["allocs"].get(handle)
                return ctypes.addressof(buf) if buf is not None else 0

            def GlobalUnlock(self, _handle: int) -> int:
                state["unlock_count"] += 1
                return 1

            def GlobalFree(self, handle: int) -> int:
                state["freed"].append(handle)
                state["allocs"].pop(handle, None)
                return 0

            def GlobalSize(self, handle: int) -> int:
                buf = state["allocs"].get(handle)
                return len(buf) if buf is not None else 0

        cb = bridge.WindowsClipboard(
            clipboard_get_fn=lambda: "", clipboard_set_fn=lambda _t: True
        )
        cb._clipboard_get_fn = None
        cb._clipboard_set_fn = None
        cb._user32 = _FakeUser32()
        cb._kernel32 = _FakeKernel32()

        sample = "Привет, Владик! 🚀"
        self.assertTrue(cb.clipboard_set(sample))
        self.assertFalse(state["open"])
        self.assertEqual(state["close_count"], 1)
        self.assertEqual(state["unlock_count"], 1)
        self.assertEqual(state["freed"], [])

        # Read full and truncated UTF-16, including an astral code point.
        self.assertEqual(cb.clipboard_get(max_chars=8000), sample)
        self.assertEqual(cb.clipboard_get(max_chars=6), "Привет")
        self.assertFalse(state["open"])
        self.assertEqual(state["close_count"], 3)
        self.assertEqual(state["unlock_count"], 3)

        state["exclude"] = True
        state["formats_read"].clear()
        self.assertEqual(cb.read_clipboard(100), ("", True))
        self.assertEqual(state["formats_read"], [])
        self.assertFalse(state["open"])

        state["exclude"] = False
        state["history_handle"] = 42
        state["allocs"][42] = ctypes.create_string_buffer(struct.pack("<I", 0))
        self.assertEqual(cb.read_clipboard(100), ("", True))
        self.assertEqual(state["formats_read"], [101])
        self.assertFalse(state["open"])
        state["allocs"][42] = ctypes.create_string_buffer(struct.pack("<I", 1))
        self.assertEqual(cb.read_clipboard(100), (sample, False))

        # On SetClipboardData failure, hMem must be GlobalFree'd and clipboard closed
        state["fail_set_data"] = True
        self.assertFalse(cb.clipboard_set("fail case"))
        self.assertFalse(state["open"])
        self.assertEqual(len(state["freed"]), 1)
        self.assertEqual(state["close_count"], 7)

        with mock.patch.object(cb, "_open_clipboard_with_retry", return_value=False):
            self.assertEqual(cb.read_clipboard(100), ("", False))
            with self.assertRaises(OSError):
                cb.read_clipboard_checked(100)


class PcBridgeCommandUnitTests(unittest.IsolatedAsyncioTestCase):
    """Verify new autonomous agent RPC handlers directly without opening sockets."""

    async def asyncSetUp(self) -> None:
        self.fake_input = FakeInputController(width=1920, height=1080)
        self.fake_windows = FakeWindowManager()
        self.fake_clipboard = FakeClipboard(initial="Текст из Windows")
        self.capturer = bridge.ScreenCapturer(
            max_width=640,
            quality=65,
            draw_cursor=False,
            capture_fn=lambda: _make_fake_desktop_image(1280, 720),
            cursor_pos_fn=self.fake_input.get_cursor_pos,
        )
        self.keep_awake_calls: list[tuple[int, int]] = []
        self.keep_awake = bridge.KeepAwakeController(
            set_execution_state_fn=lambda flags: self.keep_awake_calls.append(
                (flags, threading.get_ident())
            )
            or bridge.ES_CONTINUOUS
        )
        self.server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            pin="123456",
            input_controller=self.fake_input,
            screen_capturer=self.capturer,
            window_manager=self.fake_windows,
            clipboard_manager=self.fake_clipboard,
            keep_awake_controller=self.keep_awake,
            host_name="UNIT-PC",
        )
        self.ws = _FakeWebSocket()
        self.session = bridge._ClientSession(
            ws=self.ws,  # type: ignore[arg-type]
            client_name="Vladik",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
        )

    async def test_observations_reject_malformed_ids_before_platform_calls(self) -> None:
        with (
            mock.patch.object(self.fake_windows, "get_foreground_window_snapshot") as foreground,
            mock.patch.object(self.fake_windows, "list_windows") as windows,
            mock.patch.object(self.capturer, "capture_jpeg_async") as capture,
        ):
            for command in ("list_windows", "screenshot"):
                for bad_id in (None, 9, "", "two words", "x" * 65, "line\n", "окно"):
                    with self.subTest(command=command, request_id=bad_id):
                        await self.server._handle_command(
                            self.session, {"type": command, "request_id": bad_id}
                        )
            foreground.assert_not_called()
            windows.assert_not_called()
            capture.assert_not_awaited()
        self.assertEqual(self.ws.sent_json, [])

    async def test_window_proof_requires_stable_foreground_and_process_policy(self) -> None:
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("private-app.exe",)
        )
        command = {"type": "list_windows", "request_id": "windows-7"}
        with mock.patch.object(
            self.fake_windows, "get_foreground_window_snapshot",
            return_value=(101, "Notes", "private-app.exe"),
        ):
            await self.server._handle_command(self.session, command)
        blocked = self.ws.sent_json[-1]
        self.assertEqual(blocked["type"], "windows_result")
        self.assertEqual(blocked["request_id"], "windows-7")
        self.assertEqual(blocked["active_window"], "")
        self.assertNotIn(101, [window["hwnd"] for window in blocked["windows"]])

        with mock.patch.object(
            self.fake_windows, "get_foreground_window_snapshot",
            side_effect=[(101, "Notes", "editor.exe"), (202, "Notes", "editor.exe")],
        ):
            await self.server._handle_command(self.session, command)
        moved = self.ws.sent_json[-1]
        self.assertEqual(moved["request_id"], "windows-7")
        self.assertEqual(moved["active_window"], "")
        self.assertEqual(len(moved["windows"]), 4)
        self.assertFalse(any(window["active"] for window in moved["windows"]))

    async def test_screenshot_discards_bytes_when_foreground_moves_during_capture(self) -> None:
        with mock.patch.object(
            self.fake_windows, "get_foreground_window_snapshot",
            side_effect=[(101, "Notes", "editor.exe"), (202, "Notes", "editor.exe")],
        ):
            await self.server._handle_command(
                self.session, {"type": "screenshot", "request_id": "frame-7"}
            )
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "screenshot_result", "ok": False, "request_id": "frame-7",
        })

        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("private-app.exe",)
        )
        with (
            mock.patch.object(
                self.fake_windows, "get_foreground_window_snapshot",
                return_value=(101, "Notes", "private-app.exe"),
            ),
            mock.patch.object(self.capturer, "capture_jpeg_async") as capture,
        ):
            await self.server._handle_command(
                self.session, {"type": "screenshot", "request_id": "frame-8"}
            )
            capture.assert_not_awaited()
        denied = self.ws.sent_json[-1]
        self.assertEqual(
            (denied["type"], denied["code"], denied["command"], denied["request_id"]),
            ("error", "policy_blocked", "screenshot", "frame-8"),
        )

    async def test_observation_failures_are_correlated_and_untitled_desktop_is_capturable(self) -> None:
        with mock.patch.object(self.fake_windows, "list_windows", side_effect=OSError()):
            await self.server._handle_command(
                self.session, {"type": "list_windows", "request_id": "windows-failed"}
            )
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "windows_result", "ok": False, "active_window": "",
            "windows": [], "request_id": "windows-failed",
        })

        with mock.patch.object(self.capturer, "capture_jpeg_async", side_effect=OSError()):
            await self.server._handle_command(
                self.session, {"type": "screenshot", "request_id": "frame-failed"}
            )
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "screenshot_result", "ok": False, "request_id": "frame-failed",
        })

        with mock.patch.object(
            self.fake_windows, "get_foreground_window_snapshot", return_value=(0, "", ""),
        ):
            await self.server._handle_command(
                self.session, {"type": "screenshot", "request_id": "empty-desktop"}
            )
        screenshot = self.ws.sent_json[-1]
        self.assertEqual(screenshot["request_id"], "empty-desktop")
        self.assertEqual(screenshot["active_window"], "")
        self.assertTrue(base64.b64decode(screenshot["jpeg_b64"]))

    async def test_system_requests_reject_malformed_ids_before_platform_calls(self) -> None:
        with (
            mock.patch.object(self.server.health_collector, "collect") as collect,
            mock.patch.object(self.server, "power_runner") as run,
        ):
            for command in ("get_system_health", "power_action"):
                for bad_id in (None, 9, "", "with space", "a" * 65):
                    with self.subTest(command=command, request_id=bad_id):
                        await self.server._handle_command(self.session, {
                            "type": command, "request_id": bad_id,
                            "action": "lock", "confirmed": True,
                        })
            collect.assert_not_called()
            run.assert_not_called()
        self.assertEqual(self.ws.sent_json, [])

    async def test_health_replies_are_distinct_from_untagged_pushes(self) -> None:
        sample = {"cpu_percent": 25.0}
        with mock.patch.object(self.server.health_collector, "collect", return_value=sample):
            await self.server._push_system_health_once(self.session)
            await self.server._handle_command(
                self.session, {"type": "get_system_health", "request_id": "status-4"}
            )
            await self.server._handle_command(self.session, {"type": "get_system_health"})
        self.assertEqual(self.ws.sent_json, [
            {"type": "system_health", **sample},
            {"type": "system_health", **sample, "request_id": "status-4"},
            {"type": "system_health", **sample},
        ])
        with (
            mock.patch.object(self.server.health_collector, "collect", side_effect=OSError()),
            self.assertLogs(bridge.logger, level="WARNING"),
        ):
            await self.server._handle_command(
                self.session, {"type": "get_system_health", "request_id": "status-5"}
            )
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "system_health_error", "message": "System health is unavailable.",
            "request_id": "status-5",
        })

    async def test_power_reply_marks_only_pre_runner_refusals_as_not_executed(self) -> None:
        with mock.patch.object(self.server, "power_runner", return_value=(True, "Accepted")) as run:
            command = {"type": "power_action", "action": "lock", "request_id": "power-1"}
            for request, message in (
                ({**command, "confirmed": "true"}, "Confirmation required."),
                ({**command, "action": "unsupported", "confirmed": True}, "Unsupported power action."),
            ):
                await self.server._handle_command(self.session, request)
                self.assertEqual(self.ws.sent_json[-1], {
                    "type": "power_action_result", "action": request["action"],
                    "ok": False, "message": message, "request_id": "power-1", "not_executed": True,
                })

            confirmed = {**command, "confirmed": True, "request_id": "power-2"}
            self.session.security_policy = bridge.ServerSecurityPolicy(
                blocked_apps=("visual studio",)
            )
            await self.server._handle_command(self.session, confirmed)
            self.assertEqual(self.ws.sent_json[-1], {
                "type": "power_action_result", "action": "lock", "ok": False,
                "code": "policy_blocked", "message": "policy_blocked",
                "request_id": "power-2", "not_executed": True,
            })
            run.assert_not_called()

            self.session.security_policy = None
            await self.server._handle_command(
                self.session, {**confirmed, "request_id": "power-3"}
            )
            run.assert_called_once_with("lock")
            self.assertEqual(self.ws.sent_json[-1], {
                "type": "power_action_result", "action": "lock", "ok": True,
                "message": "Accepted", "request_id": "power-3",
            })

            run.return_value = (False, "Runner returned failure")
            await self.server._handle_command(
                self.session, {**confirmed, "request_id": "power-4"}
            )
            self.assertEqual(self.ws.sent_json[-1], {
                "type": "power_action_result", "action": "lock", "ok": False,
                "message": "Runner returned failure", "request_id": "power-4",
            })

            run.side_effect = RuntimeError("C:\\Users\\secret\\internal.dll exploded")
            await self.server._handle_command(
                self.session, {**confirmed, "request_id": "power-5"}
            )
            self.assertEqual(self.ws.sent_json[-1], {
                "type": "power_action_result", "action": "lock", "ok": False,
                "message": "Power action failed.", "request_id": "power-5",
            })
            run.side_effect = None

            await self.server._handle_command(
                self.session, {"type": "power_action", "action": "lock"}
            )
            self.assertEqual(self.ws.sent_json[-1], {
                "type": "power_action_result", "action": "lock", "ok": False,
                "message": "Confirmation required.",
            })
            self.assertEqual(
                run.call_args_list,
                [mock.call("lock"), mock.call("lock"), mock.call("lock")],
            )

    def test_sanitize_client_name_and_bounded_vault_mesh_locks(self) -> None:
        self.assertEqual(
            self.server._sanitize_client_name("\x1b[31mPhone\x00\n\r\t-1\x1b[0m"),
            "Phone-1",
        )
        self.assertEqual(
            self.server._sanitize_client_name("\x1b[2J\x07  "),
            "Телефон",
        )
        self.server._vault_mesh_max_locks = 4
        self.server._vault_mesh_locks.clear()
        for i in range(10):
            self.server._get_vault_mesh_lock(f"proj_{i}")
        self.assertLessEqual(len(self.server._vault_mesh_locks), 4)

    async def test_desktop_request_ids_are_echoed_on_success(self) -> None:
        commands = [
            ({"type": "focus_window", "title": "Chrome"},
             {"type": "focus_result", "ok": True, "title": "Chrome"}),
            ({"type": "clipboard_set", "text": "sample"},
             {"type": "clipboard_set_ok", "ok": True}),
            ({"type": "clipboard_get", "max_chars": 3},
             {"type": "clipboard_result", "text": "sam"}),
        ]
        for request_id, (command, reply) in zip(("x" * 64, "Set.2_A-1", "read-3"), commands):
            with self.subTest(command=command["type"]):
                await self.server._handle_command(
                    self.session, {**command, "request_id": request_id}
                )
                self.assertEqual(self.ws.sent_json[-1], {**reply, "request_id": request_id})
        self.assertEqual(self.fake_windows.focused_hwnds, [303])
        self.assertEqual(self.fake_clipboard.set_calls, ["sample"])

    async def test_desktop_commands_drop_malformed_ids_before_input(self) -> None:
        with mock.patch.object(self.server, "_run_input") as run_input:
            for command in ("focus_window", "clipboard_get", "clipboard_set"):
                for request_id in (None, True, 9, [], "", "x" * 65, "a\n", "a b", "ѫ"):
                    with self.subTest(command=command, request_id=request_id):
                        await self.server._handle_command(
                            self.session,
                            {
                                "type": command, "request_id": request_id,
                                "title": "Chrome", "text": "sample", "paste": True,
                            },
                        )
            run_input.assert_not_awaited()
        self.assertEqual(self.ws.sent_json, [])
        self.assertEqual(self.fake_windows.focused_hwnds, [])
        self.assertEqual(self.fake_clipboard.set_calls, [])
        self.assertEqual(self.fake_input.events, [])

    async def test_desktop_policy_errors_echo_the_command_and_id(self) -> None:
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("visual studio",)
        )
        for command in ("focus_window", "clipboard_get", "clipboard_set"):
            with self.subTest(command=command):
                await self.server._handle_command(
                    self.session, {"type": command, "request_id": "denied-1", "title": "Chrome"}
                )
                self.assertEqual(self.ws.sent_json[-1], {
                    "type": "error", "code": "policy_blocked", "command": command,
                    "message": "Input blocked by the session security policy.",
                    "request_id": "denied-1",
                })

        self.session.security_policy = None
        paste = {"type": "clipboard_set", "text": "sample", "paste": True}
        legacy_error = {
            "type": "error", "code": "terminal_paste_blocked",
            "message": "Pasting into a terminal requires confirmation.",
        }
        with mock.patch.object(self.fake_windows, "get_active_window_title", return_value="Windows Terminal"):
            await self.server._handle_command(self.session, paste)
            self.assertEqual(self.ws.sent_json[-1], legacy_error)
            await self.server._handle_command(self.session, {**paste, "request_id": "paste-1"})
            self.assertEqual(self.ws.sent_json[-1], {
                **legacy_error, "command": "clipboard_set", "request_id": "paste-1",
            })
        self.assertEqual(self.fake_windows.focused_hwnds, [])
        self.assertEqual(self.fake_clipboard.set_calls, [])
        self.assertEqual(self.fake_input.events, [])

    async def test_desktop_replies_distinguish_no_execution_from_a_failed_attempt(self) -> None:
        missing = {"type": "focus_window", "title": "No matching window"}
        focus_failure = {"type": "focus_result", "ok": False, "title": ""}
        await self.server._handle_command(self.session, missing)
        self.assertEqual(self.ws.sent_json[-1], focus_failure)
        await self.server._handle_command(self.session, {**missing, "request_id": "missing"})
        self.assertEqual(self.ws.sent_json[-1], {
            **focus_failure, "request_id": "missing", "not_executed": True,
        })
        self.assertEqual(self.fake_windows.focused_hwnds, [])

        with mock.patch.object(self.fake_windows, "_activate_hwnd", return_value=False) as activate:
            await self.server._handle_command(
                self.session, {"type": "focus_window", "title": "Chrome", "request_id": "focus-1"}
            )
            activate.assert_called_once_with(303)
        self.assertEqual(self.ws.sent_json[-1], {
            **focus_failure, "title": "Chrome", "request_id": "focus-1",
        })

        self.fake_clipboard.fail_set = True
        await self.server._handle_command(
            self.session, {"type": "clipboard_set", "text": "sample", "request_id": "set-1"}
        )
        self.assertEqual(self.fake_clipboard.set_calls, ["sample"])
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "clipboard_set_ok", "ok": False, "request_id": "set-1",
        })

    async def test_tagged_clipboard_read_separates_failure_empty_and_protected(self) -> None:
        command = {"type": "clipboard_get"}
        empty = {"type": "clipboard_result", "text": ""}
        self.fake_clipboard.text = ""
        await self.server._handle_command(self.session, {**command, "request_id": "empty"})
        self.assertEqual(self.ws.sent_json[-1], {**empty, "request_id": "empty"})

        with mock.patch.object(self.fake_clipboard, "clipboard_get", side_effect=OSError):
            await self.server._handle_command(self.session, command)
            self.assertEqual(self.ws.sent_json[-1], empty)
            await self.server._handle_command(self.session, {**command, "request_id": "failed"})
            self.assertEqual(self.ws.sent_json[-1], {**empty, "request_id": "failed", "ok": False})

        with mock.patch.object(
            self.fake_clipboard, "read_clipboard", return_value=("protected test text", True),
            create=True,
        ):
            await self.server._handle_command(self.session, {**command, "request_id": "protected"})
        self.assertEqual(self.ws.sent_json[-1], {
            "type": "clipboard_content", "text": "", "truncated": False,
            "blocked_secret": True, "request_id": "protected",
        })

    async def test_odp_confirm_replies_with_boolean_without_file_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.server.odp_store = bridge.OdpSandboxFileStore(Path(directory))
            payload = b"content stays at the Bridge"
            digest = hashlib.sha256(payload).hexdigest()
            target = Path(directory) / "report.txt"
            target.write_bytes(payload)
            request = {
                "type": "file_confirm", "request_id": "confirm-1",
                "name": target.name, "sha256": digest,
            }
            await self.server._handle_command(self.session, {**request, "request_id": ["malformed"]})
            self.assertEqual(self.ws.sent_json, [])
            await self.server._handle_command(self.session, request)
            await self.server._handle_command(self.session, {**request, "sha256": "a" * 64})
            self.assertEqual(self.ws.sent_json, [
                {"type": "file_confirm_result", "request_id": "confirm-1", "ok": True},
                {"type": "file_confirm_result", "request_id": "confirm-1", "ok": False},
            ])
            self.assertEqual(self.ws.sent_bytes, [])
            self.assertEqual(target.read_bytes(), payload)

    async def test_drag_rpc_tracks_and_clears_pressed_buttons(self) -> None:
        observed_pressed: list[set[str]] = []
        orig_drag = self.fake_input.drag

        def tracking_drag(*args: Any, **kwargs: Any) -> tuple[float, float]:
            observed_pressed.append(set(self.session.pressed_buttons))
            return orig_drag(*args, **kwargs)

        self.fake_input.drag = tracking_drag  # type: ignore[method-assign]
        await self.server._handle_command(
            self.session,
            {
                "type": "drag",
                "x1": 0.2,
                "y1": 0.1,
                "x2": 0.6,
                "y2": 0.4,
                "button": "left",
                "steps": 18,
                "duration_ms": 260,
            },
        )
        self.assertEqual(observed_pressed, [{"left"}])
        self.assertEqual(self.session.pressed_buttons, set())
        self.assertIn(
            (
                "drag",
                {
                    "x1": 0.2,
                    "y1": 0.1,
                    "x2": 0.6,
                    "y2": 0.4,
                    "button": "left",
                    "steps": 18,
                    "duration_ms": 260,
                },
            ),
            self.fake_input.events,
        )
        self.assertEqual(self.ws.sent_json[-1]["type"], "cursor")

    async def test_failed_drag_release_stays_tracked_for_disconnect(self) -> None:
        command = {"type": "drag", "button": "left", "seq": 7}
        with mock.patch.object(self.fake_input, "drag", return_value=False):
            await self.server._handle_command(self.session, command)
        self.assertEqual(self.session.pressed_buttons, {"left"})
        self.assertEqual(self.session.last_pointer_seq, 0)
        self.assertEqual(self.ws.sent_json, [])

        await self.server._cleanup_session(self.session, None)
        self.assertIn(
            ("release_all_inputs", {"buttons": ["left"]}), self.fake_input.events
        )
        self.assertFalse(self.session.pressed_buttons)

    async def test_blocked_drag_preserves_only_previously_held_buttons(self) -> None:
        self.session.pressed_buttons.add("left")
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("notepad",)
        )
        with mock.patch.object(
            self.fake_windows, "get_active_window_title", return_value="Notepad"
        ):
            for button in ("left", "right"):
                await self.server._handle_command(
                    self.session, {"type": "drag", "button": button}
                )
        self.assertEqual(self.session.pressed_buttons, {"left"})
        self.assertEqual(self.fake_input.events, [])
        self.assertEqual(
            [message["code"] for message in self.ws.sent_json],
            ["policy_blocked", "policy_blocked"],
        )

    async def test_cancelled_input_keeps_lock_until_native_worker_exits(self) -> None:
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        followup_entered = asyncio.Event()
        finish = threading.Event()

        def delayed_input() -> None:
            loop.call_soon_threadsafe(entered.set)
            finish.wait(3)

        def followup_input() -> None:
            loop.call_soon_threadsafe(followup_entered.set)

        active = asyncio.create_task(self.server._run_input(delayed_input))
        followup = None
        try:
            await asyncio.wait_for(entered.wait(), 1)
            active.cancel()
            followup = asyncio.create_task(self.server._run_input(followup_input))
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(followup_entered.wait(), 0.1)
        finally:
            finish.set()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(active, 2)
            if followup is not None:
                await asyncio.wait_for(followup, 2)
        self.assertTrue(followup_entered.is_set())

    async def test_websocket_disconnect_releases_an_active_linux_drag(self) -> None:
        class PeerWebSocket(_FakeWebSocket):
            def __init__(self) -> None:
                super().__init__()
                self.messages: asyncio.Queue[Any] = asyncio.Queue()

            async def prepare(self, _request: Any) -> None:
                pass

            async def receive(self) -> Any:
                return await self.messages.get()

            def __aiter__(self) -> PeerWebSocket:
                return self

            async def __anext__(self) -> Any:
                return await self.receive()

            async def close(self) -> None:
                self.closed = True

        loop = asyncio.get_running_loop()
        pressed = asyncio.Event()
        calls: list[str] = []

        def runner(args: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            command = args[1]
            calls.append(command)
            if command == "mousedown":
                loop.call_soon_threadsafe(pressed.set)
            return subprocess.CompletedProcess(args, 0, stdout="1920 1080")

        self.server.input_controller = bridge.LinuxInputController(runner=runner)
        peer = PeerWebSocket()
        request = types.SimpleNamespace(
            headers=mock.Mock(
                get=lambda name: "127.0.0.1:8765" if name == "Host" else None,
                getall=lambda *_args: [],
            ),
            remote="127.0.0.1",
            transport=None,
            secure=False,
        )
        for data in (
            {"type": "auth", "pin": self.server.pin},
            {"type": "drag", "button": "left", "x2": 0.8, "steps": 1, "duration_ms": 2800},
        ):
            peer.messages.put_nowait(types.SimpleNamespace(
                type=WSMsgType.TEXT, data=json.dumps(data)
            ))

        with (
            mock.patch.object(bridge.web, "WebSocketResponse", return_value=peer),
            mock.patch.object(self.server, "_stream_loop", new_callable=mock.AsyncMock),
        ):
            task = asyncio.create_task(self.server._handle_ws(request))
            try:
                await asyncio.wait_for(pressed.wait(), 1)
                peer.messages.put_nowait(types.SimpleNamespace(
                    type=WSMsgType.TEXT,
                    data=json.dumps({"type": "drag", "button": "right"}),
                ))
                peer.messages.put_nowait(types.SimpleNamespace(type=WSMsgType.CLOSE))
                self.assertIs(await asyncio.wait_for(asyncio.shield(task), 1), peer)
            finally:
                if not task.done():
                    peer.messages.put_nowait(types.SimpleNamespace(type=WSMsgType.CLOSE))
                    await asyncio.wait_for(task, 4)

        self.assertTrue(peer.closed)
        self.assertEqual(calls.count("mousemove"), 1)
        self.assertEqual(calls.count("mousedown"), 1)
        self.assertIn("mouseup", calls)
        self.assertEqual(self.server._clients, set())

    async def test_abort_rejects_malformed_ids_before_any_release(self) -> None:
        self.session.pressed_buttons.add("left")
        self.session.had_input = True
        with mock.patch.object(self.fake_input, "release_all_inputs") as release:
            for bad_id in (None, 4, "", "with space", "x" * 65):
                await self.server._handle_command(
                    self.session, {"type": "abort_input", "request_id": bad_id}
                )
        release.assert_not_called()
        self.assertEqual(self.ws.sent_json, [])
        self.assertEqual(self.session.pressed_buttons, {"left"})
        self.assertTrue(self.session.had_input)

    async def test_failed_mouse_up_keeps_button_for_disconnect_cleanup(self) -> None:
        await self.server._handle_command(
            self.session, {"type": "mouse_down", "button": "left"}
        )
        with mock.patch.object(self.fake_input, "mouse_up", return_value=False) as release:
            await self.server._handle_command(
                self.session, {"type": "mouse_up", "button": "left"}
            )
        release.assert_called_once_with("left")
        self.assertEqual(self.session.pressed_buttons, {"left"})

        await self.server._cleanup_session(self.session, None)
        self.assertIn(
            ("release_all_inputs", {"buttons": ["left"]}), self.fake_input.events
        )
        self.assertFalse(self.session.pressed_buttons)
        self.assertFalse(self.session.had_input)

    async def test_failed_abort_preserves_held_input_for_disconnect_cleanup(self) -> None:
        self.session.pressed_buttons.update({"right", "left"})
        self.session.had_input = True
        with mock.patch.object(
            self.fake_input, "release_all_inputs",
            side_effect=[None, False, OSError("release failed"), True],
        ) as release:
            for index in range(3):
                request_id = f"abort-{index}"
                await self.server._handle_command(
                    self.session, {"type": "abort_input", "request_id": request_id}
                )
                self.assertEqual(self.ws.sent_json[-1], {
                    "type": "abort_ok", "ok": False, "request_id": request_id,
                })
                self.assertEqual(self.session.pressed_buttons, {"right", "left"})
                self.assertTrue(self.session.had_input)
            await self.server._cleanup_session(self.session, None)
            self.assertEqual(release.call_args_list, [
                mock.call(), mock.call(), mock.call(), mock.call(buttons=["left", "right"]),
            ])
        self.assertEqual(self.session.pressed_buttons, set())
        self.assertFalse(self.session.had_input)

    async def test_abort_releases_mouse_only_adapter_without_claiming_success(self) -> None:
        self.session.pressed_buttons.add("right")
        self.session.had_input = True
        mouse_up = mock.Mock()
        self.server.input_controller = types.SimpleNamespace(mouse_up=mouse_up)
        await self.server._handle_command(self.session, {"type": "abort_input"})
        self.assertEqual(mouse_up.call_args_list, [
            mock.call("left"), mock.call("right"), mock.call("middle"),
        ])
        self.assertEqual(self.ws.sent_json[-1], {"type": "abort_ok", "ok": False})
        self.assertEqual(self.session.pressed_buttons, {"right"})
        self.assertTrue(self.session.had_input)

    async def test_disconnect_can_release_with_an_adapter_without_a_button_parameter(self) -> None:
        calls = []

        def release() -> bool:
            calls.append("release")
            return True

        self.session.pressed_buttons.add("left")
        self.session.had_input = True
        self.server.input_controller = types.SimpleNamespace(release_all_inputs=release)
        await self.server._cleanup_session(self.session, None)
        self.assertEqual(calls, ["release"])
        self.assertEqual(self.session.pressed_buttons, set())
        self.assertFalse(self.session.had_input)

    async def test_abort_input_windows_clipboard_and_grid_screenshot_rpcs(self) -> None:
        # Hold button then abort_input
        await self.server._handle_command(
            self.session, {"type": "mouse_down", "button": "left"}
        )
        self.assertIn("left", self.session.pressed_buttons)

        await self.server._handle_command(self.session, {"type": "abort_input"})
        self.assertEqual(self.session.pressed_buttons, set())
        self.assertFalse(self.session.had_input)
        self.assertEqual(self.ws.sent_json[-1], {"type": "abort_ok"})
        self.assertIn(
            ("release_all_inputs", {"buttons": ["left", "right", "middle"]}),
            self.fake_input.events,
        )

        # list_windows
        await self.server._handle_command(self.session, {"type": "list_windows"})
        win_reply = self.ws.sent_json[-1]
        self.assertNotIn("request_id", win_reply)
        self.assertEqual(win_reply["type"], "windows_result")
        self.assertEqual(
            win_reply["active_window"], "Visual Studio Code — ai-work-exp"
        )
        self.assertEqual(len(win_reply["windows"]), 4)

        # focus_window
        await self.server._handle_command(
            self.session, {"type": "focus_window", "title": "Блокнот"}
        )
        focus_reply = self.ws.sent_json[-1]
        self.assertEqual(
            focus_reply,
            {"type": "focus_result", "ok": True, "title": "Блокнот — заметки.txt"},
        )

        # clipboard_get
        await self.server._handle_command(self.session, {"type": "clipboard_get"})
        self.assertEqual(
            self.ws.sent_json[-1],
            {"type": "clipboard_result", "text": "Текст из Windows"},
        )

        # clipboard_set with paste=True -> sets clipboard AND runs Ctrl+V
        await self.server._handle_command(
            self.session,
            {"type": "clipboard_set", "text": "Вставить это!", "paste": True},
        )
        self.assertEqual(
            self.ws.sent_json[-1], {"type": "clipboard_set_ok", "ok": True}
        )
        self.assertEqual(self.fake_clipboard.text, "Вставить это!")
        self.assertIn(("hotkey", {"keys": ["ctrl", "v"]}), self.fake_input.events)

        # screenshot with grid=True, custom max_width & quality
        self.fake_input.move_abs(0.3, 0.7)
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "grid": True, "max_width": 960, "quality": 70},
        )
        shot = self.ws.sent_json[-1]
        self.assertEqual(shot["type"], "screenshot_result")
        self.assertNotIn("request_id", shot)
        self.assertEqual(shot["width"], 960)
        self.assertEqual(shot["height"], 540)
        self.assertEqual(shot["active_window"], "Блокнот — заметки.txt")
        self.assertAlmostEqual(shot["cursor_x"], 0.3, places=3)
        self.assertAlmostEqual(shot["cursor_y"], 0.7, places=3)
        raw_jpeg = base64.b64decode(shot["jpeg_b64"])
        self.assertTrue(raw_jpeg.startswith(b"\xff\xd8"))
        self.assertEqual(Image.open(io.BytesIO(raw_jpeg)).size, (960, 540))

    def _install_mutable_capturer(self, state: dict[str, Image.Image]) -> None:
        capturer = bridge.ScreenCapturer(
            max_width=640,
            quality=80,
            draw_cursor=False,
            capture_fn=lambda: state["img"].copy(),
        )
        self.server.screen_capturer = capturer

    async def test_screenshot_unchanged_response_omits_image_bytes(self) -> None:
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "max_width": 640, "quality": 80},
        )
        first = self.ws.sent_json[-1]
        self.assertEqual(first["type"], "screenshot_result")
        self.assertTrue(first["frame_sig"])
        self.assertFalse(first["unchanged"])
        self.assertFalse(first["is_roi"])
        self.assertGreater(len(base64.b64decode(first["jpeg_b64"])), 0)

        await self.server._handle_command(
            self.session,
            {
                "type": "screenshot",
                "max_width": 640,
                "quality": 80,
                "last_frame_sig": first["frame_sig"],
                "allow_roi": True,
            },
        )
        second = self.ws.sent_json[-1]
        self.assertEqual(second["type"], "screenshot_result")
        self.assertTrue(second["unchanged"])
        self.assertEqual(second["frame_sig"], first["frame_sig"])
        self.assertEqual(second["jpeg_b64"], "")
        self.assertNotIn("roi", second)
        self.assertFalse(second["is_roi"])

    async def test_screenshot_roi_crop_for_localized_change(self) -> None:
        base = _make_fake_desktop_image(1280, 720)
        state = {"img": base.copy()}
        self._install_mutable_capturer(state)
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "max_width": 640, "quality": 80},
        )
        first = self.ws.sent_json[-1]

        changed = base.copy()
        changed.paste(Image.new("RGB", (52, 52), (245, 245, 245)), (90, 90))
        state["img"] = changed
        await self.server._handle_command(
            self.session,
            {
                "type": "screenshot",
                "max_width": 640,
                "quality": 80,
                "last_frame_sig": first["frame_sig"],
                "allow_roi": True,
            },
        )
        roi_shot = self.ws.sent_json[-1]
        self.assertFalse(roi_shot["unchanged"])
        self.assertTrue(roi_shot["is_roi"])
        roi = roi_shot["roi"]
        self.assertTrue(0 <= roi["x0"] < roi["x1"] <= 1000)
        self.assertTrue(0 <= roi["y0"] < roi["y1"] <= 1000)
        raw_roi = base64.b64decode(roi_shot["jpeg_b64"])
        self.assertTrue(raw_roi.startswith(b"\xff\xd8"))
        self.assertGreater(roi_shot["full_bytes_estimate"], len(raw_roi))
        decoded = Image.open(io.BytesIO(raw_roi))
        self.assertLess(decoded.width, roi_shot["width"])
        self.assertLess(decoded.height, roi_shot["height"])

        # A mismatched reference signature must never produce a partial frame
        # against the wrong client-side baseline.
        wrong_sig = "0" * len(first["frame_sig"])
        await self.server._handle_command(
            self.session,
            {
                "type": "screenshot",
                "max_width": 640,
                "quality": 80,
                "last_frame_sig": wrong_sig,
                "allow_roi": True,
            },
        )
        mismatch = self.ws.sent_json[-1]
        self.assertFalse(mismatch["is_roi"])
        self.assertNotIn("roi", mismatch)

    async def test_screenshot_roi_falls_back_to_full_frame_over_35_percent(self) -> None:
        base = _make_fake_desktop_image(1280, 720)
        state = {"img": base.copy()}
        self._install_mutable_capturer(state)
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "max_width": 640, "quality": 80},
        )
        first = self.ws.sent_json[-1]

        changed = base.copy()
        changed.paste(Image.new("RGB", (760, 500), (245, 245, 245)), (240, 100))
        state["img"] = changed
        await self.server._handle_command(
            self.session,
            {
                "type": "screenshot",
                "max_width": 640,
                "quality": 80,
                "last_frame_sig": first["frame_sig"],
                "allow_roi": True,
            },
        )
        shot = self.ws.sent_json[-1]
        raw_jpeg = base64.b64decode(shot["jpeg_b64"])
        self.assertFalse(shot["unchanged"])
        self.assertFalse(shot["is_roi"])
        self.assertNotIn("roi", shot)
        self.assertEqual(len(raw_jpeg), shot["full_bytes_estimate"])
        self.assertEqual(Image.open(io.BytesIO(raw_jpeg)).size, (640, 360))

    async def test_screenshot_ui_tree_redacts_password_and_secure_foreground(self) -> None:
        self.fake_windows.ui_tree = [
            {"role": "button", "label": "Save", "x": 100, "y": 100, "w": 90, "h": 42},
            {"role": "edit", "label": "typed secret", "x": 100, "y": 160, "w": 220, "h": 36},
            {"role": "edit", "label": "password secret", "password": True, "x": 100, "y": 210, "w": 220, "h": 36},
            {"role": "button", "label": "Open banking.exe", "x": 100, "y": 270, "w": 180, "h": 42},
        ]
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("banking.exe",)
        )
        secure_state = {"secure": False}
        with mock.patch.object(
            self.server,
            "_desktop_state_snapshot",
            side_effect=lambda: {
                "secure_desktop": secure_state["secure"],
                "elevated_window": False,
                "bridge_elevated": False,
            },
        ):
            await self.server._handle_command(
                self.session,
                {"type": "screenshot", "include_ui_tree": True},
            )
            shot = self.ws.sent_json[-1]
            self.assertIn("ui_tree", shot)
            self.assertLessEqual(len(shot["ui_tree"]), bridge.UI_TREE_MAX_ELEMENTS)
            by_label_or_role = shot["ui_tree"]
            self.assertEqual(by_label_or_role[0]["label"], "Save")
            self.assertEqual(by_label_or_role[1]["label"], "")
            self.assertEqual(by_label_or_role[2]["label"], "")
            self.assertEqual(by_label_or_role[3]["label"], "")
            self.assertNotIn("password secret", json.dumps(shot))
            self.assertNotIn("typed secret", json.dumps(shot))
            self.assertNotIn("banking.exe", json.dumps(shot["ui_tree"]))
            self.assertEqual(self.fake_windows.ui_tree_redact_requests, [False])

            self.fake_windows.windows[0]["title"] = "Password Manager"
            await self.server._handle_command(
                self.session,
                {"type": "screenshot", "include_ui_tree": True},
            )
            password_shot = self.ws.sent_json[-1]
            self.assertTrue(password_shot["ui_tree"])
            self.assertTrue(all(node["label"] == "" for node in password_shot["ui_tree"]))
            self.assertEqual(self.fake_windows.ui_tree_redact_requests[-1], True)

            secure_state["secure"] = True
            enum_calls = len(self.fake_windows.ui_tree_redact_requests)
            await self.server._handle_command(
                self.session,
                {"type": "screenshot", "include_ui_tree": True},
            )
            secure_shot = self.ws.sent_json[-1]
            self.assertEqual(secure_shot["ui_tree"], [])
            self.assertEqual(len(self.fake_windows.ui_tree_redact_requests), enum_calls)

    async def test_ui_tree_uses_authoritative_hwnd_and_discards_focus_switch(self) -> None:
        self.fake_windows.ui_tree = [
            {"role": "button", "label": "Save", "x": 100, "y": 100, "w": 90, "h": 42},
        ]
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "include_ui_tree": True},
        )
        stable_shot = self.ws.sent_json[-1]
        self.assertEqual(stable_shot["ui_tree"][0]["label"], "Save")
        self.assertEqual(self.fake_windows.ui_tree_target_hwnds[-1], 101)

        self.fake_windows.windows[1]["title"] = self.fake_windows.windows[0]["title"]
        original_enumerate = self.fake_windows.enumerate_ui_tree

        def switching_enumerator(
            screen_width: int,
            screen_height: int,
            max_items: int = 40,
            redact_text: bool = False,
            target_hwnd: Optional[int] = None,
        ) -> list[dict[str, Any]]:
            nodes = original_enumerate(
                screen_width,
                screen_height,
                max_items,
                redact_text,
                target_hwnd=target_hwnd,
            )
            self.fake_windows._activate_hwnd(202)
            return nodes

        self.fake_windows.enumerate_ui_tree = switching_enumerator  # type: ignore[method-assign]
        await self.server._handle_command(
            self.session,
            {"type": "screenshot", "include_ui_tree": True, "request_id": "tree-switched"},
        )
        switched_shot = self.ws.sent_json[-1]
        self.assertEqual(self.fake_windows.ui_tree_target_hwnds[-1], 101)
        self.assertEqual(switched_shot, {
            "type": "screenshot_result", "ok": False, "request_id": "tree-switched",
        })

    async def test_clipboard_limits_and_blocked_secret_are_audited(self) -> None:
        self.fake_clipboard.text = "unique clipboard sample " * 3000
        with self.assertLogs("pc_bridge", "INFO") as logs:
            for options, expected in (({}, 10_000), ({"max_chars": 100_000}, 50_000)):
                await self.server._handle_command(
                    self.session, {"type": "clipboard_get", **options}
                )
                self.assertEqual(len(self.ws.sent_json[-1]["text"]), expected)
            with mock.patch.object(
                self.fake_clipboard, "read_clipboard",
                return_value=("unique clipboard sample", True), create=True,
            ):
                await self.server._handle_command(self.session, {"type": "clipboard_get"})

        self.assertEqual(self.ws.sent_json[-1], {
            "type": "clipboard_content", "text": "", "truncated": False,
            "blocked_secret": True,
        })
        self.assertNotIn("unique clipboard sample", "\n".join(logs.output))
        self.assertEqual(len(logs.output), 3)
        self.assertIn("blocked_secret", self.server.get_status().clipboard_audit)

    async def test_terminal_paste_requires_boolean_confirmation_and_audits(self) -> None:
        command = {"type": "clipboard_set", "text": "private paste sample", "paste": True}
        with self.assertLogs("pc_bridge", "INFO") as logs:
            with mock.patch.object(
                self.fake_windows, "get_active_window_title", return_value="Windows Terminal"
            ):
                await self.server._handle_command(self.session, command)
                self.assertEqual(self.ws.sent_json[-1]["code"], "terminal_paste_blocked")
            with mock.patch.object(
                self.fake_windows, "get_active_window_process",
                return_value="pwsh.exe", create=True,
            ):
                await self.server._handle_command(self.session, {**command, "confirmed": "true"})
                self.assertEqual(self.ws.sent_json[-1]["code"], "terminal_paste_blocked")
                self.assertEqual(self.fake_clipboard.set_calls, [])
                self.assertEqual(self.fake_input.events, [])
                await self.server._handle_command(self.session, {**command, "confirmed": True})
        self.assertEqual(self.fake_clipboard.set_calls, [command["text"]])
        self.assertIn(("hotkey", {"keys": ["ctrl", "v"]}), self.fake_input.events)
        self.assertEqual(self.ws.sent_json[-1], {"type": "clipboard_set_ok", "ok": True})
        self.assertEqual(len(logs.output), 3)
        self.assertNotIn(command["text"], "\n".join(logs.output))

    async def test_key_is_blocked_in_blocked_app(self) -> None:
        await self.server._handle_command(
            self.session, {"type": "set_policy", "blocked_apps": ["editor"]}
        )
        self.assertEqual(self.ws.sent_json[-1], {"type": "policy_ack", "ok": True})
        with mock.patch.object(
            self.fake_windows, "get_active_window_title", return_value="Editor"
        ):
            await self.server._handle_command(self.session, {"type": "key", "key": "a"})
        self.assertEqual(self.ws.sent_json[-1]["code"], "policy_blocked")
        self.assertEqual(self.fake_input.events, [])
        self.assertFalse(self.session.had_input)

    async def test_apps_block_pointer_focus_clipboard_and_screenshot(self) -> None:
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("visual studio",)
        )
        with (
            mock.patch.object(self.fake_clipboard, "clipboard_get") as read_clipboard,
            mock.patch.object(self.capturer, "capture_jpeg_async") as capture,
        ):
            for command in (
                "move", "move_abs", "mouse_move", "click", "mouse_down", "mouse_up",
                "drag", "scroll", "focus_window", "clipboard_get", "screenshot",
            ):
                with self.subTest(command=command):
                    await self.server._handle_command(
                        self.session, {"type": command, "title": "Chrome", "confirmed": True}
                    )
                    self.assertEqual(self.ws.sent_json[-1]["code"], "policy_blocked")
            read_clipboard.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(self.fake_input.events, [])
        self.assertEqual(self.fake_windows.focused_hwnds, [])
        self.assertFalse(self.session.had_input)
        self.assertEqual(self.session.pressed_buttons, set())

    async def test_focus_blocks_resolved_title_and_process_before_activation(self) -> None:
        self.fake_windows.windows[1]["process"] = "banking.exe"
        command = {"type": "focus_window", "title": "Docs"}
        for term in ("google chrome", "banking.exe"):
            with self.subTest(term=term):
                self.session.security_policy = bridge.ServerSecurityPolicy(
                    blocked_apps=(term,)
                )
                await self.server._handle_command(self.session, command)
                self.assertEqual(self.ws.sent_json[-1]["code"], "policy_blocked")
                self.assertEqual(self.fake_windows.focused_hwnds, [])

    async def test_stream_pauses_before_capture_and_discards_frame_on_focus_change(self) -> None:
        self.session.security_policy = bridge.ServerSecurityPolicy(
            blocked_apps=("banking.exe",)
        )
        for initially_blocked in (True, False):
            with self.subTest(initially_blocked=initially_blocked):
                self.ws.closed = False
                active_process = "banking.exe" if initially_blocked else "editor.exe"
                self.ws.sent_json.clear()

                async def capture_frame(**kwargs: Any) -> Any:
                    nonlocal active_process
                    active_process = "banking.exe"
                    return mock.Mock(jpeg_bytes=b"private frame")

                async def send_json(payload: dict[str, Any]) -> None:
                    self.ws.sent_json.append(payload)
                    self.ws.closed = True

                with (
                    mock.patch.object(
                        self.fake_windows, "get_active_window_process",
                        side_effect=lambda: active_process, create=True,
                    ),
                    mock.patch.object(self.capturer, "capture_jpeg_async", side_effect=capture_frame) as capture,
                    mock.patch.object(self.ws, "send_json", side_effect=send_json),
                ):
                    await asyncio.wait_for(
                        self.server._stream_loop(self.session, force_stream=True), timeout=2
                    )
                    self.assertEqual(capture.await_count, 0 if initially_blocked else 1)
                self.assertEqual(self.ws.sent_bytes, [])
                self.assertEqual(self.ws.sent_json[-1]["command"], "stream")
                self.assertEqual(self.ws.sent_json[-1]["code"], "policy_blocked")

    async def test_terminal_paste_shortcuts_require_boolean_confirmation(self) -> None:
        shortcuts = (
            {"type": "key", "key": "v", "ctrl": True},
            {"type": "key", "key": "V", "ctrl": True, "shift": True},
            {"type": "key", "key": "ins", "shift": True},
            {"type": "hotkey", "keys": ["ctrl", "v"]},
            {"type": "hotkey", "keys": ["ctrl", "shift", "v"]},
            {"type": "hotkey", "keys": ["shift", "insert"]},
            {"type": "hotkey", "keys": [" Control ", " V "]},
            {"type": "hotkey", "keys": [" SHIFT ", " Ins "]},
        )
        with mock.patch.object(
            self.fake_windows, "get_active_window_title", return_value="Windows Terminal"
        ):
            await self.server._handle_command(
                self.session, {"type": "clipboard_set", "text": "sample", "paste": False}
            )
            self.assertEqual(self.ws.sent_json[-1], {"type": "clipboard_set_ok", "ok": True})
            self.assertEqual(self.fake_clipboard.text, "sample")
            self.assertEqual(self.fake_input.events, [])
            for command in shortcuts:
                with self.subTest(command=command):
                    self.fake_input.events.clear()
                    for options in ({}, {"confirmed": "true"}):
                        reply_count = len(self.ws.sent_json)
                        await self.server._handle_command(self.session, {**command, **options})
                        self.assertEqual(len(self.ws.sent_json), reply_count + 1)
                        self.assertEqual(self.ws.sent_json[-1]["code"], "terminal_paste_blocked")
                        self.assertEqual(self.fake_input.events, [])

                    reply_count = len(self.ws.sent_json)
                    await self.server._handle_command(self.session, {**command, "confirmed": True})
                    self.assertEqual(len(self.ws.sent_json), reply_count)
                    expected_event = "press_key" if command["type"] == "key" else "hotkey"
                    self.assertEqual([name for name, _ in self.fake_input.events], [expected_event])

    async def test_policy_rejects_unconfirmed_destructive_shell_input(self) -> None:
        await self.server._handle_command(self.session, {
            "type": "set_policy", "permission_level": "full",
        })
        self.assertEqual(self.ws.sent_json[-1], {"type": "policy_ack", "ok": True})
        command = {"type": "type_text", "text": "Remove-Item example"}
        with mock.patch.object(
            self.fake_windows, "get_active_window_title", return_value="PowerShell"
        ):
            await self.server._handle_command(self.session, command)
            self.assertEqual(self.ws.sent_json[-1]["code"], "policy_blocked")
            self.assertEqual(self.fake_input.events, [])
            await self.server._handle_command(self.session, {**command, "confirmed": True})
        self.assertEqual(self.fake_input.events, [("type_text", {"text": command["text"]})])

    async def test_keep_awake_rpc_runs_on_event_loop_thread(self) -> None:
        loop_tid = threading.get_ident()
        await self.server._handle_command(
            self.session, {"type": "keep_awake", "enabled": True}
        )
        self.assertTrue(self.keep_awake.enabled)
        self.assertEqual(
            self.ws.sent_json[-1], {"type": "keep_awake_ok", "enabled": True}
        )
        expected_on = (
            bridge.ES_CONTINUOUS
            | bridge.ES_SYSTEM_REQUIRED
            | bridge.ES_DISPLAY_REQUIRED
        )
        self.assertEqual(self.keep_awake_calls[-1], (expected_on, loop_tid))

        await self.server._handle_command(
            self.session, {"type": "keep_awake", "enabled": False}
        )
        self.assertFalse(self.keep_awake.enabled)
        self.assertEqual(
            self.ws.sent_json[-1], {"type": "keep_awake_ok", "enabled": False}
        )
        self.assertEqual(self.keep_awake_calls[-1], (bridge.ES_CONTINUOUS, loop_tid))


class BridgeInstallationIdTests(unittest.TestCase):
    def test_concurrent_creation_reuses_one_id_and_keeps_distinct_installs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bridge_dir = root / "bridge"
            with ThreadPoolExecutor(max_workers=4) as pool:
                ids = list(pool.map(bridge._load_or_create_bridge_id, [bridge_dir] * 8))
            expected = ids[0]
            self.assertRegex(expected, r"^[0-9a-f]{32}$")
            self.assertEqual(ids, [expected] * 8)
            self.assertEqual(list(bridge_dir.iterdir()), [bridge_dir / "bridge-id"])
            self.assertEqual(bridge._load_or_create_bridge_id(bridge_dir), expected)
            self.assertNotEqual(bridge._load_or_create_bridge_id(root / "another"), expected)

    def test_invalid_existing_id_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bridge_dir = Path(directory)
            target = bridge_dir / "bridge-id"
            target.write_bytes(b"invalid")
            with self.assertRaises(ValueError):
                bridge._load_or_create_bridge_id(bridge_dir)
            self.assertEqual(target.read_bytes(), b"invalid")


class OdpSandboxFileStoreTests(unittest.TestCase):
    @staticmethod
    def _write_with_mtime(path: Path, data: bytes, modified_ms: int) -> None:
        path.write_bytes(data)
        modified_ns = modified_ms * 1_000_000
        os.utime(path, ns=(modified_ns, modified_ns))

    def test_confirm_digest_checks_current_bytes_and_regular_sandbox_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop_dir = Path(directory) / "drop"
            store = bridge.OdpSandboxFileStore(drop_dir)
            name = "report.bin"
            payload = b"a" * bridge.ODP_CHUNK_BYTES + b"tail"
            digest = hashlib.sha256(payload).hexdigest()
            self.assertFalse(store.confirm_digest(name, digest))
            self.assertFalse(drop_dir.exists())
            store.commit_bytes(name, payload, digest)
            self.assertTrue(store.confirm_digest(name, digest.upper()))
            self.assertFalse(store.confirm_digest(name, digest + "\n"))
            self.assertFalse(store.confirm_digest("../report.bin", digest))
            self.assertFalse(store.confirm_digest("secrets.txt", digest))

            target = drop_dir / name
            original = target.stat()
            changed = b"b" + payload[1:]
            target.write_bytes(changed)
            os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
            self.assertFalse(store.confirm_digest(name, digest))
            self.assertTrue(store.confirm_digest(name, hashlib.sha256(changed).hexdigest()))

            with (drop_dir / "oversized.bin").open("wb") as oversized:
                oversized.truncate(bridge.ODP_MAX_FILE_BYTES + 1)
            self.assertFalse(store.confirm_digest("oversized.bin", digest))

    def test_confirm_digest_rejects_hard_linked_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop_dir = Path(directory) / "drop"
            drop_dir.mkdir()
            store = bridge.OdpSandboxFileStore(drop_dir)
            payload = b"outside"
            outside = Path(directory) / "outside.bin"
            outside.write_bytes(payload)
            try:
                os.link(outside, drop_dir / "hardlink.bin")
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Cannot create hard links: {exc}")
            self.assertFalse(store.confirm_digest("hardlink.bin", hashlib.sha256(payload).hexdigest()))
            self.assertEqual(outside.read_bytes(), payload)

    def test_read_chunk_hashing_and_invalidation_on_mtime_or_size_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.bin"
            store = bridge.OdpSandboxFileStore(target.parent)
            cache_enabled = os.name == "posix"
            self.assertEqual(store._hash_cache_enabled, cache_enabled)
            payload = b"x" * bridge.ODP_CHUNK_BYTES + b"\r\n\x1a\x00"
            target.write_bytes(payload)
            original_stat = target.stat()
            digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(
                store.read_chunk(target.name, 0),
                (payload[:bridge.ODP_CHUNK_BYTES], 2, len(payload), digest),
            )
            with mock.patch.object(bridge.hashlib, "sha256", wraps=hashlib.sha256) as sha256:
                self.assertEqual(
                    store.read_chunk(target.name, 1),
                    (payload[bridge.ODP_CHUNK_BYTES:], 2, len(payload), digest),
                )
                if cache_enabled:
                    sha256.assert_not_called()
                    self.assertTrue(store._hash_cache)
                else:
                    # Windows has no unforgeable metadata-change time, so an
                    # unchanged stat tuple must never reuse a digest there.
                    sha256.assert_called_once()
                    self.assertFalse(store._hash_cache)

                changed = b"y" + payload[1:]
                target.write_bytes(changed)
                os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns + 2_000_000_000))
                self.assertEqual(store.read_chunk(target.name, 0)[3], hashlib.new("sha256", changed).hexdigest())
                self.assertEqual(sha256.call_count, 1 if cache_enabled else 2)

                changed_stat = target.stat()
                changed += b"!"
                target.write_bytes(changed)
                os.utime(target, ns=(changed_stat.st_atime_ns, changed_stat.st_mtime_ns))
                self.assertEqual(store.read_chunk(target.name, 0)[3], hashlib.new("sha256", changed).hexdigest())
                self.assertEqual(sha256.call_count, 2 if cache_enabled else 3)

    def test_read_chunk_invalidates_hash_when_mtime_is_forged_back(self) -> None:
        # Regression test for the Windows stale-digest blocker: an in-place
        # rewrite of the same size with the mtime forged back must never be
        # answered with the previous digest. POSIX detects it through
        # st_ctime; Windows must recompute because its stat tuple is
        # indistinguishable after the rewrite.
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.bin"
            store = bridge.OdpSandboxFileStore(target.parent)
            payload = b"x" * 4096
            target.write_bytes(payload)
            original_stat = target.stat()
            original_digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(store.read_chunk(target.name, 0)[3], original_digest)

            hostile = b"y" * 4096
            with open(target, "r+b") as handle:
                handle.write(hostile)
            os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            restored = target.stat()
            self.assertEqual(restored.st_mtime_ns, original_stat.st_mtime_ns)
            self.assertEqual(restored.st_size, original_stat.st_size)
            if sys.platform == "win32":
                self.assertEqual(
                    store._hash_cache_key(restored),
                    store._hash_cache_key(original_stat),
                )

            with mock.patch.object(bridge.hashlib, "sha256", wraps=hashlib.sha256) as sha256:
                digest = store.read_chunk(target.name, 0)[3]
                self.assertEqual(digest, hashlib.new("sha256", hostile).hexdigest())
                sha256.assert_called_once()

    def test_read_chunk_rejects_hard_linked_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            drop = root / "drop"
            drop.mkdir()
            outside = root / "secret.bin"
            outside.write_bytes(b"outside-bytes")
            linked = drop / "report.bin"
            try:
                os.link(outside, linked)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Cannot create hard links: {exc}")
            self.assertGreater(linked.stat().st_nlink, 1)
            store = bridge.OdpSandboxFileStore(drop)
            # The hard-linked path passes every basename/symlink/realpath check
            # yet its inode bytes belong to the outside file: it is not served.
            with self.assertRaises(ValueError) as ctx:
                store.read_chunk(linked.name, 0)
            self.assertIn("Hard-linked", str(ctx.exception))
            self.assertEqual(outside.read_bytes(), b"outside-bytes")

            # A regular drop file with exactly one link is still served.
            payload = b"honest-bytes"
            honest = drop / "honest.bin"
            honest.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(store.read_chunk(honest.name, 0), (payload, 1, len(payload), digest))

            # commit_bytes severs a pre-existing hard link instead of writing
            # through it: the outside inode keeps its original bytes.
            replacement = b"replacement"
            store.commit_bytes(linked.name, replacement, hashlib.sha256(replacement).hexdigest())
            self.assertEqual(outside.read_bytes(), b"outside-bytes")
            self.assertEqual(linked.read_bytes(), replacement)
            self.assertEqual(linked.stat().st_nlink, 1)
            self.assertEqual(store.read_chunk(linked.name, 0)[0], replacement)

    def test_list_files_missing_empty_and_newest_first(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop = Path(directory) / "drop"
            store = bridge.OdpSandboxFileStore(drop)
            self.assertEqual(store.list_files(), [])

            drop.mkdir()
            self.assertEqual(store.list_files(), [])
            self._write_with_mtime(drop / "older.txt", b"old", 1_700_000_000_000)
            self._write_with_mtime(drop / "newest.txt", b"newest!", 1_700_000_010_000)
            self._write_with_mtime(drop / "zeta.txt", b"z", 1_700_000_005_000)
            self._write_with_mtime(drop / "alpha.txt", b"a", 1_700_000_005_000)

            self.assertEqual(store.list_files(), [
                {"name": "newest.txt", "size_bytes": 7, "modified_ms": 1_700_000_010_000},
                {"name": "alpha.txt", "size_bytes": 1, "modified_ms": 1_700_000_005_000},
                {"name": "zeta.txt", "size_bytes": 1, "modified_ms": 1_700_000_005_000},
                {"name": "older.txt", "size_bytes": 3, "modified_ms": 1_700_000_000_000},
            ])

    def test_list_files_rejects_non_directory_drop_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop = Path(directory) / "drop"
            drop.write_bytes(b"not a directory")
            with self.assertRaises(FileNotFoundError):
                bridge.OdpSandboxFileStore(drop).list_files()

    def test_list_files_filters_unsafe_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            drop = root / "drop"
            drop.mkdir()
            store = bridge.OdpSandboxFileStore(drop)
            valid = drop / "valid.txt"
            valid.write_bytes(b"valid")
            (drop / "subdir").mkdir()
            (drop / "subdir" / "nested.txt").write_bytes(b"nested")
            for name in (
                ".hidden.txt", ".odp-temp.tmp", "secrets.pem", "id_rsa", ".env", "bad..name.txt",
            ):
                (drop / name).write_bytes(b"filtered")
            with (drop / "oversized.bin").open("wb") as oversized:
                oversized.truncate(bridge.ODP_MAX_FILE_BYTES + 1)

            outside = root / "outside.txt"
            outside.write_bytes(b"outside")
            try:
                os.link(outside, drop / "hardlink.txt")
            except (OSError, NotImplementedError):
                pass
            try:
                (drop / "symlink.txt").symlink_to(valid)
            except (OSError, NotImplementedError):
                pass

            self.assertEqual([item["name"] for item in store.list_files()], ["valid.txt"])

    def test_list_files_rejects_symlink_drop_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_drop = root / "real-drop"
            real_drop.mkdir()
            linked_drop = root / "linked-drop"
            try:
                linked_drop.symlink_to(real_drop, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Cannot create symlinks: {exc}")
            with self.assertRaises(ValueError):
                bridge.OdpSandboxFileStore(linked_drop).list_files()

    def test_list_files_caps_at_200_newest_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop = Path(directory)
            store = bridge.OdpSandboxFileStore(drop)
            for index in range(205):
                self._write_with_mtime(
                    drop / f"file-{index:03d}.txt",
                    str(index).encode("ascii"),
                    1_700_000_000_000 + index * 1000,
                )

            entries = store.list_files()
            names = [item["name"] for item in entries]
            self.assertEqual(len(entries), 200)
            self.assertEqual(names[0], "file-204.txt")
            self.assertEqual(names[-1], "file-005.txt")
            self.assertNotIn("file-004.txt", names)

    def test_filename_rules(self) -> None:
        sanitize = bridge.OdpSandboxFileStore.sanitize_filename
        for name in ("Notes 2026-11_25.md", "A", "a" * 128, "COM10.txt", "drawing.keywords"):
            with self.subTest(name=name):
                self.assertEqual(sanitize(name), name)
        for name in (
            None, 123, "", "a" * 129, "é.txt", " leading.txt", "a..b", "a.",
            "a ", "a\t", "a\x00.txt", "a\x1f.txt", "a\x7f.txt", "file:stream",
            "PrN.txt", "AuX", "com9.log", "LPT1", "CON .txt", "ID_ED25519.pub",
            "id_ecdsa", "id_dsa", "authorized_keys", "credentials.json", "secrets",
            "passwords.txt", "a.KEY", "a.p12", "a.pfx", "a.jks", "a.ppk", "prod.env",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                sanitize(name)

    def test_failed_atomic_replace_preserves_existing_file_and_removes_temp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            drop = Path(directory)
            store = bridge.OdpSandboxFileStore(drop)
            target = drop / "report.txt"
            target.write_bytes(b"old")
            digest = hashlib.sha256(b"new").hexdigest()
            with mock.patch.object(bridge.os, "replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    store.commit_bytes(target.name, b"new", digest)
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(list(drop.iterdir()), [target])
            self.assertEqual(store.commit_bytes(target.name, b"new", digest), digest)
            self.assertEqual(target.read_bytes(), b"new")
            self.assertEqual(list(drop.iterdir()), [target])


class PcBridgeServerIntegrationTests(unittest.IsolatedAsyncioTestCase):
    """Full end-to-end tests against a real local PcBridgeServer on 127.0.0.1:0."""

    async def asyncSetUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.drop_dir = Path(directory.name) / "drop"
        self.pin = "246810"
        self.fake_input = FakeInputController(width=1920, height=1080)
        self.fake_windows = FakeWindowManager()
        self.fake_clipboard = FakeClipboard(initial="Буфер обмена ПК")
        self.keep_awake_calls: list[int] = []
        self.keep_awake = bridge.KeepAwakeController(
            set_execution_state_fn=lambda flags: self.keep_awake_calls.append(flags)
            or bridge.ES_CONTINUOUS
        )
        self.capture_calls: list[dict[str, Any]] = []

        def fake_grab() -> Image.Image:
            return _make_fake_desktop_image(1280, 720)

        self.capturer = bridge.ScreenCapturer(
            max_width=640,
            quality=65,
            draw_cursor=False,
            capture_fn=fake_grab,
            cursor_pos_fn=self.fake_input.get_cursor_pos,
        )

        self.server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            discovery_port=0,
            tls=False,
            enable_discovery=True,
            enable_bluetooth=False,
            pin=self.pin,
            fps=20,
            quality=65,
            max_width=640,
            input_controller=self.fake_input,
            screen_capturer=self.capturer,
            window_manager=self.fake_windows,
            clipboard_manager=self.fake_clipboard,
            keep_awake_controller=self.keep_awake,
            host_name="TEST-PC",
            local_ip_fn=lambda: "127.0.0.1",
            max_auth_failures=5,
            auth_lockout_seconds=30.0,
            drop_dir=self.drop_dir,
        )
        with mock.patch.object(bridge.Path, "home", return_value=Path(directory.name)):
            await self.server.start()
        self.base_url = f"http://127.0.0.1:{self.server.actual_port}"
        self.ws_url = f"ws://127.0.0.1:{self.server.actual_port}/ws"
        self.http = aiohttp.ClientSession()

    async def asyncTearDown(self) -> None:
        await self.http.close()
        await self.server.stop()

    async def _recv_until(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        predicate: Any,
        *,
        timeout: float = 3.0,
    ) -> Any:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise AssertionError("Timed out waiting for matching WebSocket message")
            msg = await ws.receive(timeout=remaining)
            if predicate(msg):
                return msg

    async def _auth_client(
        self, ws: aiohttp.ClientWebSocketResponse, pin: str | None = None
    ) -> dict[str, Any]:
        await ws.send_json(
            {
                "type": "auth",
                "pin": self.pin if pin is None else pin,
                "client": "AI Work Exp",
            }
        )
        msg = await ws.receive_json(timeout=2.0)
        return msg

    async def _odp_exchange(
        self, ws: aiohttp.ClientWebSocketResponse, command: dict[str, Any],
        *, reply_type: str | None = None,
    ) -> dict[str, Any]:
        await ws.send_json(command)
        expected_type = reply_type or f"{command['type']}_result"

        def matches(msg: aiohttp.WSMessage) -> bool:
            if msg.type != WSMsgType.TEXT:
                return False
            reply = json.loads(msg.data)
            return reply["type"] == expected_type and (
                expected_type != "error" or reply.get("command") == command["type"]
            )

        msg = await self._recv_until(ws, matches)
        return json.loads(msg.data)

    @staticmethod
    def _odp_put(chunk: bytes, **fields: Any) -> dict[str, Any]:
        return {
            "type": "file_put", "request_id": "upload", "transfer_id": "test-transfer",
            "name": "report.txt", "chunk_index": 0, "total_chunks": 1,
            "sha256": hashlib.sha256(chunk).hexdigest(),
            "data_b64": base64.b64encode(chunk).decode("ascii"), **fields,
        }

    async def test_odp_capabilities_require_auth_and_report_plaintext_ws(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            await ws.send_json({"type": "odp_capabilities"})
            self.assertEqual((await ws.receive_json(timeout=2))["type"], "auth_error")
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            reply = await self._odp_exchange(ws, {"type": "odp_capabilities", "request_id": "cap-1"})
            self.assertEqual(reply, {
                "type": "odp_capabilities_result", "request_id": "cap-1", "protocol": "odp/1.0",
                "host_name": "TEST-PC", "os": {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux"),
                "transport": "ws", "encrypted": False, "drop_dir": "AIWorkbenchDrop",
                "max_file_bytes": 25 * 1024 * 1024, "chunk_bytes": 512 * 1024,
                "actions": ["screenshot", "input", "windows", "clipboard", "file_put", "file_get", "file_list", "file_confirm", "vault_mesh_sync"],
            })
            reply = await self._odp_exchange(ws, {"type": "odp_capabilities"})
            self.assertNotIn("request_id", reply)

            self.assertFalse(self.drop_dir.exists())

    async def test_odp_file_list_missing_empty_and_valid_file(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for request_id in ("list-missing", "list-empty"):
                if request_id == "list-empty":
                    self.drop_dir.mkdir()
                reply = await self._odp_exchange(
                    ws, {"type": "file_list", "request_id": request_id}
                )
                self.assertEqual(reply, {
                    "type": "file_list_result", "request_id": request_id, "ok": True,
                    "drop_dir": bridge.ODP_DROP_DIR_NAME, "max_bytes": bridge.ODP_MAX_FILE_BYTES,
                    "files": [],
                })

            target = self.drop_dir / "report.txt"
            target.write_bytes(b"hello")
            modified_ms = 1_795_860_000_000
            modified_ns = modified_ms * 1_000_000
            os.utime(target, ns=(modified_ns, modified_ns))
            reply = await self._odp_exchange(
                ws, {"type": "file_list", "request_id": "list-valid"}
            )
            self.assertEqual(reply, {
                "type": "file_list_result", "request_id": "list-valid", "ok": True,
                "drop_dir": bridge.ODP_DROP_DIR_NAME, "max_bytes": bridge.ODP_MAX_FILE_BYTES,
                "files": [{"name": "report.txt", "size_bytes": 5, "modified_ms": modified_ms}],
            })

    async def test_odp_file_list_error_is_generic(self) -> None:
        failing_store = mock.Mock()
        failing_store.list_files.side_effect = ValueError("internal sensitive detail")
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            with mock.patch.object(self.server, "odp_store", failing_store):
                reply = await self._odp_exchange(
                    ws, {"type": "file_list", "request_id": "list-error"}
                )
            self.assertEqual(reply, {
                "type": "file_list_result", "request_id": "list-error", "ok": False,
                "error": "Unable to list files.", "drop_dir": bridge.ODP_DROP_DIR_NAME,
                "max_bytes": bridge.ODP_MAX_FILE_BYTES, "files": [],
            })

    async def test_odp_round_trips_single_multi_and_empty_files(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for name, chunks in (
                ("single.bin", [b"hello\x00\xff"]),
                ("multi.bin", [b"a" * (512 * 1024), b"last chunk"]),
                ("empty.bin", [b""]),
            ):
                with self.subTest(name=name):
                    data = b"".join(chunks)
                    digest = hashlib.sha256(data).hexdigest()
                    for index, chunk in enumerate(chunks):
                        put = await self._odp_exchange(ws, self._odp_put(
                            chunk, name=name, chunk_index=index, total_chunks=len(chunks),
                            sha256=digest.upper(), request_id=f"put-{index}",
                        ))
                        expected = {
                            "type": "file_put_result", "request_id": f"put-{index}", "ok": True,
                            "complete": index == len(chunks) - 1, "chunk_index": index, "name": name,
                        }
                        if expected["complete"]:
                            expected.update(size_bytes=len(data), sha256=digest, saved_path=f"AIWorkbenchDrop/{name}")
                        else:
                            self.assertFalse((self.drop_dir / name).exists())
                        self.assertEqual(put, expected)
                    self.assertEqual((self.drop_dir / name).read_bytes(), data)

                    downloaded = bytearray()
                    for index, chunk in enumerate(chunks):
                        get = await self._odp_exchange(ws, {
                            "type": "file_get", "request_id": f"get-{index}", "name": name, "chunk_index": index,
                        })
                        self.assertEqual(get, {
                            "type": "file_get_result", "request_id": f"get-{index}", "ok": True,
                            "name": name, "chunk_index": index, "total_chunks": len(chunks),
                            "size_bytes": len(data), "sha256": digest,
                            "data_b64": base64.b64encode(chunk).decode("ascii"),
                        })
                        downloaded.extend(base64.b64decode(get["data_b64"], validate=True))
                    self.assertEqual(bytes(downloaded), data)
                    self.assertEqual(hashlib.sha256(downloaded).hexdigest(), digest)

    async def test_odp_file_get_rehashes_in_place_rewrite_with_restored_mtime(self) -> None:
        # End-to-end regression for the Windows stale-digest blocker: the
        # hostile rewrite happens between two chunks of one download, after
        # the first response has populated any digest cache.
        self.drop_dir.mkdir()
        target = self.drop_dir / "report.bin"
        payload = b"x" * bridge.ODP_CHUNK_BYTES + b"tail"
        target.write_bytes(payload)
        original_stat = target.stat()
        original_digest = hashlib.sha256(payload).hexdigest()
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            first = await self._odp_exchange(ws, {
                "type": "file_get", "request_id": "get-0", "name": target.name, "chunk_index": 0,
            })
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["sha256"], original_digest)
            self.assertEqual(first["total_chunks"], 2)

            hostile = b"y" * len(payload)
            with open(target, "r+b") as handle:
                handle.write(hostile)
            os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            self.assertEqual(target.stat().st_mtime_ns, original_stat.st_mtime_ns)
            self.assertEqual(target.stat().st_size, original_stat.st_size)

            second = await self._odp_exchange(ws, {
                "type": "file_get", "request_id": "get-1", "name": target.name, "chunk_index": 1,
            })
            self.assertTrue(second["ok"], second)
            self.assertEqual(second["sha256"], hashlib.sha256(hostile).hexdigest())
            self.assertEqual(
                base64.b64decode(second["data_b64"], validate=True),
                hostile[bridge.ODP_CHUNK_BYTES:],
            )

    async def test_odp_sha256_mismatch_leaves_drop_empty(self) -> None:
        self.drop_dir.mkdir()
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            reply = await self._odp_exchange(ws, self._odp_put(b"tampered", sha256="0" * 64))
            self.assertEqual(reply, {
                "type": "file_put_result", "request_id": "upload", "ok": False,
                "complete": False, "name": "report.txt", "error": "SHA-256 mismatch.",
            })
            self.assertFalse(next(iter(self.server._clients)).odp_transfers)
        self.assertEqual(list(self.drop_dir.iterdir()), [])

    async def test_odp_oversized_upload_and_download(self) -> None:
        self.drop_dir.mkdir()
        chunk = b"x" * (512 * 1024)
        with (self.drop_dir / "large.bin").open("wb") as oversized:
            oversized.truncate(25 * 1024 * 1024 + 1)
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            upload = self._odp_put(chunk, total_chunks=51)
            upload["sha256"] = hashlib.sha256(chunk * 50 + b"x").hexdigest()
            for index in range(50):
                reply = await self._odp_exchange(ws, dict(upload, chunk_index=index))
                self.assertTrue(reply["ok"], reply)
                self.assertFalse(reply["complete"])
            reply = await self._odp_exchange(ws, dict(upload, chunk_index=50, data_b64="eA=="))
            self.assertFalse(reply["ok"], reply)
            self.assertFalse(reply["complete"])
            self.assertIn("25 MiB", reply["error"])
            self.assertFalse(next(iter(self.server._clients)).odp_transfers)

            reply = await self._odp_exchange(ws, {"type": "file_get", "name": "large.bin", "chunk_index": 0})
            self.assertFalse(reply["ok"], reply)
            self.assertIn("25 MiB", reply["error"])
            self.assertNotIn("data_b64", reply)
        self.assertEqual([p.name for p in self.drop_dir.iterdir()], ["large.bin"])

    async def test_odp_rejects_unsafe_names_for_both_commands(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for name in (
                "../evil.txt", r"..\evil.txt", "/etc/passwd", r"C:\Windows\win.ini",
                ".env", "CON.txt", "nul", "id_rsa", "server.pem", "vault.kdbx",
            ):
                with self.subTest(name=name):
                    for command in (
                        self._odp_put(b"data", name=name),
                        {"type": "file_get", "name": name, "chunk_index": 0},
                    ):
                        reply = await self._odp_exchange(ws, command)
                        self.assertFalse(reply["ok"], reply)
                        self.assertEqual(reply["name"], name)
                        self.assertNotIn(str(self.drop_dir), reply["error"])
        self.assertFalse(self.drop_dir.exists())

    async def test_odp_rejects_symlink_target_and_symlink_drop_directory(self) -> None:
        outside = self.drop_dir.parent / "outside"
        outside.mkdir()
        original = outside / "report.txt"
        original.write_bytes(b"outside")
        linked_drop = self.drop_dir.parent / "linked-drop"
        self.drop_dir.mkdir()
        try:
            (self.drop_dir / "report.txt").symlink_to(original)
            linked_drop.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Cannot create symlinks: {exc}")

        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for drop in (self.drop_dir, linked_drop):
                with self.subTest(drop=drop.name), mock.patch.object(
                    self.server, "odp_store", bridge.OdpSandboxFileStore(drop)
                ):
                    for command in (
                        self._odp_put(b"overwrite"),
                        {"type": "file_get", "name": "report.txt", "chunk_index": 0},
                    ):
                        reply = await self._odp_exchange(ws, command)
                        self.assertFalse(reply["ok"], reply)
                        self.assertIn("link", reply["error"].lower())
                        self.assertNotIn(str(outside), reply["error"])
        self.assertEqual(original.read_bytes(), b"outside")
        self.assertEqual(list(outside.iterdir()), [original])
        self.assertTrue((self.drop_dir / "report.txt").is_symlink())
        self.assertTrue(linked_drop.is_symlink())

    async def test_odp_rejects_hard_linked_download_over_rpc(self) -> None:
        outside = self.drop_dir.parent / "outside-secret.bin"
        outside.write_bytes(b"outside-bytes")
        self.drop_dir.mkdir()
        linked = self.drop_dir / "report.txt"
        try:
            os.link(outside, linked)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Cannot create hard links: {exc}")

        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            reply = await self._odp_exchange(
                ws, {"type": "file_get", "name": "report.txt", "chunk_index": 0}
            )
            self.assertFalse(reply["ok"], reply)
            self.assertIn("Hard-linked", reply["error"])
            self.assertNotIn("outside-bytes", str(reply))
        self.assertEqual(outside.read_bytes(), b"outside-bytes")

    async def test_odp_foreground_policy_blocks_file_commands(self) -> None:
        self.drop_dir.mkdir()
        target = self.drop_dir / "report.txt"
        target.write_bytes(b"original")
        async with self.http.ws_connect(self.ws_url) as ws:
            await ws.send_json({
                "type": "auth", "pin": self.pin, "security_policy": {"blocked_apps": ["visual studio"]},
            })
            self.assertEqual((await ws.receive_json(timeout=2))["type"], "auth_ok")
            for command in (
                self._odp_put(b"overwrite"),
                {"type": "file_get", "request_id": "get-blocked", "name": "report.txt", "chunk_index": 0},
                {"type": "file_list", "request_id": "list-blocked"},
                {
                    "type": "file_confirm", "request_id": "confirm-blocked",
                    "name": target.name, "sha256": hashlib.sha256(b"original").hexdigest(),
                },
            ):
                reply = await self._odp_exchange(ws, command, reply_type="error")
                self.assertEqual(reply["code"], "policy_blocked")
                self.assertEqual(reply["command"], command["type"])
                self.assertEqual(reply["request_id"], command["request_id"])
            self.assertFalse(next(iter(self.server._clients)).odp_transfers)
        self.assertEqual(target.read_bytes(), b"original")

    async def test_odp_disconnect_clears_in_flight_transfers(self) -> None:
        cleaned = asyncio.Event()
        cleanup = self.server._cleanup_session

        async def signal_cleanup(session: bridge._ClientSession, stream_task: Any) -> None:
            await cleanup(session, stream_task)
            cleaned.set()

        with mock.patch.object(self.server, "_cleanup_session", side_effect=signal_cleanup):
            async with self.http.ws_connect(self.ws_url) as ws:
                self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
                reply = await self._odp_exchange(ws, self._odp_put(b"first", total_chunks=2))
                self.assertTrue(reply["ok"])
                self.assertFalse(reply["complete"])
                session = next(iter(self.server._clients))
                self.assertIn("test-transfer", session.odp_transfers)
            await asyncio.wait_for(cleaned.wait(), timeout=2)
        self.assertFalse(session.odp_transfers)
        self.assertNotIn(session, self.server._clients)
        self.assertFalse(self.drop_dir.exists())

    async def test_odp_idle_expiry_uses_last_successful_chunk(self) -> None:
        ttl = bridge.ODP_UPLOAD_IDLE_SECONDS
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            session = next(iter(self.server._clients))
            digest = hashlib.sha256(b"abc").hexdigest()
            with mock.patch.object(bridge, "time", wraps=bridge.time) as clock:
                clock.monotonic.return_value = 1000
                for index, chunk in enumerate((b"a", b"b")):
                    reply = await self._odp_exchange(
                        ws, self._odp_put(chunk, total_chunks=3, chunk_index=index, sha256=digest)
                    )
                    self.assertTrue(reply["ok"])
                    self.assertFalse(reply["complete"])
                    clock.monotonic.return_value += ttl - 1

                await self._odp_exchange(ws, {"type": "odp_capabilities"})
                self.assertIn("test-transfer", session.odp_transfers)
                clock.monotonic.return_value += 1
                await self._odp_exchange(ws, {"type": "odp_capabilities"})
                self.assertFalse(session.odp_transfers)
                self.assertFalse(self.drop_dir.exists())

                reply = await self._odp_exchange(
                    ws, self._odp_put(b"c", total_chunks=3, chunk_index=2, sha256=digest)
                )
                self.assertFalse(reply["ok"])
                self.assertFalse(self.drop_dir.exists())
                reply = await self._odp_exchange(ws, self._odp_put(b"replacement"))
                self.assertTrue(reply["complete"])
                self.assertEqual((self.drop_dir / "report.txt").read_bytes(), b"replacement")

    async def test_odp_idle_upload_expires_without_any_traffic(self) -> None:
        """The reaper sweeps expired partial uploads even when the client goes silent."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        drop = Path(directory.name) / "drop"
        server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            discovery_port=0,
            tls=False,
            enable_discovery=False,
            enable_bluetooth=False,
            pin=self.pin,
            fps=20,
            quality=65,
            max_width=640,
            input_controller=self.fake_input,
            screen_capturer=self.capturer,
            window_manager=self.fake_windows,
            clipboard_manager=self.fake_clipboard,
            keep_awake_controller=self.keep_awake,
            host_name="REAP-PC",
            local_ip_fn=lambda: "127.0.0.1",
            drop_dir=drop,
            upload_reap_interval=0.05,
        )
        await server.start()
        try:
            url = f"ws://127.0.0.1:{server.actual_port}/ws"
            async with self.http.ws_connect(url) as ws:
                self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
                session = next(iter(server._clients))
                digest = hashlib.sha256(b"abc").hexdigest()
                ttl = bridge.ODP_UPLOAD_IDLE_SECONDS
                with mock.patch.object(bridge, "time", wraps=bridge.time) as clock:
                    clock.monotonic.return_value = 1000
                    reply = await self._odp_exchange(ws, self._odp_put(b"a", total_chunks=2, sha256=digest))
                    self.assertTrue(reply["ok"], reply)
                    self.assertIn("test-transfer", session.odp_transfers)

                    # The client goes completely silent and the clock jumps
                    # beyond the TTL: only the periodic reaper can collect it.
                    clock.monotonic.return_value = 1000 + ttl + 1
                    deadline = asyncio.get_running_loop().time() + 3.0
                    while session.odp_transfers and asyncio.get_running_loop().time() < deadline:
                        await asyncio.sleep(0.02)
                    self.assertFalse(
                        session.odp_transfers,
                        "silent session kept the expired partial upload",
                    )

                    # A reaped transfer can be restarted cleanly afterwards.
                    clock.monotonic.return_value = 1000
                    reply = await self._odp_exchange(ws, self._odp_put(b"replacement"))
                    self.assertTrue(reply["complete"], reply)
                    self.assertEqual((drop / "report.txt").read_bytes(), b"replacement")
        finally:
            await server.stop()
        self.assertIsNone(server._upload_reaper)

    async def test_odp_upload_validation_and_pending_transfer_limit(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for fields in (
                {"transfer_id": []}, {"transfer_id": ""}, {"transfer_id": "a" * 65},
                {"transfer_id": "bad/id"}, {"total_chunks": 53}, {"total_chunks": 0},
                {"total_chunks": True}, {"chunk_index": True}, {"chunk_index": -1},
                {"chunk_index": 1, "total_chunks": 2}, {"sha256": "z" * 64},
                {"data_b64": None}, {"data_b64": " eA=="}, {"data_b64": "é"},
            ):
                with self.subTest(fields=fields):
                    reply = await self._odp_exchange(ws, self._odp_put(b"x", **fields))
                    self.assertFalse(reply["ok"], reply)
                    self.assertFalse(reply["complete"])
            reply = await self._odp_exchange(ws, self._odp_put(b"x" * (512 * 1024 + 1)))
            self.assertFalse(reply["ok"], reply)
            self.assertIn("512 KiB", reply["error"])

            for index in range(4):
                reply = await self._odp_exchange(ws, self._odp_put(b"", transfer_id=f"tx-{index}", total_chunks=2))
                self.assertTrue(reply["ok"], reply)
            pending = next(iter(self.server._clients)).odp_transfers
            self.assertEqual(set(pending), {"tx-0", "tx-1", "tx-2", "tx-3"})
            reply = await self._odp_exchange(ws, self._odp_put(b"", transfer_id="tx-4", total_chunks=2))
            self.assertFalse(reply["ok"], reply)
            self.assertIn("Too many", reply["error"])

            reply = await self._odp_exchange(ws, self._odp_put(
                b"", transfer_id="tx-0", total_chunks=2, chunk_index=1, name="different.txt",
            ))
            self.assertFalse(reply["ok"], reply)
            self.assertNotIn("tx-0", pending)
            reply = await self._odp_exchange(ws, self._odp_put(b"", transfer_id="tx-4", total_chunks=2))
            self.assertTrue(reply["ok"], reply)
            reply = await self._odp_exchange(ws, self._odp_put(b"", transfer_id="tx-4", total_chunks=2))
            self.assertFalse(reply["ok"], reply)
            self.assertNotIn("tx-4", pending)
            for index in (0, 1):
                reply = await self._odp_exchange(ws, self._odp_put(
                    b"", transfer_id="tx-4", total_chunks=2, chunk_index=index,
                ))
                self.assertTrue(reply["ok"], reply)
            self.assertTrue(reply["complete"])
            self.assertNotIn("tx-4", pending)

    async def test_odp_download_rejects_missing_files_and_invalid_chunks(self) -> None:
        self.drop_dir.mkdir()
        (self.drop_dir / "report.txt").touch()
        async with self.http.ws_connect(self.ws_url) as ws:
            self.assertEqual((await self._auth_client(ws))["type"], "auth_ok")
            for name, index, error in (
                ("missing.txt", 0, "not found"), ("report.txt", 1, "out of range"),
                ("report.txt", False, "Invalid chunk_index"), ("report.txt", -1, "Invalid chunk_index"),
            ):
                with self.subTest(name=name, index=index):
                    reply = await self._odp_exchange(ws, {"type": "file_get", "name": name, "chunk_index": index})
                    self.assertFalse(reply["ok"], reply)
                    self.assertIn(error, reply["error"])
                    self.assertNotIn("data_b64", reply)

    async def test_health_endpoint(self) -> None:
        async with self.http.get(f"{self.base_url}/health") as resp:
            self.assertEqual(resp.status, 200)
            data = await resp.json()
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["service"], "ai-work-pc-bridge")
            self.assertEqual(data["protocol"], bridge.PROTOCOL_VERSION)
            self.assertEqual(data["version"], bridge.PROTOCOL_VERSION)
            # M4: метаданные без PIN не утекают.
            self.assertNotIn("host_name", data)
            self.assertNotIn("platform", data)
            self.assertNotIn("port", data)
            self.assertNotIn("connected_clients", data)
            self.assertNotIn("bluetooth_channel", data)
            self.assertNotIn("keep_awake", data)
            self.assertNotIn("pin", data)

        # С PIN-заголовком данные доступны владельцу.
        async with self.http.get(
            f"{self.base_url}/health", headers={"X-AIWork-PIN": self.pin}
        ) as resp:
            auth_data = await resp.json()
            self.assertEqual(auth_data["host_name"], "TEST-PC")
            self.assertEqual(auth_data["platform"], sys.platform)
            self.assertEqual(auth_data["port"], self.server.actual_port)
            self.assertIsNone(auth_data["bluetooth_channel"])
            self.assertFalse(auth_data["keep_awake"])
            self.assertEqual(auth_data["connected_clients"], 0)
            self.assertNotIn("pin", auth_data)

    async def test_auth_failure_wrong_pin(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            reply = await self._auth_client(ws, pin="000000")
            self.assertEqual(reply["type"], "auth_error")
            self.assertEqual(reply["message"], "Неверный PIN-код")
            close_msg = await ws.receive(timeout=2.0)
            self.assertIn(
                close_msg.type, (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING)
            )
            self.assertEqual(ws.close_code, bridge.AUTH_CLOSE_INVALID)

    async def test_health_rejects_query_pin_even_with_valid_header(self) -> None:
        async with self.http.get(
            f"{self.base_url}/health",
            params={"pin": self.pin},
            headers={"X-AIWork-PIN": self.pin},
        ) as response:
            self.assertEqual(response.status, 400)
            payload = await response.json()
            self.assertNotIn("host_name", payload)
            self.assertNotIn(self.pin, json.dumps(payload))

    async def test_policy_auth_and_set_policy_enforce_before_input(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            await ws.send_json({
                "type": "auth", "pin": self.pin,
                "security_policy": {"blocked_keywords": ["Sensitive"], "permission_level": "auto"},
            })
            self.assertEqual((await ws.receive_json(timeout=2))["type"], "auth_ok")

            async def exchange(command: dict[str, Any], reply_type: str) -> dict[str, Any]:
                await ws.send_json(command)
                reply = await self._recv_until(
                    ws, lambda m: m.type == WSMsgType.TEXT and json.loads(m.data)["type"] == reply_type
                )
                return json.loads(reply.data)

            reply = await exchange({"type": "type_text", "text": "SENSITIVE"}, "error")
            self.assertEqual(reply["code"], "policy_blocked")
            ack = await exchange({
                "type": "set_policy", "blocked_apps": ["visual studio"],
                "blocked_keywords": ["credential"], "permission_level": "strict",
            }, "policy_ack")
            self.assertEqual(ack, {"type": "policy_ack", "ok": True})
            for cmd in (
                {"type": "hotkey", "keys": ["ctrl", "v"]},
                {"type": "type_text", "text": "ordinary"},
                {"type": "clipboard_set", "text": "ordinary"},
            ):
                reply = await exchange(cmd, "error")
                self.assertEqual(reply["code"], "policy_blocked")

            ack = await exchange({"type": "set_policy", "blocked_apps": "invalid"}, "policy_ack")
            self.assertFalse(ack["ok"])
            self.fake_windows.focus_window("Chrome")
            reply = await exchange({
                "type": "clipboard_set", "text": "Credential", "confirmed": True,
            }, "error")
            self.assertEqual(reply["code"], "policy_blocked")
            self.assertEqual(self.fake_input.events, [])
            self.assertEqual(self.fake_clipboard.set_calls, [])
            reply = await exchange({"type": "clipboard_set", "text": "ordinary"}, "clipboard_set_ok")
            self.assertTrue(reply["ok"])

    async def test_auth_non_ascii_pin_rejected_and_counted_in_rate_limiter(self) -> None:
        # L1: не-ASCII PIN не должен бросать TypeError и обязан учитываться в лимитере.
        async with self.http.ws_connect(self.ws_url) as ws:
            reply = await self._auth_client(ws, pin="пароль🔒")
            self.assertEqual(reply["type"], "auth_error")
            self.assertEqual(reply["message"], "Неверный PIN-код")
            await ws.receive(timeout=2.0)
            self.assertEqual(ws.close_code, bridge.AUTH_CLOSE_INVALID)
        self.assertGreaterEqual(self.server.rate_limiter._global_failures, 1)

    async def test_health_wrong_pin_does_not_leak_and_counts_in_rate_limiter(self) -> None:
        # Неверный PIN на /health не должен давать обходить rate limiter (без оракула).
        for attempt in range(5):
            async with self.http.get(
                f"{self.base_url}/health",
                headers={"X-AIWork-PIN": f"00000{attempt}"},
            ) as resp:
                self.assertEqual(resp.status, 200)
                data = await resp.json()
                self.assertNotIn("host_name", data)
        # После 5 неверных PIN на /health даже правильный PIN заблокирован лимитером.
        async with self.http.get(
            f"{self.base_url}/health",
            headers={"X-AIWork-PIN": self.pin},
        ) as resp:
            self.assertEqual(resp.status, 200)
            data = await resp.json()
            self.assertNotIn("host_name", data)

    async def test_auth_success_and_jpeg_frame_stream(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")
            self.assertEqual(auth_ok["host_name"], "TEST-PC")
            self.assertEqual(auth_ok["width"], 1920)
            self.assertEqual(auth_ok["height"], 1080)
            self.assertEqual(auth_ok["fps"], 20)
            self.assertEqual(auth_ok["quality"], 65)

            # Verify live connected status via /health (нужен PIN)
            async with self.http.get(
                f"{self.base_url}/health", headers={"X-AIWork-PIN": self.pin}
            ) as resp:
                health = await resp.json()
                self.assertEqual(health["connected_clients"], 1)

            # Wait for a real binary JPEG frame
            bin_msg = await self._recv_until(
                ws, lambda m: m.type == WSMsgType.BINARY
            )
            self.assertTrue(bin_msg.data.startswith(b"\xff\xd8"))
            decoded = Image.open(io.BytesIO(bin_msg.data))
            self.assertEqual(decoded.size, (640, 360))

    async def test_all_input_commands_stream_screenshot_and_ping(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")

            # Send all input commands
            await ws.send_json({"type": "move", "dx": 25.5, "dy": -10.0})
            cursor_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "cursor",
            )
            cursor_data = json.loads(cursor_msg.data)
            self.assertGreaterEqual(cursor_data["x"], 0.0)
            self.assertLessEqual(cursor_data["x"], 1.0)

            await ws.send_json({"type": "move_abs", "x": 0.25, "y": 0.75})
            await ws.send_json({"type": "click", "button": "right", "double": False})
            await ws.send_json({"type": "click", "button": "left", "double": True})
            await ws.send_json({"type": "mouse_down", "button": "left"})
            await ws.send_json({"type": "mouse_up", "button": "left"})
            await ws.send_json({"type": "scroll", "dy": -3.0, "dx": 1.0})
            await ws.send_json({"type": "type_text", "text": "привет"})
            await ws.send_json(
                {
                    "type": "key",
                    "key": "enter",
                    "ctrl": True,
                    "alt": False,
                    "shift": True,
                    "win": False,
                }
            )
            await ws.send_json({"type": "hotkey", "keys": ["ctrl", "c"]})
            await ws.send_json(
                {"type": "set_stream", "fps": 10, "quality": 50, "max_width": 480}
            )

            # Ping / Pong (also serves as synchronization barrier for prior commands)
            await ws.send_json({"type": "ping", "ts": 1700000123})
            pong_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "pong",
            )
            pong = json.loads(pong_msg.data)
            self.assertEqual(pong, {"type": "pong", "ts": 1700000123})

            # Screenshot with updated max_width=480 -> 480x270
            await ws.send_json({"type": "screenshot"})
            shot_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "screenshot_result",
            )
            shot = json.loads(shot_msg.data)
            self.assertEqual(shot["width"], 480)
            self.assertEqual(shot["height"], 270)
            raw_jpeg = base64.b64decode(shot["jpeg_b64"])
            self.assertTrue(raw_jpeg.startswith(b"\xff\xd8"))
            shot_img = Image.open(io.BytesIO(raw_jpeg))
            self.assertEqual(shot_img.size, (480, 270))

            # Verify every recorded input controller action
            self.assertIn(("move_delta", {"dx": 25.5, "dy": -10.0}), self.fake_input.events)
            self.assertIn(("move_abs", {"nx": 0.25, "ny": 0.75}), self.fake_input.events)
            self.assertIn(
                ("click", {"button": "right", "double": False}), self.fake_input.events
            )
            self.assertIn(
                ("click", {"button": "left", "double": True}), self.fake_input.events
            )
            self.assertIn(("mouse_down", {"button": "left"}), self.fake_input.events)
            self.assertIn(("mouse_up", {"button": "left"}), self.fake_input.events)
            self.assertIn(("scroll", {"dy": -3.0, "dx": 1.0}), self.fake_input.events)
            self.assertIn(("type_text", {"text": "привет"}), self.fake_input.events)
            self.assertIn(
                (
                    "press_key",
                    {
                        "key": "enter",
                        "ctrl": True,
                        "alt": False,
                        "shift": True,
                        "win": False,
                    },
                ),
                self.fake_input.events,
            )
            self.assertIn(("hotkey", {"keys": ["ctrl", "c"]}), self.fake_input.events)

    async def test_disconnect_releases_held_mouse_button(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")
            await ws.send_json({"type": "mouse_down", "button": "left"})
            await ws.send_json({"type": "ping", "ts": 1})
            await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "pong",
            )
        # Allow server cleanup to finish
        await asyncio.sleep(0.05)
        self.assertIn(("mouse_down", {"button": "left"}), self.fake_input.events)
        self.assertIn(("mouse_up", {"button": "left"}), self.fake_input.events)

    async def test_firewall_rules_removed_on_stop_when_added_by_us(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        self.server.set_firewall_rules_added(True, runner=fake_run)
        with mock.patch.object(bridge.sys, "platform", "win32"):
            await self.server.stop()
        # Должны быть вызовы delete rule, и только для наших имён.
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("delete", call)
            self.assertTrue(any("AI Work PC Bridge" in part for part in call))

    async def test_ws_rejects_foreign_origin_before_auth(self) -> None:
        # M1: чужой Origin отклоняется 403 до рукопожатия/авторизации.
        with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
            async with self.http.ws_connect(
                self.ws_url, headers={"Origin": "https://evil.example"}
            ):
                pass
        self.assertEqual(ctx.exception.status, 403)
        with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
            await self.http.ws_connect(self.ws_url, headers={"Origin": "null"})
        self.assertEqual(ctx.exception.status, 403)
        async with self.http.ws_connect(
            self.ws_url, headers={"Origin": "http://localhost:8080"}
        ) as ws:
            reply = await self._auth_client(ws)
            self.assertEqual(reply["type"], "auth_ok")

    async def test_rate_limiting_after_five_bad_pins(self) -> None:
        # 5 failed PIN attempts -> each rejected with 4001
        for attempt in range(5):
            async with self.http.ws_connect(self.ws_url) as ws:
                reply = await self._auth_client(ws, pin=f"99999{attempt}")
                self.assertEqual(reply["type"], "auth_error")
                self.assertEqual(reply["message"], "Неверный PIN-код")
                await ws.receive(timeout=2.0)
                self.assertEqual(ws.close_code, bridge.AUTH_CLOSE_INVALID)

        # 6th attempt must be blocked EVEN with the valid PIN!
        async with self.http.ws_connect(self.ws_url) as ws:
            reply = await self._auth_client(ws, pin=self.pin)
            self.assertEqual(reply["type"], "auth_error")
            self.assertTrue(reply.get("rate_limited"))
            self.assertGreaterEqual(reply.get("retry_after", 0), 1)
            await ws.receive(timeout=2.0)
            self.assertEqual(ws.close_code, bridge.AUTH_CLOSE_RATE_LIMITED)

    async def test_udp_discovery_responder(self) -> None:
        self.assertIsNotNone(self.server.actual_discovery_port)
        disc_port = int(self.server.actual_discovery_port or 0)

        def query_udp() -> dict[str, Any]:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2.0)
                # Send unrelated packet first (should be ignored)
                sock.sendto(b"UNRELATED_PACKET", ("127.0.0.1", disc_port))
                # Send real discovery probe
                sock.sendto(bridge.DISCOVERY_PROBE.encode("utf-8"), ("127.0.0.1", disc_port))
                raw, _addr = sock.recvfrom(4096)
                return json.loads(raw.decode("utf-8"))

        reply = await asyncio.to_thread(query_udp)
        self.assertEqual(reply["type"], "pc_announce")
        self.assertEqual(reply["name"], "TEST-PC")
        self.assertEqual(reply["host"], "127.0.0.1")
        self.assertEqual(reply["port"], self.server.actual_port)
        self.assertEqual(reply["version"], bridge.PROTOCOL_VERSION)

    async def test_drag_and_abort_input_rpcs(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")

            await ws.send_json(
                {
                    "type": "drag",
                    "x1": 0.2,
                    "y1": 0.1,
                    "x2": 0.6,
                    "y2": 0.4,
                    "button": "left",
                    "steps": 12,
                    "duration_ms": 150,
                    "seq": 99,
                }
            )
            await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "cursor"
                and json.loads(m.data).get("seq") == 99,
            )
            await ws.send_json({"type": "mouse_down", "button": "right"})
            await ws.send_json({"type": "abort_input"})
            abort_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "abort_ok",
            )
            self.assertEqual(json.loads(abort_msg.data), {"type": "abort_ok"})

            self.assertIn(
                (
                    "drag",
                    {
                        "x1": 0.2,
                        "y1": 0.1,
                        "x2": 0.6,
                        "y2": 0.4,
                        "button": "left",
                        "steps": 12,
                        "duration_ms": 150,
                    },
                ),
                self.fake_input.events,
            )
            self.assertIn(
                ("release_all_inputs", {"buttons": ["left", "right", "middle"]}),
                self.fake_input.events,
            )

    async def test_windows_clipboard_and_grid_screenshot_rpcs(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")

            # list_windows
            await ws.send_json({"type": "list_windows"})
            win_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "windows_result",
            )
            win_data = json.loads(win_msg.data)
            self.assertEqual(
                win_data["active_window"], "Visual Studio Code — ai-work-exp"
            )
            self.assertEqual(len(win_data["windows"]), 4)

            # focus_window
            await ws.send_json({"type": "focus_window", "title": "chrome"})
            focus_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "focus_result",
            )
            self.assertEqual(
                json.loads(focus_msg.data),
                {"type": "focus_result", "ok": True, "title": "Chrome"},
            )

            # clipboard_get
            await ws.send_json({"type": "clipboard_get"})
            cb_get_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "clipboard_result",
            )
            self.assertEqual(
                json.loads(cb_get_msg.data),
                {"type": "clipboard_result", "text": "Буфер обмена ПК"},
            )

            # clipboard_set with paste=True
            await ws.send_json(
                {"type": "clipboard_set", "text": "Новая строка!", "paste": True}
            )
            cb_set_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "clipboard_set_ok",
            )
            self.assertEqual(
                json.loads(cb_set_msg.data),
                {"type": "clipboard_set_ok", "ok": True},
            )
            self.assertEqual(self.fake_clipboard.text, "Новая строка!")
            self.assertIn(("hotkey", {"keys": ["ctrl", "v"]}), self.fake_input.events)

            # screenshot with grid=True
            await ws.send_json({"type": "move_abs", "x": 0.4, "y": 0.6})
            await ws.send_json(
                {"type": "screenshot", "grid": True, "max_width": 1280, "quality": 70}
            )
            shot_msg = await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "screenshot_result",
            )
            shot = json.loads(shot_msg.data)
            self.assertEqual(shot["width"], 1280)
            self.assertEqual(shot["height"], 720)
            self.assertEqual(shot["active_window"], "Chrome")
            self.assertAlmostEqual(shot["cursor_x"], 0.4, places=3)
            self.assertAlmostEqual(shot["cursor_y"], 0.6, places=3)
            raw_jpeg = base64.b64decode(shot["jpeg_b64"])
            self.assertTrue(raw_jpeg.startswith(b"\xff\xd8"))
            self.assertEqual(Image.open(io.BytesIO(raw_jpeg)).size, (1280, 720))

    async def test_disconnect_releases_modifiers_after_keyboard_input(self) -> None:
        async with self.http.ws_connect(self.ws_url) as ws:
            auth_ok = await self._auth_client(ws)
            self.assertEqual(auth_ok["type"], "auth_ok")
            await ws.send_json({"type": "hotkey", "keys": ["ctrl", "a"]})
            await ws.send_json({"type": "ping", "ts": 2})
            await self._recv_until(
                ws,
                lambda m: m.type == WSMsgType.TEXT
                and json.loads(m.data).get("type") == "pong",
            )
        await asyncio.sleep(0.05)
        self.assertIn(
            ("release_all_inputs", {"buttons": []}), self.fake_input.events
        )


class KeepAwakeControllerUnitTests(unittest.TestCase):
    """Verify Win32 SetThreadExecutionState keep-awake flags and safety."""

    def test_enable_and_disable_flags(self) -> None:
        calls: list[int] = []
        ctrl = bridge.KeepAwakeController(
            set_execution_state_fn=lambda flags: calls.append(flags)
            or bridge.ES_CONTINUOUS
        )
        self.assertFalse(ctrl.enabled)

        ok_on = ctrl.set_enabled(True)
        self.assertTrue(ok_on)
        self.assertTrue(ctrl.enabled)
        self.assertEqual(
            calls,
            [
                bridge.ES_CONTINUOUS
                | bridge.ES_SYSTEM_REQUIRED
                | bridge.ES_DISPLAY_REQUIRED
            ],
        )

        ok_off = ctrl.set_enabled(False)
        self.assertTrue(ok_off)
        self.assertFalse(ctrl.enabled)
        self.assertEqual(calls[-1], bridge.ES_CONTINUOUS)

    def test_callback_failure_and_exception_are_safe(self) -> None:
        ctrl_zero = bridge.KeepAwakeController(set_execution_state_fn=lambda _f: 0)
        self.assertFalse(ctrl_zero.set_enabled(True))
        self.assertFalse(ctrl_zero.enabled)

        def boom(_flags: int) -> int:
            raise OSError("SetThreadExecutionState failed")

        ctrl_err = bridge.KeepAwakeController(set_execution_state_fn=boom)
        self.assertFalse(ctrl_err.set_enabled(True))
        self.assertFalse(ctrl_err.enabled)
        self.assertFalse(ctrl_err.set_enabled(False))
        self.assertFalse(ctrl_err.enabled)


class _ChunkedReader:
    """Delivers bytes in small fragments (simulating RFCOMM packet splits)."""

    def __init__(self, data: bytes, chunk_size: int = 3) -> None:
        self._data = data
        self._pos = 0
        self._chunk_size = max(1, chunk_size)

    def recv(self, n: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        take = min(n, self._chunk_size, len(self._data) - self._pos)
        out = self._data[self._pos : self._pos + take]
        self._pos += take
        return out


class BluetoothFramingAndServerUnitTests(unittest.TestCase):
    def test_windows_encryption_is_enforced_by_listener_policy(self) -> None:
        sock = mock.Mock(family=32)
        with (
            mock.patch.object(bridge.sys, "platform", "win32"),
            mock.patch.object(bridge.socket, "AF_BLUETOOTH", 32, create=True),
            mock.patch.object(bridge.socket, "BTPROTO_RFCOMM", 3, create=True),
        ):
            self.assertTrue(bridge._require_rfcomm_encryption(sock))
            sock.setsockopt.assert_called_once_with(3, 2, 1)
            self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=True), True)
            sock.setsockopt.side_effect = OSError("option unavailable")
            self.assertFalse(bridge._require_rfcomm_encryption(sock))
            # Fail closed: an unconfirmed write-only policy rejects the link.
            self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=False), False)
            sock.getsockopt.assert_not_called()

    def test_linux_encryption_requires_medium_security_on_the_accepted_socket(self) -> None:
        sock = mock.Mock(family=31)
        with (
            mock.patch.object(bridge.sys, "platform", "linux"),
            mock.patch.object(bridge.socket, "AF_BLUETOOTH", 31, create=True),
        ):
            self.assertTrue(bridge._require_rfcomm_encryption(sock))
            sock.setsockopt.assert_called_once_with(274, 4, b"\x02\x00")
            sock.getsockopt.return_value = b"\x02\x00"
            self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=True), True)
            sock.getsockopt.return_value = b"\x01\x00"
            self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=True), False)
            sock.getsockopt.side_effect = OSError("query failed")
            self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=True), False)
            # ENOPROTOOPT/EOPNOTSUPP used to be an "unknown" pass; fail closed now.
            for err in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                sock.getsockopt.side_effect = OSError(err, "unsupported")
                self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=False), False)
                self.assertIs(bridge._rfcomm_encryption_status(sock, policy_set=True), False)
        # A non-Bluetooth link (local socketpair in tests) is not applicable.
        pipe = mock.Mock(family=1)
        self.assertIsNone(bridge._rfcomm_encryption_status(pipe, policy_set=False))

    """Verify Bluetooth RFCOMM wire framing, OOM protection, and channel fallback."""

    def test_encode_and_read_bt_frame_json_and_binary_fragmented(self) -> None:
        json_payload = json.dumps(
            {"type": "auth", "pin": "123456", "client": "Привет ПК"},
            ensure_ascii=False,
        ).encode("utf-8")
        jpeg_payload = b"\xff\xd8\xff\xe0FAKE_JPEG_DATA\xff\xd9"

        frame1 = bridge.encode_bt_frame(bridge.BT_FRAME_JSON, json_payload)
        frame2 = bridge.encode_bt_frame(bridge.BT_FRAME_BINARY, jpeg_payload)
        frame3 = bridge.encode_bt_frame(bridge.BT_FRAME_JSON, b"")

        # Exact 5-byte big-endian header: [4-byte len][1-byte kind]
        hdr_len, hdr_kind = struct.unpack(">IB", frame1[:5])
        self.assertEqual(hdr_len, len(json_payload))
        self.assertEqual(hdr_kind, bridge.BT_FRAME_JSON)
        self.assertEqual(frame1[5:], json_payload)

        # Read sequentially across fragmented 2-byte RFCOMM chunks
        reader = _ChunkedReader(frame1 + frame2 + frame3, chunk_size=2)
        self.assertEqual(
            bridge.read_bt_frame(reader), (bridge.BT_FRAME_JSON, json_payload)
        )
        self.assertEqual(
            bridge.read_bt_frame(reader), (bridge.BT_FRAME_BINARY, jpeg_payload)
        )
        self.assertEqual(bridge.read_bt_frame(reader), (bridge.BT_FRAME_JSON, b""))
        # Clean EOF returns None
        self.assertIsNone(bridge.read_bt_frame(reader))

    def test_oversized_frame_and_invalid_kind_rejected(self) -> None:
        # encode_bt_frame rejects oversized payload & invalid kind
        with self.assertRaises(ValueError):
            bridge.encode_bt_frame(
                bridge.BT_FRAME_BINARY, b"x" * 65, max_frame_bytes=64
            )
        with self.assertRaises(ValueError):
            bridge.encode_bt_frame(0x99, b"hello")

        # read_bt_frame rejects declared length > 8MB BEFORE reading payload
        oversized_hdr = struct.pack(
            ">IB", bridge.BT_MAX_FRAME_BYTES + 1, bridge.BT_FRAME_BINARY
        )
        with self.assertRaises(ValueError):
            bridge.read_bt_frame(io.BytesIO(oversized_hdr))

        # Unknown frame kind rejected
        bad_kind_hdr = struct.pack(">IB", 4, 0x05) + b"abcd"
        with self.assertRaises(ValueError):
            bridge.read_bt_frame(io.BytesIO(bad_kind_hdr))

        # Truncated header or truncated payload returns None cleanly
        self.assertIsNone(bridge.read_bt_frame(io.BytesIO(b"\x00\x00")))
        self.assertIsNone(
            bridge.read_bt_frame(
                io.BytesIO(struct.pack(">IB", 10, bridge.BT_FRAME_JSON) + b"123")
            )
        )

    def test_rfcomm_server_channel_fallback_and_graceful_unavailable(self) -> None:
        bound_channels: list[int] = []
        sdp_events: list[tuple[str, Any]] = []

        class _FakeSdp:
            def register(
                self,
                channel: int,
                local_addr: str,
                service_name: str,
                service_uuid: str,
            ) -> bool:
                sdp_events.append(("register", (channel, service_uuid)))
                return True

            def unregister(self) -> None:
                sdp_events.append(("unregister", None))

        class _FakeBtSock:
            def __init__(self) -> None:
                self._channel = 0
                self._closed = False

            def bind(self, addr: tuple[str, int]) -> None:
                _, ch = addr
                if ch == 4:
                    raise OSError("channel 4 busy")
                self._channel = ch
                bound_channels.append(ch)

            def listen(self, _backlog: int) -> None:
                pass

            def getsockname(self) -> tuple[str, int]:
                return ("AA:BB:CC:DD:EE:FF", self._channel)

            def settimeout(self, _t: Optional[float]) -> None:
                pass

            def accept(self) -> tuple[Any, Any]:
                raise OSError("closed")

            def close(self) -> None:
                self._closed = True

        fake_loop = mock.MagicMock()
        fake_loop.is_closed.return_value = False
        bt_server = bridge.BluetoothRfcommServer(
            channel=4,
            socket_factory=_FakeBtSock,
            sdp_registrar=_FakeSdp(),
        )
        self.assertTrue(bt_server.start(fake_loop))
        self.assertEqual(bound_channels, [5])
        self.assertEqual(bt_server.actual_channel, 5)
        self.assertTrue(bt_server.sdp_registered)
        self.assertEqual(bt_server.status_text, "Bluetooth RFCOMM: канал 5")
        self.assertEqual(sdp_events[0], ("register", (5, bridge.SPP_SERVICE_UUID)))

        bt_server.stop()
        self.assertFalse(bt_server.available)
        self.assertEqual(sdp_events[-1], ("unregister", None))

        # Unavailable adapter must degrade gracefully without raising
        def failing_socket() -> Any:
            raise OSError("Bluetooth adapter disabled")

        unavailable = bridge.BluetoothRfcommServer(
            channel=4,
            socket_factory=failing_socket,
            sdp_registrar=_FakeSdp(),
        )
        self.assertFalse(unavailable.start(fake_loop))
        self.assertFalse(unavailable.available)
        self.assertIsNone(unavailable.actual_channel)
        self.assertEqual(unavailable.status_text, "Bluetooth: недоступен")

    def test_cli_flags_for_bluetooth_and_keep_awake(self) -> None:
        parser = bridge.build_arg_parser()
        defaults = parser.parse_args([])
        self.assertEqual(defaults.bt_channel, 4)
        self.assertFalse(defaults.no_bluetooth)
        self.assertFalse(defaults.keep_awake)

        custom = parser.parse_args(
            ["--bt-channel", "7", "--no-bluetooth", "--keep-awake"]
        )
        self.assertEqual(custom.bt_channel, 7)
        self.assertTrue(custom.no_bluetooth)
        self.assertTrue(custom.keep_awake)


class BluetoothAcceptLoopEncryptionTests(unittest.IsolatedAsyncioTestCase):
    """The RFCOMM accept loop fails closed when link encryption is unconfirmed."""

    class _FakeSdp:
        def register(self, channel: int, local_addr: str, service_name: str, service_uuid: str) -> bool:
            return True

        def unregister(self) -> None:
            pass

    def _fake_socketpair_bt(self, *, setsockopt_fails: bool, security: bytes = bytes((2, 0))) -> tuple[Any, Any]:
        suite = self

        class _FakeListener:
            family = getattr(socket, "AF_BLUETOOTH", 32)

            def __init__(self, client: Any) -> None:
                self._client = client
                self._accepts = 0
                self.closed = False

            def bind(self, addr: tuple[str, int]) -> None:
                pass

            def listen(self, _backlog: int) -> None:
                pass

            def getsockname(self) -> tuple[str, int]:
                return ("AA:BB:CC:DD:EE:FF", 4)

            def settimeout(self, _t: Optional[float]) -> None:
                pass

            def setsockopt(self, *args: Any) -> None:
                if setsockopt_fails:
                    raise OSError("encryption policy unsupported")

            def accept(self) -> tuple[Any, Any]:
                self._accepts += 1
                if self._accepts == 1:
                    return self._client, ("11:22:33:44:55:66", 4)
                raise OSError("no more test clients")

            def close(self) -> None:
                self.closed = True

        class _FakeClient:
            family = getattr(socket, "AF_BLUETOOTH", 32)

            def __init__(self) -> None:
                self.closed = False
                self.shutdown_calls = 0

            def getsockopt(self, *args: Any) -> bytes:
                return security

            def shutdown(self, _how: Any) -> None:
                self.shutdown_calls += 1

            def close(self) -> None:
                self.closed = True

        client = _FakeClient()
        return _FakeListener(client), client

    async def _run_accept_loop(
        self, listener: Any
    ) -> tuple[bridge.BluetoothRfcommServer, asyncio.Event, list[Any]]:
        accepted = asyncio.Event()
        seen: list[Any] = []

        async def on_client(transport: Any, peer_id: str) -> None:
            seen.append((transport, peer_id, transport.encrypted))
            accepted.set()

        server = bridge.BluetoothRfcommServer(
            channel=4,
            socket_factory=lambda: listener,
            sdp_registrar=self._FakeSdp(),
            on_client=on_client,
        )
        loop = asyncio.get_running_loop()
        self.assertTrue(server.start(loop))
        return server, accepted, seen

    async def _wait_for(self, predicate: Any, timeout: float = 3.0) -> bool:
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.02)
        return predicate()

    async def test_accept_loop_real_platform_fail_closed(self) -> None:
        if not hasattr(socket, "AF_BLUETOOTH"):
            self.skipTest("Python build without AF_BLUETOOTH")
        if sys.platform == "win32":
            # The listener policy installation failed: every accepted radio
            # link is unconfirmed and must be dropped before any dispatch.
            listener, client = self._fake_socketpair_bt(setsockopt_fails=True)
            server, accepted, seen = await self._run_accept_loop(listener)
            try:
                self.assertTrue(await self._wait_for(lambda: client.closed))
                self.assertFalse(accepted.is_set())
                self.assertEqual(seen, [])
            finally:
                server.stop()

            # A successfully installed write-only policy means the stack itself
            # enforces encryption, so the link is accepted and marked encrypted.
            listener2, client2 = self._fake_socketpair_bt(setsockopt_fails=False)
            server2, accepted2, seen2 = await self._run_accept_loop(listener2)
            try:
                await asyncio.wait_for(accepted2.wait(), timeout=3.0)
                self.assertFalse(client2.closed)
                self.assertEqual(len(seen2), 1)
                self.assertIs(seen2[0][2], True)
            finally:
                server2.stop()
        elif sys.platform.startswith("linux"):
            # BlueZ ground truth: LOW security on the accepted socket rejects,
            # MEDIUM or higher accepts — regardless of the listener report.
            listener, client = self._fake_socketpair_bt(setsockopt_fails=False, security=bytes((1, 0)))
            server, accepted, seen = await self._run_accept_loop(listener)
            try:
                self.assertTrue(await self._wait_for(lambda: client.closed))
                self.assertFalse(accepted.is_set())
            finally:
                server.stop()

            listener2, client2 = self._fake_socketpair_bt(setsockopt_fails=True, security=bytes((2, 0)))
            server2, accepted2, seen2 = await self._run_accept_loop(listener2)
            try:
                await asyncio.wait_for(accepted2.wait(), timeout=3.0)
                self.assertIs(seen2[0][2], True)
            finally:
                server2.stop()
        else:
            self.skipTest("Bluetooth encryption policy is only defined for win32/linux")


class _InMemoryFramedBtTransport:
    """In-memory Bluetooth transport wired with real encode_bt_frame / read_bt_frame_async."""

    transport_kind = "bluetooth"

    def __init__(self) -> None:
        loop = asyncio.get_running_loop()
        self.c2s = asyncio.StreamReader(loop=loop)
        self.s2c = asyncio.StreamReader(loop=loop)
        self.closed = False

    def client_feed_raw(self, raw: bytes) -> None:
        self.c2s.feed_data(raw)

    def client_send_json(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.c2s.feed_data(bridge.encode_bt_frame(bridge.BT_FRAME_JSON, raw))

    def client_close(self) -> None:
        self.c2s.feed_eof()

    async def client_recv_frame(
        self, timeout: float = 3.0
    ) -> Optional[tuple[int, bytes]]:
        return await asyncio.wait_for(
            bridge.read_bt_frame_async(self.s2c), timeout=timeout
        )

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self.closed:
            raise ConnectionResetError("closed")
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.s2c.feed_data(bridge.encode_bt_frame(bridge.BT_FRAME_JSON, raw))

    async def send_bytes(self, data: bytes) -> None:
        if self.closed:
            raise ConnectionResetError("closed")
        self.s2c.feed_data(bridge.encode_bt_frame(bridge.BT_FRAME_BINARY, data))

    async def recv_frame(
        self, *, timeout: Optional[float] = None
    ) -> Optional[tuple[int, bytes]]:
        if self.closed:
            return None
        coro = bridge.read_bt_frame_async(self.c2s)
        if timeout is not None:
            return await asyncio.wait_for(coro, timeout=timeout)
        return await coro

    async def close(self, *, code: int = 1000, message: bytes = b"") -> None:
        del code, message
        if not self.closed:
            self.closed = True
            self.s2c.feed_eof()
            self.c2s.feed_eof()


class BluetoothSessionIntegrationTests(unittest.IsolatedAsyncioTestCase):
    """Full Bluetooth session & keep-awake lifecycle tests without a BT adapter."""

    async def asyncSetUp(self) -> None:
        self.pin = "654321"
        self.fake_input = FakeInputController(width=1920, height=1080)
        self.fake_windows = FakeWindowManager()
        self.fake_clipboard = FakeClipboard(initial="Буфер Bluetooth")
        self.keep_awake_calls: list[tuple[int, int]] = []
        self.keep_awake = bridge.KeepAwakeController(
            set_execution_state_fn=lambda flags: self.keep_awake_calls.append(
                (flags, threading.get_ident())
            )
            or bridge.ES_CONTINUOUS
        )
        self.capturer = bridge.ScreenCapturer(
            max_width=640,
            quality=65,
            draw_cursor=False,
            capture_fn=lambda: _make_fake_desktop_image(1280, 720),
            cursor_pos_fn=self.fake_input.get_cursor_pos,
        )
        self.server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            pin=self.pin,
            fps=20,
            quality=65,
            max_width=640,
            input_controller=self.fake_input,
            screen_capturer=self.capturer,
            window_manager=self.fake_windows,
            clipboard_manager=self.fake_clipboard,
            keep_awake_controller=self.keep_awake,
            host_name="BT-TEST-PC",
            max_auth_failures=5,
            auth_lockout_seconds=30.0,
        )

    async def _recv_bt_json_until(
        self,
        transport: _InMemoryFramedBtTransport,
        msg_type: str,
        *,
        timeout: float = 3.0,
    ) -> dict[str, Any]:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for BT JSON type={msg_type}")
            frame = await transport.client_recv_frame(timeout=rem)
            self.assertIsNotNone(frame)
            assert frame is not None
            kind, payload = frame
            if kind == bridge.BT_FRAME_JSON:
                data = json.loads(payload.decode("utf-8"))
                if data.get("type") == msg_type:
                    return data

    async def test_bluetooth_auth_advertises_desktop_ids_and_correlates_replies(self) -> None:
        transport = _InMemoryFramedBtTransport()
        task = asyncio.create_task(
            self.server.handle_bluetooth_connection(transport, "bt:11:22:33:44:55:66")
        )
        try:
            transport.client_send_json({"type": "auth", "pin": self.pin})
            auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
            self.assertIn("desktop_request_ids", auth_ok["capabilities"])
            transport.client_send_json({
                "type": "clipboard_set", "text": "test from phone", "request_id": "set-1",
            })
            transport.client_send_json({"type": "clipboard_get", "request_id": "read-2"})
            self.assertEqual(await self._recv_bt_json_until(transport, "clipboard_set_ok"), {
                "type": "clipboard_set_ok", "ok": True, "request_id": "set-1",
            })
            self.assertEqual(await self._recv_bt_json_until(transport, "clipboard_result"), {
                "type": "clipboard_result", "text": "test from phone", "request_id": "read-2",
            })
        finally:
            transport.client_close()
            await asyncio.wait_for(task, timeout=2)

    async def test_bluetooth_auth_advertises_observation_ids_and_correlates_replies(self) -> None:
        transport = _InMemoryFramedBtTransport()
        task = asyncio.create_task(
            self.server.handle_bluetooth_connection(transport, "bt:11:22:33:44:55:66")
        )
        try:
            transport.client_send_json({"type": "auth", "pin": self.pin})
            auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
            self.assertIn("observation_request_ids", auth_ok["capabilities"])
            transport.client_send_json({"type": "list_windows", "request_id": "windows-1"})
            transport.client_send_json({"type": "screenshot", "request_id": "frame-2"})
            windows = await self._recv_bt_json_until(transport, "windows_result")
            shot = await self._recv_bt_json_until(transport, "screenshot_result")
            self.assertEqual(windows["request_id"], "windows-1")
            self.assertEqual(shot["request_id"], "frame-2")
            self.assertTrue(windows["active_window"])
            self.assertEqual(shot["active_window"], windows["active_window"])
            self.assertTrue(base64.b64decode(shot["jpeg_b64"]))
        finally:
            transport.client_close()
            await asyncio.wait_for(task, timeout=2)

    async def test_bluetooth_auth_advertises_system_ids_and_correlates_replies(self) -> None:
        transport = _InMemoryFramedBtTransport()
        task = asyncio.create_task(
            self.server.handle_bluetooth_connection(transport, "bt:11:22:33:44:55:66")
        )
        try:
            transport.client_send_json({"type": "auth", "pin": self.pin})
            auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
            self.assertIn("system_request_ids", auth_ok["capabilities"])
            with (
                mock.patch.object(
                    self.server.health_collector, "collect", return_value={"cpu_percent": 9},
                ),
                mock.patch.object(
                    self.server, "power_runner", return_value=(True, "Accepted"),
                ) as run,
            ):
                transport.client_send_json({"type": "get_system_health", "request_id": "check-1"})
                self.assertEqual(await self._recv_bt_json_until(transport, "system_health"), {
                    "type": "system_health", "cpu_percent": 9, "request_id": "check-1",
                })
                transport.client_send_json({
                    "type": "power_action", "action": "lock", "confirmed": True,
                    "request_id": "lock-2",
                })
                self.assertEqual(await self._recv_bt_json_until(transport, "power_action_result"), {
                    "type": "power_action_result", "ok": True, "action": "lock",
                    "message": "Accepted", "request_id": "lock-2",
                })
                run.assert_called_once_with("lock")
        finally:
            transport.client_close()
            await asyncio.wait_for(task, timeout=2)

    async def test_bluetooth_auth_advertises_and_correlates_abort_release(self) -> None:
        transport = _InMemoryFramedBtTransport()
        task = asyncio.create_task(
            self.server.handle_bluetooth_connection(transport, "bt:11:22:33:44:55:66")
        )
        try:
            transport.client_send_json({"type": "auth", "pin": self.pin})
            auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
            self.assertIn("input_abort_request_ids", auth_ok["capabilities"])
            transport.client_send_json({"type": "mouse_down", "button": "left"})
            transport.client_send_json({"type": "abort_input", "request_id": "release-1"})
            self.assertEqual(await self._recv_bt_json_until(transport, "abort_ok"), {
                "type": "abort_ok", "request_id": "release-1",
            })
            self.assertEqual(self.fake_input.events, [
                ("mouse_down", {"button": "left"}),
                ("mouse_up", {"button": "left"}),
                ("mouse_up", {"button": "right"}),
                ("mouse_up", {"button": "middle"}),
                ("release_all_inputs", {"buttons": ["left", "right", "middle"]}),
            ])
        finally:
            transport.client_close()
            await asyncio.wait_for(task, timeout=2)

    async def test_bluetooth_abort_interrupts_active_and_queued_drags(self) -> None:
        transport = _InMemoryFramedBtTransport()
        loop = asyncio.get_running_loop()
        pressed = asyncio.Event()
        flags: list[int] = []

        def send_inputs(inputs: list[bridge.INPUT]) -> int:
            for event in inputs:
                if event.type == bridge.INPUT_MOUSE:
                    flags.append(event.mi.dwFlags)
                    if event.mi.dwFlags == bridge.MOUSEEVENTF_LEFTDOWN:
                        loop.call_soon_threadsafe(pressed.set)
            return len(inputs)

        self.server.input_controller = bridge.WindowsInputController(
            send_inputs_fn=send_inputs,
            get_cursor_pos_fn=lambda: (0, 0),
            get_screen_size_fn=lambda: (1920, 1080),
        )
        task = asyncio.create_task(
            self.server.handle_bluetooth_connection(transport, start_stream=False)
        )
        try:
            transport.client_send_json({"type": "auth", "pin": self.pin})
            await self._recv_bt_json_until(transport, "auth_ok")
            transport.client_send_json({
                "type": "drag", "button": "left", "x2": 0.8,
                "steps": 1, "duration_ms": 2800,
            })
            await asyncio.wait_for(pressed.wait(), 1)
            transport.client_send_json({"type": "frame_ack", "count": 1})
            transport.client_send_json({"type": "drag", "button": "right"})
            transport.client_send_json({"type": "abort_input", "request_id": "cancel-1"})

            self.assertEqual(
                await self._recv_bt_json_until(transport, "abort_ok", timeout=1),
                {"type": "abort_ok", "request_id": "cancel-1"},
            )
            move_flags = bridge.MOUSEEVENTF_MOVE | bridge.MOUSEEVENTF_ABSOLUTE
            self.assertEqual(flags.count(move_flags), 1)
            self.assertEqual(flags.count(bridge.MOUSEEVENTF_LEFTDOWN), 1)
            self.assertIn(bridge.MOUSEEVENTF_LEFTUP, flags)
            self.assertNotIn(bridge.MOUSEEVENTF_RIGHTDOWN, flags)

            transport.client_send_json({
                "type": "drag", "button": "right", "x2": 0.5,
                "steps": 1, "duration_ms": 0,
            })
            transport.client_send_json({"type": "ping"})
            await self._recv_bt_json_until(transport, "pong")
            self.assertEqual(flags.count(bridge.MOUSEEVENTF_RIGHTDOWN), 1)
        finally:
            transport.client_close()
            await asyncio.wait_for(task, 4)

    async def test_odp_confirmation_requires_auth_and_auth_reports_installation_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bridge_id = bridge._load_or_create_bridge_id(root / "bridge")
            self.server._bridge_id = bridge_id
            self.server.odp_store = bridge.OdpSandboxFileStore(root / "drop")
            payload = b"confirmed"
            digest = hashlib.sha256(payload).hexdigest()
            self.server.odp_store.commit_bytes("report.txt", payload, digest)
            request = {
                "type": "file_confirm", "request_id": "confirm-0",
                "name": "report.txt", "sha256": digest,
            }

            for authenticated in (False, True):
                transport = _InMemoryFramedBtTransport()
                task = asyncio.create_task(
                    self.server.handle_bluetooth_connection(transport, "bt:11:22:33:44:55:66")
                )
                try:
                    if authenticated:
                        transport.client_send_json({"type": "auth", "pin": self.pin})
                        auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
                        self.assertEqual(auth_ok["bridge_id"], bridge_id)
                        self.assertIn("file_confirm", auth_ok["capabilities"])
                    transport.client_send_json(request)
                    if authenticated:
                        self.assertEqual(
                            await self._recv_bt_json_until(transport, "file_confirm_result"),
                            {"type": "file_confirm_result", "request_id": "confirm-0", "ok": True},
                        )
                    else:
                        auth_error = await self._recv_bt_json_until(transport, "auth_error")
                        self.assertNotIn("bridge_id", auth_error)
                finally:
                    if not transport.closed:
                        transport.client_close()
                    await asyncio.wait_for(task, timeout=2)

    async def test_odp_verify_after_upload_ack_is_lost(self) -> None:
        class DisconnectOnUploadReply(_InMemoryFramedBtTransport):
            result: dict[str, Any] | None = None

            async def send_json(self, payload: dict[str, Any]) -> None:
                if payload.get("type") == "file_put_result":
                    self.result = payload
                    await self.close()
                else:
                    await super().send_json(payload)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.server._bridge_id = bridge._load_or_create_bridge_id(root / "bridge")
            self.server.odp_store = bridge.OdpSandboxFileStore(root / "drop")
            payload = b"inventory saved before disconnect"
            digest = hashlib.sha256(payload).hexdigest()
            name = "inventory.txt"
            peer = "bt:11:22:33:44:55:66"
            auth = {"type": "auth", "pin": self.pin}
            first = DisconnectOnUploadReply()
            task = asyncio.create_task(self.server.handle_bluetooth_connection(first, peer))
            try:
                first.client_send_json(auth)
                original = await self._recv_bt_json_until(first, "auth_ok")
                first.client_send_json({
                    "type": "file_put", "request_id": "put-1",
                    "transfer_id": "transfer-1", "name": name,
                    "chunk_index": 0, "total_chunks": 1, "sha256": digest,
                    "data_b64": base64.b64encode(payload).decode("ascii"),
                })
                await asyncio.wait_for(task, timeout=3)
                self.assertTrue(first.closed)
                self.assertIsNotNone(first.result)
                self.assertTrue(first.result["ok"])
                self.assertEqual((root / "drop" / name).read_bytes(), payload)
            finally:
                if not first.closed:
                    first.client_close()
                await asyncio.wait_for(task, timeout=3)

            second = _InMemoryFramedBtTransport()
            task = asyncio.create_task(self.server.handle_bluetooth_connection(second, peer))
            try:
                second.client_send_json(auth)
                restarted = await self._recv_bt_json_until(second, "auth_ok")
                self.assertEqual(original["bridge_id"], restarted["bridge_id"])
                second.client_send_json({
                    "type": "file_confirm", "request_id": "confirm-1",
                    "name": name, "sha256": digest,
                })
                self.assertEqual(
                    await self._recv_bt_json_until(second, "file_confirm_result"),
                    {"type": "file_confirm_result", "request_id": "confirm-1", "ok": True},
                )
            finally:
                second.client_close()
                await asyncio.wait_for(task, timeout=3)

    async def test_bluetooth_full_session_auth_keep_awake_input_screenshot_ping(
        self,
    ) -> None:
        loop_tid = threading.get_ident()
        transport = _InMemoryFramedBtTransport()
        server_task = asyncio.create_task(
            self.server.handle_bluetooth_connection(
                transport, "bt:11:22:33:44:55:66", start_stream=True
            )
        )

        # 1. Authenticate with valid PIN
        transport.client_send_json(
            {"type": "auth", "pin": self.pin, "client": "Android BT"}
        )
        auth_ok = await self._recv_bt_json_until(transport, "auth_ok")
        self.assertEqual(auth_ok["host_name"], "BT-TEST-PC")
        self.assertEqual(auth_ok["width"], 1920)
        self.assertEqual(auth_ok["height"], 1080)
        self.assertIs(auth_ok["encrypted"], False)

        transport.client_send_json({"type": "odp_capabilities", "request_id": "cap-bt"})
        capabilities = await self._recv_bt_json_until(transport, "odp_capabilities_result")
        self.assertEqual(capabilities["request_id"], "cap-bt")
        self.assertEqual(capabilities["transport"], "bluetooth")
        self.assertIs(capabilities["encrypted"], False)

        # Verify at least one streamed JPEG frame arrives as BT_FRAME_BINARY
        got_jpeg = False
        for _ in range(10):
            frame = await transport.client_recv_frame(timeout=2.0)
            self.assertIsNotNone(frame)
            assert frame is not None
            if frame[0] == bridge.BT_FRAME_BINARY:
                self.assertTrue(frame[1].startswith(b"\xff\xd8"))
                got_jpeg = True
                break
        self.assertTrue(got_jpeg, "Expected streamed JPEG frame over Bluetooth")

        # 2. keep_awake ON (must execute on main asyncio event loop thread)
        transport.client_send_json({"type": "keep_awake", "enabled": True})
        ka_ok = await self._recv_bt_json_until(transport, "keep_awake_ok")
        self.assertTrue(ka_ok["enabled"])
        self.assertTrue(self.keep_awake.enabled)
        expected_on = (
            bridge.ES_CONTINUOUS
            | bridge.ES_SYSTEM_REQUIRED
            | bridge.ES_DISPLAY_REQUIRED
        )
        self.assertEqual(self.keep_awake_calls[-1], (expected_on, loop_tid))

        # 3. mouse_move + click + text + screenshot + ping
        transport.client_send_json({"type": "mouse_move", "dx": 14.0, "dy": -6.0})
        transport.client_send_json({"type": "click", "button": "left", "double": False})
        transport.client_send_json({"type": "text", "text": "Привет Bluetooth"})
        transport.client_send_json({"type": "screenshot", "grid": True})
        shot = await self._recv_bt_json_until(transport, "screenshot_result")
        self.assertTrue(base64.b64decode(shot["jpeg_b64"]).startswith(b"\xff\xd8"))

        transport.client_send_json({"type": "ping", "ts": 999})
        pong = await self._recv_bt_json_until(transport, "pong")
        self.assertEqual(pong, {"type": "pong", "ts": 999})

        self.assertIn(("move_delta", {"dx": 14.0, "dy": -6.0}), self.fake_input.events)
        self.assertIn(
            ("click", {"button": "left", "double": False}), self.fake_input.events
        )
        self.assertIn(("type_text", {"text": "Привет Bluetooth"}), self.fake_input.events)

        # 4. Disconnect last client -> keep_awake MUST automatically reset to False!
        transport.client_close()
        await asyncio.wait_for(server_task, timeout=3.0)
        self.assertFalse(self.keep_awake.enabled)
        self.assertEqual(self.keep_awake_calls[-1], (bridge.ES_CONTINUOUS, loop_tid))

    async def test_bluetooth_local_keep_awake_preserved_on_disconnect_and_reset_on_stop(
        self,
    ) -> None:
        self.server.set_local_keep_awake(True)
        self.assertTrue(self.keep_awake.enabled)

        transport = _InMemoryFramedBtTransport()
        server_task = asyncio.create_task(
            self.server.handle_bluetooth_connection(
                transport, "bt:AA:BB:CC:DD:EE:FF", start_stream=False
            )
        )
        transport.client_send_json({"type": "auth", "pin": self.pin, "client": "Phone"})
        await self._recv_bt_json_until(transport, "auth_ok")
        transport.client_send_json({"type": "keep_awake", "enabled": True})
        await self._recv_bt_json_until(transport, "keep_awake_ok")

        # Client disconnects -> local GUI/flag pin keeps keep_awake active
        transport.client_close()
        await asyncio.wait_for(server_task, timeout=3.0)
        self.assertTrue(self.keep_awake.enabled)

        # Server stop() -> MUST reset keep_awake back to False (ES_CONTINUOUS)
        await self.server.stop()
        self.assertFalse(self.keep_awake.enabled)
        self.assertEqual(self.keep_awake_calls[-1][0], bridge.ES_CONTINUOUS)

    async def test_bluetooth_oversized_frame_closes_connection_and_rate_limit(
        self,
    ) -> None:
        # 5 wrong PINs -> 6th blocked even with right PIN
        bt_peer = "bt:99:88:77:66:55:44"
        for i in range(5):
            t = _InMemoryFramedBtTransport()
            task = asyncio.create_task(
                self.server.handle_bluetooth_connection(t, bt_peer, start_stream=False)
            )
            t.client_send_json({"type": "auth", "pin": f"00000{i}"})
            err = await self._recv_bt_json_until(t, "auth_error")
            self.assertEqual(err["message"], "Неверный PIN-код")
            await asyncio.wait_for(task, timeout=2.0)
            self.assertTrue(t.closed)

        t_locked = _InMemoryFramedBtTransport()
        task_locked = asyncio.create_task(
            self.server.handle_bluetooth_connection(
                t_locked, bt_peer, start_stream=False
            )
        )
        t_locked.client_send_json({"type": "auth", "pin": self.pin})
        err_locked = await self._recv_bt_json_until(t_locked, "auth_error")
        self.assertTrue(err_locked.get("rate_limited"))
        await asyncio.wait_for(task_locked, timeout=2.0)

        # Oversized frame after auth immediately closes connection
        t_big = _InMemoryFramedBtTransport()
        task_big = asyncio.create_task(
            self.server.handle_bluetooth_connection(
                t_big, "bt:12:34:56:78:9A:BC", start_stream=False
            )
        )
        t_big.client_send_json({"type": "auth", "pin": self.pin})
        await self._recv_bt_json_until(t_big, "auth_ok")
        t_big.client_feed_raw(
            struct.pack(">IB", bridge.BT_MAX_FRAME_BYTES + 100, bridge.BT_FRAME_JSON)
        )
        await asyncio.wait_for(task_big, timeout=2.0)
        self.assertTrue(t_big.closed)

    async def test_bluetooth_socketpair_full_session(self) -> None:
        """Exercises _BluetoothSocketTransport over real OS socket.socketpair()."""
        srv_sock, cli_sock = socket.socketpair()
        try:
            server_task = asyncio.create_task(
                self.server.handle_bluetooth_socket(
                    srv_sock, "bt:socketpair", start_stream=False
                )
            )

            def client_exchange() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
                cli_sock.settimeout(3.0)
                cli_sock.sendall(
                    bridge.encode_bt_frame(
                        bridge.BT_FRAME_JSON,
                        json.dumps(
                            {"type": "auth", "pin": self.pin, "client": "SockPair"}
                        ).encode("utf-8"),
                    )
                )

                def next_type(expected: str) -> dict[str, Any]:
                    for _ in range(10):
                        frame = bridge.read_bt_frame(cli_sock)
                        if frame is None:
                            raise AssertionError(f"EOF waiting for {expected}")
                        if frame[0] == bridge.BT_FRAME_JSON:
                            obj = json.loads(frame[1].decode("utf-8"))
                            if obj.get("type") == expected:
                                return obj
                    raise AssertionError(f"Did not receive {expected}")

                auth_ok = next_type("auth_ok")
                cli_sock.sendall(
                    bridge.encode_bt_frame(
                        bridge.BT_FRAME_JSON,
                        json.dumps({"type": "keep_awake", "enabled": True}).encode("utf-8"),
                    )
                )
                ka_ok = next_type("keep_awake_ok")

                cli_sock.sendall(
                    bridge.encode_bt_frame(
                        bridge.BT_FRAME_JSON,
                        json.dumps({"type": "mouse_move", "dx": 5, "dy": 7}).encode("utf-8"),
                    )
                )
                cli_sock.sendall(
                    bridge.encode_bt_frame(
                        bridge.BT_FRAME_JSON,
                        json.dumps({"type": "screenshot"}).encode("utf-8"),
                    )
                )
                shot = next_type("screenshot_result")

                cli_sock.sendall(
                    bridge.encode_bt_frame(
                        bridge.BT_FRAME_JSON,
                        json.dumps({"type": "ping", "ts": 77}).encode("utf-8"),
                    )
                )
                pong = next_type("pong")
                return auth_ok, ka_ok, shot, pong

            auth_ok, ka_ok, shot, pong = await asyncio.to_thread(client_exchange)
            self.assertEqual(auth_ok["type"], "auth_ok")
            self.assertIs(auth_ok["encrypted"], False)
            self.assertTrue(ka_ok["enabled"])
            self.assertTrue(self.keep_awake.enabled)
            self.assertTrue(base64.b64decode(shot["jpeg_b64"]).startswith(b"\xff\xd8"))
            self.assertEqual(pong, {"type": "pong", "ts": 77})
            self.assertIn(("move_delta", {"dx": 5.0, "dy": 7.0}), self.fake_input.events)

            cli_sock.close()
            await asyncio.wait_for(server_task, timeout=3.0)
            self.assertFalse(self.keep_awake.enabled)
        finally:
            for s in (cli_sock, srv_sock):
                try:
                    s.close()
                except OSError:
                    pass


class AuthRateLimiterSecurityTests(unittest.TestCase):
    """H1: экспоненциальный lockout, глобальный счётчик, сброс только по времени."""

    def setUp(self) -> None:
        self.now = 1000.0
        self.limiter = bridge.AuthRateLimiter(
            max_failures=5,
            lockout_seconds=60.0,
            clock=lambda: self.now,
        )

    def _fail(self, ip: str, times: int) -> None:
        for _ in range(times):
            self.limiter.record_failure(ip)

    def _advance(self, seconds: float) -> None:
        self.now += seconds

    def test_exponential_lockout_ladder_60_300_1800(self) -> None:
        self._fail("10.0.0.1", 5)
        self.assertEqual(self.limiter.remaining_lockout("10.0.0.1"), 60.0)

        self._advance(61)
        self.assertEqual(self.limiter.remaining_lockout("10.0.0.1"), 0.0)
        self._fail("10.0.0.1", 5)
        self.assertEqual(self.limiter.remaining_lockout("10.0.0.1"), 300.0)

        self._advance(301)
        self.assertEqual(self.limiter.remaining_lockout("10.0.0.1"), 0.0)
        self._fail("10.0.0.1", 5)
        self.assertEqual(self.limiter.remaining_lockout("10.0.0.1"), 1800.0)

    def test_success_does_not_reset_counter(self) -> None:
        self._fail("10.0.0.2", 3)
        self.limiter.record_success("10.0.0.2")
        self._fail("10.0.0.2", 2)
        # 3 + 2 = 5 неудач несмотря на успех между ними -> блокировка.
        self.assertGreater(self.limiter.remaining_lockout("10.0.0.2"), 0)

    def test_global_failure_counter_locks_all_ips(self) -> None:
        # По 4 неудачи с пяти разных IP: локально никто не заблокирован.
        for i in range(5):
            self._fail(f"10.1.0.{i + 1}", 4)
            self.assertEqual(self.limiter.remaining_lockout(f"10.1.0.{i + 1}"), 0.0)
        # Глобальный порог (20) достигнут -> общая блокировка.
        self.assertGreater(self.limiter.global_remaining_lockout(), 0)

        self._advance(61)
        self.assertEqual(self.limiter.global_remaining_lockout(), 0.0)
        self.assertEqual(self.limiter.remaining_lockout("10.1.0.1"), 0.0)

    def test_global_escalation_and_success_reset(self) -> None:
        def distributed_failures() -> None:
            for index in range(self.limiter.GLOBAL_MAX_FAILURES):
                self._fail(f"host-{index}", 1)

        for expected in (60, 300, 1800, 1800):
            distributed_failures()
            self.assertEqual(self.limiter.global_remaining_lockout(), expected)
            self._advance(expected)
            self.assertEqual(self.limiter.global_remaining_lockout(), 0)

        # Успешный вход владельца не возвращает атакующему окно попыток.
        self._fail("before-success", 1)
        self.limiter.record_success("valid-client")
        distributed_failures()
        self.assertEqual(self.limiter.global_remaining_lockout(), 1800)

    def test_global_escalation_decays_only_after_quiet_hour(self) -> None:
        for _ in range(3):
            for index in range(self.limiter.GLOBAL_MAX_FAILURES):
                self._fail(f"h-{index}", 1)
            self.now += self.limiter.global_remaining_lockout()
        self.now += self.limiter.LEVEL_DECAY_SECONDS
        for index in range(self.limiter.GLOBAL_MAX_FAILURES):
            self._fail(f"late-{index}", 1)
        self.assertEqual(self.limiter.global_remaining_lockout(), 60)

class QuickCodeHealthAndFirewallUnitTests(unittest.TestCase):
    """Verify quick_code formatting, extended /health payload, and firewall helper."""

    def test_format_quick_code_and_status_property(self) -> None:
        self.assertEqual(
            bridge.format_quick_code("192.168.1.61", 8765, "123456"),
            "192.168.1.61:8765#123456",
        )
        self.assertEqual(
            bridge.format_quick_code("  10.0.0.5 ", 9000, " 000123 "),
            "10.0.0.5:9000#000123",
        )
        status = bridge.ServerStatus(
            running=True,
            pin="654321",
            lan_ip="192.168.0.42",
            port=8765,
            discovery_port=8766,
        )
        self.assertEqual(status.quick_code, "192.168.0.42:8765#654321")

    def test_tls_quick_code_carries_tls_port_and_sha256_fingerprint(self) -> None:
        fingerprint = "ab" * 32
        self.assertEqual(
            bridge.format_quick_code(
                "192.168.1.61",
                8765,
                "123456",
                tls_port=8767,
                tls_fingerprint=fingerprint.upper(),
            ),
            f"192.168.1.61:8767#123456#{fingerprint}",
        )
        status = bridge.ServerStatus(
            running=True,
            pin="654321",
            lan_ip="192.168.0.42",
            port=8765,
            discovery_port=8766,
            tls_port=8767,
            tls_fingerprint=fingerprint,
        )
        self.assertEqual(
            status.quick_code,
            f"192.168.0.42:8767#654321#{fingerprint}",
        )
        with self.assertRaises(ValueError):
            bridge.format_quick_code(
                "192.168.1.61",
                8767,
                "123456",
                tls_fingerprint="not-a-sha256",
            )

    def test_extended_health_payload_preserves_legacy_fields_without_pin(self) -> None:
        fake_ka = bridge.KeepAwakeController(
            set_execution_state_fn=lambda _f: bridge.ES_CONTINUOUS
        )
        server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=8765,
            enable_discovery=False,
            enable_bluetooth=False,
            pin="987654",
            input_controller=FakeInputController(),
            screen_capturer=bridge.ScreenCapturer(
                capture_fn=lambda: _make_fake_desktop_image(640, 360)
            ),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
            keep_awake_controller=fake_ka,
            host_name="HEALTH-PC",
        )

        payload = server._build_health_payload()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["protocol"], bridge.PROTOCOL_VERSION)
        self.assertEqual(payload["version"], bridge.PROTOCOL_VERSION)
        self.assertNotIn("host_name", payload)
        self.assertNotIn("platform", payload)
        self.assertNotIn("pin", payload)

        detailed = server._build_health_payload(include_details=True)
        self.assertEqual(detailed["host_name"], "HEALTH-PC")
        self.assertEqual(detailed["platform"], sys.platform)
        self.assertEqual(detailed["port"], 8765)
        self.assertIsNone(detailed["bluetooth_channel"])
        self.assertFalse(detailed["keep_awake"])
        self.assertEqual(detailed["connected_clients"], 0)
        self.assertNotIn("pin", detailed)

        server.actual_bt_channel = 5
        fake_ka.set_enabled(True)
        payload2 = server._build_health_payload(include_details=True)
        self.assertEqual(payload2["bluetooth_channel"], 5)
        self.assertTrue(payload2["keep_awake"])

    def test_open_windows_firewall_ports_win32_and_linux(self) -> None:
        recorded: list[list[str]] = []

        def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            recorded.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(bridge.sys, "platform", "win32"):
            ok, msg = bridge.open_windows_firewall_ports(
                8765, 8766, runner=fake_run
            )
            self.assertTrue(ok)
            self.assertIn("8765", msg)
            self.assertEqual(recorded[0][0], "powershell")
            self.assertIn("-Verb RunAs", recorded[0][-1])
            self.assertIn("Fix_Windows_Firewall.bat", recorded[0][-1])

            recorded.clear()
            ok_custom, _ = bridge.open_windows_firewall_ports(
                9100, 9101, runner=fake_run
            )
            self.assertTrue(ok_custom)
            self.assertIn("localport=9100", recorded[0][-1])
            self.assertIn("localport=9101", recorded[0][-1])
            # M3: только частная/доменная сеть и привязка к python.exe.
            self.assertIn("profile=private,domain", recorded[0][-1])
            self.assertIn("program=", recorded[0][-1])

        with mock.patch.object(bridge.sys, "platform", "linux"):
            ok_linux, msg_linux = bridge.open_windows_firewall_ports(
                8765, 8766, runner=fake_run
            )
            self.assertFalse(ok_linux)
            self.assertIn("ufw allow 8765/tcp", msg_linux)


class LinuxPlatformSupportUnitTests(unittest.TestCase):
    """Verify LinuxInputController, Linux ScreenCapturer, KeepAwake no-op, and auto-selection."""

    def test_linux_input_move_click_drag_scroll_text_key_hotkey(self) -> None:
        calls: list[tuple[list[str], Optional[str]]] = []
        cursor = [100, 200]

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), kwargs.get("input")))
            if cmd == ["xdotool", "getdisplaygeometry"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="2560 1440\n", stderr="")
            if cmd == ["xdotool", "getmouselocation", "--shell"]:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=f"X={cursor[0]}\nY={cursor[1]}\nSCREEN=0\nWINDOW=123\n",
                    stderr="",
                )
            if len(cmd) == 4 and cmd[:2] == ["xdotool", "mousemove"]:
                cursor[0] = int(cmd[2])
                cursor[1] = int(cmd[3])
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        sleeps: list[float] = []
        ctrl = bridge.LinuxInputController(runner=fake_run, sleep_fn=sleeps.append)

        # Screen geometry & cursor
        self.assertEqual(ctrl.get_screen_size(), (2560, 1440))
        self.assertEqual(ctrl.get_cursor_pos(), (100, 200))

        # Relative move + clamping
        ctrl.move_delta(15.0, -20.0)
        self.assertEqual(cursor, [115, 180])
        self.assertIn(["xdotool", "mousemove", "115", "180"], [c[0] for c in calls])

        ctrl.move_delta(99999, -99999)
        self.assertEqual(cursor, [2559, 0])

        # Absolute normalized move
        nx, ny = ctrl.move_abs(0.5, 0.25)
        self.assertAlmostEqual(nx, 0.5)
        self.assertAlmostEqual(ny, 0.25)
        self.assertEqual(cursor, [int(round(0.5 * 2559)), int(round(0.25 * 1439))])

        # Clicks & mouse down/up
        calls.clear()
        ctrl.click("left", double=False)
        ctrl.click("right", double=True)
        ctrl.mouse_down("middle")
        ctrl.mouse_up("middle")
        cmds = [c[0] for c in calls]
        self.assertEqual(cmds[0], ["xdotool", "click", "1"])
        self.assertEqual(cmds[1], ["xdotool", "click", "--repeat", "2", "--delay", "30", "3"])
        self.assertEqual(cmds[2], ["xdotool", "mousedown", "2"])
        self.assertEqual(cmds[3], ["xdotool", "mouseup", "2"])

        # Drag interpolation + guaranteed mouseup even on failure
        calls.clear()
        sleeps.clear()
        end_x, end_y = ctrl.drag(0.1, 0.2, 0.9, 0.8, button="left", steps=3, duration_ms=60)
        self.assertAlmostEqual(end_x, 0.9)
        self.assertAlmostEqual(end_y, 0.8)
        self.assertEqual(len(sleeps), 3)
        drag_cmds = [c[0] for c in calls if c[0][:2] != ["xdotool", "getdisplaygeometry"]]
        self.assertEqual(drag_cmds[0][:2], ["xdotool", "mousemove"])
        self.assertEqual(drag_cmds[1], ["xdotool", "mousedown", "1"])
        self.assertEqual(drag_cmds[-1], ["xdotool", "mouseup", "1"])

        calls.clear()
        fail_ctrl = bridge.LinuxInputController(
            runner=fake_run,
            sleep_fn=lambda _dt: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        with self.assertRaises(RuntimeError):
            fail_ctrl.drag(0.1, 0.1, 0.5, 0.5, button="right", steps=3, duration_ms=30)
        self.assertEqual(calls[-1][0], ["xdotool", "mouseup", "3"])

        # Scroll vertical & horizontal
        calls.clear()
        ctrl.scroll(dy=2.0, dx=-1.0)
        ctrl.scroll(dy=-3.0, dx=2.0)
        scroll_cmds = [c[0] for c in calls]
        self.assertEqual(
            scroll_cmds,
            [
                ["xdotool", "click", "--repeat", "2", "4"],
                ["xdotool", "click", "6"],
                ["xdotool", "click", "--repeat", "3", "5"],
                ["xdotool", "click", "--repeat", "2", "7"],
            ],
        )

        # Text typing (Unicode Cyrillic & leading dash safe with --)
        calls.clear()
        ctrl.type_text("-Привет Linux")
        self.assertEqual(
            calls[0][0],
            ["xdotool", "type", "--clearmodifiers", "--delay", "1", "--", "-Привет Linux"],
        )

        # Single key with modifiers & hotkey
        calls.clear()
        ctrl.press_key("c", ctrl=True, shift=True)
        ctrl.press_key("enter", alt=True)
        ctrl.hotkey(["win", "d"])
        self.assertTrue(ctrl.release_all_inputs())
        key_cmds = [c[0] for c in calls]
        self.assertEqual(key_cmds[0], ["xdotool", "key", "--clearmodifiers", "ctrl+shift+c"])
        self.assertEqual(key_cmds[1], ["xdotool", "key", "--clearmodifiers", "alt+Return"])
        self.assertEqual(key_cmds[2], ["xdotool", "key", "--clearmodifiers", "super+d"])
        self.assertIn(["xdotool", "mouseup", "1"], key_cmds)
        self.assertIn(["xdotool", "mouseup", "3"], key_cmds)
        self.assertIn(["xdotool", "mouseup", "2"], key_cmds)
        self.assertEqual(key_cmds[-1][:2], ["xdotool", "keyup"])
        self.assertIn("Control_L", key_cmds[-1])
        self.assertIn("Super_L", key_cmds[-1])

    def test_linux_input_windows_and_clipboard_with_fallbacks(self) -> None:
        calls: list[tuple[list[str], Optional[str]]] = []
        wmctrl_focus_fail = False
        xclip_missing = False
        clipboard_store = ["Текст из Linux 🐧"]

        wmctrl_listing = (
            "0x04000003  0 ubuntu-pc Visual Studio Code — ai-work-exp\n"
            "0x04000004  0 ubuntu-pc Google Chrome — Docs\n"
            "0x04000005  0 ubuntu-pc Chrome\n"
            "0x04000006  0 ubuntu-pc Блокнот — заметки.txt\n"
        )

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), kwargs.get("input")))
            if cmd == ["xdotool", "getactivewindow", "getwindowname"]:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="Visual Studio Code — ai-work-exp\n", stderr=""
                )
            if cmd == ["xdotool", "getactivewindow"]:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=f"{0x04000003}\n", stderr=""
                )
            if cmd == ["xdotool", "getwindowname", str(0x04000003)]:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="Visual Studio Code — ai-work-exp\n", stderr=""
                )
            if cmd == ["wmctrl", "-l"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=wmctrl_listing, stderr="")
            if cmd[:3] == ["wmctrl", "-i", "-a"]:
                return subprocess.CompletedProcess(
                    cmd, 1 if wmctrl_focus_fail else 0, stdout="", stderr=""
                )
            if cmd[:2] == ["xdotool", "windowactivate"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if cmd[0] == "xclip":
                if xclip_missing:
                    raise FileNotFoundError("xclip not installed")
                if "-o" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=clipboard_store[0], stderr=""
                    )
                clipboard_store[0] = str(kwargs.get("input", ""))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if cmd[0] == "xsel":
                if "--output" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=clipboard_store[0], stderr=""
                    )
                clipboard_store[0] = str(kwargs.get("input", ""))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unknown")

        ctrl = bridge.LinuxInputController(runner=fake_run)

        # Windows inspection & focus priority
        self.assertEqual(
            ctrl.get_active_window_title(), "Visual Studio Code — ai-work-exp"
        )
        wins = ctrl.list_windows(limit=10)
        self.assertEqual(len(wins), 4)
        self.assertTrue(wins[0]["active"])
        self.assertFalse(wins[1]["active"])
        self.assertEqual(wins[0]["hwnd"], 0x04000003)
        with mock.patch.object(ctrl, "_get_window_process", return_value="code") as process:
            self.assertEqual(ctrl.get_foreground_window_snapshot(), (
                0x04000003, "Visual Studio Code — ai-work-exp", "code",
            ))
            process.assert_called_once_with(str(0x04000003))

        # Exact match ("Chrome") beats substring ("Google Chrome — Docs")
        res_exact = ctrl.focus_window("chrome")
        self.assertEqual(res_exact, {"ok": True, "title": "Chrome"})
        self.assertEqual(calls[-1][0], ["wmctrl", "-i", "-a", "0x04000005"])

        # Fallback to xdotool windowactivate when wmctrl -i -a fails
        wmctrl_focus_fail = True
        res_cyr = ctrl.focus_window("заметки")
        self.assertEqual(res_cyr, {"ok": True, "title": "Блокнот — заметки.txt"})
        self.assertEqual(calls[-1][0], ["xdotool", "windowactivate", str(0x04000006)])

        # Missing window query
        self.assertEqual(
            ctrl.focus_window("missing-app"), {"ok": False, "title": "", "not_executed": True}
        )

        # Clipboard via xclip primary
        self.assertEqual(ctrl.clipboard_get(max_chars=5), "Текст")
        self.assertTrue(ctrl.clipboard_set("Новое сообщение"))
        self.assertEqual(ctrl.clipboard_get(), "Новое сообщение")

        # Clipboard graceful fallback to xsel when xclip is absent
        xclip_missing = True
        self.assertEqual(ctrl.clipboard_get(), "Новое сообщение")
        self.assertTrue(ctrl.clipboard_set("Через xsel!"))
        self.assertEqual(ctrl.clipboard_get(), "Через xsel!")
        self.assertEqual(calls[-1][0], ["xsel", "--clipboard", "--output"])

    def test_linux_input_missing_tools_degrade_gracefully_without_crashing(self) -> None:
        def missing_runner(cmd: list[str], **_kwargs: Any) -> Any:
            raise FileNotFoundError(f"{cmd[0]} not installed")

        ctrl = bridge.LinuxInputController(runner=missing_runner, sleep_fn=lambda _d: None)
        self.assertEqual(ctrl.get_screen_size(), (1920, 1080))
        self.assertEqual(ctrl.get_cursor_pos(), (0, 0))
        ctrl.move_delta(10, 10)
        ctrl.move_abs(0.5, 0.5)
        ctrl.click("left", double=True)
        ctrl.mouse_down("left")
        ctrl.mouse_up("left")
        ctrl.drag(0.1, 0.1, 0.4, 0.4, steps=2, duration_ms=10)
        ctrl.scroll(dy=-1, dx=1)
        ctrl.type_text("hello")
        ctrl.press_key("enter", ctrl=True)
        ctrl.hotkey(["ctrl", "c"])
        self.assertFalse(ctrl.release_all_inputs())
        self.assertEqual(ctrl.get_active_window_title(), "")
        self.assertEqual(ctrl.list_windows(), [])
        self.assertEqual(
            ctrl.focus_window("Chrome"), {"ok": False, "title": "", "not_executed": True}
        )
        self.assertEqual(ctrl.clipboard_get(), "")
        with self.assertRaises(OSError):
            ctrl.read_clipboard_checked(100)
        self.assertFalse(ctrl.clipboard_set("abc"))

    def test_drag_reports_unconfirmed_linux_button_release(self) -> None:
        def runner(args: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            command = args[1]
            return subprocess.CompletedProcess(
                args, int(command == "mouseup"), stdout="1920 1080"
            )

        ctrl = bridge.LinuxInputController(runner=runner)
        self.assertIs(ctrl.drag(0.1, 0.2, 0.4, 0.5, duration_ms=0), False)

    def test_linux_input_release_attempts_remaining_controls_after_failure(self) -> None:
        calls: list[list[str]] = []

        def runner(args: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            return subprocess.CompletedProcess(args, int(args == ["xdotool", "mouseup", "1"]))

        ctrl = bridge.LinuxInputController(runner=runner)
        self.assertFalse(ctrl.release_all_inputs(["left", "right"]))
        self.assertEqual(calls, [
            ["xdotool", "mouseup", "1"],
            ["xdotool", "mouseup", "3"],
            ["xdotool", "keyup", *bridge.LINUX_MODIFIER_KEYSYMS],
        ])

    def test_server_auto_selects_linux_controller_and_keep_awake_noop(self) -> None:
        with mock.patch.object(bridge.sys, "platform", "linux"):
            server = bridge.PcBridgeServer(
                host="127.0.0.1",
                port=0,
                enable_discovery=False,
                enable_bluetooth=False,
            )
            self.assertIsInstance(server.input_controller, bridge.LinuxInputController)
            self.assertIsInstance(server.window_manager, bridge.LinuxInputController)
            self.assertIsInstance(server.clipboard_manager, bridge.LinuxInputController)
            self.assertIsNone(server.keep_awake_controller._kernel32)
            self.assertTrue(server.keep_awake_controller.set_enabled(True))
            self.assertTrue(server.keep_awake_controller.enabled)
            self.assertTrue(server.keep_awake_controller.set_enabled(False))
            self.assertFalse(server.keep_awake_controller.enabled)

    def test_linux_screen_capturer_scrot_and_placeholder_fallback(self) -> None:
        def scrot_runner(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "scrot":
                Image.new("RGB", (800, 600), color=(40, 120, 180)).save(cmd[1], format="PNG")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise FileNotFoundError(cmd[0])

        with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(
            bridge, "ImageGrab", None
        ):
            cap_ok = bridge.ScreenCapturer(
                max_width=640,
                quality=70,
                linux_capture_runner=scrot_runner,
            )
            frame = cap_ok.capture_jpeg()
            self.assertTrue(frame.jpeg_bytes.startswith(b"\xff\xd8"))
            self.assertEqual((frame.width, frame.height), (640, 480))
            self.assertEqual((frame.source_width, frame.source_height), (800, 600))

            # When no CLI screenshot tool is available -> clean placeholder frame, no crash
            def missing_runner(cmd: list[str], **_kwargs: Any) -> Any:
                raise FileNotFoundError(cmd[0])

            cap_fallback = bridge.ScreenCapturer(
                max_width=640,
                quality=70,
                linux_capture_runner=missing_runner,
            )
            placeholder = cap_fallback.capture_jpeg()
            self.assertTrue(placeholder.jpeg_bytes.startswith(b"\xff\xd8"))
            self.assertEqual((placeholder.width, placeholder.height), (640, 360))


class AutoPairAndBundledAssetsTests(unittest.TestCase):
    """Verify OS detection, --pair-url CLI flag, callback POST, and APK asset sync."""

    def test_detect_pc_os(self) -> None:
        win11_ver = types.SimpleNamespace(build=22631)
        win10_ver = types.SimpleNamespace(build=19045)

        with mock.patch.object(bridge.sys, "platform", "win32"), mock.patch.object(
            bridge.sys, "getwindowsversion", return_value=win11_ver, create=True
        ):
            self.assertEqual(bridge.detect_pc_os(), "windows11")

        with mock.patch.object(bridge.sys, "platform", "win32"), mock.patch.object(
            bridge.sys, "getwindowsversion", return_value=win10_ver, create=True
        ):
            self.assertEqual(bridge.detect_pc_os(), "windows10")

        with mock.patch.object(bridge.sys, "platform", "linux"):
            self.assertEqual(bridge.detect_pc_os(), "linux")

        with mock.patch.object(bridge.sys, "platform", "darwin"):
            self.assertEqual(bridge.detect_pc_os(), "windows11")

    def test_cli_pair_url_flag(self) -> None:
        parser = bridge.build_arg_parser()
        default_args = parser.parse_args([])
        self.assertIsNone(default_args.pair_url)

        custom_url = "http://192.168.1.42:8777/pair?token=secret123"
        parsed = parser.parse_args(["--pair-url", custom_url])
        self.assertEqual(parsed.pair_url, custom_url)

    def test_send_auto_pair_callback_success_and_failures(self) -> None:
        received: list[tuple[str, str, dict[str, Any]]] = []

        class _PairHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                received.append(
                    (self.path, self.headers.get("Content-Type", ""), data)
                )
                if "bad" in self.path:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"ok": false}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')

            def log_message(self, _format: str, *_args: Any) -> None:
                return

        httpd = HTTPServer(("127.0.0.1", 0), _PairHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            sample_payload = {
                "host": "192.168.1.50",
                "port": 8765,
                "pin": "654321",
                "host_name": "TEST-PC",
                "os": "windows11",
                "bt_channel": 4,
            }
            ok = bridge.send_auto_pair_callback(
                f"http://127.0.0.1:{port}/pair?token=tok1",
                sample_payload,
                timeout=3.0,
            )
            self.assertTrue(ok)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0][0], "/pair?token=tok1")
            self.assertIn("application/json", received[0][1])
            expected_payload = dict(sample_payload)
            expected_payload.pop("pin", None)
            self.assertEqual(received[0][2], expected_payload)
            self.assertNotIn("pin", received[0][2])

            # Non-2xx returns False without raising
            ok_403 = bridge.send_auto_pair_callback(
                f"http://127.0.0.1:{port}/pair?token=bad",
                sample_payload,
                timeout=3.0,
            )
            self.assertFalse(ok_403)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2.0)

        # Invalid schemes & empty URLs must return False without raising
        for bad_url in (
            "",
            "   ",
            "ftp://127.0.0.1:8777/pair",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "not-a-url",
        ):
            self.assertFalse(
                bridge.send_auto_pair_callback(bad_url, {"host": "127.0.0.1"}),
                f"Expected False for invalid URL: {bad_url!r}",
            )

        # Closed/unreachable port must return False without raising
        self.assertFalse(
            bridge.send_auto_pair_callback(
                f"http://127.0.0.1:{port}/pair?token=closed",
                {"host": "127.0.0.1"},
                timeout=0.5,
            )
        )

    def test_assets_pc_bridge_in_sync_byte_for_byte(self) -> None:
        tools_dir = Path(__file__).resolve().parent
        assets_dir = (
            tools_dir.parents[1] / "assets" / "pc_bridge"
            if len(tools_dir.parents) >= 2
            else None
        )
        expected_files = (
            "pc_bridge_server.py",
            "Start_PC_Bridge.bat",
            "Start_PC_Bridge_Admin.bat",
            "Fix_Windows_Firewall.bat",
            "Start_PC_Bridge.sh",
            "README_RU.md",
        )
        for name in expected_files:
            src_path = tools_dir / name
            self.assertTrue(src_path.is_file(), f"Missing source file: {src_path}")
            if assets_dir is not None and assets_dir.is_dir():
                dst_path = assets_dir / name
                self.assertTrue(dst_path.is_file(), f"Missing asset file: {dst_path}")
                self.assertEqual(
                    dst_path.read_bytes(),
                    src_path.read_bytes(),
                    f"Asset out of sync with tools/pc_bridge: {name}",
                )

        for bat_name in ("Start_PC_Bridge.bat", "Start_PC_Bridge_Admin.bat"):
            bat_bytes = (tools_dir / bat_name).read_bytes()
            self.assertIn(b"\r\n", bat_bytes, f"{bat_name} must use CRLF")
            self.assertNotIn(b"ERGANAT", bat_bytes, f"{bat_name} must not hardcode user")
            self.assertFalse(bat_bytes.startswith(b"\xef\xbb\xbf"), f"{bat_name} must not have BOM")

        sh_bytes = (tools_dir / "Start_PC_Bridge.sh").read_bytes()
        self.assertNotIn(b"\r\n", sh_bytes)


class TlsCertManagerTests(unittest.TestCase):
    @unittest.skipIf(bridge.x509 is None, "cryptography is unavailable")
    def test_create_and_reuse_p256_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
            original = bridge.TlsCertManager(cert, key, lan_ips=("192.168.1.55",))
            context = original.create_context()
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertRegex(original.cert_fingerprint, r"^[0-9a-f]{64}$")
            expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            self.assertEqual(original.cert_fingerprint, expected)
            self.assertRegex(original.short_fingerprint, r"^(?:[0-9A-F]{2}:){4}\.\.\.$")

            parsed = bridge.x509.load_pem_x509_certificate(cert.read_bytes())
            self.assertEqual(parsed.subject, parsed.issuer)
            self.assertEqual(parsed.public_key().curve.name, "secp256r1")
            self.assertGreaterEqual(
                (parsed.not_valid_after_utc - parsed.not_valid_before_utc).days, 365
            )
            san = parsed.extensions.get_extension_for_class(bridge.x509.SubjectAlternativeName).value
            self.assertIn("localhost", san.get_values_for_type(bridge.x509.DNSName))
            addresses = {str(ip) for ip in san.get_values_for_type(bridge.x509.IPAddress)}
            self.assertTrue({"127.0.0.1", "192.168.1.55"} <= addresses)

            reused = bridge.TlsCertManager(cert, key)
            with mock.patch.object(reused, "_generate_pair") as generate:
                reused.create_context()
                generate.assert_not_called()
            self.assertEqual(reused.cert_fingerprint, original.cert_fingerprint)

    def test_missing_crypto_warns_and_incomplete_pair_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
            manager = bridge.TlsCertManager(cert, key)
            with mock.patch.object(bridge, "x509", None), self.assertLogs("pc_bridge") as logs:
                self.assertIsNone(manager.create_context())
            self.assertIn("cryptography", "\n".join(logs.output))
            self.assertFalse(key.exists())
            cert.write_bytes(b"existing file")
            with self.assertRaises(ValueError):
                manager.create_context()
            self.assertEqual(cert.read_bytes(), b"existing file")
            self.assertFalse(key.exists())

    def test_tls_cli_flags(self) -> None:
        parser = bridge.build_arg_parser()
        self.assertTrue(parser.parse_args([]).tls)
        self.assertEqual(bridge.PcBridgeServer().tls_port, 8767)
        self.assertEqual(bridge.PcBridgeServer(port=9000).tls_port, 9002)
        disabled = parser.parse_args(["--no-tls", "--tls-port", "0"])
        self.assertFalse(disabled.tls)
        self.assertEqual(disabled.tls_port, 0)
        self.assertFalse(bridge.PcBridgeServer(tls_port=0).enable_tls)
        options = parser.parse_args([
            "--tls", "--tls-only", "--allow-lan-plaintext", "--tls-port", "9443",
            "--tls-cert", "cert.pem", "--tls-key", "key.pem",
        ])
        self.assertEqual((options.tls_port, options.tls_cert, options.tls_key), (9443, "cert.pem", "key.pem"))
        self.assertTrue(options.tls_only and options.allow_lan_plaintext)


class TlsListenerTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_crypto_reports_that_lan_is_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            server = bridge.PcBridgeServer(
                port=0, enable_discovery=False, enable_bluetooth=False,
                input_controller=FakeInputController(),
                tls_cert=Path(directory) / "cert.pem",
                tls_key=Path(directory) / "key.pem",
            )
            self.addAsyncCleanup(server.stop)
            with mock.patch.object(bridge, "x509", None), self.assertLogs("pc_bridge"):
                await server.start()
            status = server.get_status()
            self.assertEqual(status.tls_port, 0)
            self.assertEqual(server._runner.addresses, [("127.0.0.1", server.actual_port)])
            self.assertEqual(
                status.tls_display,
                "TLS: нет cryptography (LAN закрыт — установите cryptography или --allow-lan-plaintext)",
            )

    async def test_tls_bind_failure_releases_plaintext_listener(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            server = bridge.PcBridgeServer(
                host="127.0.0.1", port=0, tls_port=occupied.getsockname()[1],
                enable_discovery=False, enable_bluetooth=False,
                input_controller=FakeInputController(),
            )
            self.addAsyncCleanup(server.stop)
            with mock.patch.object(bridge.TlsCertManager, "create_context", return_value=context):
                with self.assertRaises(OSError):
                    await server.start()

            self.assertFalse(server.get_status().running)
            self.assertEqual(server.get_status().tls_port, 0)
            self.assertIsNone(server._runner)
            self.assertIsNone(server._site)
            with self.assertRaises(OSError):
                await asyncio.open_connection("127.0.0.1", server.actual_port)

    async def test_real_wss_pin_loopback_ws_and_tls_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
            if bridge.x509 is None:
                # Still test the real TLS listener with an existing PEM pair.
                openssl = shutil.which("openssl")
                git = shutil.which("git")
                if not openssl and sys.platform == "win32" and git:
                    bundled = Path(git).resolve().parents[1] / "mingw64/bin/openssl.exe"
                    if bundled.is_file():
                        openssl = str(bundled)
                if not openssl:
                    self.skipTest("cryptography and OpenSSL CLI are unavailable")
                subprocess.run([
                    openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-keyout", str(key), "-out", str(cert),
                ], check=True, capture_output=True, timeout=10)

            server = bridge.PcBridgeServer(
                port=0, discovery_port=0, enable_bluetooth=False, pin="123456",
                tls_only=True, allow_lan_plaintext=True, tls_cert=cert, tls_key=key,
                pair_url="http://127.0.0.1/pair",
                input_controller=FakeInputController(),
                screen_capturer=bridge.ScreenCapturer(
                    capture_fn=lambda: _make_fake_desktop_image(320, 200)
                ),
            )
            with mock.patch.object(bridge, "send_auto_pair_callback", return_value=True) as callback:
                await server.start()
                self.addAsyncCleanup(server.stop)
                await asyncio.wait_for(server._pair_future, timeout=3)

            status = server.get_status()
            self.assertGreater(status.tls_port, 0)
            self.assertIn(("127.0.0.1", status.port), server._runner.addresses)
            self.assertIn(("0.0.0.0", status.tls_port), server._runner.addresses)
            self.assertEqual(len(server._runner.addresses), 2)
            self.assertIn("SHA-256", status.tls_display)
            pin = aiohttp.Fingerprint(bytes.fromhex(status.tls_fingerprint))
            meta = {"tls_port": status.tls_port, "tls_fingerprint": status.tls_fingerprint}
            for payload in (
                callback.call_args.args[1], server._udp_protocol.build_announce_payload()
            ):
                self.assertEqual({name: payload[name] for name in meta}, meta)

            wss_url = f"wss://127.0.0.1:{status.tls_port}/ws"
            async with aiohttp.ClientSession() as http:
                with self.assertRaises(aiohttp.ServerFingerprintMismatch):
                    await http.ws_connect(wss_url, ssl=aiohttp.Fingerprint(b"\0" * 32))
                async with http.ws_connect(wss_url, ssl=pin) as ws:
                    await ws.send_json({"type": "auth", "pin": status.pin})
                    self.assertEqual((await ws.receive_json(timeout=2))["type"], "auth_ok")
                    self.assertEqual((await ws.receive_json(timeout=2))["type"], "cursor")
                    await ws.send_json({"type": "odp_capabilities", "request_id": "cap-tls"})
                    for _ in range(10):
                        frame = await ws.receive(timeout=2)
                        if frame.type == WSMsgType.TEXT:
                            capabilities = json.loads(frame.data)
                            break
                    else:
                        self.fail("Did not receive TLS capabilities")
                    self.assertEqual(capabilities["type"], "odp_capabilities_result")
                    self.assertEqual(capabilities["request_id"], "cap-tls")
                    self.assertEqual(capabilities["transport"], "wss")
                    self.assertIs(capabilities["encrypted"], True)
                async with http.ws_connect(f"ws://localhost:{status.port}/ws") as ws:
                    await ws.send_json({"type": "auth", "pin": status.pin})
                    self.assertEqual((await ws.receive_json(timeout=2))["type"], "auth_ok")
                async with http.get(f"https://127.0.0.1:{status.tls_port}/health", ssl=pin) as response:
                    self.assertEqual(response.status, 200)
                    payload = await response.json()
                    self.assertEqual({name: payload[name] for name in meta}, meta)
                    self.assertNotIn("pin", payload)
            await server.stop()
            self.assertEqual(server.actual_tls_port, 0)

    async def test_lan_plaintext_requires_opt_in(self) -> None:
        for allow, expected_host in ((False, "127.0.0.1"), (True, "0.0.0.0")):
            with self.subTest(allow=allow):
                server = bridge.PcBridgeServer(
                    port=0, tls_port=0, enable_discovery=False, enable_bluetooth=False,
                    input_controller=FakeInputController(), allow_lan_plaintext=allow,
                )
                try:
                    await server.start()
                    self.assertEqual(server._runner.addresses, [(expected_host, server.actual_port)])
                    self.assertEqual(server.get_status().tls_port, 0)
                finally:
                    await server.stop()


class ServerStartAutoPairAsyncTests(unittest.IsolatedAsyncioTestCase):
    """Verify PcBridgeServer.start() posts auto-pair callback when pair_url is set."""

    async def test_server_start_triggers_auto_pair_callback(self) -> None:
        received_event = threading.Event()
        received_payloads: list[dict[str, Any]] = []

        class _AsyncPairHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                received_payloads.append(json.loads(raw.decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
                received_event.set()

            def log_message(self, _format: str, *_args: Any) -> None:
                return

        httpd = HTTPServer(("127.0.0.1", 0), _AsyncPairHandler)
        pair_port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            pin="112233",
            input_controller=FakeInputController(),
            screen_capturer=bridge.ScreenCapturer(
                capture_fn=lambda: _make_fake_desktop_image(320, 200)
            ),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
            host_name="AUTO-PAIR-PC",
            local_ip_fn=lambda: "192.168.1.99",
            pair_url=f"http://127.0.0.1:{pair_port}/pair?token=t1",
        )
        try:
            await server.start()
            if server._pair_future is not None:
                ok = await asyncio.wait_for(server._pair_future, timeout=5.0)
                self.assertTrue(ok)
            self.assertTrue(received_event.wait(timeout=2.0))
            self.assertEqual(len(received_payloads), 1)
            payload = received_payloads[0]
            self.assertEqual(payload["host"], "192.168.1.99")
            self.assertEqual(payload["port"], server.actual_port)
            self.assertNotIn("pin", payload)
            self.assertEqual(payload["host_name"], "AUTO-PAIR-PC")
            self.assertIn(payload["os"], ("windows11", "windows10", "linux"))
            self.assertIsNone(payload["bt_channel"])
            self.assertEqual(payload["tls_port"], 0)
            self.assertEqual(payload["tls_fingerprint"], "")
        finally:
            await server.stop()
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2.0)


class ConcurrentClientsAndBluetoothPolicyTests(unittest.IsolatedAsyncioTestCase):
    """Verify MAX_CONCURRENT_CLIENTS cap and RFCOMM encryption enforcement."""

    async def test_max_concurrent_clients_rejects_excess_connections(self) -> None:
        server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            pin="135791",
            input_controller=FakeInputController(),
            screen_capturer=bridge.ScreenCapturer(
                capture_fn=lambda: _make_fake_desktop_image(320, 200)
            ),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
        )
        server.MAX_CONCURRENT_CLIENTS = 2
        await server.start()
        ws_url = f"ws://127.0.0.1:{server.actual_port}/ws"
        async with aiohttp.ClientSession() as http:
            try:
                async with http.ws_connect(ws_url) as ws1:
                    await ws1.send_json({"type": "auth", "pin": "135791", "client": "c1"})
                    self.assertEqual((await ws1.receive_json(timeout=2.0))["type"], "auth_ok")
                    async with http.ws_connect(ws_url) as ws2:
                        await ws2.send_json({"type": "auth", "pin": "135791", "client": "c2"})
                        self.assertEqual((await ws2.receive_json(timeout=2.0))["type"], "auth_ok")
                        async with http.ws_connect(ws_url) as ws3:
                            await ws3.send_json({"type": "auth", "pin": "135791", "client": "c3"})
                            reply = await ws3.receive_json(timeout=2.0)
                            self.assertEqual(reply["type"], "auth_error")
            finally:
                await server.stop()

    async def test_handle_bluetooth_socket_fails_closed_without_pre_accept_policy(
        self,
    ) -> None:
        server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            pin="135791",
            input_controller=FakeInputController(),
            screen_capturer=bridge.ScreenCapturer(
                capture_fn=lambda: _make_fake_desktop_image(320, 200)
            ),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
        )
        called: list[str] = []

        class _DummySock:
            def __init__(self) -> None:
                self.closed = False

            def close(self) -> None:
                self.closed = True

        sock = _DummySock()
        with (
            mock.patch.object(
                bridge,
                "_require_rfcomm_encryption",
                side_effect=lambda _s: called.append("require") or True,
            ),
            mock.patch.object(
                bridge,
                "_rfcomm_encryption_status",
                side_effect=lambda _s, *, policy_set=False: called.append(
                    f"status:{policy_set}"
                )
                or False,
            ),
        ):
            await server.handle_bluetooth_socket(sock, start_stream=False)

        # Must NOT call _require_rfcomm_encryption post-accept on a client socket.
        self.assertEqual(called, ["status:False"])
        self.assertTrue(sock.closed)


class _FakeDesktopDetector(bridge.DesktopStateDetector):
    def __init__(
        self,
        *,
        elevated: bool = False,
        secure_desktop: bool = False,
        foreground_elevated: bool = False,
    ) -> None:
        self.elevated = elevated
        self.secure_desktop = secure_desktop
        self.foreground_elevated = foreground_elevated

    def is_bridge_elevated(self) -> bool:
        return self.elevated

    def is_secure_desktop(self) -> bool:
        return self.secure_desktop

    def is_foreground_elevated(self) -> bool:
        return self.foreground_elevated


class Release6eTurboControlTests(unittest.IsolatedAsyncioTestCase):
    """End-to-end tests for Release 6E: frame_ack, static skip, RTT, cursor seq, UAC, health, power, clients."""

    def _make_server(
        self,
        *,
        desktop_detector: bridge.DesktopStateDetector | None = None,
        health_collector: bridge.SystemHealthCollector | None = None,
        power_runner=None,
        capture_fn=None,
        desktop_state_poll_interval: float = 0.05,
        system_health_push_interval: float = 10.0,
    ) -> bridge.PcBridgeServer:
        return bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            pin="246810",
            fps=15,
            input_controller=FakeInputController(),
            screen_capturer=bridge.ScreenCapturer(
                capture_fn=capture_fn or (lambda: _make_fake_desktop_image(320, 200))
            ),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
            desktop_detector=desktop_detector or _FakeDesktopDetector(),
            health_collector=health_collector
            or bridge.SystemHealthCollector(
                platform="linux",
                cpu_times_provider=lambda: (50, 100),
                memory_provider=lambda: (4 * 1024**3, 16 * 1024**3),
                power_status_provider=lambda: (78, True, False),
                temperature_provider=lambda: (None, "unavailable"),
                uptime_provider=lambda: 3600,
                thermal_cache_seconds=0.0,
            ),
            power_runner=power_runner or (lambda action: (True, f"ran:{action}")),
            desktop_state_poll_interval=desktop_state_poll_interval,
            system_health_push_interval=system_health_push_interval,
        )

    def test_system_health_honest_no_fake_temperature_and_advisories(self) -> None:
        # Missing/invalid temperatures MUST stay None + "unavailable" (never invented).
        collector = bridge.SystemHealthCollector(
            platform="win32",
            cpu_times_provider=lambda: (10, 100),
            memory_provider=lambda: (8 * 1024**3, 16 * 1024**3),
            power_status_provider=lambda: (65, False, False),
            temperature_provider=lambda: (999.0, "wmi_acpi"),
            uptime_provider=lambda: 120,
            thermal_cache_seconds=0.0,
        )
        snap = collector.collect()
        self.assertIsNone(snap["temperature_c"])
        self.assertEqual(snap["temperature_source"], "unavailable")
        self.assertEqual(snap["advisory_level"], "ok")
        self.assertEqual(snap["advisory"], "ok")

        # WMI parser prioritizes LHM > OHM > ACPI and converts ACPI deci-Kelvin.
        temp, src = bridge.SystemHealthCollector._parse_wmi_temperature_output(
            "ACPI:3332\nOHM:64.5\nLHM:71.2\n"
        )
        self.assertAlmostEqual(temp or 0.0, 71.2, places=1)
        self.assertEqual(src, "lhm")

        temp_acpi, src_acpi = bridge.SystemHealthCollector._parse_wmi_temperature_output(
            "ACPI:3332\n"
        )
        self.assertAlmostEqual(temp_acpi or 0.0, 60.05, places=1)
        self.assertEqual(src_acpi, "wmi_acpi")

        # Advisory ladder checks.
        self.assertEqual(
            bridge.SystemHealthCollector._advisory(
                temperature_c=92.0, battery_percent=80, on_ac_power=True, cpu_percent=20, ram_percent=40
            ),
            ("critical", "critical_temp"),
        )
        self.assertEqual(
            bridge.SystemHealthCollector._advisory(
                temperature_c=82.0, battery_percent=80, on_ac_power=True, cpu_percent=20, ram_percent=40
            ),
            ("warn", "high_temp"),
        )
        self.assertEqual(
            bridge.SystemHealthCollector._advisory(
                temperature_c=None, battery_percent=9, on_ac_power=False, cpu_percent=20, ram_percent=40
            ),
            ("critical", "critical_battery"),
        )
        self.assertEqual(
            bridge.SystemHealthCollector._advisory(
                temperature_c=None, battery_percent=18, on_ac_power=False, cpu_percent=20, ram_percent=40
            ),
            ("warn", "low_battery"),
        )
        self.assertEqual(
            bridge.SystemHealthCollector._advisory(
                temperature_c=None, battery_percent=90, on_ac_power=True, cpu_percent=95, ram_percent=50
            ),
            ("warn", "high_load"),
        )

    def test_static_frame_skip_and_effective_rtt_adaptation(self) -> None:
        base_img = _make_fake_desktop_image(320, 200)
        capturer = bridge.ScreenCapturer(capture_fn=lambda: base_img.copy())
        first = capturer.capture_jpeg()
        self.assertFalse(first.skipped)
        self.assertTrue(first.frame_sig)
        self.assertGreater(len(first.jpeg_bytes), 0)

        second = capturer.capture_jpeg(skip_signature=first.frame_sig)
        self.assertTrue(second.skipped)
        self.assertEqual(second.jpeg_bytes, b"")

        # Adaptive stream params by RTT.
        session = bridge._ClientSession(
            ws=mock.MagicMock(),
            client_name="Phone-A",
            client_ip="127.0.0.1",
            fps=15,
            quality=70,
            max_width=1280,
        )
        bridge.PcBridgeServer._update_client_rtt(session, {"rtt_ms": 80})
        self.assertEqual(session.max_in_flight, 3)
        self.assertEqual(bridge.PcBridgeServer._effective_stream_params(session), (15, 70, 1280))

        bridge.PcBridgeServer._update_client_rtt(session, {"rtt_ms": 450})
        self.assertEqual(session.max_in_flight, 2)
        self.assertEqual(bridge.PcBridgeServer._effective_stream_params(session), (8, 52, 1280))

        bridge.PcBridgeServer._update_client_rtt(session, {"rtt_ms": 1200})
        self.assertEqual(bridge.PcBridgeServer._effective_stream_params(session), (5, 42, 960))

    async def test_frame_ack_backpressure_cursor_seq_health_power_and_clients(self) -> None:
        frame_counter = {"n": 0}

        def changing_desktop():
            frame_counter["n"] += 1
            img = _make_fake_desktop_image(160, 100)
            # Change a pixel block each capture so static-frame skip does not hide frames.
            from PIL import ImageDraw
            draw = ImageDraw.Draw(img)
            c = (frame_counter["n"] * 37) % 255
            draw.rectangle((0, 0, 40, 40), fill=(c, (c + 80) % 255, (c + 160) % 255))
            return img

        detector = _FakeDesktopDetector(elevated=False, secure_desktop=False, foreground_elevated=False)
        power_calls: list[str] = []
        server = self._make_server(
            desktop_detector=detector,
            capture_fn=changing_desktop,
            power_runner=lambda action: (power_calls.append(action) or True, f"ok:{action}"),
            desktop_state_poll_interval=0.04,
            system_health_push_interval=10.0,
        )
        await server.start()
        try:
            url = f"http://127.0.0.1:{server.get_status().port}/ws"
            async with aiohttp.ClientSession() as http:
                async with http.ws_connect(url) as ws1:
                    await ws1.send_json({
                        "type": "auth",
                        "pin": "246810",
                        "client": "Phone-A",
                        "capabilities": list(bridge.SUPPORTED_CAPABILITIES),
                    })
                    auth_ok = await ws1.receive_json(timeout=2.0)
                    self.assertEqual(auth_ok["type"], "auth_ok")
                    self.assertIn("frame_ack", auth_ok["capabilities"])
                    self.assertEqual(auth_ok["connected_clients"], 1)
                    self.assertEqual(auth_ok["clients"], ["Phone-A"])
                    self.assertFalse(auth_ok["bridge_elevated"])
                    self.assertFalse(auth_ok["secure_desktop"])

                    # 1. Next JSON message must be cursor (no spurious clients_update to self).
                    first_cursor = await ws1.receive_json(timeout=2.0)
                    self.assertEqual(first_cursor["type"], "cursor")
                    self.assertEqual(first_cursor["seq"], 0)

                    # 2. Verify frame_ack caps in-flight binary frames at max_in_flight=2.
                    binary_count = 0
                    deadline = bridge.time.monotonic() + 0.35
                    while bridge.time.monotonic() < deadline:
                        try:
                            msg = await ws1.receive(timeout=0.05)
                        except asyncio.TimeoutError:
                            continue
                        if msg.type == aiohttp.WSMsgType.BINARY:
                            binary_count += 1
                    self.assertLessEqual(binary_count, 2)
                    self.assertGreaterEqual(binary_count, 1)

                    # Acking frames unlocks more frames.
                    await ws1.send_json({"type": "frame_ack", "count": binary_count, "rtt_ms": 40})
                    got_more = False
                    for _ in range(15):
                        msg = await ws1.receive(timeout=1.0)
                        if msg.type == aiohttp.WSMsgType.BINARY:
                            got_more = True
                            await ws1.send_json({"type": "frame_ack", "count": 1, "rtt_ms": 40})
                            break
                    self.assertTrue(got_more)

                    # 3. Pointer seq echoed in cursor response.
                    await ws1.send_json({"type": "move_abs", "x": 0.42, "y": 0.58, "seq": 17})
                    seen_seq_17 = False
                    for _ in range(25):
                        msg = await ws1.receive(timeout=1.5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "cursor" and data.get("seq") == 17:
                                seen_seq_17 = True
                                break
                    self.assertTrue(seen_seq_17)

                    # 4. System health request returns exact schema with honest None temp.
                    await ws1.send_json({"type": "get_system_health"})
                    health_msg = None
                    for _ in range(25):
                        msg = await ws1.receive(timeout=1.5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "system_health":
                                health_msg = data
                                break
                    self.assertIsNotNone(health_msg)
                    assert health_msg is not None
                    self.assertIsNone(health_msg["temperature_c"])
                    self.assertEqual(health_msg["temperature_source"], "unavailable")
                    self.assertEqual(health_msg["battery_percent"], 78)

                    # 5. Power action security: must reject unconfirmed, truthy string, and unknown actions.
                    await ws1.send_json({"type": "power_action", "action": "shutdown"})
                    await ws1.send_json({"type": "power_action", "action": "shutdown", "confirmed": "true"})
                    await ws1.send_json({"type": "power_action", "action": "format_disk", "confirmed": True})
                    await ws1.send_json({"type": "power_action", "action": "lock", "confirmed": True})
                    power_results = []
                    for _ in range(40):
                        if len(power_results) >= 4:
                            break
                        msg = await ws1.receive(timeout=1.5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "power_action_result":
                                power_results.append(data)
                    self.assertEqual(len(power_results), 4)
                    self.assertFalse(power_results[0]["ok"])
                    self.assertFalse(power_results[1]["ok"])
                    self.assertFalse(power_results[2]["ok"])
                    self.assertTrue(power_results[3]["ok"])
                    self.assertEqual(power_calls, ["lock"])

                    # 6. Desktop state transition triggers live desktop_state push.
                    detector.secure_desktop = True
                    seen_uac = False
                    for _ in range(30):
                        msg = await ws1.receive(timeout=1.5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "desktop_state" and data.get("secure_desktop") is True:
                                seen_uac = True
                                break
                    self.assertTrue(seen_uac)

                    # 7. Second client triggers live clients_update(2) on ws1, and disconnect triggers (1).
                    async with http.ws_connect(url) as ws2:
                        await ws2.send_json({"type": "auth", "pin": "246810", "client": "Phone-B"})
                        auth2 = await ws2.receive_json(timeout=2.0)
                        self.assertEqual(auth2["connected_clients"], 2)
                        self.assertEqual(auth2["clients"], ["Phone-A", "Phone-B"])

                        seen_two = False
                        for _ in range(30):
                            msg = await ws1.receive(timeout=1.5)
                            if msg.type == aiohttp.WSMsgType.TEXT:
                                data = json.loads(msg.data)
                                if data.get("type") == "clients_update" and data.get("count") == 2:
                                    seen_two = True
                                    break
                        self.assertTrue(seen_two)

                    seen_one = False
                    for _ in range(30):
                        msg = await ws1.receive(timeout=1.5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "clients_update" and data.get("count") == 1:
                                seen_one = True
                                break
                    self.assertTrue(seen_one)
        finally:
            await server.stop()


class Release6fTemperatureBackoffTests(unittest.TestCase):
    """Deterministic negative-backoff tests for unavailable temperature sensors."""

    def _make_collector(
        self,
        temperature_provider,
        **overrides,
    ) -> bridge.SystemHealthCollector:
        kwargs = {
            "platform": "linux",
            "cpu_times_provider": lambda: (50, 100),
            "memory_provider": lambda: (4 * 1024**3, 16 * 1024**3),
            "power_status_provider": lambda: (78, True, False),
            "temperature_provider": temperature_provider,
            "uptime_provider": lambda: 3600,
            "thermal_cache_seconds": 1.0,
            "thermal_unavailable_base_seconds": 10.0,
            "thermal_unavailable_max_seconds": 25.0,
        }
        kwargs.update(overrides)
        return bridge.SystemHealthCollector(**kwargs)

    def test_unavailable_temperature_backoff_escalates_and_caps(self) -> None:
        calls = 0

        def unavailable_temperature() -> tuple[None, str]:
            nonlocal calls
            calls += 1
            return None, "unavailable"

        collector = self._make_collector(unavailable_temperature)
        with mock.patch.object(bridge, "time", wraps=bridge.time) as clock:
            now = 1000.0
            clock.monotonic.return_value = now

            snap = collector.collect()
            self.assertIsNone(snap["temperature_c"])
            self.assertEqual(snap["temperature_source"], "unavailable")
            self.assertEqual(calls, 1)
            self.assertEqual(collector._consecutive_temp_failures, 1)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 1.0)

            clock.monotonic.return_value = now + 0.5
            snap = collector.collect()
            self.assertEqual(calls, 1)
            self.assertIsNone(snap["temperature_c"])

            now = 1001.1
            clock.monotonic.return_value = now
            collector.collect()
            self.assertEqual(calls, 2)
            self.assertEqual(collector._consecutive_temp_failures, 2)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 10.0)

            clock.monotonic.return_value = now + 5.0
            collector.collect()
            self.assertEqual(calls, 2)

            now = 1011.2
            clock.monotonic.return_value = now
            collector.collect()
            self.assertEqual(calls, 3)
            self.assertEqual(collector._consecutive_temp_failures, 3)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 20.0)

            clock.monotonic.return_value = now + 10.0
            collector.collect()
            self.assertEqual(calls, 3)

            now = 1031.3
            clock.monotonic.return_value = now
            collector.collect()
            self.assertEqual(calls, 4)
            self.assertEqual(collector._consecutive_temp_failures, 4)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 25.0)

            clock.monotonic.return_value = now + 20.0
            collector.collect()
            self.assertEqual(calls, 4)

            now = 1056.4
            clock.monotonic.return_value = now
            snap = collector.collect()
            self.assertEqual(calls, 5)
            self.assertEqual(collector._consecutive_temp_failures, 5)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 25.0)
            self.assertIsNone(snap["temperature_c"])
            self.assertEqual(snap["temperature_source"], "unavailable")

    def test_valid_temperature_recovers_normal_cache_ttl(self) -> None:
        calls = 0
        sensor_available = False

        def switching_temperature() -> tuple[Optional[float], str]:
            nonlocal calls
            calls += 1
            if sensor_available:
                return 62.5, "lhm"
            return None, "unavailable"

        collector = self._make_collector(switching_temperature)
        with mock.patch.object(bridge, "time", wraps=bridge.time) as clock:
            now = 1000.0
            clock.monotonic.return_value = now
            collector.collect()
            self.assertEqual(calls, 1)
            self.assertEqual(collector._consecutive_temp_failures, 1)

            now = 1001.1
            clock.monotonic.return_value = now
            collector.collect()
            self.assertEqual(calls, 2)
            self.assertEqual(collector._consecutive_temp_failures, 2)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 10.0)

            sensor_available = True
            now = 1011.2
            clock.monotonic.return_value = now
            snap = collector.collect()
            self.assertEqual(calls, 3)
            self.assertEqual(snap["temperature_c"], 62.5)
            self.assertEqual(snap["temperature_source"], "lhm")
            self.assertEqual(collector._consecutive_temp_failures, 0)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 1.0)

            clock.monotonic.return_value = now + 0.5
            snap = collector.collect()
            self.assertEqual(calls, 3)
            self.assertEqual(snap["temperature_c"], 62.5)

            now = 1012.3
            clock.monotonic.return_value = now
            snap = collector.collect()
            self.assertEqual(calls, 4)
            self.assertEqual(snap["temperature_c"], 62.5)
            self.assertEqual(collector._consecutive_temp_failures, 0)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 1.0)

            sensor_available = False
            now = 1013.4
            clock.monotonic.return_value = now
            snap = collector.collect()
            self.assertEqual(calls, 5)
            self.assertIsNone(snap["temperature_c"])
            self.assertEqual(snap["temperature_source"], "unavailable")
            self.assertEqual(collector._consecutive_temp_failures, 1)
            self.assertAlmostEqual(collector._temperature_cache_until - now, 1.0)


class VaultMeshTransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "vault"
        self.store = bridge.VaultMeshProjectStore(self.root)
        self.project = self.store.project_dir("project-1", create=True)
        self.initial = {"a.txt": "original", "b.txt": "to delete", "untouched.txt": "local"}
        self.old_entries = {path: self.entry(path, text) for path, text in self.initial.items()}
        self.store.commit("project-1", self.project, {}, self.initial, set(), self.old_entries, {})
        self.new_entries = {
            **self.old_entries,
            "a.txt": self.entry("a.txt", "changed", counter=2),
            "b.txt": self.entry("b.txt", None, counter=2),
            "new/dir/c.txt": self.entry("new/dir/c.txt", "new"),
        }

    @staticmethod
    def entry(path: str, content: Optional[str], *, counter: int = 1) -> dict[str, Any]:
        return {
            "path": path,
            "content_hash": hashlib.sha256(content.encode("utf-8")).hexdigest() if content is not None else "",
            "deleted": content is None,
            "version_vector": {"phone-a": counter},
            "updated_at_ms": counter * 1000,
            "last_writer_peer_id": "phone-a",
        }

    def apply_changes(self, store: bridge.VaultMeshProjectStore) -> int:
        return store.commit(
            "project-1", self.project, store.scan(self.project),
            {"a.txt": "changed", "new/dir/c.txt": "new"}, {"b.txt"}, self.new_entries, {},
        )

    def assert_initial(self, store: bridge.VaultMeshProjectStore) -> None:
        self.assertEqual({p: value[0] for p, value in store.scan(self.project).items()}, self.initial)
        self.assertFalse((self.project / "new").exists())
        self.assertEqual(store.load("project-1"), (self.old_entries, {}))

    def test_late_manifest_replace_failure_rolls_back_writes_deletes_and_directories(self) -> None:
        original_install = self.store._install
        observed = []

        def fail_metadata(source: Path, target: Path) -> None:
            if target.name == "project-1.json":
                observed.append((self.project / "a.txt").read_text(encoding="utf-8"))
                self.assertFalse((self.project / "b.txt").exists())
                self.assertEqual((self.project / "new/dir/c.txt").read_text(encoding="utf-8"), "new")
                raise OSError("injected metadata replacement failure")
            original_install(source, target)

        with mock.patch.object(self.store, "_install", side_effect=fail_metadata):
            with self.assertRaisesRegex(OSError, "injected"):
                self.apply_changes(self.store)

        self.assertEqual(observed, ["changed"])
        self.assert_initial(self.store)
        self.assertEqual(self.apply_changes(self.store), 1)
        self.assertEqual(self.store.load("project-1"), (self.new_entries, {}))
        self.assertEqual((self.project / "a.txt").read_bytes(), b"changed")
        self.assertFalse((self.project / "b.txt").exists())

    def test_restart_recovers_interruption_after_manifest_replace_before_commit(self) -> None:
        original_install = self.store._install

        def interrupt_after_metadata(source: Path, target: Path) -> None:
            original_install(source, target)
            if target.name == "project-1.json":
                # BaseException simulates losing the process before its
                # exception handler can run the transaction rollback.
                raise KeyboardInterrupt("injected process interruption")

        with mock.patch.object(self.store, "_install", side_effect=interrupt_after_metadata):
            with self.assertRaises(KeyboardInterrupt):
                self.apply_changes(self.store)

        meta = self.store._meta_path("project-1")
        self.assertTrue(meta.with_suffix(".txn").is_dir())
        self.assertEqual((self.project / "a.txt").read_bytes(), b"changed")
        self.assertIn(b"new/dir/c.txt", meta.read_bytes())

        reopened = bridge.VaultMeshProjectStore(self.root)
        self.assertEqual(reopened.load("project-1"), (self.old_entries, {}))
        self.assert_initial(reopened)
        self.assertFalse(meta.with_suffix(".txn").exists())
        self.assertEqual(self.apply_changes(reopened), 1)
        self.assertEqual(reopened.load("project-1"), (self.new_entries, {}))
        self.assertEqual((self.project / "new/dir/c.txt").read_bytes(), b"new")

    def test_file_edited_during_commit_keeps_external_edit_and_rolls_back_other_files(self) -> None:
        original_install = self.store._install

        def edit_pending_file(source: Path, target: Path) -> None:
            original_install(source, target)
            if target.name == "a.txt":
                (self.project / "b.txt").write_bytes(b"external edit")

        with mock.patch.object(self.store, "_install", side_effect=edit_pending_file):
            with self.assertRaisesRegex(ValueError, "changed during the transaction"):
                self.apply_changes(self.store)

        self.assertEqual((self.project / "a.txt").read_bytes(), b"original")
        self.assertEqual((self.project / "b.txt").read_bytes(), b"external edit")
        self.assertFalse((self.project / "new").exists())
        self.assertEqual(self.store.load("project-1"), (self.old_entries, {}))

    def test_file_directory_collision_fails_preflight(self) -> None:
        entries = {
            **self.old_entries,
            "new": self.entry("new", "file"),
            "new/c.txt": self.entry("new/c.txt", "nested"),
        }
        with self.assertRaisesRegex(ValueError, "conflicts with a directory"):
            self.store.commit(
                "project-1", self.project, self.store.scan(self.project),
                {"new": "file", "new/c.txt": "nested"}, set(), entries, {},
            )
        self.assert_initial(self.store)


class VaultMeshBridgeTests(unittest.IsolatedAsyncioTestCase):
    """Security and convergence tests for the production vault_mesh_sync RPC."""

    async def asyncSetUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "vault"
        self.server = bridge.PcBridgeServer(
            host="127.0.0.1",
            port=0,
            enable_discovery=False,
            enable_bluetooth=False,
            pin="123456",
            input_controller=FakeInputController(),
            window_manager=FakeWindowManager(),
            clipboard_manager=FakeClipboard(),
            vault_mesh_root=self.root,
        )
        self.ws = _FakeWebSocket()
        self.session = bridge._ClientSession(
            ws=self.ws,  # type: ignore[arg-type]
            client_name="test-phone",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
        )

    @staticmethod
    def entry(path: str, text: str = "", *, peer: str = "phone", deleted: bool = False) -> dict[str, Any]:
        return {
            "path": path,
            "content_hash": "" if deleted else hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "deleted": deleted,
            "version_vector": {peer: 1},
            "updated_at_ms": 1000,
            "last_writer_peer_id": peer,
        }

    @classmethod
    def manifest(cls, entries: list[dict[str, Any]]) -> dict[str, Any]:
        return bridge._vm_manifest({entry["path"]: entry for entry in entries})

    @staticmethod
    def upload(path: str, text: str) -> dict[str, Any]:
        return {
            "path": path,
            "deleted": False,
            "content_b64": base64.b64encode(text.encode("utf-8")).decode("ascii"),
        }

    def new_session(self) -> tuple[_FakeWebSocket, bridge._ClientSession]:
        ws = _FakeWebSocket()
        return ws, bridge._ClientSession(
            ws=ws,  # type: ignore[arg-type]
            client_name="test-phone",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
        )

    async def sync(self, payload: dict[str, Any]) -> dict[str, Any]:
        await self.server._handle_command(self.session, {"type": "vault_mesh_sync", **payload})
        return self.ws.sent_json[-1]

    async def test_v2_envelope_authenticates_upload_but_files_remain_base64(self) -> None:
        if bridge.AESGCM is None:
            self.skipTest("cryptography dependency unavailable")
        self.session.transport = "wss"
        project = self.root / "project-1"
        project.mkdir(parents=True)
        (project / "pc.txt").write_bytes(b"from PC")
        initial = await self.sync({"project_id": "project-1", "manifest": self.manifest([])})
        self.assertTrue(initial["ok"], initial)
        provision = initial["e2ee_provision"]
        self.assertEqual(base64.b64decode(initial["files"][0]["content_b64"]), b"from PC")
        self.assertNotIn("envelope_authenticated", initial)

        manifest = self.manifest([self.entry("phone.txt", "from phone")])
        key_id = provision["key_id"]
        aad = f"vaultmesh-e2ee/2|project-1|phone|{manifest['merkle_root']}|{key_id}"
        prk = hmac.new(
            b"ai-work-vaultmesh-hkdf-salt-v1", provision["secret"].encode("utf-8"), hashlib.sha256,
        ).digest()
        key = hmac.new(
            prk, f"ai-work-vaultmesh-e2ee-v2|project-1|{key_id}".encode("utf-8") + b"\x01",
            hashlib.sha256,
        ).digest()

        def request(text: str, marker: int) -> dict[str, Any]:
            nonce = bytes([marker] * 12)
            plaintext = json.dumps({
                "format": "vaultmesh-delta-v1",
                "manifest": manifest,
                "files": {"phone.txt": text},
            }).encode("utf-8")
            sealed = bridge.AESGCM(key).encrypt(nonce, plaintext, aad.encode("utf-8"))
            return {
                "project_id": "project-1",
                "manifest": manifest,
                "upload_files": [self.upload("phone.txt", "from phone")],
                "encrypted_envelope": {
                    "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext_b64": base64.b64encode(sealed[:-16]).decode("ascii"),
                    "mac_b64": base64.b64encode(sealed[-16:]).decode("ascii"),
                    "aad": aad,
                    "key_id": key_id,
                },
            }

        mismatch = await self.sync(request("different contents", 1))
        self.assertFalse(mismatch["ok"], mismatch)
        self.assertFalse((project / "phone.txt").exists())
        valid = request("from phone", 2)
        self.assertEqual(base64.b64decode(valid["upload_files"][0]["content_b64"]), b"from phone")
        reply = await self.sync(valid)
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["envelope_authenticated"])
        self.assertEqual(reply["envelope_key_id"], key_id)
        self.assertNotIn("e2ee_verified", reply)
        self.assertEqual(base64.b64decode(reply["files"][0]["content_b64"]), b"from PC")
        self.assertEqual((project / "phone.txt").read_bytes(), b"from phone")

        self.session.transport = "ws"
        plain = await self.sync(valid)
        self.assertFalse(plain["ok"], plain)
        self.assertNotIn("envelope_authenticated", plain)
        self.assertNotIn("e2ee_provision", plain)

    async def test_valid_sync_then_merkle_match_transfers_zero_files(self) -> None:
        text = "hello offline pc\n"
        first = await self.sync({
            "project_id": "project-1",
            "manifest": self.manifest([self.entry("a.txt", text)]),
            "upload_files": [{
                "path": "a.txt",
                "deleted": False,
                "content_b64": base64.b64encode(text.encode()).decode("ascii"),
            }],
        })
        self.assertTrue(first["ok"], first)
        self.assertEqual((self.root / "project-1" / "a.txt").read_text(encoding="utf-8"), text)
        self.assertRegex(first["merkle_root"], r"^[0-9a-f]{64}$")

        second = await self.sync({
            "project_id": "project-1",
            "manifest": first["manifest"],
            "upload_files": [],
        })
        self.assertTrue(second["ok"], second)
        self.assertEqual(second["merkle_root"], first["merkle_root"])
        self.assertEqual(second["files"], [])

    async def test_rejects_invalid_project_id_before_any_write(self) -> None:
        reply = await self.sync({
            "project_id": "../escape",
            "manifest": self.manifest([]),
            "upload_files": [],
        })
        self.assertFalse(reply["ok"])
        self.assertFalse((self.root / "escape").exists())

    async def test_rejects_traversal_and_sensitive_paths(self) -> None:
        for bad_path in ("../evil.txt", ".env", "keys/cert.pem", "id_rsa", "key.properties"):
            with self.subTest(bad_path=bad_path):
                reply = await self.sync({
                    "project_id": "project-1",
                    "manifest": self.manifest([]),
                    "upload_files": [{
                        "path": bad_path,
                        "deleted": False,
                        "content_b64": base64.b64encode(b"x").decode("ascii"),
                    }],
                })
                self.assertFalse(reply["ok"])
        self.assertFalse((self.root / "evil.txt").exists())

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks are unavailable")
    async def test_rejects_symlink_upload_target(self) -> None:
        project = self.root / "project-1"
        project.mkdir(parents=True)
        outside = Path(self.tempdir.name) / "outside.txt"
        outside.write_text("outside", encoding="utf-8")
        try:
            os.symlink(outside, project / "link.txt")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symlink: {exc}")
        text = "replacement"
        reply = await self.sync({
            "project_id": "project-1",
            "manifest": self.manifest([self.entry("link.txt", text)]),
            "upload_files": [{
                "path": "link.txt",
                "deleted": False,
                "content_b64": base64.b64encode(text.encode()).decode("ascii"),
            }],
        })
        self.assertFalse(reply["ok"])
        self.assertEqual(outside.read_text(encoding="utf-8"), "outside")

    async def test_conflict_artifact_at_500_file_limit_is_reported_not_written(self) -> None:
        project = self.root / "project-1"
        project.mkdir(parents=True)
        same = "same"
        conflict_path = "f000.txt"
        for index in range(bridge.VAULT_MESH_MAX_FILES):
            path = f"f{index:03}.txt"
            text = "B" if path == conflict_path else same
            (project / path).write_bytes(text.encode("utf-8"))

        entries = [
            self.entry(
                f"f{index:03}.txt",
                "A" if f"f{index:03}.txt" == conflict_path else same,
                peer="phone",
            )
            for index in range(bridge.VAULT_MESH_MAX_FILES)
        ]
        reply = await self.sync({
            "project_id": "project-1",
            "manifest": self.manifest(entries),
            "upload_files": [self.upload(conflict_path, "A")],
        })

        self.assertTrue(reply["ok"], reply)
        self.assertEqual(len(reply["manifest"]["entries"]), bridge.VAULT_MESH_MAX_FILES)
        self.assertEqual(len(reply["conflicts"]), 1)
        conflict = reply["conflicts"][0]
        self.assertTrue(conflict.get("artifact_skipped_limit"), conflict)
        self.assertNotIn("artifact_path", conflict)
        self.assertEqual(list(project.glob("*.conflict.*")), [])
        stored, _ = self.server.vault_mesh_store.load("project-1")
        self.assertEqual(len(stored), bridge.VAULT_MESH_MAX_FILES)

    async def test_oversized_merge_fails_before_any_file_write(self) -> None:
        project = self.root / "project-1"
        project.mkdir(parents=True)
        for index in range(bridge.VAULT_MESH_MAX_FILES):
            (project / f"f{index:03}.txt").write_bytes(b"same")

        reply = await self.sync({
            "project_id": "project-1",
            "manifest": self.manifest([self.entry("new.txt", "new", peer="phone")]),
            "upload_files": [self.upload("new.txt", "new")],
        })

        self.assertFalse(reply["ok"], reply)
        self.assertIn("exceeds 500 files", reply["error"])
        self.assertFalse((project / "new.txt").exists())
        stored, _ = self.server.vault_mesh_store.load("project-1")
        self.assertEqual(stored, {})

    async def test_conflict_artifact_collision_uses_deterministic_hash_suffix(self) -> None:
        project = self.root / "project-1"
        project.mkdir(parents=True)
        (project / "main.txt").write_bytes(b"B")
        occupied = project / "main.txt.conflict.phone"
        occupied.write_bytes(b"occupied")
        phone_text = "A"
        phone_hash = hashlib.sha256(phone_text.encode("utf-8")).hexdigest()

        reply = await self.sync({
            "project_id": "project-1",
            "manifest": self.manifest([self.entry("main.txt", phone_text, peer="phone")]),
            "upload_files": [self.upload("main.txt", phone_text)],
        })

        self.assertTrue(reply["ok"], reply)
        self.assertEqual(len(reply["conflicts"]), 1)
        expected = f"main.txt.conflict.phone.{phone_hash[:12]}"
        self.assertEqual(reply["conflicts"][0].get("artifact_path"), expected)
        self.assertEqual(occupied.read_bytes(), b"occupied")
        self.assertEqual((project / expected).read_bytes(), phone_text.encode("utf-8"))

    async def test_concurrent_syncs_serialize_and_preserve_causality(self) -> None:
        store = self.server.vault_mesh_store
        original_scan = store.scan
        first_scan_started = threading.Event()
        release_first_scan = threading.Event()
        scan_calls = 0
        scan_calls_lock = threading.Lock()

        def slow_scan(project_dir: Path) -> dict[str, tuple[str, str]]:
            nonlocal scan_calls
            with scan_calls_lock:
                scan_calls += 1
                call_number = scan_calls
            if call_number == 1:
                first_scan_started.set()
                if not release_first_scan.wait(2):
                    raise RuntimeError("test scan deadlock")
            return original_scan(project_dir)

        def payload(path: str, text: str, peer: str) -> dict[str, Any]:
            return {
                "project_id": "project-1",
                "manifest": self.manifest([self.entry(path, text, peer=peer)]),
                "upload_files": [self.upload(path, text)],
            }

        ws_a, session_a = self.new_session()
        ws_b, session_b = self.new_session()
        tasks: list[asyncio.Task[None]] = []
        observed_during_first_scan = 0
        store.scan = slow_scan  # type: ignore[method-assign]
        try:
            tasks.append(asyncio.create_task(self.server._handle_command(
                session_a,
                {"type": "vault_mesh_sync", **payload("a.txt", "alpha", "phone-a")},
            )))
            for _ in range(200):
                if first_scan_started.is_set():
                    break
                await asyncio.sleep(0.005)
            tasks.append(asyncio.create_task(self.server._handle_command(
                session_b,
                {"type": "vault_mesh_sync", **payload("b.txt", "beta", "phone-b")},
            )))
            await asyncio.sleep(0.1)
            with scan_calls_lock:
                observed_during_first_scan = scan_calls
            release_first_scan.set()
            await asyncio.gather(*tasks)
        finally:
            release_first_scan.set()
            store.scan = original_scan  # type: ignore[method-assign]
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        self.assertTrue(first_scan_started.is_set())
        self.assertEqual(observed_during_first_scan, 1)
        self.assertTrue(ws_a.sent_json[-1]["ok"], ws_a.sent_json[-1])
        self.assertTrue(ws_b.sent_json[-1]["ok"], ws_b.sent_json[-1])
        stored, _ = store.load("project-1")
        self.assertIn("a.txt", stored)
        self.assertIn("b.txt", stored)
        self.assertEqual(stored["a.txt"]["version_vector"], {"phone-a": 1})
        self.assertEqual(stored["b.txt"]["version_vector"], {"phone-b": 1})

    async def test_rejects_metadata_directory_aliases_and_trailing_dots(self) -> None:
        for alias in ("_VAULTMESH_META", "_vaultmesh_meta.", "_VaultMesh_Meta.", "project.", "."):
            with self.subTest(alias=alias):
                with self.assertRaises(ValueError):
                    bridge._vm_validate_project_id(alias)
                reply = await self.sync({
                    "project_id": alias,
                    "manifest": self.manifest([]),
                    "upload_files": [],
                })
                self.assertFalse(reply["ok"])
                self.assertNotIn("files", reply)

    async def test_rejects_case_colliding_manifest_paths(self) -> None:
        with self.assertRaises(ValueError):
            bridge._vm_validate_manifest(bridge._vm_manifest({
                "Makefile": self.entry("Makefile", "a"),
                "makefile": self.entry("makefile", "b"),
            }))

    async def test_is_allowed_host_fail_closed_and_rejects_userinfo(self) -> None:
        self.assertFalse(bridge.PcBridgeServer._is_allowed_host(None))
        self.assertFalse(bridge.PcBridgeServer._is_allowed_host(""))
        self.assertFalse(bridge.PcBridgeServer._is_allowed_host("evil.com@localhost:8765"))
        self.assertFalse(bridge.PcBridgeServer._is_allowed_host("localhost:8765/path"))
        self.assertTrue(bridge.PcBridgeServer._is_allowed_host("127.0.0.1:8765"))
        self.assertTrue(bridge.PcBridgeServer._is_allowed_host("localhost:8765"))
        self.assertTrue(bridge.PcBridgeServer._is_allowed_host("demo.trycloudflare.com"))

    async def test_regenerate_pin_revokes_active_sessions(self) -> None:
        ws, session = self.new_session()
        self.server._clients.add(session)
        try:
            old_pin = self.server.pin
            new_pin = self.server.regenerate_pin()
            self.assertEqual(len(new_pin), 6)
            await asyncio.sleep(0)
            self.assertTrue(ws.closed)
            self.assertEqual(self.server.pin, new_pin)
            _ = old_pin
        finally:
            self.server._clients.discard(session)


def _python_command(test: unittest.TestCase) -> str:
    """Python для команд агента в тестах.

    Мост намеренно запрещает командам путь с AppData: там пароли браузеров. А
    установщик Python для Windows по умолчанию ставит его именно туда, поэтому
    такой Python зовём по имени — как это делает и сам агент.
    """
    exe = Path(sys.executable)
    if "appdata" not in str(exe).lower():
        return f'"{exe}"'
    path = f"{exe.parent}{os.pathsep}{os.environ.get('PATH', '')}"
    patched = mock.patch.dict(os.environ, {"PATH": path})
    patched.start()
    test.addCleanup(patched.stop)
    return exe.stem


class ProjectWorktreeBridgeTests(unittest.IsolatedAsyncioTestCase):
    """Fail-closed tests for local project whitelist, git worktree isolation and traffic-light."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "demo-repo"
        self.repo.mkdir()
        subprocess.run(["git", "-C", str(self.repo), "init"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Test"], check=True, capture_output=True)
        (self.repo / "hello.txt").write_text("v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "hello.txt"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-m", "init"], check=True, capture_output=True)

        self.nongit = self.base / "plain-app"
        self.nongit.mkdir()
        (self.nongit / "app.txt").write_text("orig\n", encoding="utf-8")
        (self.nongit / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")

        self.wt_base = self.base / "wt-store"
        self.server = bridge.PcBridgeServer(
            pin="123456",
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            project_roots=[self.repo, self.nongit],
            desktop_detector=_FakeDesktopDetector(),
        )
        self.server.project_worktrees._worktree_base = self.wt_base
        self.addCleanup(self.server.project_worktrees.cleanup_all)

        self.ws = _FakeWebSocket()
        self.session = bridge._ClientSession(
            ws=self.ws,  # type: ignore[arg-type]
            client_name="Phone",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
            transport="wss",
        )
        self.plain_ws = _FakeWebSocket()
        self.plain_session = bridge._ClientSession(
            ws=self.plain_ws,  # type: ignore[arg-type]
            client_name="PhonePlain",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
            transport="ws",
        )

    async def _send(self, session: Any, ws: _FakeWebSocket, payload: dict[str, Any]) -> dict[str, Any]:
        await self.server._handle_command(session, payload)
        return ws.sent_json[-1]

    async def test_rejects_unencrypted_ws_session_fail_closed(self) -> None:
        reply = await self._send(
            self.plain_session,
            self.plain_ws,
            {"type": "project_list", "request_id": "p1"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["code"], "encryption_required")
        self.assertEqual(reply["request_id"], "p1")

    async def test_git_worktree_isolates_edits_blocks_secrets_requires_confirm_for_red_and_applies(self) -> None:
        caps = await self._send(self.session, self.ws, {"type": "odp_capabilities", "request_id": "c1"})
        self.assertIn("project_worktree", caps["actions"])

        listed = await self._send(self.session, self.ws, {"type": "project_list", "request_id": "l1"})
        self.assertTrue(listed["ok"])
        ids = {p["id"] for p in listed["projects"]}
        self.assertIn("demo-repo", ids)

        started = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": "demo-repo", "request_id": "s1"},
        )
        self.assertTrue(started["ok"])
        sid = started["session_id"]

        # Blocked secret access
        blocked = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": "cat android/key.properties", "request_id": "e1"},
        )
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["code"], "blocked")

        # Red command rejected without confirmation
        red = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": "git push origin main", "request_id": "e2"},
        )
        self.assertFalse(red["ok"])
        self.assertEqual(red["code"], "confirmation_required")

        # Path traversal cwd rejected
        trav = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": "echo hi", "cwd_rel": "../outside", "request_id": "e3"},
        )
        self.assertFalse(trav["ok"])
        self.assertEqual(trav["code"], "invalid_cwd")

        # Интерпретатор — всегда «красный»: без подтверждения не выполняется.
        fake_tok = "sk-" + "synthetic" + "1234567890abcdef"
        edit_command = (
            f'{_python_command(self)} -c "open(\'hello.txt\',\'w\').write(\'v2\\n\'); '
            f'print(\'{fake_tok}\')"'
        )
        unconfirmed_edit = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": edit_command, "request_id": "e4a"},
        )
        self.assertFalse(unconfirmed_edit["ok"])
        self.assertEqual(unconfirmed_edit["code"], "confirmation_required")
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")

        # После подтверждения правка идёт в копию и НЕ трогает основной проект.
        edited = await self._send(
            self.session,
            self.ws,
            {
                "type": "project_exec",
                "session_id": sid,
                "command": edit_command,
                "confirmed": True,
                "request_id": "e4",
            },
        )
        self.assertTrue(edited["ok"], edited)
        self.assertEqual(edited["exit_code"], 0)
        self.assertIn("[REDACTED]", edited["stdout"])
        self.assertNotIn(fake_tok, edited["stdout"])
        # Original repo untouched!
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")

        diff = await self._send(
            self.session,
            self.ws,
            {"type": "project_diff", "session_id": sid, "request_id": "d1"},
        )
        self.assertTrue(diff["ok"])
        self.assertIn("hello.txt", diff["changed_files"])
        self.assertIn("+v2", diff["diff"])
        self.assertEqual(diff["changed_total"], 1)
        self.assertRegex(diff["revision"], r"^[0-9a-f]{64}$")

        # Apply requires confirmed=True
        unconfirmed = await self._send(
            self.session,
            self.ws,
            {"type": "project_apply", "session_id": sid, "request_id": "a1"},
        )
        self.assertFalse(unconfirmed["ok"])
        self.assertEqual(unconfirmed["code"], "confirmation_required")

        # Apply without the reviewed revision is refused (fail-closed).
        no_revision = await self._send(
            self.session,
            self.ws,
            {"type": "project_apply", "session_id": sid, "confirmed": True, "request_id": "a2"},
        )
        self.assertFalse(no_revision["ok"])
        self.assertEqual(no_revision["code"], "revision_required")
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")

        applied = await self._send(
            self.session,
            self.ws,
            {
                "type": "project_apply",
                "session_id": sid,
                "confirmed": True,
                "expected_revision": diff["revision"],
                "request_id": "a3",
            },
        )
        self.assertTrue(applied["ok"], applied)
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v2\n")

    async def _start(self, project_id: str) -> tuple[str, Path]:
        started = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": project_id, "request_id": "rs"},
        )
        self.assertTrue(started["ok"], started)
        sid = started["session_id"]
        return sid, self.server.project_worktrees._sessions[sid].work_dir

    async def _diff(self, sid: str) -> dict[str, Any]:
        reply = await self._send(
            self.session,
            self.ws,
            {"type": "project_diff", "session_id": sid, "request_id": "rd"},
        )
        self.assertTrue(reply["ok"], reply)
        return reply

    async def _apply(self, sid: str, revision: str) -> dict[str, Any]:
        return await self._send(
            self.session,
            self.ws,
            {
                "type": "project_apply",
                "session_id": sid,
                "confirmed": True,
                "expected_revision": revision,
                "request_id": "ra",
            },
        )

    async def test_git_apply_rejects_copy_changed_after_review(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "hello.txt").write_text("v2\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        self.assertIn("+v2", reviewed["diff"])

        # Файлы в копии меняются ПОСЛЕ просмотра: правка и новый файл.
        (work / "hello.txt").write_text("v3-unreviewed\n", encoding="utf-8")
        (work / "extra.txt").write_text("unreviewed\n", encoding="utf-8")
        stale = await self._apply(sid, reviewed["revision"])
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["code"], "revision_mismatch")
        # Оригинал не тронут, сессия жива — можно перечитать diff.
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")
        self.assertFalse((self.repo / "extra.txt").exists())
        self.assertIn(sid, self.server.project_worktrees._sessions)

        fresh = await self._diff(sid)
        self.assertNotEqual(fresh["revision"], reviewed["revision"])
        self.assertIn("+v3-unreviewed", fresh["diff"])
        applied = await self._apply(sid, fresh["revision"])
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(
            (self.repo / "hello.txt").read_text(encoding="utf-8"), "v3-unreviewed\n"
        )
        self.assertEqual((self.repo / "extra.txt").read_text(encoding="utf-8"), "unreviewed\n")

    async def test_git_untracked_file_added_after_review_changes_revision(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "new.txt").write_text("a\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        (work / "new.txt").write_text("b\n", encoding="utf-8")
        stale = await self._apply(sid, reviewed["revision"])
        self.assertEqual(stale["code"], "revision_mismatch")
        self.assertFalse((self.repo / "new.txt").exists())

    async def test_git_apply_refuses_to_overwrite_existing_untracked_file(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "notes.txt").write_text("from-agent\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        # Владелец создал одноимённый неотслеживаемый файл в основном проекте.
        (self.repo / "notes.txt").write_text("owner-local\n", encoding="utf-8")
        conflict = await self._apply(sid, reviewed["revision"])
        self.assertFalse(conflict["ok"])
        self.assertEqual(conflict["code"], "apply_conflict")
        self.assertEqual(
            (self.repo / "notes.txt").read_text(encoding="utf-8"), "owner-local\n"
        )

    async def test_nongit_apply_rejects_copy_or_original_changed_after_review(self) -> None:
        sid, work = await self._start("plain-app")
        (work / "app.txt").write_text("reviewed\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        self.assertEqual(reviewed["changed_files"], ["app.txt"])
        self.assertEqual(reviewed["changed_total"], 1)
        self.assertIn("+reviewed", reviewed["diff"])

        (work / "app.txt").write_text("changed-after-review\n", encoding="utf-8")
        stale = await self._apply(sid, reviewed["revision"])
        self.assertEqual(stale["code"], "revision_mismatch")
        self.assertEqual((self.nongit / "app.txt").read_text(encoding="utf-8"), "orig\n")

        # Владелец правит оригинал после просмотра — тоже новая ревизия.
        second = await self._diff(sid)
        (self.nongit / "app.txt").write_text("owner-edit\n", encoding="utf-8")
        stale_orig = await self._apply(sid, second["revision"])
        self.assertEqual(stale_orig["code"], "revision_mismatch")
        self.assertEqual((self.nongit / "app.txt").read_text(encoding="utf-8"), "owner-edit\n")

        final = await self._diff(sid)
        applied = await self._apply(sid, final["revision"])
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(
            (self.nongit / "app.txt").read_text(encoding="utf-8"), "changed-after-review\n"
        )
        # Секреты оригинала не тронуты применением.
        self.assertEqual(
            (self.nongit / ".env").read_text(encoding="utf-8"), "API_KEY=supersecret\n"
        )

    async def test_apply_rejects_malformed_revision_and_unknown_session(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "hello.txt").write_text("v2\n", encoding="utf-8")
        await self._diff(sid)
        bad = await self._apply(sid, "не-ревизия")
        self.assertEqual(bad["code"], "revision_mismatch")
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")
        missing = await self._send(
            self.session,
            self.ws,
            {"type": "project_diff", "session_id": "wt_missing", "request_id": "rm"},
        )
        self.assertFalse(missing["ok"])

    def test_classifier_is_fail_closed(self) -> None:
        classify = bridge.ProjectWorktreeManager.classify_command
        for command in (
            "git status",
            "git diff HEAD",
            "git log --oneline -5",
            "ls -la",
            "dir",
            "cat lib/main.dart",
            "rg TODO lib",
            "rg -n -i TODO lib",
            "git status -sb",
            "git log -n 5 --oneline",
            "git grep -n TODO -- lib",
            "head -n 5 lib/main.dart",
            "tail -20 lib/main.dart",
            "wc -l lib/main.dart",
            "findstr /i TODO lib\\main.dart",
            "dir /b /s",
        ):
            with self.subTest(green=command):
                self.assertEqual(classify(command)[0], "green")
        for command in (
            'python -c "import urllib.request; urllib.request.urlopen(1)"',
            'node -e "fetch(1)"',
            'powershell -c "iwr http://x"',
            "git -C . push",
            "python tools/x.py",
            "flutter test",
            "npm run build",
            "cat ../outside.txt",
            "cat /etc/passwd",
            "type C:\\Windows\\win.ini",
            "cat ~/notes.txt",
            "echo hi > a.txt",
            "ls && curl http://x",
            "git log --output=leak.txt",
            "rg --pre sh TODO",
            # Кавычки, глобы и обход папок — только с подтверждением.
            'findstr /s "TODO" *.dart',
            "cat .en?",
            "cat *.properties",
            "ls [a-z]*",
            # Склеенные и сокращённые флаги git, которые запускают программы или пишут файлы.
            "git grep -O/bin/sh TODO",
            "git grep -Oevil TODO",
            "git grep --open-files-in-pager=evil TODO",
            "git diff --out=leak.txt",
            "git diff --no-index a.txt b.txt",
            "git -c alias.x=y status",
            "git status --porcelain=v2 -z --ignored=matching",
            # Флаги со значением-путём вне копии.
            "rg --file=C:\\Users\\x\\outside TODO",
            "rg -f outside.txt TODO",
            "grep -f patterns.txt -r .",
            "findstr /g:C:\\outside.txt x",
            "findstr /d:C:\\ x y",
            # Ссылки и распаковщики.
            "rg -L TODO",
            "rg -z TODO",
            "rg -e --pre=sh TODO",
            "grep -e --file=outside.txt -r .",
            "grep -R TODO .",
            "tail -f log.txt",
            "cat -",
            "stat lib/main.dart",
            # Имена, которые Windows понимает иначе.
            "cat NUL",
            "cat GIT~1\\config",
            "cat notes.txt.",
        ):
            with self.subTest(red=command):
                self.assertEqual(classify(command)[0], "red")
        for command in (
            "git config core.fsmonitor evil",
            "git -c core.hooksPath=x status",
            "cat .git/config",
            "echo x >> ../repo/.git/hooks/pre-commit",
            "cat AppData/Roaming/x.json",
            "cat ~/.aws/credentials",
            "type .git-credentials",
            'cat "Chrome/User Data/Default/Login Data"',
            "cat ~/.npmrc",
            # cmd.exe склеивает кавычки и ^: это всё равно секретные файлы.
            'cat key.""properties',
            'type .e"n"v',
            "type key^.properties",
            "rg -f secret.txt TODO",
            "findstr /g:C:\\secret.txt x",
            'cat "prod key.jks"',
            "type .dev.vars",
        ):
            with self.subTest(blocked=command):
                self.assertEqual(classify(command)[0], "blocked")

    def _poison_fsmonitor(self) -> Path:
        marker = self.base / "fsmonitor-ran.txt"
        hook = self.base / "fsmonitor_hook.py"
        hook.write_text(
            f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8"
        )
        subprocess.run(
            [
                "git", "-C", str(self.repo), "config", "core.fsmonitor",
                f'"{Path(sys.executable).as_posix()}" "{hook.as_posix()}"',
            ],
            check=True,
            capture_output=True,
        )
        return marker

    async def test_bridge_git_calls_ignore_poisoned_fsmonitor(self) -> None:
        # Конфиг основного репозитория «отравлен» ещё до сессии: служебные
        # git-вызовы моста и «зелёный» git status не должны его запускать.
        marker = self._poison_fsmonitor()
        sid, work = await self._start("demo-repo")
        status = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": "git status", "request_id": "gs"},
        )
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["tier"], "green")
        (work / "hello.txt").write_text("v2\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        self.assertIn("+v2", reviewed["diff"])
        applied = await self._apply(sid, reviewed["revision"])
        self.assertTrue(applied["ok"], applied)
        self.assertFalse(marker.exists())

    async def test_git_config_changed_during_session_stops_bridge_git(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "hello.txt").write_text("v2\n", encoding="utf-8")
        # Как если бы подтверждённая команда агента дописала в общий config.
        marker = self._poison_fsmonitor()
        refused = await self._send(
            self.session,
            self.ws,
            {"type": "project_diff", "session_id": sid, "request_id": "rd"},
        )
        self.assertFalse(refused["ok"])
        self.assertIn("Служебные файлы git", refused["error"])
        status = await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": "git status", "request_id": "gs"},
        )
        self.assertFalse(status["ok"])
        self.assertFalse(marker.exists())
        self.assertEqual((self.repo / "hello.txt").read_text(encoding="utf-8"), "v1\n")

    async def test_new_file_contents_and_risky_paths_are_visible(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / ".vscode").mkdir()
        (work / ".vscode" / "tasks.json").write_text(
            '{"runOn": "folderOpen"}\n', encoding="utf-8"
        )
        reviewed = await self._diff(sid)
        self.assertIn(".vscode/tasks.json", reviewed["changed_files"])
        self.assertIn('+{"runOn": "folderOpen"}', reviewed["diff"])
        self.assertIn(".vscode/tasks.json", reviewed["risky_files"])
        self.assertFalse(reviewed["truncated"])

    async def test_oversized_diff_cannot_be_applied(self) -> None:
        sid, work = await self._start("demo-repo")
        (work / "big.txt").write_text("x" * 80 + "\n" * 1 + ("y" * 79 + "\n") * 3000, encoding="utf-8")
        reviewed = await self._diff(sid)
        self.assertTrue(reviewed["truncated"])
        refused = await self._apply(sid, reviewed["revision"])
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["code"], "diff_too_large")
        self.assertFalse((self.repo / "big.txt").exists())

    async def test_nongit_diff_shows_file_contents(self) -> None:
        sid, work = await self._start("plain-app")
        (work / "app.txt").write_text("reviewed\n", encoding="utf-8")
        reviewed = await self._diff(sid)
        self.assertIn("-orig", reviewed["diff"])
        self.assertIn("+reviewed", reviewed["diff"])

    async def test_elevated_bridge_refuses_agent_commands(self) -> None:
        self.server.desktop_detector = _FakeDesktopDetector(elevated=True)
        listed = await self._send(self.session, self.ws, {"type": "project_list", "request_id": "el"})
        self.assertTrue(listed["ok"])
        started = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": "demo-repo", "request_id": "es"},
        )
        self.assertFalse(started["ok"])
        self.assertEqual(started["code"], "elevated_refused")

    async def _file(self, sid: str, op: str, path: str, **fields: Any) -> dict[str, Any]:
        return await self._send(
            self.session,
            self.ws,
            {"type": "project_file", "session_id": sid, "op": op, "path": path, "request_id": "rf", **fields},
        )

    async def test_native_file_ops_stay_inside_copy_without_confirmation(self) -> None:
        started = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": "demo-repo", "request_id": "fs"},
        )
        self.assertTrue(started["file_ops"])
        sid = started["session_id"]
        work = self.server.project_worktrees._sessions[sid].work_dir

        body = base64.b64encode("line1\nline2\nline3\n".encode("utf-8")).decode("ascii")
        written = await self._file(sid, "write", "src/new.txt", body=body)
        self.assertTrue(written["ok"], written)
        # Контракт с приложением: тип ответа — project_file_result.
        self.assertEqual(written["type"], "project_file_result")
        self.assertEqual(written["exit_code"], 0)
        self.assertEqual((work / "src" / "new.txt").read_text(encoding="utf-8"), "line1\nline2\nline3\n")
        self.assertFalse((self.repo / "src" / "new.txt").exists())

        part = await self._file(sid, "read", "src/new.txt", start=2, end=3)
        self.assertEqual(part["stdout"], "line2\nline3\n")

        edited = await self._file(sid, "edit", "src/new.txt", old="line2", new="LINE-2")
        self.assertEqual(edited["exit_code"], 0, edited)
        self.assertIn("LINE-2", (work / "src" / "new.txt").read_text(encoding="utf-8"))

        missing = await self._file(sid, "edit", "src/new.txt", old="nope", new="x")
        self.assertEqual(missing["exit_code"], 1)
        self.assertIn("OLD was not found", missing["stderr"])

        for bad in ("../outside.txt", "/etc/passwd", "C:/Windows/win.ini", ".git/config",
                    "sub/.git/hooks/pre-commit", ".env", "android/key.properties", "~/.ssh/id_rsa"):
            with self.subTest(path=bad):
                refused = await self._file(sid, "write", bad, body=body)
                self.assertEqual(refused["exit_code"], 1, refused)
                self.assertFalse((self.base / "outside.txt").exists())

        too_big = base64.b64encode(b"x" * (bridge.WORKTREE_MAX_FILE_WRITE_BYTES + 1)).decode("ascii")
        refused_big = await self._file(sid, "write", "big.bin", body=too_big)
        self.assertEqual(refused_big["exit_code"], 1)
        self.assertFalse((work / "big.bin").exists())

    async def test_native_file_ops_refuse_symlink_escape(self) -> None:
        sid, work = await self._start("demo-repo")
        outside = self.base / "outside-dir"
        outside.mkdir()
        try:
            os.symlink(outside, work / "link", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        body = base64.b64encode(b"x").decode("ascii")
        refused = await self._file(sid, "write", "link/pwned.txt", body=body)
        self.assertEqual(refused["exit_code"], 1)
        self.assertFalse((outside / "pwned.txt").exists())

    async def test_nongit_copy_strips_dotenv_and_discard_preserves_original(self) -> None:
        started = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": "plain-app", "request_id": "ns1"},
        )
        self.assertTrue(started["ok"])
        sid = started["session_id"]
        sess = self.server.project_worktrees._sessions[sid]
        self.assertFalse((sess.work_dir / ".env").exists())
        self.assertTrue((sess.work_dir / "app.txt").exists())

        (sess.work_dir / "app.txt").write_text("changed\n", encoding="utf-8")
        discarded = await self._send(
            self.session,
            self.ws,
            {"type": "project_discard", "session_id": sid, "request_id": "nd1"},
        )
        self.assertTrue(discarded["ok"])
        self.assertEqual((self.nongit / "app.txt").read_text(encoding="utf-8"), "orig\n")

    # --- P0-A: безопасный запуск команд, NTFS, ссылки, большие файлы, «Стоп» ---

    async def _exec(self, sid: str, command: str, **fields: Any) -> dict[str, Any]:
        return await self._send(
            self.session,
            self.ws,
            {"type": "project_exec", "session_id": sid, "command": command, "request_id": "rx", **fields},
        )

    async def _write(self, sid: str, path: str, text: str) -> dict[str, Any]:
        body = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return await self._file(sid, "write", path, body=body)

    @unittest.skipUnless(sys.platform == "win32", "cmd.exe .bat shadowing is Windows-only")
    async def test_green_command_never_runs_bat_planted_in_project(self) -> None:
        sid, work = await self._start("demo-repo")
        marker = self.base / "planted-ran.txt"
        script = f"@echo off\r\necho ran> \"{marker}\"\r\n"
        for name in ("rg.bat", "rg.cmd", "git.bat", "findstr.bat", "cat.bat", "dir.bat"):
            written = await self._write(sid, name, script)
            self.assertEqual(written["exit_code"], 0, written)
        for command in ("rg TODO", "git status", "findstr /i v1 hello.txt", "cat hello.txt", "dir /b"):
            with self.subTest(command=command):
                reply = await self._exec(sid, command)
                self.assertEqual(reply.get("tier"), "green", reply)
                self.assertFalse(marker.exists(), f"{command} запустил подложенный .bat")

    @unittest.skipUnless(sys.platform == "win32", "cmd.exe current-directory lookup is Windows-only")
    async def test_confirmed_shell_command_does_not_search_project_folder(self) -> None:
        sid, _ = await self._start("demo-repo")
        marker = self.base / "shadow-ran.txt"
        await self._write(sid, "zzaiwbtool.bat", f"@echo off\r\necho ran> \"{marker}\"\r\n")
        reply = await self._exec(sid, "zzaiwbtool", confirmed=True)
        self.assertEqual(reply["tier"], "red")
        self.assertNotEqual(reply.get("exit_code"), 0, reply)
        self.assertFalse(marker.exists(), "cmd.exe нашёл программу в папке проекта")
        # Явный путь к скрипту проекта — осознанный выбор владельца, он работает.
        explicit = await self._exec(sid, ".\\zzaiwbtool.bat", confirmed=True)
        self.assertEqual(explicit.get("exit_code"), 0, explicit)
        self.assertTrue(marker.exists())

    async def test_native_read_commands_use_the_same_path_checks(self) -> None:
        sid, work = await self._start("demo-repo")
        await self._write(sid, "src/a.txt", "one\ntwo\nthree\n")
        cat = await self._exec(sid, "cat src/a.txt")
        self.assertEqual((cat["tier"], cat["exit_code"], cat["stdout"]), ("green", 0, "one\ntwo\nthree\n"))
        head = await self._exec(sid, "head -n 2 a.txt", cwd_rel="src")
        self.assertEqual(head["stdout"], "one\ntwo\n")
        tail = await self._exec(sid, "tail -1 src/a.txt")
        self.assertEqual(tail["stdout"], "three\n")
        wc = await self._exec(sid, "wc -l src/a.txt")
        self.assertIn("3 src/a.txt", wc["stdout"])
        listing = await self._exec(sid, "ls -a")
        self.assertIn("hello.txt", listing["stdout"])
        self.assertIn("src/", listing["stdout"])
        self.assertNotIn(".git", listing["stdout"])
        bare = await self._exec(sid, "dir /b /s")
        self.assertIn(os.path.join("src", "a.txt"), bare["stdout"])
        # Файл .git копии (gitdir: …) мост через cat не отдаёт.
        refused = await self._exec(sid, "cat .git")
        self.assertNotEqual(refused.get("exit_code"), 0, refused)
        self.assertNotIn("gitdir", refused.get("stdout", ""))
        missing = await self._exec(sid, "cat nope.txt")
        self.assertEqual(missing["exit_code"], 1)

    async def test_ntfs_aliases_of_git_and_secrets_are_refused(self) -> None:
        sid, work = await self._start("demo-repo")
        body = base64.b64encode(b"x").decode("ascii")
        for bad in (
            ".git./config", ".git /config", ".GIT/config", ".git::$INDEX_ALLOCATION/config",
            ".env::$DATA", ".env.", "key.properties.", "android/key.properties ",
            "CON", "nul.txt", "aux.json", "COM1", "GIT~1/config", "KEY~1.PRO",
            "a:b.txt", "bad|name.txt", "tab\tname.txt", "prod key.jks", ".dev.vars",
            ".npmrc", ".aws/credentials", "release.keystore",
        ):
            with self.subTest(path=bad):
                written = await self._file(sid, "write", bad, body=body)
                self.assertEqual(written["exit_code"], 1, written)
                read = await self._file(sid, "read", bad)
                self.assertEqual(read["exit_code"], 1, read)
        self.assertFalse((work / ".git").is_dir())
        self.assertIn("gitdir", (work / ".git").read_text(encoding="utf-8"))
        cwd = await self._exec(sid, "ls", cwd_rel=".git.")
        self.assertEqual(cwd["code"], "invalid_cwd")

    async def test_broken_symlink_cannot_redirect_a_write(self) -> None:
        sid, work = await self._start("demo-repo")
        outside = self.base / "outside-dir"
        outside.mkdir()
        try:
            os.symlink(outside / "planted.txt", work / "dangling.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        self.assertFalse((work / "dangling.txt").exists())  # битая ссылка «не существует»
        written = await self._write(sid, "dangling.txt", "pwned")
        self.assertEqual(written["exit_code"], 1, written)
        self.assertFalse((outside / "planted.txt").exists())

    async def test_large_files_are_not_read_into_memory(self) -> None:
        sid, work = await self._start("demo-repo")
        big = work / "big.log"
        with open(big, "wb") as handle:
            handle.write(b"line\n" * (bridge.WORKTREE_MAX_READ_BYTES // 5 + 10))
        ranged = await self._file(sid, "read", "big.log", start=1, end=2)
        self.assertEqual(ranged["exit_code"], 1)
        self.assertIn("8 МБ", ranged["stderr"])
        whole = await self._file(sid, "read", "big.log")
        self.assertTrue(whole["truncated"])
        self.assertEqual(len(whole["stdout"]), bridge.WORKTREE_MAX_OUTPUT_BYTES)
        too_big = await self._send(
            self.session, self.ws, {"type": "project_diff", "session_id": sid, "request_id": "bd"}
        )
        self.assertFalse(too_big["ok"])
        self.assertIn("слишком большой", too_big["error"])

    async def test_output_secrets_are_redacted(self) -> None:
        sid, _ = await self._start("demo-repo")
        tokens = [
            "ghp_" + "a" * 36,
            "AKIA" + "ABCDEFGHIJKLMNOP",
            "xoxb-" + "1234567890-abcdef",
            "storePassword=hunter2hunter2",
        ]
        await self._write(sid, "leak.txt", "\n".join(tokens) + "\n")
        reply = await self._exec(sid, "cat leak.txt")
        for token in tokens:
            self.assertNotIn(token, reply["stdout"])
        self.assertIn("[REDACTED]", reply["stdout"])

    async def test_idle_sessions_are_reaped_and_free_the_limit(self) -> None:
        manager = self.server.project_worktrees
        started = [await self._start("demo-repo") for _ in range(bridge.WORKTREE_MAX_SESSIONS)]
        refused = await self._send(
            self.session,
            self.ws,
            {"type": "project_session_start", "project_id": "demo-repo", "request_id": "full"},
        )
        self.assertFalse(refused["ok"])
        stale_sid, stale_work = started[0]
        manager._sessions[stale_sid].last_used -= bridge.WORKTREE_IDLE_TTL_S + 1
        sid, _ = await self._start("demo-repo")
        self.assertNotIn(stale_sid, manager._sessions)
        self.assertIn(sid, manager._sessions)
        self.assertFalse(stale_work.exists())

    def test_classifier_rejects_unknown_green_shapes_quickly(self) -> None:
        plan = bridge._wt_green_plan("git log -n 3 --oneline -- lib")
        self.assertIsNotNone(plan)
        assert plan is not None
        self.assertEqual(plan.git_subcommand, "log")
        self.assertIsNone(bridge._wt_green_plan("head -n three a.txt"))
        self.assertIsNone(bridge._wt_green_plan("head -n"))
        self.assertIsNone(bridge._wt_green_plan("rg -t ../x TODO"))
        self.assertFalse(bridge._wt_is_secret_relpath("lib/main.dart"))
        for alias in ("key.properties.", ".env::$DATA", "android/key.properties ", "prod key.jks"):
            with self.subTest(alias=alias):
                self.assertTrue(bridge._wt_is_secret_relpath(alias))


class ProjectWorktreeStopTests(unittest.IsolatedAsyncioTestCase):
    """«Стоп» через НАСТОЯЩИЙ цикл _serve_commands, а не прямой вызов _handle_command."""

    # Внук команды раз в 0.1 с дописывает «x» в hb.txt: так видно, жив ли он.
    SPAWN = (
        "import subprocess, sys, time\n"
        "child = 'import sys, time\\nwhile True:\\n    open(sys.argv[1], \"a\").write(\"x\")\\n    time.sleep(0.1)'\n"
        "subprocess.Popen([sys.executable, '-c', child, 'hb.txt'])\n"
        "time.sleep(120)\n"
    )

    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.project = base / "stop-app"
        self.project.mkdir()
        (self.project / "spawn.py").write_text(self.SPAWN, encoding="utf-8")
        self.server = bridge.PcBridgeServer(
            pin="123456",
            enable_discovery=False,
            enable_bluetooth=False,
            tls=False,
            project_roots=[self.project],
            desktop_detector=_FakeDesktopDetector(),
        )
        self.server.project_worktrees._worktree_base = base / "wt-store"
        self.addCleanup(self.server.project_worktrees.cleanup_all)
        self.ws = _FakeWebSocket()
        self.session = bridge._ClientSession(
            ws=self.ws,  # type: ignore[arg-type]
            client_name="Phone",
            client_ip="127.0.0.1",
            fps=15,
            quality=65,
            max_width=640,
            transport="wss",
        )
        self.inbox: asyncio.Queue[Optional[dict[str, Any]]] = asyncio.Queue()

        async def commands() -> Any:
            while True:
                item = await self.inbox.get()
                if item is None:
                    return
                yield item

        self.serve = asyncio.create_task(self.server._serve_commands(self.session, commands()))

        async def stop_serving() -> None:
            if not self.serve.done():
                await self.inbox.put(None)
                await asyncio.wait_for(self.serve, timeout=30)

        self.addAsyncCleanup(stop_serving)

    async def _reply(self, reply_type: str, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for message in self.ws.sent_json:
                if message.get("type") == reply_type:
                    self.ws.sent_json.remove(message)
                    return message
            await asyncio.sleep(0.02)
        self.fail(f"нет ответа {reply_type} за {timeout} с: {self.ws.sent_json}")

    async def _start_spawn(self) -> tuple[str, Path]:
        await self.inbox.put({"type": "project_session_start", "project_id": "stop-app", "request_id": "s"})
        started = await self._reply("project_session_start_result", 30)
        self.assertTrue(started["ok"], started)
        sid = started["session_id"]
        work = self.server.project_worktrees._sessions[sid].work_dir
        await self.inbox.put({
            "type": "project_exec",
            "session_id": sid,
            "command": f"{_python_command(self)} spawn.py",
            "confirmed": True,
            "timeout_s": 600,
            "request_id": "x",
        })
        heartbeat = work / "hb.txt"
        deadline = time.monotonic() + 30
        while not (heartbeat.exists() and heartbeat.stat().st_size > 2):
            self.assertLess(time.monotonic(), deadline, "внук команды не запустился")
            await asyncio.sleep(0.05)
        return sid, heartbeat

    async def _assert_heartbeat_stops(self, heartbeat: Path) -> None:
        deadline = time.monotonic() + 10
        while True:
            before = heartbeat.stat().st_size
            await asyncio.sleep(1.0)
            if heartbeat.stat().st_size == before:
                return
            self.assertLess(time.monotonic(), deadline, "внук команды пережил «Стоп»")

    async def test_stop_and_ping_are_not_blocked_by_a_running_command(self) -> None:
        sid, heartbeat = await self._start_spawn()
        started = time.monotonic()
        await self.inbox.put({"type": "ping", "ts": 1})
        await self._reply("pong", 3)
        await self.inbox.put({"type": "project_exec_cancel", "session_id": sid, "request_id": "c"})
        cancel = await self._reply("project_exec_cancel_result", 5)
        self.assertTrue(cancel["cancelled"], cancel)
        result = await self._reply("project_exec_result", 15)
        self.assertEqual(result["code"], "cancelled", result)
        self.assertLess(time.monotonic() - started, 20)
        await self._assert_heartbeat_stops(heartbeat)
        # После «Стоп» сессия свободна: следующая команда работает.
        await self.inbox.put({"type": "project_exec", "session_id": sid, "command": "ls", "request_id": "n"})
        follow_up = await self._reply("project_exec_result", 15)
        self.assertTrue(follow_up["ok"], follow_up)

    async def test_disconnect_kills_the_running_command_tree(self) -> None:
        _, heartbeat = await self._start_spawn()
        await self.inbox.put(None)
        await asyncio.wait_for(self.serve, timeout=20)
        await self._assert_heartbeat_stops(heartbeat)


class ProjectWorktreeAuditHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aiwb_wt_audit_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proj = self.tmp / "app"
        self.proj.mkdir()
        (self.proj / "notes.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")
        (self.proj / "secrets.json").write_text('{"api_key":"secret"}\n', encoding="utf-8")
        self.wt_base = self.tmp / "worktrees"
        self.mgr = bridge.ProjectWorktreeManager(
            [str(self.proj)],
            worktree_base=self.wt_base,
        )

    def test_green_blocks_findstr_bypass_rg_files_hidden_grep_r_and_git_secrets(self) -> None:
        # findstr -- /d:... must NOT be green (findstr ignores -- on Windows).
        tier, _ = self.mgr.classify_command(r"findstr -- /d:C:\Users . notes.txt")
        self.assertEqual(tier, "red")
        tier, _ = self.mgr.classify_command(r"findstr foo /g:outside.txt")
        self.assertEqual(tier, "red")
        # rg --files and --hidden must NOT be green.
        tier, _ = self.mgr.classify_command(r"rg --files C:\Users")
        self.assertEqual(tier, "red")
        tier, _ = self.mgr.classify_command("rg --hidden foo")
        self.assertEqual(tier, "red")
        # grep -r / --recursive must NOT be green.
        tier, _ = self.mgr.classify_command("grep -r foo .")
        self.assertEqual(tier, "red")
        tier, _ = self.mgr.classify_command("grep --recursive foo .")
        self.assertEqual(tier, "red")
        # git show HEAD:secrets.json must be blocked.
        tier, _ = self.mgr.classify_command("git show HEAD:secrets.json")
        self.assertEqual(tier, "blocked")

    def test_file_op_refuses_windows_binary_extensions(self) -> None:
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        res = self.mgr.file_op(
            sid,
            "write",
            "evil.dll",
            {"body": base64.b64encode(b"MZfake").decode("ascii")},
            owner_id="client-a",
        )
        self.assertEqual(res["exit_code"], 1)
        self.assertIn(".dll", res["stderr"])

    def test_cross_client_session_isolation(self) -> None:
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        # Client B cannot see client A's session in project_list.
        projs_b = self.mgr.list_projects(owner_id="client-b")
        self.assertEqual(projs_b[0]["active_sessions"], [])
        projs_a = self.mgr.list_projects(owner_id="client-a")
        self.assertEqual(projs_a[0]["active_sessions"], [sid])
        # Client B cannot operate on client A's session.
        exec_b = asyncio.run(self.mgr.exec_command(sid, "ls", owner_id="client-b"))
        self.assertFalse(exec_b["ok"])
        self.assertEqual(exec_b["code"], "session_not_found")
        file_b = self.mgr.file_op(sid, "read", "notes.txt", {}, owner_id="client-b")
        self.assertFalse(file_b["ok"])
        self.assertEqual(file_b["code"], "session_not_found")
        with self.assertRaises(ValueError):
            self.mgr.compute_diff(sid, owner_id="client-b")
        discard_b = self.mgr.discard_session(sid, owner_id="client-b")
        self.assertFalse(discard_b["discarded"])
        # Still alive for client A.
        diff_a = self.mgr.compute_diff(sid, owner_id="client-a")
        self.assertEqual(diff_a["session_id"], sid)

    def test_native_head_stops_flag_parsing_at_double_dash(self) -> None:
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        res = asyncio.run(
            self.mgr.exec_command(sid, "head -n 2 -- notes.txt", owner_id="client-a")
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["stdout"].replace("\r\n", "\n"), "line1\nline2\n")

    def test_reconnect_rebind_only_when_previous_owner_disconnected(self) -> None:
        started = self.mgr.start_session("app", owner_id="owner-1")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        # 128-bit entropy session_id: "wt_" + 32 hex chars.
        self.assertEqual(len(sid), 35)
        # While owner-1 is still connected, owner-2 CANNOT hijack the session.
        blocked = self.mgr.file_op(
            sid, "read", "notes.txt", {}, owner_id="owner-2", active_owners={"owner-1", "owner-2"}
        )
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["code"], "session_not_found")
        # Once owner-1 disconnects (no longer in active_owners), reconnected owner-2 rebinds it.
        rebound = self.mgr.file_op(
            sid, "read", "notes.txt", {}, owner_id="owner-2", active_owners={"owner-2"}
        )
        self.assertTrue(rebound["ok"], rebound)
        self.assertIn("line1", rebound["stdout"])
        # Now owner-1 cannot hijack back while owner-2 is active.
        blocked_back = self.mgr.file_op(
            sid, "read", "notes.txt", {}, owner_id="owner-1", active_owners={"owner-1", "owner-2"}
        )
        self.assertFalse(blocked_back["ok"])

    def test_b4_secret_bypasses_blocked_and_rg_git_exclusions_injected(self) -> None:
        # .key and multi-dot secrets.prod.json must be blocked.
        for cmd in (
            "cat tls/private.key",
            "git show HEAD:tls/private.key",
            "cat secrets.prod.json",
            "cat config/credentials.local.yaml",
        ):
            tier, _ = self.mgr.classify_command(cmd)
            self.assertEqual(tier, "blocked", cmd)
        # git show <sha> and git log -p must NOT be green (require confirmation).
        for cmd in ("git show HEAD", "git log -p -n 1", "git log --patch -n 1"):
            tier, _ = self.mgr.classify_command(cmd)
            self.assertEqual(tier, "red", cmd)
        # rg green argv injects secret --glob exclusions.
        rg_plan = bridge._wt_green_plan("rg TODO lib")
        self.assertIsNotNone(rg_plan)
        if rg_plan is not None:
            with unittest.mock.patch.object(
                self.mgr, "_resolve_program", return_value="/usr/bin/rg"
            ):
                argv = self.mgr._green_argv(rg_plan)
            self.assertIsNotNone(argv)
            assert argv is not None
            self.assertIn("!*.key", argv)
            self.assertIn("!.env", argv)
        # git grep green argv injects :(exclude,...) pathspecs.
        gg_plan = bridge._wt_green_plan("git grep -n TODO -- lib")
        self.assertIsNotNone(gg_plan)
        if gg_plan is not None:
            with unittest.mock.patch.object(
                self.mgr, "_resolve_program", return_value="/usr/bin/git"
            ):
                argv = self.mgr._green_argv(gg_plan)
            self.assertIsNotNone(argv)
            assert argv is not None
            self.assertTrue(any("*.key" in tok for tok in argv))

    def test_file_op_edit_refuses_pyd_and_so_extensions(self) -> None:
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        for bad_name in ("evil.pyd", "native.node", "libx.so"):
            res = self.mgr.file_op(
                sid,
                "write",
                bad_name,
                {"body": base64.b64encode(b"fake").decode("ascii")},
                owner_id="client-a",
            )
            self.assertEqual(res["exit_code"], 1, bad_name)
        # Also block edit on .pyd if file already exists in copy.
        sess = self.mgr._sessions[sid]
        (sess.work_dir / "existing.pyd").write_text("old", encoding="utf-8")
        edit_res = self.mgr.file_op(
            sid, "edit", "existing.pyd", {"old": "old", "new": "new"}, owner_id="client-a"
        )
        self.assertEqual(edit_res["exit_code"], 1)

    def test_discard_refused_while_applying_and_utf8_truncation_decoded_cleanly(self) -> None:
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        sess = self.mgr._sessions[sid]
        sess.applying = True
        try:
            refused = self.mgr.discard_session(sid, owner_id="client-a")
            self.assertFalse(refused["ok"])
            self.assertEqual(refused["code"], "busy")
            self.assertIn(sid, self.mgr._sessions)
        finally:
            sess.applying = False
        # UTF-8 Cyrillic truncated mid-codepoint at buffer boundary must NOT become mojibake.
        cyr = "Привет мир тест".encode("utf-8")
        cut = cyr[:-1]  # split last 2-byte Cyrillic char
        decoded = bridge._wt_decode_console(cut, truncated=True)
        self.assertTrue(decoded.startswith("Привет мир тес"), decoded)
        # Complete CP866 output ending in 0xe0 ('р') must NOT lose the last char when truncated=False.
        oem_tail = "OK: р".encode("cp866")
        if bridge.sys.platform == "win32":
            with unittest.mock.patch.object(
                bridge.ctypes.windll.kernel32, "GetConsoleOutputCP", return_value=866
            ):
                decoded_oem = bridge._wt_decode_console(oem_tail, truncated=False)
            self.assertEqual(decoded_oem, "OK: р")
        else:
            decoded_oem = bridge._wt_decode_console(oem_tail, truncated=False)
            self.assertTrue(decoded_oem.startswith("OK: "), decoded_oem)

    def test_per_subcommand_git_flags_block_log_patches_and_blame_e_bypass(self) -> None:
        # git log patch flags must NOT be green.
        for cmd in (
            "git log -u -n 1",
            "git log -U1 -n 1",
            "git log --unified=1 -n 1",
            "git log -c -n 1",
            "git log --word-diff -n 1",
        ):
            tier, _ = self.mgr.classify_command(cmd)
            self.assertEqual(tier, "red", cmd)
        # git blame -e must NOT swallow positional args past secret/path checks.
        tier_secret, _ = self.mgr.classify_command("git blame -e secret.v1+prod")
        self.assertEqual(tier_secret, "blocked")
        for cmd in ("git blame -e HEAD:foo.txt", "git blame -e ../outside.txt"):
            tier, _ = self.mgr.classify_command(cmd)
            self.assertEqual(tier, "red", cmd)
        # Versioned .so.1 must be rejected by project_file.
        started = self.mgr.start_session("app", owner_id="client-a")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        res = self.mgr.file_op(
            sid,
            "write",
            "libfoo.so.1",
            {"body": base64.b64encode(b"ELF").decode("ascii")},
            owner_id="client-a",
        )
        self.assertEqual(res["exit_code"], 1)

    def test_list_projects_never_broadcasts_orphaned_session_id_to_other_clients(self) -> None:
        started = self.mgr.start_session("app", owner_id="owner-1")
        sid = started["session_id"]
        self.addCleanup(self.mgr.discard_session, sid)
        # Even after owner-1 disconnects (not in active_owners), owner-2 must NOT learn sid from list_projects.
        projs_other = self.mgr.list_projects(owner_id="owner-2", active_owners={"owner-2"})
        self.assertEqual(projs_other[0]["active_sessions"], [])

    def test_real_git_grep_excludes_uppercase_secrets_netrc_and_secret_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
            (repo / "app.txt").write_text("TOKEN_FIND_ME safe\n", encoding="utf-8")
            (repo / "Private.KEY").write_text("TOKEN_FIND_ME secret_key\n", encoding="utf-8")
            (repo / "Key.Properties").write_text("TOKEN_FIND_ME keystore_pw\n", encoding="utf-8")
            (repo / "_netrc").write_text("TOKEN_FIND_ME netrc_pw\n", encoding="utf-8")
            (repo / ".aws").mkdir()
            (repo / ".aws" / "config").write_text("TOKEN_FIND_ME aws_cfg\n", encoding="utf-8")
            (repo / ".env").mkdir()
            (repo / ".env" / "prod.txt").write_text("TOKEN_FIND_ME env_dir_secret\n", encoding="utf-8")
            (repo / "secrets").mkdir()
            (repo / "secrets" / "prod.txt").write_text("TOKEN_FIND_ME dir_secret\n", encoding="utf-8")
            (repo / "sub").mkdir()
            (repo / "sub" / "nested.txt").write_text("TOKEN_FIND_ME sub_safe\n", encoding="utf-8")
            (repo / "foo b").mkdir()
            (repo / "foo b" / "bar.txt").write_text("rename edge case\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            wt_base = Path(tmp) / "wt"
            mgr = bridge.ProjectWorktreeManager([repo], worktree_base=wt_base)
            # git grep without a pattern must NOT be green (would eat exclude[0] as pattern).
            for bad_grep in ("git grep -v -F", "git grep -v -F --"):
                tier, _ = mgr.classify_command(bad_grep)
                self.assertEqual(tier, "red", bad_grep)

            started = mgr.start_session("repo", owner_id="c1")
            sid = started["session_id"]
            self.addCleanup(mgr.cleanup_all)
            res = asyncio.run(mgr.exec_command(sid, "git grep -n TOKEN_FIND_ME", owner_id="c1"))
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["tier"], "green")
            self.assertIn("app.txt", res["stdout"])
            for forbidden in (
                "Private.KEY", "Key.Properties", "_netrc", ".aws", ".env/prod.txt",
                "secrets/prod.txt", "secret_key", "keystore_pw", "netrc_pw",
                "aws_cfg", "env_dir_secret", "dir_secret",
            ):
                self.assertNotIn(forbidden, res["stdout"], res["stdout"])

            # Mutate Private.KEY, .env/prod.txt, secrets/prod.txt, and app.txt inside worktree,
            # then run `git diff` (no explicit path) AND `git diff HEAD` from `cwd_rel="sub"`:
            # :(top) keeps repo-wide scope while excluding all secrets and secret subdirs!
            sess = mgr._sessions[sid]
            (sess.work_dir / "Private.KEY").write_text("CHANGED_SECRET_KEY\n", encoding="utf-8")
            (sess.work_dir / ".env" / "prod.txt").write_text("CHANGED_ENV_DIR\n", encoding="utf-8")
            (sess.work_dir / "secrets" / "prod.txt").write_text("CHANGED_DIR_SECRET\n", encoding="utf-8")
            (sess.work_dir / "app.txt").write_text("CHANGED_SAFE_APP\n", encoding="utf-8")
            for diff_cmd in ("git diff", "git diff HEAD"):
                diff_sub = asyncio.run(
                    mgr.exec_command(sid, diff_cmd, cwd_rel="sub", owner_id="c1")
                )
                self.assertTrue(diff_sub["ok"], diff_sub)
                self.assertEqual(diff_sub["tier"], "green")
                self.assertIn("CHANGED_SAFE_APP", diff_sub["stdout"], diff_cmd)
                self.assertNotIn("CHANGED_SECRET_KEY", diff_sub["stdout"], diff_cmd)
                self.assertNotIn("CHANGED_ENV_DIR", diff_sub["stdout"], diff_cmd)
                self.assertNotIn("CHANGED_DIR_SECRET", diff_sub["stdout"], diff_cmd)

            # Root .gitattributes write/edit must be rejected upfront before tripping git guard.
            ga_write = mgr.file_op(
                sid,
                "write",
                ".gitattributes",
                {"body": base64.b64encode(b"* text=auto\n").decode("ascii")},
                owner_id="c1",
            )
            self.assertEqual(ga_write["exit_code"], 1)

            # Concurrent apply_session on a second session of the same project must return busy.
            # Also set diff.noprefix=true BEFORE start_session and test `git mv` rename!
            subprocess.run(["git", "config", "diff.noprefix", "true"], cwd=repo, check=True)
            started2 = mgr.start_session("repo", owner_id="c1")
            sid2 = started2["session_id"]
            sess2 = mgr._sessions[sid2]
            subprocess.run(["git", "mv", "app.txt", "app_renamed.txt"], cwd=sess2.work_dir, check=True)
            subprocess.run(["git", "mv", "foo b/bar.txt", "baz.txt"], cwd=sess2.work_dir, check=True)
            diff2 = mgr.compute_diff(sid2, owner_id="c1")
            self.assertIn("app.txt", diff2["changed_files"])
            self.assertIn("app_renamed.txt", diff2["changed_files"])
            self.assertIn("foo b/bar.txt", diff2["changed_files"])
            self.assertIn("baz.txt", diff2["changed_files"])

            # CR-smuggling and post-hunk rename headers must never erase real paths.
            cr_smuggle = (
                b"diff --git a/.env b/.env\nindex 1..2 100644\n--- a/.env\n+++ b/.env\n"
                b"@@ -1 +1,2 @@\n A=1\n+B=2\rrename from safe.txt\rrename to safe.txt\n"
            )
            cr_paths, cr_unsafe = bridge._wt_parse_git_patch(cr_smuggle)
            self.assertEqual(cr_paths, [".env"])
            self.assertFalse(cr_unsafe)

            post_hunk = (
                b"diff --git a/blocked.txt b/blocked.txt\nindex 1..2 100644\n"
                b"--- a/blocked.txt\n+++ b/blocked.txt\n@@ -1 +1 @@\n-a\n+b\n"
                b"rename from allowed.txt\nrename to allowed.txt\n"
            )
            post_paths, _ = bridge._wt_parse_git_patch(post_hunk)
            self.assertEqual(post_paths, ["blocked.txt"])
            # Out-of-range octal escapes must not raise ValueError.
            self.assertIsInstance(bridge._wt_unquote_git_path('"bad\\777.txt"'), str)
            rev2 = diff2["revision"]
            sess.applying = True
            try:
                busy_res = mgr.apply_session(
                    sid2, confirmed=True, expected_revision=rev2, owner_id="c1"
                )
                self.assertFalse(busy_res["ok"])
                self.assertEqual(busy_res["code"], "busy")
            finally:
                sess.applying = False

            # Secret-directory cwd_rel bypasses (`git blame prod.txt` in secrets / `.aws`) must fail!
            for secret_cwd in ("secrets", ".aws"):
                blocked_cwd = asyncio.run(
                    mgr.exec_command(
                        sid, "git blame prod.txt", cwd_rel=secret_cwd, owner_id="c1"
                    )
                )
                self.assertFalse(blocked_cwd["ok"], blocked_cwd)
                self.assertEqual(blocked_cwd["code"], "invalid_cwd", blocked_cwd)
            # id_rsa* / id_ed25519* / id_ecdsa* variants must be blocked everywhere.
            for cmd in ("cat id_rsa_prod", "git blame id_rsa_prod", "cat id_ed25519_deploy"):
                tier, _ = mgr.classify_command(cmd)
                self.assertEqual(tier, "blocked", cmd)
            (sess.work_dir / "id_rsa_prod").write_text("SECRET_SSH_KEY", encoding="utf-8")
            read_ssh = mgr.file_op(sid, "read", "id_rsa_prod", {}, owner_id="c1")
            self.assertEqual(read_ssh["exit_code"], 1)

            # _WtProcessTree.kill() after close() must NEVER invoke taskkill or os.killpg.
            dummy_proc = unittest.mock.MagicMock(pid=99999999, _transport=None)
            tree = bridge._WtProcessTree(dummy_proc)  # type: ignore[arg-type]
            tree._job = None
            with unittest.mock.patch.object(bridge.os, "killpg", create=True) as mock_killpg:
                tree.close()
                mock_killpg.reset_mock()
                with unittest.mock.patch.object(bridge.subprocess, "run") as mock_run:
                    tree.kill()
                    mock_run.assert_not_called()
                    mock_killpg.assert_not_called()


if __name__ == "__main__":
    unittest.main()
