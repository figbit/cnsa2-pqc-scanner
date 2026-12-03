"""Cross-platform ANSI colour support (Windows 10+, macOS, Linux)."""

from __future__ import annotations

import os
import re
import sys

ENABLED = True

_CODES = {
    "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35",
    "cyan": "36", "grey": "90", "bold": "1", "dim": "2",
    "bred": "1;31", "bgreen": "1;32", "byellow": "1;33", "bcyan": "1;36",
    "bblue": "1;34", "bmagenta": "1;35", "inv_green": "1;30;42", "inv_red": "1;37;41",
}
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _enable_windows_vt() -> bool:
    try:
        import colorama  # type: ignore

        if hasattr(colorama, "just_fix_windows_console"):
            colorama.just_fix_windows_console()
            return True
    except Exception:
        pass
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def init(no_color: bool = False) -> None:
    global ENABLED
    # Never crash on exotic console encodings (old Windows code pages).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
    if no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        ENABLED = False
        return
    if os.name == "nt":
        ENABLED = _enable_windows_vt()


def c(text: str, color: str) -> str:
    if not ENABLED or not color:
        return text
    return "\x1b[%sm%s\x1b[0m" % (_CODES[color], text)


def strip(text: str) -> str:
    return _ANSI_RE.sub("", text)


def vlen(text: str) -> int:
    """Visible length (without ANSI codes)."""
    return len(strip(text))
