"""Built-in colour-preserving 'more' pager that works the same on Windows, macOS and Linux."""

from __future__ import annotations

import os
import shutil
import sys
from typing import List

from . import colors


def _getch() -> str:
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):          # arrow / function keys
            code = msvcrt.getwch()
            return {"P": "j", "H": "k", "Q": " ", "I": "b"}.get(code, "")
        return ch
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":                   # escape sequence (arrows, PgUp/PgDn)
            seq = sys.stdin.read(2)
            if seq == "[B":
                return "j"
            if seq == "[A":
                return "k"
            if seq in ("[6", "[5"):
                sys.stdin.read(1)
                return " " if seq == "[6" else "b"
            return "q"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def page(lines: List[str], enabled: bool = True) -> None:
    """Print lines; if they don't fit on one screen, pause like `more`.

    Keys: Space/PgDn = next page, Enter/Down/j = next line, b/PgUp = previous page,
          a = show all remaining, q/Esc = quit.
    """
    rows = shutil.get_terminal_size((120, 40)).lines - 1
    if not enabled or not sys.stdout.isatty() or not sys.stdin.isatty() or len(lines) <= rows:
        for ln in lines:
            print(ln)
        return
    total = len(lines)
    pos = 0
    step = rows
    while pos < total:
        chunk = lines[pos:pos + step]
        for ln in chunk:
            print(ln)
        pos += len(chunk)
        if pos >= total:
            break
        pct = int(100 * pos / total)
        prompt = colors.c(" -- More -- (%d%%)  [Space] page  [Enter] line  [b] back  [a] all  [q] quit " % pct,
                          "inv_green")
        sys.stdout.write(prompt)
        sys.stdout.flush()
        try:
            key = _getch()
        except (KeyboardInterrupt, EOFError):
            key = "q"
        except Exception:
            key = " "
        sys.stdout.write("\r\x1b[K")
        sys.stdout.flush()
        if key in ("q", "Q", "\x03", "\x1b"):
            break
        if key in ("a", "A"):
            for ln in lines[pos:]:
                print(ln)
            break
        if key in ("\r", "\n", "j"):
            step = 1
        elif key in ("b", "B", "k"):
            back = rows * 2 if key in ("b", "B") else rows + 1
            pos = max(0, pos - back)
            step = rows
            if colors.ENABLED:
                sys.stdout.write("\x1b[2J\x1b[H")
        else:
            step = rows
