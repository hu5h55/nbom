#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""nbom — Host Software Bill of Materials (SBOM) explorer, security auditor & CSV exporter.

Produces a structured, standards-aligned software inventory (RFC 4180 CSV with
Package URLs / PURLs) and an optional vulnerability & supply-chain audit using
only the Python 3 standard library. Styled with the ncrush v1.5.0 terminal UI/UX.

Security & Trust Boundaries:
  - Privileges: Designed for unprivileged execution; never escalates privileges
    or invokes sudo. Docker/Snap/Flatpak/Pro collectors gracefully degrade when
    their sockets or binaries are inaccessible.
  - Subprocess safety: All external commands execute via run_cmd() using
    explicit argv lists (shell=False), forced LC_ALL=C locale, and bounded
    timeouts. Untrusted executables in /usr/local/bin and ~/.local/bin are
    inspected passively (header read) unless listed in safe_version_bins.
  - File system writes: Strictly read-only during inventory and audit. Writes
    occur only when the operator explicitly invokes export (-e or interactive e),
    using atomic same-directory tempfile.mkstemp (mode 0600) + os.replace().
  - Network egress & privacy: Zero network traffic during standard inventory or
    when --offline is supplied. During live security audits (--scan or
    interactive s), only package coordinates (name, version, ecosystem, or PURL)
    are sent over TLS (system CA store) to https://api.osv.dev/v1/*. Hostnames,
    IP addresses, file paths, and credentials never leave the host.
  - Secret handling: Local hygiene checks (~/.npmrc, MCP configs) inspect only
    file permissions and package-pinning structure; tokens and secrets are never
    logged, displayed, or exported.

Exit Codes:
  - 0: Normal completion (interactive TUI, static report, JSON, or export).
  - 1: Export I/O failure or unrecoverable runtime error.
"""

VERSION = "1.4.1"

import argparse
import csv
import importlib.metadata
import json
import math
import os
import platform
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import textwrap
import threading
import time
import tty
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

################################################################################
# ncrush UIUX — Adaptive Palette, Display-Width, Box-Drawing & Breathing ⬡/⬢
################################################################################

# Adaptive 256-color semantic palettes for dark and light terminals.
# Primary text uses native default foreground (\033[39m) for universal legibility.
# SIG_LO..SIG_HI bound the subtle border-toned breathing ⬡/⬢ marker luminance.
THEME_DARK = {
    'RED':       '\033[38;5;203m',
    'GREEN':     '\033[38;5;150m',
    'YELLOW':    '\033[38;5;221m',
    'BLUE':      '\033[38;5;111m',
    'CYAN':      '\033[38;5;117m',
    'MAGENTA':   '\033[38;5;183m',
    'GRAY':      '\033[38;5;245m',
    'DARK_GRAY': '\033[38;5;238m',
    'WHITE':     '\033[39m',
    'BG_SEL':    '\033[48;5;236m',
    'SIG_LO':    28,
    'SIG_HI':    78,
}
THEME_LIGHT = {
    'RED':       '\033[38;5;160m',
    'GREEN':     '\033[38;5;28m',
    'YELLOW':    '\033[38;5;136m',
    'BLUE':      '\033[38;5;25m',
    'CYAN':      '\033[38;5;31m',
    'MAGENTA':   '\033[38;5;127m',
    'GRAY':      '\033[38;5;242m',
    'DARK_GRAY': '\033[38;5;250m',
    'WHITE':     '\033[39m',
    'BG_SEL':    '\033[48;5;254m',
    'SIG_LO':    232,
    'SIG_HI':    168,
}

RED = GREEN = YELLOW = BLUE = CYAN = MAGENTA = GRAY = DARK_GRAY = WHITE = BG_SEL = ''
SIG_LO, SIG_HI = 28, 78
BOLD      = '\033[1m'
DIM       = '\033[2m'
RESET     = '\033[0m'

# Strip ANSI CSI SGR/cursor escape sequences when measuring terminal cell widths.
ANSI_RE = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
# 10-frame 1-cell-wide Braille spinner (Unicode EAW 'N' — zero box alignment risk).
SPINNER_FRAMES = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
# Extract the first semver-like token (e.g. "v22.14.0", "1.2.3-ubuntu1") from CLI banners.
SEMVER_RE = re.compile(r'(?:v|version\s+)?(\d+\.\d+(?:\.\d+)?(?:[-+~._][A-Za-z0-9.+-]+)?)', re.I)
# Passively parse script version declarations (VERSION = "x.y.z") without executing files.
SCRIPT_VER_RE = re.compile(r'''^\s*(?:__version__|VERSION)\s*=\s*['"]([^'"]+)['"]''')

# RFC 4180 CSV schema for `.sbom` inventory exports (compatible with OSV/Syft/Grype intake).
# Columns: package identity, semantic/distro version, ecosystem bucket, security category,
# install scope (direct vs. dep), CPU arch, PURL, upstream source pkg, disk/container
# location, package manager provenance, host identifier, and UTC ISO-8601 timestamp.
CSV_FIELDS = (
    'name',
    'version',
    'ecosystem',
    'category',
    'scope',
    'arch',
    'purl',
    'source',
    'location',
    'installed_via',
    'host',
    'collected_at',
)

# RFC 4180 CSV schema for `--scan -e` / interactive `[e]` security audit exports.
AUDIT_CSV_FIELDS = (
    'severity',
    'category',
    'title',
    'component',
    'installed_version',
    'fixed_version',
    'advisories',
    'summary',
    'remediation',
    'reference',
    'host',
    'scanned_at',
)

# Canonical sort precedence for security audit findings (lower = more severe).
SEV_RANK = {'CRITICAL': 0, 'HIGH': 1, 'MED': 2, 'INFO': 3, 'PASS': 4}

# Deterministic display order for ecosystem folders in L0 Overview and sorted exports.
ECOSYSTEM_ORDER = ('runtime', 'docker', 'npm', 'pypi', 'snap', 'flatpak', 'binary', 'lockfile', 'apt', 'rpm', 'pacman', 'brew', 'cargo')
DEFAULT_COLLAPSED = set(ECOSYSTEM_ORDER)
ECO_COLORS = {}


def supports_truecolor() -> bool:
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Environment variables: TERM_PROGRAM, TERM, COLORTERM.

    Objective:
      Determine whether the active terminal emulator accurately renders 24-bit
      ANSI RGB color escapes (38;2;r;g;b) for the pulsing ncrush signature.
      Decision rules:
        1. Reject Apple_Terminal and unset/'dumb' TERM immediately (False).
        2. Accept COLORTERM in ('truecolor', '24bit') (True).
        3. Accept known truecolor TERM_PROGRAM emulators (iTerm.app, WezTerm,
           vscode, ghostty, Alacritty, kitty, Hyper); otherwise return False.

    Output:
      - Return (bool): True if 24-bit SGR is supported; False if 256-color
        grayscale fallback must be used.
      - Side Effects: None (read-only os.environ lookups).

    Example Output:
      True   # under COLORTERM='truecolor' or TERM_PROGRAM='iTerm.app'
      False  # under TERM_PROGRAM='Apple_Terminal' or TERM='dumb'
    """
    if os.environ.get('TERM_PROGRAM') == 'Apple_Terminal' or os.environ.get('TERM', '') in ('', 'dumb'):
        return False
    ct = os.environ.get('COLORTERM', '').lower()
    if ct in ('truecolor', '24bit'):
        return True
    return os.environ.get('TERM_PROGRAM', '') in (
        'iTerm.app', 'WezTerm', 'vscode', 'ghostty', 'Alacritty', 'kitty', 'Hyper',
    )


def _parse_osc11_lum(resp: str):
    """
    Input:
      - Parameters:
          * resp (str): Raw ASCII reply read from a TTY after an OSC 11 query
            (expected to contain 'rgb:R/G/B' with 1-, 2-, or 4-hex-digit channels).
      - External Sources: None.

    Objective:
      Parse the red, green, and blue background components from an OSC 11 reply,
      normalize each channel to [0.0, 1.0] according to its hex digit width, and
      compute WCAG 2.x relative luminance (0.2126*R + 0.7152*G + 0.0722*B) so
      detect_terminal_theme() can separate light (>= 0.5) from dark (< 0.5).

    Output:
      - Return (float | None): Relative luminance in [0.0, 1.0], or None if no
        'rgb:<hex>/<hex>/<hex>' substring matches.
      - Side Effects: None (pure function).

    Example Output:
      0.9999999999999999  # for '\\x1b]11;rgb:ffff/ffff/ffff\\x07' (white background)
      0.0627450980392156  # for '\\x1b]11;rgb:1010/1010/1010\\x1b\\\\' (dark background)
      None                # for '' or malformed reply
    """
    m = re.search(r'rgb:([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)', resp)
    if not m:
        return None
    r, g, b = (int(ch, 16) / max(1, (16 ** len(ch)) - 1) for ch in m.groups())
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def detect_terminal_theme(timeout: float = 0.12) -> str:
    """
    Input:
      - Parameters:
          * timeout (float): Maximum seconds to wait for an OSC 11 TTY reply
            (default 0.12s; capped to 0.04s when TMUX is set).
      - External Sources:
          * Environment variables: NCRUSH_THEME, TERM, STY, TMUX, COLORFGBG.
          * TTY I/O (optional): sys.stdin/sys.stderr or /dev/tty for OSC 11 query.

    Objective:
      Determine whether the active terminal uses a 'light' or 'dark' background
      without polluting stdout or hanging inside multiplexers.
      Resolution order:
        1. NCRUSH_THEME env var ('light' or 'dark') -> immediate return (0 ms).
        2. Live OSC 11 query ('\\033]11;?\\007') sent to stderr or /dev/tty with
           ECHO/ICANON temporarily disabled (skipped under GNU screen/dumb TERM).
           Relative luminance >= 0.5 -> 'light', < 0.5 -> 'dark'.
        3. COLORFGBG background color index (7, 15, or 244..255 -> 'light').
        4. Safe default -> 'dark'.

    Output:
      - Return (str): Exactly 'light' or 'dark'.
      - Side Effects: Temporarily modifies TTY termios flags and writes 7-byte
        OSC 11 query to stderr or /dev/tty; always restores termios in finally.

    Example Output:
      'dark'   # on a dark terminal or when piped/headless
      'light'  # on a white terminal or when NCRUSH_THEME='light'
    """
    # Step 1: Honor explicit user override immediately (0 ms, no TTY probe).
    forced = os.environ.get('NCRUSH_THEME', '').strip().lower()
    if forced in ('dark', 'light'):
        return forced

    # Step 2: Live OSC 11 background-color probe (skipped in dumb/screen sessions).
    term = os.environ.get('TERM', '')
    in_screen = bool(os.environ.get('STY')) or term.startswith('screen')
    in_tmux = bool(os.environ.get('TMUX'))
    eff_timeout = min(timeout, 0.04) if in_tmux else timeout

    if term not in ('', 'dumb') and not (in_screen and not in_tmux):
        in_fd = out_fd = None
        close_fd = False
        try:
            if sys.stdin.isatty() and sys.stderr.isatty():
                in_fd, out_fd = sys.stdin.fileno(), sys.stderr.fileno()
            else:
                in_fd = out_fd = os.open('/dev/tty', os.O_RDWR | os.O_NOCTTY)
                close_fd = True
        except OSError:
            in_fd = None

        if in_fd is not None:
            old = None
            try:
                # Temporarily disable ECHO/ICANON to read the raw OSC 11 reply without echoing it.
                old = termios.tcgetattr(in_fd)
                new = termios.tcgetattr(in_fd)
                new[3] &= ~(termios.ECHO | termios.ICANON)
                new[6][termios.VMIN] = 0
                new[6][termios.VTIME] = 0
                termios.tcsetattr(in_fd, termios.TCSANOW, new)
                os.write(out_fd, b'\033]11;?\007')
                buf = bytearray()
                deadline = time.monotonic() + eff_timeout
                while time.monotonic() < deadline:
                    rem = deadline - time.monotonic()
                    if not select.select([in_fd], [], [], min(0.02, max(0.001, rem)))[0]:
                        if buf and (b'\007' in buf or b'\033\\' in buf):
                            break
                        continue
                    chunk = os.read(in_fd, 256)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b'\007' in buf or b'\033\\' in buf:
                        break
                lum = _parse_osc11_lum(buf.decode('ascii', errors='ignore'))
                if lum is not None:
                    return 'light' if lum >= 0.5 else 'dark'
            except Exception:
                # Intentional fail-open: non-POSIX PTYs or disconnected controlling TTYs
                # fall through safely to COLORFGBG / default dark palette.
                pass
            finally:
                if old is not None:
                    try:
                        termios.tcsetattr(in_fd, termios.TCSANOW, old)
                    except Exception:
                        # Best-effort restore on TTY teardown; ignore if fd closed.
                        pass
                if close_fd:
                    try:
                        os.close(in_fd)
                    except OSError:
                        pass

    # Step 3: Fallback to COLORFGBG background index heuristic, else 'dark'.
    fgbg = os.environ.get('COLORFGBG', '')
    if ';' in fgbg:
        try:
            bg = int(fgbg.rsplit(';', 1)[-1])
            if bg in (7, 15) or (244 <= bg <= 255):
                return 'light'
        except ValueError:
            pass
    return 'dark'


def apply_ncrush_theme(mode: str = None) -> str:
    """
    Input:
      - Parameters:
          * mode (str | None): Explicit 'dark' or 'light' override; if None or
            any other value, delegates to detect_terminal_theme().
      - External Sources:
          * Module constants THEME_DARK and THEME_LIGHT (plus detect_terminal_theme()
            external sources when mode is None).

    Objective:
      Bind all module-level ANSI color globals (RED, GREEN, YELLOW, BLUE, CYAN,
      MAGENTA, GRAY, DARK_GRAY, WHITE, BG_SEL), breathing marker bounds (SIG_LO,
      SIG_HI), and the ECO_COLORS mapping to the chosen high-contrast palette.

    Output:
      - Return (str): Resolved theme identifier ('dark' or 'light').
      - Side Effects: Mutates module-level color globals and ECO_COLORS in place.

    Example Output:
      'dark'   # sets RED='\\033[38;5;203m', DARK_GRAY='\\033[38;5;238m', SIG_LO=28, SIG_HI=78
      'light'  # sets RED='\\033[38;5;160m', DARK_GRAY='\\033[38;5;250m', SIG_LO=232, SIG_HI=168
    """
    global RED, GREEN, YELLOW, BLUE, CYAN, MAGENTA, GRAY, DARK_GRAY, WHITE, BG_SEL, SIG_LO, SIG_HI
    chosen = mode if mode in ('dark', 'light') else detect_terminal_theme()
    pal = THEME_LIGHT if chosen == 'light' else THEME_DARK
    RED, GREEN, YELLOW = pal['RED'], pal['GREEN'], pal['YELLOW']
    BLUE, CYAN, MAGENTA = pal['BLUE'], pal['CYAN'], pal['MAGENTA']
    GRAY, DARK_GRAY, WHITE, BG_SEL = pal['GRAY'], pal['DARK_GRAY'], pal['WHITE'], pal['BG_SEL']
    SIG_LO, SIG_HI = pal['SIG_LO'], pal['SIG_HI']
    ECO_COLORS.clear()
    ECO_COLORS.update({
        'all':      CYAN,
        'runtime':  CYAN,
        'docker':   BLUE,
        'npm':      YELLOW,
        'pypi':     GREEN,
        'snap':     MAGENTA,
        'flatpak':  MAGENTA,
        'binary':   WHITE,
        'lockfile': YELLOW,
        'apt':      GRAY,
        'rpm':      GRAY,
        'pacman':   GRAY,
        'brew':     YELLOW,
        'cargo':    YELLOW,
    })
    return chosen


# Safe import-time default; main() re-runs apply_ncrush_theme() for live TTY detection.
apply_ncrush_theme('dark')


def char_width(ch: str) -> int:
    """
    Input:
      - Parameters:
          * ch (str): Single Unicode character (length 1).
      - External Sources: Python stdlib unicodedata database.

    Objective:
      Compute the horizontal terminal column width of one Unicode code point so
      box-drawing borders never misalign when text contains combining marks or
      East Asian wide/fullwidth glyphs.

    Output:
      - Return (int): 0 if unicodedata.combining(ch) is non-zero; 2 if East Asian
        width is 'W' or 'F'; 1 otherwise.
      - Side Effects: None (pure function).

    Example Output:
      1  # for 'a', '─', '⬡', '⠋'
      2  # for '日', '全'
      0  # for '\\u0301' (combining acute accent)
    """
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1


def vis_len(s: str) -> int:
    """
    Input:
      - Parameters:
          * s (str): Plain text or ANSI-colored terminal string.
      - External Sources: None.

    Objective:
      Strip all ANSI CSI escape sequences (via ANSI_RE) and sum char_width() over
      every remaining code point to determine the exact rendered column count.

    Output:
      - Return (int): Non-negative count of visible terminal columns.
      - Side Effects: None (pure function).

    Example Output:
      11  # for '\\033[1m\\033[38;5;150m■ DIRECT\\033[0m   '
      0   # for '\\033[0m'
    """
    return sum(char_width(c) for c in ANSI_RE.sub('', s))


def truncate_ansi(text: str, max_w: int) -> str:
    """
    Input:
      - Parameters:
          * text (str): Plain or ANSI-styled string to fit within a column budget.
          * max_w (int): Maximum permitted visible terminal columns.
      - External Sources: Module globals GRAY and RESET.

    Objective:
      Truncate ANSI-styled text to at most max_w visible columns without ever
      slicing inside an escape sequence. Returns text unchanged if vis_len <= max_w,
      returns '' if max_w <= 0, appends dimmed '..' when max_w >= 4, and always
      terminates truncated output with RESET to prevent color bleed.

    Output:
      - Return (str): Truncated string guaranteed to satisfy vis_len(result) <= max_w.
      - Side Effects: None (pure function).

    Example Output:
      '\\033[38;5;117mopenss\\033[38;5;245m..\\033[0m'  # truncate_ansi(f'{CYAN}openssl-3.5.5{RESET}', 8)
      ''                                                # truncate_ansi('abc', 0)
    """
    if max_w <= 0:
        return ''
    if vis_len(text) <= max_w:
        return text
    limit = max(0, max_w - 2) if max_w >= 4 else max_w
    out, vis, pos, done = [], 0, 0, False
    for m in ANSI_RE.finditer(text):
        for ch in text[pos:m.start()]:
            cw = char_width(ch)
            if vis + cw > limit:
                done = True
                break
            out.append(ch)
            vis += cw
        if done:
            break
        out.append(m.group(0))
        pos = m.end()
    if not done:
        for ch in text[pos:]:
            cw = char_width(ch)
            if vis + cw > limit:
                break
            out.append(ch)
            vis += cw
    return ''.join(out) + (f'{GRAY}..{RESET}' if max_w >= 4 else RESET)


def pad_cell(s: str, width: int, align: str = 'left', bg: str = '') -> str:
    """
    Input:
      - Parameters:
          * s (str): Cell text (plain or ANSI-styled).
          * width (int): Exact target terminal column width.
          * align (str): Horizontal alignment ('left', 'right', or 'center').
          * bg (str): Optional ANSI background sequence for row selection highlight.
      - External Sources: Module global RESET.

    Objective:
      Truncate (if wider than width) or space-pad s to exactly width terminal
      columns. When bg is non-empty, re-injects bg after every embedded RESET so
      full-row selection bars never drop background color mid-cell.

    Output:
      - Return (str): Styled string with exact visible width == width.
      - Side Effects: None (pure function).

    Example Output:
      'node    '                                        # pad_cell('node', 8, 'left')
      '    node'                                        # pad_cell('node', 8, 'right')
      '\\033[48;5;236mnode    \\033[0m'                 # pad_cell('node', 8, bg=BG_SEL)
    """
    if vis_len(s) > width:
        s = truncate_ansi(s, width)
    pad = max(0, width - vis_len(s))
    if bg:
        s = s.replace(RESET, RESET + bg)
    if align == 'right':
        return f'{bg}{" " * pad}{s}{RESET if bg else ""}'
    if align == 'center':
        lp = pad // 2
        return f'{bg}{" " * lp}{s}{" " * (pad - lp)}{RESET if bg else ""}'
    return f'{bg}{s}{" " * pad}{RESET if bg else ""}'


def ncrush_braille(t: float = None, animated: bool = True, truecolor: bool = None) -> str:
    """
    Input:
      - Parameters:
          * t (float | None): Optional monotonic timestamp override in seconds.
          * animated (bool): True for border-toned 8 fps Braille heartbeat
            ('⠋'..'⠏') in interactive mode; False for dim static '⠋'.
          * truecolor (bool | None): Force 24-bit RGB or 256-color fallback
            (auto-detected via supports_truecolor() when None).
      - External Sources:
          * Monotonic clock time.monotonic() and module globals DARK_GRAY,
            SPINNER_FRAMES, SIG_LO, SIG_HI, RESET.

    Objective:
      Render the root ncrush bottom-left Braille border heartbeat ('╰─⠋─...')
      constrained within border luminance (SIG_LO..SIG_HI) using 24-bit RGB
      or automatic 256-color grayscale fallback on Terminal.app.

    Output:
      - Return (str): Single visible-cell ANSI-styled Braille glyph.
      - Side Effects: None (pure function).

    Example Output:
      '\\033[38;5;238m⠋\\033[0m'
    """
    if not animated:
        return f'{DARK_GRAY}{SPINNER_FRAMES[0]}{RESET}'
    now = time.monotonic() if t is None else t
    glyph = SPINNER_FRAMES[int(now * 8.0) % len(SPINNER_FRAMES)]
    s = math.sin(-now * 3.0)
    v = max(0, min(255, int(SIG_LO + (SIG_HI - SIG_LO) / (1.0 + math.exp(-5.0 * s)))))
    use_tc = supports_truecolor() if truecolor is None else truecolor
    if use_tc:
        return f'\033[38;2;{v};{v};{v}m{glyph}{RESET}'
    idx = 232 + max(0, min(23, int(round((v - 8) / 10.0))))
    return f'\033[38;5;{idx}m{glyph}{RESET}'


def ncrush_sig(t: float = None, animated: bool = True, truecolor: bool = None) -> str:
    """
    Input:
      - Parameters:
          * t (float | None): Wave phase in radians (defaults to -time.monotonic() * 3.0).
          * animated (bool): True for pulsing glyph; False for static dim '⬡'.
          * truecolor (bool | None): Explicit 24-bit color override; None calls
            supports_truecolor().
      - External Sources:
          * Module globals SIG_LO, SIG_HI, DARK_GRAY, RESET; monotonic clock when t is None.

    Objective:
      Render the 1-cell bottom-right ncrush signature hexagon ('⬡' on negative
      sine half-cycle, '⬢' on positive half-cycle) using a sigmoid-shaped gray
      intensity bounded strictly inside [SIG_LO, SIG_HI] so it blends with the
      box border. Automatically degrades to 256-color grayscale indices (232..255)
      when truecolor is False.

    Output:
      - Return (str): Single visible-cell ANSI-colored hexagon string.
      - Side Effects: None (pure function when t and truecolor are explicit).

    Example Output:
      '\\033[38;5;238m⬡\\033[0m'       # animated=False (static dark theme)
      '\\033[38;2;77;77;77m⬢\\033[0m'  # animated=True, t=1.57, truecolor=True (dark)
      '\\033[38;5;239m⬢\\033[0m'       # animated=True, t=1.57, truecolor=False (256-color)
    """
    if not animated:
        return f'{DARK_GRAY}⬡{RESET}'
    if t is None:
        t = -time.monotonic() * 3.0
    s = math.sin(t)
    v = max(0, min(255, int(SIG_LO + (SIG_HI - SIG_LO) / (1.0 + math.exp(-5.0 * s)))))
    glyph = '⬢' if s > 0 else '⬡'
    use_tc = supports_truecolor() if truecolor is None else truecolor
    if use_tc:
        return f'\033[38;2;{v};{v};{v}m{glyph}{RESET}'
    idx = 232 + max(0, min(23, int(round((v - 8) / 10.0))))
    return f'\033[38;5;{idx}m{glyph}{RESET}'


def render_junction_line(
    left_widths,
    right_widths,
    left_ch,
    right_ch,
    fill_ch='─',
    col=None,
    indent='  ',
    sig: bool = False,
    sig_animated: bool = False,
) -> str:
    """
    Input:
      - Parameters:
          * left_widths (list[int]): Column widths of the row directly above
            (cuts emit '┴'; pass [] for top box border).
          * right_widths (list[int]): Column widths of the row directly below
            (cuts emit '┬'; pass [] for bottom box border). Shared cuts emit '┼'.
          * left_ch (str): Left corner/tee glyph ('╭', '├', or '╰').
          * right_ch (str): Right corner/tee glyph ('╮', '┤', or '╯').
          * fill_ch (str): Horizontal fill glyph (default '─').
          * col (str | None): Border ANSI color (defaults to active DARK_GRAY).
          * indent (str): Left margin spaces prepended to the line.
          * sig (bool): If True, replaces chars[-2] with ncrush_sig() ('...─⬡─╯').
          * sig_animated (bool): Passed to ncrush_sig(animated=sig_animated).
      - External Sources: Module globals DARK_GRAY and RESET.

    Objective:
      Compute the exact inner width sum(ref) + 2*len(ref) + max(0, len(ref)-1)
      and place '┬', '┴', or '┼' at every column boundary so horizontal rules
      connect seamlessly to vertical '│' dividers above and below.

    Output:
      - Return (str): Complete ANSI-styled horizontal box border line.
      - Side Effects: None (pure function).

    Example Output:
      '  ╭────────────────────────────╮'  # render_junction_line([], [26], '╭', '╮')
      '  ├──────────┬────────────────┤'  # render_junction_line([26], [8, 15], '├', '┤')
      '  ╰──────────────────────────⬡─╯'  # render_junction_line([26], [], '╰', '╯', sig=True)
    """
    if col is None:
        col = DARK_GRAY
    top_cuts, pos = set(), 0
    for w in left_widths[:-1]:
        pos += w + 2
        top_cuts.add(pos)
        pos += 1
    bot_cuts, pos = set(), 0
    for w in right_widths[:-1]:
        pos += w + 2
        bot_cuts.add(pos)
        pos += 1

    ref = left_widths if left_widths else right_widths
    total_inner = sum(ref) + 2 * len(ref) + max(0, len(ref) - 1)
    chars = []
    for i in range(total_inner):
        in_t, in_b = i in top_cuts, i in bot_cuts
        chars.append('┼' if (in_t and in_b) else '┴' if in_t else '┬' if in_b else fill_ch)

    if sig and len(chars) >= 6 and chars[1] == fill_ch and chars[-2] == fill_ch:
        body = (
            f'{chars[0]}{RESET}{ncrush_braille(animated=sig_animated)}{col}'
            f'{"".join(chars[2:-2])}{RESET}{ncrush_sig(animated=sig_animated)}{col}{chars[-1]}'
        )
    elif sig and len(chars) >= 3 and chars[-2] == fill_ch:
        body = f'{"".join(chars[:-2])}{RESET}{ncrush_sig(animated=sig_animated)}{col}{chars[-1]}'
    else:
        body = ''.join(chars)
    return f'{indent}{col}{left_ch}{body}{right_ch}{RESET}'


def render_full_span_row(text: str, total_inner_w: int, col=None, indent='  ', bg: str = '') -> str:
    """
    Input:
      - Parameters:
          * text (str): Banner, action, or preview string (plain or ANSI-styled).
          * total_inner_w (int): Exact inner column width between outer '│' borders.
          * col (str | None): Border ANSI color (defaults to active DARK_GRAY).
          * indent (str): Left margin prefix.
          * bg (str): Optional row selection background sequence (e.g. BG_SEL).
      - External Sources: Module globals DARK_GRAY and RESET.

    Objective:
      Pad or truncate text to (total_inner_w - 2) columns (accounting for 1-space
      left/right padding) and wrap it in outer '│' borders with optional full-row
      background highlighting.

    Output:
      - Return (str): Boxed line of exact visible width len(indent) + total_inner_w + 2.
      - Side Effects: None (pure function).

    Example Output:
      '  │ NBOM — fimbulvetr (ubuntu 26.04)     │'  # plain visual layout (with ANSI codes)
    """
    if col is None:
        col = DARK_GRAY
    padded = pad_cell(text, max(0, total_inner_w - 2), 'left', bg=bg)
    return f'{indent}{col}│{RESET}{bg} {padded} {RESET if bg else ""}{col}│{RESET}'


def render_grid_row(cells, widths, aligns=None, col=None, indent='  ', selected: bool = False) -> str:
    """
    Input:
      - Parameters:
          * cells (list[str]): Display strings, one per table column.
          * widths (list[int]): Target visible widths matching cells 1:1.
          * aligns (list[str] | None): Per-column alignments (defaults to all 'left').
          * col (str | None): Border ANSI color (defaults to active DARK_GRAY).
          * indent (str): Left margin prefix.
          * selected (bool): If True, applies BG_SEL across all cells and internal '│'.
      - External Sources: Module globals DARK_GRAY, BG_SEL, RESET.

    Objective:
      Pad each cell via pad_cell() to its assigned width, join columns with
      1-space padding and '│' dividers, and wrap the row in outer '│' borders
      guaranteeing zero horizontal drift across the table.

    Output:
      - Return (str): ANSI-styled multi-column table row string.
      - Side Effects: None (pure function).

    Example Output:
      '  │ node       │ 22.24.0  │ runtime │ ■ DIRECT │ runtime  │'
    """
    if col is None:
        col = DARK_GRAY
    aligns = aligns or ['left'] * len(cells)
    bg = BG_SEL if selected else ''
    sep = f'{RESET}{bg}{col}│{RESET}{bg}' if selected else f'{col}│{RESET}'
    inner = sep.join(f'{bg} {pad_cell(c, w, al, bg=bg)} {RESET if bg else ""}' for c, w, al in zip(cells, widths, aligns))
    return f'{indent}{col}│{RESET}{inner}{col}│{RESET}'


def find_ncrush_marker(visible_lines: list):
    """
    Input:
      - Parameters:
          * visible_lines (list[str]): Lines currently rendered in the terminal viewport.
      - External Sources: None.

    Objective:
      Scan visible_lines from bottom to top, strip ANSI codes, and locate the
      trailing ncrush box border signature ('─⬡─╯', '─⬢─╯', '-⬡-+', or '-⬢-+')
      so read_key_pulsed() repaints only that exact single border cell via CSI
      row;colH without redrawing the frame or colliding with body/footer glyphs.

    Output:
      - Return (tuple[int, int] | None): 1-based (row, col) terminal cursor
        coordinates, or None if the bottom border is scrolled out of view.
      - Side Effects: None (pure function).

    Example Output:
      (24, 104)  # marker on viewport row 24, column 104
      None       # when bottom border is not visible in viewport
    """
    for r_idx in range(len(visible_lines) - 1, -1, -1):
        plain = ANSI_RE.sub('', visible_lines[r_idx]).rstrip()
        for suffix in ('─⬡─╯', '─⬢─╯', '-⬡-+', '-⬢-+'):
            if plain.endswith(suffix):
                pos = len(plain) - 3
                return (r_idx + 1, sum(char_width(c) for c in plain[:pos]) + 1)
    return None


def find_ncrush_braille(visible_lines: list):
    """
    Input:
      - Parameters:
          * visible_lines (list[str]): Lines currently rendered in the terminal viewport.
      - External Sources: None.

    Objective:
      Locate the 1-based (row, col) coordinates of the bottom-left root
      Braille border glyph ('╰─⠋─...' or '+-⠋-...') so read_key_pulsed()
      repaints only that exact border cell without colliding with body/footer
      content.

    Output:
      - Return (tuple[int, int] | None): 1-based (row, col) coordinates, or
        None if the bottom border is scrolled out of view.
      - Side Effects: None (pure function).

    Example Output:
      (24, 5)
      None
    """
    for r_idx in range(len(visible_lines) - 1, -1, -1):
        plain = ANSI_RE.sub('', visible_lines[r_idx])
        stripped = plain.lstrip(' ')
        lead = len(plain) - len(stripped)
        if len(stripped) >= 4 and stripped[2] in SPINNER_FRAMES:
            if (stripped.startswith('╰─') and stripped[3] == '─') or (stripped.startswith('+-') and stripped[3] == '-'):
                pos = lead + 2
                return (r_idx + 1, sum(char_width(c) for c in plain[:pos]) + 1)
    return None


def recenter_scroll(sel_line: int, total_lines: int, avail_h: int, cycle_step: int = 0) -> int:
    """
    Input:
      - Parameters:
          * sel_line (int): 0-based line index of the highlighted row inside
            the rendered screen buffer.
          * total_lines (int): Total rendered line count.
          * avail_h (int): Visible terminal viewport height in rows.
          * cycle_step (int): Consecutive Ctrl+L tap counter (0=center,
            1=top, 2=bottom, modulo 3).
      - External Sources: None.

    Objective:
      Compute the Emacs-style Ctrl+L recenter-top-bottom scroll offset for
      sel_line, cycling center -> top -> bottom on repeated Ctrl+L presses
      and clamping strictly within [0, max(0, total_lines - avail_h)].

    Output:
      - Return (int): Clamped 0-based scroll_offset row index.
      - Side Effects: None (pure function).

    Example Output:
      12
    """
    max_top = max(0, total_lines - avail_h)
    mode = cycle_step % 3
    if mode == 0:
        target = sel_line - (avail_h // 2)
    elif mode == 1:
        target = sel_line - 2
    else:
        target = sel_line - avail_h + 4
    return max(0, min(max_top, target))


def render_keymap_help_view(layout: dict, indent: str = '  '):
    """
    Input:
      - Parameters:
          * layout (dict): Table geometry from compute_layout().
          * indent (str): Leading indentation spaces (default '  ').
      - External Sources:
          * Module theme globals CYAN, YELLOW, WHITE, GRAY, DARK_GRAY, BOLD,
            RESET.

    Objective:
      Render the ncrush v1.4.0 boxed Keybindings Reference overlay ('?')
      summarizing Unix/Emacs/less/Vim navigation controls and nbom L0/L1/L2
      SBOM & security audit hotkeys.

    Output:
      - Return (tuple[list[str], int]): (boxed_lines, sel_line_idx).
      - Side Effects: None (pure rendering function).

    Example Output:
      (['  ╭──────...──────╮', '  │ KEYBOARD SHORTCUTS ... │', ..., '  ╰──...⬡─╯'], 0)
    """
    inner_w = layout['inner_w']
    rows = [
        ('↑ / ↓ · k / j · Ctrl+P / Ctrl+N', 'Move selection cursor one row'),
        ('v / Ctrl+V / Ctrl+F / PgDn',      'Page down (full visible viewport)'),
        ('V / Alt+V / Ctrl+B / PgUp',       'Page up (full visible viewport)'),
        ('d / Ctrl+D · u / Ctrl+U',         'Half-page down / half-page up'),
        ('g / Home / < · G / End / >',      'Jump to top / jump to bottom'),
        ('Ctrl+L',                          'Recenter (center → top → bottom) + clean redraw'),
        ('Enter · Space / ← / →',           'Drill down (L0→L1→L2) · Fold/expand ecosystem'),
        ('b / Esc / Backspace / ←',         'Step back one level / clear active filter'),
        ('/ · a · m · s · e · r',           'Filter · All · Direct · Security · Export · Rescan'),
        ('? · q / Ctrl+C',                  'Toggle this help overlay · Quit cleanly'),
    ]
    lines = [
        render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent),
        render_full_span_row(f'{CYAN}{BOLD}KEYBOARD SHORTCUTS{RESET}  {GRAY}— ncrush v1.4.0 Unix / Emacs / less / Vim Keymap{RESET}', inner_w, DARK_GRAY, indent),
        render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent),
    ]
    for keys_s, desc_s in rows:
        lines.append(render_full_span_row(f'  {YELLOW}{keys_s:<33}{RESET}  {WHITE}{desc_s}{RESET}', inner_w, DARK_GRAY, indent))
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(f'{GRAY}Press ?, Esc, Enter, Space, or q to close help.{RESET}', inner_w, DARK_GRAY, indent))
    lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    return lines, 0


def _parse_key_from_fd(fd: int):
    """
    Input:
      - Parameters:
          * fd (int): Readable TTY file descriptor already placed in cbreak mode.
      - External Sources:
          * Raw keystroke byte stream read via os.read(fd, 1) and select.select().

    Objective:
      Decode one keypress, Unix/Emacs control key, Meta/Alt combo, or CSI/SS3
      escape sequence (arrows, Home/End, PgUp/PgDn, Alt+V, bare ESC, Enter,
      Space, Backspace, Ctrl+B/C/D/F/L/N/P/U/V, or single UTF-8 character).

    Output:
      - Return (str): Normalized key token ('UP', 'DOWN', 'LEFT', 'RIGHT',
        'HOME', 'END', 'PGUP', 'PGDN', 'ALT_V', 'ESC', 'ENTER', 'SPACE',
        'BACKSPACE', 'CTRL_B', 'CTRL_C', 'CTRL_D', 'CTRL_F', 'CTRL_L',
        'CTRL_N', 'CTRL_P', 'CTRL_U', 'CTRL_V') or single UTF-8 character.
      - Side Effects: Consumes 1 to 4 bytes from fd.

    Example Output:
      'CTRL_L'  # for byte b'\\x0c'
      'UP'      # for bytes b'\\x1b[A'
      's'       # for literal byte b's'
    """
    ch = os.read(fd, 1).decode('utf-8', errors='ignore')
    if ch == '\x1b':
        if select.select([fd], [], [], 0.04)[0]:
            ch2 = os.read(fd, 1).decode('utf-8', errors='ignore')
            if ch2 in ('v', 'V'):
                return 'ALT_V'
            if ch2 in ('[', 'O') and select.select([fd], [], [], 0.04)[0]:
                ch3 = os.read(fd, 1).decode('utf-8', errors='ignore')
                if ch3 == 'A': return 'UP'
                if ch3 == 'B': return 'DOWN'
                if ch3 == 'C': return 'RIGHT'
                if ch3 == 'D': return 'LEFT'
                if ch3 == 'H': return 'HOME'
                if ch3 == 'F': return 'END'
                if ch3 in ('1', '4', '5', '6', '7', '8'):
                    if select.select([fd], [], [], 0.02)[0]:
                        os.read(fd, 1)
                    if ch3 in ('1', '7'): return 'HOME'
                    if ch3 in ('4', '8'): return 'END'
                    return 'PGUP' if ch3 == '5' else 'PGDN'
        return 'ESC'
    if ch in ('\r', '\n'): return 'ENTER'
    if ch == ' ': return 'SPACE'
    if ch in ('\x7f', '\x08'): return 'BACKSPACE'
    if ch == '\x02': return 'CTRL_B'
    if ch == '\x03': return 'CTRL_C'
    if ch == '\x04': return 'CTRL_D'
    if ch == '\x06': return 'CTRL_F'
    if ch == '\x0c': return 'CTRL_L'
    if ch == '\x0e': return 'CTRL_N'
    if ch == '\x10': return 'CTRL_P'
    if ch == '\x15': return 'CTRL_U'
    if ch == '\x16': return 'CTRL_V'
    return ch


def read_key_pulsed(timeout: float = 0.5, marker_pos=None, term_size=None, braille_pos=None):
    """
    Input:
      - Parameters:
          * timeout (float): Maximum wait time in seconds before returning None.
          * marker_pos (tuple[int, int] | None): 1-based (row, col) of the
            bottom-right ⬡/⬢ cell to animate at ~16 fps (60 ms tick) while idle.
          * term_size (tuple[int, int] | None): Previous (cols, rows) to detect
            terminal window resize events.
          * braille_pos (tuple[int, int] | None): 1-based (row, col) of the
            bottom-left Braille heartbeat cell to animate atomically.
      - External Sources:
          * sys.stdin file descriptor (polled via select.select) and terminal
            dimensions via shutil.get_terminal_size().

    Objective:
      Poll for user input or window resize in 60 ms slices until timeout expires,
      repainting both the bottom-left Braille cell and bottom-right ⬡/⬢ marker
      in one atomic CSI write on each idle tick without full-screen flicker.

    Output:
      - Return (str | None): Normalized key token from _parse_key_from_fd(),
        'RESIZE' if terminal dimensions changed, or None on timeout.
      - Side Effects: Writes 1-cell cursor-position + glyph ANSI sequences to
        sys.stdout every 60 ms when braille_pos or marker_pos is not None.

    Example Output:
      'DOWN'    # user pressed Down arrow
      'RESIZE'  # terminal width/height changed from term_size
      None      # 0.5s elapsed with no input or resize
    """
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + timeout
    tick = 0.06
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        rlist, _, _ = select.select([fd], [], [], min(tick, rem))
        if rlist:
            return _parse_key_from_fd(fd)
        if term_size is not None and shutil.get_terminal_size(term_size) != term_size:
            return 'RESIZE'
        pulse_buf = []
        if braille_pos is not None:
            br, bc = braille_pos
            pulse_buf.append(f'\033[{br};{bc}H{ncrush_braille(animated=True)}')
        if marker_pos is not None:
            r, c = marker_pos
            pulse_buf.append(f'\033[{r};{c}H{ncrush_sig(animated=True)}')
        if pulse_buf:
            sys.stdout.write(''.join(pulse_buf))
            sys.stdout.flush()


def run_with_spinner(
    label: str,
    fn,
    *args,
    color=None,
    clear_screen: bool = False,
    enabled: bool = True,
    progress: bool = False,
    **kwargs,
):
    """
    Input:
      - Parameters:
          * label (str): Caption printed beside the Braille spinner.
          * fn (callable): Blocking function to run (e.g. collect_sbom).
          * *args, **kwargs: Arguments forwarded to fn.
          * color (str | None): ANSI accent color (defaults to active CYAN).
          * clear_screen (bool): True inside alt-screen TUI (draws on row 2);
            False on CLI startup (hides cursor, animates current line, restores).
          * enabled (bool): False bypasses spinner and runs fn synchronously.
          * progress (bool): True injects thread-safe on_progress(pct, detail,
            done, total) callback into fn to drive a 10-cell progress bar.
      - External Sources:
          * sys.stdout.isatty() and terminal width via shutil.get_terminal_size().

    Objective:
      Execute long-running work on a daemon thread while animating a 10-frame
      Braille spinner + optional percentage bar + active phase label on TTYs.
      Automatically bypasses threading and ANSI output when stdout is piped or
      enabled is False; guarantees cursor restoration even if fn raises.

    Output:
      - Return (Any): Exact return value produced by fn(*args, **kwargs).
      - Raises: Re-raises any BaseException captured from the worker thread.
      - Side Effects: Writes animated ANSI spinner frames to sys.stdout while
        running on a TTY, then clears the line and restores cursor visibility.

    Example Output:
      # Return value: exact output of fn(*args, **kwargs), e.g. telemetry dict.
      # Live TTY line rendered while running:
      #   '  ⠋ Scanning host inventory  ██████░░░░  62%  · docker, apt'
    """
    # Step 1: Bypass threading and ANSI output completely for pipes, cron, or --json.
    if not enabled or not sys.stdout.isatty():
        return fn(*args, **kwargs)

    if color is None:
        color = CYAN

    # Step 2: Set up thread-safe progress state and spawn daemon worker thread.
    state = {'pct': None, 'detail': ''}
    state_lock = threading.Lock()
    result, err = [None], [None]
    finished = threading.Event()

    def _report(pct=None, detail=None, done=None, total=None):
        """Input: pct/done/total/detail -> Objective: update shared spinner state safely -> Output: None."""
        with state_lock:
            if done is not None and total:
                pct = int(round((done / total) * 100))
            if pct is not None:
                state['pct'] = max(0, min(100, int(pct)))
            if detail is not None:
                state['detail'] = str(detail)

    call_kwargs = dict(kwargs)
    if progress:
        call_kwargs['on_progress'] = _report

    def _worker():
        """Input: closure fn/args -> Objective: run fn and capture result or exception -> Output: sets finished event."""
        try:
            result[0] = fn(*args, **call_kwargs)
        except BaseException as exc:
            # Capture all worker exceptions (including KeyboardInterrupt/SystemExit) so
            # the main thread always restores cursor state before re-raising.
            err[0] = exc
        finally:
            finished.set()

    t = threading.Thread(target=_worker, daemon=True)
    t.start()

    # Step 3: Render live Braille spinner frames until worker signals completion.
    if clear_screen:
        sys.stdout.write('\033[H\033[J')
    else:
        sys.stdout.write('\033[?25l')

    idx = 0
    try:
        while True:
            frame = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
            with state_lock:
                cur_pct = state['pct']
                cur_detail = state['detail']
            cols = shutil.get_terminal_size((80, 24)).columns
            bar_part = ''
            if cur_pct is not None:
                if cols >= 72:
                    filled = int(round((cur_pct / 100.0) * 10))
                    bar_part = f'  {color}{"█" * filled}{DARK_GRAY}{"░" * (10 - filled)}{RESET} {WHITE}{cur_pct:3d}%{RESET}'
                else:
                    bar_part = f'  {WHITE}{cur_pct:3d}%{RESET}'
            detail_part = f'  {GRAY}· {cur_detail}{RESET}' if cur_detail else ''
            if clear_screen:
                raw_line = f'  {color}{BOLD}{frame} {label}{RESET}{bar_part}{detail_part}'
                sys.stdout.write(f'\033[2;1H\033[2K{truncate_ansi(raw_line, max(20, cols - 1))}')
            else:
                raw_line = f'  {color}{BOLD}{frame}{RESET} {label}{bar_part}{detail_part}'
                sys.stdout.write(f'\r\033[2K{truncate_ansi(raw_line, max(20, cols - 1))}')
            sys.stdout.flush()
            if finished.wait(0.08):
                break
            idx += 1
    finally:
        # Step 4: Always erase the spinner line and restore cursor visibility on exit.
        if not clear_screen:
            sys.stdout.write('\033[2K\r\033[?25h')
            sys.stdout.flush()

    if err[0] is not None:
        raise err[0]
    return result[0]


################################################################################
# Helpers: Command Runner, PURL Generation & Security Categorization
################################################################################

def run_cmd(cmd: list, timeout: float = 6.0):
    """
    Input:
      - Parameters:
          * cmd (list[str]): Explicit executable + argument vector (never a shell string).
          * timeout (float): Hard wall-clock deadline in seconds (default 6.0s).
      - External Sources:
          * Current process environment os.environ (cloned with LC_ALL='C') and
            child process stdout/stderr streams.

    Objective:
      Run an external read-only command safely with shell=False (eliminating
      shell metacharacter injection), forced LC_ALL=C (guaranteeing English
      output parsing on localized hosts such as ja_JP.UTF-8), and a hard timeout.
      Never raises on missing binaries, permission errors, or timeouts.

    Output:
      - Return (tuple[int, str, str]): (returncode, stdout, stderr) on completion,
        or (-1, '', '') if OSError or subprocess.SubprocessError occurs.
      - Side Effects: Spawns one bounded read-only child process.

    Example Output:
      (0, 'v22.24.0\\n', '')  # run_cmd(['node', '--version'])
      (-1, '', '')            # binary missing, permission denied, or timed out
    """
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env={**os.environ, 'LC_ALL': 'C'},
        )
        return res.returncode, res.stdout, res.stderr
    except (OSError, subprocess.SubprocessError):
        return -1, '', ''


def get_os_info() -> dict:
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Python stdlib OS/host probes: platform.system(), platform.release(),
            platform.machine(), socket.gethostname().
          * File (Linux, optional): /etc/os-release (UTF-8 KEY=VALUE lines;
            keys parsed: ID, PRETTY_NAME, VERSION_ID).

    Objective:
      Build the authoritative host identity record used to tag every SBOM row,
      qualify apt/rpm PURLs (?distro=<id>-<version>), select the OSV.dev distro
      ecosystem (Ubuntu:<ver> / Debian:<ver>), and generate export filenames.
      Processing rules:
        1. Seed portable defaults from platform/socket (works on macOS, BSD, containers).
        2. If /etc/os-release exists, parse non-comment KEY=VALUE lines, strip
           surrounding quotes, and override id (lowercased), pretty, and version.
        3. On OSError reading /etc/os-release, retain the seeded defaults safely.

    Output:
      - Return (dict[str, str]): Always contains all 6 keys:
          * id (str): Lowercase OS/distro slug (e.g. 'ubuntu', 'debian', 'darwin').
          * pretty (str): Human-readable OS name and release string.
          * version (str): Distro VERSION_ID on Linux, or kernel release fallback.
          * kernel (str): Raw kernel release from platform.release().
          * arch (str): Machine architecture from platform.machine().
          * host (str): Local hostname from socket.gethostname().
      - Side Effects: Read-only open/read of /etc/os-release if present.

    Example Output:
      {
          'id': 'ubuntu',
          'pretty': 'Ubuntu 26.04 LTS',
          'version': '26.04',
          'kernel': '7.0.0-48-generic',
          'arch': 'x86_64',
          'host': 'fimbulvetr',
      }
    """
    info = {
        'id': platform.system().lower(),
        'pretty': f'{platform.system()} {platform.release()}',
        'version': platform.release(),
        'kernel': platform.release(),
        'arch': platform.machine(),
        'host': socket.gethostname(),
    }
    os_rel = Path('/etc/os-release')
    if os_rel.is_file():
        kv = {}
        try:
            for ln in os_rel.read_text(encoding='utf-8', errors='ignore').splitlines():
                if '=' in ln and not ln.startswith('#'):
                    k, v = ln.split('=', 1)
                    kv[k.strip()] = v.strip().strip('"').strip("'")
            info['id'] = kv.get('ID', info['id']).lower()
            info['pretty'] = kv.get('PRETTY_NAME', info['pretty'])
            info['version'] = kv.get('VERSION_ID', info['version'])
        except OSError:
            pass
    return info


def make_purl(ecosystem: str, name: str, version: str, arch: str = '', distro: str = 'linux', distro_ver: str = '') -> str:
    """
    Input:
      - Parameters:
          * ecosystem (str): Ecosystem slug ('apt', 'rpm', 'npm', 'pypi', 'docker',
            'cargo', 'snap', 'flatpak', 'brew', 'pacman', 'runtime', 'binary', 'lockfile').
          * name (str): Raw package name (may include @scope/ for npm or repo/image).
          * version (str): Package version ('unknown' or '' omits @version suffix).
          * arch (str): Optional CPU architecture qualifier for apt/rpm PURLs.
          * distro (str): Linux distro ID (default 'linux') for deb/rpm namespace.
          * distro_ver (str): Distro release version (e.g. '26.04') for ?distro=.
      - External Sources: None.

    Objective:
      Format a purl-spec compliant Package URL (PURL) for automated CVE matching
      (OSV.dev, Grype, Trivy, Syft). Applies ecosystem-specific normalization:
      PEP 503 lowercasing/hyphens for PyPI, percent-encoding of @scope for npm,
      slash-preserved path encoding for Docker, and ?arch=&distro= qualifiers on
      deb/rpm packages so distro-backported security patches resolve accurately.

    Output:
      - Return (str): Canonical PURL string starting with 'pkg:'.
      - Side Effects: None (pure function).

    Example Output:
      'pkg:deb/ubuntu/openssl@3.5.5?arch=amd64&distro=ubuntu-26.04'  # apt
      'pkg:npm/%40scope/pkg@1.2.3'                                   # scoped npm
      'pkg:pypi/pyyaml@6.0.2'                                        # pypi
      'pkg:docker/jellyfin/jellyfin@12.4.0'                          # docker
      'pkg:generic/node@22.24.0'                                     # runtime
    """
    clean_name = (name or '').strip()
    clean_ver = (version or '').strip()
    enc_ver = urllib.parse.quote(clean_ver, safe='.-_+') if clean_ver and clean_ver != 'unknown' else ''
    ver_sfx = f'@{enc_ver}' if enc_ver else ''

    if ecosystem == 'apt':
        enc_name = urllib.parse.quote(clean_name.lower(), safe='.-_+')
        qs = []
        if arch:
            qs.append(f'arch={urllib.parse.quote(arch)}')
        if distro and distro_ver:
            qs.append(f'distro={urllib.parse.quote(f"{distro}-{distro_ver}")}')
        q = ('?' + '&'.join(qs)) if qs else ''
        return f'pkg:deb/{urllib.parse.quote(distro)}/{enc_name}{ver_sfx}{q}'
    if ecosystem == 'rpm':
        enc_name = urllib.parse.quote(clean_name, safe='.-_+')
        qs = []
        if arch:
            qs.append(f'arch={urllib.parse.quote(arch)}')
        if distro and distro_ver:
            qs.append(f'distro={urllib.parse.quote(f"{distro}-{distro_ver}")}')
        q = ('?' + '&'.join(qs)) if qs else ''
        return f'pkg:rpm/{urllib.parse.quote(distro)}/{enc_name}{ver_sfx}{q}'
    if ecosystem == 'npm':
        if clean_name.startswith('@') and '/' in clean_name:
            ns, pkg = clean_name.split('/', 1)
            return f'pkg:npm/{urllib.parse.quote(ns, safe="")}/{urllib.parse.quote(pkg, safe=".-_")}{ver_sfx}'
        return f'pkg:npm/{urllib.parse.quote(clean_name, safe=".-_")}{ver_sfx}'
    if ecosystem == 'pypi':
        norm = re.sub(r'[-_.]+', '-', clean_name).lower()
        return f'pkg:pypi/{urllib.parse.quote(norm, safe="-")}{ver_sfx}'
    if ecosystem == 'docker':
        parts = [urllib.parse.quote(p, safe='.-_') for p in clean_name.split('/') if p]
        return f'pkg:docker/{"/".join(parts)}{ver_sfx}'
    if ecosystem == 'cargo':
        return f'pkg:cargo/{urllib.parse.quote(clean_name, safe=".-_")}{ver_sfx}'
    if ecosystem in ('snap', 'flatpak', 'brew', 'pacman'):
        return f'pkg:generic/{ecosystem}/{urllib.parse.quote(clean_name, safe=".-_")}{ver_sfx}'
    return f'pkg:generic/{urllib.parse.quote(clean_name, safe=".-_")}{ver_sfx}'


def classify_category(name: str, section: str = '', ecosystem: str = '') -> str:
    """
    Input:
      - Parameters:
          * name (str): Package, container image, or binary name.
          * section (str): Optional OS package manager section (e.g. 'libs', 'net').
          * ecosystem (str): Optional ecosystem slug (e.g. 'docker', 'apt', 'npm').
      - External Sources: None.

    Objective:
      Assign one deterministic security/functional domain by evaluating priority
      keyword rules (docker -> crypto -> container -> database -> web -> network
      -> runtime -> media -> library -> system -> cli -> section fallbacks -> 'other').
      Security-exposed domains drive HIGH vs. MED severity escalation for pending
      APT security updates inside run_security_audit().

    Output:
      - Return (str): One of 'container', 'crypto', 'database', 'web', 'network',
        'runtime', 'media', 'library', 'system', 'cli', or 'other'.
      - Side Effects: None (pure function).

    Example Output:
      'crypto'     # classify_category('openssl', 'utils', 'apt')
      'network'    # classify_category('tailscale', 'net', 'apt')
      'container'  # classify_category('jellyfin/jellyfin', '', 'docker')
    """
    n = (name or '').lower()
    sec = (section or '').lower()

    if ecosystem == 'docker':
        return 'container'
    if any(k in n for k in ('ssl', 'tls', 'crypto', 'gpg', 'gnupg', 'ssh', 'ca-cert', 'gnutls', 'mbedtls', 'sodium', 'krb5')):
        return 'crypto'
    if any(k in n for k in ('docker', 'containerd', 'runc', 'podman', 'kube', 'cni')):
        return 'container'
    if any(k in n for k in ('postgres', 'psql', 'mysql', 'mariadb', 'sqlite', 'redis', 'mongo', 'valkey', 'influx')):
        return 'database'
    if any(k in n for k in ('nginx', 'caddy', 'apache', 'haproxy', 'traefik', 'http', 'uvicorn', 'gunicorn', 'express', 'next', 'react')):
        return 'web'
    if any(k in n for k in ('tailscale', 'wireguard', 'curl', 'wget', 'nftables', 'iptables', 'dns', 'bind', 'ufw', 'net', 'iproute', 'samba', 'nfs')):
        return 'network'
    if any(k in n for k in ('node', 'npm', 'pnpm', 'yarn', 'bun', 'deno', 'python', 'pip', 'golang', 'rustc', 'cargo', 'openjdk', 'java', 'php', 'ruby', 'perl', 'gcc', 'clang', 'llvm', 'glibc', 'libc6')):
        return 'runtime'
    if any(k in n for k in ('ffmpeg', 'imagemagick', 'vlc', 'media', 'yt-dlp', 'jellyfin', 'immich')):
        return 'media'
    if sec.startswith('lib') or n.startswith('lib'):
        return 'library'
    if any(k in n for k in ('linux-image', 'linux-kernel', 'systemd', 'udev', 'sudo', 'bash', 'coreutils', 'util-linux', 'kernel', 'ubuntu', 'debian')):
        return 'system'
    if ecosystem in ('binary', 'npm', 'pypi', 'snap', 'flatpak'):
        return 'cli'
    if any(k in sec for k in ('net', 'web', 'mail')):
        return 'network'
    if any(k in sec for k in ('admin', 'base', 'kernel', 'shells', 'utils')):
        return 'system'
    if any(k in sec for k in ('devel', 'python', 'javascript', 'perl', 'ruby')):
        return 'runtime'
    return 'other'


def extract_version_text(text: str) -> str:
    """
    Input:
      - Parameters:
          * text (str): Raw single- or multi-line stdout/stderr banner from a
            version probe (e.g. 'curl 8.18.0 ...\\nOpenSSL/3.5.5 ...').
      - External Sources: Module regex constant SEMVER_RE.

    Objective:
      Extract the primary tool version string by matching SEMVER_RE on line 1
      first (preventing false capture of bundled library versions on later lines),
      falling back to a full-text SEMVER_RE match, and finally to the first 40
      characters of line 1 if no numeric version token exists.

    Output:
      - Return (str): Normalized version string, or '' when text is empty.
      - Side Effects: None (pure function).

    Example Output:
      '22.24.0'  # extract_version_text('v22.24.0\\n')
      '8.18.0'   # extract_version_text('curl 8.18.0 (x86_64)\\nOpenSSL/3.5.5')
      ''         # extract_version_text('')
    """
    if not text:
        return ''
    first = text.strip().splitlines()[0].strip()
    m = SEMVER_RE.search(first)
    if m:
        return m.group(1)
    m2 = SEMVER_RE.search(text)
    return m2.group(1) if m2 else first[:40]


def make_pkg(
    name: str,
    version: str,
    ecosystem: str,
    scope: str,
    arch: str,
    source: str,
    location: str,
    installed_via: str,
    host: str,
    collected_at: str,
    distro: str = 'linux',
    category: str = '',
    summary: str = '',
    distro_ver: str = '',
) -> dict:
    """
    Input:
      - Parameters:
          * name (str): Package, runtime, container image, or binary name.
          * version (str): Installed version string (blank defaults to 'unknown').
          * ecosystem (str): Ecosystem bucket ('runtime', 'apt', 'docker', etc.).
          * scope (str): 'direct' (explicit/manual install) or 'dep' (auto dep).
          * arch (str): Target CPU architecture (blank defaults to platform.machine()).
          * source (str): Upstream/source package name (blank defaults to name).
          * location (str): Filesystem path or container:// URI (blank defaults to '-').
          * installed_via (str): Collector provenance tag (e.g. 'dpkg-query').
          * host (str): Hostname where inventory was gathered.
          * collected_at (str): UTC ISO-8601 timestamp string.
          * distro (str): OS distro ID for PURL generation (default 'linux').
          * category (str): Explicit category override; blank calls classify_category().
          * summary (str): Optional short description or container state string.
          * distro_ver (str): OS release version for ?distro= PURL qualifier.
      - External Sources: platform.machine() only when arch is empty.

    Objective:
      Build the single canonical SBOM record dictionary shared by all collectors,
      filters, renderers, audit checks, and RFC 4180 CSV exports (CSV_FIELDS +
      internal 'id' and 'summary' fields).

    Output:
      - Return (dict[str, str]): 14-key package dictionary (id, name, version,
        ecosystem, category, scope, arch, purl, source, location, installed_via,
        host, collected_at, summary).
      - Side Effects: None (pure function).

    Example Output:
      {
          'id': 'apt:openssl:3.5.5-0ubuntu1',
          'name': 'openssl',
          'version': '3.5.5-0ubuntu1',
          'ecosystem': 'apt',
          'category': 'crypto',
          'scope': 'direct',
          'arch': 'amd64',
          'purl': 'pkg:deb/ubuntu/openssl@3.5.5-0ubuntu1?arch=amd64&distro=ubuntu-26.04',
          'source': 'openssl',
          'location': '/var/lib/dpkg/status',
          'installed_via': 'dpkg-query',
          'host': 'fimbulvetr',
          'collected_at': '2026-12-19T01:00:00Z',
          'summary': 'Secure Sockets Layer toolkit',
      }
    """
    ver = (version or 'unknown').strip()
    cat = category or classify_category(name, summary, ecosystem)
    purl = make_purl(ecosystem, name, ver, arch=arch, distro=distro, distro_ver=distro_ver)
    return {
        'id': f'{ecosystem}:{name}:{ver}',
        'name': name,
        'version': ver,
        'ecosystem': ecosystem,
        'category': cat,
        'scope': scope,
        'arch': arch or platform.machine(),
        'purl': purl,
        'source': source or name,
        'location': location or '-',
        'installed_via': installed_via,
        'host': host,
        'collected_at': collected_at,
        'summary': summary or '',
    }


################################################################################
# Host & Ecosystem Collectors (Parallel, Fast, Safe)
################################################################################

# Strictly read-only version probes (name, argv, category) executed with shell=False.
# Each entry is checked via shutil.which() before invocation so missing tools are skipped.
RUNTIME_PROBES = (
    ('node',         ['node', '--version'],         'runtime'),
    ('npm',          ['npm', '--version'],          'runtime'),
    ('pnpm',         ['pnpm', '--version'],         'runtime'),
    ('yarn',         ['yarn', '--version'],         'runtime'),
    ('bun',          ['bun', '--version'],          'runtime'),
    ('deno',         ['deno', '--version'],         'runtime'),
    ('python3',      ['python3', '--version'],      'runtime'),
    ('pip3',         ['pip3', '--version'],         'runtime'),
    ('uv',           ['uv', '--version'],           'runtime'),
    ('go',           ['go', 'version'],             'runtime'),
    ('rustc',        ['rustc', '--version'],        'runtime'),
    ('cargo',        ['cargo', '--version'],        'runtime'),
    ('java',         ['java', '-version'],          'runtime'),
    ('php',          ['php', '--version'],          'runtime'),
    ('composer',     ['composer', '--version'],     'runtime'),
    ('ruby',         ['ruby', '--version'],         'runtime'),
    ('perl',         ['perl', '-e', 'print $^V'],   'runtime'),
    ('docker',       ['docker', '--version'],       'container'),
    ('containerd',   ['containerd', '--version'],   'container'),
    ('runc',         ['runc', '--version'],         'container'),
    ('tailscale',    ['tailscale', 'version'],      'network'),
    ('openssl',      ['openssl', 'version'],        'crypto'),
    ('openssh',      ['ssh', '-V'],                 'crypto'),
    ('git',          ['git', '--version'],          'cli'),
    ('curl',         ['curl', '--version'],         'network'),
    ('nginx',        ['nginx', '-v'],               'web'),
    ('caddy',        ['caddy', 'version'],          'web'),
    ('sqlite3',      ['sqlite3', '--version'],      'database'),
    ('psql',         ['psql', '--version'],         'database'),
    ('mysql',        ['mysql', '--version'],        'database'),
    ('redis-server', ['redis-server', '--version'], 'database'),
    ('ffmpeg',       ['ffmpeg', '-version'],        'media'),
    ('bash',         ['bash', '--version'],         'system'),
    ('sudo',         ['sudo', '--version'],         'system'),
    ('systemd',      ['systemctl', '--version'],    'system'),
    ('tar',          ['tar', '--version'],          'system'),
    ('xz',           ['xz', '--version'],           'system'),
    ('yt-dlp',       ['yt-dlp', '--version'],       'media'),
)


def collect_runtimes(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Subprocesses (read-only, PATH-resolved): `ldd --version` plus every
            allowlisted probe in RUNTIME_PROBES whose binary exists on PATH
            (e.g. node, python3, docker, tailscale, openssl, git, curl, nginx).

    Objective:
      Produce the core host runtime inventory: always record the OS release and
      kernel from os_info, probe glibc via ldd if present, then probe all
      available RUNTIME_PROBES concurrently (8 worker threads, 3.0s timeout each)
      and normalize each first-line version via extract_version_text().

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='runtime'
        and scope='direct'. Missing binaries or non-zero empty probes are omitted.
      - Side Effects: Executes read-only --version/-V subprocesses via run_cmd().

    Example Output:
      [
          {'id': 'runtime:ubuntu:26.04', 'name': 'ubuntu', 'version': '26.04', 'ecosystem': 'runtime', 'scope': 'direct', 'purl': 'pkg:generic/ubuntu@26.04', ...},
          {'id': 'runtime:linux-kernel:7.0.0-48-generic', 'name': 'linux-kernel', 'version': '7.0.0-48-generic', ...},
          {'id': 'runtime:node:22.24.0', 'name': 'node', 'version': '22.24.0', 'location': '/usr/local/bin/node', 'purl': 'pkg:generic/node@22.24.0', ...},
      ]
    """
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']

    # Step 1: Record OS release, kernel version, and glibc baseline entries.
    pkgs.append(make_pkg(
        name=os_info['id'],
        version=os_info['version'],
        ecosystem='runtime',
        scope='direct',
        arch=arch,
        source=os_info['pretty'],
        location='/etc/os-release',
        installed_via='os-release',
        host=host,
        collected_at=collected_at,
        distro=distro,
        category='system',
        summary=os_info['pretty'],
    ))
    pkgs.append(make_pkg(
        name='linux-kernel',
        version=os_info['kernel'],
        ecosystem='runtime',
        scope='direct',
        arch=arch,
        source='kernel',
        location='/proc/version',
        installed_via='uname',
        host=host,
        collected_at=collected_at,
        distro=distro,
        category='system',
        summary=f'{platform.system()} {platform.release()} ({arch})',
    ))

    ldd_path = shutil.which('ldd')
    if ldd_path:
        _, out, err = run_cmd([ldd_path, '--version'], timeout=2.0)
        ver = extract_version_text(out or err)
        if ver:
            pkgs.append(make_pkg(
                name='glibc',
                version=ver,
                ecosystem='runtime',
                scope='direct',
                arch=arch,
                source='glibc',
                location=ldd_path,
                installed_via='runtime-probe',
                host=host,
                collected_at=collected_at,
                distro=distro,
                category='runtime',
                summary=(out or err).splitlines()[0].strip() if (out or err) else '',
            ))

    # Step 2: Probe every allowlisted runtime binary found on PATH concurrently.
    def probe_one(entry):
        """Input: (name, argv, cat) -> Objective: run version probe if on PATH -> Output: package dict or None."""
        name, cmd, cat = entry
        exe = shutil.which(cmd[0])
        if not exe:
            return None
        rc, out, err = run_cmd([exe] + cmd[1:], timeout=3.0)
        raw = (out or err or '').strip()
        if not raw and rc != 0:
            return None
        first_ln = raw.splitlines()[0].strip() if raw else ''
        ver = extract_version_text(raw)
        if not ver:
            return None
        return make_pkg(
            name=name,
            version=ver,
            ecosystem='runtime',
            scope='direct',
            arch=arch,
            source=name,
            location=os.path.realpath(exe),
            installed_via='runtime-probe',
            host=host,
            collected_at=collected_at,
            distro=distro,
            category=cat,
            summary=first_ln[:120],
        )

    with ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(probe_one, RUNTIME_PROBES):
            if res is not None:
                pkgs.append(res)
    return pkgs


def collect_apt(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Subprocess (optional): `apt-mark showmanual` (5.0s timeout).
          * Subprocess (required): `dpkg-query -W -f=<tab-delimited>` (10.0s timeout).

    Objective:
      Enumerate every Debian/Ubuntu package whose dpkg Status contains
      'installed', distinguish manually installed packages (scope='direct') from
      auto-installed dependencies (scope='dep') using apt-mark, preserve upstream
      Source package names for OSV distro matching, and emit distro-qualified
      pkg:deb PURLs (?arch=&distro=). Returns [] immediately if dpkg-query is absent.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='apt',
        installed_via='dpkg-query', and location='/var/lib/dpkg/status'.
      - Side Effects: Executes up to 2 read-only local subprocesses via run_cmd().

    Example Output:
      [
          {
              'id': 'apt:openssl:3.5.5-0ubuntu1',
              'name': 'openssl',
              'version': '3.5.5-0ubuntu1',
              'ecosystem': 'apt',
              'scope': 'direct',
              'arch': 'amd64',
              'source': 'openssl',
              'purl': 'pkg:deb/ubuntu/openssl@3.5.5-0ubuntu1?arch=amd64&distro=ubuntu-26.04',
              ...
          }
      ]
    """
    if not shutil.which('dpkg-query'):
        return []
    # Step 1: Collect set of manually installed package names for direct vs. dep tagging.
    manual = set()
    if shutil.which('apt-mark'):
        rc_m, out_m, _ = run_cmd(['apt-mark', 'showmanual'], timeout=5.0)
        if rc_m == 0:
            manual = {ln.strip() for ln in out_m.splitlines() if ln.strip()}

    # Step 2: Query installed packages in deterministic tab-delimited format.
    fmt = '${Package}\t${Version}\t${Architecture}\t${Status}\t${Section}\t${Source}\t${binary:Summary}\n'
    rc, out, _ = run_cmd(['dpkg-query', '-W', f'-f={fmt}'], timeout=10.0)
    if rc != 0:
        return []

    # Step 3: Filter to active 'installed' records and build normalized SBOM rows.
    pkgs = []
    host = os_info['host']
    distro = os_info['id']
    for ln in out.splitlines():
        parts = ln.split('\t')
        if len(parts) < 4:
            continue
        name, ver, arch, status = parts[0], parts[1], parts[2], parts[3]
        if 'installed' not in status:
            continue
        sec = parts[4] if len(parts) > 4 else ''
        src = (parts[5] if len(parts) > 5 else '').split(' ')[0] or name
        summary = parts[6] if len(parts) > 6 else ''
        scope = 'direct' if (name in manual or not manual) else 'dep'
        pkgs.append(make_pkg(
            name=name,
            version=ver,
            ecosystem='apt',
            scope=scope,
            arch=arch,
            source=src,
            location='/var/lib/dpkg/status',
            installed_via='dpkg-query',
            host=host,
            collected_at=collected_at,
            distro=distro,
            category=classify_category(name, sec, 'apt'),
            summary=summary,
            distro_ver=os_info.get('version', ''),
        ))
    return pkgs


def collect_npm_global(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Primary subprocess: `npm list -g --depth=0 --json` (8.0s timeout).
          * Fallback subprocess + files: `npm root -g` (4.0s timeout) and
            <root>/<pkg>/package.json or <root>/@scope/<pkg>/package.json.

    Objective:
      Inventory all top-level globally installed npm packages (including scoped
      @org/pkg namespaces). Parses JSON stdout from `npm list -g` even when npm
      exits non-zero for peer-dependency warnings; falls back to passively
      reading package.json files under `npm root -g` if JSON output is empty.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='npm',
        scope='direct', arch='noarch', installed_via='npm-global'. Returns [] if
        npm is not on PATH.
      - Side Effects: Runs 1-2 read-only npm commands and reads package.json on fallback.

    Example Output:
      [
          {
              'id': 'npm:@anthropic-ai/claude-code:1.0.2',
              'name': '@anthropic-ai/claude-code',
              'version': '1.0.2',
              'ecosystem': 'npm',
              'scope': 'direct',
              'purl': 'pkg:npm/%40anthropic-ai/claude-code@1.0.2',
              ...
          }
      ]
    """
    npm_exe = shutil.which('npm')
    if not npm_exe:
        return []
    pkgs = []
    seen = set()
    host = os_info['host']
    distro = os_info['id']

    # Step 1: Primary path — parse JSON dependency tree from `npm list -g`.
    rc, out, _ = run_cmd([npm_exe, 'list', '-g', '--depth=0', '--json'], timeout=8.0)
    if out.strip().startswith('{'):
        try:
            data = json.loads(out)
            deps = data.get('dependencies') or {}
            root_path = data.get('path') or ''
            for pkg_name, meta in sorted(deps.items()):
                if not isinstance(meta, dict):
                    continue
                ver = meta.get('version') or 'unknown'
                loc = str(Path(root_path) / 'node_modules' / pkg_name) if root_path else 'npm-global'
                seen.add(pkg_name)
                pkgs.append(make_pkg(
                    name=pkg_name,
                    version=ver,
                    ecosystem='npm',
                    scope='direct',
                    arch='noarch',
                    source=pkg_name,
                    location=loc,
                    installed_via='npm-global',
                    host=host,
                    collected_at=collected_at,
                    distro=distro,
                    summary=meta.get('resolved') or 'Global npm package',
                ))
        except json.JSONDecodeError:
            pass

    # Step 2: Fallback path — passively inspect package.json under `npm root -g`.
    if not pkgs:
        rc2, root_out, _ = run_cmd([npm_exe, 'root', '-g'], timeout=4.0)
        root_dir = Path(root_out.strip()) if rc2 == 0 and root_out.strip() else None
        if root_dir and root_dir.is_dir():
            candidates = []
            for p in sorted(root_dir.iterdir()):
                if p.name.startswith('@') and p.is_dir():
                    candidates.extend(sorted(p.iterdir()))
                elif p.is_dir():
                    candidates.append(p)
            for p in candidates:
                pj = p / 'package.json'
                if not pj.is_file():
                    continue
                try:
                    d = json.loads(pj.read_text(encoding='utf-8', errors='ignore'))
                    nm = d.get('name') or p.name
                    if nm in seen:
                        continue
                    seen.add(nm)
                    pkgs.append(make_pkg(
                        name=nm,
                        version=d.get('version') or 'unknown',
                        ecosystem='npm',
                        scope='direct',
                        arch='noarch',
                        source=nm,
                        location=str(p),
                        installed_via='npm-global',
                        host=host,
                        collected_at=collected_at,
                        distro=distro,
                        summary=(d.get('description') or '')[:120],
                    ))
                except (OSError, json.JSONDecodeError):
                    pass
    return pkgs


def collect_pypi(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Python stdlib importlib.metadata.distributions() scanning site-packages
            and dist-info/egg-info directories on sys.path (including optional
            PEP 376 INSTALLER files).

    Objective:
      Enumerate installed Python packages in-process (zero pip subprocess cost),
      deduplicate by (lowercase name, version), and classify scope='direct' when
      installed via pip/uv/pipx/poetry/pdm or under ~/.local/, /usr/local/, or a
      venv, vs. scope='dep' for OS-managed system Python packages. Corrupted
      individual dist-info entries are skipped rather than aborting the scan.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='pypi',
        arch='noarch', and PEP 503 normalized pkg:pypi PURLs.
      - Side Effects: Read-only filesystem metadata reads on sys.path.

    Example Output:
      [
          {
              'id': 'pypi:PyYAML:6.0.2',
              'name': 'PyYAML',
              'version': '6.0.2',
              'ecosystem': 'pypi',
              'scope': 'direct',
              'purl': 'pkg:pypi/pyyaml@6.0.2',
              'installed_via': 'python-pip',
              ...
          }
      ]
    """
    pkgs = []
    seen = set()
    host = os_info['host']
    distro = os_info['id']

    for dist in importlib.metadata.distributions():
        try:
            meta = dist.metadata
            name = meta.get('Name') or getattr(dist, 'name', None)
            ver = dist.version or 'unknown'
            if not name:
                continue
            key = (name.lower(), ver)
            if key in seen:
                continue
            seen.add(key)

            loc = str(dist._path.parent) if hasattr(dist, '_path') else 'python-site'
            installer = ''
            try:
                installer = (dist.read_text('INSTALLER') or '').strip().lower()
            except Exception:
                # Intentional fail-open: PEP 376 INSTALLER file is optional on distro packages.
                pass

            is_user_or_pip = (
                installer in ('pip', 'uv', 'pipx', 'poetry', 'pdm')
                or '/.local/' in loc
                or '/usr/local/' in loc
                or 'venv' in loc
            )
            scope = 'direct' if is_user_or_pip else 'dep'
            via = f'python-{installer}' if installer else ('python-local' if is_user_or_pip else 'python-dist')
            summary = (meta.get('Summary') or '')[:120]
            pkgs.append(make_pkg(
                name=name,
                version=ver,
                ecosystem='pypi',
                scope=scope,
                arch='noarch',
                source=name,
                location=loc,
                installed_via=via,
                host=host,
                collected_at=collected_at,
                distro=distro,
                summary=summary,
            ))
        except Exception:
            # Intentional fail-open: skip individual corrupted/unreadable dist-info metadata
            # so one broken wheel cannot abort enumeration of the remaining Python packages.
            continue
    return pkgs


def collect_docker(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Subprocesses (read-only): `docker ps -a --format {{json .}}`,
            `docker images --no-trunc --format {{json .}}`, and one batched
            `docker image inspect <refs...>` (capped at 80 unique refs).

    Objective:
      Inventory all Docker containers (scope='direct', location='container://<name>')
      and unused local images (scope='dep', location='image://<short-id>'). Uses
      a single batched `docker image inspect` to resolve exact OCI labels
      (org.opencontainers.image.version / org.label-schema.version / version) so
      floating :latest containers report their actual software version. Returns []
      gracefully when docker is missing or the daemon socket is inaccessible.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='docker'
        and category='container'.
      - Side Effects: Runs at most 3 read-only docker CLI queries via run_cmd().

    Example Output:
      [
          {
              'id': 'docker:lscr.io/linuxserver/jellyfin:12.4.0',
              'name': 'lscr.io/linuxserver/jellyfin',
              'version': '12.4.0',
              'ecosystem': 'docker',
              'scope': 'direct',
              'location': 'container://jellyfin',
              'purl': 'pkg:docker/lscr.io/linuxserver/jellyfin@12.4.0',
              'summary': 'container:jellyfin (running)',
              ...
          }
      ]
    """
    if not shutil.which('docker'):
        return []
    # Step 1: Query container list and local image list in JSON-lines format.
    rc_ps, out_ps, _ = run_cmd(['docker', 'ps', '-a', '--format', '{{json .}}'], timeout=6.0)
    rc_im, out_im, _ = run_cmd(['docker', 'images', '--no-trunc', '--format', '{{json .}}'], timeout=6.0)
    if rc_ps != 0 and rc_im != 0:
        return []

    containers = []
    for ln in out_ps.splitlines():
        ln = ln.strip()
        if ln.startswith('{'):
            try:
                containers.append(json.loads(ln))
            except json.JSONDecodeError:
                pass

    images = []
    for ln in out_im.splitlines():
        ln = ln.strip()
        if ln.startswith('{'):
            try:
                images.append(json.loads(ln))
            except json.JSONDecodeError:
                pass

    # Step 2: Batch-inspect up to 80 unique image refs for OCI version labels & arch.
    inspect_refs = OrderedDict()
    for c in containers:
        if c.get('Image'):
            inspect_refs[c['Image']] = True
    for im in images:
        repo, tag = im.get('Repository', ''), im.get('Tag', '')
        if repo and repo != '<none>' and tag and tag != '<none>':
            inspect_refs[f'{repo}:{tag}'] = True

    img_meta = {}
    ref_list = list(inspect_refs.keys())[:80]
    if ref_list:
        rc_i, out_i, _ = run_cmd(['docker', 'image', 'inspect'] + ref_list, timeout=8.0)
        if rc_i == 0 and out_i.strip().startswith('['):
            try:
                for obj in json.loads(out_i):
                    cfg = obj.get('Config') or {}
                    lbls = cfg.get('Labels') or {}
                    ver = (
                        lbls.get('org.opencontainers.image.version')
                        or lbls.get('org.label-schema.version')
                        or lbls.get('version')
                        or ''
                    )
                    desc = (
                        lbls.get('org.opencontainers.image.description')
                        or lbls.get('org.opencontainers.image.title')
                        or ''
                    )
                    entry = {
                        'oci_ver': ver.strip(),
                        'arch': f'{obj.get("Os", "linux")}/{obj.get("Architecture", os_info["arch"])}',
                        'desc': desc[:120],
                        'id': (obj.get('Id') or '')[:19],
                    }
                    for rt in (obj.get('RepoTags') or []):
                        img_meta[rt] = entry
                    if obj.get('Id'):
                        img_meta[obj['Id']] = entry
            except json.JSONDecodeError:
                pass

    # Step 3: Emit container records (scope='direct'), then unused local images (scope='dep').
    pkgs = []
    host = os_info['host']
    distro = os_info['id']
    used_images = set()

    for c in containers:
        img_ref = c.get('Image', '')
        used_images.add(img_ref)
        cname = c.get('Names', '')
        state = c.get('State', '') or c.get('Status', '')
        repo, tag = (img_ref.rsplit(':', 1) if ':' in img_ref and '/' not in img_ref.rsplit(':', 1)[1] else (img_ref, 'latest'))
        meta = img_meta.get(img_ref) or img_meta.get(f'{repo}:{tag}') or {}
        ver = meta.get('oci_ver') or tag
        tag_note = f' · tag:{tag}' if (meta.get('oci_ver') and tag not in ('latest', meta['oci_ver'])) else ''
        summary = f'container:{cname} ({state}){tag_note}' + (f' · {meta["desc"]}' if meta.get('desc') else '')
        pkgs.append(make_pkg(
            name=repo,
            version=ver,
            ecosystem='docker',
            scope='direct',
            arch=meta.get('arch') or os_info['arch'],
            source=img_ref,
            location=f'container://{cname}',
            installed_via='docker-container',
            host=host,
            collected_at=collected_at,
            distro=distro,
            category='container',
            summary=summary[:120],
        ))

    seen_img = set(used_images)
    for im in images:
        repo = im.get('Repository', '')
        tag = im.get('Tag', '')
        if not repo or repo == '<none>':
            continue
        ref = f'{repo}:{tag}' if tag and tag != '<none>' else repo
        if ref in seen_img:
            continue
        seen_img.add(ref)
        meta = img_meta.get(ref) or {}
        ver = meta.get('oci_ver') or (tag if tag and tag != '<none>' else '')
        if not ver:
            continue
        pkgs.append(make_pkg(
            name=repo,
            version=ver,
            ecosystem='docker',
            scope='dep',
            arch=meta.get('arch') or os_info['arch'],
            source=ref,
            location=f'image://{meta.get("id") or im.get("ID", "")[:12]}',
            installed_via='docker-image',
            host=host,
            collected_at=collected_at,
            distro=distro,
            category='container',
            summary=meta.get('desc') or f'Unused local image ({im.get("Size", "")})',
        ))
    return pkgs


def collect_snap_and_flatpak(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Subprocesses (optional): `snap list` (5.0s timeout) and
            `flatpak list --app --columns=application,version,branch,origin` (5.0s).

    Objective:
      Enumerate sandboxed Snap packages (skipping header row 0) and Flatpak
      applications when their CLIs exist on PATH, tagging all entries as
      scope='direct' with channel/revision or remote-origin metadata in summary.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='snap' or
        'flatpak' (empty list if neither manager is installed).
      - Side Effects: Executes up to 2 read-only list commands via run_cmd().

    Example Output:
      [
          {
              'id': 'snap:firefox:135.0',
              'name': 'firefox',
              'version': '135.0',
              'ecosystem': 'snap',
              'scope': 'direct',
              'location': '/snap/firefox/5678',
              'purl': 'pkg:generic/snap/firefox@135.0',
              'summary': 'rev 5678 · channel latest/stable',
              ...
          }
      ]
    """
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']

    if shutil.which('snap'):
        rc, out, _ = run_cmd(['snap', 'list'], timeout=5.0)
        if rc == 0:
            lines = out.splitlines()
            for ln in lines[1:]:
                cols = ln.split()
                if len(cols) >= 4:
                    name, ver, rev, tracking = cols[0], cols[1], cols[2], cols[3]
                    pub = cols[4] if len(cols) > 4 else ''
                    pkgs.append(make_pkg(
                        name=name,
                        version=ver,
                        ecosystem='snap',
                        scope='direct',
                        arch=arch,
                        source=pub or name,
                        location=f'/snap/{name}/{rev}',
                        installed_via='snap',
                        host=host,
                        collected_at=collected_at,
                        distro=distro,
                        summary=f'rev {rev} · channel {tracking}',
                    ))

    if shutil.which('flatpak'):
        rc, out, _ = run_cmd(['flatpak', 'list', '--app', '--columns=application,version,branch,origin'], timeout=5.0)
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.split('\t')
                if parts and parts[0].strip():
                    app = parts[0].strip()
                    ver = parts[1].strip() if len(parts) > 1 and parts[1].strip() else (parts[2].strip() if len(parts) > 2 else 'unknown')
                    origin = parts[3].strip() if len(parts) > 3 else 'flatpak'
                    pkgs.append(make_pkg(
                        name=app,
                        version=ver,
                        ecosystem='flatpak',
                        scope='direct',
                        arch=arch,
                        source=origin,
                        location=f'flatpak://{app}',
                        installed_via='flatpak',
                        host=host,
                        collected_at=collected_at,
                        distro=distro,
                        summary=f'origin {origin}',
                    ))
    return pkgs


def collect_local_binaries(os_info: dict, collected_at: str, known_names: set) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
          * known_names (set[str]): Runtime names already captured by
            collect_runtimes() so they are not duplicated under ecosystem='binary'.
      - External Sources:
          * Directories: /usr/local/bin and ~/.local/bin (executable files only).
          * File headers: First 4,096 bytes of each non-ELF script (passive read).
          * Subprocesses (strict allowlist): `<path> --version` ONLY for names in
            safe_version_bins = {'n', 'agy', 'rustic', 'duviz', 'yt-dlp'}.

    Objective:
      Inventory standalone local executables without executing untrusted binaries:
        1. Skip hidden files, __pycache__, backup suffixes (.old/.bak/~), and
           any name already in known_names.
        2. Read first 4 KiB passively; for non-ELF scripts, parse VERSION or
           __version__ via SCRIPT_VER_RE and record the shebang line.
        3. If still unversioned and name is in safe_version_bins, run --version
           (2.0s timeout).
        4. Otherwise tag version as UTC file mtime ('local-YYYY-MM-DD').

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='binary',
        scope='direct', and resolved realpath in location.
      - Side Effects: Read-only stat/head reads; bounded --version execution
        strictly restricted to safe_version_bins.

    Example Output:
      [
          {
              'id': 'binary:dockver:2.6.1',
              'name': 'dockver',
              'version': '2.6.1',
              'ecosystem': 'binary',
              'scope': 'direct',
              'location': '/mnt/shin6/git/dockver/dockver.py',
              'installed_via': 'bin:/home/hu5h/.local/bin',
              'purl': 'pkg:generic/dockver@2.6.1',
              ...
          }
      ]
    """
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']
    seen = set(known_names)

    # Step 1: Define explicit read-only allowlist and target local bin directories.
    # Never include multiplexer launchers (such as 'bb') that ignore --version and spawn sessions.
    safe_version_bins = {'n', 'agy', 'rustic', 'duviz', 'yt-dlp'}
    scan_dirs = [Path('/usr/local/bin'), Path.home() / '.local' / 'bin']

    # Step 2: Walk each bin directory, extract version passively, and record package.
    for d in scan_dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            name = p.name
            if name.startswith('.') or name == '__pycache__' or name.endswith(('.old', '.bak', '~')):
                continue
            if name in seen:
                continue
            try:
                if not p.is_file() or not os.access(p, os.X_OK):
                    continue
                real = os.path.realpath(p)
            except OSError:
                continue

            ver = ''
            summary = f'Local executable ({real})'
            try:
                head = Path(real).read_bytes()[:4096]
                if not head.startswith(b'\x7fELF'):
                    txt = head.decode('utf-8', errors='ignore')
                    for line in txt.splitlines()[:80]:
                        m = SCRIPT_VER_RE.match(line)
                        if m:
                            ver = m.group(1)
                            break
                    if txt.startswith('#!'):
                        summary = f'Script ({txt.splitlines()[0][2:].strip()}) -> {real}'
            except OSError:
                pass

            if not ver and name in safe_version_bins:
                rc, out, err = run_cmd([str(p), '--version'], timeout=2.0)
                if rc == 0 and (out or err):
                    ver = extract_version_text(out or err)

            if not ver:
                try:
                    mtime = datetime.fromtimestamp(Path(real).stat().st_mtime, tz=timezone.utc).strftime('%Y-%m-%d')
                    ver = f'local-{mtime}'
                except OSError:
                    ver = 'local'

            seen.add(name)
            pkgs.append(make_pkg(
                name=name,
                version=ver,
                ecosystem='binary',
                scope='direct',
                arch=arch,
                source=Path(real).parent.name,
                location=real,
                installed_via=f'bin:{d}',
                host=host,
                collected_at=collected_at,
                distro=distro,
                category=classify_category(name, '', 'binary'),
                summary=summary[:120],
            ))
    return pkgs


def collect_extra_pkg_managers(os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Optional subprocesses: `rpm -qa --qf ...` (skipped if dpkg-query
            exists), `pacman -Q` + `pacman -Qe`, `brew list --versions`.
          * Optional file: ~/.cargo/.crates.toml (passive line parse).

    Objective:
      Provide portable SBOM discovery for RHEL/Fedora (rpm), Arch Linux (pacman
      with explicit vs. dep scope via -Qe), macOS/Linuxbrew (brew), and Cargo-
      installed Rust binaries. Skips rpm whenever dpkg-query is present so Debian
      hosts with the rpm utility installed are never double-counted.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem in
        ('rpm', 'pacman', 'brew', 'cargo'); returns [] if none are present.
      - Side Effects: Read-only package-manager queries and ~/.cargo/.crates.toml read.

    Example Output:
      [
          {
              'id': 'cargo:ripgrep:14.1.1',
              'name': 'ripgrep',
              'version': '14.1.1',
              'ecosystem': 'cargo',
              'scope': 'direct',
              'purl': 'pkg:cargo/ripgrep@14.1.1',
              ...
          }
      ]
    """
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']

    if shutil.which('rpm') and not shutil.which('dpkg-query'):
        rc, out, _ = run_cmd(['rpm', '-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SUMMARY}\n'], timeout=10.0)
        if rc == 0:
            for ln in out.splitlines():
                p = ln.split('\t')
                if len(p) >= 3:
                    pkgs.append(make_pkg(p[0], p[1], 'rpm', 'direct', p[2], p[0], 'rpmdb', 'rpm', host, collected_at, distro, summary=p[3] if len(p) > 3 else '', distro_ver=os_info.get('version', '')))

    if shutil.which('pacman'):
        rc, out, _ = run_cmd(['pacman', '-Q'], timeout=6.0)
        rc_e, out_e, _ = run_cmd(['pacman', '-Qe'], timeout=6.0)
        explicit = {ln.split()[0] for ln in out_e.splitlines() if ln.strip()} if rc_e == 0 else set()
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) >= 2:
                    pkgs.append(make_pkg(parts[0], parts[1], 'pacman', 'direct' if parts[0] in explicit else 'dep', arch, parts[0], '/var/lib/pacman', 'pacman', host, collected_at, distro))

    if shutil.which('brew'):
        rc, out, _ = run_cmd(['brew', 'list', '--versions'], timeout=8.0)
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) >= 2:
                    pkgs.append(make_pkg(parts[0], parts[-1], 'brew', 'direct', arch, parts[0], 'homebrew', 'brew', host, collected_at, distro))

    crates = Path.home() / '.cargo' / '.crates.toml'
    if crates.is_file():
        try:
            for ln in crates.read_text(encoding='utf-8', errors='ignore').splitlines():
                m = re.match(r'^"([^"\s]+)\s+([^"\s]+)\s+\(', ln.strip())
                if m:
                    pkgs.append(make_pkg(m.group(1), m.group(2), 'cargo', 'direct', arch, m.group(1), str(crates), 'cargo', host, collected_at, distro))
        except OSError:
            pass
    return pkgs


def collect_project_lockfiles(scan_dir: Path, os_info: dict, collected_at: str) -> list:
    """
    Input:
      - Parameters:
          * scan_dir (Path | None): Project directory supplied via --scan-dir.
          * os_info (dict): Host OS metadata dict from get_os_info().
          * collected_at (str): UTC ISO-8601 scan timestamp.
      - External Sources:
          * Optional files inside scan_dir: package-lock.json (preferred over
            package.json), requirements.txt, and go.mod.

    Objective:
      Passively parse project-level dependency manifests so application libraries
      can be inventoried and audited via OSV.dev without executing any build or
      package-manager scripts. Tags single-depth node_modules entries as 'direct'
      and nested transitive entries as 'dep'; marks unpinned requirements.txt
      entries as version='unpinned'. Returns [] if scan_dir is None or missing.

    Output:
      - Return (list[dict]): Canonical make_pkg() dicts with ecosystem='lockfile'
        and source set to 'npm', 'pypi', or 'go' for downstream OSV mapping.
      - Side Effects: Read-only file reads inside scan_dir.

    Example Output:
      [
          {'id': 'lockfile:express:4.21.2', 'name': 'express', 'version': '4.21.2', 'ecosystem': 'lockfile', 'scope': 'direct', 'source': 'npm', ...},
          {'id': 'lockfile:requests:2.32.3', 'name': 'requests', 'version': '2.32.3', 'ecosystem': 'lockfile', 'scope': 'direct', 'source': 'pypi', ...},
          {'id': 'lockfile:github.com/gin-gonic/gin:v1.10.0', 'name': 'github.com/gin-gonic/gin', 'version': 'v1.10.0', 'ecosystem': 'lockfile', 'scope': 'direct', 'source': 'go', ...},
      ]
    """
    if not scan_dir or not scan_dir.exists():
        return []
    pkgs = []
    host = os_info['host']
    distro = os_info['id']

    plock = scan_dir / 'package-lock.json'
    if plock.is_file():
        try:
            data = json.loads(plock.read_text(encoding='utf-8', errors='ignore'))
            for k, meta in (data.get('packages') or {}).items():
                if not k or not isinstance(meta, dict):
                    continue
                nm = meta.get('name') or k.split('node_modules/')[-1]
                ver = meta.get('version') or 'unknown'
                is_top = k.count('node_modules/') == 1
                pkgs.append(make_pkg(nm, ver, 'lockfile', 'direct' if is_top else 'dep', 'noarch', 'npm', str(plock), 'package-lock.json', host, collected_at, distro))
        except (OSError, json.JSONDecodeError):
            pass
    elif (scan_dir / 'package.json').is_file():
        pjson = scan_dir / 'package.json'
        try:
            data = json.loads(pjson.read_text(encoding='utf-8', errors='ignore'))
            for sec in ('dependencies', 'devDependencies'):
                for nm, ver in (data.get(sec) or {}).items():
                    pkgs.append(make_pkg(nm, str(ver).lstrip('^~'), 'lockfile', 'direct', 'noarch', 'npm', str(pjson), 'package.json', host, collected_at, distro))
        except (OSError, json.JSONDecodeError):
            pass

    req = scan_dir / 'requirements.txt'
    if req.is_file():
        try:
            for ln in req.read_text(encoding='utf-8', errors='ignore').splitlines():
                ln = ln.split('#', 1)[0].strip()
                if not ln or ln.startswith('-'):
                    continue
                m = re.match(r'^([A-Za-z0-9._-]+)\s*(?:==|>=|~=)?\s*([A-Za-z0-9.+_-]+)?', ln)
                if m:
                    pkgs.append(make_pkg(m.group(1), m.group(2) or 'unpinned', 'lockfile', 'direct', 'noarch', 'pypi', str(req), 'requirements.txt', host, collected_at, distro))
        except OSError:
            pass

    gomod = scan_dir / 'go.mod'
    if gomod.is_file():
        try:
            for ln in gomod.read_text(encoding='utf-8', errors='ignore').splitlines():
                m = re.match(r'^\s*([a-zA-Z0-9.-]+/[^\s]+)\s+(v[^\s]+)', ln)
                if m:
                    pkgs.append(make_pkg(m.group(1), m.group(2), 'lockfile', 'direct', 'noarch', 'go', str(gomod), 'go.mod', host, collected_at, distro))
        except OSError:
            pass
    return pkgs


def collect_sbom(ecosystems_filter=None, scan_dir: Path = None, on_progress=None) -> dict:
    """
    Input:
      - Parameters:
          * ecosystems_filter (set[str] | None): Optional allowlist of ecosystem
            names to keep (e.g. {'runtime', 'apt'}); None keeps all ecosystems.
          * scan_dir (Path | None): Optional project root for lockfile parsing.
          * on_progress (callable | None): Optional callback(done, total, detail)
            invoked after each collector completes to update the Braille spinner.
      - External Sources:
          * All read-only host collectors (get_os_info, collect_runtimes,
            collect_apt, collect_npm_global, collect_pypi, collect_docker,
            collect_snap_and_flatpak, collect_extra_pkg_managers,
            collect_project_lockfiles, collect_local_binaries).

    Objective:
      Orchestrate full host SBOM discovery in 4 steps:
        1. Capture host OS metadata and UTC timestamp.
        2. Run independent ecosystem collectors concurrently in a thread pool;
           catch and record any failing collector in collector_errors instead
           of silently returning an incomplete inventory.
        3. Scan local binaries excluding already-discovered runtime names.
        4. Apply ecosystems_filter, deduplicate by (ecosystem, lower(name),
           version, location), and sort by (ECOSYSTEM_ORDER, direct-first, name).

    Output:
      - Return (dict): Telemetry payload with 6 guaranteed keys:
          * os (dict): Host OS metadata from get_os_info().
          * collected_at (str): UTC ISO-8601 timestamp.
          * elapsed_s (float): Wall-clock scan duration in seconds.
          * scan_dir (str): Stringified scan_dir or ''.
          * packages (list[dict]): Deduplicated, sorted canonical package dicts.
          * collector_errors (dict[str, str]): Failed collector -> 'ExcType: msg'
            ({} when all collectors succeeded).
      - Side Effects: Spawns worker threads executing read-only host probes.

    Example Output:
      {
          'os': {'id': 'ubuntu', 'pretty': 'Ubuntu 26.04 LTS', 'version': '26.04', 'kernel': '7.0.0-48-generic', 'arch': 'x86_64', 'host': 'fimbulvetr'},
          'collected_at': '2026-12-19T01:00:00Z',
          'elapsed_s': 1.84,
          'scan_dir': '',
          'packages': [{'id': 'runtime:node:22.24.0', 'name': 'node', 'version': '22.24.0', ...}],
          'collector_errors': {},
      }
    """
    # Step 1: Capture host OS metadata and define parallel ecosystem collector tasks.
    t0 = time.monotonic()
    os_info = get_os_info()
    collected_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    tasks = {
        'runtime': lambda: collect_runtimes(os_info, collected_at),
        'apt':     lambda: collect_apt(os_info, collected_at),
        'npm':     lambda: collect_npm_global(os_info, collected_at),
        'pypi':    lambda: collect_pypi(os_info, collected_at),
        'docker':  lambda: collect_docker(os_info, collected_at),
        'snap':    lambda: collect_snap_and_flatpak(os_info, collected_at),
        'extra':   lambda: collect_extra_pkg_managers(os_info, collected_at),
    }
    if scan_dir:
        tasks['lockfile'] = lambda: collect_project_lockfiles(scan_dir, os_info, collected_at)

    task_labels = {
        'runtime': 'runtimes',
        'apt': 'apt',
        'npm': 'npm',
        'pypi': 'pip',
        'docker': 'docker',
        'snap': 'snap',
        'extra': 'pkg-mgrs',
        'lockfile': 'lockfiles',
    }
    pending = OrderedDict((k, task_labels[k]) for k in tasks)
    total_steps = len(tasks) + 1
    done_steps = 0
    if on_progress:
        on_progress(done=0, total=total_steps, detail=', '.join(list(pending.values())[:5]))

    # Step 2: Execute independent collectors concurrently and record any failures.
    results = {}
    collector_errors = {}
    with ThreadPoolExecutor(max_workers=len(tasks)) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            key = futs[fut]
            try:
                results[key] = fut.result() or []
            except Exception as exc:
                # Record collector failure explicitly (prevents silent incomplete SBOMs)
                # while allowing all other healthy collectors to complete.
                results[key] = []
                collector_errors[key] = f'{type(exc).__name__}: {exc}'
            pending.pop(key, None)
            done_steps += 1
            if on_progress:
                rem = ', '.join(list(pending.values())[:4]) if pending else 'local binaries'
                on_progress(done=done_steps, total=total_steps, detail=rem)

    # Step 3: Scan local binaries (depends on runtime names to avoid duplicates).
    known_runtime_names = {p['name'] for p in results.get('runtime', [])}
    try:
        results['binary'] = collect_local_binaries(os_info, collected_at, known_runtime_names)
    except Exception as exc:
        # Record failure rather than aborting the entire inventory snapshot.
        results['binary'] = []
        collector_errors['binary'] = f'{type(exc).__name__}: {exc}'
    if on_progress:
        on_progress(done=total_steps, total=total_steps, detail='indexing')

    # Step 4: Filter, deduplicate by (ecosystem, name, version, location), and sort.
    all_pkgs = []
    seen = set()
    for bucket in ('runtime', 'docker', 'npm', 'pypi', 'snap', 'binary', 'lockfile', 'apt', 'extra'):
        for p in results.get(bucket, []):
            if ecosystems_filter and p['ecosystem'] not in ecosystems_filter:
                continue
            dedup_key = (p['ecosystem'], p['name'].lower(), p['version'], p['location'])
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            all_pkgs.append(p)

    eco_rank = {e: i for i, e in enumerate(ECOSYSTEM_ORDER)}
    all_pkgs.sort(key=lambda p: (eco_rank.get(p['ecosystem'], 99), 0 if p['scope'] == 'direct' else 1, p['name'].lower()))

    return {
        'os': os_info,
        'collected_at': collected_at,
        'elapsed_s': round(time.monotonic() - t0, 2),
        'scan_dir': str(scan_dir) if scan_dir else '',
        'packages': all_pkgs,
        'collector_errors': collector_errors,
    }


################################################################################
# Filtering, Grouping & CSV (.sbom) Export
################################################################################

def filter_packages(packages: list, direct_only: bool = False, query: str = '', eco: str = None) -> list:
    """
    Input:
      - Parameters:
          * packages (list[dict]): Canonical package dicts to filter.
          * direct_only (bool): If True, exclude packages with scope != 'direct'.
          * query (str): Case-insensitive substring matched against concatenated
            name, version, ecosystem, category, purl, source, and summary.
          * eco (str | None): Optional exact ecosystem name filter (e.g. 'apt').
      - External Sources: None.

    Objective:
      Apply ecosystem, installation-scope, and free-text search predicates in a
      single pass while preserving the caller's deterministic sort order.

    Output:
      - Return (list[dict]): Subset of packages satisfying all active predicates.
      - Side Effects: None (pure function).

    Example Output:
      [{'id': 'apt:openssl:3.5.5-0ubuntu1', 'name': 'openssl', ...}]  # filter_packages(pkgs, direct_only=True, query='ssl', eco='apt')
    """
    q = (query or '').strip().lower()
    out = []
    for p in packages:
        if eco and p['ecosystem'] != eco:
            continue
        if direct_only and p['scope'] != 'direct':
            continue
        if q:
            hay = f'{p["name"]} {p["version"]} {p["ecosystem"]} {p["category"]} {p["purl"]} {p["source"]} {p["summary"]}'.lower()
            if q not in hay:
                continue
        out.append(p)
    return out


def group_by_ecosystem(packages: list) -> list:
    """
    Input:
      - Parameters:
          * packages (list[dict]): Canonical package dicts to group.
      - External Sources: Module constant ECOSYSTEM_ORDER.

    Objective:
      Partition packages into per-ecosystem lists and order the resulting groups
      by ECOSYSTEM_ORDER (unknown ecosystems placed last at rank 99) so the L0
      Overview folders always render in a predictable sequence.

    Output:
      - Return (list[tuple[str, list[dict]]]): List of (ecosystem, pkg_list) pairs.
      - Side Effects: None (pure function).

    Example Output:
      [
          ('runtime', [{'name': 'node', ...}, {'name': 'python3', ...}]),
          ('docker',  [{'name': 'lscr.io/linuxserver/jellyfin', ...}]),
          ('apt',     [{'name': 'openssl', ...}]),
      ]
    """
    groups = OrderedDict()
    for p in packages:
        groups.setdefault(p['ecosystem'], []).append(p)
    eco_rank = {e: i for i, e in enumerate(ECOSYSTEM_ORDER)}
    return sorted(groups.items(), key=lambda kv: eco_rank.get(kv[0], 99))


def default_export_path(os_info: dict, directory: Path = None) -> Path:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict containing 'host'.
          * directory (Path | None): Target output directory (None uses Path.cwd()).
      - External Sources: Local system date (datetime.now()) and Path.cwd().

    Objective:
      Construct a sanitized default SBOM export filepath replacing any characters
      outside [A-Za-z0-9._-] in hostname with '-' so the resulting filename is
      portable across Linux, macOS, and Windows filesystems.

    Output:
      - Return (Path): Destination Path ending in '<host>_<YYYY-MM-DD>.sbom'.
      - Side Effects: None (pure path construction; does not touch disk).

    Example Output:
      Path('/home/hu5h/fimbulvetr_2026-12-19.sbom')
    """
    day = datetime.now().strftime('%Y-%m-%d')
    host = re.sub(r'[^A-Za-z0-9._-]+', '-', os_info.get('host', 'host'))
    base = directory if directory is not None else Path.cwd()
    return base / f'{host}_{day}.sbom'


def export_sbom_csv(packages: list, out_path: Path) -> tuple:
    """
    Input:
      - Parameters:
          * packages (list[dict]): Canonical package dicts to serialize.
          * out_path (Path): Target file path; appends '.sbom' if suffix is not
            already '.sbom' or '.csv'.
      - External Sources:
          * Module constant CSV_FIELDS; local filesystem at out_path.parent.

    Objective:
      Serialize packages to an RFC 4180 CSV file atomically: create parent
      directories if needed, write UTF-8 header + rows to a same-directory temp
      file created via tempfile.mkstemp() (mode 0600, symlink-race safe), and
      commit via os.replace(). On any exception, unlink the temp file and return
      the exact error string without corrupting any pre-existing target file.

    Output:
      - Return (tuple[bool, Path, int | str]):
          * Success: (True, final_target_path, row_count)
          * Failure: (False, final_target_path, error_message)
      - Side Effects: Creates parent directories and atomically writes target CSV.

    Example Output:
      (True, Path('/tmp/fimbulvetr_2026-12-19.sbom'), 842)
      (False, Path('/root/locked.sbom'), "[Errno 13] Permission denied: ...")
    """
    target = Path(out_path)
    if target.suffix.lower() not in ('.sbom', '.csv'):
        target = Path(str(target) + '.sbom')
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix='.sbom_', suffix='.tmp', dir=str(target.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction='ignore')
            writer.writeheader()
            for p in packages:
                writer.writerow(p)
        os.replace(tmp_name, target)
        return True, target, len(packages)
    except Exception as exc:
        # Surface exact I/O failure to caller and remove orphaned temp file cleanly.
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False, target, str(exc)


def default_audit_path(os_info: dict, directory: Path = None) -> Path:
    """
    Input:
      - Parameters:
          * os_info (dict): Host OS metadata dict containing 'host'.
          * directory (Path | None): Target output directory (None uses Path.cwd()).
      - External Sources: Local system date (datetime.now()) and Path.cwd().

    Objective:
      Construct a sanitized default security audit CSV filepath replacing unsafe
      hostname characters with '-' for cross-platform filename safety.

    Output:
      - Return (Path): Destination Path ending in '<host>_audit_<YYYY-MM-DD>.csv'.
      - Side Effects: None (pure path construction; does not touch disk).

    Example Output:
      Path('/home/hu5h/fimbulvetr_audit_2026-12-19.csv')
    """
    day = datetime.now().strftime('%Y-%m-%d')
    host = re.sub(r'[^A-Za-z0-9._-]+', '-', os_info.get('host', 'host'))
    base = directory if directory is not None else Path.cwd()
    return base / f'{host}_audit_{day}.csv'


def export_audit_csv(audit: dict, out_path: Path) -> tuple:
    """
    Input:
      - Parameters:
          * audit (dict): Audit report dict returned by run_security_audit().
          * out_path (Path): Target file path; appends '.csv' if suffix is not
            already '.csv' or '.sbom'.
      - External Sources:
          * Module constant AUDIT_CSV_FIELDS; socket.gethostname() fallback if
            audit omits 'host'; local filesystem at out_path.parent.

    Objective:
      Serialize every audit finding to an RFC 4180 CSV file atomically (mode
      0600 tempfile.mkstemp + os.replace), mapping internal finding keys to
      AUDIT_CSV_FIELDS and semicolon-joining multi-ID advisory lists. Unlinks
      any temporary file cleanly on I/O failure.

    Output:
      - Return (tuple[bool, Path, int | str]):
          * Success: (True, final_target_path, finding_count)
          * Failure: (False, final_target_path, error_message)
      - Side Effects: Creates parent directories and atomically writes target CSV.

    Example Output:
      (True, Path('/tmp/fimbulvetr_audit_2026-12-19.csv'), 5)
      (False, Path('/readonly/audit.csv'), "[Errno 30] Read-only file system")
    """
    target = Path(out_path)
    if target.suffix.lower() not in ('.csv', '.sbom'):
        target = Path(str(target) + '.csv')
    target.parent.mkdir(parents=True, exist_ok=True)
    host = audit.get('host', socket.gethostname())
    scanned_at = audit.get('scanned_at', '')
    findings = audit.get('findings') or []

    fd, tmp_name = tempfile.mkstemp(prefix='.nbom_audit_', suffix='.tmp', dir=str(target.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=AUDIT_CSV_FIELDS, extrasaction='ignore')
            writer.writeheader()
            for it in findings:
                row = {
                    'severity': it.get('severity', 'INFO'),
                    'category': it.get('source', ''),
                    'title': it.get('title', ''),
                    'component': it.get('component', ''),
                    'installed_version': it.get('installed', ''),
                    'fixed_version': it.get('fixed', ''),
                    'advisories': ';'.join(it.get('advisories') or []),
                    'summary': it.get('summary', ''),
                    'remediation': it.get('remediation', ''),
                    'reference': it.get('reference', ''),
                    'host': host,
                    'scanned_at': scanned_at,
                }
                writer.writerow(row)
        os.replace(tmp_name, target)
        return True, target, len(findings)
    except Exception as exc:
        # Surface exact I/O failure to caller and remove orphaned temp file cleanly.
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False, target, str(exc)


################################################################################
# Security Audit Engine (OSV.dev + APT Security + AI / Supply-Chain Hygiene)
################################################################################

def _osv_querybatch(queries: list, timeout: float = 15.0) -> list:
    """
    Input:
      - Parameters:
          * queries (list[dict]): Batch of OSV query objects (caller chunks to
            <= 250 items per request). Empty list short-circuits without HTTP.
          * timeout (float): Socket/HTTPS timeout in seconds (default 15.0s).
      - External Sources:
          * HTTPS API endpoint: POST https://api.osv.dev/v1/querybatch (validated
            against the OS system TLS CA trust store via urllib.request).

    Objective:
      Submit a batch of package coordinates to OSV.dev and return per-query
      vulnerability ID matches. Privacy contract: transmits ONLY package
      name/version/ecosystem or PURL — never hostnames, IP addresses, paths,
      or credentials. Lets network/TLS exceptions propagate to run_security_audit()
      so offline failures are surfaced explicitly in osv_status.

    Output:
      - Return (list[dict]): OSV 'results' list aligned 1:1 with input queries
        (each item is {} if clean or {'vulns': [{'id': ..., 'modified': ...}]}).
      - Side Effects: One outbound HTTPS POST request to api.osv.dev.

    Example Output:
      [
          {},
          {'vulns': [{'id': 'USN-8469-1', 'modified': '2026-12-10T14:22:00Z'}]},
      ]
    """
    if not queries:
        return []
    req = urllib.request.Request(
        'https://api.osv.dev/v1/querybatch',
        data=json.dumps({'queries': queries}).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'User-Agent': f'nbom/{VERSION}'},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8', errors='ignore')).get('results', [])


def _osv_fetch_vuln(vuln_id: str, timeout: float = 6.0) -> dict:
    """
    Input:
      - Parameters:
          * vuln_id (str): OSV advisory ID (e.g. 'GHSA-xxxx-xxxx-xxxx', 'USN-8469-1').
          * timeout (float): Socket/HTTPS timeout in seconds (default 6.0s).
      - External Sources:
          * HTTPS API endpoint: GET https://api.osv.dev/v1/vulns/<quoted_vuln_id>.

    Objective:
      Enrich a matched advisory ID with a human-readable summary (truncated to
      200 chars), CVE alias list, and raw severity string (database_specific.severity
      or first CVSS vector). Fails open to empty metadata (still preserving id) on
      any HTTP/JSON error so a single slow lookup never hides a confirmed hit.

    Output:
      - Return (dict): Always contains keys 'id' (str), 'summary' (str),
        'aliases' (list[str]), and 'severity' (uppercase str).
      - Side Effects: One outbound HTTPS GET request to api.osv.dev.

    Example Output:
      {
          'id': 'USN-8469-1',
          'summary': 'curl vulnerabilities fixed in Ubuntu security update',
          'aliases': ['CVE-2026-111481'],
          'severity': 'HIGH',
      }
    """
    try:
        req = urllib.request.Request(
            f'https://api.osv.dev/v1/vulns/{urllib.parse.quote(vuln_id, safe=".-_")}',
            headers={'User-Agent': f'nbom/{VERSION}'},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode('utf-8', errors='ignore'))
        summary = (d.get('summary') or ((d.get('details') or '').splitlines()[0] if d.get('details') else '')).strip()
        aliases = d.get('aliases') or []
        sev = (d.get('database_specific') or {}).get('severity') or ''
        if not sev and d.get('severity'):
            sev = d['severity'][0].get('score', '')
        return {'id': vuln_id, 'summary': summary[:200], 'aliases': aliases, 'severity': str(sev).upper()}
    except Exception:
        # Intentional fail-open on advisory enrichment: the vulnerability ID itself is
        # already recorded from querybatch, so missing detail text never hides a hit.
        return {'id': vuln_id, 'summary': '', 'aliases': [], 'severity': ''}


def _norm_osv_sev(raw_sev: str, default: str = 'HIGH') -> str:
    """
    Input:
      - Parameters:
          * raw_sev (str): Qualitative OSV severity label ('CRITICAL', 'HIGH',
            'MODERATE', 'LOW') or a CVSS v3/v4 vector string ('CVSS:3.1/...').
          * default (str): Fallback tier returned when raw_sev is blank/unmatched.
      - External Sources: None.

    Objective:
      Map heterogeneous OSV severity formats onto nbom's 5-tier SEV_RANK scale.
      Rules: CRIT -> 'CRITICAL', HIGH -> 'HIGH', MOD/MED -> 'MED', LOW -> 'INFO'.
      For raw CVSS vectors without qualitative labels, escalates network-reachable
      high-confidentiality/integrity vectors (/AV:N/ with /C:H/ or /I:H/) to
      'HIGH' and maps remaining CVSS vectors to 'MED'.

    Output:
      - Return (str): One of 'CRITICAL', 'HIGH', 'MED', 'INFO', or default.
      - Side Effects: None (pure function).

    Example Output:
      'CRITICAL'  # _norm_osv_sev('CRITICAL')
      'HIGH'      # _norm_osv_sev('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')
      'MED'       # _norm_osv_sev('MODERATE')
      'HIGH'      # _norm_osv_sev('', default='HIGH')
    """
    s = (raw_sev or '').upper()
    if 'CRIT' in s:
        return 'CRITICAL'
    if 'HIGH' in s:
        return 'HIGH'
    if 'MOD' in s or 'MED' in s:
        return 'MED'
    if 'LOW' in s:
        return 'INFO'
    # Heuristic fallback when advisory publishes a CVSS vector without qualitative label.
    if s.startswith('CVSS:'):
        if '/AV:N/' in s and ('/C:H/' in s or '/I:H/' in s):
            return 'HIGH'
        return 'MED'
    return default


def parse_apt_upgradable(raw_out: str) -> dict:
    """
    Input:
      - Parameters:
          * raw_out (str): Raw stdout from `apt list --upgradable` run under LC_ALL=C.
      - External Sources: None.

    Objective:
      Extract every upgradable APT package line matching
      '<pkg>/<suites> <candidate> <arch> [upgradable from: <installed>]'
      (skipping the 'Listing...' header and non-matching lines) and set
      security=True whenever 'security' appears in the comma-separated suites.

    Output:
      - Return (dict[str, dict]): Map of binary package name -> 6-key dict
        {'pkg', 'suites', 'candidate', 'arch', 'installed', 'security'}.
      - Side Effects: None (pure function).

    Example Output:
      {
          'curl': {
              'pkg': 'curl',
              'suites': 'resolute-updates,resolute-security',
              'candidate': '8.18.0-1ubuntu2.9',
              'arch': 'amd64',
              'installed': '8.18.0-1ubuntu2.8',
              'security': True,
          }
      }
    """
    out = {}
    pat = re.compile(r'^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from:\s+([^\]]+)\]')
    for ln in (raw_out or '').splitlines():
        m = pat.match(ln.strip())
        if not m:
            continue
        pkg, suites, cand, arch, inst = m.groups()
        out[pkg] = {
            'pkg': pkg,
            'suites': suites,
            'candidate': cand,
            'arch': arch,
            'installed': inst,
            'security': ('security' in suites.lower()),
        }
    return out


def _check_apt_security_and_pro() -> tuple:
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Subprocess (optional): `apt list --upgradable` (8.0s timeout).
          * Subprocess (optional): `pro status` (5.0s timeout, Ubuntu Pro CLI).

    Objective:
      Read the local APT upgrade cache and Ubuntu Pro ESM attachment state
      without ever mutating system package lists (never invokes `apt update`).
      Maps `pro status` output to False ('not attached'), True ('attached' or
      'enabled'), or None when the `pro` CLI is absent or fails.

    Output:
      - Return (tuple[dict, bool | None]): (upgradable_map, pro_attached) where
        upgradable_map is the dict from parse_apt_upgradable() (or {}).
      - Side Effects: Executes up to 2 read-only local subprocesses via run_cmd().

    Example Output:
      ({'curl': {'pkg': 'curl', 'candidate': '8.18.0-1ubuntu2.9', 'security': True, ...}}, False)
      ({}, None)  # on macOS / non-APT hosts
    """
    upgradable = {}
    if shutil.which('apt'):
        rc, out, _ = run_cmd(['apt', 'list', '--upgradable'], timeout=8.0)
        if rc == 0:
            upgradable = parse_apt_upgradable(out)
    pro_attached = None
    if shutil.which('pro'):
        rc_p, out_p, _ = run_cmd(['pro', 'status'], timeout=5.0)
        if rc_p == 0:
            low = out_p.lower()
            if 'not attached' in low:
                pro_attached = False
            elif 'attached' in low or 'enabled' in low:
                pro_attached = True
    return upgradable, pro_attached


def _check_runtime_staleness() -> list:
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Subprocess (optional): `systemctl --user show --type=service
            --state=running --property=Id,MainPID` (4.0s timeout).
          * Files (Linux, read-only): /proc/<pid>/maps, /proc/<pid>/cgroup,
            /var/run/reboot-required, /var/run/reboot-required.pkgs.

    Objective:
      Detect post-upgrade runtime drift without requiring root privileges:
        1. Identify running systemd --user services (via systemctl --user, with
           a /proc/<pid>/cgroup fallback) whose memory maps still reference
           deleted system executables or shared libraries (.so files),
           excluding harmless pseudo/temp mappings (/memfd:, /tmp, /dev, SYSV).
        2. Separate restartable app services from session-critical dbus.service
           so remediation commands never tell operators to kill their session bus.
        3. Check /var/run/reboot-required (and .pkgs) for pending kernel or
           core-library reboots.

    Output:
      - Return (list[dict]): List of 11-key audit finding dicts (sources
        'runtime-stale' and/or 'reboot-required'); returns [] when clean.
      - Side Effects: Strictly read-only /proc and /var/run reads plus one
        bounded read-only systemctl --user query.

    Example Output:
      [
          {
              'severity': 'HIGH',
              'source': 'runtime-stale',
              'title': 'Stale user services (4 + dbus)',
              'component': 'comic-fleet-server.service, icefleet-server.service, ...',
              'installed': 'libexpat.so.1.11.2 (deleted)',
              'fixed': 'restart services',
              'action_short': 'restart svcs',
              'advisories': ['RUNTIME-DRIFT'],
              'summary': '4 restartable user service(s) and dbus.service hold deleted shared libraries...',
              'remediation': 'systemctl --user restart comic-fleet-server.service icefleet-server.service ...',
              'reference': 'https://wiki.debian.org/needrestart',
          }
      ]
    """
    # Step 1: Map running systemd --user service units to MainPIDs (unprivileged).
    findings = []
    if not Path('/proc').is_dir():
        return findings

    unit_pids = {}
    if shutil.which('systemctl'):
        rc_s, out_s, _ = run_cmd(
            ['systemctl', '--user', 'show', '--type=service', '--state=running', '--property=Id,MainPID'],
            timeout=4.0,
        )
        if rc_s == 0 and out_s.strip():
            cur_id = ''
            for ln in out_s.splitlines():
                s = ln.strip()
                if not s:
                    cur_id = ''
                    continue
                if s.startswith('Id='):
                    cur_id = s[3:].strip()
                elif s.startswith('MainPID=') and cur_id:
                    pid_str = s[8:].strip()
                    if pid_str.isdigit() and int(pid_str) > 0:
                        unit_pids[cur_id] = int(pid_str)

    # Fallback: parse /proc/<pid>/cgroup for user@<uid>.service/*/*.service when systemctl is unavailable.
    if not unit_pids:
        my_uid = os.getuid()
        cg_re = re.compile(rf'user@{my_uid}\.service/.*/([A-Za-z0-9@._-]+\.service)$')
        try:
            for ent in Path('/proc').iterdir():
                if not ent.name.isdigit():
                    continue
                try:
                    cg = (ent / 'cgroup').read_text(encoding='utf-8', errors='ignore')
                except OSError:
                    continue
                m_cg = cg_re.search(cg.strip())
                if m_cg:
                    unit_pids.setdefault(m_cg.group(1), int(ent.name))
        except OSError:
            pass

    # Step 2: Inspect /proc/<pid>/maps for deleted system libraries and executables.
    ignore_prefixes = ('/memfd:', '/tmp/', '/var/tmp/', '/dev/', '/run/', '/[aio]', '/SYSV', 'SYSV')
    sec_libs = (
        'libc.so', 'libssl', 'libcrypto', 'libexpat', 'libkrb5', 'libgssapi',
        'libcurl', 'libpam', 'libgnutls', 'libz.so', 'libssh', 'libsystemd',
        'libsqlite', 'libxml2', 'libdbus', 'python3',
    )
    stale_restartable = []
    stale_session = []
    all_del_libs = set()

    for unit, pid in sorted(unit_pids.items()):
        maps_p = Path(f'/proc/{pid}/maps')
        if not maps_p.is_file():
            continue
        try:
            txt = maps_p.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        del_libs = set()
        for ln in txt.splitlines():
            if '(deleted)' not in ln:
                continue
            parts = ln.split()
            if len(parts) < 6:
                continue
            mpath = parts[5]
            if any(mpath.startswith(pfx) for pfx in ignore_prefixes) or '/.cache/' in mpath:
                continue
            if '.so' in mpath or mpath.startswith(('/usr/', '/lib/', '/bin/', '/sbin/')):
                del_libs.add(os.path.basename(mpath))
        if del_libs:
            all_del_libs.update(del_libs)
            if unit == 'dbus.service' or unit.startswith('dbus-'):
                stale_session.append((unit, pid, sorted(del_libs)))
            else:
                stale_restartable.append((unit, pid, sorted(del_libs)))

    # Step 3: Emit runtime-stale finding when any running user service holds deleted libs.
    if stale_restartable or stale_session:
        is_sec_lib = any(any(sl in lib for sl in sec_libs) for lib in all_del_libs)
        sev = 'HIGH' if (stale_restartable and is_sec_lib) else 'MED'
        app_units = [u for u, _, _ in stale_restartable]
        sess_units = [u for u, _, _ in stale_session]
        libs_disp = ', '.join(sorted(all_del_libs)[:3]) + (f' +{len(all_del_libs) - 3}' if len(all_del_libs) > 3 else '')
        if app_units and sess_units:
            title = f'Stale user services ({len(app_units)} + {len(sess_units)} session)'
            rem = f'systemctl --user restart {" ".join(app_units)}  # (re-login/reboot for {", ".join(sess_units)})'
        elif app_units:
            title = f'Stale user services ({len(app_units)})'
            rem = f'systemctl --user restart {" ".join(app_units)}'
        else:
            title = f'Stale session daemon ({", ".join(sess_units)})'
            rem = 'Log out/in or reboot to reload session D-Bus with updated shared libraries.'
        all_units_disp = ', '.join((app_units + sess_units)[:4]) + (
            f' +{len(app_units) + len(sess_units) - 4}' if len(app_units) + len(sess_units) > 4 else ''
        )
        findings.append({
            'severity': sev,
            'source': 'runtime-stale',
            'title': title,
            'component': all_units_disp,
            'installed': f'{libs_disp} (deleted)',
            'fixed': 'restart services',
            'action_short': 'restart svcs' if app_units else 're-login',
            'advisories': ['RUNTIME-DRIFT', 'NEEDRESTART'],
            'summary': (
                f'Running systemd --user service(s) still map deleted shared libraries in memory '
                f'({libs_disp}): {", ".join(f"{u}[{p}]" for u, p, _ in (stale_restartable + stale_session))}. '
                f'Security fixes on disk are inactive for these processes until restarted.'
            ),
            'remediation': rem,
            'reference': 'https://wiki.debian.org/needrestart',
        })

    # Step 4: Check /var/run/reboot-required for pending kernel or core-library reboots.
    rr_path = Path('/var/run/reboot-required')
    if rr_path.is_file():
        pkgs_list = []
        rr_pkgs = Path('/var/run/reboot-required.pkgs')
        if rr_pkgs.is_file():
            try:
                pkgs_list = [ln.strip() for ln in rr_pkgs.read_text(encoding='utf-8', errors='ignore').splitlines() if ln.strip()]
            except OSError:
                pass
        core_hit = any(any(k in p for k in ('linux-image', 'libc', 'systemd', 'dbus', 'openssl')) for p in pkgs_list)
        findings.append({
            'severity': 'HIGH' if core_hit else 'MED',
            'source': 'reboot-required',
            'title': 'System reboot required',
            'component': ', '.join(pkgs_list[:4]) if pkgs_list else 'kernel/core',
            'installed': 'pending reboot',
            'fixed': 'rebooted',
            'action_short': 'reboot host',
            'advisories': ['REBOOT-REQUIRED'],
            'summary': (
                f'/var/run/reboot-required is set'
                + (f' by: {", ".join(pkgs_list[:8])}.' if pkgs_list else '.')
                + ' Running kernel or core libraries are older than installed packages.'
            ),
            'remediation': 'sudo reboot',
            'reference': '',
        })

    return findings


def _check_zero_trust_posture(telemetry: dict) -> list:
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM dict containing 'packages' and 'os'.
      - External Sources:
          * Files (optional, read-only): /etc/ld.so.preload, /etc/passwd,
            /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*.conf,
            /etc/samba/smb.conf, ~/.git-credentials, ~/.npmrc, ~/.ssh/id_*.
          * Directories (optional, read-only): /tmp, /dev/shm, /var/tmp.
          * Subprocesses (optional): `ss -tlnp` (4.0s timeout), `docker inspect`
            (6.0s timeout, read-only).

    Objective:
      Perform strictly read-only, zero-sudo, zero-egress Zero Trust (NIST SP
      800-207) host verification checks across 5 domains:
        1. Execution integrity: /etc/ld.so.preload and executable files in
           world-writable /tmp, /dev/shm, or /var/tmp.
        2. Identity & credentials: extra UID 0 accounts, SSH password/root/X11
           settings, and loose permissions on ~/.git-credentials, ~/.npmrc, or
           SSH private keys.
        3. Network exposure: local user/app daemons bound to wildcard 0.0.0.0
           or :: instead of loopback, plus Samba guest access directives.
        4. Workload isolation: running Docker containers with Privileged mode,
           host network namespace, or mounted /var/run/docker.sock.

    Output:
      - Return (list[dict]): List of 11-key audit finding dicts (sources
        'zt-runtime', 'zt-identity', 'zt-network', 'zt-workload').
      - Side Effects: Read-only filesystem inspection and bounded local CLI probes.

    Example Output:
      [
          {
              'severity': 'HIGH',
              'source': 'zt-network',
              'title': 'Wildcard local listeners (2)',
              'component': '0.0.0.0:8585 (python3), 0.0.0.0:8586 (python3)',
              ...
          }
      ]
    """
    findings = []

    # Step 1: Check execution integrity (/etc/ld.so.preload and temp-dir executables).
    preload = Path('/etc/ld.so.preload')
    if preload.is_file():
        try:
            content = preload.read_text(encoding='utf-8', errors='ignore').strip()
        except OSError:
            content = '(unreadable)'
        if content:
            findings.append({
                'severity': 'CRITICAL',
                'source': 'zt-runtime',
                'title': '/etc/ld.so.preload present',
                'component': '/etc/ld.so.preload',
                'installed': 'active',
                'fixed': 'absent/verified',
                'action_short': 'audit preload',
                'advisories': ['ZT-EXEC-INTEGRITY'],
                'summary': '/etc/ld.so.preload injects shared libraries into every dynamically linked process and is a common persistence vector.',
                'remediation': 'Inspect /etc/ld.so.preload and remove unauthorized entries.',
                'reference': '',
            })

    temp_execs = []
    for tdir in (Path('/dev/shm'), Path('/tmp'), Path('/var/tmp')):
        if not tdir.is_dir():
            continue
        try:
            for ent in tdir.iterdir():
                try:
                    if ent.is_file() and not ent.is_symlink() and os.access(ent, os.X_OK):
                        temp_execs.append(str(ent))
                except OSError:
                    continue
        except OSError:
            continue
    if temp_execs:
        findings.append({
            'severity': 'MED',
            'source': 'zt-runtime',
            'title': f'Temp-dir executables ({len(temp_execs)})',
            'component': ', '.join(temp_execs[:3]),
            'installed': f'{len(temp_execs)} file(s)',
            'fixed': '0 execs in temp',
            'action_short': 'inspect temp',
            'advisories': ['ZT-EXEC-INTEGRITY'],
            'summary': f'Executable file(s) found directly under /tmp, /dev/shm, or /var/tmp: {", ".join(temp_execs[:5])}.',
            'remediation': 'Inspect and remove unexpected executable files from temp directories.',
            'reference': '',
        })

    # Step 2: Check Identity & Credential hygiene (UID 0 accounts, SSH config, secret perms).
    passwd_p = Path('/etc/passwd')
    if passwd_p.is_file():
        extra_uid0 = []
        try:
            for ln in passwd_p.read_text(encoding='utf-8', errors='ignore').splitlines():
                parts = ln.split(':')
                if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                    extra_uid0.append(parts[0])
        except OSError:
            pass
        if extra_uid0:
            findings.append({
                'severity': 'CRITICAL',
                'source': 'zt-identity',
                'title': f'Extra UID 0 accounts ({len(extra_uid0)})',
                'component': ', '.join(extra_uid0),
                'installed': 'UID 0',
                'fixed': 'root only',
                'action_short': 'remove UID 0',
                'advisories': ['ZT-LEAST-PRIV'],
                'summary': f'Non-root account(s) hold UID 0 superuser privileges in /etc/passwd: {", ".join(extra_uid0)}.',
                'remediation': 'Audit /etc/passwd and revoke unexpected UID 0 assignments.',
                'reference': '',
            })

    ssh_pw_auth = None
    ssh_root_login = None
    ssh_x11 = None
    ssh_cfg_files = [Path('/etc/ssh/sshd_config')]
    ssh_d = Path('/etc/ssh/sshd_config.d')
    if ssh_d.is_dir():
        try:
            ssh_cfg_files = sorted(ssh_d.glob('*.conf')) + ssh_cfg_files
        except OSError:
            pass
    for cfg in ssh_cfg_files:
        if not cfg.is_file():
            continue
        try:
            for ln in cfg.read_text(encoding='utf-8', errors='ignore').splitlines():
                s = ln.strip()
                if not s or s.startswith('#'):
                    continue
                parts = s.split()
                if len(parts) < 2:
                    continue
                k, v = parts[0].lower(), parts[1].lower()
                if k == 'passwordauthentication' and ssh_pw_auth is None:
                    ssh_pw_auth = v
                elif k == 'permitrootlogin' and ssh_root_login is None:
                    ssh_root_login = v
                elif k == 'x11forwarding' and ssh_x11 is None:
                    ssh_x11 = v
        except OSError:
            continue
    if ssh_pw_auth == 'yes':
        findings.append({
            'severity': 'MED',
            'source': 'zt-identity',
            'title': 'SSH PasswordAuthentication enabled',
            'component': '/etc/ssh/sshd_config',
            'installed': 'PasswordAuthentication yes',
            'fixed': 'no (key-only)',
            'action_short': 'disable pw auth',
            'advisories': ['ZT-STRONG-AUTH'],
            'summary': 'OpenSSH allows password authentication. Zero Trust requires key-only or short-lived certificate authentication.',
            'remediation': 'Set PasswordAuthentication no in /etc/ssh/sshd_config.d/99-hardening.conf and reload ssh.',
            'reference': '',
        })
    if ssh_root_login == 'yes':
        findings.append({
            'severity': 'HIGH',
            'source': 'zt-identity',
            'title': 'SSH PermitRootLogin enabled',
            'component': '/etc/ssh/sshd_config',
            'installed': 'PermitRootLogin yes',
            'fixed': 'prohibit-password / no',
            'action_short': 'lock root ssh',
            'advisories': ['ZT-LEAST-PRIV'],
            'summary': 'Direct SSH root login with passwords is enabled in sshd_config.',
            'remediation': 'Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-hardening.conf and reload ssh.',
            'reference': '',
        })

    loose_creds = []
    cred_targets = [Path.home() / '.git-credentials', Path.home() / '.npmrc']
    ssh_dir = Path.home() / '.ssh'
    if ssh_dir.is_dir():
        try:
            for ent in ssh_dir.iterdir():
                if ent.is_file() and ent.name.startswith('id_') and not ent.name.endswith('.pub'):
                    cred_targets.append(ent)
        except OSError:
            pass
    for cp in cred_targets:
        if not cp.is_file():
            continue
        try:
            st = cp.resolve().stat()
            if st.st_mode & 0o077:
                loose_creds.append(f'{cp.name} ({oct(st.st_mode & 0o777)})')
        except OSError:
            continue
    if loose_creds:
        findings.append({
            'severity': 'MED',
            'source': 'zt-identity',
            'title': f'Loose credential file perms ({len(loose_creds)})',
            'component': ', '.join(loose_creds[:3]),
            'installed': 'group/world readable',
            'fixed': 'chmod 600',
            'action_short': 'chmod 600',
            'advisories': ['ZT-CRED-HYGIENE'],
            'summary': f'Credential or key file(s) have group/world permission bits set: {", ".join(loose_creds)}.',
            'remediation': 'chmod 600 ~/.git-credentials ~/.npmrc ~/.ssh/id_*',
            'reference': '',
        })

    # Step 3: Check Network Exposure (wildcard local user listeners & Samba guest config).
    if shutil.which('ss'):
        rc_ss, out_ss, _ = run_cmd(['ss', '-tlnp'], timeout=4.0)
        if rc_ss == 0:
            wild_user = []
            for ln in out_ss.splitlines()[1:]:
                cols = ln.split()
                if len(cols) < 4:
                    continue
                laddr = cols[3]
                proc_col = ' '.join(cols[5:]) if len(cols) >= 6 else ''
                if not proc_col or 'users:((' not in proc_col:
                    continue
                if laddr.startswith(('0.0.0.0:', '*:', '[::]:')):
                    m_pr = re.search(r'"([^"]+)"', proc_col)
                    pname = m_pr.group(1) if m_pr else 'proc'
                    port = laddr.rsplit(':', 1)[-1]
                    entry = f'{laddr} ({pname})'
                    if entry not in wild_user:
                        wild_user.append(entry)
            if wild_user:
                findings.append({
                    'severity': 'MED',
                    'source': 'zt-network',
                    'title': f'Wildcard user listeners ({len(wild_user)})',
                    'component': ', '.join(wild_user[:3]),
                    'installed': f'{len(wild_user)} bound 0.0.0.0/::',
                    'fixed': '127.0.0.1 + auth/TLS',
                    'action_short': 'bind loopback',
                    'advisories': ['ZT-MICROSEG'],
                    'summary': f'User-owned TCP listener(s) bind all interfaces instead of loopback: {", ".join(wild_user[:6])}. Restrict to 127.0.0.1 or enforce authentication.',
                    'remediation': 'Bind internal daemons to 127.0.0.1 or place behind an authenticated reverse proxy.',
                    'reference': '',
                })

    smb_conf = Path('/etc/samba/smb.conf')
    if smb_conf.is_file():
        try:
            smb_txt = smb_conf.read_text(encoding='utf-8', errors='ignore').lower()
            guest_flags = []
            for ln in smb_txt.splitlines():
                s = ln.strip()
                if s.startswith(('#', ';')):
                    continue
                if 'map to guest' in s and 'bad user' in s:
                    guest_flags.append('map to guest=bad user')
                elif 'usershare allow guests' in s and 'yes' in s:
                    guest_flags.append('usershare allow guests=yes')
            if guest_flags:
                findings.append({
                    'severity': 'INFO',
                    'source': 'zt-network',
                    'title': 'Samba guest fallback enabled',
                    'component': '/etc/samba/smb.conf',
                    'installed': ', '.join(guest_flags),
                    'fixed': 'authenticated SMB only',
                    'action_short': 'review smb.conf',
                    'advisories': ['ZT-LEAST-PRIV'],
                    'summary': f'Global Samba config includes guest settings ({", ".join(guest_flags)}). Verify no sensitive shares permit anonymous access.',
                    'remediation': 'Audit /etc/samba/smb.conf share definitions and disable guest fallback if unused.',
                    'reference': '',
                })
        except OSError:
            pass

    # Step 4: Check Docker Workload Isolation (privileged, host network, docker.sock mounts).
    if shutil.which('docker'):
        rc_ps, out_ps, _ = run_cmd(['docker', 'ps', '-q'], timeout=4.0)
        cids = [c.strip() for c in out_ps.splitlines() if c.strip()] if rc_ps == 0 else []
        if cids:
            rc_ins, out_ins, _ = run_cmd(['docker', 'inspect'] + cids[:40], timeout=6.0)
            if rc_ins == 0 and out_ins.strip().startswith('['):
                try:
                    inspected = json.loads(out_ins)
                    priv_ctrs = []
                    sock_ctrs = []
                    hostnet_ctrs = []
                    for c in inspected:
                        cname = (c.get('Name') or '').lstrip('/')
                        hc = c.get('HostConfig') or {}
                        if hc.get('Privileged'):
                            priv_ctrs.append(cname)
                        if hc.get('NetworkMode') == 'host':
                            hostnet_ctrs.append(cname)
                        for mnt in (c.get('Mounts') or []):
                            if '/docker.sock' in str(mnt.get('Source') or ''):
                                sock_ctrs.append(cname)
                                break
                    if priv_ctrs:
                        findings.append({
                            'severity': 'HIGH',
                            'source': 'zt-workload',
                            'title': f'Privileged containers ({len(priv_ctrs)})',
                            'component': ', '.join(priv_ctrs[:4]),
                            'installed': 'Privileged: true',
                            'fixed': 'least-privilege caps',
                            'action_short': 'drop privileged',
                            'advisories': ['ZT-ISOLATION'],
                            'summary': f'Running container(s) have full host root capabilities (Privileged: true): {", ".join(priv_ctrs)}.',
                            'remediation': 'Replace privileged: true with minimal cap_add/devices in compose.yaml.',
                            'reference': '',
                        })
                    if sock_ctrs:
                        findings.append({
                            'severity': 'INFO',
                            'source': 'zt-workload',
                            'title': f'Docker socket mounted ({len(sock_ctrs)})',
                            'component': ', '.join(sock_ctrs[:4]),
                            'installed': '/var/run/docker.sock',
                            'fixed': 'read-only / socket-proxy',
                            'action_short': 'review sock',
                            'advisories': ['ZT-ISOLATION'],
                            'summary': f'Container(s) mount /var/run/docker.sock (equivalent to root on host if compromised): {", ".join(sock_ctrs)}.',
                            'remediation': 'Restrict docker.sock mounts to read-only or a filtered socket proxy where feasible.',
                            'reference': '',
                        })
                    if hostnet_ctrs:
                        findings.append({
                            'severity': 'INFO',
                            'source': 'zt-workload',
                            'title': f'Host-network containers ({len(hostnet_ctrs)})',
                            'component': ', '.join(hostnet_ctrs[:4]),
                            'installed': 'network_mode: host',
                            'fixed': 'isolated bridge',
                            'action_short': 'review net',
                            'advisories': ['ZT-MICROSEG'],
                            'summary': f'Container(s) share the host network namespace directly: {", ".join(hostnet_ctrs)}.',
                            'remediation': 'Verify host networking is strictly required for each listed container.',
                            'reference': '',
                        })
                except Exception:
                    # Fail-open: malformed docker inspect JSON must not abort the remaining audit.
                    pass

    return findings


def build_zero_trust_summary(findings: list, os_info: dict) -> dict:
    """
    Input:
      - Parameters:
          * findings (list[dict]): Assembled audit finding dicts.
          * os_info (dict): Host OS identity dict from get_os_info().
      - External Sources: None.

    Objective:
      Group all audit findings into the 5 NIST SP 800-207 Zero Trust pillars
      (Runtime, Supply Chain, Identity, Network, Workload), assign each pillar
      a status ('PASS', 'WARN', 'FAIL'), compute an overall compliance score
      percentage, and derive an actionable host verdict ('COMPLIANT', 'WARN',
      or 'NON-COMPLIANT').

    Output:
      - Return (dict): Keys mode (bool), framework (str), host (str), verdict
        (str), score_pct (int), pillars (list[dict]), each pillar having keys
        id, name, status, crit, high, med, info, summary.
      - Side Effects: None (pure function).

    Example Output:
      {
          'mode': True,
          'framework': 'NIST SP 800-207 (Host Zero Trust)',
          'host': 'fimbulvetr',
          'verdict': 'NON-COMPLIANT',
          'score_pct': 60,
          'pillars': [{'id': 'runtime', 'name': 'Runtime', 'status': 'FAIL', 'crit': 0, 'high': 1, 'med': 0, 'info': 0, 'summary': 'Stale user services (4)'}, ...],
      }
    """
    pillar_defs = [
        ('runtime',      'Runtime',      {'runtime-stale', 'reboot-required', 'zt-runtime'}),
        ('supply-chain', 'Supply Chain', {'apt-sec', 'esm-apps', 'osv-apt', 'osv-npm', 'osv-pypi', 'osv-cargo', 'osv-lockfile', 'osv-direct', 'ai-npm', 'sbom-collector'}),
        ('identity',     'Identity',     {'zt-identity', 'ai-mcp', 'tailscale'}),
        ('network',      'Network',      {'zt-network'}),
        ('workload',     'Workload',     {'docker', 'zt-workload'}),
    ]
    pillars = []
    score_sum = 0
    any_fail = False
    any_warn = False

    for pid, pname, srcs in pillar_defs:
        p_finds = [f for f in findings if f.get('source') in srcs and f.get('severity') != 'PASS']
        crit = sum(1 for f in p_finds if f['severity'] == 'CRITICAL')
        high = sum(1 for f in p_finds if f['severity'] == 'HIGH')
        med = sum(1 for f in p_finds if f['severity'] == 'MED')
        info = sum(1 for f in p_finds if f['severity'] == 'INFO')
        if crit or high:
            st = 'FAIL'
            any_fail = True
            score_sum += 0
        elif med:
            st = 'WARN'
            any_warn = True
            score_sum += 50
        else:
            st = 'PASS'
            score_sum += 100
        top_titles = [f['title'] for f in p_finds if f['severity'] in ('CRITICAL', 'HIGH', 'MED')][:2]
        summary = '; '.join(top_titles) if top_titles else (f'{info} info' if info else 'verified clean')
        pillars.append({
            'id': pid,
            'name': pname,
            'status': st,
            'crit': crit,
            'high': high,
            'med': med,
            'info': info,
            'summary': summary,
        })

    score_pct = int(round(score_sum / len(pillar_defs)))
    verdict = 'NON-COMPLIANT' if any_fail else ('WARN' if any_warn else 'COMPLIANT')
    return {
        'mode': True,
        'framework': 'NIST SP 800-207 (Host Zero Trust)',
        'host': os_info.get('host', 'unknown'),
        'verdict': verdict,
        'score_pct': score_pct,
        'pillars': pillars,
    }


def _check_local_hygiene(telemetry: dict) -> list:
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM dict containing 'packages'.
      - External Sources:
          * File (optional): ~/.npmrc (keyword scan only; contents never echoed).
          * Files & dir listings (optional): ~/.gemini/config/mcp_config.json,
            ~/.claude.json, ~/.cursor/mcp.json (stat mode bits, sibling backup
            filenames, and mcpServers command/args ONLY; env/secrets ignored).
          * Subprocess (optional): `tailscale debug prefs` (3.0s timeout).
          * Subprocess (optional): `docker exec -u www-data <ctr> php occ app:list`
            (6.0s timeout) for each running Nextcloud app container validated
            against Docker's [A-Za-z0-9][A-Za-z0-9_.-]* name grammar.

    Objective:
      Perform 4 zero-egress local security hygiene & KEV checks:
        1. Flag missing npm release-age cooldown (min-release-age / before=).
        2. Flag unpinned npx/uvx/bunx/pnpx MCP launchers (HIGH), group/world
           readable MCP config files (MED), and stray editor backup files (INFO).
        3. Flag active Tailscale SSH (RunSSH: true) for ACL review (INFO).
        4. Flag floating Docker container tags (INFO) and enabled Nextcloud
           Collabora richdocumentscode (CRITICAL, CISA KEV CVE-2026-110447).

    Output:
      - Return (list[dict]): List of 11-key audit finding dicts (severity,
        source, title, component, installed, fixed, action_short, advisories,
        summary, remediation, reference); returns [] if no issues are detected.
      - Side Effects: Strictly read-only file/stat inspection and local CLI probes.

    Example Output:
      [
          {
              'severity': 'INFO',
              'source': 'ai-npm',
              'title': 'npm missing min-release-age',
              'component': '~/.npmrc',
              'installed': 'unset',
              'fixed': 'min-release-age=7',
              'action_short': 'set ~/.npmrc',
              'advisories': ['SUPPLY-CHAIN'],
              'summary': 'No npm release-age cooldown configured...',
              'remediation': 'echo "min-release-age=7" >> ~/.npmrc',
              'reference': 'https://docs.npmjs.com/cli/v10/using-npm/config',
          }
      ]
    """
    findings = []
    pkgs = telemetry['packages']
    by_eco = {}
    for p in pkgs:
        by_eco.setdefault(p['ecosystem'], []).append(p)

    # ------------------------------------------------------------------
    # Step 1: Check npm supply-chain cooldown directive in ~/.npmrc
    # ------------------------------------------------------------------
    if shutil.which('npm') or by_eco.get('npm'):
        npmrc = Path.home() / '.npmrc'
        has_cooldown = False
        if npmrc.is_file():
            try:
                # Check only for cooldown directive keywords; never echo file contents
                # because ~/.npmrc may contain registry auth tokens.
                txt = npmrc.read_text(encoding='utf-8', errors='ignore').lower()
                has_cooldown = ('min-release-age' in txt or 'before=' in txt)
            except OSError:
                pass
        if not has_cooldown:
            findings.append({
                'severity': 'INFO',
                'source': 'ai-npm',
                'title': 'npm missing min-release-age',
                'component': '~/.npmrc',
                'installed': 'unset',
                'fixed': 'min-release-age=7',
                'action_short': 'set ~/.npmrc',
                'advisories': ['SUPPLY-CHAIN'],
                'summary': 'No npm release-age cooldown configured. Setting min-release-age blocks freshly dropped malicious npm packages (e.g. Shai-Hulud / AI Hulud worms) before registry takedown.',
                'remediation': 'echo "min-release-age=7" >> ~/.npmrc',
                'reference': 'https://docs.npmjs.com/cli/v10/using-npm/config',
            })

    # ------------------------------------------------------------------
    # Step 2: Check AI agent MCP configs (perms, stray backups, unpinned npx/uvx)
    # ------------------------------------------------------------------
    mcp_candidates = [
        Path.home() / '.gemini' / 'config' / 'mcp_config.json',
        Path.home() / '.claude.json',
        Path.home() / '.cursor' / 'mcp.json',
    ]
    checked_dirs = set()
    unpinned_mcp = []
    loose_perms = []
    stray_backups = []
    remote_mcp_count = 0

    for cfg in mcp_candidates:
        if not cfg.exists():
            continue
        try:
            real = cfg.resolve()
            st = real.stat()
            # Flag group/world access bits (0o077) because MCP configs often hold OAuth/API secrets.
            if st.st_mode & 0o077:
                loose_perms.append(f'{real} ({oct(st.st_mode & 0o777)})')
            parent = real.parent
            if parent not in checked_dirs:
                checked_dirs.add(parent)
                for sib in parent.iterdir():
                    if real.name in sib.name and sib.name != real.name and (sib.name.startswith('#') or sib.name.endswith(('~', '.bak', '.old'))):
                        stray_backups.append(str(sib))
            # Inspect ONLY command/args/url structure; never inspect or retain `env`/secret fields.
            data = json.loads(real.read_text(encoding='utf-8', errors='ignore'))
            servers = data.get('mcpServers') or {}
            for sname, scfg in servers.items():
                if not isinstance(scfg, dict):
                    continue
                if scfg.get('serverUrl') or scfg.get('url'):
                    remote_mcp_count += 1
                cmd = str(scfg.get('command') or '')
                args = [str(a) for a in (scfg.get('args') or [])]
                if os.path.basename(cmd) in ('npx', 'uvx', 'bunx', 'pnpx'):
                    pkg_arg = next((a for a in args if not a.startswith('-')), '')
                    # Scoped npm pkgs start with '@', so check '@' strictly after index 0.
                    if pkg_arg and ('@' not in pkg_arg[1:] and '==' not in pkg_arg):
                        unpinned_mcp.append(f'{sname} ({cmd} {pkg_arg})')
        except Exception:
            # Intentional fail-open: malformed JSON or unreadable config in one AI client
            # must not abort checks on other configs or ecosystems.
            continue

    if unpinned_mcp:
        findings.append({
            'severity': 'HIGH',
            'source': 'ai-mcp',
            'title': f'Unpinned MCP launcher ({len(unpinned_mcp)})',
            'component': ', '.join(unpinned_mcp[:3]),
            'installed': 'floating npx/uvx',
            'fixed': 'pinned @version',
            'action_short': 'pin MCP pkg',
            'advisories': ['AI-SUPPLY-CHAIN'],
            'summary': f'MCP server(s) execute floating registry packages on agent startup: {", ".join(unpinned_mcp)}. Pin exact versions to prevent silent supply-chain hijacks.',
            'remediation': 'Pin exact versions (e.g. pkg@1.2.3 or pkg==1.2.3) in mcp_config.json.',
            'reference': 'https://modelcontextprotocol.io/specification',
        })
    if loose_perms:
        findings.append({
            'severity': 'MED',
            'source': 'ai-mcp',
            'title': 'MCP config broad permissions',
            'component': ', '.join(loose_perms[:2]),
            'installed': 'group/world readable',
            'fixed': 'chmod 600',
            'action_short': 'chmod 600',
            'advisories': ['CRED-HYGIENE'],
            'summary': f'AI MCP configuration file(s) may contain OAuth/API secrets with broad permissions: {", ".join(loose_perms)}.',
            'remediation': 'chmod 600 on all MCP config files.',
            'reference': '',
        })
    if stray_backups:
        findings.append({
            'severity': 'INFO',
            'source': 'ai-mcp',
            'title': f'Stray MCP backup files ({len(stray_backups)})',
            'component': ', '.join(Path(b).name for b in stray_backups[:3]),
            'installed': f'{len(stray_backups)} backup(s)',
            'fixed': 'removed',
            'action_short': 'clean backups',
            'advisories': ['CRED-HYGIENE'],
            'summary': f'Editor autosave/backup copies exist beside MCP credentials: {", ".join(stray_backups)}.',
            'remediation': 'rm -f ' + ' '.join(f'"{b}"' for b in stray_backups),
            'reference': '',
        })

    # ------------------------------------------------------------------
    # Step 3: Check Tailscale SSH exposure (RunSSH: true ACL reminder)
    # ------------------------------------------------------------------
    if shutil.which('tailscale'):
        rc_t, out_t, _ = run_cmd(['tailscale', 'debug', 'prefs'], timeout=3.0)
        if rc_t == 0 and '"RunSSH": true' in out_t:
            ts_pkg = next((p for p in by_eco.get('runtime', []) if p['name'] == 'tailscale'), None)
            ts_ver = ts_pkg['version'] if ts_pkg else 'installed'
            findings.append({
                'severity': 'INFO',
                'source': 'tailscale',
                'title': 'Tailscale SSH enabled',
                'component': 'tailscale',
                'installed': ts_ver,
                'fixed': 'ACL-restricted',
                'action_short': 'review ACLs',
                'advisories': ['TAILSCALE-SSH'],
                'summary': 'Tailscale SSH (RunSSH: true) is active on this host. Ensure Tailscale ACL ssh rules restrict root/user login strictly to trusted admin devices (especially if sharing services with friends).',
                'remediation': 'Audit Tailscale Admin Console -> Access Controls -> ssh rules.',
                'reference': 'https://tailscale.com/kb/1193/tailscale-ssh',
            })

    # ------------------------------------------------------------------
    # Step 4: Check Docker floating tags & dynamic Nextcloud KEV (CVE-2026-110447)
    #   Targets any running Nextcloud app container (excluding cron sidecars)
    #   using read-only `occ app:list` to flag Collabora richdocumentscode.
    # ------------------------------------------------------------------
    floating_ctrs = []
    nextcloud_ctrs = []
    for p in by_eco.get('docker', []):
        if p['scope'] != 'direct':
            continue
        loc = p.get('location') or ''
        if 'nextcloud' in p['name'].lower() and loc.startswith('container://'):
            cname = loc[len('container://'):].strip()
            sum_low = (p.get('summary') or '').lower()
            # Exclude cron sidecars and stopped containers; validate Docker container name grammar.
            if (
                cname
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', cname)
                and not cname.lower().endswith(('cron', '-cron', '_cron'))
                and ('(running)' in sum_low or '(up' in sum_low or 'container:' not in sum_low)
            ):
                if cname not in nextcloud_ctrs:
                    nextcloud_ctrs.append(cname)
        if p['version'] in ('latest', '1', '2', '3', '9', 'unknown'):
            floating_ctrs.append(f'{p["name"]}:{p["version"]}')
    if floating_ctrs:
        findings.append({
            'severity': 'INFO',
            'source': 'docker',
            'title': f'Floating container tags ({len(floating_ctrs)})',
            'component': ', '.join(floating_ctrs[:3]),
            'installed': f'{len(floating_ctrs)} unpinned',
            'fixed': 'pinned version',
            'action_short': 'check dockver',
            'advisories': ['IMAGE-PINNING'],
            'summary': f'Running container(s) without exact OCI version labels (floating tag): {", ".join(floating_ctrs)}. Pin semantic tags or verify regularly with dockver.',
            'remediation': 'Run dockver to inspect digests and consider pinning explicit release tags.',
            'reference': '',
        })
    if nextcloud_ctrs and shutil.which('docker'):
        for nc_ctr in nextcloud_ctrs:
            rc_nc, out_nc, _ = run_cmd(['docker', 'exec', '-u', 'www-data', nc_ctr, 'php', 'occ', 'app:list'], timeout=6.0)
            if rc_nc == 0 and 'richdocumentscode:' in out_nc:
                m_rc = re.search(r'richdocumentscode:\s*(\S+)', out_nc)
                rc_ver = m_rc.group(1) if m_rc else 'installed'
                findings.append({
                    'severity': 'CRITICAL',
                    'source': 'docker',
                    'title': 'Nextcloud richdocumentscode installed',
                    'component': f'{nc_ctr}/richdocumentscode',
                    'installed': rc_ver,
                    'fixed': '>= 26.4.303',
                    'action_short': 'patch/disable',
                    'advisories': ['CVE-2026-110447'],
                    'summary': f'Collabora Built-in CODE Server (richdocumentscode) is enabled in container {nc_ctr}; versions < 26.4.303 suffer pre-auth RCE (CISA KEV CVE-2026-110447). Verify version >= 26.4.303 or disable if unused.',
                    'remediation': f'docker exec -u www-data {nc_ctr} php occ app:update richdocumentscode',
                    'reference': 'https://nvd.nist.gov/vuln/detail/CVE-2026-110447',
                })

    findings.extend(_check_runtime_staleness())
    return findings


def _certifi_uses_system_ca() -> bool:
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Optional Python package `certifi` (certifi.where() resolved path).
          * File (when resolved under /etc/ssl/certs/): system CA PEM bundle.

    Objective:
      Verify whether distro-packaged python3-certifi delegates to /etc/ssl/certs/
      and omits revoked emSign root CAs (CVE-2026-144304 mitigation check).
      Fails closed (returns False) if certifi is not installed, resolves outside
      /etc/ssl/certs/, or cannot be read.

    Output:
      - Return (bool): True only when system CA delegation without 'emsign' is
        positively confirmed; False otherwise.
      - Side Effects: Read-only import of certifi and read of its CA PEM file.

    Example Output:
      True   # Ubuntu python3-certifi symlinked to /etc/ssl/certs/ca-certificates.crt (no emSign)
      False  # pip-bundled certifi or certifi not installed
    """
    try:
        import certifi  # type: ignore
        p = Path(certifi.where())
        if '/etc/ssl/certs/' in str(p.resolve()):
            return 'emsign' not in p.read_text(encoding='utf-8', errors='ignore').lower()
    except Exception:
        # Fail closed (return False = not proven mitigated) if certifi is absent or unreadable.
        pass
    return False


def run_security_audit(telemetry: dict, offline: bool = False, zero_trust: bool = False, on_progress=None) -> dict:
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM dict returned by collect_sbom().
          * offline (bool): True guarantees zero outbound HTTPS traffic to OSV.dev.
          * zero_trust (bool): True enables full 5-pillar Zero Trust posture
            checks via _check_zero_trust_posture() and attaches a structured
            zero_trust summary dict to the returned audit payload.
          * on_progress (callable | None): Optional callback(pct, detail) for the
            live Braille spinner bar.
      - External Sources:
          * Local probes via _check_apt_security_and_pro(), _check_local_hygiene(),
            _check_runtime_staleness(), _certifi_uses_system_ca(), and
            (when zero_trust=True) _check_zero_trust_posture().
          * HTTPS API (only when offline=False): _osv_querybatch() in chunks of
            250 and up to 35 concurrent _osv_fetch_vuln() enrichment calls.

    Objective:
      Execute a 6-step vulnerability, runtime-staleness, and optional Zero Trust
      posture audit:
        1. Run APT *-security/Pro, local hygiene (incl. stale user services &
           reboot-required), and optional Zero Trust posture checks concurrently.
        2. Roll up pending APT *-security packages by upstream source package.
        3. Batch-query OSV.dev across direct npm/pip/lockfiles and deduplicated
           Ubuntu/Debian source packages (skipped if offline=True).
        4. Enrich up to 35 unique OSV advisory IDs concurrently.
        5. Assemble findings across APT security, OSV direct hits, Ubuntu Pro
           ESM gaps, explicit SBOM collector errors, local hygiene, and Zero Trust.
        6. Append explicit PASS rows for clean checks, tally per-severity counts,
           sort findings, and attach zero_trust 5-pillar scorecard when enabled.

    Output:
      - Return (dict): 10-key (or 11-key with zero_trust=True) audit payload:
          * host (str), os (dict), scanned_at (str), elapsed_s (float)
          * osv_status (str): 'ok', 'skipped (offline)', or 'offline/error (<Exc>)'
          * osv_queries (int), pro_attached (bool | None), suppressed (list[str])
          * counts (dict[str, int]): Keys CRITICAL, HIGH, MED, INFO, PASS
          * findings (list[dict]): Sorted list of 11-key finding dicts
          * zero_trust (dict | None): 5-pillar scorecard when zero_trust=True
      - Side Effects: Read-only local probes; outbound HTTPS to api.osv.dev
        strictly gated on offline == False.

    Example Output:
      {
          'host': 'fimbulvetr',
          'os': {'id': 'ubuntu', 'version': '26.04', ...},
          'scanned_at': '2026-12-25T02:30:05Z',
          'elapsed_s': 2.84,
          'osv_status': 'ok',
          'osv_queries': 312,
          'pro_attached': False,
          'suppressed': [],
          'counts': {'CRITICAL': 0, 'HIGH': 1, 'MED': 1, 'INFO': 2, 'PASS': 2},
          'findings': [{'severity': 'HIGH', 'source': 'runtime-stale', 'title': 'Stale user services (4)', ...}],
          'zero_trust': {'mode': True, 'verdict': 'NON-COMPLIANT', 'score_pct': 60, 'pillars': [...]},
      }
    """
    def _prog(pct=None, detail=None):
        """Input: pct/detail -> Objective: forward progress to optional spinner callback -> Output: None."""
        if on_progress:
            on_progress(pct=pct, detail=detail)

    # ------------------------------------------------------------------
    # Step 1: Run local checks concurrently (APT *-security/Pro + hygiene + optional ZT)
    # ------------------------------------------------------------------
    t0 = time.monotonic()
    scanned_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    os_info = telemetry['os']
    pkgs = telemetry['packages']
    distro_id = (os_info.get('id') or '').lower()
    distro_ver = os_info.get('version') or ''

    _prog(5, 'zero-trust, runtime & apt checks' if zero_trust else 'apt security, runtime & hygiene')
    upgradable, pro_attached = {}, False
    hygiene_findings = []
    zt_findings = []
    with ThreadPoolExecutor(max_workers=3 if zero_trust else 2) as ex:
        fut_apt = ex.submit(_check_apt_security_and_pro)
        fut_hyg = ex.submit(_check_local_hygiene, telemetry)
        pending_local = {fut_apt: 'apt security', fut_hyg: 'runtime & hygiene'}
        fut_zt = None
        if zero_trust:
            fut_zt = ex.submit(_check_zero_trust_posture, telemetry)
            pending_local[fut_zt] = 'zero-trust posture'
        for fut in as_completed(list(pending_local.keys())):
            if fut is fut_apt:
                upgradable, pro_attached = fut.result()
            elif fut is fut_hyg:
                hygiene_findings = fut.result()
            elif fut is fut_zt:
                zt_findings = fut.result()
            pending_local.pop(fut, None)
            if pending_local:
                rem_lbl = next(iter(pending_local.values()))
                _prog(15 if not offline else 50, rem_lbl)
    _prog(25 if not offline else 92, 'OSV.dev query prep' if not offline else 'finalizing')

    findings = []
    osv_status = 'skipped (offline)' if offline else 'ok'
    osv_query_count = 0
    suppressed_notes = []

    # Map apt binary -> source package from telemetry
    apt_bin_to_src = {p['name']: p['source'] for p in pkgs if p['ecosystem'] == 'apt'}
    apt_bin_to_cat = {p['name']: p['category'] for p in pkgs if p['ecosystem'] == 'apt'}

    # ------------------------------------------------------------------
    # Step 2: Roll up pending APT *-security packages by upstream source package
    # ------------------------------------------------------------------
    sec_by_src = OrderedDict()
    for bin_name, up in upgradable.items():
        if not up['security']:
            continue
        src = apt_bin_to_src.get(bin_name, bin_name)
        ent = sec_by_src.setdefault(src, {
            'source': src,
            'pkgs': [],
            'installed': up['installed'],
            'candidate': up['candidate'],
            'categories': set(),
        })
        ent['pkgs'].append(bin_name)
        ent['categories'].add(apt_bin_to_cat.get(bin_name, classify_category(bin_name, '', 'apt')))

    # ------------------------------------------------------------------
    # Step 3: Batch-query OSV.dev (direct npm/pip/lockfiles + distro sources)
    # ------------------------------------------------------------------
    osv_apt_usns = {}   # (src, ver) -> set(USN/DSA IDs)
    osv_direct_hits = []  # (pkg, [vuln_ids])

    if not offline:
        queries = []
        q_meta = []

        # Direct npm, direct pypi, and lockfile packages via PURL
        for p in pkgs:
            if p['ecosystem'] in ('npm', 'cargo') or (p['ecosystem'] == 'pypi' and p['scope'] == 'direct'):
                queries.append({'package': {'purl': p['purl']}})
                q_meta.append(('direct', p))
            elif p['ecosystem'] == 'lockfile' and p['source'] in ('npm', 'pypi', 'go'):
                eco_map = {'npm': 'npm', 'pypi': 'PyPI', 'go': 'Go'}
                queries.append({'package': {'name': p['name'], 'ecosystem': eco_map[p['source']]}, 'version': p['version']})
                q_meta.append(('direct', p))

        # Deduplicated Ubuntu/Debian source packages queried with proper distro ecosystem
        osv_distro_eco = None
        if distro_id == 'ubuntu' and distro_ver:
            osv_distro_eco = f'Ubuntu:{distro_ver}'
        elif distro_id == 'debian' and distro_ver:
            osv_distro_eco = f'Debian:{distro_ver}'

        if osv_distro_eco:
            seen_src = set()
            for p in pkgs:
                if p['ecosystem'] != 'apt':
                    continue
                key = (p['source'], p['version'])
                if key in seen_src:
                    continue
                seen_src.add(key)
                queries.append({'package': {'name': p['source'], 'ecosystem': osv_distro_eco}, 'version': p['version']})
                q_meta.append(('distro-src', p))

        osv_query_count = len(queries)
        CHUNK = 250
        n_batches = max(1, (len(queries) + CHUNK - 1) // CHUNK) if queries else 0
        try:
            for b_idx, i in enumerate(range(0, len(queries), CHUNK), start=1):
                _prog(25 + int(((b_idx - 1) / n_batches) * 50), f'OSV.dev batch {b_idx}/{n_batches} ({len(queries)} pkgs)')
                res = _osv_querybatch(queries[i:i + CHUNK], timeout=15.0)
                for (kind, p), item in zip(q_meta[i:i + CHUNK], res):
                    vids = [v['id'] for v in (item.get('vulns') or []) if v.get('id')]
                    if not vids:
                        continue
                    if kind == 'direct':
                        osv_direct_hits.append((p, vids))
                    else:
                        official = [v for v in vids if v.startswith(('USN-', 'DSA-', 'DLA-'))]
                        if official:
                            osv_apt_usns.setdefault(p['source'], {'pkg': p, 'usns': set()})['usns'].update(official)
                _prog(25 + int((b_idx / n_batches) * 50), f'OSV.dev batch {b_idx}/{n_batches}')
        except Exception as exc:
            # Surface OSV network/TLS/HTTP failures explicitly in audit['osv_status']
            # so operators never mistake an offline failure for a clean vulnerability scan.
            osv_status = f'offline/error ({type(exc).__name__})'

    # ------------------------------------------------------------------
    # Step 4: Concurrently enrich up to 35 unique OSV advisory IDs with details
    # ------------------------------------------------------------------
    vuln_ids_to_fetch = OrderedDict()
    for _, vids in osv_direct_hits:
        for vid in vids[:5]:
            vuln_ids_to_fetch[vid] = True
    for src, ent in osv_apt_usns.items():
        for vid in sorted(ent['usns'], reverse=True)[:2]:
            if len(vuln_ids_to_fetch) < 35:
                vuln_ids_to_fetch[vid] = True

    vuln_details = {}
    if vuln_ids_to_fetch and osv_status == 'ok':
        vid_list = list(vuln_ids_to_fetch.keys())
        n_vids = len(vid_list)
        _prog(75, f'OSV advisories (0/{n_vids})')
        with ThreadPoolExecutor(max_workers=10) as ex:
            vfuts = {ex.submit(_osv_fetch_vuln, vid): vid for vid in vid_list}
            done_v = 0
            for vf in as_completed(vfuts):
                d = vf.result()
                vuln_details[d['id']] = d
                done_v += 1
                _prog(75 + int((done_v / n_vids) * 21), f'OSV advisories ({done_v}/{n_vids})')
    _prog(98, 'finalizing findings')

    # ------------------------------------------------------------------
    # Step 5: Assemble findings (APT sec, OSV direct hits, ESM gaps, collector errors, hygiene)
    # ------------------------------------------------------------------
    high_cats = {'network', 'crypto', 'container', 'runtime', 'web', 'database', 'system'}
    for src, ent in sec_by_src.items():
        usns = sorted((osv_apt_usns.get(src) or {}).get('usns', set()), reverse=True)
        sev = 'HIGH' if (ent['categories'] & high_cats) else 'MED'
        n_bins = len(ent['pkgs'])
        det_sum = ''
        for u in usns:
            if vuln_details.get(u, {}).get('summary'):
                det_sum = vuln_details[u]['summary']
                break
        if not det_sum:
            det_sum = f'Official {distro_id or "OS"} security update available covering {n_bins} binary package(s): {", ".join(sorted(ent["pkgs"])[:6])}.'
        ref = f'https://osv.dev/vulnerability/{usns[0]}' if usns else (f'https://ubuntu.com/security/notices' if distro_id == 'ubuntu' else '')
        findings.append({
            'severity': sev,
            'source': 'apt-sec',
            'title': f'{src} ({n_bins} pkg{"s" if n_bins != 1 else ""})',
            'component': src,
            'installed': ent['installed'],
            'fixed': ent['candidate'],
            'action_short': 'apt upgrade',
            'advisories': usns[:8] or ['APT-SECURITY'],
            'summary': det_sum,
            'remediation': 'sudo apt update && sudo apt upgrade',
            'reference': ref,
        })

    # Build findings from OSV direct hits (npm / user pip / lockfiles)
    for p, vids in osv_direct_hits:
        top_sev = 'MED'
        aliases = []
        summaries = []
        for vid in vids[:5]:
            vd = vuln_details.get(vid, {})
            sv = _norm_osv_sev(vd.get('severity', ''), 'HIGH')
            if SEV_RANK.get(sv, 9) < SEV_RANK.get(top_sev, 9):
                top_sev = sv
            aliases.append(vid)
            for al in (vd.get('aliases') or [])[:2]:
                if al not in aliases:
                    aliases.append(al)
            if vd.get('summary') and len(summaries) < 2:
                summaries.append(vd['summary'])
        upd_cmd = f'npm update -g {p["name"]}' if p['ecosystem'] == 'npm' else (f'pip install --upgrade {p["name"]}' if p['ecosystem'] == 'pypi' else f'Upgrade {p["name"]} in lockfile')
        findings.append({
            'severity': top_sev,
            'source': f'osv-{p["ecosystem"]}',
            'title': f'{p["name"]} ({len(vids)} vuln{"s" if len(vids) != 1 else ""})',
            'component': p['name'],
            'installed': p['version'],
            'fixed': 'latest patched',
            'action_short': 'upgrade pkg',
            'advisories': aliases[:8],
            'summary': ' · '.join(summaries) if summaries else f'OSV.dev matched {len(vids)} advisories for {p["purl"]}.',
            'remediation': upd_cmd,
            'reference': f'https://osv.dev/vulnerability/{vids[0]}',
        })

    # Remaining Ubuntu/Debian USNs NOT in standard apt upgradable (typically Universe ESM-Apps when Ubuntu Pro is detached)
    esm_pkgs = []
    esm_usns = []
    for src, ent in sorted(osv_apt_usns.items()):
        if src in sec_by_src:
            continue
        esm_pkgs.append(f'{src}@{ent["pkg"]["version"]}')
        esm_usns.extend(sorted(ent['usns'], reverse=True)[:2])

    if esm_pkgs:
        is_esm_gap = (distro_id == 'ubuntu' and pro_attached is False)
        findings.append({
            'severity': 'MED',
            'source': 'esm-apps' if is_esm_gap else 'osv-apt',
            'title': f'{"Ubuntu Pro ESM" if is_esm_gap else "Distro USNs"} ({len(esm_pkgs)} pkgs)',
            'component': ', '.join(p.split('@')[0] for p in esm_pkgs[:6]) + (f' +{len(esm_pkgs) - 6}' if len(esm_pkgs) > 6 else ''),
            'installed': f'{len(esm_pkgs)} pkg(s)',
            'fixed': 'esm-apps' if is_esm_gap else 'patched release',
            'action_short': 'pro attach' if is_esm_gap else 'check USNs',
            'advisories': sorted(set(esm_usns), reverse=True)[:10],
            'summary': (
                f'Ubuntu Pro is not attached; {len(esm_pkgs)} Universe source package(s) ({", ".join(p.split("@")[0] for p in esm_pkgs[:8])}) '
                f'have official USNs gated behind free personal esm-apps.'
                if is_esm_gap else
                f'{len(esm_pkgs)} distro source package(s) matched official advisories: {", ".join(esm_pkgs[:6])}.'
            ),
            'remediation': 'sudo pro attach <token>  # Free for up to 5 personal machines at ubuntu.com/pro' if is_esm_gap else 'sudo apt update && sudo apt full-upgrade',
            'reference': 'https://ubuntu.com/pro' if is_esm_gap else (f'https://osv.dev/vulnerability/{esm_usns[0]}' if esm_usns else ''),
        })

    # Smart false-positive transparency note for distro-packaged certifi
    if _certifi_uses_system_ca():
        suppressed_notes.append('python3-certifi uses /etc/ssl/certs/ca-certificates.crt (no emSign CA; CVE-2026-144304 mitigated)')

    # Surface any SBOM collector errors explicitly so partial inventories are never hidden.
    cerrs = telemetry.get('collector_errors') or {}
    if cerrs:
        err_names = ', '.join(sorted(cerrs.keys()))
        err_details = '; '.join(f'{k}: {v}' for k, v in sorted(cerrs.items()))
        findings.append({
            'severity': 'INFO',
            'source': 'sbom-collector',
            'title': f'Incomplete inventory ({len(cerrs)} collector error{"s" if len(cerrs) != 1 else ""})',
            'component': err_names,
            'installed': f'{len(cerrs)} failed',
            'fixed': 'check permissions',
            'action_short': 'inspect logs',
            'advisories': ['COLLECTOR-ERROR'],
            'summary': f'One or more SBOM collectors failed during inventory ({err_details}). Audit coverage for those ecosystems may be incomplete.',
            'remediation': 'Re-run with appropriate environment/permissions or inspect failing collector.',
            'reference': '',
        })

    findings.extend(hygiene_findings)
    findings.extend(zt_findings)

    # ------------------------------------------------------------------
    # Step 6: Append explicit PASS rows for verified-clean checks and sort by severity
    # ------------------------------------------------------------------
    if not any(f.get('source') in ('runtime-stale', 'reboot-required') for f in findings) and Path('/proc').is_dir():
        findings.append({
            'severity': 'PASS',
            'source': 'runtime-stale',
            'title': 'Running user services & kernel current',
            'component': 'systemd --user + kernel',
            'installed': '0 stale libs',
            'fixed': '-',
            'action_short': 'verified',
            'advisories': ['RUNTIME-CLEAN'],
            'summary': '0 running systemd --user services hold deleted shared libraries and /var/run/reboot-required is absent.',
            'remediation': 'No action needed.',
            'reference': '',
        })
    if osv_status == 'ok' and not osv_direct_hits:
        n_npm = sum(1 for p in pkgs if p['ecosystem'] == 'npm')
        n_pip = sum(1 for p in pkgs if p['ecosystem'] == 'pypi' and p['scope'] == 'direct')
        findings.append({
            'severity': 'PASS',
            'source': 'osv-direct',
            'title': f'npm ({n_npm}) & direct pip ({n_pip}) clean',
            'component': 'npm + user pip',
            'installed': f'{n_npm + n_pip} checked',
            'fixed': '0 vulns',
            'action_short': 'verified',
            'advisories': ['OSV-CLEAN'],
            'summary': f'0 OSV.dev vulnerabilities matched across {n_npm} global npm and {n_pip} direct pip packages.' + (f' ({"; ".join(suppressed_notes)})' if suppressed_notes else ''),
            'remediation': 'No action needed.',
            'reference': 'https://osv.dev',
        })
    if not sec_by_src and shutil.which('apt'):
        findings.append({
            'severity': 'PASS',
            'source': 'apt-sec',
            'title': 'No pending apt security upgrades',
            'component': 'apt',
            'installed': 'up to date',
            'fixed': '-',
            'action_short': 'verified',
            'advisories': ['APT-CLEAN'],
            'summary': 'apt list --upgradable reported 0 pending *-security packages.',
            'remediation': 'No action needed.',
            'reference': '',
        })

    findings.sort(key=lambda f: (SEV_RANK.get(f['severity'], 9), f['source'], f['title'].lower()))
    counts = {k: 0 for k in ('CRITICAL', 'HIGH', 'MED', 'INFO', 'PASS')}
    for f in findings:
        counts[f['severity']] = counts.get(f['severity'], 0) + 1

    out = {
        'host': os_info['host'],
        'os': os_info,
        'scanned_at': scanned_at,
        'elapsed_s': round(time.monotonic() - t0, 2),
        'osv_status': osv_status,
        'osv_queries': osv_query_count,
        'pro_attached': pro_attached,
        'suppressed': suppressed_notes,
        'counts': counts,
        'findings': findings,
    }
    if zero_trust:
        out['zero_trust'] = build_zero_trust_summary(findings, os_info)
    return out


################################################################################
# ncrush Layout & Rendering (L0 Overview, L1 Focus/Audit, L2 Export/Finding)
################################################################################

def compute_layout(term_cols: int) -> dict:
    """
    Input:
      - Parameters:
          * term_cols (int): Current terminal width in columns.
      - External Sources: None.

    Objective:
      Compute the 5-column SBOM grid geometry dynamically across the full
      terminal width (floor 84 cols, zero hardcoded upper cap): fixed widths
      for ECOSYSTEM (9), SCOPE (8), and CATEGORY (10), splitting remaining
      width ~54%/46% between PACKAGE (>= 22) and VERSION (>= 16) so borders
      align cleanly on both narrow and ultrawide screens.

    Output:
      - Return (dict): 4-key layout dict ('headers', 'aligns', 'widths',
        'inner_w') where inner_w == sum(widths) + 2*5 + 4.
      - Side Effects: None (pure function).

    Example Output:
      {
          'headers': ['PACKAGE', 'VERSION', 'ECOSYSTEM', 'SCOPE', 'CATEGORY'],
          'aligns': ['left', 'left', 'left', 'left', 'left'],
          'widths': [32, 29, 9, 8, 10],
          'inner_w': 102,
      }  # for term_cols=108
    """
    target_outer = max(84, term_cols - 4)
    inner_w = target_outer - 2
    avail = inner_w - 14  # 5 cols * 2 padding + 4 internal separators
    w_eco   = 9
    w_scope = 8
    w_cat   = 10
    rem = max(42, avail - w_eco - w_scope - w_cat)
    w_pkg = max(22, int(rem * 0.54))
    w_ver = max(16, rem - w_pkg)

    widths = [w_pkg, w_ver, w_eco, w_scope, w_cat]
    actual_inner = sum(widths) + 2 * len(widths) + (len(widths) - 1)
    return {
        'headers': ['PACKAGE', 'VERSION', 'ECOSYSTEM', 'SCOPE', 'CATEGORY'],
        'aligns':  ['left', 'left', 'left', 'left', 'left'],
        'widths':  widths,
        'inner_w': actual_inner,
    }


def scope_badge(scope: str) -> str:
    """
    Input:
      - Parameters:
          * scope (str): Package scope string ('direct' or 'dep').
      - External Sources: Module globals GREEN, GRAY, RESET.

    Objective:
      Format package installation scope into a 1-cell status glyph plus label
      so direct/manual installs stand out visually from auto-installed libraries.

    Output:
      - Return (str): Green '■ DIRECT' if scope == 'direct', else gray '○ DEP'.
      - Side Effects: None (pure function).

    Example Output:
      '\\033[38;5;150m■ DIRECT\\033[0m'  # scope='direct' (dark theme)
      '\\033[38;5;245m○ DEP\\033[0m'     # scope='dep' (dark theme)
    """
    if scope == 'direct':
        return f'{GREEN}■ DIRECT{RESET}'
    return f'{GRAY}○ DEP{RESET}'


def eco_badge(eco: str) -> str:
    """
    Input:
      - Parameters:
          * eco (str): Ecosystem slug (e.g. 'runtime', 'docker', 'npm', 'apt').
      - External Sources: Module globals ECO_COLORS, WHITE, RESET.

    Objective:
      Wrap eco in its assigned theme accent color (defaulting to WHITE for
      unmapped ecosystems) so ecosystem columns scan quickly in tables.

    Output:
      - Return (str): ANSI-colored ecosystem label.
      - Side Effects: None (pure function).

    Example Output:
      '\\033[38;5;111mdocker\\033[0m'  # eco='docker' (dark theme)
    """
    col = ECO_COLORS.get(eco, WHITE)
    return f'{col}{eco}{RESET}'


def build_overview_entries(
    telemetry: dict,
    direct_only: bool,
    query: str,
    collapsed: set,
    interactive: bool,
) -> list:
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * direct_only (bool): True keeps only scope == 'direct' packages.
          * query (str): Substring filter; non-empty auto-expands folded groups.
          * collapsed (set[str]): Ecosystem names currently folded in interactive TUI.
          * interactive (bool): True appends bottom actions; False caps large
            OS package ecosystems (apt/rpm/pacman > 25 items) to 25 rows + 'more'.
      - External Sources: None.

    Objective:
      Transform filtered, ecosystem-grouped packages into a flat 1:1 cursor-
      addressable list of (entry_type, payload, meta) tuples for L0 rendering
      and keyboard dispatch.

    Output:
      - Return (list[tuple[str, Any, dict]]): Ordered tuples with entry_type in
        ('folder', 'pkg', 'more', 'all_pkgs', 'audit', 'export').
      - Side Effects: None (pure function).

    Example Output:
      [
          ('folder', {'eco': 'runtime', 'items': [...], 'total': 24, 'direct': 24, 'dep': 0}, {'collapsed': True}),
          ('folder', {'eco': 'docker',  'items': [...], 'total': 18, 'direct': 14, 'dep': 4}, {'collapsed': True}),
          ('all_pkgs', [...], {}),
          ('audit', None, {}),
          ('export', [...], {}),
      ]
    """
    pkgs = filter_packages(telemetry['packages'], direct_only=direct_only, query=query)
    groups = group_by_ecosystem(pkgs)
    entries = []

    auto_expand = bool(query.strip())
    for eco, items in groups:
        is_col = (eco in collapsed) and (not auto_expand) and interactive
        direct_n = sum(1 for p in items if p['scope'] == 'direct')
        dep_n = len(items) - direct_n
        agg = {
            'eco': eco,
            'items': items,
            'total': len(items),
            'direct': direct_n,
            'dep': dep_n,
        }
        entries.append(('folder', agg, {'collapsed': is_col}))
        if not is_col:
            # In static mode, cap massive dep-heavy OS package lists so terminal output stays scannable.
            shown = items
            truncated = 0
            if not interactive and eco in ('apt', 'rpm', 'pacman') and not direct_only and not query and len(items) > 25:
                direct_items = [p for p in items if p['scope'] == 'direct']
                shown = direct_items[:25] if direct_items else items[:25]
                truncated = len(items) - len(shown)
            for idx, p in enumerate(shown):
                tree = 'last' if (idx == len(shown) - 1 and truncated == 0) else 'mid'
                entries.append(('pkg', p, {'tree': tree, 'eco': eco}))
            if truncated > 0:
                entries.append(('more', {'eco': eco, 'hidden': truncated, 'total': len(items)}, {'tree': 'last'}))

    if interactive:
        entries.append(('all_pkgs', telemetry['packages'], {}))
        entries.append(('audit', None, {}))
        entries.append(('export', pkgs, {}))
    return entries


def render_overview_card(
    telemetry: dict,
    layout: dict,
    direct_only: bool = False,
    query: str = '',
    collapsed: set = None,
    cursor_idx: int = 0,
    interactive: bool = False,
    export_target: Path = None,
    last_audit: dict = None,
    indent: str = '  ',
):
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * layout (dict): 5-column layout dict from compute_layout().
          * direct_only (bool): Active direct-only filter indicator.
          * query (str): Active search filter text.
          * collapsed (set[str] | None): Folded ecosystem names (defaults to set()).
          * cursor_idx (int): Currently selected index into entries (0-based).
          * interactive (bool): True adds selection highlight, [a]/[s]/[e] bottom
            action bars, 2-row context preview strip, and pulsing ⬡/⬢ border.
          * export_target (Path | None): Target path displayed on [e] bar.
          * last_audit (dict | None): Cached audit dict to display severity counts.
          * indent (str): Left margin spaces.
      - External Sources: Active theme color globals.

    Objective:
      Assemble the complete L0 Overview ncrush box in 3 steps:
        1. Host banner + 5-column table header chrome.
        2. Ecosystem folder rows + expanded child package rows (or empty notice).
        3. Interactive bottom actions + 2-row preview strip (or static footer)
           closed by the bottom-right ⬡/⬢ signature border.

    Output:
      - Return (tuple[list[str], int, list]):
          * lines (list[str]): Rendered ANSI box lines (all exact width inner_w + len(indent) + 2).
          * sel_line_idx (int): Line index of the selected row for viewport scrolling.
          * entries (list[tuple]): Selectable entries from build_overview_entries().
      - Side Effects: None (pure rendering function).

    Example Output:
      (
          ['  ╭──────...──────╮', '  │ NBOM — fimbulvetr ... │', ..., '  ╰──────...────⬡─╯'],
          5,
          [('folder', {...}, {'collapsed': True}), ..., ('export', [...], {})],
      )
    """
    # Step 1: Resolve filtered rows, host banner metadata, and top table chrome.
    if collapsed is None:
        collapsed = set()

    all_pkgs = telemetry['packages']
    shown_pkgs = filter_packages(all_pkgs, direct_only=direct_only, query=query)
    entries = build_overview_entries(telemetry, direct_only, query, collapsed, interactive)

    widths = layout['widths']
    aligns = layout['aligns']
    inner_w = layout['inner_w']
    lines = []
    sel_line_idx = 0
    selected_entry = None

    direct_total = sum(1 for p in all_pkgs if p['scope'] == 'direct')
    eco_count = len({p['ecosystem'] for p in all_pkgs})
    os_i = telemetry['os']

    tags = []
    if direct_only:
        tags.append(f'{GREEN}[DIRECT ONLY]{RESET}')
    if query:
        tags.append(f'{YELLOW}[FILTER: {query}]{RESET}')
    tag_str = ('  ' + ' '.join(tags)) if tags else ''

    banner = (
        f'{BOLD}{WHITE}NBOM{RESET} {GRAY}— {os_i["host"]} ({os_i["id"]} {os_i["version"]} · {os_i["arch"]}) · '
        f'{WHITE}{len(all_pkgs)}{GRAY} pkgs ({GREEN}{direct_total} direct{GRAY}) · '
        f'{CYAN}{eco_count} ecosystems{RESET}{tag_str}'
    )

    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(banner, inner_w, DARK_GRAY, indent))
    lines.append(render_junction_line([inner_w - 2], widths, '├', '┤', '─', DARK_GRAY, indent))
    hdr_cells = [f'{BOLD}{WHITE}{h}{RESET}' for h in layout['headers']]
    lines.append(render_grid_row(hdr_cells, widths, aligns, DARK_GRAY, indent))
    lines.append(render_junction_line(widths, widths, '├', '┤', '─', DARK_GRAY, indent))

    # Step 2: Render ecosystem folder rows and any expanded child package rows.
    grid_entries = [e for e in entries if e[0] not in ('all_pkgs', 'audit', 'export')]
    all_entry = next((e for e in entries if e[0] == 'all_pkgs'), None)
    audit_entry = next((e for e in entries if e[0] == 'audit'), None)
    export_entry = next((e for e in entries if e[0] == 'export'), None)

    if not grid_entries:
        lines.append(render_full_span_row(f'{YELLOW}○ No packages match current filter.{RESET}', inner_w, DARK_GRAY, indent))
    else:
        for e_idx, (etype, eobj, emeta) in enumerate(grid_entries):
            is_sel = (interactive and e_idx == cursor_idx)
            if is_sel:
                sel_line_idx = len(lines)
                selected_entry = (etype, eobj, emeta)

            ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_sel else ('  ' if interactive else '')

            if etype == 'folder':
                agg = eobj
                arrow = '▸' if emeta['collapsed'] else '▾'
                ecol = ECO_COLORS.get(agg['eco'], CYAN)
                fld_cell = f'{ptr}{ecol}{BOLD}{arrow} {agg["eco"]}/{RESET} {GRAY}({agg["total"]}){RESET}'
                ver_summary = f'{GREEN}{agg["direct"]} direct{RESET}' + (f' {GRAY}· {agg["dep"]} dep{RESET}' if agg['dep'] else '')
                row_cells = [
                    fld_cell,
                    ver_summary,
                    eco_badge(agg['eco']),
                    f'{DARK_GRAY}{"folded" if emeta["collapsed"] else "open"}{RESET}',
                    f'{GRAY}ecosystem{RESET}',
                ]
                lines.append(render_grid_row(row_cells, widths, aligns, DARK_GRAY, indent, selected=is_sel))
            elif etype == 'more':
                lbl = f'{DARK_GRAY}└─ ... +{eobj["hidden"]} more ({eobj["total"]} total; use -e to export all){RESET}'
                lines.append(render_grid_row([f'{ptr}{lbl}', '', eco_badge(eobj['eco']), '', ''], widths, aligns, DARK_GRAY, indent))
            else:
                p = eobj
                tree = emeta.get('tree')
                branch = '├─' if tree == 'mid' else '└─'
                lbl = f'{DARK_GRAY}{branch}{RESET} {WHITE}{BOLD if is_sel else ""}{p["name"]}{RESET}'
                vcol = WHITE if p['scope'] == 'direct' else GRAY
                row_cells = [
                    f'{ptr}{lbl}',
                    f'{vcol}{p["version"]}{RESET}',
                    eco_badge(p['ecosystem']),
                    scope_badge(p['scope']),
                    f'{GRAY}{p["category"]}{RESET}',
                ]
                lines.append(render_grid_row(row_cells, widths, aligns, DARK_GRAY, indent, selected=is_sel))

    # Step 3: Append anchored bottom actions + 2-row context preview (interactive)
    # or concise export hint footer (static), closing with the ⬡/⬢ bottom border.
    if interactive:
        lines.append(render_junction_line(widths if grid_entries else [inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))

        # Anchored action 1: Browse All Packages flat
        all_idx = len(grid_entries)
        is_all_sel = (cursor_idx == all_idx)
        if is_all_sel:
            sel_line_idx = len(lines)
            selected_entry = all_entry
        all_ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_all_sel else '  '
        all_hint = f'  {CYAN}[Enter: Browse All]{RESET}' if is_all_sel else ''
        all_line = (
            f'{all_ptr}{CYAN}{BOLD}[a] Browse All Packages{RESET}  '
            f'{GRAY}({len(all_pkgs)} total · {direct_total} direct across {eco_count} ecosystems){RESET}{all_hint}'
        )
        lines.append(render_full_span_row(all_line, inner_w, DARK_GRAY, indent, bg=(BG_SEL if is_all_sel else '')))

        # Anchored action 2: Security Audit (OSV + APT + AI/Supply-Chain Hygiene)
        aud_idx = len(grid_entries) + 1
        is_aud_sel = (cursor_idx == aud_idx)
        if is_aud_sel:
            sel_line_idx = len(lines)
            selected_entry = audit_entry
        aud_ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_aud_sel else '  '
        if last_audit:
            c = last_audit['counts']
            bad = c['CRITICAL'] + c['HIGH']
            aud_col = RED if bad else (YELLOW if c['MED'] else GREEN)
            aud_stat = (
                f'{RED}{c["CRITICAL"]} crit{RESET} · ' if c['CRITICAL'] else ''
            ) + (
                f'{RED if c["HIGH"] else GRAY}{c["HIGH"]} high{RESET} · '
                f'{YELLOW if c["MED"] else GRAY}{c["MED"]} med{RESET} · '
                f'{CYAN}{c["INFO"]} info{RESET}'
            )
            aud_hint = f'  {CYAN}[Enter: View Report]{RESET}' if is_aud_sel else ''
            aud_line = f'{aud_ptr}{aud_col}{BOLD}[s] Security Audit{RESET}  ({aud_stat}){aud_hint}'
        else:
            aud_hint = f'  {CYAN}[Enter / s: Run Live Scan]{RESET}' if is_aud_sel else ''
            aud_line = (
                f'{aud_ptr}{MAGENTA}{BOLD}[s] Security Audit{RESET}  '
                f'{GRAY}(OSV.dev + APT security + AI/MCP & supply-chain checks){RESET}{aud_hint}'
            )
        lines.append(render_full_span_row(aud_line, inner_w, DARK_GRAY, indent, bg=(BG_SEL if is_aud_sel else '')))

        # Anchored action 3: Export .sbom CSV
        exp_idx = len(grid_entries) + 2
        is_exp_sel = (cursor_idx == exp_idx)
        if is_exp_sel:
            sel_line_idx = len(lines)
            selected_entry = export_entry
        exp_ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_exp_sel else '  '
        out_name = export_target.name if export_target else default_export_path(os_i).name
        exp_hint = f'  {CYAN}[Enter: Export Checkpoint]{RESET}' if is_exp_sel else ''
        exp_line = (
            f'{exp_ptr}{YELLOW}{BOLD}[e] Export .sbom CSV{RESET}  '
            f'{GRAY}({len(all_pkgs)} full · {len(shown_pkgs)} view -> {WHITE}{out_name}{GRAY}){RESET}{exp_hint}'
        )
        lines.append(render_full_span_row(exp_line, inner_w, DARK_GRAY, indent, bg=(BG_SEL if is_exp_sel else '')))

        # 2-row context preview strip
        lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        if selected_entry is not None:
            etype, eobj, _ = selected_entry
            if etype == 'pkg':
                p = eobj
                lines.append(render_full_span_row(
                    f'{GRAY}PURL:{RESET} {CYAN}{p["purl"]}{RESET}   {GRAY}Arch:{RESET} {WHITE}{p["arch"]}{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
                lines.append(render_full_span_row(
                    f'{GRAY}Path:{RESET} {GRAY}{p["location"]}{RESET}   {GRAY}Via:{RESET} {WHITE}{p["installed_via"]}{RESET}   '
                    f'{CYAN}[Enter: Inspect Package]{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
            elif etype == 'folder':
                agg = eobj
                sample = ', '.join(p['name'] for p in agg['items'][:7]) + (f' +{agg["total"] - 7} more' if agg['total'] > 7 else '')
                lines.append(render_full_span_row(
                    f'{GRAY}Ecosystem:{RESET} {ECO_COLORS.get(agg["eco"], CYAN)}{agg["eco"]}/{RESET} '
                    f'({WHITE}{agg["total"]} packages{RESET}: {GRAY}{sample}{RESET})',
                    inner_w, DARK_GRAY, indent
                ))
                lines.append(render_full_span_row(
                    f'{GRAY}Breakdown:{RESET} {GREEN}{agg["direct"]} direct{RESET} · {GRAY}{agg["dep"]} dependencies{RESET}   '
                    f'{CYAN}[Space/←/→: Fold/Expand · Enter: Focus Ecosystem]{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
            elif etype == 'all_pkgs':
                eco_list = ', '.join(f'{e}({len(its)})' for e, its in group_by_ecosystem(all_pkgs))
                lines.append(render_full_span_row(
                    f'{GRAY}Scope:{RESET} {WHITE}Unified flat list of all {len(all_pkgs)} packages{RESET} {GRAY}({eco_list}){RESET}',
                    inner_w, DARK_GRAY, indent
                ))
                lines.append(render_full_span_row(
                    f'{GRAY}Controls:{RESET} {CYAN}[Enter / a: Open All · /: Live Search · m: Direct/All · b: Back]{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
            elif etype == 'audit':
                lines.append(render_full_span_row(
                    f'{GRAY}Checks:{RESET} {WHITE}Live OSV.dev batch CVEs + APT *-security + Ubuntu ESM + AI/MCP & npm hygiene{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
                lines.append(render_full_span_row(
                    f'{GRAY}Action:{RESET} {CYAN}[Enter / s: Run or View Security Audit · e (inside): Export CSV Report]{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
            elif etype == 'export':
                target_disp = str(export_target or default_export_path(os_i))
                lines.append(render_full_span_row(
                    f'{GRAY}Target:{RESET} {WHITE}{target_disp}{RESET}   {GRAY}Format:{RESET} {GREEN}RFC 4180 CSV (.sbom with PURL){RESET}',
                    inner_w, DARK_GRAY, indent
                ))
                lines.append(render_full_span_row(
                    f'{GRAY}Fields:{RESET} {GRAY}name,version,ecosystem,category,scope,arch,purl,source,location,installed_via,host,collected_at{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
        lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    else:
        lines.append(render_junction_line(widths if grid_entries else [inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        lines.append(render_full_span_row(
            f'{BOLD}{WHITE}Export:{RESET} {GRAY}run {CYAN}nbom -e{GRAY} (or {CYAN}nbom -e host.sbom{GRAY}) for full CSV · '
            f'{WHITE}{len(shown_pkgs)}/{len(all_pkgs)}{GRAY} packages in view · scanned in {telemetry["elapsed_s"]}s{RESET}',
            inner_w, DARK_GRAY, indent
        ))
        lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=False))

    return lines, sel_line_idx, entries


def render_focused_pkg_view(p: dict, layout: dict, sub_idx: int = 0, status_msg=None, indent: str = '  '):
    """
    Input:
      - Parameters:
          * p (dict): Single canonical package dict from make_pkg().
          * layout (dict): Layout dict from compute_layout().
          * sub_idx (int): Selected index in the 3-item Package Actions menu.
          * status_msg (tuple[bool, str] | None): Optional (ok, msg) status row.
          * indent (str): Left margin spaces.
      - External Sources: Active theme color globals.

    Objective:
      Render the L1 Package Detail card showing name, version, ecosystem/scope
      badges, full PURL, summary, source, arch, location, collector provenance,
      OSV web lookup URL, optional status banner, and 3 actionable menu items
      ('export_eco', 'export_full', 'back').

    Output:
      - Return (tuple[list[str], int, list[tuple[str, str]]]):
          (rendered_lines, sel_line_idx, actions).
      - Side Effects: None (pure rendering function).

    Example Output:
      (
          ['  ╭────...────╮', '  │ openssl 3.5.5 │ apt │ ■ DIRECT │ crypto │', ..., '  ╰────...──⬡─╯'],
          14,
          [('export_eco', 'Export apt ecosystem to .sbom CSV'), ('export_full', 'Export full host inventory to .sbom CSV'), ('back', 'Back to previous view')],
      )
    """
    inner_w = layout['inner_w']
    lines = []
    sel_line_idx = 0

    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(
        f'{BOLD}{WHITE}{p["name"]}{RESET} {CYAN}{p["version"]}{RESET}  {DARK_GRAY}│{RESET}  '
        f'{eco_badge(p["ecosystem"])}  {DARK_GRAY}│{RESET}  {scope_badge(p["scope"])}  {DARK_GRAY}│{RESET}  {GRAY}{p["category"]}{RESET}',
        inner_w, DARK_GRAY, indent
    ))
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))

    rows = [
        ('PURL',          f'{CYAN}{p["purl"]}{RESET}'),
        ('Source',        f'{WHITE}{p["source"]}{RESET}'),
        ('Architecture',  f'{WHITE}{p["arch"]}{RESET}'),
        ('Location',      f'{GRAY}{p["location"]}{RESET}'),
        ('Collector',     f'{WHITE}{p["installed_via"]}{RESET}'),
        ('Host / Time',   f'{GRAY}{p["host"]} · {p["collected_at"]}{RESET}'),
        ('OSV Lookup',    f'{BLUE}https://osv.dev/list?q={urllib.parse.quote(p["name"])}{RESET}'),
    ]
    if p.get('summary'):
        rows.insert(1, ('Summary', f'{WHITE}{p["summary"]}{RESET}'))

    for lbl, val in rows:
        lines.append(render_full_span_row(f'{GRAY}{lbl + ":":<14}{RESET}{val}', inner_w, DARK_GRAY, indent))

    if status_msg:
        ok, msg = status_msg
        lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{GREEN if ok else RED}{BOLD}■ {msg}{RESET}', inner_w, DARK_GRAY, indent))

    actions = [
        ('export_eco',  f'Export {p["ecosystem"]} ecosystem to .sbom CSV'),
        ('export_full', 'Export full host inventory to .sbom CSV'),
        ('back',        'Back to previous view'),
    ]
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(
        f'{BOLD}{WHITE}Package Actions{RESET} {GRAY}(↑/↓: Select · Enter: Run · b/Esc/←: Back){RESET}',
        inner_w, DARK_GRAY, indent
    ))
    sub_idx = max(0, min(sub_idx, len(actions) - 1))
    for idx, (ak, lbl) in enumerate(actions):
        is_sel = (idx == sub_idx)
        if is_sel:
            sel_line_idx = len(lines)
            hint = f'{CYAN}[Enter: Back]{RESET}' if ak == 'back' else f'{CYAN}[Enter: Open]{RESET}'
            lines.append(render_full_span_row(f'{CYAN}{BOLD}❯ {lbl}{RESET}  {hint}', inner_w, DARK_GRAY, indent, bg=BG_SEL))
        else:
            lines.append(render_full_span_row(f'  {WHITE}{lbl}{RESET}', inner_w, DARK_GRAY, indent))

    lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    return lines, sel_line_idx, actions


def render_focused_eco_view(
    eco: str,
    telemetry: dict,
    layout: dict,
    direct_only: bool = False,
    query: str = '',
    sub_idx: int = 0,
    status_msg=None,
    indent: str = '  ',
):
    """
    Input:
      - Parameters:
          * eco (str): Single ecosystem name (e.g. 'apt') or 'all' for flat view.
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * layout (dict): 5-column layout dict from compute_layout().
          * direct_only (bool): Active direct-only filter flag.
          * query (str): Active substring filter.
          * sub_idx (int): Selected row index across entries (0 = '..' back row).
          * status_msg (tuple[bool, str] | None): Optional (ok, msg) status banner.
          * indent (str): Left margin spaces.
      - External Sources: Active theme color globals.

    Objective:
      Render the L1 drill-down table for one ecosystem (or all ecosystems flat),
      always pinning a selectable '..' Back to Overview row at index 0, followed
      by filtered package rows, an anchored '[e] Export ...' row, optional status
      banner, and a 2-row context preview strip.

    Output:
      - Return (tuple[list[str], int, list[tuple]]):
          (rendered_lines, sel_line_idx, entries) where entries ==
          [('back', None), ('pkg', p0), ..., ('export_eco', items)].
      - Side Effects: None (pure rendering function).

    Example Output:
      (
          ['  ╭────...────╮', '  │ ▾ apt/ — 120 packages ... │', ..., '  ╰────...──⬡─╯'],
          6,
          [('back', None), ('pkg', {'name': 'openssl', ...}), ('export_eco', [...])],
      )
    """
    # Step 1: Filter packages for this ecosystem and render header banner + column headers.
    inner_w = layout['inner_w']
    widths = layout['widths']
    aligns = layout['aligns']
    is_all = (eco == 'all')
    items = filter_packages(telemetry['packages'], direct_only=direct_only, query=query, eco=(None if is_all else eco))
    lines = []
    sel_line_idx = 0

    direct_n = sum(1 for p in items if p['scope'] == 'direct')
    ecol = ECO_COLORS.get(eco, CYAN)
    tags = []
    if direct_only:
        tags.append(f'{GREEN}[DIRECT ONLY]{RESET}')
    if query:
        tags.append(f'{YELLOW}[FILTER: {query}]{RESET}')
    tag_s = ('  ' + ' '.join(tags)) if tags else ''

    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    eco_extra = f' · {len({p["ecosystem"] for p in items})} ecosystems' if is_all else ''
    lines.append(render_full_span_row(
        f'{ecol}{BOLD}▾ {eco}/{RESET} {GRAY}— {WHITE}{len(items)}{GRAY} packages '
        f'({GREEN}{direct_n} direct{GRAY} · {len(items) - direct_n} dep{eco_extra}){RESET}{tag_s}',
        inner_w, DARK_GRAY, indent
    ))
    lines.append(render_junction_line([inner_w - 2], widths, '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_grid_row([f'{BOLD}{WHITE}{h}{RESET}' for h in layout['headers']], widths, aligns, DARK_GRAY, indent))
    lines.append(render_junction_line(widths, widths, '├', '┤', '─', DARK_GRAY, indent))

    # Step 2: Render pinned '..' back row, package rows, anchored export bar, and preview strip.
    entries = [('back', None)] + [('pkg', p) for p in items] + [('export_eco', items)]
    sub_idx = max(0, min(sub_idx, len(entries) - 1))
    selected_obj = None

    # Top ".." Back row
    is_back = (sub_idx == 0)
    if is_back:
        sel_line_idx = len(lines)
        selected_obj = ('back', None)
    b_ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_back else '  '
    lines.append(render_grid_row(
        [f'{b_ptr}{CYAN}{BOLD}..{RESET}', f'{GRAY}Back to Overview{RESET}', '', '', ''],
        widths, aligns, DARK_GRAY, indent, selected=is_back
    ))

    if not items:
        lines.append(render_junction_line(widths, [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{YELLOW}○ No packages in {eco}/ match current filter.{RESET}', inner_w, DARK_GRAY, indent))
        lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    else:
        for idx, p in enumerate(items):
            entry_idx = idx + 1
            is_sel = (entry_idx == sub_idx)
            if is_sel:
                sel_line_idx = len(lines)
                selected_obj = ('pkg', p)
            ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_sel else '  '
            vcol = WHITE if p['scope'] == 'direct' else GRAY
            lines.append(render_grid_row(
                [f'{ptr}{WHITE}{BOLD if is_sel else ""}{p["name"]}{RESET}', f'{vcol}{p["version"]}{RESET}', eco_badge(p['ecosystem']), scope_badge(p['scope']), f'{GRAY}{p["category"]}{RESET}'],
                widths, aligns, DARK_GRAY, indent, selected=is_sel
            ))
        lines.append(render_junction_line(widths, [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    is_exp = (sub_idx == len(entries) - 1)
    if is_exp:
        sel_line_idx = len(lines)
        selected_obj = ('export_eco', items)
    ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_exp else '  '
    exp_lbl = f'Export all ({len(items)} packages)' if is_all else f'Export {eco}/ ({len(items)} packages)'
    lines.append(render_full_span_row(
        f'{ptr}{YELLOW}{BOLD}[e] {exp_lbl} to .sbom CSV{RESET}',
        inner_w, DARK_GRAY, indent, bg=(BG_SEL if is_exp else '')
    ))

    if status_msg:
        ok, msg = status_msg
        lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{GREEN if ok else RED}{BOLD}■ {msg}{RESET}', inner_w, DARK_GRAY, indent))

    # Context preview strip
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    if selected_obj and selected_obj[0] == 'back':
        lines.append(render_full_span_row(f'{GRAY}Navigation:{RESET} {WHITE}Return to L0 Overview{RESET}', inner_w, DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{GRAY}Shortcuts:{RESET}  {CYAN}[Enter / b / Esc / ←: Back · /: Filter · m: Direct/All]{RESET}', inner_w, DARK_GRAY, indent))
    elif selected_obj and selected_obj[0] == 'pkg':
        p = selected_obj[1]
        lines.append(render_full_span_row(f'{GRAY}PURL:{RESET} {CYAN}{p["purl"]}{RESET}', inner_w, DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{GRAY}Path:{RESET} {GRAY}{p["location"]}{RESET}   {CYAN}[Enter: Inspect Package · b: Back]{RESET}', inner_w, DARK_GRAY, indent))
    else:
        lines.append(render_full_span_row(f'{GRAY}Action:{RESET} Export {WHITE}{len(items)}{RESET} packages in {ecol}{eco}/{RESET} as comma-separated .sbom', inner_w, DARK_GRAY, indent))
        lines.append(render_full_span_row(f'{GRAY}Keys:{RESET}   {CYAN}[/: Filter · m: Direct/All · b/Esc/←: Overview]{RESET}', inner_w, DARK_GRAY, indent))

    lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    return lines, sel_line_idx, entries


def render_export_checkpoint_view(
    telemetry: dict,
    layout: dict,
    export_scope: str,
    export_path: Path,
    view_pkgs: list,
    eco_only: str = None,
    checkpoint_btn: int = 0,
    editing_path: bool = False,
    edit_buf: str = '',
    indent: str = '  ',
):
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * layout (dict): Layout dict from compute_layout().
          * export_scope (str): Scope mode ('full', 'direct', or 'view').
          * export_path (Path): Destination file path to preview.
          * view_pkgs (list[dict]): Active filtered view packages (used if scope='view').
          * eco_only (str | None): Optional ecosystem lock when opened from L1.
          * checkpoint_btn (int): Focused button index (0=Yes, 1=Cancel, 2=Scope).
          * editing_path (bool): True while user edits destination filename inline.
          * edit_buf (str): Live filename text buffer when editing_path is True.
          * indent (str): Left margin spaces.
      - External Sources: Module constant CSV_FIELDS and active theme color globals.

    Objective:
      Compute the exact target package list for export_scope and render the L2
      confirmation checkpoint showing destination file, row count, per-ecosystem
      breakdown, CSV column list, sample row, and [Yes]/[No]/[Cycle Scope] buttons
      so no file is written without explicit operator review.

    Output:
      - Return (tuple[list[str], int, list[dict]]):
          (rendered_lines, sel_line_idx, targets) where targets is the exact list
          passed to export_sbom_csv() if the operator confirms.
      - Side Effects: None (pure rendering function; does not write to disk).

    Example Output:
      (
          ['  ╭────...────╮', '  │ Export .sbom CSV Checkpoint │ 842 rows │ ... │', ..., '  ╰────...──⬡─╯'],
          12,
          [{'name': 'node', 'version': '22.24.0', ...}, ...],
      )
    """
    # Step 1: Compute exact target package list and ecosystem counts for selected scope.
    inner_w = layout['inner_w']
    all_pkgs = telemetry['packages']
    if eco_only:
        base_all = [p for p in all_pkgs if p['ecosystem'] == eco_only]
    else:
        base_all = all_pkgs

    if export_scope == 'full':
        targets = base_all
        scope_desc = f'{WHITE}Full Inventory{RESET} ({len(targets)} packages — includes all system libraries for CVE scanning)'
    elif export_scope == 'direct':
        targets = [p for p in base_all if p['scope'] == 'direct']
        scope_desc = f'{GREEN}Direct / Relevant Only{RESET} ({len(targets)} packages — runtimes, containers, apps, manual installs)'
    else:
        targets = view_pkgs
        scope_desc = f'{CYAN}Current Filtered View{RESET} ({len(targets)} packages)'

    eco_counts = OrderedDict()
    for p in targets:
        eco_counts[p['ecosystem']] = eco_counts.get(p['ecosystem'], 0) + 1
    eco_summary = ' · '.join(f'{ECO_COLORS.get(e, WHITE)}{e}:{n}{RESET}' for e, n in eco_counts.items()) or f'{GRAY}none{RESET}'

    # Step 2: Render checkpoint metadata card, CSV schema preview, and confirmation buttons.
    lines = []
    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    title_ctx = f'{eco_only}/ ' if eco_only else ''
    lines.append(render_full_span_row(
        f'{BOLD}{YELLOW}Export {title_ctx}.sbom CSV Checkpoint{RESET}  {DARK_GRAY}│{RESET}  '
        f'{WHITE}{len(targets)} rows{RESET}  {DARK_GRAY}│{RESET}  {GRAY}s: Scope · f: Edit Path · Esc: Cancel{RESET}',
        inner_w, DARK_GRAY, indent
    ))
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))

    path_display = f'{YELLOW}{edit_buf}_{RESET} {GRAY}(Enter: Save · Esc: Cancel){RESET}' if editing_path else f'{WHITE}{export_path}{RESET}  {CYAN}[f: Edit]{RESET}'
    lines.append(render_full_span_row(f'{GRAY}Output File: {RESET}{path_display}', inner_w, DARK_GRAY, indent))
    lines.append(render_full_span_row(f'{GRAY}Scope:       {RESET}{scope_desc}', inner_w, DARK_GRAY, indent))
    lines.append(render_full_span_row(f'{GRAY}Ecosystems:  {RESET}{eco_summary}', inner_w, DARK_GRAY, indent))
    lines.append(render_full_span_row(f'{GRAY}Format:      {RESET}{GREEN}RFC 4180 CSV{RESET} {GRAY}(comma-separated, header row + PURL column){RESET}', inner_w, DARK_GRAY, indent))
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(f'{GRAY}CSV Columns: {RESET}{WHITE}{",".join(CSV_FIELDS)}{RESET}', inner_w, DARK_GRAY, indent))

    if targets:
        sample = targets[0]
        sample_row = f'{sample["name"]},{sample["version"]},{sample["ecosystem"]},{sample["category"]},{sample["scope"]},{sample["arch"]},{sample["purl"]},...'
        lines.append(render_full_span_row(f'{GRAY}Sample Row:  {RESET}{GRAY}{sample_row}{RESET}', inner_w, DARK_GRAY, indent))

    lines.append(render_full_span_row('', inner_w, DARK_GRAY, indent))
    btns = [
        (' Yes, Export .sbom (y) ', GREEN),
        (' No, Cancel (n) ',        RED),
        (' Cycle Scope (s) ',       CYAN),
    ]
    btn_parts = []
    for bi, (blbl, bcol) in enumerate(btns):
        if bi == checkpoint_btn and not editing_path:
            btn_parts.append(f'{BG_SEL}{BOLD}{bcol}[{blbl}]{RESET}')
        else:
            btn_parts.append(f'{DARK_GRAY}[{RESET}{GRAY}{blbl}{DARK_GRAY}]{RESET}')
    sel_line_idx = len(lines)
    lines.append(render_full_span_row('  ' + '   '.join(btn_parts), inner_w, DARK_GRAY, indent))
    lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    return lines, sel_line_idx, targets


################################################################################
# Interactive TUI Loop (L0 Overview -> L1 Focus -> L2 Export Checkpoint)
################################################################################

def sev_badge(sev: str) -> str:
    """
    Input:
      - Parameters:
          * sev (str): Audit severity tier ('CRITICAL', 'HIGH', 'MED', 'PASS',
            'INFO', or empty/other defaulting to 'INFO').
      - External Sources: Active theme color globals (RED, YELLOW, GREEN, CYAN, BOLD, RESET).

    Objective:
      Convert a severity string into a consistent 1-cell square glyph + short
      uppercase label with semantic color coding for the security audit table.

    Output:
      - Return (str): ANSI-styled badge string.
      - Side Effects: None (pure function).

    Example Output:
      '\\033[38;5;203m\\033[1m■ CRIT\\033[0m'  # sev='CRITICAL'
      '\\033[38;5;203m■ HIGH\\033[0m'          # sev='HIGH'
      '\\033[38;5;150m■ OK\\033[0m'            # sev='PASS'
    """
    s = (sev or 'INFO').upper()
    if s == 'CRITICAL': return f'{RED}{BOLD}■ CRIT{RESET}'
    if s == 'HIGH':     return f'{RED}■ HIGH{RESET}'
    if s == 'MED':      return f'{YELLOW}■ MED{RESET}'
    if s == 'PASS':     return f'{GREEN}■ OK{RESET}'
    return f'{CYAN}■ INFO{RESET}'


def compute_audit_layout(inner_w: int) -> dict:
    """
    Input:
      - Parameters:
          * inner_w (int): Exact inner box width inherited from compute_layout().
      - External Sources: None.

    Objective:
      Divide inner_w across the 5 security audit columns — fixed widths for SEV
      (8), SOURCE (10), and ACTION (14), splitting remaining width 56%/44%
      between FINDING (>= 20) and VERSION / SCOPE — so the audit box outer width
      matches the L0 SBOM box with zero visual jump on screen switches.

    Output:
      - Return (dict): 4-key layout dict ('headers', 'aligns', 'widths', 'inner_w').
      - Side Effects: None (pure function).

    Example Output:
      {
          'headers': ['FINDING', 'SEV', 'SOURCE', 'VERSION / SCOPE', 'ACTION'],
          'aligns': ['left', 'left', 'left', 'left', 'left'],
          'widths': [31, 8, 10, 25, 14],
          'inner_w': 102,
      }  # for inner_w=102
    """
    avail = inner_w - 14  # 5 cols * 2 padding + 4 internal separators
    w_sev = 8
    w_src = 10
    w_act = 14
    rem = max(34, avail - w_sev - w_src - w_act)
    w_find = max(20, int(rem * 0.56))
    w_ver = rem - w_find
    widths = [w_find, w_sev, w_src, w_ver, w_act]
    return {
        'headers': ['FINDING', 'SEV', 'SOURCE', 'VERSION / SCOPE', 'ACTION'],
        'aligns':  ['left', 'left', 'left', 'left', 'left'],
        'widths':  widths,
        'inner_w': inner_w,
    }


def render_security_audit_view(
    audit: dict,
    layout: dict,
    sub_idx: int = 0,
    interactive: bool = True,
    status_msg=None,
    indent: str = '  ',
):
    """
    Input:
      - Parameters:
          * audit (dict): Audit report dict from run_security_audit().
          * layout (dict): Base layout dict from compute_layout() (provides inner_w).
          * sub_idx (int): Selected row index in interactive mode (0 = '..' back).
          * interactive (bool): True includes '..' back row, [e] export bar,
            2-row detail preview, and pulsing ⬡/⬢; False appends HIGH/MED
            remediation hints and certifi mitigation notes inline for static CLI.
          * status_msg (tuple[bool, str] | None): Optional (ok, msg) status row.
          * indent (str): Left margin spaces.
      - External Sources: Active theme color globals.

    Objective:
      Render the L1 Security Audit table in 3 steps: severity summary banner +
      column headers, selectable finding rows, and interactive export/preview
      footer (or static remediation summary).

    Output:
      - Return (tuple[list[str], int, list[tuple]]):
          (rendered_lines, sel_line_idx, entries) where interactive entries are
          [('back', None), ('finding', f0), ..., ('export_audit', audit)].
      - Side Effects: None (pure rendering function).

    Example Output:
      (
          ['  ╭────...────╮', '  │ SECURITY AUDIT — fimbulvetr · 1 HIGH · 1 MED ... │', ..., '  ╰────...──⬡─╯'],
          6,
          [('back', None), ('finding', {'severity': 'HIGH', ...}), ('export_audit', {...})],
      )
    """
    # Step 1: Build severity summary banner and 5-column audit table header.
    inner_w = layout['inner_w']
    al = compute_audit_layout(inner_w)
    widths = al['widths']
    aligns = al['aligns']
    findings = audit.get('findings') or []
    counts = audit.get('counts') or {}
    lines = []
    sel_line_idx = 0

    sev_parts = []
    if counts.get('CRITICAL'):
        sev_parts.append(f'{RED}{BOLD}{counts["CRITICAL"]} CRIT{RESET}')
    sev_parts.append(f'{RED if counts.get("HIGH") else GREEN}{counts.get("HIGH", 0)} HIGH{RESET}')
    sev_parts.append(f'{YELLOW if counts.get("MED") else GRAY}{counts.get("MED", 0)} MED{RESET}')
    sev_parts.append(f'{CYAN}{counts.get("INFO", 0)} INFO{RESET}')
    osv_tag = f'{GREEN}OSV:{audit["osv_queries"]}{RESET}' if audit.get('osv_status') == 'ok' else f'{YELLOW}OSV:{audit.get("osv_status")}{RESET}'

    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    zt = audit.get('zero_trust')
    if zt:
        v_col = GREEN if zt['verdict'] == 'COMPLIANT' else (YELLOW if zt['verdict'] == 'WARN' else RED)
        lines.append(render_full_span_row(
            f'{BOLD}{CYAN}ZERO TRUST POSTURE{RESET} {GRAY}— {audit["host"]} · '
            f'{v_col}{BOLD}{zt["verdict"]} ({zt["score_pct"]}%){RESET}  {DARK_GRAY}│{RESET}  '
            + f' {DARK_GRAY}·{RESET} '.join(sev_parts)
            + f'  {DARK_GRAY}│{RESET}  {osv_tag} {GRAY}({audit["elapsed_s"]}s){RESET}',
            inner_w, DARK_GRAY, indent
        ))
        p_badges = []
        for pl in zt.get('pillars') or []:
            pc = GREEN if pl['status'] == 'PASS' else (YELLOW if pl['status'] == 'WARN' else RED)
            sym = '■' if pl['status'] == 'PASS' else ('▲' if pl['status'] == 'WARN' else '✖')
            p_badges.append(f'{GRAY}{pl["name"]}:{RESET} {pc}{sym} {pl["status"]}{RESET}')
        lines.append(render_full_span_row('  '.join(p_badges), inner_w, DARK_GRAY, indent))
    else:
        lines.append(render_full_span_row(
            f'{BOLD}{WHITE}SECURITY AUDIT{RESET} {GRAY}— {audit["host"]} · '
            + f' {DARK_GRAY}·{RESET} '.join(sev_parts)
            + f'  {DARK_GRAY}│{RESET}  {osv_tag} {GRAY}({audit["elapsed_s"]}s){RESET}',
            inner_w, DARK_GRAY, indent
        ))
    lines.append(render_junction_line([inner_w - 2], widths, '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_grid_row([f'{BOLD}{WHITE}{h}{RESET}' for h in al['headers']], widths, aligns, DARK_GRAY, indent))
    lines.append(render_junction_line(widths, widths, '├', '┤', '─', DARK_GRAY, indent))

    # Step 2: Render selectable '..' back row (interactive) and all finding rows.
    entries = ([('back', None)] if interactive else []) + [('finding', f) for f in findings] + ([('export_audit', audit)] if interactive else [])
    sub_idx = max(0, min(sub_idx, len(entries) - 1)) if entries else 0
    selected_obj = None

    if interactive:
        is_back = (sub_idx == 0)
        if is_back:
            sel_line_idx = len(lines)
            selected_obj = ('back', None)
        b_ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_back else '  '
        lines.append(render_grid_row(
            [f'{b_ptr}{CYAN}{BOLD}..{RESET}', f'{GRAY}Back to Overview{RESET}', '', '', ''],
            widths, aligns, DARK_GRAY, indent, selected=is_back
        ))

    offset = 1 if interactive else 0
    for idx, f in enumerate(findings):
        e_idx = idx + offset
        is_sel = (interactive and e_idx == sub_idx)
        if is_sel:
            sel_line_idx = len(lines)
            selected_obj = ('finding', f)
        ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_sel else ('  ' if interactive else '')
        tcol = RED if f['severity'] in ('CRITICAL', 'HIGH') else (YELLOW if f['severity'] == 'MED' else (GREEN if f['severity'] == 'PASS' else WHITE))
        ver_disp = f'{f["installed"]} -> {f["fixed"]}' if (f.get('fixed') and f['fixed'] not in ('-', '0 vulns', f['installed'])) else f.get('installed', '-')
        lines.append(render_grid_row(
            [
                f'{ptr}{tcol}{BOLD if is_sel else ""}{f["title"]}{RESET}',
                sev_badge(f['severity']),
                f'{GRAY}{f["source"]}{RESET}',
                f'{WHITE if f["severity"] in ("CRITICAL", "HIGH") else GRAY}{ver_disp}{RESET}',
                f'{CYAN if f["severity"] != "PASS" else GREEN}{f.get("action_short", "-")}{RESET}',
            ],
            widths, aligns, DARK_GRAY, indent, selected=is_sel
        ))

    lines.append(render_junction_line(widths, [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))

    # Step 3: Append export bar + preview strip (interactive) or inline remediations (static).
    if interactive:
        is_exp = (sub_idx == len(entries) - 1)
        if is_exp:
            sel_line_idx = len(lines)
            selected_obj = ('export_audit', audit)
        ptr = f'{CYAN}{BOLD}❯{RESET} ' if is_exp else '  '
        out_name = default_audit_path(audit['os']).name
        lines.append(render_full_span_row(
            f'{ptr}{YELLOW}{BOLD}[e] Export Security Report CSV{RESET}  '
            f'{GRAY}({len(findings)} findings -> {WHITE}{out_name}{GRAY})  {CYAN}[r: Re-run Scan]{RESET}',
            inner_w, DARK_GRAY, indent, bg=(BG_SEL if is_exp else '')
        ))

        if status_msg:
            ok, msg = status_msg
            lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
            lines.append(render_full_span_row(f'{GREEN if ok else RED}{BOLD}■ {msg}{RESET}', inner_w, DARK_GRAY, indent))

        lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
        if selected_obj and selected_obj[0] == 'back':
            lines.append(render_full_span_row(f'{GRAY}Navigation:{RESET} {WHITE}Return to L0 SBOM Overview{RESET}', inner_w, DARK_GRAY, indent))
            lines.append(render_full_span_row(f'{GRAY}Shortcuts:{RESET}  {CYAN}[Enter / b / Esc / ←: Back · r: Re-run Scan · e: Export CSV]{RESET}', inner_w, DARK_GRAY, indent))
        elif selected_obj and selected_obj[0] == 'finding':
            f = selected_obj[1]
            advs = ', '.join((f.get('advisories') or [])[:5]) or '-'
            lines.append(render_full_span_row(f'{GRAY}Advisories:{RESET} {YELLOW}{advs}{RESET}   {GRAY}Fix:{RESET} {GREEN}{f["remediation"]}{RESET}', inner_w, DARK_GRAY, indent))
            lines.append(render_full_span_row(f'{GRAY}Summary:{RESET}    {WHITE}{f["summary"]}{RESET}   {CYAN}[Enter: Details]{RESET}', inner_w, DARK_GRAY, indent))
        else:
            lines.append(render_full_span_row(f'{GRAY}Export:{RESET}     Write all {WHITE}{len(findings)}{RESET} audit findings to RFC 4180 CSV', inner_w, DARK_GRAY, indent))
            lines.append(render_full_span_row(f'{GRAY}Keys:{RESET}       {CYAN}[Enter / e: Export CSV · r: Rescan · b/Esc: Back]{RESET}', inner_w, DARK_GRAY, indent))
        lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    else:
        for f in findings:
            if f['severity'] in ('CRITICAL', 'HIGH', 'MED'):
                lines.append(render_full_span_row(
                    f'  {sev_badge(f["severity"])} {WHITE}{f["title"]}:{RESET} {GRAY}{f["remediation"]}{RESET}',
                    inner_w, DARK_GRAY, indent
                ))
        if audit.get('suppressed'):
            lines.append(render_full_span_row(f'{GRAY}Note: {audit["suppressed"][0]}{RESET}', inner_w, DARK_GRAY, indent))
        lines.append(render_full_span_row(
            f'{BOLD}{WHITE}Export:{RESET} {GRAY}run {CYAN}nbom --scan -e audit.csv{GRAY} (or press {CYAN}s{GRAY} interactively){RESET}',
            inner_w, DARK_GRAY, indent
        ))
        lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=False))

    return lines, sel_line_idx, entries


def render_finding_detail_view(f: dict, layout: dict, indent: str = '  '):
    """
    Input:
      - Parameters:
          * f (dict): Single 11-key audit finding dict from run_security_audit().
          * layout (dict): Base layout dict from compute_layout().
          * indent (str): Left margin spaces.
      - External Sources: Active theme color globals.

    Objective:
      Render the L2 Finding Deep-Dive card showing severity badge, title, source,
      component, installed vs. fixed/goal version, full advisory list, reference
      URL, word-wrapped Summary and Remediation paragraphs fitted to inner_w - 18,
      and a highlighted Back action row.

    Output:
      - Return (tuple[list[str], int]): (rendered_lines, sel_line_idx).
      - Side Effects: None (pure rendering function).

    Example Output:
      (
          ['  ╭────...────╮', '  │ ■ HIGH  curl (3 pkgs)  │  apt-sec │', ..., '  ╰────...──⬡─╯'],
          13,
      )
    """
    inner_w = layout['inner_w']
    lines = []
    lines.append(render_junction_line([], [inner_w - 2], '╭', '╮', '─', DARK_GRAY, indent))
    lines.append(render_full_span_row(
        f'{sev_badge(f["severity"])}  {BOLD}{WHITE}{f["title"]}{RESET}  {DARK_GRAY}│{RESET}  {GRAY}{f["source"]}{RESET}',
        inner_w, DARK_GRAY, indent
    ))
    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))

    wrap_w = max(44, inner_w - 18)
    meta_rows = [
        ('Component',  f'{WHITE}{f["component"]}{RESET}'),
        ('Installed',  f'{YELLOW if f["severity"] in ("CRITICAL", "HIGH", "MED") else WHITE}{f["installed"]}{RESET}'),
        ('Fixed / Goal', f'{GREEN}{f["fixed"]}{RESET}'),
        ('Advisories', f'{CYAN}{", ".join(f.get("advisories") or ["-"])}{RESET}'),
    ]
    if f.get('reference'):
        meta_rows.append(('Reference', f'{BLUE}{f["reference"]}{RESET}'))
    for lbl, val in meta_rows:
        lines.append(render_full_span_row(f'{GRAY}{lbl + ":":<14}{RESET}{val}', inner_w, DARK_GRAY, indent))

    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    for i, sln in enumerate(textwrap.wrap(f.get('summary') or '-', width=wrap_w)):
        pfx = f'{GRAY}{"Summary:":<14}{RESET}' if i == 0 else ' ' * 14
        lines.append(render_full_span_row(f'{pfx}{WHITE}{sln}{RESET}', inner_w, DARK_GRAY, indent))
    for i, rln in enumerate(textwrap.wrap(f.get('remediation') or '-', width=wrap_w)):
        pfx = f'{GRAY}{"Remediation:":<14}{RESET}' if i == 0 else ' ' * 14
        lines.append(render_full_span_row(f'{pfx}{GREEN}{BOLD if i == 0 else ""}{rln}{RESET}', inner_w, DARK_GRAY, indent))

    lines.append(render_junction_line([inner_w - 2], [inner_w - 2], '├', '┤', '─', DARK_GRAY, indent))
    sel_line_idx = len(lines)
    lines.append(render_full_span_row(
        f'{CYAN}{BOLD}❯ [ Enter / b / Esc: Back to Security Audit ]{RESET}',
        inner_w, DARK_GRAY, indent, bg=BG_SEL
    ))
    lines.append(render_junction_line([inner_w - 2], [], '╰', '╯', '─', DARK_GRAY, indent, sig=True, sig_animated=True))
    return lines, sel_line_idx


def build_breadcrumb(focus, eco_only=None):
    """
    Input:
      - Parameters:
          * focus (tuple | None): Active TUI screen state — None (L0 Overview),
            or ('eco', eco_name), ('pkg', pkg_dict), ('audit', None),
            ('finding', finding_dict), ('export', eco_or_none).
          * eco_only (str | None): Parent ecosystem retained when drilling from
            L1 ecosystem into L1 package or L2 export.
      - External Sources: Active theme color globals.

    Objective:
      Construct the ANSI-colored navigation trail shown in the top status bar so
      the operator always knows their current depth across L0 -> L1 -> L2 views.

    Output:
      - Return (str): Breadcrumb segments joined by ' ❯ '.
      - Side Effects: None (pure function).

    Example Output:
      'Overview'                              # focus=None (with ANSI color codes)
      'Overview ❯ apt/ ❯ openssl'             # focus=('pkg', {'name': 'openssl'}), eco_only='apt'
      'Overview ❯ Security Audit ❯ curl'      # focus=('finding', {'component': 'curl'})
    """
    crumbs = [f'{CYAN if focus is None else GRAY}Overview{RESET}']
    if focus is not None:
        ft, fval = focus
        if ft == 'eco':
            crumbs.append(f'{CYAN}{BOLD}{fval}/{RESET}')
        elif ft == 'pkg':
            if eco_only:
                crumbs.append(f'{GRAY}{eco_only}/{RESET}')
            crumbs.append(f'{CYAN}{BOLD}{fval["name"]}{RESET}')
        elif ft == 'audit':
            crumbs.append(f'{MAGENTA}{BOLD}Security Audit{RESET}')
        elif ft == 'finding':
            crumbs.append(f'{GRAY}Security Audit{RESET}')
            crumbs.append(f'{YELLOW}{BOLD}{fval["component"][:24]}{RESET}')
        elif ft == 'export':
            if eco_only:
                crumbs.append(f'{GRAY}{eco_only}/{RESET}')
            crumbs.append(f'{YELLOW}{BOLD}Export .sbom{RESET}')
    return f' {DARK_GRAY}❯{RESET} '.join(crumbs)


def run_interactive(
    telemetry: dict,
    direct_only: bool = False,
    initial_query: str = '',
    scan_dir: Path = None,
    initial_audit: dict = None,
    offline: bool = False,
):
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * direct_only (bool): Initial direct-only filter toggle.
          * initial_query (str): Starting substring filter from --filter.
          * scan_dir (Path | None): Project directory reused when user presses 'r'.
          * initial_audit (dict | None): Pre-computed audit report (when provided,
            opens L1 Security Audit screen immediately instead of L0 Overview).
          * offline (bool): True disables live OSV.dev HTTP queries during audits.
      - External Sources:
          * Raw keystrokes on sys.stdin TTY (cbreak mode via read_key_pulsed()).
          * Terminal size via shutil.get_terminal_size() and OS signals SIGINT/SIGTERM.
          * On-demand rescans (collect_sbom / run_security_audit) and confirmed
            CSV writes (export_sbom_csv / export_audit_csv).

    Objective:
      Run the full-screen alternate-buffer TUI event loop managing 6 states via
      `focus`:
        1. None                  -> L0 Overview (ecosystem folders + bottom actions)
        2. ('eco', name | 'all') -> L1 Ecosystem or unified All-Packages table
        3. ('pkg', pkg_dict)     -> L1 Single Package detail card
        4. ('audit', None)       -> L1 Security Audit findings table
        5. ('finding', f_dict)   -> L2 Single Audit Finding deep-dive
        6. ('export', eco|None)  -> L2 Export confirmation screen before disk write
      Saves termios settings before entering alternate screen and guarantees
      restoration via both signal handlers (SIGINT/SIGTERM) and try/finally.

    Output:
      - Return: None (exits cleanly when user presses 'q', 'Q', or Ctrl+C).
      - Side Effects:
          * Enters/exits alternate screen buffer (\\033[?1049h / \\033[?1049l),
            hides/restores cursor, and switches stdin to cbreak mode.
          * Writes .sbom / audit .csv files ONLY when explicitly confirmed by user.

    Example Output:
      None  # returns to caller after restoring original terminal screen & cursor;
            # on confirmed export writes e.g. '<cwd>/fimbulvetr_2026-12-19.sbom'.
    """
    # ------------------------------------------------------------------
    # Step 1: Initialize TUI navigation, filter, audit cache, and export state
    # ------------------------------------------------------------------
    focus          = ('audit', None) if initial_audit is not None else None
    parent_eco     = None
    last_audit     = initial_audit
    cursor_idx     = 0
    sub_idx        = 0
    scroll_offset  = 0
    collapsed      = set(DEFAULT_COLLAPSED)
    query          = initial_query
    searching      = False
    search_buf     = query
    export_scope   = 'full'  # 'full' | 'direct' | 'view'
    export_path    = default_export_path(telemetry['os'])
    checkpoint_btn = 0
    editing_path   = False
    edit_buf       = str(export_path)
    status_msg     = None
    show_help      = False
    recenter_pending = False
    recenter_cycle = 0
    force_clear    = False

    # ------------------------------------------------------------------
    # Step 2: Save terminal mode & install SIGINT/SIGTERM cleanup handlers
    # ------------------------------------------------------------------
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)

    def cleanup_term():
        """Input: closure fd/old_settings -> Objective: restore terminal mode, cursor, and primary screen -> Output: None."""
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            # Terminal may already be detached/closed on SIGHUP or SSH disconnect;
            # still attempt to emit cursor-restore and alt-screen exit sequences.
            pass
        sys.stdout.write('\033[?25h\033[?1049l')
        sys.stdout.flush()

    def sig_handler(signum, frame):
        """Input: OS signal -> Objective: restore terminal cleanly before exiting -> Output: exits with code 0."""
        cleanup_term()
        sys.exit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    def trigger_audit(force: bool = False, zero_trust: bool = False):
        """Input: force/zero_trust flags -> Objective: run or reuse security/Zero Trust audit with live spinner and switch to L1 audit view -> Output: updates focus/last_audit."""
        nonlocal last_audit, focus, sub_idx, scroll_offset, status_msg
        need_zt_upgrade = zero_trust and (last_audit is None or not last_audit.get('zero_trust'))
        if force or last_audit is None or need_zt_upgrade:
            use_zt = zero_trust or bool(last_audit and last_audit.get('zero_trust'))
            last_audit = run_with_spinner(
                'Running Zero Trust audit' if use_zt else 'Running security audit',
                run_security_audit,
                telemetry,
                offline=offline,
                zero_trust=use_zt,
                color=CYAN if use_zt else MAGENTA,
                clear_screen=True,
                progress=True,
            )
        focus = ('audit', None)
        sub_idx = 0
        scroll_offset = 0
        status_msg = None

    # ------------------------------------------------------------------
    # Step 3: Enter alternate screen and run render -> poll -> dispatch loop
    # ------------------------------------------------------------------
    try:
        sys.stdout.write('\033[?1049h\033[?25l')
        sys.stdout.flush()
        tty.setcbreak(fd)

        while True:
            # Step 3a: Build top bar breadcrumb and render active screen for current `focus`.
            term_cols, term_rows = shutil.get_terminal_size((108, 36))
            layout = compute_layout(term_cols)
            lines = []
            selected_line_idx = 0

            crumb = build_breadcrumb(focus, eco_only=parent_eco)
            if show_help:
                nav_help = 'Press ? / Esc / Enter to close help'
            elif focus is None:
                nav_help = '↑/↓ · v/V: Pg · Space: Fold · /: Filter · a: All · s: Security · e: Export · ?: Help · q: Quit'
            elif focus[0] == 'audit':
                nav_help = '↑/↓ · v/V: Pg · Enter: Details · e: Export CSV · r: Rescan · b/Esc: Back · ?: Help · q: Quit'
            elif focus[0] == 'finding':
                nav_help = 'Enter / b / Esc / ←: Back to Security Audit · ?: Help · q: Quit'
            else:
                nav_help = '↑/↓ · v/V: Pg · Enter: Open · /: Filter · a: All · s: Security · b/Esc: Back · ?: Help · q: Quit'
            lines.append(
                f'  {BOLD}{CYAN}nbom{RESET} {GRAY}v{VERSION}{RESET}  '
                f'{DARK_GRAY}│{RESET}  {crumb}  '
                f'{DARK_GRAY}│{RESET}  {GRAY}{nav_help}{RESET}'
            )
            if searching:
                lines.append(f'  {YELLOW}{BOLD}Filter:{RESET} {WHITE}{search_buf}_{RESET}  {GRAY}(Type to filter · Enter: Lock · Esc: Clear){RESET}')

            ov_entries = []
            eco_entries = []
            audit_entries = []
            pkg_actions = []
            export_targets = []

            if show_help:
                h_lines, h_sel = render_keymap_help_view(layout, indent='  ')
                selected_line_idx = len(lines) + h_sel
                lines.extend(h_lines)
            elif focus is None:
                tmp_entries = build_overview_entries(telemetry, direct_only, query, collapsed, interactive=True)
                cursor_idx = max(0, min(cursor_idx, len(tmp_entries) - 1)) if tmp_entries else 0
                c_lines, c_sel, ov_entries = render_overview_card(
                    telemetry, layout,
                    direct_only=direct_only, query=query, collapsed=collapsed,
                    cursor_idx=cursor_idx, interactive=True,
                    export_target=export_path, last_audit=last_audit, indent='  ',
                )
                selected_line_idx = len(lines) + c_sel
                lines.extend(c_lines)
                if status_msg:
                    ok, msg = status_msg
                    lines.append(f'  {GREEN if ok else RED}{BOLD}■ {msg}{RESET}')

            elif focus[0] == 'audit':
                f_lines, f_sel, audit_entries = render_security_audit_view(
                    last_audit, layout, sub_idx=sub_idx, interactive=True,
                    status_msg=status_msg, indent='  ',
                )
                selected_line_idx = len(lines) + f_sel
                lines.extend(f_lines)

            elif focus[0] == 'finding':
                f_lines, f_sel = render_finding_detail_view(focus[1], layout, indent='  ')
                selected_line_idx = len(lines) + f_sel
                lines.extend(f_lines)

            elif focus[0] == 'eco':
                f_lines, f_sel, eco_entries = render_focused_eco_view(
                    focus[1], telemetry, layout,
                    direct_only=direct_only, query=query, sub_idx=sub_idx,
                    status_msg=status_msg, indent='  ',
                )
                selected_line_idx = len(lines) + f_sel
                lines.extend(f_lines)

            elif focus[0] == 'pkg':
                f_lines, f_sel, pkg_actions = render_focused_pkg_view(
                    focus[1], layout, sub_idx=sub_idx, status_msg=status_msg, indent='  ',
                )
                selected_line_idx = len(lines) + f_sel
                lines.extend(f_lines)

            elif focus[0] == 'export':
                eco_only = focus[1]
                cur_view = filter_packages(telemetry['packages'], direct_only=direct_only, query=query, eco=eco_only)
                f_lines, f_sel, export_targets = render_export_checkpoint_view(
                    telemetry, layout,
                    export_scope=export_scope, export_path=export_path,
                    view_pkgs=cur_view, eco_only=eco_only,
                    checkpoint_btn=checkpoint_btn,
                    editing_path=editing_path, edit_buf=edit_buf,
                    indent='  ',
                )
                selected_line_idx = len(lines) + f_sel
                lines.extend(f_lines)

            lines.append(
                f'  {GREEN}■ DIRECT{RESET} {DARK_GRAY}·{RESET} '
                f'{GRAY}○ DEP{RESET}   '
                f'{DARK_GRAY}│{RESET}  {GRAY}Host: {telemetry["os"]["host"]} · '
                f'Scanned: {telemetry["collected_at"]} ({telemetry["elapsed_s"]}s){RESET}'
            )

            # Step 3b: Clamp scroll viewport around selected row and flush frame to stdout.
            avail_rows = max(6, term_rows - 1)
            page_step = max(5, avail_rows - 8)
            half_step = max(3, page_step // 2)
            if recenter_pending:
                scroll_offset = recenter_scroll(selected_line_idx, len(lines), avail_rows, recenter_cycle - 1)
                recenter_pending = False
            else:
                if selected_line_idx < scroll_offset + 2:
                    scroll_offset = max(0, selected_line_idx - 2)
                elif selected_line_idx >= scroll_offset + avail_rows - 4:
                    scroll_offset = max(0, selected_line_idx - avail_rows + 5)
                scroll_offset = max(0, min(scroll_offset, max(0, len(lines) - avail_rows)))

            visible = lines[scroll_offset:scroll_offset + avail_rows]
            buf = ['\033[2J\033[H' if force_clear else '\033[H']
            force_clear = False
            for ln in visible:
                buf.append(f'{ln}\033[K\r\n')
            buf.append('\033[J')
            sys.stdout.write(''.join(buf))
            sys.stdout.flush()

            # Step 3c: Wait for next keystroke/resize while pulsing bottom-right ⬡/⬢ cell.
            marker_pos = find_ncrush_marker(visible)
            braille_pos = find_ncrush_braille(visible)
            key = read_key_pulsed(timeout=0.5, marker_pos=marker_pos, term_size=(term_cols, term_rows), braille_pos=braille_pos)
            if key is None or key == 'RESIZE':
                continue
            if key == 'CTRL_C':
                break
            if key == 'CTRL_L':
                recenter_cycle = (recenter_cycle + 1) if recenter_cycle else 1
                recenter_pending = True
                force_clear = True
                continue
            recenter_cycle = 0

            if show_help:
                if key in ('?', 'ESC', 'ENTER', 'SPACE', 'q', 'Q', 'b', 'B', 'BACKSPACE'):
                    show_help = False
                continue

            # Step 3d: Dispatch keystroke to active modal/screen handler (priority order):
            #   1. Inline Search Input   2. Export Path Edit   3. L2 Finding Detail
            #   4. L1 Security Audit     5. L2 Export Confirm  6. L1 Package Detail
            #   7. L1 Ecosystem / All    8. L0 Overview
            # Handler 1: Inline Search Input Mode (live filter updates on each char).
            if searching:
                if key == 'ESC':
                    searching = False
                    search_buf = ''
                    query = ''
                    cursor_idx = 0
                    sub_idx = 0
                elif key == 'ENTER':
                    searching = False
                    query = search_buf
                    cursor_idx = 0
                    sub_idx = 0
                elif key == 'BACKSPACE':
                    search_buf = search_buf[:-1]
                    query = search_buf
                    cursor_idx = 0
                    sub_idx = 0
                elif len(key) == 1 and key.isprintable():
                    search_buf += key
                    query = search_buf
                    cursor_idx = 0
                    sub_idx = 0
                continue

            # Handler 2: Inline Export Filename Edit Mode (appends .sbom if missing).
            if focus is not None and focus[0] == 'export' and editing_path:
                if key == 'ESC':
                    editing_path = False
                elif key == 'ENTER':
                    if edit_buf.strip():
                        p_new = Path(edit_buf.strip()).expanduser()
                        if p_new.suffix.lower() not in ('.sbom', '.csv'):
                            p_new = Path(str(p_new) + '.sbom')
                        export_path = p_new
                    editing_path = False
                elif key == 'BACKSPACE':
                    edit_buf = edit_buf[:-1]
                elif len(key) == 1 and key.isprintable():
                    edit_buf += key
                continue

            if key == '?' and not (focus is not None and focus[0] == 'export'):
                show_help = True
                continue

            # Handler 3: L2 Finding Deep-Dive (any confirm/back key returns to L1 Audit).
            if focus is not None and focus[0] == 'finding':
                if key in ('q', 'Q'):
                    break
                elif key in ('ENTER', 'SPACE', 'ESC', 'BACKSPACE', 'LEFT', 'b', 'B'):
                    focus = ('audit', None)
                    scroll_offset = 0
                continue

            # Handler 4: L1 Security Audit View (navigate findings, rescan, or export CSV).
            if focus is not None and focus[0] == 'audit':
                if key in ('q', 'Q'):
                    break
                elif key in ('b', 'B', 'ESC', 'BACKSPACE', 'LEFT'):
                    focus = None
                    sub_idx = 0
                    scroll_offset = 0
                    status_msg = None
                elif key in ('r', 'R'):
                    trigger_audit(force=True)
                elif key in ('e', 'E'):
                    out_p = default_audit_path(telemetry['os'])
                    ok, saved, cnt = export_audit_csv(last_audit, out_p)
                    status_msg = (True, f'Exported {cnt} findings -> {saved}') if ok else (False, f'Export failed: {cnt}')
                elif key in ('UP', 'k', 'CTRL_P'):
                    sub_idx = max(0, sub_idx - 1)
                    status_msg = None
                elif key in ('DOWN', 'j', 'CTRL_N'):
                    sub_idx = min(max(0, len(audit_entries) - 1), sub_idx + 1)
                    status_msg = None
                elif key in ('PGUP', 'V', 'ALT_V', 'CTRL_B'):
                    sub_idx = max(0, sub_idx - page_step)
                elif key in ('PGDN', 'v', 'CTRL_V', 'CTRL_F'):
                    sub_idx = min(max(0, len(audit_entries) - 1), sub_idx + page_step)
                elif key in ('u', 'CTRL_U'):
                    sub_idx = max(0, sub_idx - half_step)
                elif key in ('d', 'CTRL_D'):
                    sub_idx = min(max(0, len(audit_entries) - 1), sub_idx + half_step)
                elif key in ('HOME', 'g', '<'):
                    sub_idx = 0
                elif key in ('END', 'G', '>'):
                    sub_idx = max(0, len(audit_entries) - 1)
                elif key in ('ENTER', 'SPACE') and audit_entries:
                    etype, eobj = audit_entries[sub_idx]
                    if etype == 'back':
                        focus = None
                        sub_idx = 0
                        scroll_offset = 0
                        status_msg = None
                    elif etype == 'finding':
                        focus = ('finding', eobj)
                        scroll_offset = 0
                    elif etype == 'export_audit':
                        out_p = default_audit_path(telemetry['os'])
                        ok, saved, cnt = export_audit_csv(last_audit, out_p)
                        status_msg = (True, f'Exported {cnt} findings -> {saved}') if ok else (False, f'Export failed: {cnt}')
                continue

            # Handler 5: L2 Export Checkpoint (cycle scope, edit path, or write CSV atomically).
            if focus is not None and focus[0] == 'export':
                if key in ('LEFT', 'UP', 'h', 'k'):
                    checkpoint_btn = (checkpoint_btn - 1) % 3
                elif key in ('RIGHT', 'DOWN', 'l', 'j', '\t'):
                    checkpoint_btn = (checkpoint_btn + 1) % 3
                elif key in ('s', 'S'):
                    scopes = ('full', 'direct', 'view')
                    export_scope = scopes[(scopes.index(export_scope) + 1) % 3]
                elif key in ('f', 'F'):
                    editing_path = True
                    edit_buf = str(export_path)
                elif key in ('n', 'N', 'b', 'B', 'ESC', 'BACKSPACE'):
                    focus = ('eco', parent_eco) if parent_eco else None
                    scroll_offset = 0
                elif key in ('q', 'Q'):
                    break
                elif key in ('y', 'Y') or (key in ('ENTER', 'SPACE') and checkpoint_btn == 0):
                    ok, saved_path, info = export_sbom_csv(export_targets, export_path)
                    if ok:
                        status_msg = (True, f'Exported {info} packages -> {saved_path}')
                    else:
                        status_msg = (False, f'Export failed ({saved_path}): {info}')
                    focus = ('eco', parent_eco) if parent_eco else None
                    scroll_offset = 0
                elif key in ('ENTER', 'SPACE') and checkpoint_btn == 1:
                    focus = ('eco', parent_eco) if parent_eco else None
                    scroll_offset = 0
                elif key in ('ENTER', 'SPACE') and checkpoint_btn == 2:
                    scopes = ('full', 'direct', 'view')
                    export_scope = scopes[(scopes.index(export_scope) + 1) % 3]
                continue

            # Handler 6: L1 Focused Package View (export ecosystem/full or step back).
            if focus is not None and focus[0] == 'pkg':
                if key in ('q', 'Q'):
                    break
                elif key in ('ESC', 'BACKSPACE', 'LEFT', 'b', 'B'):
                    focus = ('eco', parent_eco) if parent_eco else None
                    sub_idx = 0
                    scroll_offset = 0
                elif key in ('a', 'A'):
                    direct_only = False
                    parent_eco = 'all'
                    focus = ('eco', 'all')
                    sub_idx = 0
                    scroll_offset = 0
                elif key in ('s', 'S'):
                    trigger_audit(force=False)
                elif key in ('UP', 'k', 'CTRL_P'):
                    sub_idx = max(0, sub_idx - 1)
                elif key in ('DOWN', 'j', 'CTRL_N'):
                    sub_idx = min(len(pkg_actions) - 1, sub_idx + 1)
                elif key in ('HOME', 'g', '<'):
                    sub_idx = 0
                elif key in ('END', 'G', '>'):
                    sub_idx = max(0, len(pkg_actions) - 1)
                elif key in ('ENTER', 'SPACE') and pkg_actions:
                    ak = pkg_actions[sub_idx][0]
                    if ak == 'back':
                        focus = ('eco', parent_eco) if parent_eco else None
                        sub_idx = 0
                        scroll_offset = 0
                    elif ak == 'export_eco':
                        eco_name = focus[1]['ecosystem']
                        export_path = default_export_path(telemetry['os']).with_name(
                            f'{telemetry["os"]["host"]}_{eco_name}_{datetime.now().strftime("%Y-%m-%d")}.sbom'
                        )
                        focus = ('export', eco_name)
                        checkpoint_btn = 0
                        scroll_offset = 0
                    elif ak == 'export_full':
                        export_path = default_export_path(telemetry['os'])
                        focus = ('export', None)
                        checkpoint_btn = 0
                        scroll_offset = 0
                continue

            # Handler 7: L1 Focused Ecosystem / All View (filter, toggle scope, drill into pkg).
            if focus is not None and focus[0] == 'eco':
                if key in ('q', 'Q'):
                    break
                elif key in ('b', 'B'):
                    focus = None
                    parent_eco = None
                    sub_idx = 0
                    scroll_offset = 0
                elif key in ('ESC', 'BACKSPACE', 'LEFT'):
                    if query:
                        query = ''
                        search_buf = ''
                        sub_idx = 0
                    else:
                        focus = None
                        parent_eco = None
                        sub_idx = 0
                        scroll_offset = 0
                elif key == '/':
                    searching = True
                    search_buf = query
                elif key in ('a', 'A'):
                    direct_only = False
                    parent_eco = 'all'
                    focus = ('eco', 'all')
                    sub_idx = 0
                    scroll_offset = 0
                elif key in ('s', 'S'):
                    trigger_audit(force=False)
                elif key in ('m', 'M'):
                    direct_only = not direct_only
                    sub_idx = 0
                elif key in ('e', 'E'):
                    eco_name = focus[1]
                    if eco_name == 'all':
                        export_path = default_export_path(telemetry['os'])
                        focus = ('export', None)
                    else:
                        export_path = default_export_path(telemetry['os']).with_name(
                            f'{telemetry["os"]["host"]}_{eco_name}_{datetime.now().strftime("%Y-%m-%d")}.sbom'
                        )
                        focus = ('export', eco_name)
                    checkpoint_btn = 0
                    scroll_offset = 0
                elif key in ('UP', 'k', 'CTRL_P'):
                    sub_idx = max(0, sub_idx - 1)
                elif key in ('DOWN', 'j', 'CTRL_N'):
                    sub_idx = min(max(0, len(eco_entries) - 1), sub_idx + 1)
                elif key in ('PGUP', 'V', 'ALT_V', 'CTRL_B'):
                    sub_idx = max(0, sub_idx - page_step)
                elif key in ('PGDN', 'v', 'CTRL_V', 'CTRL_F'):
                    sub_idx = min(max(0, len(eco_entries) - 1), sub_idx + page_step)
                elif key in ('u', 'CTRL_U'):
                    sub_idx = max(0, sub_idx - half_step)
                elif key in ('d', 'CTRL_D'):
                    sub_idx = min(max(0, len(eco_entries) - 1), sub_idx + half_step)
                elif key in ('HOME', 'g', '<'):
                    sub_idx = 0
                elif key in ('END', 'G', '>'):
                    sub_idx = max(0, len(eco_entries) - 1)
                elif key in ('ENTER', 'SPACE') and eco_entries:
                    etype, eobj = eco_entries[sub_idx]
                    if etype == 'back':
                        focus = None
                        parent_eco = None
                        sub_idx = 0
                        scroll_offset = 0
                    elif etype == 'pkg':
                        parent_eco = focus[1]
                        focus = ('pkg', eobj)
                        sub_idx = 0
                        scroll_offset = 0
                    elif etype == 'export_eco':
                        eco_name = focus[1]
                        if eco_name == 'all':
                            export_path = default_export_path(telemetry['os'])
                            focus = ('export', None)
                        else:
                            export_path = default_export_path(telemetry['os']).with_name(
                                f'{telemetry["os"]["host"]}_{eco_name}_{datetime.now().strftime("%Y-%m-%d")}.sbom'
                            )
                            focus = ('export', eco_name)
                        checkpoint_btn = 0
                        scroll_offset = 0
                continue

            # Handler 8: L0 Overview (fold/expand folders, open L1/L2 views, rescan host).
            if key in ('q', 'Q'):
                break
            elif key == 'ESC' and query:
                query = ''
                search_buf = ''
                cursor_idx = 0
            elif key == '/':
                searching = True
                search_buf = query
            elif key in ('a', 'A'):
                direct_only = False
                parent_eco = 'all'
                focus = ('eco', 'all')
                sub_idx = 0
                scroll_offset = 0
                status_msg = None
            elif key in ('s', 'S'):
                trigger_audit(force=False)
            elif key in ('z', 'Z'):
                trigger_audit(force=False, zero_trust=True)
            elif key in ('m', 'M'):
                direct_only = not direct_only
                cursor_idx = 0
                status_msg = None
            elif key in ('e', 'E'):
                parent_eco = None
                export_path = default_export_path(telemetry['os'])
                focus = ('export', None)
                checkpoint_btn = 0
                scroll_offset = 0
            elif key in ('r', 'R'):
                telemetry = run_with_spinner(
                    'Rescanning host inventory',
                    collect_sbom,
                    scan_dir=scan_dir,
                    clear_screen=True,
                    progress=True,
                )
                status_msg = (True, f'Rescanned {len(telemetry["packages"])} packages in {telemetry["elapsed_s"]}s')
            elif key in ('UP', 'k', 'CTRL_P'):
                cursor_idx = max(0, cursor_idx - 1)
                status_msg = None
            elif key in ('DOWN', 'j', 'CTRL_N'):
                cursor_idx = min(max(0, len(ov_entries) - 1), cursor_idx + 1)
                status_msg = None
            elif key in ('PGUP', 'V', 'ALT_V', 'CTRL_B'):
                cursor_idx = max(0, cursor_idx - page_step)
            elif key in ('PGDN', 'v', 'CTRL_V', 'CTRL_F'):
                cursor_idx = min(max(0, len(ov_entries) - 1), cursor_idx + page_step)
            elif key in ('u', 'CTRL_U'):
                cursor_idx = max(0, cursor_idx - half_step)
            elif key in ('d', 'CTRL_D'):
                cursor_idx = min(max(0, len(ov_entries) - 1), cursor_idx + half_step)
            elif key in ('HOME', 'g', '<'):
                cursor_idx = 0
            elif key in ('END', 'G', '>'):
                cursor_idx = max(0, len(ov_entries) - 1)
            elif key in ('SPACE', 'LEFT', 'RIGHT') and ov_entries:
                etype, eobj, _ = ov_entries[cursor_idx]
                if etype == 'folder':
                    eco = eobj['eco']
                    if key == 'LEFT':
                        collapsed.add(eco)
                    elif key == 'RIGHT':
                        collapsed.discard(eco)
                    else:
                        if eco in collapsed:
                            collapsed.remove(eco)
                        else:
                            collapsed.add(eco)
            elif key == 'ENTER' and ov_entries:
                etype, eobj, _ = ov_entries[cursor_idx]
                if etype == 'folder':
                    parent_eco = eobj['eco']
                    focus = ('eco', eobj['eco'])
                    sub_idx = 0
                    scroll_offset = 0
                elif etype == 'all_pkgs':
                    direct_only = False
                    parent_eco = 'all'
                    focus = ('eco', 'all')
                    sub_idx = 0
                    scroll_offset = 0
                elif etype == 'audit':
                    trigger_audit(force=False)
                elif etype == 'pkg':
                    parent_eco = None
                    focus = ('pkg', eobj)
                    sub_idx = 0
                    scroll_offset = 0
                elif etype == 'export':
                    parent_eco = None
                    export_path = default_export_path(telemetry['os'])
                    focus = ('export', None)
                    checkpoint_btn = 0
                    scroll_offset = 0

    finally:
        cleanup_term()


def render_static(telemetry: dict, direct_only: bool = False, query: str = ''):
    """
    Input:
      - Parameters:
          * telemetry (dict): Host SBOM payload from collect_sbom().
          * direct_only (bool): True restricts table rows to direct packages.
          * query (str): Optional case-insensitive substring filter.
      - External Sources:
          * sys.stdout.isatty() and shutil.get_terminal_size((108, 36)).

    Objective:
      Render the non-interactive L0 SBOM overview box (using 108-col minimum
      when stdout is piped) and print it with surrounding blank lines to stdout.

    Output:
      - Return: None.
      - Side Effects: Prints static ncrush table lines directly to sys.stdout.

    Example Output:
      # Printed to stdout:
      #  ╭──────────────────────────────────────────────────────╮
      #  │ NBOM — fimbulvetr (ubuntu 26.04 · x86_64) · 842 pkgs │
      #  ├──────────────────┬─────────┬───────────┬───────┬─────┤
      #  ...
      #  ╰────────────────────────────────────────────────────⬡─╯
    """
    term_cols = shutil.get_terminal_size((108, 36)).columns if sys.stdout.isatty() else 108
    layout = compute_layout(max(108, term_cols) if not sys.stdout.isatty() else term_cols)
    lines, _, _ = render_overview_card(
        telemetry, layout,
        direct_only=direct_only, query=query,
        interactive=False, indent=' ',
    )
    print()
    for ln in lines:
        print(ln)
    print()


def render_audit_static(audit: dict):
    """
    Input:
      - Parameters:
          * audit (dict): Security audit payload from run_security_audit().
      - External Sources:
          * sys.stdout.isatty() and shutil.get_terminal_size((108, 36)).

    Objective:
      Render the non-interactive security audit box (including inline HIGH/MED
      remediation commands and certifi mitigation notes) and print it to stdout.

    Output:
      - Return: None.
      - Side Effects: Prints static ncrush audit table directly to sys.stdout.

    Example Output:
      # Printed to stdout:
      #  ╭──────────────────────────────────────────────────────────────╮
      #  │ SECURITY AUDIT — fimbulvetr · 0 HIGH · 0 MED · 3 INFO        │
      #  ...
      #  ╰────────────────────────────────────────────────────────────⬡─╯
    """
    term_cols = shutil.get_terminal_size((108, 36)).columns if sys.stdout.isatty() else 108
    layout = compute_layout(max(108, term_cols) if not sys.stdout.isatty() else term_cols)
    lines, _, _ = render_security_audit_view(audit, layout, interactive=False, indent=' ')
    print()
    for ln in lines:
        print(ln)
    print()


################################################################################
# CLI Entrypoint
################################################################################

def build_parser() -> argparse.ArgumentParser:
    """
    Input:
      - Parameters: None.
      - External Sources: Module constant VERSION (for -v/--version string).

    Objective:
      Define the CLI flag schema for nbom: -s/--static, --scan/--audit,
      --offline, -e/--export [FILE], --direct, --ecosystem, --filter,
      --scan-dir, --json, and -v/--version.

    Output:
      - Return (argparse.ArgumentParser): Configured ArgumentParser instance.
      - Side Effects: None (pure factory).

    Example Output:
      ArgumentParser(prog='nbom', ...)
      # parse_args(['--scan', '--offline', '-s']) ->
      # Namespace(static=True, scan=True, offline=True, export=None, direct=False, ecosystem='', filter='', scan_dir='', json=False)
    """
    p = argparse.ArgumentParser(
        prog='nbom',
        description='Host Software Bill of Materials explorer, security auditor & CSV .sbom exporter (ncrush UIUX).',
    )
    p.add_argument('-s', '--static', action='store_true', help='Print static ncrush table report and exit')
    p.add_argument('--scan', '--audit', dest='scan', action='store_true', help='Run live security audit (OSV.dev + APT security + runtime stale libs + AI/MCP hygiene)')
    p.add_argument('-z', '--zero-trust', dest='zero_trust', action='store_true', help='Run 5-pillar Zero Trust posture audit (runtime, supply chain, identity, network, workload)')
    p.add_argument('--offline', action='store_true', help='Skip live OSV.dev network queries during --scan / -z audit')
    p.add_argument(
        '-e', '--export',
        nargs='?', const='AUTO', default=None, metavar='FILE',
        help='Export comma-separated .sbom (or security audit .csv when combined with --scan)',
    )
    p.add_argument('--direct', action='store_true', help='Limit view/export to direct/relevant packages (exclude auto-deps)')
    p.add_argument('--ecosystem', default='', help='Comma-separated ecosystems to include (e.g. runtime,docker,npm,pypi,apt,snap,binary)')
    p.add_argument('--filter', default='', help='Substring filter on package name, version, category, or PURL')
    p.add_argument('--scan-dir', default='', help='Also scan a project directory for lockfiles (package-lock.json, requirements.txt, go.mod)')
    p.add_argument('--json', action='store_true', help='Output full SBOM (or security audit with --scan) as JSON to stdout')
    p.add_argument('-v', '--version', action='version', version=f'nbom v{VERSION}')
    return p


def main():
    """
    Input:
      - Parameters: None.
      - External Sources:
          * Command-line arguments: sys.argv[1:] parsed by build_parser().
          * Terminal capabilities: sys.stdout.isatty() and OSC 11 / env theme.
          * Host SBOM collectors via collect_sbom() and optional audit via
            run_security_audit() (OSV.dev HTTP only when --scan without --offline).

    Objective:
      Execute the complete CLI pipeline in 4 steps:
        1. Parse flags; apply adaptive light/dark theme unless --json is set
           (so JSON stdout is never polluted by TTY probe sequences).
        2. Collect host SBOM inventory (with live Braille progress bar on TTYs)
           and apply --direct / --filter predicates.
        3. If --scan is set, run security audit and dispatch to --json, -e CSV
           export, static table, or interactive TUI.
        4. Otherwise dispatch SBOM inventory to --json, -e .sbom CSV export,
           static table, or interactive TUI.

    Output:
      - Return (int): Process exit code — 0 on success, 1 on CSV export failure
        (argparse exits 2 on invalid CLI usage; -v/--version exits 0).
      - Side Effects: Writes JSON, static tables, or TUI frames to stdout;
        writes error messages to stderr; writes CSV files ONLY when -e/--export
        or interactive export confirmation is used.

    Example Output:
      0  # normal exit (e.g. `nbom --version` prints 'nbom v1.2.0' and exits 0;
         # `nbom --ecosystem runtime --json` prints JSON payload and exits 0)
      1  # export failure (prints 'ERROR: Failed to export ...' to stderr)
    """
    # Step 1: Parse CLI flags and initialize light/dark theme (never probe TTY in --json mode).
    args = build_parser().parse_args()
    if not args.json:
        apply_ncrush_theme()
    eco_filter = {e.strip().lower() for e in args.ecosystem.split(',') if e.strip()} if args.ecosystem else None
    scan_dir = Path(args.scan_dir).expanduser().resolve() if args.scan_dir else None

    # Step 2: Collect host SBOM across requested ecosystems and apply CLI filters.
    show_scan = sys.stdout.isatty() and not args.json
    telemetry = run_with_spinner(
        'Scanning host inventory',
        collect_sbom,
        ecosystems_filter=eco_filter,
        scan_dir=scan_dir,
        clear_screen=False,
        enabled=show_scan,
        progress=True,
    )

    filtered = filter_packages(telemetry['packages'], direct_only=args.direct, query=args.filter)

    # Step 3: Security Audit or Zero Trust Posture mode (--scan / -z) -> JSON / CSV / static / TUI.
    if args.scan or args.zero_trust:
        audit = run_with_spinner(
            'Running Zero Trust audit' if args.zero_trust else 'Running security audit',
            run_security_audit,
            telemetry,
            offline=args.offline,
            zero_trust=args.zero_trust,
            color=CYAN if args.zero_trust else MAGENTA,
            clear_screen=False,
            enabled=show_scan,
            progress=True,
        )
        if args.json:
            print(json.dumps(audit, indent=2))
            return 0
        if args.export is not None:
            out_p = default_audit_path(telemetry['os']) if args.export == 'AUTO' else Path(args.export).expanduser()
            ok, saved, cnt = export_audit_csv(audit, out_p)
            if not ok:
                print(f'ERROR: Failed to export {saved}: {cnt}', file=sys.stderr)
                return 1
            print(f'{GREEN}■ Exported {cnt} security findings{RESET} -> {WHITE}{saved}{RESET}')
            return 0
        if args.static or not sys.stdout.isatty():
            render_audit_static(audit)
            return 0
        run_interactive(telemetry, direct_only=args.direct, initial_query=args.filter, scan_dir=scan_dir, initial_audit=audit, offline=args.offline)
        return 0

    # Step 4: Standard SBOM Inventory mode -> JSON / CSV / static / TUI.
    if args.json:
        payload = {**telemetry, 'packages': filtered, 'count': len(filtered)}
        print(json.dumps(payload, indent=2))
        return 0

    if args.export is not None:
        out_path = default_export_path(telemetry['os']) if args.export == 'AUTO' else Path(args.export).expanduser()
        ok, saved, info = export_sbom_csv(filtered, out_path)
        if not ok:
            print(f'ERROR: Failed to export {saved}: {info}', file=sys.stderr)
            return 1
        print(f'{GREEN}■ Exported {info} packages{RESET} ({GRAY}{len({p["ecosystem"] for p in filtered})} ecosystems{RESET}) -> {WHITE}{saved}{RESET}')
        return 0

    if args.static or not sys.stdout.isatty():
        render_static(telemetry, direct_only=args.direct, query=args.filter)
        return 0

    run_interactive(telemetry, direct_only=args.direct, initial_query=args.filter, scan_dir=scan_dir, offline=args.offline)
    return 0


if __name__ == '__main__':
    sys.exit(main())
