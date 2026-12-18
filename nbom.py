#!/usr/bin/env python3
################################################################################
# nbom — Host Software Bill of Materials TUI/CLI & CSV Exporter (ncrush UIUX)
# Version: 1.1.2
################################################################################

VERSION = "1.1.2"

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

ANSI_RE = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
SPINNER_FRAMES = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
SEMVER_RE = re.compile(r'(?:v|version\s+)?(\d+\.\d+(?:\.\d+)?(?:[-+~._][A-Za-z0-9.+-]+)?)', re.I)
SCRIPT_VER_RE = re.compile(r'''^\s*(?:__version__|VERSION)\s*=\s*['"]([^'"]+)['"]''')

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

SEV_RANK = {'CRITICAL': 0, 'HIGH': 1, 'MED': 2, 'INFO': 3, 'PASS': 4}

ECOSYSTEM_ORDER = ('runtime', 'docker', 'npm', 'pypi', 'snap', 'flatpak', 'binary', 'lockfile', 'apt', 'rpm', 'pacman', 'brew', 'cargo')
DEFAULT_COLLAPSED = set(ECOSYSTEM_ORDER)
ECO_COLORS = {}


def supports_truecolor() -> bool:
    """True when terminal supports 24-bit SGR (38;2;r;g;b); False on macOS Terminal.app / 256-color TTYs."""
    if os.environ.get('TERM_PROGRAM') == 'Apple_Terminal' or os.environ.get('TERM', '') in ('', 'dumb'):
        return False
    ct = os.environ.get('COLORTERM', '').lower()
    if ct in ('truecolor', '24bit'):
        return True
    return os.environ.get('TERM_PROGRAM', '') in (
        'iTerm.app', 'WezTerm', 'vscode', 'ghostty', 'Alacritty', 'kitty', 'Hyper',
    )


def _parse_osc11_lum(resp: str):
    m = re.search(r'rgb:([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)', resp)
    if not m:
        return None
    r, g, b = (int(ch, 16) / max(1, (16 ** len(ch)) - 1) for ch in m.groups())
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def detect_terminal_theme(timeout: float = 0.12) -> str:
    """Auto-detect light vs dark via NCRUSH_THEME, live OSC 11 (tmux/screen aware), and COLORFGBG."""
    forced = os.environ.get('NCRUSH_THEME', '').strip().lower()
    if forced in ('dark', 'light'):
        return forced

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
                pass
            finally:
                if old is not None:
                    try:
                        termios.tcsetattr(in_fd, termios.TCSANOW, old)
                    except Exception:
                        pass
                if close_fd:
                    try:
                        os.close(in_fd)
                    except OSError:
                        pass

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


apply_ncrush_theme('dark')


def char_width(ch: str) -> int:
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1


def vis_len(s: str) -> int:
    return sum(char_width(c) for c in ANSI_RE.sub('', s))


def truncate_ansi(text: str, max_w: int) -> str:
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


def ncrush_sig(t: float = None, animated: bool = True, truecolor: bool = None) -> str:
    """Signature ncrush bottom-right ⬡/⬢ marker (border-toned nhex.c sigmoid pulse; 24-bit or 256-color)."""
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

    if sig and len(chars) >= 3 and chars[-2] == fill_ch:
        body = f'{"".join(chars[:-2])}{RESET}{ncrush_sig(animated=sig_animated)}{col}{chars[-1]}'
    else:
        body = ''.join(chars)
    return f'{indent}{col}{left_ch}{body}{right_ch}{RESET}'


def render_full_span_row(text: str, total_inner_w: int, col=None, indent='  ', bg: str = '') -> str:
    if col is None:
        col = DARK_GRAY
    padded = pad_cell(text, max(0, total_inner_w - 2), 'left', bg=bg)
    return f'{indent}{col}│{RESET}{bg} {padded} {RESET if bg else ""}{col}│{RESET}'


def render_grid_row(cells, widths, aligns=None, col=None, indent='  ', selected: bool = False) -> str:
    if col is None:
        col = DARK_GRAY
    aligns = aligns or ['left'] * len(cells)
    bg = BG_SEL if selected else ''
    sep = f'{RESET}{bg}{col}│{RESET}{bg}' if selected else f'{col}│{RESET}'
    inner = sep.join(f'{bg} {pad_cell(c, w, al, bg=bg)} {RESET if bg else ""}' for c, w, al in zip(cells, widths, aligns))
    return f'{indent}{col}│{RESET}{inner}{col}│{RESET}'


def find_ncrush_marker(visible_lines: list):
    """Return 1-based (row, col) of the last visible ⬡/⬢ border marker, or None."""
    for r_idx in range(len(visible_lines) - 1, -1, -1):
        plain = ANSI_RE.sub('', visible_lines[r_idx])
        for ch in ('⬡', '⬢'):
            pos = plain.rfind(ch)
            if pos != -1:
                return (r_idx + 1, sum(char_width(c) for c in plain[:pos]) + 1)
    return None


def _parse_key_from_fd(fd: int):
    ch = os.read(fd, 1).decode('utf-8', errors='ignore')
    if ch == '\x1b':
        if select.select([fd], [], [], 0.04)[0]:
            ch2 = os.read(fd, 1).decode('utf-8', errors='ignore')
            if ch2 in ('[', 'O') and select.select([fd], [], [], 0.04)[0]:
                ch3 = os.read(fd, 1).decode('utf-8', errors='ignore')
                if ch3 == 'A': return 'UP'
                if ch3 == 'B': return 'DOWN'
                if ch3 == 'C': return 'RIGHT'
                if ch3 == 'D': return 'LEFT'
                if ch3 in ('5', '6'):
                    if select.select([fd], [], [], 0.02)[0]:
                        os.read(fd, 1)
                    return 'PGUP' if ch3 == '5' else 'PGDN'
        return 'ESC'
    if ch in ('\r', '\n'): return 'ENTER'
    if ch == ' ': return 'SPACE'
    if ch in ('\x7f', '\x08'): return 'BACKSPACE'
    if ch == '\x03': return 'CTRL_C'
    return ch


def read_key_pulsed(timeout: float = 0.5, marker_pos=None, term_size=None):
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
        if marker_pos is not None:
            r, c = marker_pos
            sys.stdout.write(f'\033[{r};{c}H{ncrush_sig(animated=True)}')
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
    """Run blocking `fn(*args, **kwargs)` with a live Braille spinner, percentage bar & active phase."""
    if not enabled or not sys.stdout.isatty():
        return fn(*args, **kwargs)

    if color is None:
        color = CYAN

    state = {'pct': None, 'detail': ''}
    state_lock = threading.Lock()
    result, err = [None], [None]
    finished = threading.Event()

    def _report(pct=None, detail=None, done=None, total=None):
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
        try:
            result[0] = fn(*args, **call_kwargs)
        except BaseException as exc:
            err[0] = exc
        finally:
            finished.set()

    t = threading.Thread(target=_worker, daemon=True)
    t.start()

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
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']

    # OS & Linux Kernel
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

    # glibc via ldd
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

    def probe_one(entry):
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
    if not shutil.which('dpkg-query'):
        return []
    manual = set()
    if shutil.which('apt-mark'):
        rc_m, out_m, _ = run_cmd(['apt-mark', 'showmanual'], timeout=5.0)
        if rc_m == 0:
            manual = {ln.strip() for ln in out_m.splitlines() if ln.strip()}

    fmt = '${Package}\t${Version}\t${Architecture}\t${Status}\t${Section}\t${Source}\t${binary:Summary}\n'
    rc, out, _ = run_cmd(['dpkg-query', '-W', f'-f={fmt}'], timeout=10.0)
    if rc != 0:
        return []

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
    npm_exe = shutil.which('npm')
    if not npm_exe:
        return []
    pkgs = []
    seen = set()
    host = os_info['host']
    distro = os_info['id']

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

    # Fallback: scan `npm root -g` directory directly if npm list returned empty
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
            continue
    return pkgs


def collect_docker(os_info: dict, collected_at: str) -> list:
    if not shutil.which('docker'):
        return []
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

    # Batch-inspect unique image refs for OCI version labels & arch in one call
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
    pkgs = []
    host = os_info['host']
    arch = os_info['arch']
    distro = os_info['id']
    seen = set(known_names)

    safe_version_bins = {'n', 'agy', 'rustic', 'duviz', 'bb', 'yt-dlp'}
    scan_dirs = [Path('/usr/local/bin'), Path.home() / '.local' / 'bin']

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
    """Portable collectors for non-Debian hosts (RPM, Pacman, Homebrew, Cargo)."""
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
    """Optional directory scan for package-lock.json / package.json / requirements.txt / go.mod."""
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

    results = {}
    with ThreadPoolExecutor(max_workers=len(tasks)) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            key = futs[fut]
            try:
                results[key] = fut.result() or []
            except Exception:
                results[key] = []
            pending.pop(key, None)
            done_steps += 1
            if on_progress:
                rem = ', '.join(list(pending.values())[:4]) if pending else 'local binaries'
                on_progress(done=done_steps, total=total_steps, detail=rem)

    known_runtime_names = {p['name'] for p in results.get('runtime', [])}
    results['binary'] = collect_local_binaries(os_info, collected_at, known_runtime_names)
    if on_progress:
        on_progress(done=total_steps, total=total_steps, detail='indexing')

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
    }


################################################################################
# Filtering, Grouping & CSV (.sbom) Export
################################################################################

def filter_packages(packages: list, direct_only: bool = False, query: str = '', eco: str = None) -> list:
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
    groups = OrderedDict()
    for p in packages:
        groups.setdefault(p['ecosystem'], []).append(p)
    eco_rank = {e: i for i, e in enumerate(ECOSYSTEM_ORDER)}
    return sorted(groups.items(), key=lambda kv: eco_rank.get(kv[0], 99))


def default_export_path(os_info: dict, directory: Path = None) -> Path:
    day = datetime.now().strftime('%Y-%m-%d')
    host = re.sub(r'[^A-Za-z0-9._-]+', '-', os_info.get('host', 'host'))
    base = directory if directory is not None else Path.cwd()
    return base / f'{host}_{day}.sbom'


def export_sbom_csv(packages: list, out_path: Path) -> tuple:
    """Atomically write packages as RFC 4180 CSV to a .sbom (or .csv) file."""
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
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False, target, str(exc)


def default_audit_path(os_info: dict, directory: Path = None) -> Path:
    day = datetime.now().strftime('%Y-%m-%d')
    host = re.sub(r'[^A-Za-z0-9._-]+', '-', os_info.get('host', 'host'))
    base = directory if directory is not None else Path.cwd()
    return base / f'{host}_audit_{day}.csv'


def export_audit_csv(audit: dict, out_path: Path) -> tuple:
    """Atomically write security audit findings as RFC 4180 CSV."""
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
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False, target, str(exc)


################################################################################
# Security Audit Engine (OSV.dev + APT Security + AI / Supply-Chain Hygiene)
################################################################################

def _osv_querybatch(queries: list, timeout: float = 15.0) -> list:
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
        return {'id': vuln_id, 'summary': '', 'aliases': [], 'severity': ''}


def _norm_osv_sev(raw_sev: str, default: str = 'HIGH') -> str:
    s = (raw_sev or '').upper()
    if 'CRIT' in s:
        return 'CRITICAL'
    if 'HIGH' in s:
        return 'HIGH'
    if 'MOD' in s or 'MED' in s:
        return 'MED'
    if 'LOW' in s:
        return 'INFO'
    # Handle CVSS v3/v4 vector string heuristically if no text severity
    if s.startswith('CVSS:'):
        if '/AV:N/' in s and ('/C:H/' in s or '/I:H/' in s):
            return 'HIGH'
        return 'MED'
    return default


def parse_apt_upgradable(raw_out: str) -> dict:
    """Parse `apt list --upgradable` into {pkg_name: {installed, candidate, security, suites}}."""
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


def _check_local_hygiene(telemetry: dict) -> list:
    """Local read-only security hygiene checks (AI/MCP, npm, Tailscale SSH, Docker tags, Nextcloud KEV)."""
    findings = []
    pkgs = telemetry['packages']
    by_eco = {}
    for p in pkgs:
        by_eco.setdefault(p['ecosystem'], []).append(p)

    # 1. npm supply-chain cooldown (~/.npmrc min-release-age)
    if shutil.which('npm') or by_eco.get('npm'):
        npmrc = Path.home() / '.npmrc'
        has_cooldown = False
        if npmrc.is_file():
            try:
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

    # 2. AI Agent / MCP config hygiene (unpinned npx/uvx stdio servers, loose perms, backup files)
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
            if st.st_mode & 0o077:
                loose_perms.append(f'{real} ({oct(st.st_mode & 0o777)})')
            parent = real.parent
            if parent not in checked_dirs:
                checked_dirs.add(parent)
                for sib in parent.iterdir():
                    if real.name in sib.name and sib.name != real.name and (sib.name.startswith('#') or sib.name.endswith(('~', '.bak', '.old'))):
                        stray_backups.append(str(sib))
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
                    if pkg_arg and ('@' not in pkg_arg[1:] and '==' not in pkg_arg):
                        unpinned_mcp.append(f'{sname} ({cmd} {pkg_arg})')
        except Exception:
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

    # 3. Tailscale SSH exposure check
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

    # 4. Docker floating tags (:latest / single major tag) & Nextcloud richdocumentscode check (CVE-2026-110447 CISA KEV)
    floating_ctrs = []
    has_nextcloud = False
    for p in by_eco.get('docker', []):
        if p['scope'] != 'direct':
            continue
        if 'nextcloud' in p['name'].lower() and 'container://nextcloud' == p['location']:
            has_nextcloud = True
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
    if has_nextcloud and shutil.which('docker'):
        rc_nc, out_nc, _ = run_cmd(['docker', 'exec', '-u', 'www-data', 'nextcloud', 'php', 'occ', 'app:list'], timeout=6.0)
        if rc_nc == 0 and 'richdocumentscode:' in out_nc:
            m_rc = re.search(r'richdocumentscode:\s*(\S+)', out_nc)
            rc_ver = m_rc.group(1) if m_rc else 'installed'
            findings.append({
                'severity': 'CRITICAL',
                'source': 'docker',
                'title': 'Nextcloud richdocumentscode installed',
                'component': 'nextcloud/richdocumentscode',
                'installed': rc_ver,
                'fixed': '>= 26.4.303',
                'action_short': 'patch/disable',
                'advisories': ['CVE-2026-110447'],
                'summary': 'Collabora Built-in CODE Server (richdocumentscode) is enabled; versions < 26.4.303 suffer pre-auth RCE (CISA KEV CVE-2026-110447). Verify version >= 26.4.303 or disable if unused.',
                'remediation': 'docker exec -u www-data nextcloud php occ app:update richdocumentscode',
                'reference': 'https://nvd.nist.gov/vuln/detail/CVE-2026-110447',
            })

    return findings


def _certifi_uses_system_ca() -> bool:
    try:
        import certifi  # type: ignore
        p = Path(certifi.where())
        if '/etc/ssl/certs/' in str(p.resolve()):
            return 'emsign' not in p.read_text(encoding='utf-8', errors='ignore').lower()
    except Exception:
        pass
    return False


def run_security_audit(telemetry: dict, offline: bool = False, on_progress=None) -> dict:
    """Run live OSV.dev + APT security + Ubuntu Pro ESM + AI/supply-chain hygiene audit."""
    def _prog(pct=None, detail=None):
        if on_progress:
            on_progress(pct=pct, detail=detail)

    t0 = time.monotonic()
    scanned_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    os_info = telemetry['os']
    pkgs = telemetry['packages']
    distro_id = (os_info.get('id') or '').lower()
    distro_ver = os_info.get('version') or ''

    # Run local checks concurrently with live phase updates
    _prog(5, 'apt security, AI/MCP hygiene')
    upgradable, pro_attached = {}, False
    hygiene_findings = []
    with ThreadPoolExecutor(max_workers=2) as ex:
        fut_apt = ex.submit(_check_apt_security_and_pro)
        fut_hyg = ex.submit(_check_local_hygiene, telemetry)
        pending_local = {fut_apt: 'apt security', fut_hyg: 'AI/MCP hygiene'}
        for fut in as_completed(list(pending_local.keys())):
            if fut is fut_apt:
                upgradable, pro_attached = fut.result()
            else:
                hygiene_findings = fut.result()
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

    # 1. Pending APT *-security updates (rolled up cleanly by source package!)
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

    # 2. Live OSV.dev Batch Scan (npm, direct pip, lockfiles, unique Ubuntu/Debian source pkgs)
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
            osv_status = f'offline/error ({type(exc).__name__})'

    # Fetch OSV metadata concurrently for direct hits + sample top USNs (cap at 35 requests for speed)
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

    # Build findings from pending APT security upgrades (enriched with OSV USN IDs!)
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

    findings.extend(hygiene_findings)

    # Always include clean PASS summary rows for clean ecosystems so user sees what was verified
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

    return {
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


################################################################################
# ncrush Layout & Rendering (L0 Overview, L1 Focus/Audit, L2 Export/Finding)
################################################################################

def compute_layout(term_cols: int) -> dict:
    target_outer = max(84, min(116, term_cols - 4))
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
    if scope == 'direct':
        return f'{GREEN}■ DIRECT{RESET}'
    return f'{GRAY}○ DEP{RESET}'


def eco_badge(eco: str) -> str:
    col = ECO_COLORS.get(eco, WHITE)
    return f'{col}{eco}{RESET}'


def build_overview_entries(
    telemetry: dict,
    direct_only: bool,
    query: str,
    collapsed: set,
    interactive: bool,
) -> list:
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
            # In static mode, cap massive dep-heavy apt list cleanly unless direct_only or filtered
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
    s = (sev or 'INFO').upper()
    if s == 'CRITICAL': return f'{RED}{BOLD}■ CRIT{RESET}'
    if s == 'HIGH':     return f'{RED}■ HIGH{RESET}'
    if s == 'MED':      return f'{YELLOW}■ MED{RESET}'
    if s == 'PASS':     return f'{GREEN}■ OK{RESET}'
    return f'{CYAN}■ INFO{RESET}'


def compute_audit_layout(inner_w: int) -> dict:
    avail = inner_w - 14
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
    lines.append(render_full_span_row(
        f'{BOLD}{WHITE}SECURITY AUDIT{RESET} {GRAY}— {audit["host"]} · '
        + f' {DARK_GRAY}·{RESET} '.join(sev_parts)
        + f'  {DARK_GRAY}│{RESET}  {osv_tag} {GRAY}({audit["elapsed_s"]}s){RESET}',
        inner_w, DARK_GRAY, indent
    ))
    lines.append(render_junction_line([inner_w - 2], widths, '├', '┤', '─', DARK_GRAY, indent))
    lines.append(render_grid_row([f'{BOLD}{WHITE}{h}{RESET}' for h in al['headers']], widths, aligns, DARK_GRAY, indent))
    lines.append(render_junction_line(widths, widths, '├', '┤', '─', DARK_GRAY, indent))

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

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)

    def cleanup_term():
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            pass
        sys.stdout.write('\033[?25h\033[?1049l')
        sys.stdout.flush()

    def sig_handler(signum, frame):
        cleanup_term()
        sys.exit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    def trigger_audit(force: bool = False):
        nonlocal last_audit, focus, sub_idx, scroll_offset, status_msg
        if force or last_audit is None:
            last_audit = run_with_spinner(
                'Running security audit',
                run_security_audit,
                telemetry,
                offline=offline,
                color=MAGENTA,
                clear_screen=True,
                progress=True,
            )
        focus = ('audit', None)
        sub_idx = 0
        scroll_offset = 0
        status_msg = None

    try:
        sys.stdout.write('\033[?1049h\033[?25l')
        sys.stdout.flush()
        tty.setcbreak(fd)

        while True:
            term_cols, term_rows = shutil.get_terminal_size((108, 36))
            layout = compute_layout(term_cols)
            lines = []
            selected_line_idx = 0

            crumb = build_breadcrumb(focus, eco_only=parent_eco)
            if focus is None:
                nav_help = '↑/↓: Select · Enter: Open · Space: Fold · /: Filter · a: All · s: Security · e: Export · q: Quit'
            elif focus[0] == 'audit':
                nav_help = '↑/↓: Select · Enter: Details · e: Export CSV · r: Rescan · b/Esc: Back · q: Quit'
            elif focus[0] == 'finding':
                nav_help = 'Enter / b / Esc / ←: Back to Security Audit · q: Quit'
            else:
                nav_help = '↑/↓: Select · Enter: Open · /: Filter · a: All · s: Security · b/Esc: Back · q: Quit'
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

            if focus is None:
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

            avail_rows = max(6, term_rows - 1)
            if selected_line_idx < scroll_offset + 2:
                scroll_offset = max(0, selected_line_idx - 2)
            elif selected_line_idx >= scroll_offset + avail_rows - 4:
                scroll_offset = max(0, selected_line_idx - avail_rows + 5)
            scroll_offset = max(0, min(scroll_offset, max(0, len(lines) - avail_rows)))

            visible = lines[scroll_offset:scroll_offset + avail_rows]
            buf = ['\033[H']
            for ln in visible:
                buf.append(f'{ln}\033[K\r\n')
            buf.append('\033[J')
            sys.stdout.write(''.join(buf))
            sys.stdout.flush()

            marker_pos = find_ncrush_marker(visible)
            key = read_key_pulsed(timeout=0.5, marker_pos=marker_pos, term_size=(term_cols, term_rows))
            if key is None or key == 'RESIZE':
                continue
            if key == 'CTRL_C':
                break

            # Inline Search Input Mode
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

            # Inline Export Filename Edit Mode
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

            # L2 Finding Deep-Dive
            if focus is not None and focus[0] == 'finding':
                if key in ('q', 'Q'):
                    break
                elif key in ('ENTER', 'SPACE', 'ESC', 'BACKSPACE', 'LEFT', 'b', 'B'):
                    focus = ('audit', None)
                    scroll_offset = 0
                continue

            # L1 Security Audit View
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
                elif key in ('UP', 'k'):
                    sub_idx = max(0, sub_idx - 1)
                    status_msg = None
                elif key in ('DOWN', 'j'):
                    sub_idx = min(max(0, len(audit_entries) - 1), sub_idx + 1)
                    status_msg = None
                elif key == 'PGUP':
                    sub_idx = max(0, sub_idx - 10)
                elif key == 'PGDN':
                    sub_idx = min(max(0, len(audit_entries) - 1), sub_idx + 10)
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

            # L2 Export Checkpoint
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

            # L1 Focused Package View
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
                elif key in ('UP', 'k'):
                    sub_idx = max(0, sub_idx - 1)
                elif key in ('DOWN', 'j'):
                    sub_idx = min(len(pkg_actions) - 1, sub_idx + 1)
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

            # L1 Focused Ecosystem View (supports specific ecosystem or 'all')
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
                elif key in ('UP', 'k'):
                    sub_idx = max(0, sub_idx - 1)
                elif key in ('DOWN', 'j'):
                    sub_idx = min(max(0, len(eco_entries) - 1), sub_idx + 1)
                elif key == 'PGUP':
                    sub_idx = max(0, sub_idx - 10)
                elif key == 'PGDN':
                    sub_idx = min(max(0, len(eco_entries) - 1), sub_idx + 10)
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

            # L0 Overview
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
            elif key in ('UP', 'k'):
                cursor_idx = max(0, cursor_idx - 1)
                status_msg = None
            elif key in ('DOWN', 'j'):
                cursor_idx = min(max(0, len(ov_entries) - 1), cursor_idx + 1)
                status_msg = None
            elif key == 'PGUP':
                cursor_idx = max(0, cursor_idx - 10)
            elif key == 'PGDN':
                cursor_idx = min(max(0, len(ov_entries) - 1), cursor_idx + 10)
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
    p = argparse.ArgumentParser(
        prog='nbom',
        description='Host Software Bill of Materials explorer, security auditor & CSV .sbom exporter (ncrush UIUX).',
    )
    p.add_argument('-s', '--static', action='store_true', help='Print static ncrush table report and exit')
    p.add_argument('--scan', '--audit', dest='scan', action='store_true', help='Run live security audit (OSV.dev + APT security + AI/MCP hygiene)')
    p.add_argument('--offline', action='store_true', help='Skip live OSV.dev network queries during --scan / s audit')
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
    args = build_parser().parse_args()
    if not args.json:
        apply_ncrush_theme()
    eco_filter = {e.strip().lower() for e in args.ecosystem.split(',') if e.strip()} if args.ecosystem else None
    scan_dir = Path(args.scan_dir).expanduser().resolve() if args.scan_dir else None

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

    if args.scan:
        audit = run_with_spinner(
            'Running security audit',
            run_security_audit,
            telemetry,
            offline=args.offline,
            color=MAGENTA,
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
