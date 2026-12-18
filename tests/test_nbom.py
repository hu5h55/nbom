#!/usr/bin/env python3
"""Unit tests for nbom (ncrush UIUX, collectors, PURLs, CSV .sbom export, alignment, adaptive theme)."""

import csv
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import nbom  # noqa: E402


def _sample_telemetry():
    os_info = {'id': 'ubuntu', 'pretty': 'Ubuntu 26.04 LTS', 'version': '26.04', 'kernel': '7.0.0-48-generic', 'arch': 'x86_64', 'host': 'fimbulvetr'}
    ts = '2026-12-18T12:25:00Z'
    pkgs = [
        nbom.make_pkg('node', '22.24.0', 'runtime', 'direct', 'x86_64', 'node', '/usr/local/bin/node', 'runtime-probe', 'fimbulvetr', ts, 'ubuntu', 'runtime', 'v22.24.0'),
        nbom.make_pkg('python3', '3.14.4', 'runtime', 'direct', 'x86_64', 'python3', '/usr/bin/python3', 'runtime-probe', 'fimbulvetr', ts, 'ubuntu', 'runtime', 'Python 3.14.4'),
        nbom.make_pkg('lscr.io/linuxserver/jellyfin', '12.4.0', 'docker', 'direct', 'linux/amd64', 'lscr.io/linuxserver/jellyfin:latest', 'container://jellyfin', 'docker-container', 'fimbulvetr', ts, 'ubuntu', 'container', 'container:jellyfin (running)'),
        nbom.make_pkg('@anthropic-ai/claude-code', '1.0.2', 'npm', 'direct', 'noarch', '@anthropic-ai/claude-code', '/usr/local/lib/node_modules/@anthropic-ai/claude-code', 'npm-global', 'fimbulvetr', ts, 'ubuntu'),
        nbom.make_pkg('PyYAML', '6.0.2', 'pypi', 'direct', 'noarch', 'PyYAML', '/usr/lib/python3/dist-packages', 'python-pip', 'fimbulvetr', ts, 'ubuntu'),
        nbom.make_pkg('openssl', '3.5.5-0ubuntu1', 'apt', 'direct', 'amd64', 'openssl', '/var/lib/dpkg/status', 'dpkg-query', 'fimbulvetr', ts, 'ubuntu'),
        nbom.make_pkg('libssl3t64', '3.5.5-0ubuntu1', 'apt', 'dep', 'amd64', 'openssl', '/var/lib/dpkg/status', 'dpkg-query', 'fimbulvetr', ts, 'ubuntu'),
    ]
    return {'os': os_info, 'collected_at': ts, 'elapsed_s': 0.42, 'scan_dir': '', 'packages': pkgs}


class TestPurlAndClassify(unittest.TestCase):
    def test_purl_formats(self):
        self.assertEqual(nbom.make_purl('apt', 'openssl', '3.5.5', 'amd64', 'ubuntu'), 'pkg:deb/ubuntu/openssl@3.5.5?arch=amd64')
        self.assertEqual(nbom.make_purl('apt', 'openssl', '3.5.5', 'amd64', 'ubuntu', '26.04'), 'pkg:deb/ubuntu/openssl@3.5.5?arch=amd64&distro=ubuntu-26.04')
        self.assertEqual(nbom.make_purl('npm', '@scope/pkg', '1.2.3'), 'pkg:npm/%40scope/pkg@1.2.3')
        self.assertEqual(nbom.make_purl('pypi', 'PyYAML', '6.0.2'), 'pkg:pypi/pyyaml@6.0.2')
        self.assertEqual(nbom.make_purl('docker', 'jellyfin/jellyfin', '12.4.0'), 'pkg:docker/jellyfin/jellyfin@12.4.0')
        self.assertEqual(nbom.make_purl('runtime', 'node', '22.24.0'), 'pkg:generic/node@22.24.0')

    def test_category_classification(self):
        self.assertEqual(nbom.classify_category('openssl', 'utils', 'apt'), 'crypto')
        self.assertEqual(nbom.classify_category('nodejs', 'javascript', 'apt'), 'runtime')
        self.assertEqual(nbom.classify_category('tailscale', 'net', 'apt'), 'network')
        self.assertEqual(nbom.classify_category('jellyfin/jellyfin', '', 'docker'), 'container')


class TestExportAndLockfiles(unittest.TestCase):
    def test_csv_sbom_export_roundtrip_and_extensions(self):
        tel = _sample_telemetry()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'fimbulvetr_audit'
            ok, saved, count = nbom.export_sbom_csv(tel['packages'], out)
            self.assertTrue(ok)
            self.assertEqual(saved.suffix, '.sbom')
            self.assertEqual(count, len(tel['packages']))

            with open(saved, 'r', encoding='utf-8', newline='') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), len(tel['packages']))
            self.assertEqual(tuple(rows[0].keys()), nbom.CSV_FIELDS)
            self.assertEqual(rows[0]['name'], 'node')
            self.assertEqual(rows[0]['purl'], 'pkg:generic/node@22.24.0')

            # Explicit .csv extension should also be honored without double-suffixing
            ok2, saved2, _ = nbom.export_sbom_csv(tel['packages'], Path(tmp) / 'export.csv')
            self.assertTrue(ok2)
            self.assertEqual(saved2.name, 'export.csv')

    def test_project_lockfiles_collector(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'package-lock.json').write_text(json.dumps({
                'packages': {
                    '': {'name': 'demo'},
                    'node_modules/express': {'version': '4.21.2'},
                    'node_modules/express/node_modules/ms': {'version': '2.1.3'},
                }
            }), encoding='utf-8')
            (d / 'requirements.txt').write_text('# comment\nrequests==2.32.3\nflask>=3.1.0\n', encoding='utf-8')
            (d / 'go.mod').write_text('module demo\nrequire (\n  github.com/gin-gonic/gin v1.10.0\n)\n', encoding='utf-8')

            os_info = {'id': 'ubuntu', 'host': 'test', 'arch': 'x86_64'}
            pkgs = nbom.collect_project_lockfiles(d, os_info, '2026-12-18T12:25:00Z')
            names = {p['name']: (p['version'], p['scope']) for p in pkgs}
            self.assertEqual(names['express'], ('4.21.2', 'direct'))
            self.assertEqual(names['ms'], ('2.1.3', 'dep'))
            self.assertEqual(names['requests'], ('2.32.3', 'direct'))
            self.assertEqual(names['github.com/gin-gonic/gin'], ('v1.10.0', 'direct'))


class TestNcrushAlignmentAndTheme(unittest.TestCase):
    def _assert_aligned_and_signed(self, lines, expected_outer):
        for ln in lines:
            self.assertEqual(nbom.vis_len(ln), expected_outer, f'Misaligned line ({nbom.vis_len(ln)} != {expected_outer}): {ln!r}')
        plain_bot = nbom.ANSI_RE.sub('', lines[-1])
        self.assertTrue(plain_bot.endswith('⬡─╯') or plain_bot.endswith('⬢─╯'), f'Missing ncrush marker: {plain_bot!r}')
        pos = nbom.find_ncrush_marker(lines)
        self.assertEqual(pos, (len(lines), expected_outer - 2))

    def test_all_views_aligned_across_widths(self):
        tel = _sample_telemetry()
        for cols in (84, 108, 136):
            layout = nbom.compute_layout(cols)
            expected_outer = layout['inner_w'] + 4

            ov_i, _, _ = nbom.render_overview_card(tel, layout, interactive=True)
            self._assert_aligned_and_signed(ov_i, expected_outer)

            ov_s, _, _ = nbom.render_overview_card(tel, layout, interactive=False)
            self._assert_aligned_and_signed(ov_s, expected_outer)

            eco_l, _, eco_entries = nbom.render_focused_eco_view('apt', tel, layout)
            self._assert_aligned_and_signed(eco_l, expected_outer)
            self.assertEqual(eco_entries[0], ('back', None))
            self.assertIn('..', nbom.ANSI_RE.sub('', '\n'.join(eco_l)))

            all_l, _, all_entries = nbom.render_focused_eco_view('all', tel, layout)
            self._assert_aligned_and_signed(all_l, expected_outer)
            self.assertEqual(all_entries[0], ('back', None))
            self.assertEqual(len([e for e in all_entries if e[0] == 'pkg']), len(tel['packages']))

            empty_l, _, _ = nbom.render_focused_eco_view('apt', tel, layout, query='zzz_no_match')
            self._assert_aligned_and_signed(empty_l, expected_outer)

            pkg_l, _, _ = nbom.render_focused_pkg_view(tel['packages'][0], layout)
            self._assert_aligned_and_signed(pkg_l, expected_outer)

            exp_l, _, _ = nbom.render_export_checkpoint_view(tel, layout, 'full', Path('/tmp/out.sbom'), tel['packages'])
            self._assert_aligned_and_signed(exp_l, expected_outer)

            sample_audit = {
                'host': 'fimbulvetr',
                'os': tel['os'],
                'scanned_at': tel['collected_at'],
                'elapsed_s': 2.1,
                'osv_status': 'ok',
                'osv_queries': 120,
                'pro_attached': False,
                'suppressed': ['python3-certifi uses system CA'],
                'counts': {'CRITICAL': 0, 'HIGH': 1, 'MED': 1, 'INFO': 1, 'PASS': 1},
                'findings': [
                    {'severity': 'HIGH', 'source': 'apt-sec', 'title': 'curl (3 pkgs)', 'component': 'curl', 'installed': '8.18.0-1ubuntu2.8', 'fixed': '8.18.0-1ubuntu2.9', 'action_short': 'apt upgrade', 'advisories': ['CVE-2026-111481'], 'summary': 'Pending curl security patch', 'remediation': 'sudo apt update && sudo apt upgrade', 'reference': 'https://ubuntu.com/security/notices'},
                    {'severity': 'MED', 'source': 'esm-apps', 'title': 'Ubuntu Pro ESM (6 pkgs)', 'component': 'ffmpeg, 7zip', 'installed': '6 pkg(s)', 'fixed': 'esm-apps', 'action_short': 'pro attach', 'advisories': ['USN-8469-1'], 'summary': 'Universe USNs available via Ubuntu Pro', 'remediation': 'sudo pro attach <token>', 'reference': 'https://ubuntu.com/pro'},
                    {'severity': 'INFO', 'source': 'ai-npm', 'title': 'npm missing min-release-age', 'component': '~/.npmrc', 'installed': 'unset', 'fixed': 'min-release-age=7', 'action_short': 'set ~/.npmrc', 'advisories': ['SUPPLY-CHAIN'], 'summary': 'Add cooldown', 'remediation': 'echo min-release-age=7 >> ~/.npmrc', 'reference': ''},
                    {'severity': 'PASS', 'source': 'osv-direct', 'title': 'npm & direct pip clean', 'component': 'npm + pip', 'installed': '8 checked', 'fixed': '0 vulns', 'action_short': 'verified', 'advisories': ['OSV-CLEAN'], 'summary': '0 vulns', 'remediation': 'None', 'reference': ''},
                ],
            }
            aud_i, _, aud_entries = nbom.render_security_audit_view(sample_audit, layout, interactive=True)
            self._assert_aligned_and_signed(aud_i, expected_outer)
            self.assertEqual(aud_entries[0], ('back', None))

            aud_s, _, _ = nbom.render_security_audit_view(sample_audit, layout, interactive=False)
            self._assert_aligned_and_signed(aud_s, expected_outer)

            det_l, _ = nbom.render_finding_detail_view(sample_audit['findings'][0], layout)
            self._assert_aligned_and_signed(det_l, expected_outer)

            ov_with_aud, _, _ = nbom.render_overview_card(tel, layout, interactive=True, last_audit=sample_audit)
            self._assert_aligned_and_signed(ov_with_aud, expected_outer)

    def test_apt_upgradable_parser_and_audit_csv_export(self):
        raw = (
            'Listing...\n'
            'curl/resolute-updates,resolute-security 8.18.0-1ubuntu2.9 amd64 [upgradable from: 8.18.0-1ubuntu2.8]\n'
            'foo/resolute-updates 1.2.3 all [upgradable from: 1.2.2]\n'
        )
        parsed = nbom.parse_apt_upgradable(raw)
        self.assertTrue(parsed['curl']['security'])
        self.assertEqual(parsed['curl']['candidate'], '8.18.0-1ubuntu2.9')
        self.assertFalse(parsed['foo']['security'])

        tel = _sample_telemetry()
        audit = nbom.run_security_audit(tel, offline=True)
        self.assertIn('findings', audit)
        with tempfile.TemporaryDirectory() as tmp:
            ok, saved, cnt = nbom.export_audit_csv(audit, Path(tmp) / 'sec_report')
            self.assertTrue(ok)
            self.assertEqual(saved.suffix, '.csv')
            self.assertEqual(cnt, len(audit['findings']))
            with open(saved, encoding='utf-8', newline='') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(tuple(rows[0].keys()), nbom.AUDIT_CSV_FIELDS)

    def test_adaptive_light_dark_theme_and_border_pulse(self):
        import os as _os
        self.assertGreater(nbom._parse_osc11_lum('\x1b]11;rgb:ffff/ffff/ffff\x07'), 0.9)
        self.assertLess(nbom._parse_osc11_lum('\x1b]11;rgb:1010/1010/1010\x1b\\'), 0.1)
        orig_env = {k: _os.environ.get(k) for k in ('NCRUSH_THEME', 'TERM_PROGRAM', 'COLORTERM', 'STY', 'TMUX')}
        try:
            _os.environ['NCRUSH_THEME'] = 'light'
            self.assertEqual(nbom.detect_terminal_theme(), 'light')
            _os.environ.pop('NCRUSH_THEME', None)
            _os.environ['TERM_PROGRAM'] = 'Apple_Terminal'
            _os.environ['COLORTERM'] = 'truecolor'
            self.assertFalse(nbom.supports_truecolor())

            for mode, lo, hi, idx_lo, idx_hi in (('dark', 28, 78, 234, 239), ('light', 168, 232, 248, 254)):
                nbom.apply_ncrush_theme(mode)
                self.assertEqual(nbom.WHITE, '\033[39m')
                for t in (0.0, 1.57, 3.14, 4.71):
                    v = int(re.search(r'38;2;(\d+);', nbom.ncrush_sig(t=t, animated=True, truecolor=True)).group(1))
                    self.assertGreaterEqual(v, lo)
                    self.assertLessEqual(v, hi)
                    idx = int(re.search(r'38;5;(\d+)m', nbom.ncrush_sig(t=t, animated=True, truecolor=False)).group(1))
                    self.assertGreaterEqual(idx, idx_lo)
                    self.assertLessEqual(idx, idx_hi)
        finally:
            for k, val in orig_env.items():
                if val is None:
                    _os.environ.pop(k, None)
                else:
                    _os.environ[k] = val
            nbom.apply_ncrush_theme('dark')


class TestCLI(unittest.TestCase):
    def test_version_and_live_export(self):
        v = subprocess.run([sys.executable, str(REPO_ROOT / 'nbom.py'), '--version'], capture_output=True, text=True, check=True)
        self.assertEqual(v.stdout.strip(), f'nbom v{nbom.VERSION}')

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / 'live_test.sbom'
            subprocess.run(
                [sys.executable, str(REPO_ROOT / 'nbom.py'), '--ecosystem', 'runtime,npm', '-e', str(out_file)],
                capture_output=True, text=True, check=True,
            )
            self.assertTrue(out_file.is_file())
            with open(out_file, 'r', encoding='utf-8') as f:
                rows = list(csv.DictReader(f))
            names = {r['name'] for r in rows}
            self.assertIn('node', names)
            self.assertIn('python3', names)
            self.assertIn('linux-kernel', names)

    def test_braille_spinner_helper(self):
        self.assertEqual(nbom.SPINNER_FRAMES, ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'))
        for ch in nbom.SPINNER_FRAMES:
            self.assertEqual(nbom.char_width(ch), 1)
        self.assertEqual(nbom.run_with_spinner('Testing...', lambda a, b: a + b, 2, 3, enabled=False), 5)
        with self.assertRaises(ValueError):
            nbom.run_with_spinner('Failing...', lambda: (_ for _ in ()).throw(ValueError('boom')), enabled=False)

        # Fake TTY stdout to assert Braille animation + percentage bar + active phase + clean line teardown
        class _FakeTTY(io.StringIO):
            def isatty(self):
                return True

        def _work(on_progress=None):
            if on_progress:
                on_progress(done=1, total=4, detail='apt, pip')
            time.sleep(0.10)
            if on_progress:
                on_progress(done=3, total=4, detail='docker')
            time.sleep(0.10)
            return 'ok'

        fake = _FakeTTY()
        orig_stdout = sys.stdout
        try:
            sys.stdout = fake
            res = nbom.run_with_spinner('Scanning host inventory', _work, clear_screen=False, progress=True)
        finally:
            sys.stdout = orig_stdout
        self.assertEqual(res, 'ok')
        out = fake.getvalue()
        plain = nbom.ANSI_RE.sub('', out)
        self.assertIn('⠋', out)
        self.assertIn('⠙', out)
        self.assertIn('25%', plain)
        self.assertIn('75%', plain)
        self.assertIn('apt, pip', plain)
        self.assertIn('docker', plain)
        self.assertIn('\033[2K\r\033[?25h', out)


if __name__ == '__main__':
    unittest.main()
