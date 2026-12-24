# Changelog

All notable changes to **`nbom`** (`nbom.py`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.4.1] - 2026-12-25

### Changed
- **Dynamic Full-Width Layout**: Removed the hardcoded `116`-column upper width cap in `compute_layout()` so `nbom` scales smoothly across the full terminal width (symmetric 2-col margins) on any screen size.

---

## [1.4.0] - 2026-12-25

### Added
- **Runtime Stale-Library & Reboot Detection**: Added `_check_runtime_staleness()` (zero `sudo`, zero egress) wired into every `--scan` and `-z` audit. Inspects running `systemd --user` service PIDs via `/proc/<pid>/maps` for `(deleted)` shared libraries/executables after `apt upgrade`, separates restartable app services from session-critical `dbus.service`, and flags `/var/run/reboot-required` (+ `.pkgs`).
- **5-Pillar Zero Trust Posture Mode (`-z` / `--zero-trust` & TUI `z` hotkey)**: Added `_check_zero_trust_posture()` and `build_zero_trust_summary()` covering NIST SP 800-207 pillars (`Runtime`, `Supply Chain`, `Identity`, `Network`, `Workload`), auditing `/etc/ld.so.preload`, temp-dir executables, UID 0 accounts, SSH config (`PasswordAuthentication`/`PermitRootLogin`), credential file permissions, wildcard TCP user listeners, Samba guest fallback, and Docker privileged/host-net/`docker.sock` isolation.
- **Zero Trust `ncrush` Scorecard View**: Dedicated `ZERO TRUST POSTURE` banner with compliance score/verdict (`COMPLIANT` / `WARN` / `NON-COMPLIANT`) and 5-pillar status bar in TUI, `-s`, and `--json` output.

---

## [1.3.2] - 2026-12-25

### Fixed
- **Removed `bb` from `safe_version_bins` in `collect_local_binaries()`**: `nbom` previously probed `~/.local/bin/bb --version` during inventory and `@reboot`/`02:30` `update-nbom-motd` cron runs. Because `bb` ignores `--version` and starts a plain `tmux` session (`main`) on the default socket, it silently hijacked subsequent `byobu` launches with an unconfigured `/bin/sh` tmux server (`C-b` prefix, green bar). `bb` is now inspected passively only (header/mtime), with a regression test (`test_local_binaries_never_executes_bb`) preventing re-introduction.

---

## [1.3.1] - 2026-12-20

### Added
- **Root Symmetric Bottom Border (`ncrush` v1.5.0 — `╰─⠋───⬡─╯`)**: Permanently anchored a border-toned Braille heartbeat (`⠋..⠏`, static dim `⠋` in `-s` mode) at bottom-left `chars[1]` (`+1` from `╰`) mirrored with the bottom-right `⬡`/`⬢` signature at `chars[-2]` (`-1` from `╯`), pulsing both cells atomically in `read_key_pulsed()`.

---

## [1.3.0] - 2026-12-20

### Added & Fixed
- **`ncrush` v1.4.0 Unix / Emacs / `less` / Vim Navigation**:
  - Viewport-aware full-page (`v`, `Ctrl+V`, `Ctrl+F`, `PgDn` and `V`, `Alt+V`, `Ctrl+B`, `PgUp`) and half-page (`d`/`Ctrl+D`, `u`/`Ctrl+U`) scrolling across Overview, Ecosystem/All, and Security Audit views.
  - Top/bottom jumps (`g`/`Home`/`<`, `G`/`End`/`>`), Emacs line stepping (`Ctrl+N`/`Ctrl+P`), `Ctrl+L` Emacs recenter-top-bottom (`center → top → bottom`) + full clean redraw (`\033[2J\033[H`), and boxed `?` Keybindings Reference overlay.
- **Border-Suffix Guard in `find_ncrush_marker()`**: Constrained marker detection strictly to trailing box border signatures (`─⬡─╯`, `─⬢─╯`, `-⬡-+`, `-⬢-+`) so body/footer glyphs can never be accidentally pulsed.

---

## [1.2.0] - 2026-12-19

### Added
- **Production / Regulatory Audit-Grade Documentation (Option C — Plain-Text IPO Standard)**:
  - Added `SPDX-License-Identifier: MIT` header and plain-text module specification to `nbom.py` documenting trust boundaries, privilege model, subprocess safety (`shell=False`, `LC_ALL=C`, read-only allowlist), atomic write semantics, OSV.dev network egress/privacy (`--offline` contract), secret-handling invariants, and exit codes.
  - Standardized all **64/64 top-level functions** (`71/71` total definitions in `nbom.py`, `22/22` in `tests/test_nbom.py`) to a uniform, zero-markup 4-section specification (**Input** split into `Parameters` + `External Sources`, concrete **Objective** rules/fallbacks, explicit **Output** + `Side Effects`, and literal **Example Output**) that is both human-readable in plain diffs and programmatically verifiable via AST.
  - Added numbered step-by-step walkthrough headers inside all major multi-phase functions (`run_interactive`, `run_security_audit`, `_check_local_hygiene`, `render_overview_card`, `collect_sbom`, `collect_docker`, `main`, etc.) plus explicit audit rationale on every broad `except` block (`0` undocumented catches).
- **Collector Error Visibility (`collector_errors`)**:
  - `collect_sbom()` now records any failed ecosystem collector in `telemetry['collector_errors']` (surfaced in `--json` output) instead of silently omitting an ecosystem.
  - `run_security_audit()` emits an explicit `INFO` finding (`source="sbom-collector"`, `advisories=["COLLECTOR-ERROR"]`) whenever one or more collectors failed, preventing silent incomplete SBOM audits.
- **Unit Tests for Audit Hardening (`TestAuditHardening`)**:
  - Added `test_collector_errors_recorded_and_surfaced_in_audit` and `test_dynamic_nextcloud_container_discovery` (`11/11` passing).

### Changed
- **Dynamic Nextcloud Container Discovery**: Replaced the hardcoded `'nextcloud'` container name check in `_check_local_hygiene()` with dynamic discovery of all running Nextcloud app containers from telemetry (excluding `*cron` sidecars and stopped containers, validated against Docker's `[A-Za-z0-9][A-Za-z0-9_.-]*` name grammar).

---

## [1.1.2] - 2026-12-18

### Fixed
- **macOS `Terminal.app` 256-Color Pulse Fallback (`ncrush` v1.2.0)**: Added `supports_truecolor()` so non-truecolor terminals (`Apple_Terminal`, 256-color TTYs) render the breathing `⬡`/`⬢` signature using exact 256-color grayscale indices (`234..239` dark / `248..254` light) instead of 24-bit `38;2;r;g;b` SGR escapes.
- **`tmux` / GNU `screen` Theme Detection (`ncrush` v1.2.0)**: Added instant `NCRUSH_THEME=light|dark` env override, skipped bare OSC 11 under GNU `screen` (`STY`) to eliminate 120ms stalls, and capped OSC 11 waits to 40ms under `tmux` (`TMUX`) before falling back to `COLORFGBG`.

---

## [1.1.1] - 2026-12-18

### Changed
- **Live Braille Progress Spinners (`ncrush` v1.1.0)**:
  - Replaced all static scanning/auditing banners with the standard 10-frame Braille spinner (`⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏`) paired with a compact 10-cell percentage bar (`██████░░░░  62%`) and live active phase indicator via `run_with_spinner(..., progress=True)`.
  - Inventory scans report live remaining ecosystems (`runtimes, apt, npm, pip, docker` → `local binaries` → `indexing`); security audits (`s` / `--scan`) report `apt security, AI/MCP hygiene` → `OSV.dev batch X/Y` → `OSV advisories (k/N)` → `finalizing`.
  - Animates flicker-free in place on TTY startup (`\r\033[2K` with clean `\033[2K\r\033[?25h` teardown) and inside the interactive alt-screen (`\033[2;1H\033[2K`), while staying completely silent when piped or in `--json` mode.
  - Added unit test coverage (`test_braille_spinner_helper`) verifying 1-cell Braille widths, animation frames, percentage + phase reporting, exception propagation, and clean line teardown.

---

## [1.1.0] - 2026-12-18

### Added
- **Built-In Live Security Audit (`s` hotkey & `--scan` / `--audit` CLI)**:
  - Queries OSV.dev batch API (`https://api.osv.dev/v1/querybatch`) across global `npm`, direct `pip`, lockfiles, and deduplicated `Ubuntu:<ver>` / `Debian:<ver>` source packages (supports `--offline` to skip network queries).
  - Parses pending `apt list --upgradable` `*-security` updates rolled up cleanly by source package and enriched with official OSV USN IDs.
  - Cross-references `pro status` on Ubuntu to group Universe `esm-apps` USN gaps cleanly and automatically notes mitigated Ubuntu system-CA `certifi` false positives.
  - Adds local AI/supply-chain & host hygiene checks: missing `~/.npmrc` `min-release-age` cooldown, unpinned `npx`/`uvx` MCP server configs, loose MCP file permissions / stray editor backups, Tailscale `RunSSH` ACL reminder, floating container tags, and Nextcloud `richdocumentscode` (`CVE-2026-110447` CISA KEV).
  - Full `ncrush` **L1 Security Audit View** (with `..` top back row, anchored `[s] Security Audit` summary bar on L0 Overview, `r` rescan, `e` CSV report export) and **L2 Finding Deep-Dive** card showing advisories, remediation commands, and OSV reference URLs.
  - Supports `nbom --scan -s`, `nbom --scan --json`, and `nbom --scan -e audit.csv`.
- **OSV/Syft-Ready Distro PURL Qualifiers**:
  - Enriched `apt` (`pkg:deb/...`) and `rpm` (`pkg:rpm/...`) Package URLs with `&distro=<id>-<version>` (e.g. `?arch=amd64&distro=ubuntu-26.04`) for higher accuracy in external vulnerability scanners.

---

## [1.0.0] - 2026-12-18

### Added
- **Initial Release (`nbom` — Host SBOM TUI/CLI & CSV Exporter)**:
  - Parallel stdlib-only host collectors covering OS/kernel/runtimes (`node`, `python3`, `openssl`, `tailscale`, `docker`, etc.), Docker containers & images (batched OCI version inspection), `apt`/`dpkg-query` + `apt-mark showmanual` (`direct` vs. `dep`), global `npm`, `PyPI`, `snap`/`flatpak`, safe local binary version scanning, portable `rpm`/`pacman`/`brew`/`cargo` collectors, and optional `--scan-dir` lockfile parsing.
  - Built on the [`ncrush`](https://github.com/hu5h55/ncrush) UI/UX standard: rounded box-drawing grids, L0 Overview → L1 Focused Folder / `all/` / Package View (with `..` back row pinned at row 0) → L2 Export `.sbom` Checkpoint, live `/` search filter, `[a]` Browse All Packages, `[m]` Direct/All toggle, `b` back hotkey, automatic OSC 11 light/dark terminal adaptation, and border-toned breathing `⬡`/`⬢` signature.
  - Atomic RFC 4180 CSV `.sbom` export (`-e` / `--export`) with standardized Package URLs (`purl`) and JSON output (`--json`).
  - Full unit test suite (`tests/test_nbom.py`, 7 tests covering PURLs, classification, CSV roundtrip, lockfiles, zero-drift alignment across widths 84/108/136, adaptive light/dark themes, and border-toned pulse bounds).
