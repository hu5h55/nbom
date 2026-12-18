# Changelog

All notable changes to **`nbom`** (`nbom.py`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-12-18

### Added
- **Initial Release (`nbom` — Host SBOM TUI/CLI & CSV Exporter)**:
  - Parallel stdlib-only host collectors covering OS/kernel/runtimes (`node`, `python3`, `openssl`, `tailscale`, `docker`, etc.), Docker containers & images (batched OCI version inspection), `apt`/`dpkg-query` + `apt-mark showmanual` (`direct` vs. `dep`), global `npm`, `PyPI`, `snap`/`flatpak`, safe local binary version scanning, portable `rpm`/`pacman`/`brew`/`cargo` collectors, and optional `--scan-dir` lockfile parsing.
  - Built on the [`ncrush`](https://github.com/hu5h55/ncrush) UI/UX standard: rounded box-drawing grids, L0 Overview → L1 Focused Folder / `all/` / Package View (with `..` back row pinned at row 0) → L2 Export `.sbom` Checkpoint, live `/` search filter, `[a]` Browse All Packages, `[m]` Direct/All toggle, `b` back hotkey, automatic OSC 11 light/dark terminal adaptation, and border-toned breathing `⬡`/`⬢` signature.
  - Atomic RFC 4180 CSV `.sbom` export (`-e` / `--export`) with standardized Package URLs (`purl`) and JSON output (`--json`).
  - Full unit test suite (`tests/test_nbom.py`, 7 tests covering PURLs, classification, CSV roundtrip, lockfiles, zero-drift alignment across widths 84/108/136, adaptive light/dark themes, and border-toned pulse bounds).
