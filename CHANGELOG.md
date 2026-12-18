# Changelog

All notable changes to **`nbom`** (`nbom.py`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
