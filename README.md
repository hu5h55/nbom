# `nbom`

![Version](https://img.shields.io/badge/version-1.3.2-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

**`nbom`** is a single-file, zero-dependency host **Software Bill of Materials (SBOM)** explorer and RFC 4180 comma-separated `.sbom` exporter powered by the [`ncrush`](https://github.com/hu5h55/ncrush) terminal UI/UX standard.

It inventories installed software across OS/kernel, language runtimes (`node`, `python3`, `openssl`, `tailscale`, `docker`, etc.), Docker containers & images, global `npm`, `PyPI`, `APT`/`dpkg` (tagging manual vs. auto-installed dependencies), `Snap`/`Flatpak`, standalone local binaries, and optional project lockfiles — exporting clean CSV `.sbom` files with standard Package URLs (`purl`) ready for vulnerability/exploit auditing (OSV, Grype, Trivy, NVD, or AI pipelines).

---

## Features

- **Parallel Multi-Ecosystem Host Discovery**:
  - **Runtimes & Core OS**: distro, Linux kernel, `glibc`, `node`, `npm`, `python3`, `pip3`, `docker`, `containerd`, `runc`, `tailscale`, `openssl`, `openssh`, `curl`, `git`, `nginx`, `caddy`, `sqlite3`, `ffmpeg`, `xz`, `yt-dlp`, etc.
  - **Containers**: running/stopped Docker containers + local images with batched OCI `org.opencontainers.image.version` inspection.
  - **Package Managers**: `apt`/`dpkg-query` (cross-referenced with `apt-mark showmanual` for `direct` vs. `dep` scope), global `npm`, `PyPI` (`importlib.metadata`), `snap`, `flatpak`, plus cross-platform `rpm`/`pacman`/`brew`/`cargo`.
  - **Local Binaries & Lockfiles**: passive version inspection for `/usr/local/bin` & `~/.local/bin`, plus optional `--scan-dir` parsing for `package-lock.json`, `package.json`, `requirements.txt`, and `go.mod`.
- **Built-In Security Audit (`s` / `--scan` / `--audit`)**:
  - **Pending OS Security Patches**: parses `apt list --upgradable` for `*-security` updates rolled up cleanly by source package (`samba`, `curl`, `perl`, etc.).
  - **Live OSV.dev Batch Vulnerability Scan**: queries `https://api.osv.dev/v1/querybatch` across global `npm`, direct `pip`, lockfiles, and deduplicated `Ubuntu:<ver>`/`Debian:<ver>` source packages (cross-referenced with `pro status` to distinguish Universe `esm-apps` USNs and automatically suppress known Ubuntu system-CA `certifi` false positives).
  - **AI / Supply-Chain & Homelab Hygiene**: flags missing `~/.npmrc` `min-release-age` cooldown, unpinned `npx`/`uvx` MCP server launchers, broad MCP config permissions or stray editor backup files, Tailscale SSH exposure, floating container tags, and Nextcloud `richdocumentscode` (`CVE-2026-110447` CISA KEV).
  - **L1 Audit Table → L2 Finding Deep-Dive + CSV Export**: inspect advisories, affected versions, remediation commands, and OSV links interactively, or export `<host>_audit_<YYYY-MM-DD>.csv`.
- **Interactive `ncrush` TUI (Auto Light/Dark + Border-Toned `⬡` Signature)**:
  - **L0 Overview**: collapsible ecosystem folders (`▸`/`▾`), anchored `[a] Browse All Packages` & `[e] Export .sbom CSV` bars, and a 2-row context preview strip.
  - **L1 Focused Folder / `all/` / Package View**: `..` back selection pinned at row 0, live `/` substring filtering across all ecosystems, `[m]` Direct/All toggle, `b`/`Esc`/`←` back stepping, and OSV.dev lookup links.
  - **L2 Export `.sbom` Checkpoint**: cycle scope (`Full`, `Direct Only`, `Current View`), edit output filename inline (`f`), preview CSV columns, and write atomically.
  - **Zero-Config Light & Dark Terminal Support**: live OSC 11 background detection (`COLORFGBG` fallback + `\033[39m` native foreground).

---

## Exported `.sbom` CSV Schema

```csv
name,version,ecosystem,category,scope,arch,purl,source,location,installed_via,host,collected_at
```

Every row includes an industry-standard **Package URL (`purl`)** (e.g. `pkg:deb/ubuntu/openssl@3.5.5?arch=amd64`, `pkg:npm/tldr@3.5.0`, `pkg:docker/caddy@v2.11.9`, `pkg:generic/node@22.24.0`) for automated CVE ingestion.

---

## Installation & Usage

### Symlink (recommended, zero dependencies)
```bash
git clone https://github.com/hu5h55/nbom.git
cd nbom
chmod +x nbom.py
ln -sfn "$(pwd)/nbom.py" ~/.local/bin/nbom
```

### Editable / Pip Install
```bash
pip install -e .
```

### Commands
```bash
nbom                            # Interactive ncrush TUI
nbom -s                         # Static rounded-box report (auto when piped)
nbom --scan                     # Run live security audit (interactive in TTY, static when piped)
nbom --scan -s                  # Print static security audit table and exit
nbom --scan -e audit.csv        # Export security audit findings to CSV
nbom --scan --json              # Emit security audit JSON to stdout
nbom --scan --offline           # Run local APT & hygiene checks without OSV.dev network calls
nbom -e                         # Export full host inventory to ./<host>_<YYYY-MM-DD>.sbom
nbom -e audit.sbom --direct     # Export direct/relevant packages only
nbom --ecosystem runtime,docker # Filter specific ecosystems
nbom --scan-dir /path/to/app    # Also parse project lockfiles
nbom --json                     # Emit JSON inventory to stdout
nbom --version                  # Print version
```

### Interactive Hotkeys

| Key | Action |
| :--- | :--- |
| `↑` / `↓` or `k` / `j` | Move selection (`PgUp`/`PgDn` jump 10 rows) |
| `Enter` | Open folder / package, return on `..`, or confirm checkpoint |
| `Space` / `←` / `→` | Fold/expand ecosystem folder (L0) |
| `a` | Open unified `all/` flat view across all ecosystems |
| `s` | Run / view live **Security Audit** (OSV.dev + APT security + AI/MCP hygiene) |
| `b` / `Esc` / `Backspace` | Back up one level (or clear active filter on `Esc`) |
| `/` | Live substring search across name, version, category, and PURL |
| `m` | Toggle Direct/Relevant vs. All packages |
| `e` | Open L2 `.sbom` CSV Export Checkpoint (`s` scope, `f` edit path) |
| `r` | Rescan live host inventory |
| `q` | Quit |

---

## Testing

```bash
python3 -m unittest discover -s tests -v
```
