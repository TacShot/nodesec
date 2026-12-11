# nodesec - Cross-platform System & Network Security Platform

Cross-platform system and network security platform combining system security auditing with real-time network threat detection. Written in Rust for performance, type safety, and cross-platform support.

## Features

### Core System Security Auditing
- **Cross-platform**: Linux (x86_64, aarch64), macOS (x86_64, arm64), Windows (x86_64)
- **Security checks** (27 total):
  - Linux: Firewall (ufw/firewalld/nftables), SSH (root login, password auth), Auto-updates (unattended-upgrades/dnf-automatic)
  - macOS: Firewall, FileVault, Remote Login, Auto-updates
  - Windows: Firewall profiles, BitLocker, Remote Desktop, Defender real-time, Driver signing
- **CVE enrichment**: NIST NVD API 2.0 integration with CVSS scoring & EPSS
- **Application inventory**: dpkg/rpm/pacman/brew/Windows Registry + CPE matching
- **Process assessment**: Suspicious process detection (temp dirs, injection signs, known tool names)
- **Remediation scripts**: Platform-specific (bash/PowerShell) with safety guards
- **Multiple outputs**: Text, JSON, CSV
- **Three interfaces**: CLI, TUI (ratatui/crossterm), GUI (egui/eframe)
- **Compliance mapping**: ISO27001, HIPAA, PCI-DSS
- **Desktop report export**: Automatic bundle to ~/Desktop

### Network Threat Detection
- **Real-time connection monitoring**: Cross-platform network monitoring
  - Linux: `/proc/net/tcp` + netlink sockets + eBPF (CO-RE)
  - macOS: libproc + NetworkExtension framework
  - Windows: GetExtendedTcpTable + ETW (Event Tracing for Windows)
- **Advanced Threat Detection**: Rule-based analysis of network connections for suspicious patterns
- **Connection Visualization**: Deterministic sorted grid with collision-free placement (cells ≥ 400×220px, boxes 300×150px → 100px horizontal / 70px vertical gaps), pan/zoom/click, curved Bézier "rope" edges clipped to box borders
- **Process Details**: Deep dive into process information and connection history
- **Unusual Destinations**: Flags connections to rare or unknown IPs
- **High Frequency Monitoring**: Detects connection bursts and port scanning
- **Suspicious Port Detection**: Identifies connections to non-standard ports
- **Timing Analysis**: Flags connections during unusual hours
- **Process Anomalies**: Detects hidden executables and suspicious processes
- **Geographic Analysis**: Identifies connections from unusual geographic regions (GeoIP)
- **Threat-Based Coloring**: Blue (safe) → Yellow (warning) → Red (suspicious) → Purple (critical)
- **Real-time Updates**: Live streaming of new connections
- **Process Selection**: Click nodes for detailed analysis
- **Connection Highlighting**: Visual pathways for threat chains
- **Process Control**: Kill suspicious processes from GUI/TUI

### Parent-Child Mode (SIEM-like)
- **Centralized Server**: Aggregates data from multiple client nodes
- **Encrypted Communication**: TLS + custom public/private key encryption
- **Client Agent**: Lightweight monitor running on endpoints
- **Real-time Alerting**: Server pushes alerts to connected clients
- **Historical Analysis**: Query past events from centralized store

### Net-Installer (nodesec-installer)
- **Cross-platform**: Single binary works on Linux, macOS, Windows
- **Multiple install modes**: Pre-built binary (default) or `--from-source`
- **Version pinning**: `--version` to install specific releases
- **Target selection**: `--target user|system` (user=~/.local/bin, system=/usr/local/bin or C:\Program Files\nodesec)
- **Auto-dependencies**: apt/dnf/pacman/brew/winget/choco/scoop
- **Shortcut creation**: .desktop (Linux), symlink (macOS), Start Menu (Windows)
- **PATH management**: Auto-adds to shell rc files / Windows user PATH
- **Uninstall**: `--uninstall` removes binaries, shortcuts, PATH entries

## How It Works

```mermaid
flowchart TD
    A["User runs nodesec"] --> B{"Mode Selection"}
    ...
```

## Architecture

```
nodesec/
├── nodesec-core/          # Core library (system + network security)
│   ├── src/
│   │   ├── lib.rs
│   │   ├── models.rs              # Data structures (Platform, AuditRule, CheckResult, etc.)
│   │   ├── command_runner.rs      # Safe command execution
│   │   ├── platform.rs            # OS detection & info gathering
│   │   ├── checks.rs              # Platform-specific security checks (27 checks)
│   │   ├── nvd.rs                 # NIST NVD API 2.0 client with CVSS/EPSS
│   │   ├── inventory.rs           # Application & process inventory
│   │   ├── ad.rs                  # Active Directory security scanning
│   │   ├── logs.rs                # System log collection & filtering
│   │   ├── remediation.rs         # Script generation (bash/PowerShell)
│   │   ├── reporting.rs           # Text/JSON/CSV rendering
│   │   ├── audit.rs               # Orchestration engine
│   │   ├── network/
│   │   │   ├── mod.rs             # NetworkMonitor trait + platform implementations
│   │   │   ├── linux.rs           # /proc/net/tcp + netlink + eBPF
│   │   │   ├── macos.rs           # libproc + NetworkExtension
│   │   │   ├── windows.rs         # GetExtendedTcpTable + ETW
│   │   │   ├── handler.rs         # Connection handler with sliding window
│   │   │   └── common.rs          # Shared types (ConnectionEvent)
│   │   └── threat/
│   │       ├── mod.rs             # ThreatDetector
│   │       ├── rules.rs           # Rule-based detection
│   │       ├── ml.rs              # ML anomaly detection (Isolation Forest)
│   │       └── geoip.rs           # GeoIP lookup (maxminddb)
│   └── Cargo.toml
├── nodesec-cli/           # CLI (clap + interactive prompts)
├── nodesec-tui/           # TUI (ratatui/crossterm, grid menus)
├── nodesec-gui/           # GUI (egui/eframe, native Rust)
│   ├── src/
│   │   ├── main.rs              # egui entry point
│   │   └── ui.rs                # QRadar-styled UI rendering
│   └── Cargo.toml
├── nodesec/               # Main binary (routes to CLI/TUI/GUI)
├── nodesec-server/        # Standalone WebSocket server (axum)
├── installer/             # Net-installer (Rust + Shell + PowerShell)
│   ├── src/main.rs
│   ├── install.sh
│   ├── install.ps1
│   └── Cargo.toml
└── README.md
```

### Design Principles
- **Modularity**: Core library (`nodesec-core`) is UI-agnostic; all interfaces use it as a library
- **Type Safety**: Strong Rust types for all audit data (Platform, CheckResult, Severity, etc.)
- **Cross-Platform Abstraction**: Platform-specific logic isolated in `platform.rs`, `checks.rs`, `network/`, `ad.rs`, `logs.rs`
- **Memory Safety**: Zero `unsafe` in core; only FFI in platform-specific modules
- **Async-Free Core**: Synchronous core for simplicity; async only in network monitor, WebSocket server, installer HTTP downloads

### Architecture Diagram
![Architecture](docs/architecture.svg)

### User Interaction Flow
![Interaction Flow](docs/interaction-flow.svg)

## Resource Usage

| Component | Binary Size (Release) | Typical RAM | CPU (Idle) | CPU (Scanning) |
|-----------|----------------------|-------------|------------|----------------|
| nodesec-cli | ~4 MB | 5-15 MB | <1% | 10-30% (1 core) |
| nodesec-tui | ~4 MB | 10-20 MB | <1% | 10-30% (1 core) |
| nodesec-gui | ~15 MB | 50-150 MB | <1% | 20-50% (1-2 cores) |
| nodesec-installer | ~4 MB | 5-10 MB | <1% | 5-20% (download) |
| **Total (all)** | **~27 MB** | - | - | - |

### Disk Usage
- **Installation**: ~30 MB (all binaries + installers)
- **Runtime artifacts**: ~1-5 MB per scan (text/JSON/CSV reports)

### Network
- **NVD API**: ~50-200 KB per scan (CVE lookups, cached)
- **Installer download**: ~4-8 MB per binary (compressed)
- **Git clone (from-source)**: ~50-100 MB
- **WebSocket streaming**: ~1-5 KB/sec per connection

## Feature List

### Security Checks (27 Total)

| Platform | Check | Severity | Standard |
|----------|-------|----------|----------|
| Linux | Firewall enabled | High | ISO27001, HIPAA, PCI_DSS |
| Linux | SSH root login disabled | Critical | ISO27001, HIPAA, PCI_DSS |
| Linux | SSH password auth disabled | High | ISO27001, HIPAA, PCI_DSS |
| Linux | Auto-updates enabled | High | ISO27001, HIPAA, PCI_DSS |
| macOS | Firewall enabled | High | ISO27001, HIPAA, PCI_DSS |
| macOS | FileVault enabled | Critical | ISO27001, HIPAA, PCI_DSS |
| macOS | Remote Login disabled | Critical | ISO27001, HIPAA, PCI_DSS |
| macOS | Auto-updates enabled | High | ISO27001, HIPAA, PCI_DSS |
| Windows | Firewall profiles enabled | High | ISO27001, HIPAA, PCI_DSS |
| Windows | BitLocker enabled | High | ISO27001, HIPAA, PCI_DSS |
| Windows | Remote Desktop disabled | Critical | ISO27001, HIPAA, PCI_DSS |
| Windows | Defender real-time enabled | High | ISO27001, HIPAA, PCI_DSS |
| Windows | Driver signing verification | Critical | ISO27001, HIPAA, PCI_DSS |

### Network Threat Detection Rules

| Rule | Description | Score |
|------|-------------|-------|
| Destination Rarity | Rare/unseen destination IPs | 5-20 |
| Connection Frequency | High connection rate (>100/min) | 5-25 |
| Suspicious Ports | Known malicious ports (1337, 31337, 4444, etc.) | 10-30 |
| Unusual Timing | Connections 2-6 AM, weekends | 5-10 |
| First-time Process | First network connection from process | 15-30 |
| Geographic Anomalies | Connections to unusual countries | 5+ |
| Process Anomalies | Temp dir executables, hidden paths | 20-30 |
| Connection Patterns | Port scanning, many destinations | 5-15 |

### Threat Scoring System
- **0-25**: Safe (normal network activity)
- **26-49**: Low risk (slightly unusual)
- **50-74**: Medium risk (suspicious activity)
- **75-89**: High risk (very suspicious)
- **90-100**: Critical (likely malicious)

### Additional Capabilities
- **CVE Enrichment**: NIST NVD API 2.0 with CVSS v3.1/v3.0/v2 scoring, EPSS exploitability
- **Application Inventory**: dpkg/rpm/pacman/brew/Windows Registry + CPE matching
- **Process Assessment**: Temp dir execution, injection signs, known tool detection (mimikatz, netcat, etc.)
- **System Logs**: Linux (journalctl, auth.log), macOS (log show, system.log), Windows (Security, System event logs)
- **AD Scanning**: LDAP signing, SMB signing, SMBv1, share perms, privileged users, SSSD config
- **Compliance**: ISO27001, HIPAA, PCI_DSS tagging per check
- **Output Formats**: Human-readable text, JSON (machine), CSV (spreadsheet)

### Interfaces

| Interface | Launch | Best For |
|-----------|--------|----------|
| CLI | `nodesec net` / `nodesec audit` | Automation, CI/CD, scripting |
| TUI | `nodesec net live --tui` / `nodesec-net-tui` | Interactive exploration, servers |
| GUI | `nodesec net live --gui` / `nodesec-gui` | Visual analysis, desktop users |

### Installer Options

| Flag | Description |
|------|-------------|
| `--from-source` | Build from source instead of downloading pre-built binary |
| `--version VERSION` | Install specific version (default: latest) |
| `--prefix PATH` | Install to custom directory |
| `--skip-deps` | Skip system dependency installation |
| `--force` | Force reinstall even if already installed |
| `--dry-run` | Show what would be done without installing |
| `--verbose` | Verbose output |
| `--target user\|system` | Installation target (default: user) |
| `--uninstall` | Uninstall nodesec |

## Requirements

### Runtime

| Platform | Minimum Version | Dependencies |
|----------|----------------|--------------|
| Linux | glibc 2.31+ | glibc, libgcc, libstdc++ |
| macOS | 11.0 (Big Sur)+ | System libraries |
| Windows | Windows 10 1909+ | Universal CRT |

### Build (from source)

| Tool | Minimum Version |
|------|----------------|
| Rust | 1.75+ (MSRV) |
| Cargo | Included with Rust |
| Git | Any recent version |

### Build Dependencies (Linux)

```bash
# Ubuntu/Debian
apt install -y pkg-config libssl-dev libudev-dev libgtk-3-dev libxkbcommon-dev

# Fedora/RHEL
dnf install -y pkgconfig openssl-devel libudev-devel gtk3-devel libxkbcommon-devel

# Arch
pacman -S pkgconf openssl libudev gtk3 libxkbcommon
```

### Build Dependencies (macOS)

```bash
# Xcode Command Line Tools required
xcode-select --install
# Optional: Homebrew for additional deps
brew install pkg-config openssl
```

### Build Dependencies (Windows)

```powershell
# Visual Studio 2022 with C++ workload OR Build Tools
# Windows SDK 10.0.19041+
# Rust via rustup
```

## Quick Start

### Install via Net-Installer (Recommended)

```bash
# Linux/macOS
curl -fsSL https://raw.githubusercontent.com/TacShot/nodesec/main/install.sh | bash

# Windows (PowerShell)
iwr -useb https://raw.githubusercontent.com/TacShot/nodesec/main/install.ps1 | iex

# Specific version from source
curl ... | bash -s -- --from-source --version 0.1.0

# System-wide (Linux/macOS)
curl ... | sudo bash -s -- --target system
```

### Run

```bash
# CLI - Real-time network monitoring
nodesec net live [--tui|--gui] [--interval 2]

# CLI - Static security audit
nodesec audit run --target-os auto --include-cves --generate-remediation --format json

# TUI (interactive terminal UI)
nodesec-net-tui

# GUI (desktop, native egui/eframe)
nodesec-gui

# Help
nodesec --help
nodesec net --help
nodesec audit --help
```

### Run Tests

```bash
cargo test --workspace
```

### Development

```bash
# Format
cargo fmt --all -- --check

# Lint
cargo clippy --workspace -- -D warnings

# Build all
cargo build --release --workspace
```

## Report Naming

```
nodesec-{platform}-{YYYY-MM-DD}-{HH-MM-SS-AM/PM}/
├── nodesec-{platform}-{YYYY-MM-DD}-{HH-MM-SS-AM-PM}.txt
├── nodesec-{platform}-{YYYY-MM-DD}-{HH-MM-SS-AM-PM}.json
└── nodesec-{platform}-{YYYY-MM-DD}-{HH-MM-SS-AM-PM}.csv
```

## Color Palette

Limited to 7 colors for consistent visual style:
- **White** (#FFFFFF) - Primary text, selected items
- **Black** (#000000) - Background, frames
- **Gray** (#888888) - Secondary text, inactive items
- **Green** (#00FF00) - Passed checks, safe connections
- **Yellow** (#FFFF00) - Warnings, skipped checks
- **Red** (#FF0000) - Failed checks, critical threats
- **Orange** (#FFA500) - Accent, headers, active selection

## Documentation

Comprehensive documentation is maintained under `docs/`:

| Document | Contents |
|----------|----------|
| docs/index.md | Documentation index, project layout, verification status |
| docs/architecture.md | System architecture, module reference, data flows, design principles |
| docs/modules.md | nodesec-core module reference and public API surface |
| docs/user-guide.md | Installation, quick start, CLI/TUI/GUI usage, report formats |
| docs/interfaces.md | GUI and TUI tab reference, controls, color coding |
| docs/security-model.md | Security checks, threat detection, compliance mapping, trust boundaries |
| docs/development.md | Build, test, lint, fuzz targets, contributor guidelines |

A research paper describing the platform is available as `docs/nodesec_research_paper.md` (Markdown), with Introduction, Literature Review, Technical Design, Methodology, Testing and Validation, Performance and Results, Conclusion with Future Plans, and References sections. A companion Word report is saved at `/Users/tac/Documents/nodesec-docs/nodesec_report.docx`.

## Verification Status

- `cargo test -p nodesec-core`: **29 passed, 0 failed** (14 unit tests, 15 integration tests) — verified on macOS 26.7.3, rustc 1.100.1, cargo 1.100.1.
- `cargo check --workspace`: **passed** — all workspace crates compile.
- Not verified: full `cargo test --workspace` on CLI/TUI/GUI/installer crates at authoring time; Linux and Windows runtime behavior; live NIST NVD API queries; end-to-end GUI/TUI runtime behavior; client-server mode with multiple agents; installer flows; measured performance figures; detection accuracy (false-positive/false-negative rates). Performance and binary-size figures quoted in this README are not verified by measurement.

## License

**nodesec - Proprietary License**

Copyright (c) 2026 Sarthak Sharma. All rights reserved.

This software and associated documentation files are the sole property of Sarthak Sharma. You may not use, copy, modify, distribute, sell, rent, license, borrow, or otherwise exploit the Software without the explicit prior written permission of Sarthak Sharma.

For licensing inquiries and permission requests, contact:
Sarthak Sharma - sarthak01112004@gmail.com
