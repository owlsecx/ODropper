<h1 align="center">🦉 ODropper</h1>

<p align="center"><b>Stager / Dropper Static Analyzer</b><br/>
Decode Layers · Techniques · Kill Chain · IOCs · Sigma · ATT&CK · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.1-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODropper/releases/tag/v1.0.1"><b>⬇️ Download v1.0.1</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and samples you own or have
> explicit written permission to analyse. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODropper is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODropper is an **offline** static analyzer written in Go. It inspects scripts,
documents and binaries for multi-stage delivery patterns, decode layers,
sandbox-evasion markers and related IOCs, then maps what it finds to MITRE
ATT&CK (primary technique T1105) and exports graded reports as txt, Markdown,
JSON, CSV or SARIF. It also browses a built-in technique catalog and can emit
Sigma-style detection rule drafts for labs. Nothing is executed or fetched.

Part of the OwlSec Toolkit (275+ tools).

---

## 💭 Why I built this

Analysts need a fast, offline first pass on suspicious stagers without
detonating them. I wanted a single static binary that decodes common layers,
flags evasion markers, grades the sample and hands me SARIF or Sigma I can
drop into a pipeline — no GUI, no network, no third-party modules.

— Khaled.s.Haddad

---

## ✨ Features

- **Static analysis only** — offline; nothing is executed or fetched
- **Decode layers** — Base64, UTF-16, hex and related embedding patterns
- **Technique catalog** with MITRE mapping, severity and detection notes
- **Sandbox-evasion / environment-check markers**
- **IOC extraction** — IPs, URLs, emails, paths
- **ATT&CK coverage matrix** and Sigma-style rule drafts from the catalog
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`, graded A+ to F
- **Interactive cyan TUI** plus a full CLI for scripts and CI
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 🚀 Usage

```bash
# interactive menu
ODropper

# analyse a sample
ODropper --scan invoice.ps1 --layers
ODropper --scan sample.exe --format sarif --output out.sarif

# catalog
ODropper --list
ODropper --search mshta
ODropper --id DR-MSHTA

# detection helpers
ODropper --sigma --output dropper-rules.yml
ODropper --coverage
ODropper --plan --format json
```

Download a pre-built Linux x86-64 binary from
[Releases](https://github.com/owlsecx/ODropper/releases).

Build from source:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ODropper .
```

---

## 📜 License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

---

<p align="center">
  Part of the <b>OwlSec Toolkit</b> · <a href="https://owlsec.org">owlsec.org</a><br/>
  Author: <b>Khaled.s.Haddad</b>
</p>
