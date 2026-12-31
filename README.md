<h1 align="center">🦉 OBandwidth</h1>

<p align="center"><b>Bandwidth / Throughput Monitor</b><br/>
/proc/net/dev sampling · Sparklines · Link-health grading · Offline snapshot diff · Loopback throughput test</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBandwidth/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OBandwidth measures network throughput on Linux. It samples per-interface traffic from /proc/net/dev, keeps a history with live sparkline graphs, and grades link health based on saturation, errors and drops. It can also diff offline /proc/net/dev snapshots, run a loopback TCP throughput test and rank top talkers from ss or netstat output.

## ✨ Features

- Per-interface RX/TX rates from `/proc/net/dev` with configurable interval and sample count
- Live sparkline graphs and throughput history
- Link-health grading for saturation, errors and drops
- Offline mode: diff two `/proc/net/dev` snapshots to calculate rates
- Loopback TCP throughput test with configurable size and chunk
- Top-talker ranking from ss/netstat output (transferred bytes with `ss -tin`, else the queues); reports in TXT / Markdown / JSON / CSV / SARIF / HTML
- HTML report with a line per interface
- Comparison with an earlier report: new and resolved findings, rates before and now

## ⚙️ Requirements

- **Linux**
- From source: **Go 1.21+** (standard library only)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OBandwidth.git
cd OBandwidth
go build -o OBandwidth .
./OBandwidth
```

## 🚀 Usage

```bash
OBandwidth                                 # interactive menu
OBandwidth --count 5 --interval 2 --format md
OBandwidth --proc a.txt --proc2 b.txt --format json
OBandwidth --test --size 512 --chunk 128
OBandwidth --talkers ss.txt
OBandwidth --demo
OBandwidth --version

OBandwidth --count 30 --output monday.json        # save a run
OBandwidth --count 30 --baseline monday.json      # what changed since then
OBandwidth --count 10 --output today.html
```

## 🗂️ Project layout

Go sources in `package main`: `main`, `core`, `mitre`, `report`, `stats`, `analysis`, `netcore`, `parsers`, `prototables`, `engine`, `measure`, `compare`, `html`, `tui` and `cli`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBandwidth/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
