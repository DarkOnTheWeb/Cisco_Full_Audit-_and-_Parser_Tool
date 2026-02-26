# Cisco Config Parser + Security Audit (WIP)

Small Python toolkit to parse Cisco configs / command dumps and run rule-based security checks.

Designed for quick config review and generating audit-ready reports.

---

## What’s Inside

- **Config Collector.py** — helper for collecting / preparing config dumps
- **Full Audit Tool.py** — parser + security audit engine

---

## Features

- Parses raw running-config or structured command output
- Extracts basic device metadata (hostname, OS version, device type)
- Detects common security misconfigurations (AAA, SSH, SNMP, VLAN, logging, routing, etc.)
- Generates reports in:
  - TXT
  - HTML
  - JSON

---

## Usage

```bash
python cisco_audit.py <config_file> [output_directory]
