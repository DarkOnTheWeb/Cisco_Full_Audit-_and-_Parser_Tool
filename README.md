# Cisco Config Parser + Security Audit (WIP)

Small Python toolkit to parse Cisco configs / command dumps and run basic security checks.
Made to quickly review configs and generate audit-ready reports (txt/html/json).

## What’s inside
- **Config Collector.py** — helper for collecting / preparing config dumps.
- **Full Audit Tool.py** — parser + rule-based security audit.

## Features
- Parses raw running-config or structured command output
- Detects basic security misconfigs (AAA / SSH / SNMP / VLAN / logging / routing, etc.)
- Generates reports: TXT / HTML / JSON

## Status
WIP / prototype. Checks list will be expanded over time.

## Requirements
- Python 3.9+
