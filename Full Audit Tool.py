#!/usr/bin/env python3
"""
Cisco Enterprise Security Auditor - Ultimate Edition
===================================================
A standalone offline Python 3 tool for deep security auditing of Cisco configuration files.
No external dependencies - uses only Python standard library.
"""

import os
import sys
import re
import json
import csv
import argparse
import textwrap
import datetime
import hashlib
import pathlib
import html
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Dict, Any, Optional, Tuple, Set
from collections import defaultdict, Counter
import itertools
import math

# ============================================================================
# DATA CLASSES AND ENUMS
# ============================================================================

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class Category(Enum):
    BASIC_SYSTEM = "Basic System"
    PRIVILEGE = "Privilege & Passwords"
    AAA_SECURITY = "AAA Security"
    REMOTE_ACCESS = "Remote Access"
    SSH_MANAGEMENT = "SSH Management"
    SNMP = "SNMP"
    LOGGING_TIME = "Logging & Time"
    HTTP_MANAGEMENT = "HTTP/HTTPS Management"
    INTERFACE_SECURITY = "Interface Security"
    L2_SECURITY = "Layer 2 Security"
    ACL_SECURITY = "ACL Security"
    ROUTING_SECURITY = "Routing Security"
    CONTROL_PLANE = "Control Plane"
    DHCP_SECURITY = "DHCP Security"
    ARP_SECURITY = "ARP Security"
    MANAGEMENT_PLANE = "Management Plane"
    COMPLIANCE = "Compliance"

class ComplianceStandard(Enum):
    CIS = "CIS Cisco IOS Benchmark"
    NIST_800_53 = "NIST 800-53"
    PCI_DSS = "PCI DSS v4.0"
    ISO_27001 = "ISO 27001:2022"
    HIPAA = "HIPAA"
    SOX = "SOX"

@dataclass
class AuditFinding:
    """Represents a single security finding."""
    id: str
    title: str
    severity: Severity
    category: Category
    description: str
    recommendation: str
    evidence: List[str] = field(default_factory=list)
    rule_id: str = ""
    object_id: str = ""
    risk_score: int = 0
    compliance_standards: List[ComplianceStandard] = field(default_factory=list)
    timestamp: datetime.datetime = field(default_factory=datetime.datetime.now)
    remediation_commands: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        data = asdict(self)
        data['severity'] = self.severity.value
        data['category'] = self.category.value
        data['compliance_standards'] = [std.value for std in self.compliance_standards]
        data['timestamp'] = self.timestamp.isoformat()
        return data

@dataclass
class SecurityMetrics:
    """Security metrics and scoring."""
    total_score: float = 0.0
    grade: str = "F"
    finding_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    risk_distribution: Dict[str, int] = field(default_factory=dict)
    category_breakdown: Dict[str, int] = field(default_factory=dict)
    top_risks: List[str] = field(default_factory=list)
    audit_duration: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)

# ============================================================================
# CISCO CONFIGURATION PARSER
# ============================================================================

class CiscoConfigParser:
    """Parses Cisco configuration files and extracts structured information."""
    
    def __init__(self, config_text: str):
        self.raw_content = config_text
        self.lines = config_text.splitlines()
        self._parse_sections()
        
    def _parse_sections(self):
        """Parse configuration into logical sections."""
        self.sections = defaultdict(list)
        self.interface_blocks = []
        self.line_blocks = []
        self.acl_blocks = []
        self.current_section = None
        
        current_block = []
        block_type = None
        
        for i, line in enumerate(self.lines):
            stripped = line.strip()
            
            # Skip empty lines
            if not stripped:
                continue
                
            # Check for section headers
            if stripped.startswith("!"):
                if current_block and block_type:
                    self._save_block(current_block, block_type)
                current_block = []
                block_type = None
                continue
                
            # Detect section starts
            if stripped.startswith("interface"):
                if current_block and block_type:
                    self._save_block(current_block, block_type)
                block_type = "interface"
                current_block = [line]
            elif stripped.startswith("line") and any(x in stripped for x in ["vty", "con", "aux"]):
                if current_block and block_type:
                    self._save_block(current_block, block_type)
                block_type = "line"
                current_block = [line]
            elif "access-list" in stripped or "ip access-list" in stripped:
                if current_block and block_type:
                    self._save_block(current_block, block_type)
                block_type = "acl"
                current_block = [line]
            elif current_block:
                # Continuation of current block
                if not stripped.startswith(" "):
                    # Indentation check (crude but works for most configs)
                    if current_block and block_type:
                        self._save_block(current_block, block_type)
                    block_type = None
                    current_block = []
                else:
                    current_block.append(line)
            else:
                # Global configuration
                self.sections["global"].append(line)
                
        # Save last block
        if current_block and block_type:
            self._save_block(current_block, block_type)
            
    def _save_block(self, block: List[str], block_type: str):
        """Save a configuration block."""
        if block_type == "interface":
            self.interface_blocks.append(block)
        elif block_type == "line":
            self.line_blocks.append(block)
        elif block_type == "acl":
            self.acl_blocks.append(block)
            
    def get_hostname(self) -> str:
        """Extract hostname from configuration."""
        for line in self.lines:
            if line.strip().startswith("hostname"):
                return line.strip().split()[1]
        return "UNKNOWN"
        
    def get_interface_blocks(self) -> List[List[str]]:
        """Get all interface configuration blocks."""
        return self.interface_blocks
        
    def get_vty_blocks(self) -> List[List[str]]:
        """Get VTY line configuration blocks."""
        vty_blocks = []
        for block in self.line_blocks:
            if any("vty" in line.lower() for line in block):
                vty_blocks.append(block)
        return vty_blocks
        
    def get_console_blocks(self) -> List[List[str]]:
        """Get console line configuration blocks."""
        console_blocks = []
        for block in self.line_blocks:
            if any("console" in line.lower() for line in block):
                console_blocks.append(block)
        return console_blocks
        
    def get_acl_blocks(self) -> List[List[str]]:
        """Get ACL configuration blocks."""
        return self.acl_blocks
        
    def find(self, pattern: str, context_lines: int = 0) -> List[Tuple[int, str, List[str]]]:
        """Search for pattern in configuration with context."""
        matches = []
        compiled = re.compile(pattern, re.IGNORECASE)
        
        for i, line in enumerate(self.lines):
            if compiled.search(line):
                start = max(0, i - context_lines)
                end = min(len(self.lines), i + context_lines + 1)
                context = self.lines[start:end]
                matches.append((i, line, context))
                
        return matches
        
    def find_in_block(self, block: List[str], pattern: str) -> bool:
        """Check if pattern exists in a configuration block."""
        compiled = re.compile(pattern, re.IGNORECASE)
        return any(compiled.search(line) for line in block)
        
    def get_block_lines(self, block: List[str]) -> List[str]:
        """Get all lines from a block."""
        return block
        
    def get_global_config(self) -> List[str]:
        """Get global configuration lines."""
        return self.sections["global"]

# ============================================================================
# SECURITY AUDITOR
# ============================================================================

class CiscoSecurityAuditor:
    """Main security auditing engine with comprehensive checks."""
    
    # Risk scoring matrix
    RISK_MATRIX = {
        Severity.CRITICAL: 10,
        Severity.HIGH: 7,
        Severity.MEDIUM: 4,
        Severity.LOW: 2,
        Severity.INFO: 0
    }
    
    # Compliance mapping for automatic tagging
    COMPLIANCE_MAPPING = {
        "CIS-BASIC-001": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-BASIC-002": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-BASIC-003": [ComplianceStandard.CIS],
        "CIS-BASIC-004": [ComplianceStandard.CIS],
        "CIS-BASIC-005": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-PRIV-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-PRIV-002": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-PRIV-003": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-PRIV-004": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-AAA-001": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-AAA-002": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-AAA-003": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-AAA-004": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-VTY-001": [ComplianceStandard.CIS],
        "CIS-VTY-002": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-VTY-003": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-VTY-004": [ComplianceStandard.CIS],
        "CIS-VTY-005": [ComplianceStandard.CIS],
        "CIS-VTY-006": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-VTY-007": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-SSH-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-SSH-002": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-SSH-003": [ComplianceStandard.CIS],
        "CIS-SSH-004": [ComplianceStandard.CIS],
        "CIS-SSH-005": [ComplianceStandard.CIS],
        "CIS-SNMP-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-SNMP-002": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-SNMP-003": [ComplianceStandard.CIS],
        "CIS-SNMP-004": [ComplianceStandard.CIS],
        "CIS-SNMP-005": [ComplianceStandard.CIS],
        "CIS-LOG-001": [ComplianceStandard.CIS],
        "CIS-LOG-002": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-LOG-003": [ComplianceStandard.CIS],
        "CIS-NTP-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-NTP-002": [ComplianceStandard.CIS],
        "CIS-HTTP-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-HTTP-002": [ComplianceStandard.CIS],
        "CIS-HTTP-003": [ComplianceStandard.CIS],
        "CIS-HTTP-004": [ComplianceStandard.CIS],
        "CIS-IF-001": [ComplianceStandard.CIS],
        "CIS-IF-002": [ComplianceStandard.CIS],
        "CIS-L2-001": [ComplianceStandard.CIS],
        "CIS-L2-002": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-L2-003": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-L2-004": [ComplianceStandard.CIS],
        "CIS-L2-005": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-L2-006": [ComplianceStandard.CIS],
        "CIS-DHCP-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-DHCP-002": [ComplianceStandard.CIS],
        "CIS-ARP-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-ROUTE-001": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-ROUTE-002": [ComplianceStandard.CIS],
        "CIS-ROUTE-003": [ComplianceStandard.CIS, ComplianceStandard.PCI_DSS],
        "CIS-CP-001": [ComplianceStandard.CIS],
        "CIS-ACL-001": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-MGMT-001": [ComplianceStandard.CIS, ComplianceStandard.NIST_800_53],
        "CIS-COMP-001": [ComplianceStandard.PCI_DSS, ComplianceStandard.NIST_800_53],
        "CIS-COMP-002": [ComplianceStandard.NIST_800_53],
    }
    
    def __init__(self, config_parser: CiscoConfigParser, quick_mode: bool = False):
        self.parser = config_parser
        self.quick_mode = quick_mode
        self.findings: List[AuditFinding] = []
        self.hostname = config_parser.get_hostname()
        
    def run_audit(self) -> List[AuditFinding]:
        """Execute all security checks."""
        start_time = datetime.datetime.now()
        
        # Execute all audit modules
        self._audit_basic_system()
        self._audit_enable_privilege()
        self._audit_aaa_security()
        self._audit_vty_remote_access()
        self._audit_ssh_management()
        self._audit_snmp()
        self._audit_logging_ntp_time()
        self._audit_http_https_mgmt()
        
        if not self.quick_mode:
            self._audit_interfaces_layer2_security()
            self._audit_dhcp_snooping_arp_inspection()
            self._audit_routing_control_plane()
            self._audit_acl_management_plane()
            self._audit_compliance_checks()
            
        end_time = datetime.datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        # Sort findings by severity
        severity_order = {s: i for i, s in enumerate([Severity.CRITICAL, Severity.HIGH, 
                                                     Severity.MEDIUM, Severity.LOW, Severity.INFO])}
        self.findings.sort(key=lambda x: severity_order[x.severity])
        
        return self.findings
        
    def _add_finding(self, 
                     finding_id: str,
                     title: str,
                     severity: Severity,
                     category: Category,
                     description: str,
                     recommendation: str,
                     evidence: Optional[List[str]] = None,
                     rule_id: str = "",
                     object_id: str = "",
                     remediation_commands: Optional[List[str]] = None):
        """Helper method to add a finding with automatic risk scoring."""
        
        # Auto-assign compliance standards from mapping
        compliance_standards = self.COMPLIANCE_MAPPING.get(finding_id, [])
        
        # Convert evidence to list of strings if it contains tuples
        cleaned_evidence = []
        if evidence:
            for item in evidence:
                if isinstance(item, tuple):
                    # Extract the actual line from tuple (i, line, context)
                    if len(item) > 1:
                        cleaned_evidence.append(str(item[1]))
                    else:
                        cleaned_evidence.append(str(item))
                else:
                    cleaned_evidence.append(str(item))
        
        finding = AuditFinding(
            id=finding_id,
            title=title,
            severity=severity,
            category=category,
            description=description,
            recommendation=recommendation,
            evidence=cleaned_evidence,
            rule_id=rule_id,
            object_id=object_id,
            risk_score=self.RISK_MATRIX[severity],
            compliance_standards=compliance_standards,
            remediation_commands=remediation_commands or []
        )
        
        self.findings.append(finding)
        
    # ========================================================================
    # AUDIT MODULES
    # ========================================================================
    
    def _audit_basic_system(self):
        """Check basic system configuration."""
        
        # Check for hostname
        if self.hostname == "UNKNOWN" or "router" in self.hostname.lower() or "switch" in self.hostname.lower():
            self._add_finding(
                finding_id="CIS-BASIC-001",
                title="Default or Generic Hostname",
                severity=Severity.LOW,
                category=Category.BASIC_SYSTEM,
                description="Device has a default or generic hostname configured.",
                recommendation="Configure a unique, descriptive hostname for proper identification.",
                evidence=[f"Current hostname: {self.hostname}"],
                remediation_commands=[f"hostname <UNIQUE_NAME>"]
            )
            
        # Check service password-encryption
        if not self.parser.find(r"service password-encryption"):
            evidence_lines = []
            for _, line, _ in self.parser.find(r"^enable|^username|^password", context_lines=2):
                evidence_lines.append(line)
            self._add_finding(
                finding_id="CIS-BASIC-002",
                title="Password Encryption Not Enabled",
                severity=Severity.HIGH,
                category=Category.BASIC_SYSTEM,
                description="The 'service password-encryption' command is not configured.",
                recommendation="Enable password encryption to protect clear-text passwords.",
                evidence=evidence_lines[:5],  # Limit to 5 lines
                remediation_commands=["service password-encryption"]
            )
            
        # Check for service pad
        pad_results = self.parser.find(r"service pad", context_lines=1)
        if pad_results:
            evidence_lines = [line for _, line, _ in pad_results]
            self._add_finding(
                finding_id="CIS-BASIC-003",
                title="PAD Service Enabled",
                severity=Severity.LOW,
                category=Category.BASIC_SYSTEM,
                description="Packet Assembly/Disassembly (PAD) service is enabled.",
                recommendation="Disable PAD service as it's rarely used and presents a potential attack vector.",
                evidence=evidence_lines,
                remediation_commands=["no service pad"]
            )
            
        # Check DNS domain lookup
        if not self.parser.find(r"no ip domain-lookup"):
            domain_results = self.parser.find(r"ip domain-lookup|no ip domain-lookup", context_lines=1)
            evidence_lines = [line for _, line, _ in domain_results] if domain_results else []
            self._add_finding(
                finding_id="CIS-BASIC-004",
                title="DNS Domain Lookup Enabled",
                severity=Severity.MEDIUM,
                category=Category.BASIC_SYSTEM,
                description="DNS domain lookup is enabled, which can cause delays on typos.",
                recommendation="Disable DNS domain lookup to prevent unintended DNS queries.",
                evidence=evidence_lines,
                remediation_commands=["no ip domain-lookup"]
            )
            
        # Check login banners
        banner_checks = [
            (r"banner motd", "MOTD Banner"),
            (r"banner login", "Login Banner"),
            (r"banner exec", "Exec Banner")
        ]
        
        for pattern, banner_type in banner_checks:
            if not self.parser.find(pattern):
                self._add_finding(
                    finding_id="CIS-BASIC-005",
                    title=f"{banner_type} Not Configured",
                    severity=Severity.MEDIUM,
                    category=Category.BASIC_SYSTEM,
                    description=f"Legal {banner_type} is not configured.",
                    recommendation=f"Configure a {banner_type} with appropriate legal warning text.",
                    evidence=[],
                    remediation_commands=[f'banner {banner_type.lower().replace(" ", "-")} ^\nAuthorized Access Only\nViolators will be prosecuted\n^']
                )
                
    def _audit_enable_privilege(self):
        """Check enable/privilege level security."""
        
        # Check for enable secret
        if not self.parser.find(r"enable secret"):
            # Check for enable password (weak)
            if self.parser.find(r"enable password"):
                evidence_lines = []
                for _, line, _ in self.parser.find(r"enable password", context_lines=1):
                    evidence_lines.append(line)
                self._add_finding(
                    finding_id="CIS-PRIV-001",
                    title="Weak Enable Password (Not Secret)",
                    severity=Severity.HIGH,
                    category=Category.PRIVILEGE,
                    description="Device uses 'enable password' instead of 'enable secret'.",
                    recommendation="Replace 'enable password' with 'enable secret' for stronger encryption.",
                    evidence=evidence_lines,
                    remediation_commands=["enable secret <STRONG_PASSWORD>", "no enable password"]
                )
            else:
                self._add_finding(
                    finding_id="CIS-PRIV-002",
                    title="No Enable Authentication Configured",
                    severity=Severity.CRITICAL,
                    category=Category.PRIVILEGE,
                    description="No enable authentication method is configured.",
                    recommendation="Configure 'enable secret' for privileged EXEC mode access.",
                    evidence=[],
                    remediation_commands=["enable secret <STRONG_PASSWORD>"]
                )
                
        # Check for plain-text passwords
        plaintext_passwords = self.parser.find(r"password\s+\d", context_lines=1)
        if plaintext_passwords:
            evidence_lines = [line for _, line, _ in plaintext_passwords]
            self._add_finding(
                finding_id="CIS-PRIV-003",
                title="Potential Plain-Text Passwords Detected",
                severity=Severity.HIGH,
                category=Category.PRIVILEGE,
                description="Potential plain-text passwords found in configuration.",
                recommendation="Use 'secret' instead of 'password' commands and enable 'service password-encryption'.",
                evidence=evidence_lines[:10],  # Limit to 10 lines
                remediation_commands=["service password-encryption"]
            )
            
        # Check privilege level configuration
        privilege_checks = self.parser.find(r"privilege\s+", context_lines=2)
        if not privilege_checks:
            self._add_finding(
                finding_id="CIS-PRIV-004",
                title="No Role-Based Privilege Configuration",
                severity=Severity.MEDIUM,
                category=Category.PRIVILEGE,
                description="No role-based privilege levels are configured.",
                recommendation="Implement privilege level configuration for role-based access control.",
                evidence=[],
                remediation_commands=["privilege exec level 5 show running-config", 
                                     "privilege exec level 10 configure terminal"]
            )
            
    def _audit_aaa_security(self):
        """Check AAA configuration."""
        
        # Check for AAA new-model
        if not self.parser.find(r"aaa new-model"):
            self._add_finding(
                finding_id="CIS-AAA-001",
                title="AAA New Model Not Enabled",
                severity=Severity.HIGH,
                category=Category.AAA_SECURITY,
                description="AAA new model is not enabled.",
                recommendation="Enable AAA new model for centralized authentication, authorization, and accounting.",
                evidence=[],
                remediation_commands=["aaa new-model"]
            )
        else:
            # AAA is enabled, check specific configurations
            
            # Check for authentication login
            if not self.parser.find(r"aaa authentication login"):
                self._add_finding(
                    finding_id="CIS-AAA-002",
                    title="No AAA Authentication Login Method",
                    severity=Severity.HIGH,
                    category=Category.AAA_SECURITY,
                    description="No AAA authentication login method is configured.",
                    recommendation="Configure AAA authentication login for console and VTY lines.",
                    evidence=[],
                    remediation_commands=[
                        "aaa authentication login default local",
                        "aaa authentication login CONSOLE local"
                    ]
                )
                
            # Check for authorization
            if not self.parser.find(r"aaa authorization"):
                self._add_finding(
                    finding_id="CIS-AAA-003",
                    title="No AAA Authorization Configured",
                    severity=Severity.MEDIUM,
                    category=Category.AAA_SECURITY,
                    description="AAA authorization is not configured.",
                    recommendation="Configure AAA authorization for command and network access control.",
                    evidence=[],
                    remediation_commands=[
                        "aaa authorization exec default local",
                        "aaa authorization commands 15 default local"
                    ]
                )
                
            # Check for accounting
            if not self.parser.find(r"aaa accounting"):
                self._add_finding(
                    finding_id="CIS-AAA-004",
                    title="No AAA Accounting Configured",
                    severity=Severity.MEDIUM,
                    category=Category.AAA_SECURITY,
                    description="AAA accounting is not configured for auditing.",
                    recommendation="Configure AAA accounting to log user activities.",
                    evidence=[],
                    remediation_commands=[
                        "aaa accounting exec default start-stop group tacacs+",
                        "aaa accounting commands 15 default start-stop group tacacs+"
                    ]
                )
                
    def _audit_vty_remote_access(self):
        """Check VTY/remote access security."""
        
        vty_blocks = self.parser.get_vty_blocks()
        
        if not vty_blocks:
            self._add_finding(
                finding_id="CIS-VTY-001",
                title="No VTY Lines Configured",
                severity=Severity.INFO,
                category=Category.REMOTE_ACCESS,
                description="No VTY lines are explicitly configured.",
                recommendation="Explicitly configure VTY lines for better security control.",
                evidence=[],
                remediation_commands=[
                    "line vty 0 15",
                    "transport input ssh",
                    "exec-timeout 10 0",
                    "login authentication default"
                ]
            )
            return
            
        for block in vty_blocks:
            block_lines = self.parser.get_block_lines(block)
            
            # Check transport input
            if not self.parser.find_in_block(block, r"transport input"):
                self._add_finding(
                    finding_id="CIS-VTY-002",
                    title="VTY Transport Method Not Specified",
                    severity=Severity.HIGH,
                    category=Category.REMOTE_ACCESS,
                    description="VTY transport input method is not explicitly configured.",
                    recommendation="Explicitly configure 'transport input ssh' to allow only SSH access.",
                    evidence=block_lines[:10],  # First 10 lines of block
                    remediation_commands=["transport input ssh"]
                )
            else:
                # Check for telnet
                if self.parser.find_in_block(block, r"transport input.*telnet"):
                    self._add_finding(
                        finding_id="CIS-VTY-003",
                        title="Telnet Enabled on VTY Lines",
                        severity=Severity.CRITICAL,
                        category=Category.REMOTE_ACCESS,
                        description="Telnet is enabled on VTY lines (insecure cleartext protocol).",
                        recommendation="Disable Telnet and use SSH exclusively for remote access.",
                        evidence=block_lines[:10],
                        remediation_commands=["transport input ssh", "no transport input telnet"]
                    )
                    
            # Check exec-timeout
            if not self.parser.find_in_block(block, r"exec-timeout"):
                self._add_finding(
                    finding_id="CIS-VTY-004",
                    title="No Session Timeout Configured",
                    severity=Severity.MEDIUM,
                    category=Category.REMOTE_ACCESS,
                    description="No exec-timeout configured on VTY lines.",
                    recommendation="Configure exec-timeout to automatically disconnect idle sessions.",
                    evidence=block_lines[:10],
                    remediation_commands=["exec-timeout 10 0"]
                )
            else:
                # Check timeout value
                timeout_match = re.search(r"exec-timeout\s+(\d+)\s+(\d+)", " ".join(block_lines), re.IGNORECASE)
                if timeout_match:
                    minutes = int(timeout_match.group(1))
                    if minutes > 30:  # Too long
                        self._add_finding(
                            finding_id="CIS-VTY-005",
                            title="Excessive Session Timeout",
                            severity=Severity.MEDIUM,
                            category=Category.REMOTE_ACCESS,
                            description=f"Session timeout is set to {minutes} minutes (too long).",
                            recommendation="Reduce exec-timeout to 10-15 minutes for better security.",
                            evidence=block_lines[:10],
                            remediation_commands=["exec-timeout 10 0"]
                        )
                        
            # Check access-class (VTY ACL)
            if not self.parser.find_in_block(block, r"access-class"):
                self._add_finding(
                    finding_id="CIS-VTY-006",
                    title="No VTY Access Control List",
                    severity=Severity.HIGH,
                    category=Category.REMOTE_ACCESS,
                    description="No access-class configured on VTY lines.",
                    recommendation="Configure access-class to restrict VTY access to trusted management hosts.",
                    evidence=block_lines[:10],
                    remediation_commands=["access-class <ACL_NAME> in"]
                )
                
            # Check login authentication
            if not self.parser.find_in_block(block, r"login authentication"):
                self._add_finding(
                    finding_id="CIS-VTY-007",
                    title="No AAA Authentication on VTY",
                    severity=Severity.HIGH,
                    category=Category.REMOTE_ACCESS,
                    description="No AAA authentication method configured on VTY lines.",
                    recommendation="Configure AAA authentication for VTY access.",
                    evidence=block_lines[:10],
                    remediation_commands=["login authentication default"]
                )
                
    def _audit_ssh_management(self):
        """Check SSH configuration."""
        
        # Check SSH version
        ssh_v1_results = self.parser.find(r"ip ssh version 1", context_lines=2)
        if ssh_v1_results:
            evidence_lines = [line for _, line, _ in ssh_v1_results]
            self._add_finding(
                finding_id="CIS-SSH-001",
                title="SSH Version 1 Enabled",
                severity=Severity.CRITICAL,
                category=Category.SSH_MANAGEMENT,
                description="SSH version 1 is enabled (vulnerable protocol).",
                recommendation="Disable SSH version 1 and enable SSH version 2 only.",
                evidence=evidence_lines,
                remediation_commands=["ip ssh version 2", "no ip ssh version 1"]
            )
            
        # Check if SSH version 2 is configured
        if not self.parser.find(r"ip ssh version 2"):
            ssh_results = self.parser.find(r"ip ssh", context_lines=2)
            evidence_lines = [line for _, line, _ in ssh_results] if ssh_results else []
            self._add_finding(
                finding_id="CIS-SSH-002",
                title="SSH Version 2 Not Explicitly Configured",
                severity=Severity.HIGH,
                category=Category.SSH_MANAGEMENT,
                description="SSH version 2 is not explicitly configured.",
                recommendation="Explicitly configure SSH version 2 for secure remote access.",
                evidence=evidence_lines,
                remediation_commands=["ip ssh version 2"]
            )
            
        # Check SSH RSA key modulus
        rsa_matches = self.parser.find(r"crypto key generate rsa modulus", context_lines=1)
        for _, line, context in rsa_matches:
            modulus_match = re.search(r"modulus\s+(\d+)", line, re.IGNORECASE)
            if modulus_match:
                modulus = int(modulus_match.group(1))
                if modulus < 2048:
                    evidence_lines = [line] + context[:5]
                    self._add_finding(
                        finding_id="CIS-SSH-003",
                        title="Weak RSA Key Modulus",
                        severity=Severity.HIGH,
                        category=Category.SSH_MANAGEMENT,
                        description=f"RSA key modulus is only {modulus} bits (weak).",
                        recommendation="Generate new RSA keys with at least 2048-bit modulus.",
                        evidence=evidence_lines,
                        remediation_commands=["crypto key zeroize rsa", "crypto key generate rsa modulus 2048"]
                    )
                    
        # Check SSH timeout
        if not self.parser.find(r"ip ssh time-out"):
            self._add_finding(
                finding_id="CIS-SSH-004",
                title="No SSH Timeout Configured",
                severity=Severity.MEDIUM,
                category=Category.SSH_MANAGEMENT,
                description="No SSH timeout is configured.",
                recommendation="Configure SSH timeout to disconnect idle SSH sessions.",
                evidence=[],
                remediation_commands=["ip ssh time-out 120"]
            )
            
        # Check SSH authentication retries
        if not self.parser.find(r"ip ssh authentication-retries"):
            self._add_finding(
                finding_id="CIS-SSH-005",
                title="No SSH Authentication Retry Limit",
                severity=Severity.MEDIUM,
                category=Category.SSH_MANAGEMENT,
                description="No SSH authentication retry limit is configured.",
                recommendation="Limit SSH authentication retries to prevent brute force attacks.",
                evidence=[],
                remediation_commands=["ip ssh authentication-retries 3"]
            )
            
    def _audit_snmp(self):
        """Check SNMP configuration."""
        
        # Check for public/private community strings
        snmp_communities = self.parser.find(r"snmp-server community", context_lines=1)
        
        for _, line, context in snmp_communities:
            line_lower = line.lower()
            
            # Check for default community strings
            if "public" in line_lower or "private" in line_lower:
                evidence_lines = [line] + context[:5]
                self._add_finding(
                    finding_id="CIS-SNMP-001",
                    title="Default SNMP Community String",
                    severity=Severity.CRITICAL,
                    category=Category.SNMP,
                    description="Default SNMP community string (public/private) detected.",
                    recommendation="Change default SNMP community strings to strong, unique values.",
                    evidence=evidence_lines,
                    remediation_commands=["no snmp-server community public", 
                                         "no snmp-server community private",
                                         "snmp-server community <STRONG_COMMUNITY> RO <ACL>"]
                )
                
            # Check for RW communities without ACL
            if "rw" in line_lower and not re.search(r"access-group\s+\d+", line_lower):
                evidence_lines = [line] + context[:5]
                self._add_finding(
                    finding_id="CIS-SNMP-002",
                    title="SNMP RW Community Without ACL",
                    severity=Severity.HIGH,
                    category=Category.SNMP,
                    description="SNMP read-write community without access control list.",
                    recommendation="Restrict SNMP RW communities with ACLs or use SNMPv3.",
                    evidence=evidence_lines,
                    remediation_commands=["snmp-server community <COMMUNITY> RW <ACL_NAME>"]
                )
                
            # Check RO communities without ACL
            if "ro" in line_lower and not re.search(r"access-group\s+\d+|access-list\s+\d+", line_lower):
                evidence_lines = [line] + context[:5]
                self._add_finding(
                    finding_id="CIS-SNMP-003",
                    title="SNMP RO Community Without ACL",
                    severity=Severity.MEDIUM,
                    category=Category.SNMP,
                    description="SNMP read-only community without access control list.",
                    recommendation="Restrict SNMP RO communities with ACLs or use SNMPv3.",
                    evidence=evidence_lines,
                    remediation_commands=["snmp-server community <COMMUNITY> RO <ACL_NAME>"]
                )
                
        # Check for SNMPv3
        if snmp_communities and not self.parser.find(r"snmp-server group.*v3|snmp-server user.*v3"):
            evidence_lines = []
            if snmp_communities:
                _, line, context = snmp_communities[0]
                evidence_lines = [line] + context[:5]
            self._add_finding(
                finding_id="CIS-SNMP-004",
                title="SNMPv2c in Use (No SNMPv3)",
                severity=Severity.MEDIUM,
                category=Category.SNMP,
                description="Device uses insecure SNMPv2c instead of SNMPv3.",
                recommendation="Migrate to SNMPv3 with authentication and encryption.",
                evidence=evidence_lines,
                remediation_commands=[
                    "snmp-server group <GROUP> v3 auth read <VIEW> write <VIEW>",
                    "snmp-server user <USER> <GROUP> v3 auth sha <AUTH_PASSWORD> priv aes 128 <PRIV_PASSWORD>"
                ]
            )
            
        # Check if SNMP is disabled (good practice if not needed)
        if not snmp_communities and not self.parser.find(r"snmp-server"):
            self._add_finding(
                finding_id="CIS-SNMP-005",
                title="SNMP Not Configured",
                severity=Severity.INFO,
                category=Category.SNMP,
                description="SNMP is not configured on the device.",
                recommendation="If SNMP is not needed, this is secure. If needed, configure SNMPv3 with proper security.",
                evidence=[],
                remediation_commands=[]
            )
            
    def _audit_logging_ntp_time(self):
        """Check logging, NTP, and time configuration."""
        
        # Check logging buffered
        if not self.parser.find(r"logging buffered"):
            self._add_finding(
                finding_id="CIS-LOG-001",
                title="No Buffered Logging Configured",
                severity=Severity.MEDIUM,
                category=Category.LOGGING_TIME,
                description="Buffered logging is not configured.",
                recommendation="Enable buffered logging for local log storage.",
                evidence=[],
                remediation_commands=["logging buffered informational"]
            )
            
        # Check for remote syslog
        if not self.parser.find(r"logging\s+\d+\.\d+\.\d+\.\d+"):
            self._add_finding(
                finding_id="CIS-LOG-002",
                title="No Remote Syslog Server Configured",
                severity=Severity.HIGH,
                category=Category.LOGGING_TIME,
                description="No remote syslog server is configured.",
                recommendation="Configure remote syslog servers for centralized log collection.",
                evidence=[],
                remediation_commands=["logging 10.0.0.100", "logging trap informational"]
            )
            
        # Check timestamps
        if not self.parser.find(r"service timestamps"):
            self._add_finding(
                finding_id="CIS-LOG-003",
                title="No Log Timestamps Configured",
                severity=Severity.MEDIUM,
                category=Category.LOGGING_TIME,
                description="Log timestamps are not configured.",
                recommendation="Enable timestamps with timezone for accurate log analysis.",
                evidence=[],
                remediation_commands=["service timestamps debug datetime msec localtime show-timezone",
                                     "service timestamps log datetime msec localtime show-timezone"]
            )
            
        # Check NTP configuration
        ntp_servers = self.parser.find(r"ntp server|ntp peer", context_lines=1)
        if not ntp_servers:
            self._add_finding(
                finding_id="CIS-NTP-001",
                title="No NTP Time Source Configured",
                severity=Severity.HIGH,
                category=Category.LOGGING_TIME,
                description="No NTP server or peer is configured.",
                recommendation="Configure at least 3 NTP servers for accurate time synchronization.",
                evidence=[],
                remediation_commands=[
                    "ntp server 10.0.0.1",
                    "ntp server 10.0.0.2",
                    "ntp server 10.0.0.3",
                    "ntp update-calendar"
                ]
            )
        else:
            # Check NTP authentication
            if not self.parser.find(r"ntp authenticate|ntp authentication-key"):
                evidence_lines = []
                if ntp_servers:
                    _, line, context = ntp_servers[0]
                    evidence_lines = [line] + context[:5]
                self._add_finding(
                    finding_id="CIS-NTP-002",
                    title="NTP Authentication Not Configured",
                    severity=Severity.MEDIUM,
                    category=Category.LOGGING_TIME,
                    description="NTP is not authenticated (susceptible to time spoofing).",
                    recommendation="Enable NTP authentication to prevent time spoofing attacks.",
                    evidence=evidence_lines,
                    remediation_commands=[
                        "ntp authenticate",
                        "ntp authentication-key 1 md5 <KEY>",
                        "ntp trusted-key 1"
                    ]
                )
                
    def _audit_http_https_mgmt(self):
        """Check HTTP/HTTPS management configuration."""
        
        # Check for HTTP server
        http_results = self.parser.find(r"ip http server", context_lines=2)
        if http_results:
            evidence_lines = [line for _, line, _ in http_results]
            self._add_finding(
                finding_id="CIS-HTTP-001",
                title="HTTP Server Enabled",
                severity=Severity.HIGH,
                category=Category.HTTP_MANAGEMENT,
                description="HTTP server is enabled (insecure cleartext protocol).",
                recommendation="Disable HTTP server and use HTTPS only for web management.",
                evidence=evidence_lines,
                remediation_commands=["no ip http server"]
            )
            
        # Check for HTTPS server
        if not self.parser.find(r"ip http secure-server"):
            self._add_finding(
                finding_id="CIS-HTTP-002",
                title="HTTPS Server Not Enabled",
                severity=Severity.MEDIUM,
                category=Category.HTTP_MANAGEMENT,
                description="HTTPS secure server is not enabled.",
                recommendation="Enable HTTPS secure server if web management is required.",
                evidence=[],
                remediation_commands=["ip http secure-server"]
            )
            
        # Check for HTTP/HTTPS ACLs
        http_acl = self.parser.find(r"ip http access-class", context_lines=1)
        https_acl = self.parser.find(r"ip http secure-server.*access-class", context_lines=1)
        
        if not http_acl and self.parser.find(r"ip http server"):
            http_results = self.parser.find(r"ip http", context_lines=2)
            evidence_lines = [line for _, line, _ in http_results] if http_results else []
            self._add_finding(
                finding_id="CIS-HTTP-003",
                title="No HTTP Access Control List",
                severity=Severity.HIGH,
                category=Category.HTTP_MANAGEMENT,
                description="HTTP server is enabled without access restrictions.",
                recommendation="Restrict HTTP access with an access-class.",
                evidence=evidence_lines,
                remediation_commands=["ip http access-class <ACL_NAME>"]
            )
            
        if not https_acl and self.parser.find(r"ip http secure-server"):
            https_results = self.parser.find(r"ip http secure-server", context_lines=2)
            evidence_lines = [line for _, line, _ in https_results] if https_results else []
            self._add_finding(
                finding_id="CIS-HTTP-004",
                title="No HTTPS Access Control List",
                severity=Severity.MEDIUM,
                category=Category.HTTP_MANAGEMENT,
                description="HTTPS server is enabled without access restrictions.",
                recommendation="Restrict HTTPS access with an access-class.",
                evidence=evidence_lines,
                remediation_commands=["ip http secure-server access-class <ACL_NAME>"]
            )
            
    def _audit_interfaces_layer2_security(self):
        """Check interface and Layer 2 security configuration."""
        
        interface_blocks = self.parser.get_interface_blocks()
        
        for block in interface_blocks:
            block_lines = self.parser.get_block_lines(block)
            if not block_lines:
                continue
                
            interface_name = block_lines[0].strip()
            
            # Skip loopback interfaces
            if "loopback" in interface_name.lower():
                continue
                
            # Check for description
            if not self.parser.find_in_block(block, r"description"):
                self._add_finding(
                    finding_id="CIS-IF-001",
                    title="Interface Without Description",
                    severity=Severity.LOW,
                    category=Category.INTERFACE_SECURITY,
                    description=f"Interface {interface_name} has no description.",
                    recommendation="Add descriptive text to all interfaces for documentation.",
                    evidence=block_lines[:5],
                    object_id=interface_name,
                    remediation_commands=[f"interface {interface_name}", "description <DESCRIPTION>"]
                )
                
            # Check for shutdown status on potentially unused interfaces
            if not self.parser.find_in_block(block, r"shutdown"):
                # Check if interface has no IP and no switchport config (might be unused)
                has_ip = self.parser.find_in_block(block, r"ip address")
                has_switchport = self.parser.find_in_block(block, r"switchport")
                
                if not has_ip and not has_switchport and len(block_lines) < 5:  # Very basic config
                    self._add_finding(
                        finding_id="CIS-IF-002",
                        title="Potentially Unused Interface Not Shutdown",
                        severity=Severity.MEDIUM,
                        category=Category.INTERFACE_SECURITY,
                        description=f"Interface {interface_name} appears unused but is not shutdown.",
                        recommendation="Shutdown unused interfaces to reduce attack surface.",
                        evidence=block_lines,
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", "shutdown"]
                    )
                    
            # Check for switchport mode access
            if self.parser.find_in_block(block, r"switchport mode access"):
                # Check for portfast
                if not self.parser.find_in_block(block, r"spanning-tree portfast"):
                    self._add_finding(
                        finding_id="CIS-L2-001",
                        title="Access Port Without PortFast",
                        severity=Severity.MEDIUM,
                        category=Category.L2_SECURITY,
                        description=f"Access port {interface_name} does not have PortFast enabled.",
                        recommendation="Enable PortFast on access ports for faster convergence.",
                        evidence=block_lines[:10],
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", 
                                            "spanning-tree portfast"]
                    )
                    
                # Check for BPDU guard
                if not self.parser.find_in_block(block, r"spanning-tree bpduguard"):
                    self._add_finding(
                        finding_id="CIS-L2-002",
                        title="Access Port Without BPDU Guard",
                        severity=Severity.HIGH,
                        category=Category.L2_SECURITY,
                        description=f"Access port {interface_name} does not have BPDU guard enabled.",
                        recommendation="Enable BPDU guard to prevent STP attacks.",
                        evidence=block_lines[:10],
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", 
                                            "spanning-tree bpduguard enable"]
                    )
                    
            # Check for trunk ports
            if self.parser.find_in_block(block, r"switchport mode trunk"):
                # Check for allowed VLANs
                if self.parser.find_in_block(block, r"switchport trunk allowed vlan all"):
                    self._add_finding(
                        finding_id="CIS-L2-003",
                        title="Trunk Port Allows All VLANs",
                        severity=Severity.HIGH,
                        category=Category.L2_SECURITY,
                        description=f"Trunk port {interface_name} allows all VLANs.",
                        recommendation="Prune unnecessary VLANs from trunk ports.",
                        evidence=block_lines[:10],
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", 
                                            "switchport trunk allowed vlan 10,20,30"]
                    )
                    
                # Check native VLAN
                if not self.parser.find_in_block(block, r"switchport trunk native vlan"):
                    self._add_finding(
                        finding_id="CIS-L2-004",
                        title="Trunk Port Without Explicit Native VLAN",
                        severity=Severity.MEDIUM,
                        category=Category.L2_SECURITY,
                        description=f"Trunk port {interface_name} has no explicit native VLAN.",
                        recommendation="Explicitly configure native VLAN (not VLAN 1).",
                        evidence=block_lines[:10],
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", 
                                            "switchport trunk native vlan 999"]
                    )
                else:
                    # Check if native VLAN is VLAN 1
                    native_match = re.search(r"switchport trunk native vlan\s+(\d+)", 
                                           " ".join(block_lines), re.IGNORECASE)
                    if native_match and native_match.group(1) == "1":
                        self._add_finding(
                            finding_id="CIS-L2-005",
                            title="Trunk Port Using VLAN 1 as Native",
                            severity=Severity.HIGH,
                            category=Category.L2_SECURITY,
                            description=f"Trunk port {interface_name} uses VLAN 1 as native VLAN.",
                            recommendation="Change native VLAN to something other than VLAN 1.",
                            evidence=block_lines[:10],
                            object_id=interface_name,
                            remediation_commands=[f"interface {interface_name}", 
                                                "switchport trunk native vlan 999"]
                        )
                        
            # Check for storm control
            if not self.parser.find_in_block(block, r"storm-control"):
                self._add_finding(
                    finding_id="CIS-L2-006",
                    title="No Storm Control Configured",
                    severity=Severity.MEDIUM,
                    category=Category.L2_SECURITY,
                    description=f"Interface {interface_name} has no storm control configured.",
                    recommendation="Configure storm control to prevent broadcast storms.",
                    evidence=block_lines[:10],
                    object_id=interface_name,
                    remediation_commands=[f"interface {interface_name}", 
                                        "storm-control broadcast level 50.00",
                                        "storm-control multicast level 50.00"]
                )
                
    def _audit_dhcp_snooping_arp_inspection(self):
        """Check DHCP snooping and Dynamic ARP inspection."""
        
        # Check DHCP snooping globally
        if not self.parser.find(r"ip dhcp snooping"):
            self._add_finding(
                finding_id="CIS-DHCP-001",
                title="DHCP Snooping Not Enabled",
                severity=Severity.HIGH,
                category=Category.DHCP_SECURITY,
                description="DHCP snooping is not enabled globally.",
                recommendation="Enable DHCP snooping to prevent rogue DHCP servers.",
                evidence=[],
                remediation_commands=["ip dhcp snooping", "ip dhcp snooping vlan 10,20,30"]
            )
        else:
            # Check if enabled on VLANs
            if not self.parser.find(r"ip dhcp snooping vlan"):
                dhcp_results = self.parser.find(r"ip dhcp snooping", context_lines=2)
                evidence_lines = [line for _, line, _ in dhcp_results] if dhcp_results else []
                self._add_finding(
                    finding_id="CIS-DHCP-002",
                    title="DHCP Snooping Not Enabled on Specific VLANs",
                    severity=Severity.MEDIUM,
                    category=Category.DHCP_SECURITY,
                    description="DHCP snooping is enabled but not applied to any VLANs.",
                    recommendation="Apply DHCP snooping to user VLANs.",
                    evidence=evidence_lines,
                    remediation_commands=["ip dhcp snooping vlan 10,20,30"]
                )
                
        # Check Dynamic ARP Inspection
        if not self.parser.find(r"ip arp inspection"):
            self._add_finding(
                finding_id="CIS-ARP-001",
                title="Dynamic ARP Inspection Not Enabled",
                severity=Severity.HIGH,
                category=Category.ARP_SECURITY,
                description="Dynamic ARP Inspection is not enabled.",
                recommendation="Enable Dynamic ARP Inspection to prevent ARP spoofing.",
                evidence=[],
                remediation_commands=["ip arp inspection vlan 10,20,30"]
            )
            
    def _audit_routing_control_plane(self):
        """Check routing and control plane security."""
        
        # Check for IP source-route
        source_route_results = self.parser.find(r"ip source-route", context_lines=1)
        if source_route_results:
            evidence_lines = [line for _, line, _ in source_route_results]
            self._add_finding(
                finding_id="CIS-ROUTE-001",
                title="IP Source Routing Enabled",
                severity=Severity.HIGH,
                category=Category.ROUTING_SECURITY,
                description="IP source routing is enabled (deprecated and insecure).",
                recommendation="Disable IP source routing.",
                evidence=evidence_lines,
                remediation_commands=["no ip source-route"]
            )
            
        # Check for IP redirects (sampling a few interfaces)
        interface_blocks = self.parser.get_interface_blocks()[:10]  # Check first 10 interfaces
        for block in interface_blocks:
            if not self.parser.find_in_block(block, r"no ip redirects"):
                interface_name = block[0].strip() if block else ""
                if interface_name:
                    self._add_finding(
                        finding_id="CIS-ROUTE-002",
                        title="IP Redirects Enabled on Interface",
                        severity=Severity.MEDIUM,
                        category=Category.ROUTING_SECURITY,
                        description=f"IP redirects are enabled on {interface_name}.",
                        recommendation="Disable IP redirects on all interfaces.",
                        evidence=block[:5],
                        object_id=interface_name,
                        remediation_commands=[f"interface {interface_name}", "no ip redirects"]
                    )
                    
        # Check for IP directed-broadcast
        if not self.parser.find(r"no ip directed-broadcast"):
            self._add_finding(
                finding_id="CIS-ROUTE-003",
                title="IP Directed-Broadcast Not Disabled",
                severity=Severity.HIGH,
                category=Category.ROUTING_SECURITY,
                description="IP directed-broadcast is not disabled globally.",
                recommendation="Disable IP directed-broadcast to prevent smurf attacks.",
                evidence=[],
                remediation_commands=["no ip directed-broadcast"]
            )
            
        # Check for control-plane policing
        if not self.parser.find(r"control-plane"):
            self._add_finding(
                finding_id="CIS-CP-001",
                title="No Control-Plane Protection",
                severity=Severity.MEDIUM,
                category=Category.CONTROL_PLANE,
                description="No control-plane policing or protection configured.",
                recommendation="Implement control-plane protection to safeguard the router CPU.",
                evidence=[],
                remediation_commands=[
                    "control-plane",
                    "service-policy input CONTROL_PLANE_INPUT"
                ]
            )
            
    def _audit_acl_management_plane(self):
        """Check ACLs and management plane protection."""
        
        acl_blocks = self.parser.get_acl_blocks()
        
        # Check for extremely permissive ACLs
        for block in acl_blocks[:5]:  # Check first 5 ACLs
            block_text = " ".join(block)
            # Look for permit ip any any
            if re.search(r"permit\s+ip\s+any\s+any", block_text, re.IGNORECASE):
                acl_name = ""
                for line in block:
                    if "access-list" in line.lower():
                        parts = line.strip().split()
                        if len(parts) > 1:
                            acl_name = parts[-1]
                        break
                        
                self._add_finding(
                    finding_id="CIS-ACL-001",
                    title="Overly Permissive ACL Rule",
                    severity=Severity.HIGH,
                    category=Category.ACL_SECURITY,
                    description=f"ACL '{acl_name}' contains 'permit ip any any' rule.",
                    recommendation="Replace with more restrictive rules following least privilege.",
                    evidence=block[:10],  # First 10 lines of ACL
                    object_id=acl_name,
                    remediation_commands=[f"no {line.strip()}" for line in block if "permit ip any any" in line.lower()][:3]
                )
                
        # Check if any ACLs are applied to VTY
        vty_blocks = self.parser.get_vty_blocks()
        has_vty_acl = False
        for block in vty_blocks:
            if self.parser.find_in_block(block, r"access-class"):
                has_vty_acl = True
                break
                
        if not has_vty_acl and vty_blocks:
            self._add_finding(
                finding_id="CIS-MGMT-001",
                title="No Management Plane ACL on VTY",
                severity=Severity.HIGH,
                category=Category.MANAGEMENT_PLANE,
                description="No access-class (ACL) applied to VTY lines.",
                recommendation="Apply restrictive ACL to VTY lines to limit management access.",
                evidence=vty_blocks[0][:10] if vty_blocks else [],
                remediation_commands=["line vty 0 15", "access-class <MGMT_ACL> in"]
            )
            
    def _audit_compliance_checks(self):
        """Additional compliance-specific checks."""
        
        # Check password minimum length (if we can find it)
        if not self.parser.find(r"security passwords min-length"):
            self._add_finding(
                finding_id="CIS-COMP-001",
                title="No Password Minimum Length Requirement",
                severity=Severity.MEDIUM,
                category=Category.COMPLIANCE,
                description="No minimum password length is configured.",
                recommendation="Configure minimum password length of at least 10 characters.",
                evidence=[],
                remediation_commands=["security passwords min-length 10"]
            )
            
        # Check login delay
        if not self.parser.find(r"login delay"):
            self._add_finding(
                finding_id="CIS-COMP-002",
                title="No Login Delay Configured",
                severity=Severity.LOW,
                category=Category.COMPLIANCE,
                description="No login delay is configured to slow down brute force attacks.",
                recommendation="Configure login delay to slow down authentication attempts.",
                evidence=[],
                remediation_commands=["login delay 1"]
            )

# ============================================================================
# METRICS CALCULATOR
# ============================================================================

class SecurityMetricsCalculator:
    """Calculates security metrics and scoring."""
    
    @staticmethod
    def calculate(findings: List[AuditFinding], audit_duration: float = 0.0) -> SecurityMetrics:
        """Calculate security metrics from findings."""
        
        metrics = SecurityMetrics()
        metrics.finding_count = len(findings)
        metrics.audit_duration = audit_duration
        
        # Count by severity
        for finding in findings:
            if finding.severity == Severity.CRITICAL:
                metrics.critical_count += 1
            elif finding.severity == Severity.HIGH:
                metrics.high_count += 1
            elif finding.severity == Severity.MEDIUM:
                metrics.medium_count += 1
            elif finding.severity == Severity.LOW:
                metrics.low_count += 1
            elif finding.severity == Severity.INFO:
                metrics.info_count += 1
                
        # Risk distribution
        metrics.risk_distribution = {
            "CRITICAL": metrics.critical_count,
            "HIGH": metrics.high_count,
            "MEDIUM": metrics.medium_count,
            "LOW": metrics.low_count,
            "INFO": metrics.info_count
        }
        
        # Category breakdown
        category_counts = Counter([finding.category.value for finding in findings])
        metrics.category_breakdown = dict(category_counts)
        
        # Top risks (categories with most findings)
        metrics.top_risks = [cat for cat, _ in category_counts.most_common(3)]
        
        # Calculate total score (0-100, higher is better)
        total_risk = sum(finding.risk_score for finding in findings)
        max_possible_risk = len(findings) * 10  # Assuming all could be CRITICAL
        
        if max_possible_risk > 0:
            risk_percentage = (total_risk / max_possible_risk) * 100
            metrics.total_score = max(0, 100 - risk_percentage)
        else:
            metrics.total_score = 100
            
        # Assign grade
        metrics.grade = SecurityMetricsCalculator._calculate_grade(metrics.total_score)
        
        return metrics
        
    @staticmethod
    def _calculate_grade(score: float) -> str:
        """Calculate letter grade from score."""
        if score >= 97:
            return "A+"
        elif score >= 93:
            return "A"
        elif score >= 90:
            return "A-"
        elif score >= 87:
            return "B+"
        elif score >= 83:
            return "B"
        elif score >= 80:
            return "B-"
        elif score >= 77:
            return "C+"
        elif score >= 73:
            return "C"
        elif score >= 70:
            return "C-"
        elif score >= 67:
            return "D+"
        elif score >= 63:
            return "D"
        elif score >= 60:
            return "D-"
        else:
            return "F"

# ============================================================================
# PROFESSIONAL REPORT GENERATOR (IMPROVED WITH ERROR HANDLING)
# ============================================================================

class ProfessionalReportGenerator:
    """Generates professional security audit reports in multiple formats."""
    
    def __init__(self, hostname: str, findings: List[AuditFinding], 
                 metrics: SecurityMetrics, output_dir: str):
        self.hostname = hostname
        self.findings = findings
        self.metrics = metrics
        self.output_dir = output_dir
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        
        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)
        
    def generate_all_reports(self):
        """Generate all report formats with error handling."""
        try:
            self.generate_json_report()
        except Exception as e:
            print(f"  ⚠️  Error generating JSON report: {str(e)[:100]}")
            
        try:
            self.generate_csv_report()
        except Exception as e:
            print(f"  ⚠️  Error generating CSV report: {str(e)[:100]}")
            
        try:
            self.generate_html_dashboard()
        except Exception as e:
            print(f"  ⚠️  Error generating HTML dashboard: {str(e)[:100]}")
            
        try:
            self.generate_executive_summary()
        except Exception as e:
            print(f"  ⚠️  Error generating executive summary: {str(e)[:100]}")
            
        try:
            self.generate_technical_report()
        except Exception as e:
            print(f"  ⚠️  Error generating technical report: {str(e)[:100]}")
            
        try:
            self.generate_remediation_plan()
        except Exception as e:
            print(f"  ⚠️  Error generating remediation plan: {str(e)[:100]}")
            
        try:
            self.generate_compliance_report()
        except Exception as e:
            print(f"  ⚠️  Error generating compliance report: {str(e)[:100]}")
        
    def generate_json_report(self):
        """Generate JSON export of findings and metrics."""
        report = {
            "metadata": {
                "hostname": self.hostname,
                "audit_date": self.timestamp,
                "audit_tool": "Cisco Enterprise Security Auditor - Ultimate Edition",
                "version": "1.0.0"
            },
            "metrics": self.metrics.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings]
        }
        
        filename = os.path.join(self.output_dir, f"audit_{self.hostname}_{self.timestamp}.json")
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str)
            
        print(f"  ✓ JSON report saved: {filename}")
        
    def generate_csv_report(self):
        """Generate CSV export of findings."""
        filename = os.path.join(self.output_dir, f"findings_{self.hostname}_{self.timestamp}.csv")
        
        with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['ID', 'Title', 'Severity', 'Category', 'Risk Score', 
                         'Description', 'Recommendation', 'Evidence', 'Compliance Standards']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for finding in self.findings:
                # Safely extract evidence as string
                evidence_text = ' | '.join([str(item)[:200] for item in finding.evidence[:3]])
                
                writer.writerow({
                    'ID': finding.id,
                    'Title': finding.title,
                    'Severity': finding.severity.value,
                    'Category': finding.category.value,
                    'Risk Score': finding.risk_score,
                    'Description': finding.description[:500],  # Limit description length
                    'Recommendation': finding.recommendation[:500],
                    'Evidence': evidence_text,
                    'Compliance Standards': ', '.join([std.value for std in finding.compliance_standards])
                })
                
        print(f"  ✓ CSV report saved: {filename}")
        
    def generate_html_dashboard(self):
        """Generate interactive HTML dashboard."""
        filename = os.path.join(self.output_dir, f"dashboard_{self.hostname}_{self.timestamp}.html")
        
        # Prepare data for charts
        severity_data = [
            {"label": "CRITICAL", "value": self.metrics.critical_count, "color": "#dc3545"},
            {"label": "HIGH", "value": self.metrics.high_count, "color": "#fd7e14"},
            {"label": "MEDIUM", "value": self.metrics.medium_count, "color": "#ffc107"},
            {"label": "LOW", "value": self.metrics.low_count, "color": "#0dcaf0"},
            {"label": "INFO", "value": self.metrics.info_count, "color": "#6c757d"}
        ]
        
        category_data = []
        for category, count in self.metrics.category_breakdown.items():
            category_data.append({"category": category, "count": count})
        
        # Limit findings for HTML display to prevent huge files
        display_findings = self.findings[:200]  # Show first 200 findings
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cisco Security Audit Dashboard - {self.hostname}</title>
    
    <!-- Bootstrap 5 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/css/bootstrap.min.css" rel="stylesheet">
    <!-- Font Awesome -->
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <!-- Chart.js -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <!-- DataTables -->
    <link rel="stylesheet" href="https://cdn.datatables.net/1.13.4/css/dataTables.bootstrap5.min.css">
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <script src="https://cdn.datatables.net/1.13.4/js/jquery.dataTables.min.js"></script>
    <script src="https://cdn.datatables.net/1.13.4/js/dataTables.bootstrap5.min.js"></script>
    
    <style>
        body {{
            background-color: #f8f9fa;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }}
        .security-score {{
            font-size: 4rem;
            font-weight: bold;
        }}
        .grade-a {{ color: #198754; }}
        .grade-b {{ color: #ffc107; }}
        .grade-c {{ color: #fd7e14; }}
        .grade-d {{ color: #dc3545; }}
        .grade-f {{ color: #6c757d; }}
        .severity-badge {{
            padding: 0.25em 0.6em;
            border-radius: 0.25rem;
            font-weight: bold;
        }}
        .severity-critical {{ background-color: #dc3545; color: white; }}
        .severity-high {{ background-color: #fd7e14; color: white; }}
        .severity-medium {{ background-color: #ffc107; color: white; }}
        .severity-low {{ background-color: #0dcaf0; color: white; }}
        .severity-info {{ background-color: #6c757d; color: white; }}
        .card {{
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            margin-bottom: 20px;
            border: none;
        }}
        .card-header {{
            background-color: #2c3e50;
            color: white;
            border-radius: 10px 10px 0 0 !important;
            padding: 15px 20px;
        }}
        .table-hover tbody tr:hover {{
            background-color: rgba(0, 123, 255, 0.1);
            cursor: pointer;
        }}
        .finding-details {{
            max-height: 300px;
            overflow-y: auto;
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            font-family: monospace;
            font-size: 0.9em;
            white-space: pre-wrap;
        }}
        .modal-lg {{
            max-width: 90%;
        }}
    </style>
</head>
<body>
    <div class="container-fluid py-4">
        <!-- Header -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-header d-flex justify-content-between align-items-center">
                        <h2 class="mb-0">
                            <i class="fas fa-shield-alt me-2"></i>
                            Cisco Security Audit Dashboard
                        </h2>
                        <span class="badge bg-light text-dark fs-6">
                            <i class="fas fa-calendar me-1"></i>
                            {datetime.datetime.now().strftime("%Y-%m-%d %H:%M")}
                        </span>
                    </div>
                    <div class="card-body">
                        <div class="row align-items-center">
                            <div class="col-md-3 text-center">
                                <div class="security-score {self._get_grade_class(self.metrics.grade)}">
                                    {self.metrics.total_score:.1f}
                                </div>
                                <div class="fs-4 fw-bold {self._get_grade_class(self.metrics.grade)}">
                                    Grade: {self.metrics.grade}
                                </div>
                                <div class="text-muted">Security Score</div>
                            </div>
                            <div class="col-md-9">
                                <h3>{self.hostname}</h3>
                                <p class="lead">
                                    {self._get_security_summary()}
                                </p>
                                <div class="row mt-3">
                                    <div class="col">
                                        <div class="d-flex align-items-center">
                                            <span class="severity-badge severity-critical me-2">CRITICAL</span>
                                            <span class="fs-5 fw-bold">{self.metrics.critical_count}</span>
                                        </div>
                                    </div>
                                    <div class="col">
                                        <div class="d-flex align-items-center">
                                            <span class="severity-badge severity-high me-2">HIGH</span>
                                            <span class="fs-5 fw-bold">{self.metrics.high_count}</span>
                                        </div>
                                    </div>
                                    <div class="col">
                                        <div class="d-flex align-items-center">
                                            <span class="severity-badge severity-medium me-2">MEDIUM</span>
                                            <span class="fs-5 fw-bold">{self.metrics.medium_count}</span>
                                        </div>
                                    </div>
                                    <div class="col">
                                        <div class="d-flex align-items-center">
                                            <span class="severity-badge severity-low me-2">LOW</span>
                                            <span class="fs-5 fw-bold">{self.metrics.low_count}</span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Charts Row -->
        <div class="row mb-4">
            <!-- Risk Distribution Chart -->
            <div class="col-md-6">
                <div class="card h-100">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-chart-pie me-2"></i>Risk Distribution</h5>
                    </div>
                    <div class="card-body">
                        <canvas id="riskChart" width="400" height="300"></canvas>
                    </div>
                </div>
            </div>
            
            <!-- Category Breakdown Chart -->
            <div class="col-md-6">
                <div class="card h-100">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-chart-bar me-2"></i>Findings by Category</h5>
                    </div>
                    <div class="card-body">
                        <canvas id="categoryChart" width="400" height="300"></canvas>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Findings Table -->
        <div class="row">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-list-alt me-2"></i>Security Findings ({len(display_findings)} of {len(self.findings)} total)</h5>
                    </div>
                    <div class="card-body">
                        <table id="findingsTable" class="table table-hover">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Title</th>
                                    <th>Severity</th>
                                    <th>Category</th>
                                    <th>Risk Score</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                {self._generate_findings_table_rows(display_findings)}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Findings Details Modal -->
    <div class="modal fade" id="findingModal" tabindex="-1" aria-labelledby="findingModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-lg">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title" id="findingModalLabel">Finding Details</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body" id="findingDetails">
                    <!-- Content populated by JavaScript -->
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Bootstrap JS Bundle -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/js/bootstrap.bundle.min.js"></script>
    
    <script>
        // Initialize DataTable
        $(document).ready(function() {{
            $('#findingsTable').DataTable({{
                "pageLength": 25,
                "order": [[4, 'desc']], // Sort by risk score descending
                "language": {{
                    "search": "Filter findings:"
                }}
            }});
        }});
        
        // Risk Distribution Chart
        const riskCtx = document.getElementById('riskChart').getContext('2d');
        const riskChart = new Chart(riskCtx, {{
            type: 'doughnut',
            data: {{
                labels: {json.dumps([d['label'] for d in severity_data])},
                datasets: [{{
                    data: {json.dumps([d['value'] for d in severity_data])},
                    backgroundColor: {json.dumps([d['color'] for d in severity_data])},
                    borderWidth: 2,
                    borderColor: '#fff'
                }}]
            }},
            options: {{
                responsive: true,
                plugins: {{
                    legend: {{
                        position: 'bottom',
                    }},
                    tooltip: {{
                        callbacks: {{
                            label: function(context) {{
                                return `${{context.label}}: ${{context.raw}} findings`;
                            }}
                        }}
                    }}
                }}
            }}
        }});
        
        // Category Breakdown Chart
        const categoryCtx = document.getElementById('categoryChart').getContext('2d');
        const categoryChart = new Chart(categoryCtx, {{
            type: 'bar',
            data: {{
                labels: {json.dumps([d['category'] for d in category_data])},
                datasets: [{{
                    label: 'Findings Count',
                    data: {json.dumps([d['count'] for d in category_data])},
                    backgroundColor: '#2c3e50',
                    borderColor: '#34495e',
                    borderWidth: 1
                }}]
            }},
            options: {{
                responsive: true,
                scales: {{
                    y: {{
                        beginAtZero: true,
                        title: {{
                            display: true,
                            text: 'Number of Findings'
                        }}
                    }},
                    x: {{
                        ticks: {{
                            maxRotation: 45,
                            minRotation: 45
                        }},
                        title: {{
                            display: true,
                            text: 'Category'
                        }}
                    }}
                }},
                plugins: {{
                    legend: {{
                        display: false
                    }}
                }}
            }}
        }});
        
        // Finding details modal
        const findingDetails = {{
            {self._generate_finding_details_js(display_findings)}
        }};
        
        function showFindingDetails(findingId) {{
            const details = findingDetails[findingId];
            if (details) {{
                document.getElementById('findingDetails').innerHTML = details;
                const modal = new bootstrap.Modal(document.getElementById('findingModal'));
                modal.show();
            }}
        }}
    </script>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"  ✓ HTML dashboard saved: {filename}")
        
    def generate_executive_summary(self):
        """Generate executive summary HTML report."""
        filename = os.path.join(self.output_dir, f"executive_summary_{self.hostname}_{self.timestamp}.html")
        
        # Get top 5 critical/high findings
        top_findings = []
        for finding in self.findings:
            if finding.severity in [Severity.CRITICAL, Severity.HIGH]:
                top_findings.append(finding)
                if len(top_findings) >= 5:
                    break
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Executive Summary - Cisco Security Audit</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {{ font-family: 'Arial', sans-serif; }}
        .executive-header {{ 
            background: linear-gradient(135deg, #2c3e50 0%, #4a6491 100%);
            color: white;
            padding: 40px 0;
            margin-bottom: 30px;
        }}
        .score-card {{
            background: white;
            border-radius: 10px;
            padding: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
            text-align: center;
            margin-bottom: 30px;
        }}
        .score-value {{
            font-size: 72px;
            font-weight: bold;
            line-height: 1;
        }}
        .grade-{self.metrics.grade.replace('+', 'plus').replace('-', 'minus')} {{
            color: {self._get_grade_color(self.metrics.grade)};
        }}
        .risk-matrix {{
            border-collapse: separate;
            border-spacing: 5px;
        }}
        .risk-cell {{
            padding: 15px;
            border-radius: 8px;
            text-align: center;
            font-weight: bold;
            color: white;
        }}
        .critical-cell {{ background-color: #dc3545; }}
        .high-cell {{ background-color: #fd7e14; }}
        .medium-cell {{ background-color: #ffc107; }}
        .low-cell {{ background-color: #0dcaf0; }}
        .info-cell {{ background-color: #6c757d; }}
        .timeline {{
            position: relative;
            padding-left: 40px;
        }}
        .timeline::before {{
            content: '';
            position: absolute;
            left: 15px;
            top: 0;
            bottom: 0;
            width: 2px;
            background-color: #dee2e6;
        }}
        .timeline-item {{
            position: relative;
            margin-bottom: 20px;
        }}
        .timeline-item::before {{
            content: '';
            position: absolute;
            left: -32px;
            top: 5px;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background-color: #2c3e50;
            border: 3px solid white;
            box-shadow: 0 0 0 3px #2c3e50;
        }}
    </style>
</head>
<body>
    <!-- Executive Header -->
    <div class="executive-header">
        <div class="container">
            <div class="row align-items-center">
                <div class="col-md-8">
                    <h1 class="display-4 mb-3">Security Audit Executive Summary</h1>
                    <p class="lead">Assessment of {self.hostname} - {datetime.datetime.now().strftime("%B %d, %Y")}</p>
                </div>
                <div class="col-md-4 text-end">
                    <div class="score-card">
                        <div class="score-value grade-{self.metrics.grade.replace('+', 'plus').replace('-', 'minus')}">
                            {self.metrics.total_score:.1f}
                        </div>
                        <div class="fs-4 mb-2">Security Score</div>
                        <div class="fs-3 fw-bold grade-{self.metrics.grade.replace('+', 'plus').replace('-', 'minus')}">
                            Grade: {self.metrics.grade}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <div class="container">
        <!-- Key Findings -->
        <div class="row mb-5">
            <div class="col-12">
                <div class="card shadow">
                    <div class="card-header bg-primary text-white">
                        <h3 class="mb-0"><i class="fas fa-exclamation-triangle me-2"></i>Key Findings</h3>
                    </div>
                    <div class="card-body">
                        <div class="row">
                            <div class="col-md-3">
                                <div class="risk-matrix">
                                    <div class="risk-cell critical-cell">
                                        <div class="fs-2">{self.metrics.critical_count}</div>
                                        <div>Critical</div>
                                    </div>
                                </div>
                            </div>
                            <div class="col-md-3">
                                <div class="risk-matrix">
                                    <div class="risk-cell high-cell">
                                        <div class="fs-2">{self.metrics.high_count}</div>
                                        <div>High</div>
                                    </div>
                                </div>
                            </div>
                            <div class="col-md-3">
                                <div class="risk-matrix">
                                    <div class="risk-cell medium-cell">
                                        <div class="fs-2">{self.metrics.medium_count}</div>
                                        <div>Medium</div>
                                    </div>
                                </div>
                            </div>
                            <div class="col-md-3">
                                <div class="risk-matrix">
                                    <div class="risk-cell low-cell">
                                        <div class="fs-2">{self.metrics.low_count}</div>
                                        <div>Low</div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        
                        <div class="mt-4">
                            <h4>Top Risk Areas:</h4>
                            <ul>
                                {self._generate_top_risks_list()}
                            </ul>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Critical Findings Summary -->
        <div class="row mb-5">
            <div class="col-12">
                <div class="card shadow">
                    <div class="card-header bg-danger text-white">
                        <h3 class="mb-0"><i class="fas fa-fire me-2"></i>Critical & High Findings Summary</h3>
                    </div>
                    <div class="card-body">
                        {self._generate_critical_findings_summary(top_findings)}
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Recommendations & Timeline -->
        <div class="row">
            <div class="col-md-6 mb-4">
                <div class="card shadow h-100">
                    <div class="card-header bg-success text-white">
                        <h3 class="mb-0"><i class="fas fa-check-circle me-2"></i>Key Recommendations</h3>
                    </div>
                    <div class="card-body">
                        {self._generate_key_recommendations(top_findings)}
                    </div>
                </div>
            </div>
            
            <div class="col-md-6 mb-4">
                <div class="card shadow h-100">
                    <div class="card-header bg-info text-white">
                        <h3 class="mb-0"><i class="fas fa-calendar-alt me-2"></i>Remediation Timeline</h3>
                    </div>
                    <div class="card-body">
                        <div class="timeline">
                            <div class="timeline-item">
                                <h5>Immediate (24-48 hours)</h5>
                                <p>Address all Critical findings: Telnet disabled, SSH v2 only, default SNMP communities removed</p>
                            </div>
                            <div class="timeline-item">
                                <h5>Short-term (1 week)</h5>
                                <p>Resolve High findings: AAA configuration, VTY ACLs, interface security</p>
                            </div>
                            <div class="timeline-item">
                                <h5>Medium-term (2-4 weeks)</h5>
                                <p>Address Medium findings: Logging, NTP, control-plane protection</p>
                            </div>
                            <div class="timeline-item">
                                <h5>Ongoing</h5>
                                <p>Monitor and maintain security posture, regular audits</p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Footer -->
        <div class="row mt-5">
            <div class="col-12 text-center text-muted">
                <p>Generated by Cisco Enterprise Security Auditor - Ultimate Edition v1.0.0</p>
                <p>Report ID: {hashlib.md5(self.hostname.encode()).hexdigest()[:8].upper()}</p>
            </div>
        </div>
    </div>
    
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"  ✓ Executive summary saved: {filename}")
        
    def generate_technical_report(self):
        """Generate technical detailed HTML report."""
        filename = os.path.join(self.output_dir, f"technical_report_{self.hostname}_{self.timestamp}.html")
        
        # Limit findings for technical report
        display_findings = self.findings[:100]  # Show first 100 findings
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Technical Report - Cisco Security Audit</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        body {{ font-family: 'Consolas', 'Monaco', monospace; background-color: #f5f5f5; }}
        .technical-header {{ 
            background-color: #2c3e50;
            color: white;
            padding: 20px 0;
            margin-bottom: 30px;
        }}
        .finding-card {{
            border-left: 5px solid;
            margin-bottom: 20px;
            border-radius: 5px;
            background-color: white;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .finding-critical {{ border-left-color: #dc3545; }}
        .finding-high {{ border-left-color: #fd7e14; }}
        .finding-medium {{ border-left-color: #ffc107; }}
        .finding-low {{ border-left-color: #0dcaf0; }}
        .finding-info {{ border-left-color: #6c757d; }}
        .evidence-box {{
            background-color: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 5px;
            padding: 15px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            white-space: pre-wrap;
            max-height: 300px;
            overflow-y: auto;
        }}
        .command-box {{
            background-color: #e8f4fd;
            border: 1px solid #b6d4fe;
            border-radius: 5px;
            padding: 10px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }}
        .compliance-badge {{
            background-color: #6f42c1;
            color: white;
            padding: 3px 8px;
            border-radius: 3px;
            font-size: 0.8em;
            margin-right: 5px;
        }}
    </style>
</head>
<body>
    <div class="technical-header">
        <div class="container">
            <h1><i class="fas fa-terminal me-2"></i>Technical Security Audit Report</h1>
            <p class="lead">{self.hostname} - {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            <div class="row mt-3">
                <div class="col-md-3">
                    <div class="bg-white text-dark p-2 rounded text-center">
                        <div class="fs-5 fw-bold">{self.metrics.total_score:.1f}</div>
                        <div>Security Score</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="bg-white text-dark p-2 rounded text-center">
                        <div class="fs-5 fw-bold">{len(self.findings)}</div>
                        <div>Total Findings</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="bg-white text-dark p-2 rounded text-center">
                        <div class="fs-5 fw-bold">{self.metrics.critical_count + self.metrics.high_count}</div>
                        <div>Critical+High</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="bg-white text-dark p-2 rounded text-center">
                        <div class="fs-5 fw-bold">{self.metrics.grade}</div>
                        <div>Security Grade</div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <div class="container">
        <!-- Filters -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-body">
                        <h5 class="card-title">Filter Findings (Showing {len(display_findings)} of {len(self.findings)})</h5>
                        <div class="btn-group" role="group">
                            <button type="button" class="btn btn-outline-danger" onclick="filterFindings('CRITICAL')">
                                Critical ({self.metrics.critical_count})
                            </button>
                            <button type="button" class="btn btn-outline-warning" onclick="filterFindings('HIGH')">
                                High ({self.metrics.high_count})
                            </button>
                            <button type="button" class="btn btn-outline-warning" onclick="filterFindings('MEDIUM')">
                                Medium ({self.metrics.medium_count})
                            </button>
                            <button type="button" class="btn btn-outline-info" onclick="filterFindings('LOW')">
                                Low ({self.metrics.low_count})
                            </button>
                            <button type="button" class="btn btn-outline-secondary" onclick="filterFindings('INFO')">
                                Info ({self.metrics.info_count})
                            </button>
                            <button type="button" class="btn btn-outline-primary" onclick="filterFindings('ALL')">
                                All Findings
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Findings List -->
        <div id="findingsContainer">
            {self._generate_technical_findings(display_findings)}
        </div>
        
        <!-- Appendix -->
        <div class="row mt-5">
            <div class="col-12">
                <div class="card">
                    <div class="card-header bg-dark text-white">
                        <h5 class="mb-0"><i class="fas fa-book me-2"></i>Appendix: Severity Definitions</h5>
                    </div>
                    <div class="card-body">
                        <table class="table table-bordered">
                            <thead>
                                <tr>
                                    <th>Severity</th>
                                    <th>Description</th>
                                    <th>Remediation Timeline</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td><span class="badge bg-danger">CRITICAL</span></td>
                                    <td>Immediate threat to security. Could lead to complete system compromise.</td>
                                    <td>24-48 hours</td>
                                </tr>
                                <tr>
                                    <td><span class="badge bg-warning text-dark">HIGH</span></td>
                                    <td>Significant security risk. Could lead to partial system compromise.</td>
                                    <td>1 week</td>
                                </tr>
                                <tr>
                                    <td><span class="badge bg-warning">MEDIUM</span></td>
                                    <td>Moderate security risk. Could lead to information disclosure or DoS.</td>
                                    <td>2-4 weeks</td>
                                </tr>
                                <tr>
                                    <td><span class="badge bg-info">LOW</span></td>
                                    <td>Minor security risk. Best practice violation with limited impact.</td>
                                    <td>Next maintenance window</td>
                                </tr>
                                <tr>
                                    <td><span class="badge bg-secondary">INFO</span></td>
                                    <td>Informational finding. No direct security impact but suggests improvements.</td>
                                    <td>As needed</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        function filterFindings(severity) {{
            const findings = document.getElementsByClassName('finding-card');
            
            for (let finding of findings) {{
                if (severity === 'ALL' || finding.classList.contains('finding-' + severity.toLowerCase())) {{
                    finding.style.display = 'block';
                }} else {{
                    finding.style.display = 'none';
                }}
            }}
            
            // Update URL hash for bookmarking
            window.location.hash = severity;
        }}
        
        // Check URL hash on load
        window.addEventListener('load', function() {{
            const hash = window.location.hash.substring(1);
            if (hash && ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'ALL'].includes(hash)) {{
                filterFindings(hash);
            }}
        }});
    </script>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"  ✓ Technical report saved: {filename}")
        
    def generate_remediation_plan(self):
        """Generate remediation plan in Markdown format."""
        filename = os.path.join(self.output_dir, f"remediation_plan_{self.hostname}_{self.timestamp}.md")
        
        # Group findings by severity
        findings_by_severity = {
            Severity.CRITICAL: [],
            Severity.HIGH: [],
            Severity.MEDIUM: [],
            Severity.LOW: [],
            Severity.INFO: []
        }
        
        for finding in self.findings:
            findings_by_severity[finding.severity].append(finding)
            
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"# Remediation Plan - {self.hostname}\n")
            f.write(f"*Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n\n")
            f.write(f"**Security Score:** {self.metrics.total_score:.1f} ({self.metrics.grade})\n")
            f.write(f"**Total Findings:** {len(self.findings)}\n\n")
            
            f.write("## Executive Summary\n\n")
            f.write(f"This remediation plan addresses {len(self.findings)} security findings ")
            f.write(f"identified during the security audit of {self.hostname}. ")
            f.write("Findings are prioritized by severity with recommended remediation timelines.\n\n")
            
            # Priority Matrix
            f.write("## Priority Matrix\n\n")
            f.write("| Priority | Severity | Timeline | Impact |\n")
            f.write("|----------|----------|----------|--------|\n")
            f.write("| P1 | CRITICAL | 24-48 hours | System compromise, data breach |\n")
            f.write("| P2 | HIGH | 1 week | Significant security risk |\n")
            f.write("| P3 | MEDIUM | 2-4 weeks | Moderate security risk |\n")
            f.write("| P4 | LOW | Next maintenance | Minor security risk |\n")
            f.write("| P5 | INFO | As needed | Best practices |\n\n")
            
            # Critical Findings
            if findings_by_severity[Severity.CRITICAL]:
                f.write("## 🔴 CRITICAL - Remediate within 24-48 hours\n\n")
                for i, finding in enumerate(findings_by_severity[Severity.CRITICAL][:10], 1):  # Limit to 10
                    f.write(f"### {i}. {finding.title}\n")
                    f.write(f"**ID:** {finding.id}  \n")
                    f.write(f"**Risk Score:** {finding.risk_score}/10  \n")
                    f.write(f"**Description:** {finding.description[:200]}...  \n\n")
                    f.write(f"**Recommendation:** {finding.recommendation[:200]}...  \n\n")
                    
                    if finding.remediation_commands:
                        f.write("**Remediation Commands:**\n```\n")
                        for cmd in finding.remediation_commands[:5]:  # Limit to 5 commands
                            f.write(f"{cmd}\n")
                        f.write("```\n\n")
                    
                    f.write("---\n\n")
            else:
                f.write("## 🔴 CRITICAL - Remediate within 24-48 hours\n\n")
                f.write("✅ No critical findings detected.\n\n")
                    
            # High Findings
            if findings_by_severity[Severity.HIGH]:
                f.write("## 🟠 HIGH - Remediate within 1 week\n\n")
                for i, finding in enumerate(findings_by_severity[Severity.HIGH][:15], 1):  # Limit to 15
                    f.write(f"### {i}. {finding.title}\n")
                    f.write(f"**ID:** {finding.id}  \n")
                    f.write(f"**Category:** {finding.category.value}  \n\n")
                    f.write(f"**Recommendation:** {finding.recommendation[:150]}...  \n\n")
                    
                    if finding.remediation_commands:
                        f.write("**Key Commands:**\n```\n")
                        for cmd in finding.remediation_commands[:3]:  # First 3 commands
                            f.write(f"{cmd}\n")
                        f.write("```\n\n")
                    
                    f.write("---\n\n")
                    
            # Medium Findings
            if findings_by_severity[Severity.MEDIUM]:
                f.write("## 🟡 MEDIUM - Remediate within 2-4 weeks\n\n")
                f.write(f"*{len(findings_by_severity[Severity.MEDIUM])} medium findings identified.*\n\n")
                f.write("**Top 5 Medium Findings:**\n\n")
                for i, finding in enumerate(findings_by_severity[Severity.MEDIUM][:5], 1):
                    f.write(f"{i}. **{finding.title}** ({finding.id}) - {finding.recommendation[:100]}...\n")
                f.write("\n")
                    
            # Implementation Timeline
            f.write("## Implementation Timeline\n\n")
            f.write("```mermaid\ngantt\ntitle Security Remediation Timeline\ndateFormat  YYYY-MM-DD\naxisFormat %m/%d\n\n")
            
            if findings_by_severity[Severity.CRITICAL]:
                f.write("section Critical Findings\nRemediate CRITICAL findings :crit, 2023-10-01, 2d\n\n")
            
            if findings_by_severity[Severity.HIGH]:
                f.write("section High Findings\nRemediate HIGH findings :active, after crit, 5d\n\n")
            
            if findings_by_severity[Severity.MEDIUM]:
                f.write("section Medium Findings\nRemediate MEDIUM findings :after high, 14d\n\n")
            
            f.write("section Verification\nRe-audit & Validation :after medium, 3d\n```\n\n")
            
            # Success Criteria
            f.write("## Success Criteria\n\n")
            f.write("- [ ] All CRITICAL findings resolved\n")
            f.write("- [ ] All HIGH findings resolved\n")
            f.write("- [ ] Security score improved to 85+ (Grade A-)\n")
            f.write("- [ ] No findings with risk score > 7\n")
            f.write("- [ ] Compliance standards met (where applicable)\n")
            
        print(f"  ✓ Remediation plan saved: {filename}")
        
    def generate_compliance_report(self):
        """Generate compliance report in Markdown format."""
        filename = os.path.join(self.output_dir, f"compliance_report_{self.hostname}_{self.timestamp}.md")
        
        # Group findings by compliance standard
        findings_by_standard = defaultdict(list)
        for finding in self.findings:
            for standard in finding.compliance_standards:
                findings_by_standard[standard].append(finding)
                
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"# Compliance Report - {self.hostname}\n")
            f.write(f"*Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n\n")
            
            f.write("## Overview\n\n")
            f.write("This report maps security findings to various compliance standards ")
            f.write("and regulations. Each section shows findings relevant to specific ")
            f.write("compliance requirements.\n\n")
            
            f.write("## Summary by Standard\n\n")
            f.write("| Standard | Findings | Status |\n")
            f.write("|----------|----------|--------|\n")
            
            for standard in ComplianceStandard:
                findings = findings_by_standard[standard]
                if findings:
                    critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
                    high_count = sum(1 for f in findings if f.severity == Severity.HIGH)
                    status = "❌ FAIL" if critical_count > 0 else ("⚠️ WARNING" if high_count > 0 else "⚠️ CHECK")
                    f.write(f"| {standard.value} | {len(findings)} | {status} |\n")
                else:
                    f.write(f"| {standard.value} | 0 | ✅ PASS |\n")
                    
            f.write("\n")
            
            # Detailed sections for each standard with findings
            for standard in ComplianceStandard:
                findings = findings_by_standard[standard]
                if findings and len(findings) > 0:
                    f.write(f"## {standard.value}\n\n")
                    
                    # Count by severity
                    severity_counts = Counter([f.severity.value for f in findings])
                    
                    f.write("**Findings by Severity:**\n")
                    for severity, count in severity_counts.items():
                        f.write(f"- {severity}: {count}\n")
                    f.write("\n")
                    
                    # List top findings
                    f.write("### Top 5 Findings\n\n")
                    for i, finding in enumerate(sorted(findings, key=lambda x: x.risk_score, reverse=True)[:5], 1):
                        f.write(f"#### {i}. {finding.title}\n")
                        f.write(f"**ID:** {finding.id}  \n")
                        f.write(f"**Severity:** {finding.severity.value}  \n")
                        f.write(f"**Risk Score:** {finding.risk_score}/10  \n")
                        f.write(f"**Recommendation:** {finding.recommendation[:150]}...  \n\n")
                        f.write("---\n\n")
                        
        print(f"  ✓ Compliance report saved: {filename}")
        
    # Helper methods for HTML generation
        
    def _get_grade_class(self, grade: str) -> str:
        """Get CSS class for grade."""
        if grade.startswith('A'):
            return "grade-a"
        elif grade.startswith('B'):
            return "grade-b"
        elif grade.startswith('C'):
            return "grade-c"
        elif grade.startswith('D'):
            return "grade-d"
        else:
            return "grade-f"
            
    def _get_grade_color(self, grade: str) -> str:
        """Get color for grade."""
        if grade.startswith('A'):
            return "#198754"
        elif grade.startswith('B'):
            return "#ffc107"
        elif grade.startswith('C'):
            return "#fd7e14"
        elif grade.startswith('D'):
            return "#dc3545"
        else:
            return "#6c757d"
            
    def _get_security_summary(self) -> str:
        """Generate security summary text."""
        if self.metrics.critical_count > 0:
            return "❌ Immediate action required. Critical security issues detected that could lead to system compromise."
        elif self.metrics.high_count > 0:
            return "⚠️ Significant security risks identified. Prompt remediation recommended."
        elif self.metrics.total_score >= 80:
            return "✅ Good security posture. Some improvements recommended for best practices."
        else:
            return "⚠️ Security improvements needed to reach target security posture."
            
    def _generate_findings_table_rows(self, findings_list: List[AuditFinding]) -> str:
        """Generate HTML rows for findings table."""
        rows = []
        for finding in findings_list:
            severity_class = f"severity-{finding.severity.value.lower()}"
            # Escape HTML special characters
            title_escaped = html.escape(finding.title)
            rows.append(f"""
                <tr onclick="showFindingDetails('{finding.id}')">
                    <td>{finding.id}</td>
                    <td>{title_escaped}</td>
                    <td><span class="severity-badge {severity_class}">{finding.severity.value}</span></td>
                    <td>{finding.category.value}</td>
                    <td><span class="badge bg-dark rounded-pill">{finding.risk_score}/10</span></td>
                    <td>
                        <button class="btn btn-sm btn-outline-primary" onclick="event.stopPropagation(); showFindingDetails('{finding.id}')">
                            <i class="fas fa-eye"></i> Details
                        </button>
                    </td>
                </tr>
            """)
        return "".join(rows)
        
    def _generate_finding_details_js(self, findings_list: List[AuditFinding]) -> str:
        """Generate JavaScript object with finding details."""
        details = {}
        for finding in findings_list:
            compliance_html = ""
            if finding.compliance_standards:
                compliance_html = "<div class='mt-3'><strong>Compliance Standards:</strong><br>"
                for std in finding.compliance_standards:
                    compliance_html += f"<span class='badge bg-purple me-1'>{html.escape(std.value)}</span>"
                compliance_html += "</div>"
                
            commands_html = ""
            if finding.remediation_commands:
                commands_html = "<div class='mt-3'><strong>Remediation Commands:</strong><br>"
                commands_html += "<div class='command-box mt-2'>"
                for cmd in finding.remediation_commands[:5]:  # Limit to 5 commands
                    commands_html += f"<code>{html.escape(cmd)}</code><br>"
                commands_html += "</div></div>"
                
            evidence_html = ""
            if finding.evidence:
                evidence_html = "<div class='mt-3'><strong>Evidence:</strong><br>"
                evidence_html += "<div class='evidence-box mt-2'>"
                for line in finding.evidence[:10]:  # Limit to 10 evidence lines
                    evidence_html += f"{html.escape(str(line))}<br>"
                evidence_html += "</div></div>"
                
            details[finding.id] = f"""
                <h4>{html.escape(finding.title)}</h4>
                <div class="row mb-3">
                    <div class="col-md-3">
                        <strong>ID:</strong> {finding.id}
                    </div>
                    <div class="col-md-3">
                        <strong>Severity:</strong> <span class="severity-badge severity-{finding.severity.value.lower()}">{finding.severity.value}</span>
                    </div>
                    <div class="col-md-3">
                        <strong>Category:</strong> {finding.category.value}
                    </div>
                    <div class="col-md-3">
                        <strong>Risk Score:</strong> <span class="badge bg-dark">{finding.risk_score}/10</span>
                    </div>
                </div>
                
                <div class="mb-3">
                    <strong>Description:</strong><br>
                    {html.escape(finding.description)}
                </div>
                
                <div class="mb-3">
                    <strong>Recommendation:</strong><br>
                    {html.escape(finding.recommendation)}
                </div>
                
                {compliance_html}
                {commands_html}
                {evidence_html}
            """
            
        return ",\n            ".join([f'"{k}": `{v}`' for k, v in details.items()])
        
    def _generate_top_risks_list(self) -> str:
        """Generate HTML list of top risks."""
        if not self.metrics.top_risks:
            return "<li>No significant risk areas identified</li>"
            
        items = []
        for risk in self.metrics.top_risks[:3]:
            count = self.metrics.category_breakdown.get(risk, 0)
            items.append(f"<li><strong>{html.escape(risk)}:</strong> {count} findings</li>")
        return "\n".join(items)
        
    def _generate_critical_findings_summary(self, top_findings: List[AuditFinding]) -> str:
        """Generate summary of critical findings."""
        if not top_findings:
            return "<div class='alert alert-success'><i class='fas fa-check-circle me-2'></i>No critical or high findings detected.</div>"
            
        html_parts = []
        for finding in top_findings[:5]:  # Show top 5
            severity_class = "danger" if finding.severity == Severity.CRITICAL else "warning"
            icon = "🔥" if finding.severity == Severity.CRITICAL else "⚠️"
            html_parts.append(f"""
                <div class="alert alert-{severity_class}">
                    <h5>{icon} {html.escape(finding.title)}</h5>
                    <p class="mb-1"><strong>Risk:</strong> {html.escape(finding.description[:150])}...</p>
                    <p class="mb-0"><strong>Action:</strong> {html.escape(finding.recommendation[:150])}...</p>
                </div>
            """)
            
        return "".join(html_parts)
        
    def _generate_key_recommendations(self, top_findings: List[AuditFinding]) -> str:
        """Generate key recommendations list."""
        if not top_findings:
            return "<p class='text-success'><i class='fas fa-check-circle me-2'></i>No high-priority recommendations at this time.</p>"
            
        recommendations = []
        
        for finding in top_findings[:5]:  # Top 5 recommendations
            icon = "🔴" if finding.severity == Severity.CRITICAL else "🟠"
            recommendations.append(f"""
                <div class="mb-3">
                    <h6>{icon} {html.escape(finding.title)}</h6>
                    <p class="mb-0">{html.escape(finding.recommendation[:200])}...</p>
                </div>
            """)
            
        return "".join(recommendations)
        
    def _generate_technical_findings(self, findings_list: List[AuditFinding]) -> str:
        """Generate technical findings HTML."""
        html_parts = []
        
        for finding in findings_list:
            severity_class = f"finding-{finding.severity.value.lower()}"
            
            compliance_badges = ""
            if finding.compliance_standards:
                for std in finding.compliance_standards:
                    std_name = std.value.split()[0]
                    compliance_badges += f'<span class="compliance-badge">{html.escape(std_name)}</span> '
                    
            commands_html = ""
            if finding.remediation_commands:
                commands_text = "<br>".join([html.escape(cmd) for cmd in finding.remediation_commands[:3]])
                commands_html = f"""
                <div class="mt-3">
                    <h6>Remediation Commands:</h6>
                    <div class="command-box">
                        {commands_text}
                    </div>
                </div>
                """
                
            evidence_html = ""
            if finding.evidence:
                evidence_text = "<br>".join([html.escape(str(line)) for line in finding.evidence[:5]])
                evidence_html = f"""
                <div class="mt-3">
                    <h6>Evidence:</h6>
                    <div class="evidence-box">
                        {evidence_text}
                    </div>
                </div>
                """
                
            html_parts.append(f"""
            <div class="finding-card {severity_class}">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-start mb-3">
                        <div>
                            <h5 class="card-title">{finding.id}: {html.escape(finding.title)}</h5>
                            <div class="d-flex align-items-center">
                                <span class="badge bg-{finding.severity.value.lower()} me-2">{finding.severity.value}</span>
                                <span class="badge bg-secondary me-2">{finding.category.value}</span>
                                <span class="badge bg-dark">Risk: {finding.risk_score}/10</span>
                            </div>
                        </div>
                        <div>
                            {compliance_badges}
                        </div>
                    </div>
                    
                    <div class="mb-3">
                        <strong>Description:</strong>
                        <p class="mb-2">{html.escape(finding.description)}</p>
                    </div>
                    
                    <div class="mb-3">
                        <strong>Recommendation:</strong>
                        <p class="mb-2">{html.escape(finding.recommendation)}</p>
                    </div>
                    
                    {commands_html}
                    {evidence_html}
                </div>
            </div>
            """)
            
        return "".join(html_parts)

# ============================================================================
# MAIN ORCHESTRATOR
# ============================================================================

class CiscoEnterpriseAuditor:
    """Main orchestrator class for the security audit tool."""
    
    def __init__(self):
        self.args = self._parse_arguments()
        self.findings_by_file = {}
        self.metrics_by_file = {}
        
    def _parse_arguments(self):
        """Parse command line arguments."""
        parser = argparse.ArgumentParser(
            description='Cisco Enterprise Security Auditor - Ultimate Edition',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  %(prog)s config.txt
  %(prog)s --input-dir ./configs --output ./results
  %(prog)s --input-dir ./configs --quick --verbose
            """
        )
        
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument('config_file', nargs='?', help='Path to a single Cisco configuration file')
        group.add_argument('--input-dir', '-i', help='Directory containing Cisco configuration files')
        
        parser.add_argument('--output', '-o', default='./audit_results', 
                          help='Output directory for reports (default: ./audit_results)')
        parser.add_argument('--quick', '-q', action='store_true',
                          help='Perform quick audit (basic checks only)')
        parser.add_argument('--verbose', '-v', action='store_true',
                          help='Enable verbose output')
        parser.add_argument('--format', '-f', choices=['all', 'html', 'json', 'csv', 'md'],
                          default='all', help='Output format (default: all)')
        
        return parser.parse_args()
        
    def run(self):
        """Main execution method."""
        print("\n" + "="*70)
        print("CISCO ENTERPRISE SECURITY AUDITOR - ULTIMATE EDITION")
        print("="*70 + "\n")
        
        # Get list of configuration files
        config_files = self._get_config_files()
        
        if not config_files:
            print("❌ No configuration files found!")
            sys.exit(1)
            
        print(f"📂 Found {len(config_files)} configuration file(s)")
        
        # Process each file
        for i, config_file in enumerate(config_files, 1):
            print(f"\n{'='*50}")
            print(f"AUDITING FILE {i}/{len(config_files)}: {os.path.basename(config_file)}")
            print(f"{'='*50}")
            
            try:
                self._audit_file(config_file)
            except Exception as e:
                print(f"❌ Error auditing {config_file}: {str(e)}")
                if self.args.verbose:
                    import traceback
                    traceback.print_exc()
                    
        # Generate consolidated reports if multiple files
        if len(config_files) > 1:
            self._generate_consolidated_reports()
            
        print("\n" + "="*70)
        print("AUDIT COMPLETE!")
        print("="*70 + "\n")
        
    def _get_config_files(self):
        """Get list of configuration files to audit."""
        config_files = []
        
        if self.args.input_dir:
            if not os.path.isdir(self.args.input_dir):
                print(f"❌ Directory not found: {self.args.input_dir}")
                sys.exit(1)
                
            for root, _, files in os.walk(self.args.input_dir):
                for file in files:
                    if file.endswith(('.txt', '.cfg', '.config', '.conf')):
                        config_files.append(os.path.join(root, file))
        else:
            if not os.path.isfile(self.args.config_file):
                print(f"❌ File not found: {self.args.config_file}")
                sys.exit(1)
            config_files.append(self.args.config_file)
            
        return config_files
        
    def _audit_file(self, config_file: str):
        """Audit a single configuration file."""
        start_time = datetime.datetime.now()
        
        try:
            # Read configuration file
            with open(config_file, 'r', encoding='utf-8', errors='ignore') as f:
                config_text = f.read()
        except Exception as e:
            print(f"❌ Error reading file {config_file}: {str(e)}")
            return
            
        # Parse configuration
        parser = CiscoConfigParser(config_text)
        hostname = parser.get_hostname()
        
        print(f"🔍 Analyzing: {hostname}")
        
        # Run security audit
        auditor = CiscoSecurityAuditor(parser, self.args.quick)
        findings = auditor.run_audit()
        
        # Calculate metrics
        end_time = datetime.datetime.now()
        duration = (end_time - start_time).total_seconds()
        metrics = SecurityMetricsCalculator.calculate(findings, duration)
        
        # Store results
        self.findings_by_file[config_file] = findings
        self.metrics_by_file[config_file] = metrics
        
        # Print summary
        self._print_summary(hostname, metrics, findings)
        
        # Generate reports
        try:
            output_dir = os.path.join(self.args.output, hostname.replace('/', '_').replace('\\', '_'))
            generator = ProfessionalReportGenerator(hostname, findings, metrics, output_dir)
            generator.generate_all_reports()
        except Exception as e:
            print(f"⚠️  Error generating reports: {str(e)}")
        
    def _print_summary(self, hostname: str, metrics: SecurityMetrics, findings: List[AuditFinding]):
        """Print audit summary to console."""
        print(f"\n📊 SECURITY SUMMARY: {hostname}")
        print(f"   Overall Score: {metrics.total_score:.1f}/100 ({metrics.grade})")
        print(f"   Findings: {len(findings)} total")
        print(f"   Critical: {metrics.critical_count} | High: {metrics.high_count} | Medium: {metrics.medium_count} | Low: {metrics.low_count} | Info: {metrics.info_count}")
        print(f"   Audit Time: {metrics.audit_duration:.2f} seconds")
        
        if metrics.critical_count > 0:
            print(f"\n🔴 CRITICAL FINDINGS ({metrics.critical_count}):")
            for finding in [f for f in findings if f.severity == Severity.CRITICAL][:3]:
                print(f"   • {finding.title}")
                
        if metrics.high_count > 0:
            print(f"\n🟠 HIGH FINDINGS ({metrics.high_count}):")
            for finding in [f for f in findings if f.severity == Severity.HIGH][:3]:
                print(f"   • {finding.title}")
                
        print(f"\n📁 Reports saved to: {os.path.join(self.args.output, hostname.replace('/', '_').replace('\\', '_'))}")
        
    def _generate_consolidated_reports(self):
        """Generate consolidated reports when auditing multiple files."""
        if len(self.findings_by_file) <= 1:
            return
            
        print(f"\n{'='*70}")
        print("GENERATING CONSOLIDATED REPORTS")
        print(f"{'='*70}")
        
        # Prepare consolidated data
        all_findings = []
        for findings in self.findings_by_file.values():
            all_findings.extend(findings)
            
        # Calculate overall metrics
        overall_metrics = SecurityMetricsCalculator.calculate(all_findings)
        
        # Generate consolidated report
        consolidated_dir = os.path.join(self.args.output, "CONSOLIDATED")
        os.makedirs(consolidated_dir, exist_ok=True)
        
        generator = ProfessionalReportGenerator(
            "ENTERPRISE_CONSOLIDATED",
            all_findings,
            overall_metrics,
            consolidated_dir
        )
        
        generator.generate_json_report()
        generator.generate_csv_report()
        
        # Generate summary report
        self._generate_enterprise_summary(consolidated_dir)
        
    def _generate_enterprise_summary(self, output_dir: str):
        """Generate enterprise-wide summary report."""
        filename = os.path.join(output_dir, "enterprise_summary.md")
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("# Enterprise Security Audit Summary\n\n")
            f.write(f"*Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n\n")
            
            f.write("## Overview\n\n")
            f.write(f"- **Total Devices Audited:** {len(self.metrics_by_file)}\n")
            
            total_critical = sum(m.critical_count for m in self.metrics_by_file.values())
            total_high = sum(m.high_count for m in self.metrics_by_file.values())
            total_findings = sum(len(f) for f in self.findings_by_file.values())
            
            f.write(f"- **Total Findings:** {total_findings}\n")
            f.write(f"- **Critical Findings:** {total_critical}\n")
            f.write(f"- **High Findings:** {total_high}\n\n")
            
            # Device summary table
            f.write("## Device Summary\n\n")
            f.write("| Device | Score | Grade | Critical | High | Total |\n")
            f.write("|--------|-------|-------|----------|------|-------|\n")
            
            for config_file, metrics in self.metrics_by_file.items():
                hostname = os.path.basename(config_file).replace('.txt', '').replace('.cfg', '')
                f.write(f"| {hostname} | {metrics.total_score:.1f} | {metrics.grade} | ")
                f.write(f"{metrics.critical_count} | {metrics.high_count} | {metrics.finding_count} |\n")
                
            # Top findings across enterprise
            f.write("\n## Top 10 Highest Risk Findings\n\n")
            
            all_findings = []
            for config_file, findings in self.findings_by_file.items():
                hostname = os.path.basename(config_file).replace('.txt', '').replace('.cfg', '')
                for finding in findings:
                    finding_with_host = finding
                    setattr(finding_with_host, 'device', hostname)  # Add device attribute
                    all_findings.append(finding_with_host)
                    
            # Sort by risk score
            all_findings.sort(key=lambda x: x.risk_score, reverse=True)
            
            for i, finding in enumerate(all_findings[:10], 1):
                device_name = getattr(finding, 'device', 'Unknown')
                f.write(f"{i}. **{device_name}**: {finding.title} ")
                f.write(f"({finding.severity.value}, Risk: {finding.risk_score}/10)\n")
                
        print(f"  ✓ Enterprise summary saved: {filename}")

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main entry point."""
    try:
        auditor = CiscoEnterpriseAuditor()
        auditor.run()
    except KeyboardInterrupt:
        print("\n\n⚠️  Audit interrupted by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
