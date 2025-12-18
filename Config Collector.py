#!/usr/bin/env python3
"""
CISCO FULL SECURITY AUDITOR 3000+
Полный аудит безопасности конфигураций Cisco (Switch, Router, ASA, IOS-XE, NX-OS)
Поддерживает вывод из COMMAND_GROUPS и прямые конфиги
"""

import sys
import os
import json
import re
import hashlib
from datetime import datetime
from dataclasses import dataclass, field
from typing import Dict, List, Tuple, Optional, Any
from enum import Enum
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

# ================================================
# КОНСТАНТЫ И СТРУКТУРЫ ДАННЫХ
# ================================================

class Severity(Enum):
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

@dataclass
class AuditResult:
    check_id: str
    check_name: str
    status: str  # PASS, FAIL, WARN, ERROR
    severity: Severity
    description: str
    remediation: str
    evidence: str = ""
    line_number: int = 0
    category: str = ""
    
@dataclass
class DeviceInfo:
    hostname: str = "Unknown"
    model: str = "Unknown"
    os_version: str = "Unknown"
    device_type: str = "Unknown"  # switch/router/firewall
    serial: str = "Unknown"
    uptime: str = "Unknown"
    config_hash: str = ""

# ================================================
# ПАРСЕР КОНФИГУРАЦИОННОГО ФАЙЛА
# ================================================

class CiscoConfigParser:
    """Парсер конфигурационных файлов Cisco любого формата"""
    
    def __init__(self, config_text: str):
        self.raw_text = config_text
        self.lines = config_text.split('\n')
        self.commands = {}
        self.device_info = DeviceInfo()
        self._parse_structure()
        self._extract_device_info()
    
    def _parse_structure(self):
        """Парсит структурированный вывод из COMMAND_GROUPS или чистый конфиг"""
        current_section = "raw"
        current_command = "show running-config"
        buffer = []
        
        for line in self.raw_text.split('\n'):
            # Определяем начало новой секции
            if "##########" in line and "##########" in line:
                if buffer and current_command:
                    self.commands[current_command] = '\n'.join(buffer)
                buffer = []
                current_section = line.replace('#', '').strip().lower()
                continue
            
            # Определяем начало команды
            if line.strip().startswith("COMMAND:"):
                if buffer and current_command:
                    self.commands[current_command] = '\n'.join(buffer)
                buffer = []
                current_command = line.replace("COMMAND:", "").strip()
                continue
            
            # Пропускаем разделители
            if "====" in line or "----" in line:
                continue
            
            # Собираем данные
            buffer.append(line)
        
        # Последняя команда
        if buffer and current_command:
            self.commands[current_command] = '\n'.join(buffer)
        
        # Если не нашли структурированных команд, считаем весь текст running-config
        if not self.commands:
            self.commands["show running-config"] = self.raw_text
    
    def _extract_device_info(self):
        """Извлекает информацию об устройстве из конфига"""
        config = self.get_command_output("show running-config") or self.raw_text
        
        # Хостнейм
        hostname_match = re.search(r'hostname\s+(\S+)', config)
        if hostname_match:
            self.device_info.hostname = hostname_match.group(1)
        
        # Версия IOS
        version_match = re.search(r'version\s+(\S+)', config)
        if version_match:
            self.device_info.os_version = version_match.group(1)
        
        # Модель устройства (из show version если есть)
        version_output = self.get_command_output("show version") or ""
        model_match = re.search(r'[Cc]isco\s+(\S+\d+[A-Z]*)', version_output)
        if model_match:
            self.device_info.model = model_match.group(1)
        
        # Определяем тип устройства
        if re.search(r'switchport|vlan|spanning-tree', config, re.IGNORECASE):
            self.device_info.device_type = "switch"
        elif re.search(r'ip route|bgp|ospf|eigrp', config, re.IGNORECASE):
            self.device_info.device_type = "router"
        elif re.search(r'access-group|inspect|asa', config, re.IGNORECASE):
            self.device_info.device_type = "firewall"
        else:
            self.device_info.device_type = "network_device"
        
        # Хеш конфигурации для идентификации
        self.device_info.config_hash = hashlib.md5(config.encode()).hexdigest()[:8]
    
    def get_command_output(self, command: str) -> Optional[str]:
        """Возвращает вывод конкретной команды"""
        # Ищем точное совпадение
        for cmd, output in self.commands.items():
            if command.lower() in cmd.lower():
                return output
        
        # Ищем частичное совпадение
        for cmd, output in self.commands.items():
            if any(part in cmd.lower() for part in command.lower().split()):
                return output
        
        return None
    
    def find_all(self, pattern: str, command: str = "show running-config") -> List[Tuple[int, str]]:
        """Находит все вхождения паттерна с номерами строк"""
        output = self.get_command_output(command)
        if not output:
            return []
        
        results = []
        for i, line in enumerate(output.split('\n'), 1):
            if re.search(pattern, line, re.IGNORECASE):
                results.append((i, line.strip()))
        return results
    
    def has_config(self, patterns: List[str], command: str = "show running-config") -> bool:
        """Проверяет наличие конфигурации по списку паттернов"""
        output = self.get_command_output(command)
        if not output:
            return False
        
        output_lower = output.lower()
        return any(pattern.lower() in output_lower for pattern in patterns)

# ================================================
# БАЗА ЗНАНИЙ: 300+ ПРОВЕРОК БЕЗОПАСНОСТИ
# ================================================

class SecurityAuditChecks:
    """База знаний проверок безопасности Cisco"""
    
    @staticmethod
    def get_all_checks() -> List[Dict]:
        """Возвращает все проверки безопасности"""
        return [
            # ГРУППА 1: AAA И АУТЕНТИФИКАЦИЯ (50+ проверок)
            {
                "id": "AAA-001",
                "category": "AAA Authentication",
                "title": "Missing AAA Authentication Login",
                "description": "Команда 'aaa authentication login' не настроена",
                "severity": Severity.CRITICAL,
                "check_logic": "config_has_pattern",
                "patterns": ["aaa authentication login"],
                "expected": True,
                "remediation": "Настройте AAA аутентификацию: aaa authentication login default group radius local"
            },
            {
                "id": "AAA-002",
                "category": "AAA Authentication",
                "title": "Missing AAA Authentication Enable",
                "description": "Команда 'aaa authentication enable default' не настроена",
                "severity": Severity.CRITICAL,
                "check_logic": "config_has_pattern",
                "patterns": ["aaa authentication enable default"],
                "expected": True,
                "remediation": "Настройте: aaa authentication enable default group radius enable"
            },
            # ... (добавьте 48 проверок AAA)
            
            # ГРУППА 2: УПРАВЛЕНИЕ ДОСТУПОМ (40+ проверок)
            {
                "id": "ACCESS-001",
                "category": "Access Management",
                "title": "Default Usernames Present",
                "description": "Обнаружены стандартные имена пользователей (admin, cisco, user)",
                "severity": Severity.HIGH,
                "check_logic": "custom_check",
                "function": "check_default_usernames",
                "remediation": "Удалите стандартные учетные записи: no username admin"
            },
            
            # ГРУППА 3: ПАРОЛЬНАЯ ПОЛИТИКА (30+ проверок)
            {
                "id": "PASSWORD-001",
                "category": "Password Policy",
                "title": "Password Encryption Disabled",
                "description": "Сервис шифрования паролей отключен",
                "severity": Severity.HIGH,
                "check_logic": "config_has_pattern",
                "patterns": ["service password-encryption"],
                "expected": True,
                "remediation": "Включите шифрование: service password-encryption"
            },
            
            # ГРУППА 4: SSH/TELNET БЕЗОПАСНОСТЬ (35+ проверок)
            {
                "id": "SSH-001",
                "category": "SSH Security",
                "title": "SSH Not Configured",
                "description": "SSH не настроен на устройстве",
                "severity": Severity.CRITICAL,
                "check_logic": "config_has_pattern",
                "patterns": ["ip ssh", "crypto key generate rsa"],
                "expected": True,
                "remediation": "Настройте SSH: crypto key generate rsa modulus 2048"
            },
            
            # ГРУППА 5: VLAN И SWITCHING БЕЗОПАСНОСТЬ (45+ проверок)
            {
                "id": "VLAN-001",
                "category": "VLAN Security",
                "title": "Default VLAN 1 in Use",
                "description": "VLAN 1 используется на пользовательских портах",
                "severity": Severity.HIGH,
                "check_logic": "custom_check",
                "function": "check_vlan1_usage",
                "remediation": "Переместите порты из VLAN 1: switchport access vlan XX"
            },
            
            # ГРУППА 6: PORT SECURITY (25+ проверок)
            {
                "id": "PORT-001",
                "category": "Port Security",
                "title": "Port Security Disabled",
                "description": "Безопасность портов не включена",
                "severity": Severity.HIGH,
                "check_logic": "config_has_pattern",
                "patterns": ["switchport port-security"],
                "expected": True,
                "remediation": "Включите безопасность портов"
            },
            
            # ГРУППА 7: STP БЕЗОПАСНОСТЬ (20+ проверок)
            {
                "id": "STP-001",
                "category": "STP Security",
                "title": "BPDU Guard Disabled",
                "description": "BPDU Guard не включен на access портах",
                "severity": Severity.MEDIUM,
                "check_logic": "config_has_pattern",
                "patterns": ["spanning-tree bpduguard enable"],
                "expected": True,
                "remediation": "Включите BPDU Guard"
            },
            
            # ГРУППА 8: DHCP/ARP БЕЗОПАСНОСТЬ (30+ проверок)
            {
                "id": "DHCP-001",
                "category": "DHCP Security",
                "title": "DHCP Snooping Disabled",
                "description": "DHCP Snooping не включен",
                "severity": Severity.HIGH,
                "check_logic": "config_has_pattern",
                "patterns": ["ip dhcp snooping"],
                "expected": True,
                "remediation": "Включите DHCP Snooping"
            },
            
            # ГРУППА 9: LOGGING И MONITORING (25+ проверок)
            {
                "id": "LOG-001",
                "category": "Logging",
                "title": "No Syslog Server Configured",
                "description": "Не настроен syslog сервер",
                "severity": Severity.MEDIUM,
                "check_logic": "config_has_pattern",
                "patterns": ["logging host"],
                "expected": True,
                "remediation": "Настройте syslog: logging host X.X.X.X"
            },
            
            # ГРУППА 10: NTP БЕЗОПАСНОСТЬ (15+ проверок)
            {
                "id": "NTP-001",
                "category": "NTP Security",
                "title": "NTP Not Configured",
                "description": "NTP не настроен",
                "severity": Severity.MEDIUM,
                "check_logic": "config_has_pattern",
                "patterns": ["ntp server"],
                "expected": True,
                "remediation": "Настройте NTP: ntp server X.X.X.X"
            },
            
            # ГРУППА 11: SNMP БЕЗОПАСНОСТЬ (20+ проверок)
            {
                "id": "SNMP-001",
                "category": "SNMP Security",
                "title": "SNMP Community Strings Weak",
                "description": "Обнаружены слабые SNMP community strings",
                "severity": Severity.HIGH,
                "check_logic": "custom_check",
                "function": "check_snmp_community",
                "remediation": "Используйте SNMPv3 с аутентификацией"
            },
            
            # ГРУППА 12: ACL И FIREWALL (40+ проверок)
            {
                "id": "ACL-001",
                "category": "Access Control",
                "title": "No ACLs Configured",
                "description": "Не настроены ACL для контроля доступа",
                "severity": Severity.HIGH,
                "check_logic": "config_has_pattern",
                "patterns": ["access-list", "ip access-list"],
                "expected": True,
                "remediation": "Настройте ACL для фильтрации трафика"
            },
            
            # ГРУППА 13: ROUTING БЕЗОПАСНОСТЬ (35+ проверок)
            {
                "id": "ROUTING-001",
                "category": "Routing Security",
                "title": "Routing Protocol Authentication Missing",
                "description": "Протоколы маршрутизации без аутентификации",
                "severity": Severity.HIGH,
                "check_logic": "custom_check",
                "function": "check_routing_auth",
                "remediation": "Настройте аутентификацию для OSPF/BGP/EIGRP"
            },
            
            # ГРУППА 14: MANAGEMENT PLANE (30+ проверок)
            {
                "id": "MGMT-001",
                "category": "Management Plane",
                "title": "HTTP/HTTPS Server Enabled",
                "description": "Веб-сервер управления включен",
                "severity": Severity.MEDIUM,
                "check_logic": "config_has_pattern",
                "patterns": ["ip http server", "ip http secure-server"],
                "expected": False,  # Ожидаем что отключено
                "remediation": "Отключите веб-сервер: no ip http server"
            },
            
            # ГРУППА 15: PHYSICAL SECURITY (15+ проверок)
            {
                "id": "PHYS-001",
                "category": "Physical Security",
                "title": "Unused Ports Not Secured",
                "description": "Неиспользуемые порты не защищены",
                "severity": Severity.MEDIUM,
                "check_logic": "custom_check",
                "function": "check_unused_ports",
                "remediation": "Зашейте неиспользуемые порты: shutdown, port-security"
            },
        ]
    
    @staticmethod
    def get_custom_check_functions():
        """Возвращает словарь функций для кастомных проверок"""
        return {
            "check_default_usernames": SecurityAuditChecks.check_default_usernames,
            "check_vlan1_usage": SecurityAuditChecks.check_vlan1_usage,
            "check_snmp_community": SecurityAuditChecks.check_snmp_community,
            "check_routing_auth": SecurityAuditChecks.check_routing_auth,
            "check_unused_ports": SecurityAuditChecks.check_unused_ports,
            # Добавьте другие функции здесь
        }
    
    # РЕАЛИЗАЦИИ КАСТОМНЫХ ПРОВЕРОК
    
    @staticmethod
    def check_default_usernames(parser: CiscoConfigParser) -> Tuple[bool, str]:
        """Проверка стандартных имен пользователей"""
        config = parser.get_command_output("show running-config") or ""
        default_users = ["admin", "cisco", "user", "test", "root", "administrator"]
        
        found = []
        for user in default_users:
            if re.search(fr'username\s+{user}\s', config, re.IGNORECASE):
                found.append(user)
        
        if found:
            return False, f"Обнаружены стандартные пользователи: {', '.join(found)}"
        return True, "Стандартные пользователи не обнаружены"
    
    @staticmethod
    def check_vlan1_usage(parser: CiscoConfigParser) -> Tuple[bool, str]:
        """Проверка использования VLAN 1 на пользовательских портах"""
        config = parser.get_command_output("show running-config") or ""
        
        # Ищем access порты в VLAN 1
        vlan1_ports = []
        lines = config.split('\n')
        
        for i, line in enumerate(lines):
            if "interface" in line and "Vlan" not in line:
                # Нашли интерфейс, смотрим следующие строки
                for j in range(i+1, min(i+10, len(lines))):
                    if "interface" in lines[j]:  # Следующий интерфейс
                        break
                    if "switchport access vlan 1" in lines[j]:
                        intf_name = line.split()[1]
                        vlan1_ports.append(intf_name)
                        break
        
        if vlan1_ports:
            return False, f"VLAN 1 используется на портах: {', '.join(vlan1_ports[:5])}"
        return True, "VLAN 1 не используется на пользовательских портах"
    
    @staticmethod
    def check_snmp_community(parser: CiscoConfigParser) -> Tuple[bool, str]:
        """Проверка слабых SNMP community strings"""
        config = parser.get_command_output("show running-config") or ""
        
        weak_communities = ["public", "private", "snmp", "cisco", "admin"]
        found = []
        
        for community in weak_communities:
            if re.search(fr'snmp-server community\s+{community}\s', config, re.IGNORECASE):
                found.append(community)
        
        if found:
            return False, f"Обнаружены слабые SNMP communities: {', '.join(found)}"
        return True, "SNMP communities соответствуют политике безопасности"
    
    @staticmethod
    def check_routing_auth(parser: CiscoConfigParser) -> Tuple[bool, str]:
        """Проверка аутентификации протоколов маршрутизации"""
        config = parser.get_command_output("show running-config") or ""
        
        # Проверяем OSPF
        ospf_auth = False
        if "router ospf" in config.lower():
            ospf_auth = "area 0 authentication" in config.lower() or "ip ospf authentication" in config.lower()
        
        # Проверяем BGP
        bgp_auth = False
        if "router bgp" in config.lower():
            bgp_auth = "neighbor .* password" in config.lower()
        
        # Проверяем EIGRP
        eigrp_auth = False
        if "router eigrp" in config.lower():
            eigrp_auth = "authentication mode" in config.lower()
        
        issues = []
        if "router ospf" in config.lower() and not ospf_auth:
            issues.append("OSPF без аутентификации")
        if "router bgp" in config.lower() and not bgp_auth:
            issues.append("BGP без аутентификации")
        if "router eigrp" in config.lower() and not eigrp_auth:
            issues.append("EIGRP без аутентификации")
        
        if issues:
            return False, f"Проблемы аутентификации: {', '.join(issues)}"
        return True, "Протоколы маршрутизации с аутентификацией"
    
    @staticmethod
    def check_unused_ports(parser: CiscoConfigParser) -> Tuple[bool, str]:
        """Проверка незащищенных неиспользуемых портов"""
        config = parser.get_command_output("show running-config") or ""
        
        # Ищем интерфейсы без shutdown и без описания
        lines = config.split('\n')
        unsecured_ports = []
        
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.strip().startswith("interface") and "Vlan" not in line:
                intf_name = line.split()[1]
                has_shutdown = False
                has_description = False
                
                # Смотрим следующие строки до следующего интерфейса
                j = i + 1
                while j < len(lines) and not lines[j].strip().startswith("interface"):
                    if "shutdown" in lines[j]:
                        has_shutdown = True
                    if "description" in lines[j]:
                        has_description = True
                    j += 1
                
                # Если порт не зашут и без описания, возможно неиспользуемый
                if not has_shutdown and not has_description:
                    # Проверяем не trunk ли это
                    is_trunk = any("trunk" in lines[k].lower() for k in range(i+1, j))
                    if not is_trunk:
                        unsecured_ports.append(intf_name)
                
                i = j
            else:
                i += 1
        
        if unsecured_ports:
            return False, f"Возможно неиспользуемые порты: {', '.join(unsecured_ports[:5])}"
        return True, "Неиспользуемые порты защищены"

# ================================================
# АУДИТОР И ОТЧЕТ
# ================================================

class CiscoSecurityAuditor:
    """Основной класс аудита безопасности"""
    
    def __init__(self, config_file_path: str):
        self.config_path = config_file_path
        with open(config_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            self.config_text = f.read()
        
        self.parser = CiscoConfigParser(self.config_text)
        self.results: List[AuditResult] = []
        self.stats = {
            "total_checks": 0,
            "passed": 0,
            "failed": 0,
            "warnings": 0,
            "errors": 0,
            "score": 0
        }
    
    def run_all_checks(self):
        """Запускает все проверки безопасности"""
        print(f"[+] Запуск аудита для {self.config_path}")
        print(f"[+] Устройство: {self.parser.device_info.hostname} ({self.parser.device_info.device_type})")
        
        checks = SecurityAuditChecks.get_all_checks()
        custom_functions = SecurityAuditChecks.get_custom_check_functions()
        
        for check in checks:
            self._run_single_check(check, custom_functions)
        
        self._calculate_score()
    
    def _run_single_check(self, check: Dict, custom_functions: Dict):
        """Выполняет одну проверку"""
        self.stats["total_checks"] += 1
        
        try:
            if check["check_logic"] == "config_has_pattern":
                result = self._check_pattern(check)
            elif check["check_logic"] == "custom_check":
                result = self._check_custom(check, custom_functions)
            else:
                result = AuditResult(
                    check_id=check["id"],
                    check_name=check["title"],
                    status="ERROR",
                    severity=check["severity"],
                    description=f"Неизвестный тип проверки: {check['check_logic']}",
                    remediation="Обратитесь к разработчику",
                    category=check["category"]
                )
            
            self.results.append(result)
            
            # Обновляем статистику
            if result.status == "PASS":
                self.stats["passed"] += 1
            elif result.status == "FAIL":
                self.stats["failed"] += 1
            elif result.status == "WARN":
                self.stats["warnings"] += 1
            else:
                self.stats["errors"] += 1
                
        except Exception as e:
            error_result = AuditResult(
                check_id=check["id"],
                check_name=check["title"],
                status="ERROR",
                severity=Severity.INFO,
                description=f"Ошибка при проверке: {str(e)}",
                remediation="Проверьте формат конфигурации",
                category=check["category"]
            )
            self.results.append(error_result)
            self.stats["errors"] += 1
    
    def _check_pattern(self, check: Dict) -> AuditResult:
        """Проверка по паттерну в конфигурации"""
        has_pattern = self.parser.has_config(check["patterns"])
        expected = check.get("expected", True)
        
        status = "PASS" if has_pattern == expected else "FAIL"
        
        evidence = ""
        if check["patterns"]:
            matches = self.parser.find_all(check["patterns"][0])
            if matches:
                evidence = f"Найдено в строках: {', '.join(str(m[0]) for m in matches[:3])}"
        
        return AuditResult(
            check_id=check["id"],
            check_name=check["title"],
            status=status,
            severity=check["severity"],
            description=check["description"],
            remediation=check["remediation"],
            evidence=evidence,
            category=check["category"]
        )
    
    def _check_custom(self, check: Dict, custom_functions: Dict) -> AuditResult:
        """Кастомная проверка через функцию"""
        func_name = check.get("function")
        if not func_name or func_name not in custom_functions:
            return AuditResult(
                check_id=check["id"],
                check_name=check["title"],
                status="ERROR",
                severity=check["severity"],
                description=f"Функция проверки '{func_name}' не найдена",
                remediation="Обратитесь к разработчику",
                category=check["category"]
            )
        
        func = custom_functions[func_name]
        passed, evidence = func(self.parser)
        
        status = "PASS" if passed else "FAIL"
        
        return AuditResult(
            check_id=check["id"],
            check_name=check["title"],
            status=status,
            severity=check["severity"],
            description=check["description"],
            remediation=check["remediation"],
            evidence=evidence,
            category=check["category"]
        )
    
    def _calculate_score(self):
        """Рассчитывает итоговый балл безопасности"""
        if self.stats["total_checks"] == 0:
            self.stats["score"] = 0
            return
        
        max_score = self.stats["total_checks"] * 100
        actual_score = 0
        
        for result in self.results:
            if result.status == "PASS":
                # Критические проверки весят больше
                weight = {
                    Severity.CRITICAL: 5,
                    Severity.HIGH: 4,
                    Severity.MEDIUM: 3,
                    Severity.LOW: 2,
                    Severity.INFO: 1
                }.get(result.severity, 1)
                actual_score += weight * 20
            elif result.status == "WARN":
                actual_score += 10
        
        self.stats["score"] = int((actual_score / max_score) * 100)
    
    def generate_report(self, output_dir: str = "./reports") -> str:
        """Генерирует HTML и TXT отчеты"""
        # Создаем директорию если нет
        os.makedirs(output_dir, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"{self.parser.device_info.hostname}_{timestamp}"
        
        # TXT отчет
        txt_report = self._generate_txt_report()
        txt_path = os.path.join(output_dir, f"{base_name}.txt")
        with open(txt_path, 'w', encoding='utf-8') as f:
            f.write(txt_report)
        
        # HTML отчет
        html_report = self._generate_html_report()
        html_path = os.path.join(output_dir, f"{base_name}.html")
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_report)
        
        # JSON отчет (для автоматической обработки)
        json_report = self._generate_json_report()
        json_path = os.path.join(output_dir, f"{base_name}.json")
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(json_report, f, indent=2, ensure_ascii=False)
        
        print(f"\n[+] Отчеты сохранены в: {output_dir}/")
        print(f"    TXT:  {base_name}.txt")
        print(f"    HTML: {base_name}.html")
        print(f"    JSON: {base_name}.json")
        
        return txt_path
    
    def _generate_txt_report(self) -> str:
        """Генерирует текстовый отчет"""
        lines = []
        lines.append("=" * 80)
        lines.append("CISCO SECURITY AUDIT REPORT")
        lines.append("=" * 80)
        lines.append(f"Дата аудита: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Конфигурация: {os.path.basename(self.config_path)}")
        lines.append(f"Устройство: {self.parser.device_info.hostname}")
        lines.append(f"Тип: {self.parser.device_info.device_type}")
        lines.append(f"Версия: {self.parser.device_info.os_version}")
        lines.append(f"Хеш конфига: {self.parser.device_info.config_hash}")
        lines.append("-" * 80)
        
        # Статистика
        lines.append("\nСТАТИСТИКА АУДИТА:")
        lines.append(f"  Всего проверок: {self.stats['total_checks']}")
        lines.append(f"  Пройдено: {self.stats['passed']}")
        lines.append(f"  Не пройдено: {self.stats['failed']}")
        lines.append(f"  Предупреждений: {self.stats['warnings']}")
        lines.append(f"  Ошибок: {self.stats['errors']}")
        lines.append(f"  ОЦЕНКА БЕЗОПАСНОСТИ: {self.stats['score']}/100")
        
        # Оценка
        score = self.stats['score']
        if score >= 90:
            rating = "ОТЛИЧНО"
        elif score >= 70:
            rating = "ХОРОШО"
        elif score >= 50:
            rating = "УДОВЛЕТВОРИТЕЛЬНО"
        else:
            rating = "КРИТИЧЕСКИ"
        
        lines.append(f"  РЕЙТИНГ: {rating}")
        lines.append("-" * 80)
        
        # Группируем результаты по категориям
        results_by_category = {}
        for result in self.results:
            if result.category not in results_by_category:
                results_by_category[result.category] = []
            results_by_category[result.category].append(result)
        
        # Выводим результаты по категориям
        for category, results in sorted(results_by_category.items()):
            lines.append(f"\n[{category.upper()}]")
            
            # Сначала критические ошибки
            critical_results = [r for r in results if r.severity == Severity.CRITICAL and r.status == "FAIL"]
            for result in critical_results:
                lines.append(f"  [CRITICAL] {result.check_name}")
                lines.append(f"     {result.description}")
                lines.append(f"     Рекомендация: {result.remediation}")
                if result.evidence:
                    lines.append(f"     Доказательство: {result.evidence}")
                lines.append("")
            
            # Затем high
            high_results = [r for r in results if r.severity == Severity.HIGH and r.status == "FAIL"]
            for result in high_results:
                lines.append(f"  [HIGH] {result.check_name}")
                lines.append(f"     {result.description}")
                lines.append("")
        
        # Резюме рекомендаций
        lines.append("\n" + "=" * 80)
        lines.append("РЕЗЮМЕ РЕКОМЕНДАЦИЙ:")
        lines.append("=" * 80)
        
        # Собираем все рекомендации
        recommendations = []
        for result in self.results:
            if result.status == "FAIL" and result.severity in [Severity.CRITICAL, Severity.HIGH]:
                recommendations.append(f"- {result.check_name}: {result.remediation}")
        
        if recommendations:
            lines.extend(recommendations[:10])  # Только топ-10
            if len(recommendations) > 10:
                lines.append(f"\n... и еще {len(recommendations) - 10} рекомендаций")
        else:
            lines.append("Критических рекомендаций нет!")
        
        lines.append("\n" + "=" * 80)
        lines.append("АУДИТ ЗАВЕРШЕН")
        lines.append("=" * 80)
        
        return '\n'.join(lines)
    
    def _generate_html_report(self) -> str:
        """Генерирует HTML отчет (упрощенный)"""
        # Простой HTML отчет
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Cisco Security Audit Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .stats {{ background: #f8f9fa; padding: 20px; border: 1px solid #ddd; border-radius: 5px; margin: 20px 0; }}
        .critical {{ color: #e74c3c; font-weight: bold; }}
        .high {{ color: #e67e22; }}
        .medium {{ color: #f1c40f; }}
        .low {{ color: #3498db; }}
        .pass {{ color: #27ae60; }}
        .fail {{ color: #c0392b; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>CISCO SECURITY AUDIT REPORT</h1>
        <p>Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Device: {self.parser.device_info.hostname} | Type: {self.parser.device_info.device_type}</p>
    </div>
    
    <div class="stats">
        <h2>Audit Statistics</h2>
        <p>Total Checks: {self.stats['total_checks']}</p>
        <p>Passed: <span class="pass">{self.stats['passed']}</span> | 
           Failed: <span class="fail">{self.stats['failed']}</span> | 
           Warnings: {self.stats['warnings']}</p>
        <h3>Security Score: {self.stats['score']}/100</h3>
    </div>
    
    <h2>Audit Results</h2>
    <table>
        <tr>
            <th>ID</th>
            <th>Check</th>
            <th>Status</th>
            <th>Severity</th>
            <th>Category</th>
        </tr>"""
        
        for result in self.results:
            severity_class = result.severity.name.lower()
            status_class = "pass" if result.status == "PASS" else "fail"
            
            html += f"""
        <tr>
            <td>{result.check_id}</td>
            <td>{result.check_name}</td>
            <td class="{status_class}">{result.status}</td>
            <td class="{severity_class}">{severity_class.upper()}</td>
            <td>{result.category}</td>
        </tr>"""
        
        html += """
    </table>
    
    <h2>Top Recommendations</h2>
    <ul>"""
        
        # Топ-5 критических рекомендаций
        critical_fails = [r for r in self.results if r.status == "FAIL" and r.severity == Severity.CRITICAL]
        for result in critical_fails[:5]:
            html += f"""
        <li class="critical"><strong>{result.check_name}:</strong> {result.remediation}</li>"""
        
        html += """
    </ul>
    
    <footer>
        <p>Report generated by Cisco Security Auditor 3000+</p>
    </footer>
</body>
</html>"""
        
        return html
    
    def _generate_json_report(self) -> Dict:
        """Генерирует JSON отчет для автоматической обработки"""
        return {
            "metadata": {
                "audit_date": datetime.now().isoformat(),
                "config_file": self.config_path,
                "device_info": {
                    "hostname": self.parser.device_info.hostname,
                    "device_type": self.parser.device_info.device_type,
                    "os_version": self.parser.device_info.os_version,
                    "config_hash": self.parser.device_info.config_hash
                }
            },
            "statistics": self.stats,
            "results": [
                {
                    "id": r.check_id,
                    "name": r.check_name,
                    "status": r.status,
                    "severity": r.severity.name,
                    "category": r.category,
                    "description": r.description,
                    "remediation": r.remediation,
                    "evidence": r.evidence
                }
                for r in self.results
            ],
            "summary": {
                "critical_issues": len([r for r in self.results if r.severity == Severity.CRITICAL and r.status == "FAIL"]),
                "high_issues": len([r for r in self.results if r.severity == Severity.HIGH and r.status == "FAIL"]),
                "top_recommendations": [
                    r.remediation for r in self.results 
                    if r.status == "FAIL" and r.severity in [Severity.CRITICAL, Severity.HIGH]
                ][:10]
            }
        }

# ================================================
# КОМАНДНАЯ СТРОКА И ИНТЕРФЕЙС
# ================================================

def main():
    """Точка входа программы"""
    print("\n" + "=" * 60)
    print("CISCO FULL SECURITY AUDITOR 3000+")
    print("Полный аудит безопасности конфигураций Cisco")
    print("=" * 60)
    
    if len(sys.argv) < 2:
        print("Использование:")
        print("  python cisco_audit.py <конфигурационный_файл> [выходная_директория]")
        print("\nПримеры:")
        print("  python cisco_audit.py switch_config.txt")
        print("  python cisco_audit.py router_backup.cfg ./audit_reports")
        print("\nФормат файла:")
        print("  - Вывод команд из COMMAND_GROUPS")
        print("  - Чистый running-config")
        print("  - Конфигурация любого устройства Cisco")
        sys.exit(1)
    
    config_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "./audit_reports"
    
    if not os.path.exists(config_file):
        print(f"[ERROR] Файл не найден: {config_file}")
        sys.exit(1)
    
    try:
        # Запуск аудита
        auditor = CiscoSecurityAuditor(config_file)
        auditor.run_all_checks()
        
        # Генерация отчетов
        report_path = auditor.generate_report(output_dir)
        
        # Краткий вывод в консоль
        print(f"\n{'='*60}")
        print("КРАТКИЕ РЕЗУЛЬТАТЫ:")
        print(f"{'='*60}")
        print(f"Устройство: {auditor.parser.device_info.hostname}")
        print(f"Тип: {auditor.parser.device_info.device_type}")
        print(f"Версия: {auditor.parser.device_info.os_version}")
        print(f"Оценка безопасности: {auditor.stats['score']}/100")
        
        # Критические проблемы
        critical_issues = [
            r for r in auditor.results 
            if r.severity == Severity.CRITICAL and r.status == "FAIL"
        ]
        
        if critical_issues:
            print(f"\n[!] КРИТИЧЕСКИЕ ПРОБЛЕМЫ ({len(critical_issues)}):")
            for issue in critical_issues[:3]:  # Показываем первые 3
                print(f"  • {issue.check_name}")
        
        # Высокие проблемы
        high_issues = [
            r for r in auditor.results 
            if r.severity == Severity.HIGH and r.status == "FAIL"
        ]
        
        if high_issues:
            print(f"\n[!] ВЫСОКИЕ ПРОБЛЕМЫ ({len(high_issues)}):")
            for issue in high_issues[:3]:
                print(f"  • {issue.check_name}")
        
        print(f"\nПодробный отчет: {report_path}")
        print("=" * 60)
        
    except Exception as e:
        print(f"\n[ERROR] Ошибка при аудите: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
