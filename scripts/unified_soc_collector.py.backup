#!/usr/bin/env python
"""
Unified SOC Log Collection Agent v3
Combines multi-platform log collection with advanced threat detection

Features:
- Multi-platform support (Windows Event Viewer, Linux journalctl/syslog)
- Cursor-based incremental collection (prevents log repetition)
- Real-time command execution monitoring with severity classification
- Network anomaly detection (port scan detection)
- Event deduplication (SHA256 hashing)
- Remote API integration with automatic retry and local buffering
- Structured event types with proper severity levels
- State persistence to prevent duplicate alerts

Supports Attack Detection:
- CRITICAL: nmap, netcat, /etc/shadow access, privilege escalation
- HIGH: sudo -i, curl|bash patterns, history clearing, chmod 777
- Network: Port scan detection via /proc/net/tcp analysis

Usage:
    # Linux (Kali, Ubuntu, CentOS, etc.)
    python unified_soc_collector.py --device-id kali-vm-01 --host 192.168.29.60 --port 8000
    
    # Windows
    python unified_soc_collector.py --device-id win-vm-01 --host 192.168.29.60 --port 8000
    
    # With custom interval and SSL
    python unified_soc_collector.py --device-id server-01 --host api.example.com --port 443 --ssl --interval 60
"""

import os
import sys
import json
import time
import logging
import platform
import argparse
import re
import glob
import subprocess
import hashlib
import threading
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Dict, Tuple, Optional, Any
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ============================================================
# LOGGING CONFIGURATION
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ============================================================
# DATA MODELS
# ============================================================

class EventType(Enum):
    """Security event types."""
    SYSTEM_LOG = "system_log"
    COMMAND_EXECUTED = "command_executed"
    PORT_SCAN = "port_scan_detected"
    AUTH_EVENT = "auth_event"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    NETWORK_CONNECTION = "network_connection"
    FILE_MODIFIED = "file_modified"


class Severity(Enum):
    """Event severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class SecurityEvent:
    """Structured security event."""
    event_type: str
    severity: str
    device_id: str
    timestamp: str
    message: str
    
    # Core fields
    user: Optional[str] = None
    command: Optional[str] = None
    pid: Optional[int] = None
    source: str = "unified_collector"
    logfile: str = "system"
    
    # Network fields
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    port: Optional[int] = None
    
    # Context
    hostname: Optional[str] = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary, handling enums."""
        data = {
            'event_type': self.event_type,
            'severity': self.severity,
            'device_id': self.device_id,
            'timestamp': self.timestamp,
            'message': self.message,
            'user': self.user,
            'command': self.command,
            'pid': self.pid,
            'source': self.source,
            'logfile': self.logfile,
            'source_ip': self.source_ip,
            'target_ip': self.target_ip,
            'port': self.port,
            'hostname': self.hostname,
        }
        # Remove None values
        return {k: v for k, v in data.items() if v is not None}


# ============================================================
# STATE MANAGEMENT
# ============================================================

class StateManager:
    """Manages cursor position and deduplication state."""
    
    def __init__(self, state_file: str = "/tmp/insight_agent_state.json"):
        self.state_file = state_file
        self.state = self._load_state()
    
    def _load_state(self) -> dict:
        """Load state from disk."""
        if os.path.exists(self.state_file):
            try:
                with open(self.state_file, 'r') as f:
                    data = json.load(f)
                    # Convert list back to set for hashes
                    data['sent_hashes'] = set(data.get('sent_hashes', []))
                    return data
            except Exception as e:
                logger.warning(f"Could not load state: {e}")
        
        return {
            'journalctl_cursor': '',
            'bash_history_lines': {},
            'sent_hashes': set(),
            'last_collection_time': None
        }
    
    def save_state(self):
        """Save state to disk."""
        save_data = self.state.copy()
        save_data['sent_hashes'] = list(self.state['sent_hashes'])
        
        try:
            os.makedirs(os.path.dirname(self.state_file) or '.', exist_ok=True)
            with open(self.state_file, 'w') as f:
                json.dump(save_data, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save state: {e}")
    
    def update_cursor(self, cursor: str):
        """Update journalctl cursor."""
        self.state['journalctl_cursor'] = cursor
    
    def is_duplicate(self, event_hash: str) -> bool:
        """Check if event was already sent."""
        return event_hash in self.state['sent_hashes']
    
    def mark_sent(self, event_hash: str):
        """Mark event as sent."""
        self.state['sent_hashes'].add(event_hash)


# ============================================================
# MULTI-PLATFORM LOG COLLECTION
# ============================================================

class UnifiedLogCollector:
    """Collects logs from all platforms using appropriate methods."""
    
    # Security keywords - logs containing these are kept
    SECURITY_KEYWORDS = [
        # Authentication
        'auth', 'login', 'sudo', 'su ', 'password', 'failed', 'failure',
        'denied', 'permission', 'unauthorized', 'invalid', 'error',
        'authentication', 'session', 'ssh', 'sshd', 'pam',
        # Process/execution
        'executed', 'command', 'bash', 'shell', 'exec', 'spawn',
        'process', 'started', 'killed', 'crashed', 'exit', 'signal',
        # File operations
        'file', 'chmod', 'chown', 'access', 'write', 'read',
        'created', 'deleted', 'modified', 'removed', 'mount',
        # Network
        'connection', 'port', 'address', 'tcp', 'udp', 'socket',
        'connect', 'listen', 'accept', 'network', 'ip',
        # Services
        'service', 'started', 'stopped', 'restarted', 'enabled',
        'disabled', 'installed', 'removed', 'upgraded', 'package',
        # Security
        'attack', 'intrusion', 'threat', 'exploit', 'vulnerability',
        'certificate', 'ssl', 'tls', 'encryption', 'key', 'breach',
        # Anomalies
        'warning', 'critical', 'alert', 'suspicious', 'abnormal',
        'anomaly', 'unusual', 'unexpected'
    ]
    
    NOISE_KEYWORDS = [
        # Kernel/system noise
        'kernel', 'kvm', 'nmi', 'irq', 'paging', 'swap', 'memory',
        'cpu', 'scheduling', 'temperature', 'fan', 'battery',
        # Routine messages
        'heartbeat', 'keepalive', 'health', 'probe', 'info',
        'debug', 'trace', 'verbose', 'telemetry',
        # Common services (noisy)
        'systemd-logind', 'dbus-daemon', 'rtkit-daemon', 'gvfs',
        'avahi-daemon', 'wpa_supplicant', 'polkitd', 'snapd',
        'cupsd', 'geoclue', 'colord', 'bluetooth'
    ]
    
    def __init__(self, device_id: str, state_manager: StateManager):
        self.device_id = device_id
        self.state = state_manager
        self.os_name = platform.system()
        self.hostname = platform.node()
    
    def collect_system_logs(self) -> List[dict]:
        """Collect system logs based on OS."""
        logs = []
        
        if self.os_name == 'Linux':
            logs.extend(self._collect_linux_logs())
        elif self.os_name == 'Windows':
            logs.extend(self._collect_windows_logs())
        else:
            logger.warning(f"Unsupported OS: {self.os_name}")
        
        return logs
    
    def _collect_linux_logs(self) -> List[dict]:
        """Collect logs from Linux systems."""
        logs = []
        
        # Try journalctl first (cursor-based, no repetition)
        if self._has_journalctl():
            logs.extend(self._get_journalctl_logs())
        
        # Fall back to traditional log files
        logs.extend(self._read_log_files())
        
        return logs
    
    def _has_journalctl(self) -> bool:
        """Check if journalctl is available."""
        try:
            result = subprocess.run(['which', 'journalctl'], capture_output=True, timeout=2)
            return result.returncode == 0
        except:
            return False
    
    def _get_journalctl_logs(self) -> List[dict]:
        """Get logs from journalctl using cursor-based pagination."""
        logs = []
        
        try:
            cmd = ['journalctl', '--output=json', '--no-pager']
            
            # Use cursor-based pagination to avoid repetition
            if self.state.state['journalctl_cursor']:
                cmd.extend(['--after-cursor', self.state.state['journalctl_cursor']])
            else:
                # First run: get last 2 hours
                cmd.extend(['--since', '2 hours ago'])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode != 0:
                logger.warning(f"journalctl error: {result.stderr}")
                return logs
            
            new_cursor = None
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                
                try:
                    entry = json.loads(line)
                    
                    if '__CURSOR' in entry:
                        new_cursor = entry['__CURSOR']
                    
                    # Apply security filtering
                    if self._is_security_relevant(entry):
                        logs.append({
                            'event_type': EventType.SYSTEM_LOG.value,
                            'source': 'journalctl',
                            'logfile': 'journalctl',
                            'device_id': self.device_id,
                            'hostname': self.hostname,
                            'timestamp': entry.get('__REALTIME_TIMESTAMP', datetime.now().isoformat()),
                            'message': entry.get('MESSAGE', ''),
                            'unit': entry.get('_SYSTEMD_UNIT', ''),
                            'pid': entry.get('_PID'),
                            'user': entry.get('_UID'),
                            'severity': self._extract_severity(entry.get('MESSAGE', ''))
                        })
                
                except json.JSONDecodeError:
                    continue
            
            # Update cursor to prevent repetition
            if new_cursor:
                self.state.update_cursor(new_cursor)
                self.state.save_state()
        
        except Exception as e:
            logger.error(f"Error collecting journalctl: {e}")
        
        return logs
    
    def _read_log_files(self) -> List[dict]:
        """Read traditional log files."""
        logs = []
        
        log_files = [
            ('/var/log/syslog', 'syslog'),
            ('/var/log/auth.log', 'auth'),
            ('/var/log/secure', 'auth'),
            ('/var/log/audit/audit.log', 'audit'),
        ]
        
        for filepath, log_type in log_files:
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', errors='ignore') as f:
                        # Get last 500 lines
                        lines = f.readlines()[-500:]
                    
                    for line in lines:
                        if line.strip() and self._is_security_relevant_text(line):
                            logs.append({
                                'event_type': EventType.SYSTEM_LOG.value,
                                'source': 'syslog',
                                'logfile': log_type,
                                'device_id': self.device_id,
                                'hostname': self.hostname,
                                'timestamp': datetime.now().isoformat(),
                                'message': line.strip(),
                                'severity': self._extract_severity(line)
                            })
                
                except Exception as e:
                    logger.debug(f"Error reading {filepath}: {e}")
        
        return logs
    
    def _collect_windows_logs(self) -> List[dict]:
        """Collect logs from Windows Event Viewer."""
        logs = []
        
        try:
            # Try using PowerShell to query Event Viewer
            cmd = [
                'powershell', '-Command',
                "Get-EventLog -LogName Security -Newest 100 -After (Get-Date).AddHours(-1) | "
                "Select-Object -Property EventID, Level, Message, UserName, ComputerName, TimeGenerated | "
                "ConvertTo-Json"
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events]
                    
                    for event in events:
                        if self._is_security_relevant_text(event.get('Message', '')):
                            logs.append({
                                'event_type': EventType.AUTH_EVENT.value,
                                'source': 'windows_event_viewer',
                                'logfile': 'Security',
                                'device_id': self.device_id,
                                'hostname': self.hostname,
                                'timestamp': event.get('TimeGenerated', datetime.now().isoformat()),
                                'message': event.get('Message', ''),
                                'user': event.get('UserName', 'System'),
                                'pid': event.get('EventID'),
                                'severity': self._severity_from_level(event.get('Level', 'Information'))
                            })
                except json.JSONDecodeError:
                    pass
        
        except Exception as e:
            logger.debug(f"Error collecting Windows logs: {e}")
        
        return logs
    
    def _is_security_relevant(self, entry: dict) -> bool:
        """Check if journalctl entry is security-relevant."""
        # Drop noisy units
        unit = entry.get('_SYSTEMD_UNIT', '').lower()
        if any(noise in unit for noise in self.NOISE_KEYWORDS):
            return False
        
        # Whitelist security-relevant messages
        message = entry.get('MESSAGE', '').lower()
        return any(kw in message for kw in self.SECURITY_KEYWORDS)
    
    def _is_security_relevant_text(self, text: str) -> bool:
        """Check if text contains security-relevant keywords."""
        text_lower = text.lower()
        
        # Exclude noise
        if any(noise in text_lower for noise in self.NOISE_KEYWORDS):
            return False
        
        # Include security keywords
        return any(kw in text_lower for kw in self.SECURITY_KEYWORDS)
    
    def _extract_severity(self, message: str) -> str:
        """Extract severity from message."""
        msg_lower = message.lower()
        
        if any(x in msg_lower for x in ['error', 'critical', 'fatal', 'failure']):
            return Severity.HIGH.value
        elif any(x in msg_lower for x in ['warning', 'warn']):
            return Severity.MEDIUM.value
        elif any(x in msg_lower for x in ['info', 'debug']):
            return Severity.LOW.value
        
        return Severity.INFO.value
    
    def _severity_from_level(self, level: str) -> str:
        """Convert Windows event level to severity."""
        level_lower = level.lower()
        if 'error' in level_lower or 'critical' in level_lower:
            return Severity.HIGH.value
        elif 'warning' in level_lower:
            return Severity.MEDIUM.value
        return Severity.LOW.value


# ============================================================
# COMMAND EXECUTION MONITORING
# ============================================================

class CommandExecutionMonitor:
    """Capture and classify executed commands."""
    
    def __init__(self, device_id: str, state_manager: StateManager):
        self.device_id = device_id
        self.state = state_manager
        self.hostname = platform.node()
    
    def get_bash_history_commands(self) -> List[dict]:
        """Read bash history files and return ONLY NEW commands."""
        commands = []
        
        if platform.system() != 'Linux':
            return commands
        
        try:
            home_dirs = glob.glob('/root') + glob.glob('/home/*')
            
            for home in home_dirs:
                bash_history_file = os.path.join(home, '.bash_history')
                
                if not os.path.exists(bash_history_file):
                    continue
                
                try:
                    with open(bash_history_file, 'r', errors='ignore') as f:
                        lines = f.readlines()
                    
                    # Track lines to only get NEW ones
                    home_key = home.replace('/', '_')
                    previous_count = self.state.state.get('bash_history_lines', {}).get(home_key, 0)
                    current_count = len(lines)
                    
                    # Get only new commands
                    new_lines = lines[previous_count:]
                    
                    for cmd in new_lines:
                        cmd = cmd.strip()
                        if cmd and not cmd.startswith('#'):
                            severity = self._classify_command_severity(cmd)
                            
                            commands.append({
                                'event_type': EventType.COMMAND_EXECUTED.value,
                                'source': 'bash_history',
                                'logfile': 'audit',
                                'device_id': self.device_id,
                                'hostname': self.hostname,
                                'command': cmd,
                                'user': home.split('/')[-1] or 'root',
                                'severity': severity,
                                'timestamp': datetime.now().isoformat(),
                                'message': f"Command: {cmd}"
                            })
                    
                    # Update state
                    if 'bash_history_lines' not in self.state.state:
                        self.state.state['bash_history_lines'] = {}
                    self.state.state['bash_history_lines'][home_key] = current_count
                
                except PermissionError:
                    logger.debug(f"Cannot read {bash_history_file}: permission denied")
                except Exception as e:
                    logger.debug(f"Error reading {bash_history_file}: {e}")
        
        except Exception as e:
            logger.error(f"Error reading bash history: {e}")
        
        self.state.save_state()
        return commands
    
    def _classify_command_severity(self, cmd: str) -> str:
        """Classify command based on risk level."""
        cmd_lower = cmd.lower()
        
        # CRITICAL: Network reconnaissance and system attacks
        critical_patterns = [
            r'\bnmap\b', r'\bnetcat\b', r'\bnc\b',
            r'dd\s+if=/dev', r'cat\s+/etc/shadow', r'cat\s+/etc/passwd',
            r'\bmetasploit\b', r'\bmsfconsole\b', r'\bscan',
            r'curl.*\|.*bash', r'wget.*\|.*bash'
        ]
        for pattern in critical_patterns:
            if re.search(pattern, cmd_lower):
                return Severity.CRITICAL.value
        
        # HIGH: Privilege escalation and file manipulation
        high_patterns = [
            r'chmod\s+777', r'chown\s+root', r'\bsu\s+-?',
            r'sudo\s+-i', r'sudo\s+su', r'wget.*\.sh',
            r'history\s+-c', r'rm.*bash_history', r'cat\s+/dev/null\s+>\s+',
            r'\beval\b.*\$', r'source.*<'
        ]
        for pattern in high_patterns:
            if re.search(pattern, cmd_lower):
                return Severity.HIGH.value
        
        # MEDIUM: Suspicious keywords
        medium_keywords = ['ssh', 'telnet', 'python -c', 'perl -e', 'ruby -e', 'bash -i']
        if any(kw in cmd_lower for kw in medium_keywords):
            return Severity.MEDIUM.value
        
        return Severity.LOW.value


# ============================================================
# NETWORK ANOMALY DETECTION
# ============================================================

class NetworkAnomalyDetector:
    """Detect port scans and suspicious network behavior."""
    
    def __init__(self, device_id: str):
        self.device_id = device_id
        self.hostname = platform.node()
    
    def detect_port_scan(self) -> List[dict]:
        """Detect port scan patterns via /proc/net/tcp analysis."""
        alerts = []
        
        if platform.system() != 'Linux':
            return alerts
        
        try:
            if not os.path.exists('/proc/net/tcp'):
                return alerts
            
            with open('/proc/net/tcp', 'r') as f:
                lines = f.readlines()
            
            # Parse TCP connections
            time_waits = {}
            for line in lines[1:]:  # Skip header
                parts = line.split()
                if len(parts) >= 4:
                    state = parts[3]
                    if state == '06':  # TIME_WAIT
                        try:
                            local_port = int(parts[1].split(':')[1], 16)
                            remote_addr = parts[2].split(':')[0]
                            
                            if remote_addr not in time_waits:
                                time_waits[remote_addr] = []
                            time_waits[remote_addr].append(local_port)
                        except:
                            continue
            
            # Detect scanning pattern (many ports to same destination)
            for remote_ip, ports in time_waits.items():
                if len(ports) >= 10:  # Threshold for port scan
                    alerts.append({
                        'event_type': EventType.PORT_SCAN.value,
                        'source': 'network_monitor',
                        'logfile': 'network',
                        'device_id': self.device_id,
                        'hostname': self.hostname,
                        'target_ip': self._hex_to_ip(remote_ip),
                        'port': len(ports),
                        'severity': Severity.CRITICAL.value,
                        'timestamp': datetime.now().isoformat(),
                        'message': f'Port scan detected: {len(ports)} ports to {self._hex_to_ip(remote_ip)}'
                    })
        
        except Exception as e:
            logger.debug(f"Error detecting port scans: {e}")
        
        return alerts
    
    def _hex_to_ip(self, hex_ip: str) -> str:
        """Convert hex IP to dotted decimal."""
        try:
            parts = [hex_ip[i:i+2] for i in range(0, 8, 2)]
            parts.reverse()
            return '.'.join(str(int(p, 16)) for p in parts)
        except:
            return hex_ip


# ============================================================
# EVENT DEDUPLICATION
# ============================================================

class EventDeduplicator:
    """Prevent sending duplicate alerts."""
    
    def __init__(self, state_manager: StateManager):
        self.state = state_manager
    
    def get_event_hash(self, event: dict) -> str:
        """Create deterministic hash of event."""
        key_fields = (
            f"{event.get('event_type')}_{event.get('command', event.get('message', '')[:100])}"
            f"_{event.get('user', '')}_{event.get('timestamp', '')}"
        )
        return hashlib.sha256(key_fields.encode()).hexdigest()
    
    def is_duplicate(self, event: dict) -> bool:
        """Check if event was already sent."""
        event_hash = self.get_event_hash(event)
        
        if self.state.is_duplicate(event_hash):
            return True
        
        self.state.mark_sent(event_hash)
        return False
    
    def filter_events(self, events: List[dict]) -> List[dict]:
        """Filter out duplicates."""
        unique_events = []
        for event in events:
            if not self.is_duplicate(event):
                unique_events.append(event)
        
        self.state.save_state()
        return unique_events


# ============================================================
# REMOTE API INTEGRATION
# ============================================================

class RemoteAPIClient:
    """Sends events to remote API with retry logic and buffering."""
    
    def __init__(self, api_host: str, api_port: int, device_id: str, 
                 use_ssl: bool = False, auth_token: str = None):
        self.api_host = api_host
        self.api_port = api_port
        self.device_id = device_id
        self.use_ssl = use_ssl
        self.auth_token = auth_token
        self.hostname = platform.node()
        self.os_name = platform.system()
        
        # Build API URL
        protocol = 'https' if use_ssl else 'http'
        self.api_url = f"{protocol}://{api_host}:{api_port}"
        self.ingest_url = f"{self.api_url}/api/logs/ingest"
        
        # Session with retry strategy
        self.session = self._create_session()
        self.log_buffer = []
        self.max_buffer = 1000
    
    def _create_session(self) -> requests.Session:
        """Create session with retry strategy."""
        session = requests.Session()
        
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=['POST', 'GET']
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        
        return session
    
    def send_events(self, events: List[dict]) -> bool:
        """Send events to API."""
        if not events:
            return True
        
        try:
            headers = {'Content-Type': 'application/json'}
            if self.auth_token:
                headers['Authorization'] = f"Bearer {self.auth_token}"
            
            # Match RemoteLogIngestRequest schema: device_id, hostname, os, logs, timestamp at top level
            payload = {
                'device_id': self.device_id,
                'hostname': self.hostname,
                'os': self.os_name,
                'logs': events,
                'timestamp': datetime.now().isoformat()
            }
            
            response = self.session.post(
                self.ingest_url,
                json=payload,
                headers=headers,
                timeout=10
            )
            
            if response.status_code in [200, 202, 201]:
                logger.info(f"✓ Sent {len(events)} events to API")
                return True
            else:
                logger.error(f"API error {response.status_code}: {response.text[:200]}")
                self._buffer_events(events)
                return False
        
        except requests.exceptions.ConnectionError:
            logger.warning(f"Cannot connect to API at {self.api_url}")
            self._buffer_events(events)
            return False
        except Exception as e:
            logger.error(f"Failed to send events: {e}")
            self._buffer_events(events)
            return False
    
    def _buffer_events(self, events: List[dict]):
        """Buffer events for later transmission."""
        self.log_buffer.extend(events)
        if len(self.log_buffer) > self.max_buffer:
            self.log_buffer = self.log_buffer[-self.max_buffer:]
            logger.warning(f"Buffer overflow, keeping last {self.max_buffer} events")
    
    def flush_buffer(self) -> bool:
        """Attempt to flush buffered events."""
        if not self.log_buffer:
            return True
        
        logger.info(f"Attempting to flush {len(self.log_buffer)} buffered events...")
        if self.send_events(self.log_buffer):
            self.log_buffer = []
            return True
        
        return False


# ============================================================
# MAIN UNIFIED COLLECTOR
# ============================================================

class UnifiedSOCCollector:
    """Main SOC collector integrating all components."""
    
    def __init__(self, device_id: str, api_host: str, api_port: int, 
                 use_ssl: bool = False, auth_token: str = None):
        self.device_id = device_id
        self.api_host = api_host
        self.api_port = api_port
        
        logger.info(f"Initializing Unified SOC Collector v3")
        logger.info(f"Device ID: {device_id}")
        logger.info(f"API: {'https' if use_ssl else 'http'}://{api_host}:{api_port}")
        logger.info(f"OS: {platform.system()}")
        logger.info("="*60)
        
        # Initialize components
        self.state_manager = StateManager()
        self.log_collector = UnifiedLogCollector(device_id, self.state_manager)
        self.command_monitor = CommandExecutionMonitor(device_id, self.state_manager)
        self.network_detector = NetworkAnomalyDetector(device_id)
        self.deduplicator = EventDeduplicator(self.state_manager)
        self.api_client = RemoteAPIClient(api_host, api_port, device_id, use_ssl, auth_token)
    
    def collect_all_events(self) -> List[dict]:
        """Collect events from all sources."""
        all_events = []
        
        # 1. System logs (cursor-based for Linux, traditional for Windows)
        logger.info("Collecting system logs...")
        sys_logs = self.log_collector.collect_system_logs()
        logger.info(f"  → {len(sys_logs)} system log entries")
        all_events.extend(sys_logs)
        
        # 2. Command execution monitoring (Linux only)
        logger.info("Checking command execution...")
        commands = self.command_monitor.get_bash_history_commands()
        logger.info(f"  → {len(commands)} new commands detected")
        all_events.extend(commands)
        
        # 3. Network anomalies (Linux only)
        logger.info("Detecting network anomalies...")
        network_alerts = self.network_detector.detect_port_scan()
        logger.info(f"  → {len(network_alerts)} network alerts")
        all_events.extend(network_alerts)
        
        # 4. Deduplicate
        logger.info(f"Deduplicating {len(all_events)} total events...")
        unique_events = self.deduplicator.filter_events(all_events)
        logger.info(f"  → {len(unique_events)} unique events to send")
        
        return unique_events
    
    def run(self, interval: int = 30):
        """Main collection loop."""
        logger.info(f"Starting collection cycle (interval: {interval}s)")
        logger.info("Press Ctrl+C to stop")
        logger.info("="*60)
        
        collection_count = 0
        
        while True:
            try:
                collection_count += 1
                logger.info(f"\n[Cycle {collection_count}] {datetime.now().isoformat()}")
                
                # Collect and send events
                events = self.collect_all_events()
                if events:
                    self.api_client.send_events(events)
                
                # Try to flush buffered events
                if self.api_client.log_buffer:
                    self.api_client.flush_buffer()
                
                logger.info("="*60)
            
            except KeyboardInterrupt:
                logger.info("\nShutting down gracefully...")
                if self.api_client.log_buffer:
                    logger.info(f"Saving {len(self.api_client.log_buffer)} buffered events...")
                break
            except Exception as e:
                logger.error(f"Collection error: {e}", exc_info=False)
            
            time.sleep(interval)


# ============================================================
# CLI ENTRY POINT
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description='Unified SOC Log Collection Agent v3',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic Linux collection
  python unified_soc_collector.py --device-id kali-vm-01 --host 192.168.29.60 --port 8000
  
  # Windows with custom interval
  python unified_soc_collector.py --device-id win-vm-01 --host api.example.com --interval 60
  
  # With SSL and authentication
  python unified_soc_collector.py --device-id server-01 --host api.example.com --port 443 --ssl --token xyz123
        """
    )
    
    parser.add_argument('--device-id', required=True, 
                       help='Unique device identifier')
    parser.add_argument('--host', required=True, 
                       help='API host (IP or domain)')
    parser.add_argument('--port', type=int, default=8000, 
                       help='API port (default: 8000)')
    parser.add_argument('--interval', type=int, default=30, 
                       help='Collection interval in seconds (default: 30)')
    parser.add_argument('--ssl', action='store_true', 
                       help='Use HTTPS instead of HTTP')
    parser.add_argument('--token', type=str, 
                       help='Authentication token')
    
    args = parser.parse_args()
    
    try:
        collector = UnifiedSOCCollector(
            device_id=args.device_id,
            api_host=args.host,
            api_port=args.port,
            use_ssl=args.ssl,
            auth_token=args.token
        )
        
        collector.run(interval=args.interval)
    
    except KeyboardInterrupt:
        logger.info("Collector stopped by user")
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == '__main__':
    main()
