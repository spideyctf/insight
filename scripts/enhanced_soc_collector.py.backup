#!/usr/bin/env python
"""
Enhanced SOC Log Collection Agent v2
- Incremental collection (no repetition)
- Command execution monitoring
- Network anomaly detection
- Event deduplication
- Real attack detection (nmap, privilege escalation, etc.)

Usage:
    python enhanced_soc_collector.py \
      --device-id "kali-vm-01" \
      --host 192.168.29.60 \
      --port 8000 \
      --interval 30
"""

import os
import sys
import json
import time
import logging
import re
import glob
import subprocess
import hashlib
from datetime import datetime
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Dict, Tuple, Optional
from pathlib import Path

import requests

# Configure logging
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
    COMMAND_EXECUTED = "command_executed"
    PORT_SCAN = "port_scan_detected"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    AUTH_FAILURE = "auth_failure"
    SUDO_USAGE = "sudo_usage"
    FILE_PERMISSION_CHANGE = "file_permission_change"
    SUSPICIOUS_PROCESS = "suspicious_process"
    SYSTEM_LOG = "system_log"


class Severity(Enum):
    """Event severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class SecurityEvent:
    """Structured security event."""
    event_type: EventType
    severity: Severity
    device_id: str
    timestamp: str
    message: str
    
    # Core fields
    user: Optional[str] = None
    command: Optional[str] = None
    pid: Optional[int] = None
    
    # Network fields
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    port: Optional[int] = None
    
    # Context
    logfile: str = "system"
    source: str = "enhanced_collector"
    
    def to_dict(self) -> dict:
        """Convert to dictionary with enum values."""
        data = asdict(self)
        data['event_type'] = self.event_type.value
        data['severity'] = self.severity.value
        return data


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
                    # Convert list back to set
                    data['sent_hashes'] = set(data.get('sent_hashes', []))
                    data['bash_history_lines'] = data.get('bash_history_lines', {})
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
# INCREMENTAL LOG COLLECTION
# ============================================================

class IncrementalJournalctlCollector:
    """Collect only NEW logs using cursor-based pagination."""
    
    def __init__(self, device_id: str, state_manager: StateManager):
        self.device_id = device_id
        self.state = state_manager
    
    def get_new_logs(self) -> Tuple[List[dict], str]:
        """Collect ONLY new logs since last cursor position."""
        logs = []
        
        try:
            cmd = ['journalctl', '--output=json', '--no-pager']
            
            if self.state.state['journalctl_cursor']:
                # Start AFTER the last cursor
                cmd.extend(['--after-cursor', self.state.state['journalctl_cursor']])
            else:
                # First run: get last 200 entries
                cmd.extend(['--since', '2 hours ago'])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode != 0:
                logger.error(f"journalctl error: {result.stderr}")
                return logs, self.state.state['journalctl_cursor']
            
            new_cursor = None
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                
                try:
                    entry = json.loads(line)
                    
                    if '__CURSOR' in entry:
                        new_cursor = entry['__CURSOR']
                    
                    # Security-relevant filtering (whitelist)
                    if self._is_security_relevant(entry):
                        logs.append({
                            'source': 'journalctl',
                            'logfile': 'journalctl',
                            'device_id': self.device_id,
                            'timestamp': entry.get('__REALTIME_TIMESTAMP'),
                            'message': entry.get('MESSAGE', ''),
                            'unit': entry.get('_SYSTEMD_UNIT', ''),
                            'pid': entry.get('_PID'),
                            'uid': entry.get('_UID'),
                            'event_type': 'system_log'
                        })
                
                except json.JSONDecodeError:
                    continue
            
            # Update cursor if we got new data
            if new_cursor:
                self.state.update_cursor(new_cursor)
                self.state.save_state()
                logger.debug(f"Updated journalctl cursor")
            
            return logs, new_cursor or self.state.state['journalctl_cursor']
        
        except Exception as e:
            logger.error(f"Error collecting journalctl: {e}")
            return logs, self.state.state['journalctl_cursor']
    
    def _is_security_relevant(self, entry: dict) -> bool:
        """Whitelist-based security filtering."""
        # Drop noisy systemd units
        unit = entry.get('_SYSTEMD_UNIT', '').lower()
        noise_units = [
            'systemd-logind', 'dbus-daemon', 'rtkit-daemon', 'gvfs',
            'wpa_supplicant', 'avahi-daemon', 'polkitd', 'snapd',
            'cupsd', 'geoclue', 'colord'
        ]
        if any(noise in unit for noise in noise_units):
            return False
        
        # Whitelist: Keep security-relevant messages
        message = entry.get('MESSAGE', '').lower()
        security_keywords = [
            'sudo', 'authentication', 'login', 'failed', 'denied',
            'ssh', 'permission', 'privilege', 'root', 'user',
            'process', 'session', 'security'
        ]
        
        return any(kw in message for kw in security_keywords)


# ============================================================
# COMMAND EXECUTION MONITORING
# ============================================================

class CommandExecutionMonitor:
    """Capture executed commands from bash history."""
    
    def __init__(self, device_id: str, state_manager: StateManager):
        self.device_id = device_id
        self.state = state_manager
    
    def get_bash_history_commands(self) -> List[dict]:
        """Read bash history files and return ONLY NEW commands."""
        commands = []
        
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
                            if severity != 'LOW':  # Only capture suspicious
                                commands.append({
                                    'source': 'bash_history',
                                    'logfile': 'audit',
                                    'device_id': self.device_id,
                                    'event_type': 'command_executed',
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
            logger.error(f"Error reading bash history: {e}")
        
        self.state.save_state()
        return commands
    
    def _classify_command_severity(self, cmd: str) -> str:
        """Classify command based on risk level."""
        cmd_lower = cmd.lower()
        
        # CRITICAL: Network reconnaissance
        critical_patterns = [
            r'\bnmap\b', r'\bnetcat\b', r'\bnc\b',
            r'dd\s+if=/dev', r'/etc/shadow', r'/etc/passwd',
            r'\bmetasploit\b', r'\bmsfconsole\b'
        ]
        for pattern in critical_patterns:
            if re.search(pattern, cmd_lower):
                return 'CRITICAL'
        
        # HIGH: Privilege escalation, file manipulation
        high_patterns = [
            r'chmod\s+777', r'chown\s+root', r'\bsu\s+-?',
            r'sudo\s+-i', r'curl.*\|.*bash', r'wget.*\.sh',
            r'history\s+-c', r'rm.*bash_history'
        ]
        for pattern in high_patterns:
            if re.search(pattern, cmd_lower):
                return 'HIGH'
        
        # MEDIUM: Suspicious keywords
        medium_keywords = ['ssh', 'telnet', 'python', 'perl', 'ruby', 'eval']
        if any(kw in cmd_lower for kw in medium_keywords):
            return 'MEDIUM'
        
        return 'LOW'


# ============================================================
# NETWORK ANOMALY DETECTION
# ============================================================

class NetworkAnomalyDetector:
    """Detect port scans and suspicious network behavior."""
    
    def __init__(self, device_id: str):
        self.device_id = device_id
    
    def detect_port_scan(self) -> List[dict]:
        """Detect port scan patterns (nmap, etc.)."""
        alerts = []
        
        try:
            # Read TCP connections
            with open('/proc/net/tcp', 'r') as f:
                lines = f.readlines()
            
            # Parse TIME_WAIT connections (suspicious pattern)
            time_waits = {}
            for line in lines[1:]:  # Skip header
                parts = line.split()
                if len(parts) >= 4:
                    state = parts[3]
                    if state == '06':  # TIME_WAIT
                        local_port = int(parts[1].split(':')[1], 16)
                        remote_addr = parts[2].split(':')[0]
                        
                        if remote_addr not in time_waits:
                            time_waits[remote_addr] = []
                        time_waits[remote_addr].append(local_port)
            
            # Detect scanning pattern: many ports to same destination
            for remote_ip, ports in time_waits.items():
                if len(ports) >= 10:  # Threshold
                    alerts.append({
                        'source': 'network_monitor',
                        'logfile': 'network',
                        'device_id': self.device_id,
                        'event_type': 'port_scan_detected',
                        'severity': 'CRITICAL',
                        'target_ip': self._hex_to_ip(remote_ip),
                        'ports_scanned': len(ports),
                        'port_range': f"{min(ports)}-{max(ports)}",
                        'timestamp': datetime.now().isoformat(),
                        'message': f'Port scan detected to {self._hex_to_ip(remote_ip)} ({len(ports)} ports)'
                    })
        
        except FileNotFoundError:
            pass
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
        key_fields = f"{event.get('event_type')}_{event.get('command', event.get('message', ''))}_{event.get('user', '')}_{event.get('timestamp', '')}"
        return hashlib.sha256(key_fields.encode()).hexdigest()
    
    def is_duplicate(self, event: dict) -> bool:
        """Check if event was already sent."""
        event_hash = self.get_event_hash(event)
        
        if self.state.is_duplicate(event_hash):
            logger.debug(f"Duplicate filtered: {event.get('command', event.get('message', ''))[:50]}")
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
# MAIN COLLECTOR
# ============================================================

class EnhancedSOCCollector:
    """Enhanced SOC log collector with command monitoring & deduplication."""
    
    def __init__(self, device_id: str, api_host: str, api_port: int):
        self.device_id = device_id
        self.api_url = f"http://{api_host}:{api_port}"
        
        logger.info(f"Initializing Enhanced SOC Collector for device: {device_id}")
        logger.info(f"API endpoint: {self.api_url}")
        
        # Initialize components
        self.state_manager = StateManager()
        self.journalctl_collector = IncrementalJournalctlCollector(device_id, self.state_manager)
        self.command_monitor = CommandExecutionMonitor(device_id, self.state_manager)
        self.network_detector = NetworkAnomalyDetector(device_id)
        self.deduplicator = EventDeduplicator(self.state_manager)
    
    def collect_all_events(self) -> List[dict]:
        """Collect events from all sources."""
        all_events = []
        
        # 1. Journalctl (cursor-based, no repetition)
        logger.info("Collecting journalctl logs (incremental)...")
        journalctl_logs, _ = self.journalctl_collector.get_new_logs()
        logger.info(f"  → {len(journalctl_logs)} journalctl entries")
        all_events.extend(journalctl_logs)
        
        # 2. Bash history (NEW commands only)
        logger.info("Checking bash history for command execution...")
        bash_commands = self.command_monitor.get_bash_history_commands()
        logger.info(f"  → {len(bash_commands)} new commands")
        all_events.extend(bash_commands)
        
        # 3. Network anomalies
        logger.info("Detecting network anomalies...")
        network_alerts = self.network_detector.detect_port_scan()
        logger.info(f"  → {len(network_alerts)} network alerts")
        all_events.extend(network_alerts)
        
        # 4. Deduplicate
        logger.info(f"Deduplicating {len(all_events)} total events...")
        unique_events = self.deduplicator.filter_events(all_events)
        logger.info(f"Sending {len(unique_events)} unique events")
        
        return unique_events
    
    def send_events(self, events: List[dict]):
        """Send events to API."""
        if not events:
            logger.info("No new events to send")
            return
        
        try:
            response = requests.post(
                f"{self.api_url}/api/logs/ingest",
                json={'logs': events},
                timeout=10
            )
            
            if response.status_code in [200, 202]:
                logger.info(f"✓ Successfully sent {len(events)} events")
            else:
                logger.error(f"API error: {response.status_code} - {response.text}")
        
        except requests.exceptions.ConnectionError:
            logger.error(f"Cannot connect to API at {self.api_url}")
        except Exception as e:
            logger.error(f"Failed to send events: {e}")
    
    def run(self, interval: int = 30):
        """Main collection loop."""
        logger.info(f"Starting enhanced SOC collector (interval: {interval}s)")
        logger.info("="*60)
        
        while True:
            try:
                logger.info(f"Collection cycle at {datetime.now().isoformat()}")
                events = self.collect_all_events()
                self.send_events(events)
                logger.info("="*60)
            except KeyboardInterrupt:
                logger.info("Shutting down...")
                break
            except Exception as e:
                logger.error(f"Collection error: {e}")
            
            time.sleep(interval)


# ============================================================
# CLI ENTRY POINT
# ============================================================

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Enhanced SOC Log Collection Agent')
    parser.add_argument('--device-id', required=True, help='Device identifier')
    parser.add_argument('--host', default='localhost', help='API host')
    parser.add_argument('--port', type=int, default=8000, help='API port')
    parser.add_argument('--interval', type=int, default=30, help='Collection interval (seconds)')
    
    args = parser.parse_args()
    
    collector = EnhancedSOCCollector(
        device_id=args.device_id,
        api_host=args.host,
        api_port=args.port
    )
    
    try:
        collector.run(interval=args.interval)
    except KeyboardInterrupt:
        logger.info("Collector stopped")


if __name__ == '__main__':
    main()
