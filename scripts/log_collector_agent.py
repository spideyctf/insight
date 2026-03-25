#!/usr/bin/env python
"""
Real-Time Log Collector Agent

Collects system logs from Windows Event Viewer, Linux syslog, and application logs.
Runs on remote devices (VMs, other PCs) and sends logs to central InSight API.

Supports:
- Windows: Event Viewer (Security, System, Application)
- Linux: syslog, auth.log, application logs
- Cross-platform: Resilient to network failures with local buffering

Usage:
    # Windows
    python log_collector_agent.py --host 192.168.1.100 --port 8000 --device-id "vm-01"
    
    # Linux
    python log_collector_agent.py --host 192.168.1.100 --port 8000 --device-id "server-01"
    
    # With HTTPS and auth token
    python log_collector_agent.py --host api.example.com --port 443 --ssl --token xyz123

Options:
    --host: Central API host (IP or domain)
    --port: Central API port (default: 8000)
    --device-id: Identifier for this device
    --ssl: Use HTTPS instead of HTTP
    --token: Authentication token
    --interval: Log collection interval in seconds (default: 30)
    --buffer-size: Max logs to buffer offline (default: 1000)
"""

import os
import sys
import json
import time
import logging
import platform
import argparse
import threading
import subprocess
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from pathlib import Path
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class SystemLogCollector:
    """Base class for system log collection."""
    
    def __init__(self, device_id: str):
        """
        Initialize log collector.
        
        Args:
            device_id: Unique identifier for this device
        """
        self.device_id = device_id
        self.os_name = platform.system()
        self.hostname = platform.node()
    
    def get_logs(self) -> List[Dict[str, Any]]:
        """Get system logs. Override in subclass."""
        raise NotImplementedError


class WindowsEventLogCollector(SystemLogCollector):
    """Collects logs from Windows Event Viewer."""
    
    def __init__(self, device_id: str):
        """Initialize Windows log collector."""
        super().__init__(device_id)
        self.last_collection_time = None
        
        # Try to import wmi for Windows log collection
        try:
            import wmi
            self.wmi = wmi
            logger.info("✓ WMI module available for Windows logs")
        except ImportError:
            self.wmi = None
            logger.warning("⚠ WMI not available. Install: pip install wmi")
    
    def get_logs(self) -> List[Dict[str, Any]]:
        """Get Windows Event Viewer logs."""
        if self.wmi is None:
            return []
        
        logs = []
        
        try:
            # Get Security logs
            c = self.wmi.WMI()
            
            # Query for recent security events
            query = """
                Select * from Win32_NTLogEvent 
                Where Logfile='Security' 
                And TimeGenerated > '{}'
                Limit 100
            """.format(self._get_wmi_time())
            
            security_events = c.query(query)
            for event in security_events:
                logs.append(self._parse_event(event, 'Security'))
            
            # Query System logs
            query = query.replace("'System'", "'System'")
            system_events = c.query(query.replace('Security', 'System'))
            for event in system_events:
                logs.append(self._parse_event(event, 'System'))
            
            # Query Application logs
            app_events = c.query(query.replace('Security', 'Application'))
            for event in app_events:
                logs.append(self._parse_event(event, 'Application'))
            
        except Exception as e:
            logger.error(f"Error collecting Windows logs: {e}")
        
        return logs
    
    def _parse_event(self, event, logfile: str) -> Dict[str, Any]:
        """Parse a Windows event log entry."""
        try:
            timestamp = self._convert_wmi_time(event.TimeGenerated)
            return {
                'source': 'windows_event_viewer',
                'logfile': logfile,
                'device_id': self.device_id,
                'hostname': self.hostname,
                'timestamp': timestamp,
                'event_id': event.EventCode,
                'type': event.Type,
                'category': event.Category or 'Unknown',
                'message': event.Message or '',
                'user': event.User or 'System',
                'computer': event.ComputerName,
                'severity': self._parse_severity(event.Type)
            }
        except Exception as e:
            logger.error(f"Error parsing event: {e}")
            return {}
    
    def _get_wmi_time(self) -> str:
        """Get WMI-formatted time for recent logs."""
        if self.last_collection_time:
            time_obj = self.last_collection_time - timedelta(seconds=60)
        else:
            time_obj = datetime.now() - timedelta(hours=1)
        
        return time_obj.strftime('%Y%m%d%H%M%S')
    
    def _convert_wmi_time(self, wmi_time) -> str:
        """Convert WMI time format to ISO string."""
        try:
            # WMI format: YYYYMMDDHHMMSS.ffffff+UUU
            if isinstance(wmi_time, str):
                return wmi_time[:19]  # Simple truncation
            return datetime.now().isoformat()
        except:
            return datetime.now().isoformat()
    
    def _parse_severity(self, event_type: str) -> str:
        """Parse event severity."""
        severity_map = {
            'Error': 'HIGH',
            'Warning': 'MEDIUM',
            'Information': 'LOW',
            'Success Audit': 'INFO',
            'Failure Audit': 'CRITICAL'
        }
        return severity_map.get(event_type, 'MEDIUM')


class LinuxLogCollector(SystemLogCollector):
    """Collects logs from Linux syslog, auth logs, and auditd."""
    
    def __init__(self, device_id: str):
        """Initialize Linux log collector."""
        super().__init__(device_id)
        self.syslog_path = '/var/log/syslog'
        self.auth_path = '/var/log/auth.log'
        self.audit_path = '/var/log/audit/audit.log'
        self.last_line_position = {}
        
        # Check for journalctl (systemd)
        self.has_journalctl = self._check_journalctl()
    
    def _check_journalctl(self) -> bool:
        """Check if journalctl is available (systemd systems)."""
        try:
            result = subprocess.run(['which', 'journalctl'], capture_output=True)
            return result.returncode == 0
        except:
            return False
    
    def get_logs(self) -> List[Dict[str, Any]]:
        """Get Linux system logs."""
        logs = []
        
        # Collect from auditd (most important for security)
        logger.info(f"DEBUG: Checking auditd logs at {self.audit_path}")
        audit_logs = self._read_audit_logs()
        logger.info(f"DEBUG: Got {len(audit_logs)} logs from auditd")
        logs.extend(audit_logs)
        
        # Try journalctl first (systemd - applies to modern Linux including Kali)
        if self.has_journalctl:
            logger.info("DEBUG: Collecting logs from journalctl (systemd)")
            journalctl_logs = self._get_journalctl_logs()
            logger.info(f"DEBUG: Got {len(journalctl_logs)} logs from journalctl")
            logs.extend(journalctl_logs)
        
        # Fall back to traditional log files
        logger.info(f"DEBUG: Checking syslog at {self.syslog_path}")
        syslog_logs = self._read_log_file(self.syslog_path, 'syslog')
        logger.info(f"DEBUG: Got {len(syslog_logs)} logs from syslog")
        logs.extend(syslog_logs)
        
        # Collect from auth log
        logger.info(f"DEBUG: Checking auth log at {self.auth_path}")
        auth_logs = self._read_log_file(self.auth_path, 'auth')
        logger.info(f"DEBUG: Got {len(auth_logs)} logs from auth")
        logs.extend(auth_logs)
        
        # Collect from common application logs
        app_log_paths = [
            ('/var/log/dpkg.log', 'dpkg'),
            ('/var/log/apt/history.log', 'apt'),
            ('/var/log/boot.log', 'boot'),
            ('/var/log/apache2/access.log', 'apache'),
            ('/var/log/nginx/access.log', 'nginx'),
        ]
        
        for path, log_type in app_log_paths:
            if os.path.exists(path):
                app_logs = self._read_log_file(path, log_type)
                logs.extend(app_logs)
        
        # Collect terminal commands (bash history, audit logs)
        terminal_logs = self._get_terminal_commands()
        logger.info(f"DEBUG: Got {len(terminal_logs)} terminal commands")
        logs.extend(terminal_logs)
        
        return logs
    
    def _read_audit_logs(self) -> List[Dict[str, Any]]:
        """Read auditd logs from /var/log/audit/audit.log with security filtering."""
        logs = []
        
        try:
            if not os.path.exists(self.audit_path):
                logger.warning(f"Audit log not found: {self.audit_path}")
                return logs
            
            # Try with sudo if permission denied
            try:
                with open(self.audit_path, 'r', errors='ignore') as f:
                    lines = f.readlines()[-500:]  # Last 500 lines
            except PermissionError:
                logger.warning(f"Permission denied reading {self.audit_path}, trying with sudo...")
                try:
                    import subprocess
                    result = subprocess.run(
                        ['sudo', 'tail', '-500', self.audit_path],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    if result.returncode == 0:
                        lines = result.stdout.split('\n')
                    else:
                        logger.error(f"sudo tail failed: {result.stderr}")
                        return logs
                except Exception as e:
                    logger.warning(f"Failed to read audit logs with sudo: {e}")
                    return logs
            
            # Parse auditd log format
            # Example: type=EXECVE msg=audit(1234567890.123:456): argc=2 a0="/bin/ls" ...
            for line in lines:
                if line.strip():
                    parsed = self._parse_audit_line(line)
                    if parsed:
                        logs.append(parsed)
        
        except Exception as e:
            logger.error(f"Error reading audit logs: {e}")
        
        return logs
    
    def _parse_audit_line(self, line: str) -> Dict[str, Any]:
        """Parse an auditd log line."""
        try:
            msg = line.strip()
            
            # Extract type (EXECVE, SYSCALL, etc.)
            log_type = 'UNKNOWN'
            if 'type=' in msg:
                type_part = msg.split('type=')[1].split()[0]
                log_type = type_part.strip()
            
            # Extract timestamp if available
            timestamp = datetime.now().isoformat()
            if 'msg=audit(' in msg:
                try:
                    audit_time = msg.split('msg=audit(')[1].split(':')[0]
                    timestamp = datetime.fromtimestamp(float(audit_time)).isoformat()
                except:
                    pass
            
            # Build structured log entry
            return {
                'source': 'linux_auditd',
                'log_type': 'auditd',
                'logfile': 'auditd',
                'device_id': self.device_id,
                'hostname': self.hostname,
                'timestamp': timestamp,
                'message': msg,
                'audit_type': log_type,
                'severity': self._extract_audit_severity(msg, log_type),
                'os': 'Linux'
            }
        except Exception as e:
            logger.debug(f"Error parsing audit line: {e}")
            return {}
    
    def _extract_audit_severity(self, message: str, log_type: str) -> str:
        """Extract severity from auditd log."""
        msg_lower = message.lower()
        log_type_lower = log_type.lower()
        
        # Critical audit types
        if any(x in log_type_lower for x in ['execve', 'syscall', 'open', 'execveat']):
            return 'HIGH'
        
        # Higher severity keywords
        if any(x in msg_lower for x in ['denied', 'failed', 'error', 'exit=-']):
            return 'HIGH'
        
        # Medium severity
        if any(x in msg_lower for x in ['uid=0', 'gid=0', 'sudo', 'exit=0']):
            return 'MEDIUM'
        
        return 'MEDIUM'
    
    def _get_terminal_commands(self) -> List[Dict[str, Any]]:
        """Capture terminal commands from bash history and audit logs."""
        commands = []
        
        try:
            # Try to read bash history from user home directories
            home_dirs = ['/root', '/home/*']
            
            for pattern in home_dirs:
                if '*' in pattern:
                    # Expand home directories
                    import glob
                    homes = glob.glob(pattern)
                else:
                    homes = [pattern]
                
                for home in homes:
                    bash_history = os.path.join(home, '.bash_history')
                    
                    if os.path.exists(bash_history):
                        try:
                            with open(bash_history, 'r', errors='ignore') as f:
                                # Get last 100 commands
                                lines = f.readlines()[-100:]
                                for line in lines:
                                    cmd = line.strip()
                                    if cmd:
                                        commands.append({
                                            'source': 'bash_history',
                                            'log_type': 'terminal_command',
                                            'logfile': 'audit',  # Mark as audit for filter compatibility
                                            'device_id': self.device_id,
                                            'hostname': self.hostname,
                                            'timestamp': datetime.now().isoformat(),
                                            'message': f"COMMAND: {cmd}",
                                            'severity': 'INFO',
                                            'command': cmd,  # Structured field for filtering
                                            'os': 'Linux'
                                        })
                        except PermissionError:
                            logger.warning(f"Cannot read bash history: {bash_history} (permission denied)")
        except Exception as e:
            logger.warning(f"Error collecting terminal commands: {e}")
        
        return commands
    
    def _get_journalctl_logs(self) -> List[Dict[str, Any]]:
        """Get logs from journalctl (systemd)."""
        logs = []
        
        try:
            # Get last 500 lines from journalctl
            result = subprocess.run(
                ['journalctl', '--since', '1 hour ago', '-n', '500', '--no-pager'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode != 0:
                logger.warning(f"journalctl failed: {result.stderr}")
                return logs
            
            for line in result.stdout.split('\n'):
                if line.strip():
                    parsed = self._parse_log_line(line, 'journalctl')
                    if parsed:
                        logs.append(parsed)
        
        except Exception as e:
            logger.error(f"Error reading journalctl: {e}")
        
        return logs
    
    def _read_log_file(self, filepath: str, log_type: str) -> List[Dict[str, Any]]:
        """Read a log file and return last N lines."""
        logs = []
        
        try:
            if not os.path.exists(filepath):
                logger.warning(f"DEBUG: File does not exist: {filepath}")
                return logs
            
            logger.info(f"DEBUG: File exists, attempting to read: {filepath}")
            
            with open(filepath, 'r', errors='ignore') as f:
                # Read last 500 lines
                try:
                    lines = f.readlines()[-500:]
                    logger.info(f"DEBUG: Read {len(lines)} lines from {filepath}")
                except:
                    lines = []
            
            for line in lines:
                if line.strip():
                    parsed = self._parse_log_line(line, log_type)
                    if parsed:
                        logs.append(parsed)
        
        except PermissionError as pe:
            logger.warning(f"Permission denied reading {filepath}: {pe}")
        except Exception as e:
            logger.error(f"Error reading {filepath}: {e}")
        
        return logs
    
    def _parse_log_line(self, line: str, log_type: str) -> Dict[str, Any]:
        """Parse a log line."""
        try:
            # Basic parsing - can be enhanced based on format
            return {
                'source': 'linux_syslog',
                'log_type': log_type,
                'logfile': log_type,  # Map log_type to logfile for filter compatibility
                'device_id': self.device_id,
                'hostname': self.hostname,
                'timestamp': datetime.now().isoformat(),
                'message': line.strip(),
                'severity': self._extract_severity(line)
            }
        except Exception as e:
            logger.error(f"Error parsing log line: {e}")
            return {}
    
    def _extract_severity(self, line: str) -> str:
        """Extract severity from log line."""
        line_lower = line.lower()
        if any(x in line_lower for x in ['error', 'critical', 'fatal']):
            return 'HIGH'
        elif any(x in line_lower for x in ['warning', 'warn']):
            return 'MEDIUM'
        elif any(x in line_lower for x in ['info', 'debug']):
            return 'LOW'
        return 'MEDIUM'


class ApplicationLogCollector(SystemLogCollector):
    """Collects logs from application files."""
    
    def __init__(self, device_id: str, log_paths: Optional[List[str]] = None):
        """
        Initialize application log collector.
        
        Args:
            device_id: Device identifier
            log_paths: List of paths to application log files
        """
        super().__init__(device_id)
        self.log_paths = log_paths or []
        self.last_positions = {}
    
    def add_log_path(self, path: str, label: str):
        """Add a log file to monitor."""
        self.log_paths.append({'path': path, 'label': label})
    
    def get_logs(self) -> List[Dict[str, Any]]:
        """Get application logs."""
        logs = []
        
        for log_config in self.log_paths:
            path = log_config.get('path')
            label = log_config.get('label', 'app')
            
            if os.path.exists(path):
                logs.extend(self._read_log_file(path, label))
        
        return logs
    
    def _read_log_file(self, filepath: str, label: str) -> List[Dict[str, Any]]:
        """Read application log file."""
        logs = []
        
        try:
            with open(filepath, 'r', errors='ignore') as f:
                lines = f.readlines()[-100:]  # Last 100 lines
            
            for line in lines:
                if line.strip():
                    logs.append({
                        'source': 'application_log',
                        'logfile': 'app_logs',  # Set logfile for filter compatibility
                        'app': label,
                        'device_id': self.device_id,
                        'hostname': self.hostname,
                        'timestamp': datetime.now().isoformat(),
                        'message': line.strip()
                    })
        
        except Exception as e:
            logger.error(f"Error reading {filepath}: {e}")
        
        return logs


class RemoteLogAgent:
    """
    Remote log collection agent that sends logs to central API.
    
    Handles:
    - Multi-platform log collection
    - Network resilience with local buffering
    - Batch log transmission
    - Authentication and encryption
    - Security-focused log filtering to reduce noise
    """
    
    # Security-relevant keywords - logs containing these are kept
    SECURITY_KEYWORDS = [
        # Authentication events
        'auth', 'login', 'sudo', 'su ', 'password', 'failed', 'failure',
        'denied', 'permission', 'unauthorized', 'invalid', 'error',
        'authentication', 'session', 'ssh', 'sshd', 'pam',
        # Process/execution events
        'executed', 'command', 'bash', 'shell', 'exec', 'spawn',
        'process', 'started', 'killed', 'crashed', 'exit', 'signal',
        # File/permission events
        'file', 'chmod', 'chown', 'access', 'write', 'read',
        'created', 'deleted', 'modified', 'removed',
        # Network events
        'connection', 'port', 'address', 'tcp', 'udp', 'socket',
        'connect', 'listen', 'accept', 'network', 'ip', 'address',
        # Service/application events
        'service', 'started', 'stopped', 'restarted', 'enabled', 'disabled',
        'installed', 'removed', 'upgraded', 'package', 'apt', 'dpkg',
        # Security-specific
        'attack', 'intrusion', 'breach', 'threat', 'exploit', 'vulnerability',
        'certificate', 'ssl', 'tls', 'encryption', 'key',
        # Suspicious activity
        'warning', 'critical', 'alert', 'suspicious', 'abnormal',
        'anomaly', 'unusual', 'unexpected'
    ]
    
    # Keywords to exclude (noise filters)
    NOISE_KEYWORDS = [
        # Kernel events
        'kernel', 'kvm', 'nmi', 'memory', 'scheduling', 'cpu', 'irq',
        'smmu', 'paging', 'swap', 'oom', 'page', 'cache',
        # Routine system messages
        'heartbeat', 'keepalive', 'health', 'probe', 'init',
        'systemd', 'upstart', 'cron', 'timer', 'periodic',
        # Library/framework chatter
        'debug', 'trace', 'verbose', 'info', 'telemetry',
        # Hardware events
        'temperature', 'fan', 'battery', 'acpi', 'pci', 'usb',
        'hardware', 'device', 'peripheral'
    ]
    
    def __init__(
        self,
        api_host: str,
        api_port: int = 8000,
        device_id: str = None,
        use_ssl: bool = False,
        auth_token: str = None,
        collection_interval: int = 30,
        buffer_size: int = 1000
    ):
        """
        Initialize remote log agent.
        
        Args:
            api_host: Central API hostname/IP
            api_port: Central API port
            device_id: Device identifier
            use_ssl: Use HTTPS
            auth_token: Authentication token
            collection_interval: Log collection interval (seconds)
            buffer_size: Max logs to buffer offline
        """
        self.api_host = api_host
        self.api_port = api_port
        self.device_id = device_id or platform.node()
        self.use_ssl = use_ssl
        self.auth_token = auth_token
        self.collection_interval = collection_interval
        self.buffer_size = buffer_size
        
        # Build API URL
        protocol = 'https' if use_ssl else 'http'
        self.api_url = f"{protocol}://{api_host}:{api_port}"
        self.ingest_url = f"{self.api_url}/api/logs/ingest"
        
        # Initialize log collectors based on OS
        self.collectors = []
        self._init_collectors()
        
        # Local buffer for logs (for offline resilience)
        self.log_buffer = []
        self.running = False
        
        # Requests session with retry strategy
        self.session = self._create_session()
        
        logger.info(f"🟢 Agent initialized: {self.device_id} -> {self.api_url}")
    
    def _init_collectors(self):
        """Initialize appropriate log collectors for this OS."""
        os_name = platform.system()
        
        if os_name == 'Windows':
            try:
                self.collectors.append(WindowsEventLogCollector(self.device_id))
                logger.info("✓ Windows Event Log collector enabled")
            except Exception as e:
                logger.warning(f"Could not enable Windows collector: {e}")
        
        elif os_name == 'Linux':
            try:
                self.collectors.append(LinuxLogCollector(self.device_id))
                logger.info("✓ Linux syslog collector enabled")
            except Exception as e:
                logger.warning(f"Could not enable Linux collector: {e}")
        
        # Add application log collector
        app_collector = ApplicationLogCollector(self.device_id)
        
        # Add common application log paths
        if os_name == 'Windows':
            common_paths = [
                'C:\\Windows\\Temp\\insight-app.log',
                'C:\\Program Files\\InSight\\app.log'
            ]
        else:
            common_paths = [
                '/var/log/insight.log',
                '/tmp/insight-app.log',
                '/home/*/insight.log'
            ]
        
        for path in common_paths:
            if os.path.exists(path):
                app_collector.add_log_path(path, 'insight-app')
        
        self.collectors.append(app_collector)
    
    def _create_session(self) -> requests.Session:
        """Create requests session with retries."""
        session = requests.Session()
        
        # Retry strategy
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=['POST', 'GET']
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        
        # Add auth header if token provided
        if self.auth_token:
            session.headers.update({
                'Authorization': f'Bearer {self.auth_token}'
            })
        
        session.headers.update({
            'Content-Type': 'application/json',
            'User-Agent': f'InSight-LogAgent/{platform.platform()}'
        })
        
        return session
    
    def _is_security_relevant(self, log_entry: Dict[str, Any]) -> bool:
        """
        Check if a log entry contains security-relevant information.
        
        Filters out kernel noise and routine system messages while keeping
        authentication, process, file access, network, and application events.
        
        Args:
            log_entry: Log entry dict with 'message' key
            
        Returns:
            True if log is security-relevant, False if it's noise
        """
        message = log_entry.get('message', '').lower()
        
        if not message:
            return False
        
        # Check against noise keywords first - REJECT if noise
        for keyword in self.NOISE_KEYWORDS:
            if keyword in message:
                return False
        
        # Check for security keywords - ACCEPT if found
        for keyword in self.SECURITY_KEYWORDS:
            if keyword in message:
                return True
        
        # Keep logs from auth and application log files even if no keywords match
        log_type = log_entry.get('log_type', '').lower()
        if log_type in ['auth', 'dpkg', 'apt', 'apache', 'nginx']:
            return True
        
        logfile = log_entry.get('logfile', '').lower()
        if 'auth' in logfile or 'app' in logfile:
            return True
        
        # Default: reject (too noisy otherwise)
        return False
    
    def collect_logs(self) -> List[Dict[str, Any]]:
        """Collect logs from all collectors with security filtering."""
        all_logs = []
        filtered_count = 0
        
        for collector in self.collectors:
            try:
                logs = collector.get_logs()
                
                # Apply security filter
                for log in logs:
                    if self._is_security_relevant(log):
                        all_logs.append(log)
                    else:
                        filtered_count += 1
                        
            except Exception as e:
                logger.error(f"Error in {collector.__class__.__name__}: {e}")
        
        if filtered_count > 0:
            logger.info(f"[FILTER] Kept {len(all_logs)} security-relevant logs, "
                       f"filtered out {filtered_count} noise events")
        
        return all_logs

    
    def send_logs(self, logs: List[Dict[str, Any]]) -> bool:
        """
        Send logs to central API.
        
        Args:
            logs: List of log entries
            
        Returns:
            True if successful
        """
        if not logs:
            return True
        
        try:
            payload = {
                'device_id': self.device_id,
                'hostname': platform.node(),
                'os': platform.system(),
                'timestamp': datetime.now().isoformat(),
                'logs': logs
            }
            
            logger.info(f"DEBUG: Attempting to send {len(logs)} logs to {self.ingest_url}")
            
            response = self.session.post(
                self.ingest_url,
                json=payload,
                timeout=10,
                verify=False if self.use_ssl else True  # TODO: Use proper cert validation
            )
            
            logger.info(f"DEBUG: Response status: {response.status_code}")
            
            if response.status_code == 200:
                logger.info(f"✅ Sent {len(logs)} logs successfully")
                return True
            else:
                logger.warning(f"⚠ API returned {response.status_code}: {response.text}")
                return False
        
        except requests.exceptions.ConnectionError as e:
            logger.warning(f"⚠ Cannot connect to API. Buffering logs ({len(self.log_buffer)}/{self.buffer_size})")
            logger.debug(f"Connection error: {e}")
            return False
        
        except Exception as e:
            logger.error(f"Error sending logs: {e}")
            logger.debug(f"Exception details: {type(e).__name__}: {str(e)}")
            return False
    
    def buffer_logs(self, logs: List[Dict[str, Any]]):
        """Buffer logs locally for offline resilience."""
        self.log_buffer.extend(logs)
        
        # Keep buffer size manageable
        if len(self.log_buffer) > self.buffer_size:
            removed = len(self.log_buffer) - self.buffer_size
            self.log_buffer = self.log_buffer[-self.buffer_size:]
            logger.info(f"Buffer full. Removed {removed} oldest logs.")
    
    def flush_buffer(self) -> bool:
        """Attempt to send buffered logs."""
        if not self.log_buffer:
            return True
        
        if self.send_logs(self.log_buffer):
            self.log_buffer.clear()
            return True
        
        return False
    
    def collection_loop(self):
        """Main collection loop."""
        logger.info(f"Starting collection loop (interval: {self.collection_interval}s)")
        
        while self.running:
            try:
                # Collect logs
                logs = self.collect_logs()
                logger.info(f"DEBUG: Collected {len(logs)} logs")
                
                if logs:
                    # Try to send immediately
                    if not self.send_logs(logs):
                        # Buffer if send fails
                        self.buffer_logs(logs)
                    
                    # Try to flush buffer
                    self.flush_buffer()
                else:
                    logger.info(f"DEBUG: No logs collected this interval")
                
                time.sleep(self.collection_interval)
            
            except KeyboardInterrupt:
                logger.info("Collection interrupted by user")
                break
            except Exception as e:
                logger.error(f"Error in collection loop: {e}")
                time.sleep(self.collection_interval)
    
    def start(self):
        """Start the agent."""
        self.running = True
        
        # Check API connectivity
        try:
            response = self.session.get(
                f"{self.api_url}/health",
                timeout=5
            )
            if response.status_code == 200:
                logger.info(f"✅ API is reachable at {self.api_url}")
            else:
                logger.warning(f"⚠ API responded with {response.status_code}")
        except Exception as e:
            logger.warning(f"⚠ Cannot reach API: {e}")
        
        # Start collection in background thread
        collector_thread = threading.Thread(
            target=self.collection_loop,
            daemon=False
        )
        collector_thread.start()
        
        # Print status
        print("\n" + "="*60)
        print("  InSight Remote Log Collector Agent")
        print("="*60)
        print(f"Device ID: {self.device_id}")
        print(f"OS: {platform.system()} {platform.release()}")
        print(f"Central API: {self.api_url}")
        print(f"Collection Interval: {self.collection_interval}s")
        print(f"Auth: {'Enabled' if self.auth_token else 'Disabled'}")
        print("="*60)
        print("Collecting logs... Press Ctrl+C to stop\n")
        
        # Keep main thread alive
        try:
            collector_thread.join()
        except KeyboardInterrupt:
            self.stop()
    
    def stop(self):
        """Stop the agent."""
        logger.info("Stopping agent...")
        self.running = False
        
        # Flush remaining logs
        if self.log_buffer:
            logger.info(f"Flushing {len(self.log_buffer)} buffered logs...")
            self.flush_buffer()
        
        logger.info("Agent stopped")


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description='InSight Remote Log Collector Agent',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Windows - collect and send to central API
  python log_collector_agent.py --host 192.168.1.100 --device-id "vm-01"
  
  # Linux - with authentication
  python log_collector_agent.py --host api.example.com --device-id "server-01" --token xyz123
  
  # With HTTPS
  python log_collector_agent.py --host api.example.com --ssl --device-id "prod-01"
        '''
    )
    
    parser.add_argument(
        '--host',
        required=True,
        help='Central API host (IP or domain)'
    )
    parser.add_argument(
        '--port',
        type=int,
        default=8000,
        help='Central API port (default: 8000)'
    )
    parser.add_argument(
        '--device-id',
        default=None,
        help='Device identifier (default: hostname)'
    )
    parser.add_argument(
        '--ssl',
        action='store_true',
        help='Use HTTPS'
    )
    parser.add_argument(
        '--token',
        default=None,
        help='Authentication token'
    )
    parser.add_argument(
        '--interval',
        type=int,
        default=30,
        help='Collection interval in seconds (default: 30)'
    )
    parser.add_argument(
        '--buffer-size',
        type=int,
        default=1000,
        help='Max logs to buffer offline (default: 1000)'
    )
    
    args = parser.parse_args()
    
    # Create and start agent
    agent = RemoteLogAgent(
        api_host=args.host,
        api_port=args.port,
        device_id=args.device_id,
        use_ssl=args.ssl,
        auth_token=args.token,
        collection_interval=args.interval,
        buffer_size=args.buffer_size
    )
    
    agent.start()


if __name__ == '__main__':
    main()
