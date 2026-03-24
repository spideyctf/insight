"""
Production-Grade SOC Log Filtering Engine

Implements strict whitelist-based filtering for Linux system logs.

Philosophy:
    DEFAULT = DROP (reject all logs unless explicitly approved)
    Only forward security-relevant events with high signal-to-noise ratio
    
Features:
    - Strict whitelist by security category
    - Comprehensive noise rejection (systemd, dbus, rtkit, etc.)
    - Structured field extraction (username, IP, process, event_type)
    - Attack pattern detection (brute force, privilege escalation, etc.)
    - Production-level SOC filtering

Author: CyberSOC Team
Version: 2.0
"""

import re
from typing import Dict, List, Tuple, Any, Optional
from enum import Enum
from dataclasses import dataclass


class EventType(str, Enum):
    """Security event categories."""
    # Authentication
    SSH_LOGIN = "auth_ssh_login"
    SSH_FAILED = "auth_ssh_failed"
    SUDO_EXECUTION = "auth_sudo_execution"
    SUDO_FAILED = "auth_sudo_failed"
    LOGIN_FAILURE = "auth_login_failure"
    AUTHENTICATION_FAILED = "auth_authentication_failed"
    SESSION_OPENED = "auth_session_opened"
    SESSION_CLOSED = "auth_session_closed"
    
    # Privilege Escalation
    PRIVILEGE_ESCALATION = "privesc_escalation"
    PRIVILEGE_DENIED = "privesc_denied"
    SUDO_UNUSUAL = "privesc_sudo_unusual"
    
    # Command Execution
    COMMAND_EXECUTED = "exec_command"
    SHELL_SPAWNED = "exec_shell"
    SCRIPT_EXECUTED = "exec_script"
    
    # File/Directory Access
    FILE_PERMISSIONS_CHANGED = "file_perms_changed"
    FILE_OWNERSHIP_CHANGED = "file_ownership_changed"
    FILE_ACCESSED = "file_accessed"
    FILE_DELETED = "file_deleted"
    
    # Network Activity
    NETWORK_CONNECTION = "net_connection"
    PORT_LISTENING = "net_listen"
    FIREWALL_RULE = "net_firewall"
    
    # Service/Package Management
    SERVICE_STARTED = "service_started"
    SERVICE_STOPPED = "service_stopped"
    PACKAGE_INSTALLED = "pkg_installed"
    PACKAGE_REMOVED = "pkg_removed"
    
    # System Events
    SYSTEM_REBOOT = "sys_reboot"
    SYSTEM_SHUTDOWN = "sys_shutdown"
    KERNEL_PANIC = "sys_kernel_panic"
    
    # Suspicious Activity
    SUSPICIOUS_COMMAND = "suspicious_command"
    ANOMALOUS_ACTIVITY = "suspicious_anomalous"
    
    # Unknown but potentially security-related
    OTHER_SECURITY = "other_security"


@dataclass
class SecurityContext:
    """Extracted security context from log entry."""
    event_type: EventType
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    username: Optional[str] = None
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
    process_name: Optional[str] = None
    command: Optional[str] = None
    result: Optional[str] = None  # success, failure
    raw_fields: Dict[str, Any] = None


class SOCLogFilter:
    """
    Production-grade SOC-approved log filtering engine.
    
    Uses whitelist-based filtering with strict noise rejection.
    Designed for high-precision security event detection.
    """
    
    # ============================================================
    # STRICT WHITELIST: Only these processes/services are trusted
    # ============================================================
    SECURITY_WHITELIST_PROCESSES = {
        # Authentication & Login
        'sshd': 'SSH daemon (login)',
        'login': 'Login process',
        'passwd': 'Password management',
        'sudo': 'Privilege escalation',
        'su': 'User switching',
        'systemd-logind': 'Session management',
        'gdm': 'GNOME Display Manager',
        'lightdm': 'Light Display Manager',
        'xdm': 'X Display Manager',
        
        # Kernel Authentication
        'kernel': 'Kernel (specific events only)',
        'systemd': 'Systemd (only specific events)',
        'systemd-journal': 'Journal daemon',
        
        # Network Services
        'ssh': 'SSH client/server',
        'iptables': 'Firewall',
        'systemd-networkd': 'Network management',
        'network': 'Network events',
        
        # Package Management
        'apt': 'APT package manager',
        'dpkg': 'DPKG package manager',
        'snap': 'Snap package manager',
        'apt-get': 'APT CLI',
        
        # File Management
        'chmod': 'Permission changes',
        'chown': 'Ownership changes',
        'chgrp': 'Group changes',
    }
    
    # ============================================================
    # HARD BLACKLIST: These should NEVER produce security events
    # Drop immediately without further analysis
    # ============================================================
    NOISE_BLACKLIST = {
        'systemd-resolved',  # DNS resolver spam
        'systemd-timesyncd',  # NTP time sync
        'ModemManager',  # Mobile network manager
        'NetworkManager',  # Network state tracking
        'dbus-daemon',  # System bus (high volume noise)
        'dbus',  # Any dbus process
        'rtkit-daemon',  # Realtime kit (audio priority)
        'pulseaudio',  # Audio daemon
        'pipewire',  # Audio daemon (newer)
        'gvfs-daemon',  # Virtual FS daemon
        'gvfsd',  # Virtual FS daemon
        'tracker',  # File indexer
        'evolution-calendar',  # Calendar service
        'evolution-data-server',  # Evolution email
        'avahi-daemon',  # mDNS/Bonjour
        'colord',  # Color management
        'accounts-daemon',  # Account manager
        'polkitd',  # Authorization daemon (noisy)
        'upstart',  # Init system
        'systemd-udevd',  # Device manager
        'udevd',  # Device manager
        'systemd-logind',  # Session manager (mostly noise)
        'kworker',  # Kernel worker thread
        'migration',  # Kernel migration
        'ksoftirqd',  # Kernel softirq
        'watchdog',  # Kernel watchdog
        'kthreadd',  # Kernel thread daemon
        'kswapd',  # Kernel swap daemon
        'kthreadd',  # Kernel thread spawner
        'in.telnetd',  # Telnet demon (legacy, unsafe)
        'ntpd',  # NTP daemon (constant updates)
        'chronyd',  # Chrony NTP daemon
        'bluetoothd',  # Bluetooth daemon
        'cupsd',  # CUPS printing daemon
        'smbd',  # Samba server (often misconfigured)
        'rsync',  # Rsync daemon (may be legitimate but noisy)
    }
    
    # ============================================================
    # AUTHENTICATION EVENT PATTERNS
    # Highest confidence = most likely real security events
    # ============================================================
    AUTH_PATTERNS = {
        # SSH Login Attempts
        'ssh_login_success': {
            'patterns': [
                r'.*sshd\[.*\]:\s+Accepted\s+(publickey|password|gssapi-with-mic)\s+for\s+(\w+)',
                r'.*sshd\[.*\]:\s+Accepted\s+.*\s+from\s+([\d.]+|[a-f0-9:]+)',
                r'.*sshd.*Accepted\s+(publickey|password)',
            ],
            'event_type': EventType.SSH_LOGIN,
            'severity': 'MEDIUM',
            'extract': {'username': 2, 'source_ip': 1}
        },
        'ssh_login_failed': {
            'patterns': [
                r'.*sshd\[.*\]:\s+Failed\s+(password|publickey)\s+for\s+(\w+)',
                r'.*sshd\[.*\]:\s+Invalid\s+user\s+(\w+)\s+from\s+([\d.]+)',
                r'.*sshd\[.*\]:\s+(Failed|Rejected)\s+.*\s+from\s+([\d.]+)',
                r'.*sshd.*authentication\s+failure.*user=(\w+)',
                r'.*sshd.*Check passed for user\s+(\w+)',
                r'.*sshd.*Did not receive.*identity',
            ],
            'event_type': EventType.SSH_FAILED,
            'severity': 'MEDIUM',
            'extract': {'username': 2, 'source_ip': 2}
        },
        
        # Sudo Execution
        'sudo_success': {
            'patterns': [
                r'.*sudo:\s+(\w+)\s+:\s+TTY=\w+\s+;.*',
                r'.*sudo\[.*\]:\s+(\w+)\s+:\s+command=(.+)',
                r'.*sudo:\s+(\w+)\s+:\s+COMMAND=(.+)',
                r'.*sudo.*USER=(\w+).*COMMAND=(.+)',
            ],
            'event_type': EventType.SUDO_EXECUTION,
            'severity': 'MEDIUM',
            'extract': {'username': 1, 'command': 2}
        },
        'sudo_failed': {
            'patterns': [
                r'.*sudo:\s+(\w+)\s+:\s+.*\s+3\s+incorrect\s+password',
                r'.*sudo.*(\w+)\s+.*not\s+in\s+sudoers',
                r'.*sudo.*authentication\s+failure',
            ],
            'event_type': EventType.SUDO_FAILED,
            'severity': 'HIGH',
            'extract': {'username': 1}
        },
        
        # Standard Login
        'login_failed': {
            'patterns': [
                r'.*login.*FAILED\s+LOGIN.*from\s+([\d.]+)',
                r'.*login.*failure.*user=(\w+)',
                r'.*login.*authentication\s+failure',
            ],
            'event_type': EventType.LOGIN_FAILURE,
            'severity': 'MEDIUM',
            'extract': {}
        },
        
        # PAM Authentication
        'pam_failed': {
            'patterns': [
                r'.*pam\[.*\]:\s+authentication\s+failure.*user=(\w+)',
                r'.*pam_unix.*authentication\s+failure',
                r'.*pam.*failed\s+password',
            ],
            'event_type': EventType.AUTHENTICATION_FAILED,
            'severity': 'MEDIUM',
            'extract': {'username': 1}
        },
        
        # Session Management
        'session_opened': {
            'patterns': [
                r'.*session.*open.*user=(\w+)',
                r'.*pam.*session\s+opened\s+for',
            ],
            'event_type': EventType.SESSION_OPENED,
            'severity': 'LOW',
            'extract': {'username': 1}
        },
    }
    
    # ============================================================
    # PRIVILEGE ESCALATION PATTERNS
    # ============================================================
    PRIVESC_PATTERNS = {
        'sudo_unusual': {
            'patterns': [
                r'.*sudo.*NOPASSWD',  # Passwordless sudo
                r'.*sudo.*-i',  # Interactive shell escalation
                r'.*sudo.*bash',  # Bash escalation
                r'.*sudo.*sh\s+',  # Shell escalation
            ],
            'event_type': EventType.PRIVILEGE_ESCALATION,
            'severity': 'HIGH',
            'extract': {}
        },
        'su_attempt': {
            'patterns': [
                r'.*\bsu\b.*failed.*password',
                r'.*\bsu\b.*authentication\s+failure',
                r'.*\bsu\b.*session\s+opened.*user=root',
            ],
            'event_type': EventType.PRIVILEGE_ESCALATION,
            'severity': 'HIGH',
            'extract': {}
        },
    }
    
    # ============================================================
    # COMMAND EXECUTION PATTERNS
    # ============================================================
    EXEC_PATTERNS = {
        'suspicious_command': {
            'patterns': [
                r'.*exec.*base64',  # Encoded command execution
                r'.*exec.*wget.*script',  # Remote script execution
                r'.*exec.*curl.*script',  # Remote script execution
                r'.*exec.*python.*-c',  # Inline Python execution
                r'.*exec.*perl.*-e',  # Inline Perl execution
                r'.*shell.*nc\s+',  # Netcat shell
                r'.*shell.*bash.*i',  # Interactive bash
                r'.*shell.*sh\s+',  # Shell spawn
            ],
            'event_type': EventType.SUSPICIOUS_COMMAND,
            'severity': 'HIGH',
            'extract': {}
        },
    }
    
    # ============================================================
    # FILE SYSTEM PATTERNS
    # ============================================================
    FILE_PATTERNS = {
        'chmod_sensitive': {
            'patterns': [
                r'.*chmod.*777',  # World-writable
                r'.*chmod.*755.*/(bin|sbin|etc)',  # Sensitive dirs
                r'.*chown.*root.*/(home)',  # Home ownership change
            ],
            'event_type': EventType.FILE_PERMISSIONS_CHANGED,
            'severity': 'HIGH',
            'extract': {}
        },
    }
    
    # ============================================================
    # PACKAGE MANAGEMENT PATTERNS
    # ============================================================
    PKG_PATTERNS = {
        'package_installed': {
            'patterns': [
                r'.*apt.*installed.*',
                r'.*dpkg.*new\s+package',
                r'.*apt.*configure',
            ],
            'event_type': EventType.PACKAGE_INSTALLED,
            'severity': 'MEDIUM',
            'extract': {}
        },
        'package_removed': {
            'patterns': [
                r'.*apt.*removed',
                r'.*dpkg.*purge',
            ],
            'event_type': EventType.PACKAGE_REMOVED,
            'severity': 'LOW',
            'extract': {}
        },
    }
    
    def __init__(self, verbosity: int = 0):
        """
        Initialize SOC filter.
        
        Args:
            verbosity: Debug verbosity level (0=silent, 1=warnings, 2=debug)
        """
        self.verbosity = verbosity
        self.stats = {
            'total_logs': 0,
            'kept_logs': 0,
            'filtered_noise': 0,
            'events_by_type': {},
        }
    
    def is_noise(self, log_entry: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """
        Check if log is definitively noise (hard blacklist).
        
        Args:
            log_entry: Log entry dict
            
        Returns:
            (is_noise: bool, reason: str)
        """
        message = (log_entry.get('message') or '').lower()
        process = (log_entry.get('process_name') or '').lower()
        
        # Check against hard blacklist
        for noise_process in self.NOISE_BLACKLIST:
            if noise_process.lower() in message or noise_process.lower() in process:
                return True, f"Blacklist match: {noise_process}"
        
        # Check for kernel worker threads and other kernel noise
        kernel_noise = [
            'kworker', 'migration', 'ksoftirqd', 'kswapd', 'kthreadd',
            'kdevtmpfs', 'kauditd', 'kvm-irqfd', 'watchdog'
        ]
        for kn in kernel_noise:
            if kn in message or kn in process:
                return True, f"Kernel noise: {kn}"
        
        return False, None
    
    def extract_fields(self, log_entry: Dict[str, Any]) -> SecurityContext:
        """
        Extract structured security fields from a log entry.
        
        Args:
            log_entry: Raw log entry
            
        Returns:
            SecurityContext with extracted fields
        """
        message = (log_entry.get('message') or '')
        hostname = (log_entry.get('hostname') or log_entry.get('device_id') or 'unknown')
        
        # Try to extract IP address
        ip_pattern = r'from\s+([\d.]+|[a-f0-9:]+)'
        ip_match = re.search(ip_pattern, message, re.IGNORECASE)
        source_ip = ip_match.group(1) if ip_match else None
        
        # Try to extract username
        user_pattern = r'(?:user|for)\s+(\w+)'
        user_match = re.search(user_pattern, message, re.IGNORECASE)
        username = user_match.group(1) if user_match else None
        
        # Try to extract command
        cmd_pattern = r'(?:command|cmd)=([^\s]+)'
        cmd_match = re.search(cmd_pattern, message, re.IGNORECASE)
        command = cmd_match.group(1) if cmd_match else None
        
        # Determine result (success/failure)
        result = None
        if re.search(r'(?:failed|failure|denied|invalid|failure)', message, re.IGNORECASE):
            result = 'failure'
        elif re.search(r'(?:accepted|success|successful|allowed)', message, re.IGNORECASE):
            result = 'success'
        
        return SecurityContext(
            event_type = EventType.OTHER_SECURITY,
            severity = 'MEDIUM',
            username = username,
            source_ip = source_ip,
            hostname = hostname,
            process_name = log_entry.get('process_name'),
            command = command,
            result = result,
            raw_fields = {'message': message}
        )
    
    def _match_patterns(self, message: str, patterns_dict: Dict) -> Optional[Tuple[str, Dict]]:
        """
        Try to match message against pattern dictionary.
        
        Returns:
            (event_name, metadata) or None
        """
        for event_name, event_config in patterns_dict.items():
            for pattern in event_config['patterns']:
                match = re.search(pattern, message, re.IGNORECASE)
                if match:
                    return event_name, event_config, match
        return None, None, None
    
    def classify_event(self, log_entry: Dict[str, Any]) -> Optional[SecurityContext]:
        """
        Classify a log entry into a security event type.
        
        Returns SecurityContext if event is security-relevant, None otherwise.
        """
        message = (log_entry.get('message') or '')
        
        # Try all pattern categories in order of priority
        # Higher priority = more likely to be real security events
        
        patterns_to_try = [
            ('AUTH', self.AUTH_PATTERNS),
            ('PRIVESC', self.PRIVESC_PATTERNS),
            ('EXEC', self.EXEC_PATTERNS),
            ('FILE', self.FILE_PATTERNS),
            ('PKG', self.PKG_PATTERNS),
        ]
        
        for category, patterns_dict in patterns_to_try:
            event_name, event_config, match = self._match_patterns(message, patterns_dict)
            if event_name:
                context = self.extract_fields(log_entry)
                context.event_type = event_config['event_type']
                context.severity = event_config['severity']
                
                # Extract captured groups
                if event_config.get('extract'):
                    for field_name, group_num in event_config['extract'].items():
                        if group_num <= len(match.groups()):
                            setattr(context, field_name, match.group(group_num))
                
                return context
        
        return None
    
    def detect_high_risk_command(self, log_entry: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """
        Detect high-risk terminal commands from bash history or command logs.
        
        Returns:
            (severity, reason) or None
        """
        message = (log_entry.get('message') or '').lower()
        command = (log_entry.get('command') or '').lower()
        source = (log_entry.get('source') or '').lower()
        
        # Only analyze terminal commands
        if source != 'bash_history' and 'command:' not in message:
            return None
        
        # Extract the actual command
        cmd_text = command if command else message.replace('command: ', '').strip()
        
        # CRITICAL: Network reconnaissance and attacks
        critical_indicators = [
            r'\bnmap\b',          # Nmap port scanning
            r'\bnetcat\b|\bnc\b', # Netcat reverse shells
            r'\bmetasploit\b',    # Metasploit framework
            r'\bmeterpreter\b',   # Meterpreter shells
            r'dd\s+if=.*dev',     # Direct device reading (disk dumps)
            r'/dev/zero.*sda',    # Disk wiping
            r'cat\s+/etc/(shadow|passwd)', # Reading sensitive files
        ]
        
        for pattern in critical_indicators:
            if re.search(pattern, cmd_text, re.IGNORECASE):
                return 'CRITICAL', f"HIGH-RISK COMMAND DETECTED: {pattern}"
        
        # HIGH: Privilege escalation and system manipulation
        high_indicators = [
            (r'\bsudo\b.*(?:chmod|chown|mv|cp)\s+/etc', 'Sudo system file manipulation'),
            (r'\bsu\s+(?:root|-)', 'Privilege escalation via su'),
            (r'chmod\s+777', 'World-writable permissions set'),
            (r'\bwget\s+.*\.(?:sh|ps1|exe)', 'Downloading suspicious scripts'),
            (r'\bcurl\s+.*\|.*bash', 'Pipe curl output to bash (RCE pattern)'),
            (r'iptables.*DROP.*all', 'Firewall rule manipulation'),
            (r'\bhistory\s*\-c\b', 'Clearing bash history'),
            (r'rm\s+.*\.bash_history', 'Deleting bash history'),
        ]
        
        for pattern, reason in high_indicators:
            if re.search(pattern, cmd_text, re.IGNORECASE):
                return 'HIGH', reason
        
        # MEDIUM: Suspicious patterns
        medium_indicators = [
            (r'\bscan\b', 'Network scanning keywords'),
            (r'\bexploit\b', 'Exploit framework keywords'),
            (r'\bpayload\b', 'Payload delivery keywords'),
            (r'eval\s*\(', 'Dynamic code evaluation'),
            (r'\b(python|perl|ruby)\s+-.*-e\b', 'Inline script execution'),
        ]
        
        for pattern, reason in medium_indicators:
            if re.search(pattern, cmd_text, re.IGNORECASE):
                return 'MEDIUM', reason
        
        return None
    
    def is_security_relevant(self, log_entry: Dict[str, Any]) -> Tuple[bool, Optional[SecurityContext], str]:
        """
        Determine if a log entry is security-relevant using strict whitelist logic.
        
        DEFAULT = DROP (reject unless explicitly approved)
        
        Args:
            log_entry: Raw log entry with 'message' key
            
        Returns:
            (is_relevant: bool, context: SecurityContext, reason: str)
        """
        self.stats['total_logs'] += 1
        
        message = (log_entry.get('message') or '').lower()
        process = (log_entry.get('process_name') or '').lower()
        logfile = (log_entry.get('logfile') or '').lower()
        log_type = (log_entry.get('log_type') or '').lower()
        
        # ===== STEP 1: HARD REJECT - Known noise =====
        is_noise, noise_reason = self.is_noise(log_entry)
        if is_noise:
            self.stats['filtered_noise'] += 1
            if self.verbosity >= 2:
                print(f"[NOISE] {noise_reason}: {message[:80]}")
            return False, None, f"Blacklist: {noise_reason}"
        
        # ===== STEP 2: TRY TO CLASSIFY AS SECURITY EVENT =====
        context = self.classify_event(log_entry)
        
        # ===== STEP 2B: CHECK FOR HIGH-RISK TERMINAL COMMANDS =====
        risk_result = self.detect_high_risk_command(log_entry)
        if risk_result:
            risk_severity, risk_reason = risk_result
            # Terminal command with high-risk indicators
            context = self.extract_fields(log_entry)
            context.event_type = EventType.SUSPICIOUS_COMMAND
            context.severity = risk_severity
            context.command = log_entry.get('command') or log_entry.get('message', '').replace('command: ', '').strip()
            self.stats['kept_logs'] += 1
            event_name = f"terminal_command_{risk_severity}"
            self.stats['events_by_type'][event_name] = self.stats['events_by_type'].get(event_name, 0) + 1
            
            if self.verbosity >= 1:
                print(f"[ALERT] {event_name.replace('_', ' ').upper()}: {risk_reason}")
                print(f"        Command: {context.command}")
            
            return True, context, f"High-risk command: {risk_reason}"
        
        if context and context.event_type != EventType.OTHER_SECURITY:
            self.stats['kept_logs'] += 1
            event_name = context.event_type.value
            self.stats['events_by_type'][event_name] = self.stats['events_by_type'].get(event_name, 0) + 1
            
            if self.verbosity >= 2:
                print(f"[SECURITY] {context.event_type.value} ({context.severity})")
            
            return True, context, f"Classified as {context.event_type.value}"
        
        # ===== STEP 3: SOURCE FILE WHITELIST =====
        # Accept if from known security log files (even without pattern match)
        security_files = ['auth', 'audit', 'security', 'sudo', 'syslog']
        for sec_file in security_files:
            if sec_file in logfile or sec_file in log_type:
                # Further filtering: still reject if contains noise keywords
                noise_words = ['heartbeat', 'keepalive', 'health', 'probe', 'debug', 'trace']
                if not any(noise in message for noise in noise_words):
                    context = self.extract_fields(log_entry)
                    context.event_type = EventType.OTHER_SECURITY
                    self.stats['kept_logs'] += 1
                    self.stats['events_by_type']['from_security_file'] = self.stats['events_by_type'].get('from_security_file', 0) + 1
                    return True, context, f"From security file: {logfile or log_type}"
        
        # ===== STEP 4: DEFAULT DROP =====
        if self.verbosity >= 3:
            print(f"[DROP] No security match: {message[:80]}")
        
        self.stats['filtered_noise'] += 1
        return False, None, "Does not match security patterns (default DROP)"
    
    def filter_logs(self, logs: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[SecurityContext]]:
        """
        Filter a batch of logs, returning only security-relevant entries.
        
        Args:
            logs: List of raw log entries
            
        Returns:
            (filtered_logs, contexts)
        """
        filtered = []
        contexts = []
        
        for log_entry in logs:
            is_relevant, context, reason = self.is_security_relevant(log_entry)
            
            if is_relevant:
                filtered.append(log_entry)
                if context:
                    contexts.append(context)
        
        return filtered, contexts
    
    def get_stats(self) -> Dict[str, Any]:
        """Get filtering statistics."""
        total = self.stats['total_logs']
        kept = self.stats['kept_logs']
        ratio = (kept / total * 100) if total > 0 else 0
        
        return {
            'total_logs_processed': total,
            'security_events_kept': kept,
            'noise_filtered': self.stats['filtered_noise'],
            'keep_ratio_percent': round(ratio, 2),
            'events_by_type': self.stats['events_by_type']
        }
    
    def print_stats(self):
        """Pretty-print filtering statistics."""
        stats = self.get_stats()
        print("\n" + "="*60)
        print("SOC LOG FILTERING STATISTICS")
        print("="*60)
        print(f"Total logs processed:  {stats['total_logs_processed']}")
        print(f"Security events kept:  {stats['security_events_kept']}")
        print(f"Noise filtered:        {stats['noise_filtered']}")
        print(f"Keep ratio:            {stats['keep_ratio_percent']}%")
        print("\nEvents by type:")
        for event_type, count in sorted(stats['events_by_type'].items(), key=lambda x: x[1], reverse=True):
            print(f"  {event_type:40s}: {count:4d}")
        print("="*60 + "\n")


# ============================================================
# ATTACK DETECTION PATTERNS
# ============================================================

def detect_brute_force_attack(logs: List[Dict[str, Any]], threshold: int = 5) -> List[Dict[str, Any]]:
    """
    Detect SSH brute force attacks using failed login count.
    
    Args:
        logs: List of SecurityContext logs
        threshold: Failed attempts before flagging
        
    Returns:
        List of detected attack entries
    """
    failed_by_ip = {}
    attacks = []
    
    for log in logs:
        if 'ssh_failed' in str(log.get('event_type', '')):
            source_ip = log.get('source_ip', 'unknown')
            failed_by_ip[source_ip] = failed_by_ip.get(source_ip, 0) + 1
            
            if failed_by_ip[source_ip] >= threshold:
                attacks.append({
                    'attack_type': 'SSH_BRUTE_FORCE',
                    'severity': 'HIGH',
                    'source_ip': source_ip,
                    'failed_attempts': failed_by_ip[source_ip],
                    'warning': f'Possible SSH brute force from {source_ip}'
                })
    
    return attacks


def detect_privilege_escalation_chain(logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect privilege escalation attack chains.
    
    Looking for patterns like:
    1. Initial access (failed login)
    2. Successful compromise (successful login)
    3. Privilege escalation (sudo/su usage)
    """
    attacks = []
    user_timelines = {}
    
    for log in logs:
        event_type = str(log.get('event_type', ''))
        username = log.get('username', 'unknown')
        timestamp = log.get('timestamp', '')
        
        if username not in user_timelines:
            user_timelines[username] = []
        
        user_timelines[username].append({
            'event': event_type,
            'timestamp': timestamp,
            'source_ip': log.get('source_ip')
        })
    
    # Detect chains: failed → success → privesc
    for user, events in user_timelines.items():
        if len(events) >= 3:
            # Look for failure followed by success followed by privesc
            for i in range(len(events) - 2):
                if ('failed' in events[i]['event'] and 
                    'success' in events[i+1]['event'] and 
                    'privesc' in events[i+2]['event']):
                    attacks.append({
                        'attack_type': 'PRIVILEGE_ESCALATION_CHAIN',
                        'severity': 'CRITICAL',
                        'username': user,
                        'source_ip': events[i]['source_ip'],
                        'warning': f'Privilege escalation chain detected for user {user}'
                    })
    
    return attacks
