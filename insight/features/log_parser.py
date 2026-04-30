"""
Real-time Log Parser

Converts raw incoming logs to feature vectors for ML inference.
Detects security-relevant patterns and extracts behavioral signals.
"""

import re
import binascii
from datetime import datetime
from typing import Dict, Any


class LogParser:
    """Parse raw logs into feature vectors for ML pipeline."""
    
    def __init__(self):
        """Initialize the log parser with security-focused terminal patterns."""
        self.patterns = {
            'failed_login': r'(failed password|invalid credential|authentication failed|login failed)',
            'successful_login': r'(accepted password|authentication accepted|login successful)',
            'nmap': r'(nmap|syn scan|port scan|host scan)',
            'usb_activity': r'(usb|storage device|removable media|external drive)',
            'file_access': r'(access file|open file|read file|write file|delete file)',
            'network_activity': r'(connection|tcp|udp|port|socket)',
            'system_error': r'(error|failed|crash|failure|exception)',
            
            # Privilege Escalation & Sudo Abuse
            'privilege_escalation': r'(sudo\s+.*|su\s+-|pkexec|visudo|chmod\s+4755|chmod\s+u\+s)',
            
            # Suspicious CLI Tools & Networking
            'suspicious_command': r'(wget|curl|nc|netcat|socat|ncat|tshark|tcpdump|scapy)',
            
            # Remote Shells & Reverse Shell Patterns
            'reverse_shell': r'(/bin/(ba)?sh|/bin/sh|python.*-c.*import socket|bash\s+-i\s+>&\s+/dev/tcp/|nc\s+-e\s+/bin/sh)',
            
            # Data Exfiltration & Manipulation
            'data_transfer': r'(scp|rsync|ftp|tftp|sftp|curl\s+-T|wget\s+--post-file)',
            'suspicious_archiving': r'(tar\s+-czf|zip\s+-r|gpg\s+-c|base64\s+-w0)',
            
            # Obfuscation & Defense Evasion
            'defense_evasion': r'(rm\s+.*history|unset\s+HISTFILE|export\s+HISTFILESIZE=0|killall\s+syslogd|chattr\s+\+i)',
            'obfuscation': r'(\\x[0-9a-fA-F]{2}|\$\{[a-zA-Z_]\d?\}|printf\s+.*\\x|echo\s+.*base64\s+-d)',
            
            # Malicious Persistence
            'persistence': r'(crontab\s+-e|systemctl\s+enable|echo\s+.*>>\s+.*\.bashrc|/etc/init\.d/|/etc/systemd/system/)',
        }

    def decode_auditd_hex(self, message: str) -> str:
        """
        Detects hex-encoded 'cmd=' values in auditd logs and decodes them.
        Example: cmd=6e6d6170202d56 -> cmd=nmap -V
        """
        def replace_hex(match):
            hex_val = match.group(1)
            try:
                # Only decode if it looks like a long hex string (common for commands)
                if len(hex_val) > 4 and all(c in '0123456789abcdefABCDEF' for c in hex_val):
                    return f"cmd=\"{binascii.unhexlify(hex_val).decode('utf-8', errors='ignore')}\""
            except Exception:
                pass
            return match.group(0)

        # Handle both cmd=HEX and cmd="HEX"
        decoded = re.sub(r'cmd=([0-9a-fA-F]+)', replace_hex, message)
        decoded = re.sub(r'cmd="([0-9a-fA-F]+)"', replace_hex, decoded)
        return decoded
    
    def parse_log(self, log: Dict[str, Any]) -> Dict[str, float]:
        """
        Parse a raw log into feature vector with enhanced terminal code logic.
        
        Args:
            log: Raw log dict
            
        Returns:
            Enhanced feature vector
        """
        features = {
            'failed_login': 0.0,
            'successful_login': 0.0,
            'is_nmap': 0.0,
            'usb_activity': 0.0,
            'privilege_escalation': 0.0,
            'file_access': 0.0,
            'network_activity': 0.0,
            'error_flag': 0.0,
            'suspicious_command': 0.0,
            'data_transfer': 0.0,
            'reverse_shell': 0.0,
            'suspicious_archiving': 0.0,
            'defense_evasion': 0.0,
            'obfuscation': 0.0,
            'persistence': 0.0,
            'after_hours': 0.0,
            'hour_of_day': 0.0,
            'severity_multiplier': 1.0,
        }
        
        try:
            message = log.get('message', '').lower()
            timestamp_str = log.get('timestamp', '')
            
            # Pattern matching for security events
            for feature_name, pattern in self.patterns.items():
                if re.search(pattern, message):
                    features[feature_name] = 1.0
            
            # Special logic for sudo bash scripts
            if 'sudo' in message and any(sh in message for sh in ['bash', 'sh', './', '.sh']):
                features['privilege_escalation'] = 1.0
                features['severity_multiplier'] = max(features['severity_multiplier'], 1.4)
            
            # Time-based features
            hour = self._extract_hour(timestamp_str)
            features['hour_of_day'] = float(hour)
            
            # After-hours flag (outside 8 AM - 6 PM)
            if hour < 8 or hour > 18:
                features['after_hours'] = 1.0
            
            # Severity based on critical threat patterns
            critical_threats = [
                'reverse_shell', 'obfuscation', 'defense_evasion', 'persistence'
            ]
            for threat in critical_threats:
                if features.get(threat, 0.0) == 1.0:
                    features['severity_multiplier'] = max(features['severity_multiplier'], 2.0)
            
            # Multi-event elevation
            suspicious_keys = [k for k, v in features.items() if v == 1.0 and k not in ['hour_of_day', 'severity_multiplier']]
            if len(suspicious_keys) > 2:
                features['severity_multiplier'] *= 1.5
            
        except Exception as e:
            print(f"Warning: Error parsing log: {str(e)}")
        
        return features
    
    def _extract_hour(self, timestamp_str: str) -> int:
        """
        Extract hour of day from timestamp string.
        
        Args:
            timestamp_str: ISO format timestamp or similar
            
        Returns:
            Hour (0-23), defaults to current hour if parse fails
        """
        try:
            # Try ISO format
            if 'T' in timestamp_str:
                dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            else:
                # Try common formats
                for fmt in ['%Y-%m-%d %H:%M:%S', '%d/%m/%Y %H:%M:%S', '%Y-%m-%d']:
                    try:
                        dt = datetime.strptime(timestamp_str, fmt)
                        break
                    except:
                        continue
                else:
                    # Fallback to current hour
                    return datetime.now().hour
            
            return dt.hour
        except:
            return datetime.now().hour
    
    def parse_batch(self, logs: list[Dict[str, Any]]) -> list[Dict[str, float]]:
        """
        Parse multiple logs efficiently.
        
        Args:
            logs: List of raw log dicts
            
        Returns:
            List of feature vectors
        """
        return [self.parse_log(log) for log in logs]
