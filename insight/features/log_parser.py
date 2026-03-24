"""
Real-time Log Parser

Converts raw incoming logs to feature vectors for ML inference.
Detects security-relevant patterns and extracts behavioral signals.
"""

import re
from datetime import datetime
from typing import Dict, Any


class LogParser:
    """Parse raw logs into feature vectors for ML pipeline."""
    
    def __init__(self):
        """Initialize the log parser."""
        self.patterns = {
            'failed_login': r'(failed password|invalid credential|authentication failed|login failed)',
            'successful_login': r'(accepted password|authentication accepted|login successful)',
            'nmap': r'(nmap|syn scan|port scan|host scan)',
            'usb_activity': r'(usb|storage device|removable media|external drive)',
            'privilege_escalation': r'(sudo|privilege escalation|access denied to|sudo:|permission denied)',
            'file_access': r'(access file|open file|read file|write file|delete file)',
            'network_activity': r'(connection|tcp|udp|port|socket)',
            'system_error': r'(error|failed|crash|failure|exception)',
            'suspicious_command': r'(wget|curl|nc|netcat|bash|python|perl|ruby)',
            'data_transfer': r'(download|upload|ftp|scp|rsync|copy|backup)',
        }
    
    def parse_log(self, log: Dict[str, Any]) -> Dict[str, float]:
        """
        Parse a raw log into feature vector.
        
        Args:
            log: Raw log dict with keys like timestamp, device_id, message, etc.
            
        Returns:
            Feature vector as dict with feature names and values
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
            'after_hours': 0.0,
            'hour_of_day': 0.0,
            'severity_multiplier': 0.0,
        }
        
        try:
            message = log.get('message', '').lower()
            timestamp_str = log.get('timestamp', '')
            
            # Pattern matching for security events
            for feature_name, pattern in self.patterns.items():
                if re.search(pattern, message):
                    features[feature_name] = 1.0
            
            # Time-based features
            hour = self._extract_hour(timestamp_str)
            features['hour_of_day'] = float(hour)
            
            # After-hours flag (outside 8 AM - 6 PM)
            if hour < 8 or hour > 18:
                features['after_hours'] = 1.0
            
            # Severity based on message keywords
            severity_keywords = [
                'critical', 'alert', 'emergency', 'attack',
                'intrusion', 'malware', 'breach', 'unauthorized'
            ]
            for keyword in severity_keywords:
                if keyword in message:
                    features['severity_multiplier'] = 1.0
                    break
            
            # Multi-event elevation (multiple suspicious events in one log)
            suspicious_count = sum([
                features['failed_login'],
                features['is_nmap'],
                features['usb_activity'],
                features['privilege_escalation'],
                features['suspicious_command'],
                features['data_transfer'],
            ])
            if suspicious_count > 1:
                features['severity_multiplier'] = 1.5
            
        except Exception as e:
            # Log parsing errors shouldn't crash the pipeline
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
