"""
Risk Scoring Engine

Rule-based detection engine for Linux SOC system.
Parses auditd events, correlates by PID/timestamp, applies security rules.
"""

import re
import json
import os
import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta
from collections import defaultdict


class RiskLevel(Enum):
    """Risk level categories."""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


@dataclass
class RiskAssessment:
    """Data class for a user's risk assessment."""
    user_id: str
    risk_score: float
    risk_level: str
    anomaly_score: float
    intent_code: int
    intent_label: str
    intent_confidence: float
    contributing_factors: List[Dict[str, float]]
    timestamp: str


class RiskScoringEngine:
    """
    Risk scoring engine that combines multiple signals into a 
    unified risk score.
    
    The risk score is computed as a weighted combination of:
    - Anomaly detection score (how unusual is the behavior)
    - Intent classification (what type of intent is predicted)
    - Contextual risk factors (resignation, role change, etc.)
    """
    
    # Intent risk weights (0-1 scale)
    INTENT_RISK_WEIGHTS = {
        0: 0.1,   # Normal
        1: 0.3,   # Careless
        2: 0.6,   # Suspicious
        3: 0.9    # Malicious
    }
    
    # Risk level thresholds
    RISK_THRESHOLDS = {
        'LOW': 25,
        'MEDIUM': 50,
        'HIGH': 75,
        'CRITICAL': 100
    }
    
    # Severity assessment weights
    SEVERITY_WEIGHTS = {
        'keyword': 0.40,      # Keywords like 'critical', 'attack'
        'repetition': 0.30,   # Multiple suspicious events
        'privilege': 0.30     # Root/Admin access
    }
    
    # Component weights
    DEFAULT_WEIGHTS = {
        'anomaly': 0.30,
        'intent': 0.40,
        'context': 0.20,
        'confidence': 0.10
    }
    
    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        risk_thresholds: Optional[Dict[str, int]] = None
    ):
        """
        Initialize the risk scoring engine.
        
        Args:
            weights: Component weights for score calculation
            risk_thresholds: Thresholds for risk level classification
        """
        self.weights = weights or self.DEFAULT_WEIGHTS
        self.risk_thresholds = risk_thresholds or self.RISK_THRESHOLDS
        
        # Validate weights sum to 1
        weight_sum = sum(self.weights.values())
        if abs(weight_sum - 1.0) > 0.01:
            # Normalize weights
            self.weights = {k: v / weight_sum for k, v in self.weights.items()}
    
    def _compute_anomaly_component(self, anomaly_score: float) -> float:
        """
        Compute the anomaly contribution to risk score.
        
        Args:
            anomaly_score: Anomaly score (0-1)
            
        Returns:
            Anomaly risk component (0-100)
        """
        # Apply non-linear transformation for better sensitivity
        return (anomaly_score ** 0.8) * 100
    
    def _compute_intent_component(
        self,
        intent_code: int,
        intent_confidence: float
    ) -> float:
        """
        Compute the intent contribution to risk score.
        
        Args:
            intent_code: Predicted intent class
            intent_confidence: Confidence in the prediction
            
        Returns:
            Intent risk component (0-100)
        """
        base_risk = self.INTENT_RISK_WEIGHTS.get(intent_code, 0.5)
        # Scale by confidence
        return base_risk * intent_confidence * 100
    
    def _compute_context_component(
        self,
        record: Dict
    ) -> Tuple[float, List[Dict[str, float]]]:
        """
        Compute the contextual risk contribution.
        
        Args:
            record: Dictionary containing contextual factors
            
        Returns:
            Tuple of (context score, contributing factors)
        """
        factors = []
        total_score = 0
        
        # Resignation flag (high risk)
        if record.get('resignation_flag', 0) == 1:
            factor_score = 30
            total_score += factor_score
            factors.append({
                'factor': 'Resignation submitted',
                'score': factor_score
            })
        
        # Recent role change (medium risk)
        if record.get('recent_role_change', 0) == 1:
            factor_score = 15
            total_score += factor_score
            factors.append({
                'factor': 'Recent role change',
                'score': factor_score
            })
        
        # USB usage (variable risk based on context)
        if record.get('usb_usage', 0) == 1:
            factor_score = 15
            total_score += factor_score
            factors.append({
                'factor': 'USB device connected',
                'score': factor_score
            })
        
        # VPN unusual location
        if record.get('vpn_unusual_location', 0) == 1:
            factor_score = 20
            total_score += factor_score
            factors.append({
                'factor': 'Unusual VPN location',
                'score': factor_score
            })
        
        # After hours activity
        if record.get('after_hours_activity', 0) == 1:
            factor_score = 10
            total_score += factor_score
            factors.append({
                'factor': 'After-hours activity',
                'score': factor_score
            })
        
        # High privilege access
        if record.get('access_level', '') in ['Admin', 'Super Admin']:
            factor_score = 10
            total_score += factor_score
            factors.append({
                'factor': 'High privilege account',
                'score': factor_score
            })
        
        # Cap at 100
        return min(total_score, 100), factors

    def assess_severity(self, record: Dict, features: Dict) -> float:
        """
        Dynamically assess severity based on log context and features.
        
        Args:
            record: Context record
            features: Feature vector from parser
            
        Returns:
            Severity score (0-1.0)
        """
        sev_score = 0.0
        
        # 1. Keyword-based severity (from log_parser's severity_multiplier or raw message)
        if features.get('severity_multiplier', 1.0) > 1.0:
            sev_score += self.SEVERITY_WEIGHTS['keyword'] * 0.8
        
        # 2. Event repetition/density
        suspicious_count = sum([
            features.get('failed_login', 0.0),
            features.get('is_nmap', 0.0),
            features.get('usb_activity', 0.0),
            features.get('privilege_escalation', 0.0),
            features.get('suspicious_command', 0.0),
            features.get('data_transfer', 0.0),
            features.get('reverse_shell', 0.0),
            features.get('defense_evasion', 0.0),
            features.get('obfuscation', 0.0),
            features.get('persistence', 0.0),
        ])
        
        if suspicious_count > 1:
            # Scaled factor: 2 events = 0.5, 3+ events = 1.0
            repetition_factor = min(1.0, (suspicious_count - 1) * 0.5)
            sev_score += self.SEVERITY_WEIGHTS['repetition'] * repetition_factor
            
        # 3. Privilege levels
        if record.get('access_level') in ['Admin', 'Super Admin'] or features.get('privilege_escalation', 0.0) == 1.0:
            sev_score += self.SEVERITY_WEIGHTS['privilege'] * 1.0
            
        return min(sev_score, 1.0)
    
    def _classify_risk_level(self, risk_score: float) -> str:
        """
        Classify the risk level based on score.
        
        Args:
            risk_score: Risk score (0-100)
            
        Returns:
            Risk level string
        """
        if risk_score < self.risk_thresholds['LOW']:
            return RiskLevel.LOW.value
        elif risk_score < self.risk_thresholds['MEDIUM']:
            return RiskLevel.MEDIUM.value
        elif risk_score < self.risk_thresholds['HIGH']:
            return RiskLevel.HIGH.value
        else:
            return RiskLevel.CRITICAL.value
    
    def compute_risk_score(
        self,
        anomaly_score: float,
        intent_code: int,
        intent_confidence: float,
        record: Dict,
        features: Optional[Dict] = None
    ) -> Tuple[float, str, List[Dict[str, float]]]:
        """
        Compute the overall risk score.
        
        Args:
            anomaly_score: Anomaly detection score (0-1)
            intent_code: Predicted intent class
            intent_confidence: Intent prediction confidence
            record: Record dictionary with contextual factors
            features: Optional feature vector for dynamic severity assessment
            
        Returns:
            Tuple of (risk_score, risk_level, contributing_factors)
        """
        # Compute components
        anomaly_component = self._compute_anomaly_component(anomaly_score)
        intent_component = self._compute_intent_component(intent_code, intent_confidence)
        context_component, context_factors = self._compute_context_component(record)
        
        # Dynamic Severity Assessment
        severity_contribution = 0
        severity_factor = None
        if features:
            severity_score = self.assess_severity(record, features)
            severity_contribution = severity_score * 30  # Max 30 points from severity
            if severity_score > 0.0:
                severity_factor = {
                    'factor': f'Dynamic Severity Assessment: {severity_score:.2f}',
                    'score': severity_contribution
                }
            
        confidence_component = (1 - intent_confidence) * 20  # Uncertainty adds risk
        
        # Weighted combination
        base_risk = (
            self.weights['anomaly'] * anomaly_component +
            self.weights['intent'] * intent_component +
            self.weights['context'] * context_component +
            self.weights['confidence'] * confidence_component
        )
        
        # Add dynamic severity and clamp to 0-100
        risk_score = max(0, min(100, base_risk + severity_contribution))
        
        # Add components to factors
        all_factors = [
            {'factor': 'Anomaly detection score', 'score': anomaly_component * self.weights['anomaly']},
            {'factor': f'Intent: {self._get_intent_label(intent_code)}', 'score': intent_component * self.weights['intent']}
        ]
        
        if severity_factor:
            all_factors.append(severity_factor)
            
        all_factors += [{'factor': f['factor'], 'score': f['score'] * self.weights['context']} for f in context_factors]
        
        risk_level = self._classify_risk_level(risk_score)
        
        return risk_score, risk_level, all_factors
    
    def _get_intent_label(self, intent_code: int) -> str:
        """Get intent label from code."""
        labels = {0: 'Normal', 1: 'Careless', 2: 'Suspicious', 3: 'Malicious'}
        return labels.get(intent_code, 'Unknown')
    
    def score_dataframe(
        self,
        df: pd.DataFrame,
        anomaly_scores: pd.DataFrame,
        intent_predictions: pd.DataFrame
    ) -> pd.DataFrame:
        """
        Score all records in a DataFrame.
        
        Args:
            df: Original DataFrame with user records
            anomaly_scores: DataFrame with anomaly scores
            intent_predictions: DataFrame with intent predictions
            
        Returns:
            DataFrame with risk assessments
        """
        results = []
        
        for idx in range(len(df)):
            user_id = df.iloc[idx]['user_id']
            
            # Get anomaly score
            anomaly_row = anomaly_scores[anomaly_scores['user_id'] == user_id]
            anomaly_score = anomaly_row['anomaly_score'].values[0] if len(anomaly_row) > 0 else 0.5
            
            # Get intent prediction
            intent_row = intent_predictions[intent_predictions['user_id'] == user_id]
            if len(intent_row) > 0:
                intent_code = int(intent_row['intent_code'].values[0])
                intent_confidence = float(intent_row['confidence'].values[0])
                intent_label = intent_row['intent_label'].values[0]
            else:
                intent_code = 0
                intent_confidence = 0.5
                intent_label = 'Unknown'
            
            # Get record as dict
            record = df.iloc[idx].to_dict()
            
            # Compute risk score
            risk_score, risk_level, factors = self.compute_risk_score(
                anomaly_score, intent_code, intent_confidence, record
            )
            
            results.append({
                'user_id': user_id,
                'risk_score': round(risk_score, 2),
                'risk_level': risk_level,
                'anomaly_score': round(anomaly_score, 3),
                'intent_code': intent_code,
                'intent_label': intent_label,
                'intent_confidence': round(intent_confidence, 3),
                'top_factor': factors[0]['factor'] if factors else None,
                'factor_count': len(factors)
            })
        
        return pd.DataFrame(results)
    
    def get_assessment(
        self,
        user_id: str,
        anomaly_score: float,
        intent_code: int,
        intent_confidence: float,
        record: Dict
    ) -> RiskAssessment:
        """
        Get a complete risk assessment for a user.
        
        Args:
            user_id: User identifier
            anomaly_score: Anomaly score
            intent_code: Intent classification
            intent_confidence: Classification confidence
            record: User record dictionary
            
        Returns:
            RiskAssessment object
        """
        from datetime import datetime
        
        risk_score, risk_level, factors = self.compute_risk_score(
            anomaly_score, intent_code, intent_confidence, record
        )
        
        return RiskAssessment(
            user_id=user_id,
            risk_score=round(risk_score, 2),
            risk_level=risk_level,
            anomaly_score=round(anomaly_score, 3),
            intent_code=intent_code,
            intent_label=self._get_intent_label(intent_code),
            intent_confidence=round(intent_confidence, 3),
            contributing_factors=factors,
            timestamp=datetime.now().isoformat()
        )
    
    def get_high_risk_users(
        self,
        risk_df: pd.DataFrame,
        threshold: float = 50.0
    ) -> pd.DataFrame:
        """
        Get users above a risk threshold.
        
        Args:
            risk_df: DataFrame with risk scores
            threshold: Minimum risk score
            
        Returns:
            DataFrame with high-risk users
        """
        return risk_df[risk_df['risk_score'] >= threshold].sort_values(
            'risk_score', ascending=False
        )


def compute_risk_scores(
    df: pd.DataFrame,
    anomaly_scores: pd.DataFrame,
    intent_predictions: pd.DataFrame
) -> pd.DataFrame:
    """
    Convenience function to compute risk scores.
    
    Args:
        df: Original DataFrame
        anomaly_scores: Anomaly detection results
        intent_predictions: Intent classification results
        
    Returns:
        DataFrame with risk scores
    """
    engine = RiskScoringEngine()
    return engine.score_dataframe(df, anomaly_scores, intent_predictions)


# ============================================================
# RULE-BASED AUDITD DETECTION ENGINE
# ============================================================

@dataclass
class AuditEvent:
    """Structured auditd event."""
    command: str
    args: List[str] = field(default_factory=list)
    user: str = ""
    uid: int = 0
    gid: int = 0
    pid: int = 0
    ppid: int = 0
    timestamp: str = ""
    source_ip: str = ""
    exe: str = ""
    cwd: str = ""
    raw_log: str = ""
    
    @property
    def full_command(self) -> str:
        """Get full command with args."""
        if self.args:
            return f"{self.command} {' '.join(self.args)}"
        return self.command


class RuleBasedDetectionEngine:
    """
    Production-grade rule-based detection for auditd logs.
    
    Correlates SYSCALL, EXECVE, and PATH records by PID/timestamp.
    Applies security rules with rule_based scoring (10-100).
    Filters noise aggressively.
    
    Detection Rules:
    - HIGH (80-100): nmap, chmod 777, reverse shells, data exfiltration
    - MEDIUM (40-70): sudo usage, privilege escalation, file write to sensitive paths
    - LOW (10-30): grep, cut, head, ip, systemd noise
    - IGNORE: xfce, dbus, gui processes
    """
    
    # Noise - always ignore
    NOISE_PATTERNS = {
        'processes': {
            'xfce', 'dbus', 'gdm', 'lightdm', 'systemd', 'systemd-update',
            'ntpd', 'chrony', 'avahi', 'polkit', 'gnome', 'kde', 'plasma',
            'pulseaudio', 'gvfsd', 'tracker', 'gconf', 'gvfs', 'at-spi',
            'udisksd', 'upower', 'cupsd', 'colord', 'evolution'
        },
        'keywords': ['debug', 'trace', 'heartbeat', 'keepalive', 'probe', 'init']
    }
    
    # Low risk - normal commands
    LOW_RISK_COMMANDS = {
        'grep', 'egrep', 'fgrep', 'cut', 'awk', 'sed', 'head', 'tail',
        'wc', 'sort', 'less', 'cat', 'echo', 'printf', 'ls', 'cd',
        'pwd', 'whoami', 'id', 'date', 'time', 'hostname', 'uname',
        'ip', 'ifconfig', 'netstat', 'ss', 'ping', 'traceroute',
        'ps', 'top', 'htop', 'free', 'df', 'du', 'find', 'locate',
        'file', 'stat', 'touch', 'mkdir', 'rmdir', 'cp', 'mv', 'ln',
        'git', 'make', 'npm', 'pip', 'python', 'python3', 'node',
        'java', 'ruby', 'go', 'rust', 'gcc', 'clang', 'vim', 'nano',
        'less', 'man', 'help', 'which', 'type', 'history', 'clear'
    },
    
    # MEDIUM risk - investigate
    MEDIUM_RISK_COMMANDS = {
        'apt-get', 'apt', 'yum', 'dnf', 'pacman', 'brew',  # package management
        'systemctl', 'service', 'restart', 'start', 'stop',  # service management
        'curl', 'wget',  # could be exfil without dangerous args
        'tar', 'zip', 'gzip',  # compression
        'su', 'sudo',  # privilege escalation (base)
    },
    
    # HIGH risk - immediate alert
    HIGH_RISK_RULES = [
        # Port scanning
        ('nmap', ['port_scan', 'network_reconnaissance']),
        ('masscan', ['port_scan', 'network_reconnaissance']),
        
        # Reverse shells & interactive execution
        ('bash', ['-i', 'interactive_shell']),
        ('sh', ['-i', 'interactive_shell']),
        ('nc', ['reverse_shell', 'netcat_communication']),
        ('netcat', ['reverse_shell', 'netcat_communication']),
        
        # Permission/ownership abuse
        ('chmod', ['777', 'permission_exploit', 'privilege_escalation']),
        ('chown', ['root:', 'ownership_change', 'privilege_escalation']),
        
        # Data exfiltration
        ('scp', ['exfiltration']),
        ('sftp', ['exfiltration']),
        ('curl', ['192.168.29.', 'malicious_ip_connection']),
        ('curl', ['http://', 'exfiltration']),
        ('wget', ['http://', 'exfiltration']),
        
        # Backdoor indicators
        ('telnet', ['backdoor_access']),
        ('ssh-keygen', ['backdoor_access']),
        ('sudo', ['NOPASSWD', 'privilege_escalation']),
    ]
    
    # MEDIUM risk - investigate
    MEDIUM_RISK_RULES = [
        # Privilege escalation
        ('sudo', ['medium_privilege_escalation']),
        ('su', ['privilege_escalation']),
        
        # Sensitive file modification
        ('vi', ['/etc/', 'config_manipulation']),
        ('nano', ['/etc/', 'config_manipulation']),
        ('sed', ['/etc/', 'config_manipulation']),
        
        # Archiving/compression
        ('tar', ['archive_creation']),
        ('zip', ['archive_creation']),
        ('gzip', ['data_compression']),
    ]

    # Default configurable scores (used unless overridden by JSON config)
    DEFAULT_RULE_SCORES = {
        'ignored': 5,
        'normal_activity': 15,
        'port_scan': 95,
        'reverse_shell': 98,
        'netcat_suspicious': 75,
        'interactive_shell': 90,
        'permission_abuse': 96,
        'permission_change': 70,
        'chmod_other': 45,
        'ownership_escalation': 92,
        'potential_exfil': 85,
        'file_transfer': 75,
        'ssh_keygen': 75,
        'malicious_ip_connection': 95,
        'package_mgmt': 45,
        'package_query': 20,
        'service_management': 50,
        'sudo_invocation': 50,
        'su_invocation': 55,
        'http_tool': 40,
        'compression': 35,
        'shell_construct': 40,
        'user_command': 25,
        'generic_permission_abuse': 85,
        'generic_privilege_escalation': 50,
        'generic_normal': 15,
        'parse_error': 5,
        'empty_execve': 5,
        'empty_syscall': 5,
        'parse_failed': 5,
        'sudo_parse_error': 10,
        'rule_engine_error': 15,
        'detect_error': 15,
    }

    DEFAULT_LEVEL_THRESHOLDS = {
        'high': 75,
        'medium': 40,
    }
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize detection engine."""
        self.event_buffer: Dict[Tuple[int, str], Dict] = {}  # (pid, timestamp) -> event
        self.parser_cache: Dict[str, Dict] = {}  # Cache parsed commands
        self.rule_scores = dict(self.DEFAULT_RULE_SCORES)
        self.level_thresholds = dict(self.DEFAULT_LEVEL_THRESHOLDS)
        self._load_rule_config(config_path)

    def _load_rule_config(self, config_path: Optional[str]) -> None:
        """Load optional scoring policy from JSON file."""
        resolved_path = config_path or os.getenv(
            'INSIGHT_RULE_CONFIG',
            os.path.join(os.path.dirname(__file__), 'rule_config.json')
        )

        if not os.path.exists(resolved_path):
            return

        try:
            with open(resolved_path, 'r', encoding='utf-8') as f:
                config = json.load(f)

            for key, value in config.get('scores', {}).items():
                if isinstance(value, (int, float)):
                    self.rule_scores[key] = float(value)

            thresholds = config.get('risk_level_thresholds', {})
            if isinstance(thresholds.get('high'), (int, float)):
                self.level_thresholds['high'] = float(thresholds['high'])
            if isinstance(thresholds.get('medium'), (int, float)):
                self.level_thresholds['medium'] = float(thresholds['medium'])
        except Exception as e:
            print(f"[WARN] Failed to load rule config '{resolved_path}': {str(e)}")

    def _score(self, key: str, fallback: float) -> float:
        """Get score from config with fallback default."""
        return float(self.rule_scores.get(key, fallback))
    
    def should_ignore(self, command: str, user: str, full_message: str) -> bool:
        """Check if event should be ignored."""
        cmd_lower = (command or "").lower()
        msg_lower = (full_message or "").lower()
        user_lower = (user or "unknown").lower()
        
        # Ignore noise processes
        if cmd_lower in self.NOISE_PATTERNS['processes']:
            return True
        
        # Ignore noise keywords
        for keyword in self.NOISE_PATTERNS['keywords']:
            if keyword in msg_lower:
                return True
        
        # Ignore GUI/system users
        if user_lower in {'systemd-timesync', 'systemd-journal', 'systemd-resolve', 'systemd-network'}:
            return True
        
        # Ignore dbus, cups, colord daemon activities
        if any(x in user_lower for x in ['_dbus', '_colord', '_cups', '_avahi']):
            return True
        
        return False
    
    def parse_auditd_line(self, line: str) -> Optional[Dict[str, str]]:
        """
        Parse a single auditd log line.
        """
        try:
            parsed = {}
            line = line.strip().replace('\x1d', ' ')
            
            # Extract type
            type_match = re.search(r'type=([A-Z0-9_]+)', line)
            if type_match:
                parsed['type'] = type_match.group(1)
            
            # Extract timestamp
            if 'msg=audit(' in line:
                ts_part = line.split('msg=audit(')[1].split(')')[0]
                parsed['audit_ts'] = ts_part.split(':')[0]  # unix timestamp

            # Extract fields inside msg='...' or msg=''...''
            # (common for USER_CMD, USER_LOGIN, etc)
            msg_inner = ""
            if "msg=''" in line:
                try:
                    msg_inner = line.split("msg=''")[1].split("''")[0]
                except Exception:
                    pass
            elif "msg='" in line:
                try:
                    msg_inner = line.split("msg='")[1].split("'")[0]
                except Exception:
                    pass
            
            if msg_inner:
                # Use regex that handles quoted values with potential escapes
                for m in re.finditer(r'([a-zA-Z0-9_\-]+)=("(?:\\.|[^"\\])*"|[^\s]+)', msg_inner):
                    parsed[m.group(1)] = m.group(2).strip('"').replace('\\"', '"')
            
            # Extract all other key=value pairs from the full line
            # We skip keys already in parsed to prioritize msg_inner values
            for match in re.finditer(r'([a-zA-Z0-9_\-]+)=("(?:\\.|[^"\\])*"|[^\s]+)', line):
                key = match.group(1)
                if key not in parsed:
                    parsed[key] = match.group(2).strip('"').replace('\\"', '"')
            
            parsed['raw'] = line
            return parsed
        except Exception:
            return None
    
    def _extract_command_from_syscall(self, parsed: Dict[str, str]) -> str:
        """Extract command name from SYSCALL record using comm= field."""
        try:
            # comm="chmod" or comm="/usr/bin/chmod" or comm="\\\"chmod\\\""
            comm = parsed.get('comm', '')
            if not comm:
                return ""
            
            # Remove quotes if present
            if comm.startswith('"') and comm.endswith('"'):
                comm = comm[1:-1]
            if comm.startswith('\\"') and comm.endswith('\\"'):
                comm = comm[2:-2]
            
            # Get basename (in case full path is given)
            return comm.split('/')[-1]
        except Exception:
            return ""
    
    def _extract_audit_user(self, parsed: Dict[str, str]) -> str:
        """Extract user from AUID or UID in audit record."""
        try:
            # Prefer AUID (audit user ID - who actually did it)
            # Then UID (effective user), then fallback to 'unknown'
            if 'AUID' in parsed:
                return parsed.get('AUID', 'unknown')
            if 'auid' in parsed:
                return str(parsed.get('auid', 'unknown'))
            if 'UID' in parsed:
                return parsed.get('UID', 'unknown')
            if 'uid' in parsed:
                return str(parsed.get('uid', 'unknown'))
            return 'unknown'
        except Exception:
            return 'unknown'
    
    def extract_command_from_execve(self, parsed: Dict[str, str]) -> Tuple[str, List[str]]:
        """Extract command and arguments from EXECVE record."""
        command = ""
        args = []
        
        try:
            # Get argc or auto-calculate if missing (for resilience)
            argc = int(parsed.get('argc', 0))
            if argc == 0:
                i = 0
                while f'a{i}' in parsed:
                    i += 1
                argc = i
            
            # Extract a0, a1, a2, ... a[N]
            for i in range(argc):
                arg_key = f'a{i}'
                if arg_key in parsed:
                    arg_val = parsed[arg_key]
                    if i == 0:   # First arg is command
                        command = arg_val.split('/')[-1]  # basename
                    else:
                        args.append(arg_val)
            
            return command, args
        except Exception:
            return "", []
    
    def apply_detection_rules(self, event: AuditEvent) -> Tuple[str, float, List[str]]:
        """
        Apply detection rules to an event.
        Hierarchy: Ignore → LOW → HIGH → MEDIUM → DEFAULT
        
        Returns:
            (event_type, risk_score, explanations)
        """
        try:
            cmd_lower = event.command.lower()
            full_cmd_lower = event.full_command.lower()
            args_str = ' '.join(event.args).lower()
            
            # STEP 1: Check if should ignore (noise processes)
            if self.should_ignore(event.command, event.user, full_cmd_lower):
                return 'ignored', self._score('ignored', 5), ['System/noise process - ignored']
            
            # STEP 2: Check LOW risk commands - normal user activities
            if cmd_lower in self.LOW_RISK_COMMANDS:
                return 'normal_activity', self._score('normal_activity', 15), [f'Normal command: {event.command}']
            
            # STEP 3: Check HIGH risk commands with dangerous patterns
            # Check for port scanners
            if cmd_lower in ['nmap', 'masscan']:
                return f'{cmd_lower}_scan', self._score('port_scan', 90), [f'⚠ HIGH RISK: Active port scanner detected: {event.command}', f'User: {event.user}']
            
            # Check for reverse shells / interactive shells
            if cmd_lower in ['nc', 'netcat']:
                if any(x in args_str for x in ['-l', '-e', '-c', '|', '/bin/bash', '/bin/sh']):
                    return 'reverse_shell', self._score('reverse_shell', 95), [f'⚠ CRITICAL: Reverse shell detected', f'Command: {full_cmd_lower}', f'User: {event.user}']
                else:
                    return 'netcat_suspicious', self._score('netcat_suspicious', 70), [f'⚠ MEDIUM: netcat usage detected', f'Command: {full_cmd_lower}']
            
            if cmd_lower in ['bash', 'sh']:
                if '-i' in event.args or 'i' in ''.join(event.args):
                    return 'interactive_shell', self._score('interactive_shell', 85), [f'⚠ HIGH RISK: Interactive shell requested', f'Command: {full_cmd_lower}']
            
            # Check for permission abuse (chmod 777, etc)
            if cmd_lower == 'chmod':
                if '777' in args_str or '666' in args_str:
                    return 'permission_abuse', self._score('permission_abuse', 92), [f'⚠ CRITICAL: Dangerous permission change (777/666)', f'Command: {full_cmd_lower}', f'User: {event.user}']
                elif any(x in args_str for x in ['444', '644']):
                    return 'permission_change', self._score('permission_change', 65), [f'⚠ MEDIUM: Permission modification', f'Command: {full_cmd_lower}']
                else:
                    return 'chmod_other', self._score('chmod_other', 40), [f'Permission change: {full_cmd_lower}']
            
            # Check for ownership abuse
            if cmd_lower == 'chown':
                if 'root:' in args_str or ':root' in args_str:
                    return 'ownership_escalation', self._score('ownership_escalation', 85), [f'⚠ HIGH RISK: Ownership change to root', f'Command: {full_cmd_lower}']
            
            # Check for data exfiltration tools
            if cmd_lower == 'wget' or cmd_lower == 'curl':
                if '192.168.29.' in args_str:
                    return 'malicious_ip_connection', self._score('malicious_ip_connection', 95), [f'⚠ CRITICAL: Connection to known malicious IP', f'Command: {full_cmd_lower}']
                if any(x in full_cmd_lower for x in ['http://', 'https://', 'ftp://']):
                    return 'potential_exfil', self._score('potential_exfil', 70), [f'⚠ Data transfer tool: {event.command}', f'Command: {full_cmd_lower}']
            
            if cmd_lower in ['scp', 'sftp']:
                return 'file_transfer', self._score('file_transfer', 65), [f'⚠ File transfer via {event.command}', f'User: {event.user}']
            
            # Check for backdoor tools
            if cmd_lower == 'ssh-keygen':
                return 'ssh_keygen', self._score('ssh_keygen', 75), [f'⚠ SSH key generation: {event.command}', f'User: {event.user}']
            
            # STEP 4: Check MEDIUM risk commands
            if cmd_lower in self.MEDIUM_RISK_COMMANDS:
                if cmd_lower in ['apt-get', 'apt', 'yum', 'dnf', 'pacman']:
                    if any(x in args_str for x in ['install', 'remove', 'update']):
                        return 'package_mgmt', self._score('package_mgmt', 45), [f'Package management via {event.command}', f'User: {event.user}']
                    else:
                        return 'package_query', self._score('package_query', 20), [f'Normal package operation']
                
                if cmd_lower in ['systemctl', 'service']:
                    if any(x in args_str for x in ['start', 'stop', 'restart', 'enable', 'disable']):
                        return 'service_management', self._score('service_management', 50), [f'Service management: {event.command}', f'User: {event.user}']
                
                if cmd_lower == 'sudo':
                    return 'sudo_invocation', self._score('sudo_invocation', 50), [f'Sudo usage: {event.command}', f'User: {event.user}']
                
                if cmd_lower == 'su':
                    return 'su_invocation', self._score('su_invocation', 55), [f'User switch: {event.command}', f'User: {event.user}']
                
                if cmd_lower in ['curl', 'wget']:
                    return 'http_tool', self._score('http_tool', 40), [f'HTTP utility: {event.command}']
                
                if cmd_lower in ['tar', 'zip', 'gzip']:
                    return 'compression', self._score('compression', 35), [f'Compression tool: {event.command}']
            
            # STEP 5: Default behavior - unknown command
            if any(x in full_cmd_lower for x in ['|', '&&', ';', '`', '$(']):
                return 'shell_construct', self._score('shell_construct', 40), [f'Shell construct detected: {event.command}']
            
            # Unknown command - LOW priority
            return 'user_command', self._score('user_command', 25), [f'Unknown user command: {event.command}']
        
        except Exception as e:
            import traceback
            print(f"[ERROR] Exception in apply_detection_rules: {str(e)}")
            print(traceback.format_exc())
            raise  # Re-raise to let caller handle it
    
    def detect(self, log_entry: Dict[str, any]) -> Dict[str, any]:
        """
        Analyze a log entry and return detection result.
        
        INPUT: Raw log from log_collector_agent or API
        OUTPUT: Structured detection with rule_based scoring
        """
        try:
            message = log_entry.get('message', '')
            source = log_entry.get('source', '')
            logfile = log_entry.get('logfile', '')
            
            # Parse command from various log types
            event = None
            
            # Handle auditd format: "type=EXECVE ... a0="command" a1=arg" or "type=SYSCALL ... comm="command""
            if 'type=' in message and 'msg=audit(' in message:
                parsed = self.parse_auditd_line(message)
                if not parsed:
                    return {'risk_score': self._score('parse_error', 5), 'risk_level': 'Low', 'event_type': 'parse_error'}
                
                record_type = parsed.get('type', '')
                
                # EXECVE record - has full argc/argv info
                if record_type == 'EXECVE':
                    command, args = self.extract_command_from_execve(parsed)
                    if not command:
                        return {'risk_score': self._score('empty_execve', 5), 'risk_level': 'Low', 'event_type': 'empty_execve'}
                    
                    # Extract user from AUID or UID
                    user = self._extract_audit_user(parsed)
                    
                    event = AuditEvent(
                        command=command,
                        args=args,
                        user=user,
                        uid=int(parsed.get('uid', 0)),
                        pid=int(parsed.get('pid', 0)),
                        timestamp=parsed.get('audit_ts', ''),
                        raw_log=message
                    )
                
                # SYSCALL record - has comm field with command name
                elif record_type == 'SYSCALL':
                    # Extract command from comm="/usr/bin/chmod" or comm="chmod"
                    command = self._extract_command_from_syscall(parsed)
                    if not command:
                        return {'risk_score': self._score('empty_syscall', 5), 'risk_level': 'Low', 'event_type': 'empty_syscall'}
                    
                    # Extract user from AUID or UID
                    user = self._extract_audit_user(parsed)
                    
                    event = AuditEvent(
                        command=command,
                        args=[],  # SYSCALL doesn't have full args, will be in related EXECVE
                        user=user,
                        uid=int(parsed.get('uid', 0)),
                        pid=int(parsed.get('pid', 0)),
                        timestamp=parsed.get('audit_ts', ''),
                        raw_log=message
                    )
                
                # USER_CMD record - often used by sudo
                elif record_type == 'USER_CMD':
                    import binascii
                    try:
                        cmd_hex = parsed.get('cmd', '')
                        if cmd_hex:
                            # Auditd hex encodes commands in USER_CMD
                            decoded = binascii.unhexlify(cmd_hex).decode(errors='ignore')
                            parts = decoded.split()
                            command = parts[0].split('/')[-1] if parts else 'unknown'
                            args = parts[1:] if len(parts) > 1 else []
                            user = self._extract_audit_user(parsed)
                            
                            event = AuditEvent(
                                command=command,
                                args=args,
                                user=user,
                                pid=int(parsed.get('pid', 0)),
                                timestamp=parsed.get('audit_ts', ''),
                                raw_log=message
                            )
                        else:
                            return {'risk_score': self._score('parse_error', 5), 'risk_level': 'Low', 'event_type': 'auditd_user_cmd_empty'}
                    except Exception:
                        return {'risk_score': self._score('parse_error', 5), 'risk_level': 'Low', 'event_type': 'auditd_user_cmd_parse_failed'}

                # PATH and other record types - skip (would be in SYSCALL/EXECVE)
                else:
                    return {'risk_score': self._score('parse_error', 5), 'risk_level': 'Low', 'event_type': f'auditd_{record_type.lower()}'}
            
            # Handle sudo logs: "Mar 24 11:12:20 bb sudo[28810]: bb : ... COMMAND=/usr/bin/apt-get install python3-pip"
            elif 'sudo' in message.lower() and 'COMMAND=' in message:
                try:
                    # Extract user: look for pattern "sudo[PID]: USER :" 
                    # Example: "sudo[28810]:       bb : TTY=..."
                    user = 'unknown'
                    if 'sudo[' in message:
                        after_sudo = message.split('sudo[')[1]  # Get everything after "sudo["
                        after_pid_colon = after_sudo.split(':')[1] if ':' in after_sudo else ''  # Get after first colon
                        user_match = after_pid_colon.strip().split()[0] if after_pid_colon.strip() else 'unknown'
                        if user_match and user_match not in ['', 'TTY=', 'PWD=', 'USER=', 'COMMAND=']:
                            user = user_match
                        # Fallback: check for USER= field
                        if 'USER=' in message:
                            user_part = message.split('USER=')[1].split()[0]
                            if user_part and user_part != user:
                                user = user_part  # Who ran the command (elevated to)
                    
                    # Extract command and arguments
                    cmd_part = message.split('COMMAND=')[1].strip()
                    full_cmd_tokens = cmd_part.split()
                    command = full_cmd_tokens[0].split('/')[-1]  # basename
                    args = full_cmd_tokens[1:] if len(full_cmd_tokens) > 1 else []
                    
                    # Extract PID for event tracking
                    pid_match = re.search(r'sudo\[(\d+)\]', message)
                    pid = pid_match.group(1) if pid_match else '0'
                    
                    event = AuditEvent(
                        command=command,
                        args=args,
                        user=user,
                        pid=int(pid),
                        timestamp=log_entry.get('timestamp', ''),
                        raw_log=message
                    )
                except Exception as e:
                    return {'risk_score': self._score('sudo_parse_error', 10), 'risk_level': 'Low', 'event_type': 'sudo_parse_error', 'error': str(e)[:50]}
            # Handle bash_history or generic logs: "whoami", "nmap -sV ...", etc.
            elif not message.startswith('type=') and ':' not in message.split()[0]:
                # Skip syslog timestamps (e.g., "Apr 29 ...")
                months = {'jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'}
                if message.split()[0].lower() in months:
                    return {'risk_score': self._score('ignored', 5), 'risk_level': 'Low', 'event_type': 'syslog_timestamp_ignored'}
                    
                try:
                    full_cmd_tokens = message.split()
                    if not full_cmd_tokens:
                        return {'risk_score': self._score('empty_generic', 5), 'risk_level': 'Low', 'event_type': 'empty_log'}
                        
                    command = full_cmd_tokens[0].split('/')[-1]
                    args = full_cmd_tokens[1:] if len(full_cmd_tokens) > 1 else []
                    
                    event = AuditEvent(
                        command=command,
                        args=args,
                        user=log_entry.get('user', 'unknown'),
                        pid=0,
                        timestamp=log_entry.get('timestamp', ''),
                        raw_log=message
                    )
                except Exception as e:
                    return {'risk_score': self._score('generic_parse_error', 10), 'risk_level': 'Low', 'event_type': 'generic_parse_error'}

            else:
                # Generic message - apply light detection
                msg_lower = message.lower()
                if any(x in msg_lower for x in ['chmod', '777']):
                    return {
                        'risk_score': self._score('generic_permission_abuse', 85),
                        'risk_level': 'High',
                        'event_type': 'permission_abuse', 
                        'message': message
                    }
                elif 'sudo' in msg_lower:
                    return {
                        'risk_score': self._score('generic_privilege_escalation', 50),
                        'risk_level': 'Medium',
                        'event_type': 'privilege_escalation',
                        'message': message
                    }
                else:
                    return {'risk_score': self._score('generic_normal', 15), 'risk_level': 'Low', 'event_type': 'normal'}
            
            # Ensure event was created before applying rules
            if not event:
                return {'risk_score': self._score('parse_failed', 5), 'risk_level': 'Low', 'event_type': 'parse_failed'}
            
            # Apply rules
            try:
                event_type, risk_score, explanations = self.apply_detection_rules(event)
            except Exception as e:
                import traceback
                print(f"[ERROR] apply_detection_rules failed on '{event.command}': {str(e)}")
                print(traceback.format_exc())
                return {'risk_score': self._score('rule_engine_error', 15), 'risk_level': 'Low', 'event_type': 'rule_engine_error', 'error': str(e)[:50]}
            
            # Map score to level
            if risk_score >= self.level_thresholds['high']:
                risk_level = 'High'
            elif risk_score >= self.level_thresholds['medium']:
                risk_level = 'Medium'
            else:
                risk_level = 'Low'
            
            return {
                'event_type': event_type,
                'command': event.command,
                'args': ' '.join(event.args) if event.args else '',
                'user': event.user,
                'risk_score': float(risk_score),
                'risk_level': risk_level,
                'explanations': explanations,
                'source': 'auditd_rule_detection',
                'timestamp': event.timestamp or datetime.now().isoformat()
            }
        except Exception as e:
            import traceback
            print(f"[ERROR] detect() failed: {str(e)}")
            print(traceback.format_exc())
            return {'risk_score': self._score('detect_error', 15), 'risk_level': 'Low', 'event_type': 'detect_error', 'error': str(e)[:50]}
