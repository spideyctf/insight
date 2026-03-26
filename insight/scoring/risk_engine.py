"""
Risk Scoring Engine

Rule-based detection engine for Linux SOC system.
Parses auditd events, correlates by PID/timestamp, applies security rules.
"""

import re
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
        record: Dict
    ) -> Tuple[float, str, List[Dict[str, float]]]:
        """
        Compute the overall risk score.
        
        Args:
            anomaly_score: Anomaly detection score (0-1)
            intent_code: Predicted intent class
            intent_confidence: Intent prediction confidence
            record: Record dictionary with contextual factors
            
        Returns:
            Tuple of (risk_score, risk_level, contributing_factors)
        """
        # Compute components
        anomaly_component = self._compute_anomaly_component(anomaly_score)
        intent_component = self._compute_intent_component(intent_code, intent_confidence)
        context_component, context_factors = self._compute_context_component(record)
        confidence_component = (1 - intent_confidence) * 20  # Uncertainty adds risk
        
        # Weighted combination
        risk_score = (
            self.weights['anomaly'] * anomaly_component +
            self.weights['intent'] * intent_component +
            self.weights['context'] * context_component +
            self.weights['confidence'] * confidence_component
        )
        
        # Clamp to 0-100
        risk_score = max(0, min(100, risk_score))
        
        # Add anomaly and intent to factors
        all_factors = [
            {'factor': 'Anomaly detection score', 'score': anomaly_component * self.weights['anomaly']},
            {'factor': f'Intent: {self._get_intent_label(intent_code)}', 'score': intent_component * self.weights['intent']}
        ] + [{'factor': f['factor'], 'score': f['score'] * self.weights['context']} for f in context_factors]
        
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
    },
    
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
    
    def __init__(self):
        """Initialize detection engine."""
        self.event_buffer: Dict[Tuple[int, str], Dict] = {}  # (pid, timestamp) -> event
        self.seen_events: Set[str] = set()  # Deduplication
    
    def should_ignore(self, command: str, user: str, full_message: str) -> bool:
        """Check if event should be ignored."""
        cmd_lower = command.lower()
        msg_lower = full_message.lower()
        user_lower = user.lower()
        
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
        
        Example:
        type=EXECVE msg=audit(1234567890.123:456): argc=2 a0="grep" a1="pattern"
        type=SYSCALL msg=audit(1234567890.123:456): arch=c000003e syscall=59 ...
        """
        try:
            parsed = {}
            
            # Extract type
            if 'type=' in line:
                parsed['type'] = line.split('type=')[1].split()[0]
            
            # Extract timestamp
            if 'msg=audit(' in line:
                ts_part = line.split('msg=audit(')[1].split(')')[0]
                parsed['audit_ts'] = ts_part.split(':')[0]  # unix timestamp
            
            # Extract all key=value pairs
            for match in re.finditer(r'([a-zA-Z_]+)=("(?:\\.|[^"\\])*"|[^\s]+)', line):
                key = match.group(1)
                val = match.group(2)
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1]  # Remove quotes
                parsed[key] = val
            
            parsed['raw'] = line
            return parsed
        except Exception as e:
            return None
    
    def extract_command_from_execve(self, parsed: Dict[str, str]) -> Tuple[str, List[str]]:
        """Extract command and arguments from EXECVE record."""
        command = ""
        args = []
        
        try:
            # Get argc
            argc = int(parsed.get('argc', 0))
            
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
        
        Returns:
            (event_type, risk_score, explanations)
        """
        cmd_lower = event.command.lower()
        full_cmd = event.full_command.lower()
        
        # Check if should ignore
        if self.should_ignore(event.command, event.user, full_cmd):
            return 'ignored', 0, ['Noise - system event']
        
        # Check LOW risk commands
        if cmd_lower in self.LOW_RISK_COMMANDS:
            return 'normal', 15, [f'Normal command: {event.command}']
        
        # Apply HIGH risk rules
        for cmd_pattern, (arg_pattern, *detection_types) in self.HIGH_RISK_RULES:
            if cmd_lower == cmd_pattern.lower():
                # Check if arg matches
                if any(arg_pattern.lower() in arg.lower() for arg in event.args):
                    det_type = f"{cmd_pattern}_attack"
                    explanations = [
                        f'⚠ HIGH RISK: {cmd_pattern} with {arg_pattern}',
                        f'Command: {event.full_command}',
                        f'User: {event.user}'
                    ]
                    return det_type, 85, explanations
        
        # Apply MEDIUM risk rules
        for cmd_pattern, detection_types in self.MEDIUM_RISK_RULES:
            if cmd_lower == cmd_pattern.lower():
                det_type = f"{cmd_pattern}_medium_risk"
                explanations = [
                    f'⚠ MEDIUM RISK: {event.command} execution',
                    f'Command: {event.full_command}',
                    f'User: {event.user}'
                ]
                return det_type, 55, explanations
        
        # Default: MEDIUM for any unknown command with sudo
        if 'sudo' in full_cmd:
            return 'sudo_usage', 50, [f'Sudo usage: {event.full_command}']
        
        # Default: LOW for user commands
        return 'user_command', 20, [f'User command: {event.full_command}']
    
    def detect(self, log_entry: Dict[str, any]) -> Dict[str, any]:
        """
        Analyze a log entry and return detection result.
        
        INPUT: Raw log from log_collector_agent or API
        OUTPUT: Structured detection with rule_based scoring
        """
        message = log_entry.get('message', '')
        source = log_entry.get('source', '')
        logfile = log_entry.get('logfile', '')
        
        # Parse command from various log types
        # Handle auditd format: "type=EXECVE ... a0="command" a1=arg"
        if 'type=' in message and 'msg=audit(' in message:
            parsed = self.parse_auditd_line(message)
            if parsed and parsed.get('type') == 'EXECVE':
                command, args = self.extract_command_from_execve(parsed)
                if not command:
                    return {'risk_score': 0, 'risk_level': 'Low', 'event_type': 'unknown'}
                
                event = AuditEvent(
                    command=command,
                    args=args,
                    user=log_entry.get('user', 'unknown'),
                    pid=int(parsed.get('pid', 0)),
                    timestamp=parsed.get('audit_ts', ''),
                    raw_log=message
                )
        
        # Handle sudo logs: "Mar 24 11:12:20 bb sudo[28810]: bb : ... COMMAND=/usr/bin/apt-get install python3-pip"
        elif 'sudo' in message.lower() and 'COMMAND=' in message:
            try:
                cmd_part = message.split('COMMAND=')[1]
                cmd_and_args = cmd_part.split()[0]  # Get first token
                command = cmd_and_args.split('/')[-1]  # basename
                args = cmd_part.split()[1:] if len(cmd_part.split()) > 1 else []
                
                user_part = message.split(':')[3] if ':' in message else 'unknown'
                user = user_part.strip().split()[0] if user_part.strip() else 'unknown'
                
                event = AuditEvent(
                    command=command,
                    args=args,
                    user=user,
                    timestamp=log_entry.get('timestamp', ''),
                    raw_log=message
                )
            except Exception:
                return {'risk_score': 10, 'risk_level': 'Low', 'event_type': 'parse_error'}
        else:
            # Generic message - apply light detection
            msg_lower = message.lower()
            if any(x in msg_lower for x in ['chmod', '777']):
                return {
                    'risk_score': 85,
                    'risk_level': 'High',
                    'event_type': 'permission_abuse', 
                    'message': message
                }
            elif 'sudo' in msg_lower:
                return {
                    'risk_score': 50,
                    'risk_level': 'Medium',
                    'event_type': 'privilege_escalation',
                    'message': message
                }
            else:
                return {'risk_score': 15, 'risk_level': 'Low', 'event_type': 'normal'}
        
        # Apply rules
        event_type, risk_score, explanations = self.apply_detection_rules(event)
        
        # Map score to level
        if risk_score >= 75:
            risk_level = 'High'
        elif risk_score >= 40:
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
    
    # Test scoring
    risk_score, risk_level, factors = engine.compute_risk_score(
        anomaly_score=0.75,
        intent_code=2,  # Suspicious
        intent_confidence=0.85,
        record=sample_record
    )
    
    print(f"\nUser: {sample_record['user_id']}")
    print(f"Risk Score: {risk_score:.1f}")
    print(f"Risk Level: {risk_level}")
    print(f"\nContributing Factors:")
    for factor in factors:
        print(f"  • {factor['factor']}: +{factor['score']:.1f}")
    
    # Test assessment
    assessment = engine.get_assessment(
        user_id=sample_record['user_id'],
        anomaly_score=0.75,
        intent_code=2,
        intent_confidence=0.85,
        record=sample_record
    )
    
    print(f"\nRisk Assessment Object:")
    print(f"  {assessment}")
