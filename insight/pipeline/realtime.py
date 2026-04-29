"""
Real-time ML Pipeline

Orchestrates real-time analysis of incoming logs:
parse → features → anomaly detection → intent classification → risk scoring → SHAP explanation
"""

import numpy as np
import pandas as pd
from typing import Dict, Any, List, Optional
from datetime import datetime
import json

from datetime import datetime
import json

from insight.features.log_parser import LogParser
from insight.models.anomaly_detector import AnomalyDetector
from insight.models.intent_classifier import IntentClassifier
from insight.scoring.risk_engine import RiskScoringEngine
from insight.explainability.shap_explainer import SHAPExplainer


class RealtimePipeline:
    """
    Real-time ML pipeline for log analysis.
    
    Takes raw logs and produces risk scores with SHAP explanations.
    """
    
    def __init__(self):
        """Initialize pipeline with parser and severity mapping."""
        self.parser = LogParser()
        self.risk_engine = RiskScoringEngine()
        
        # Models (loaded later by API)
        self.anomaly_detector = None
        self.intent_classifier = None
        
        # Severity mapping
        self.severity_levels = {
            'LOW': 'LOW',
            'MEDIUM': 'MEDIUM', 
            'HIGH': 'HIGH',
            'CRITICAL': 'CRITICAL'
        }
    
    def set_models(self, anomaly_detector: Optional[AnomalyDetector], intent_classifier: Optional[IntentClassifier]):
        """Set the ML models for inference."""
        self.anomaly_detector = anomaly_detector
        self.intent_classifier = intent_classifier
    
    def analyze_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a single log with enhanced terminal code logic.
        """
        try:
            # Step 1: Parse log to features
            features = self.parser.parse_log(log)
            
            # Step 2: Use pre-set models
            anomaly_model: Optional[AnomalyDetector] = self.anomaly_detector
            intent_model: Optional[IntentClassifier] = self.intent_classifier
            
            # Step 3: Run models if available
            anomaly_score = 0.1
            anomaly_label = 'normal'
            intent_code = 0
            intent_confidence = 0.0
            
            # --- Enhanced Heuristic Logic for Malicious Code ---
            if features.get('reverse_shell', 0) == 1.0:
                intent_code = 4
                intent_confidence = 0.95
            elif features.get('defense_evasion', 0) == 1.0:
                intent_code = 6
                intent_confidence = 0.90
            elif features.get('persistence', 0) == 1.0:
                intent_code = 7
                intent_confidence = 0.85
            elif features.get('privilege_escalation', 0) == 1.0 and features.get('suspicious_command', 0) == 1.0:
                intent_code = 5
                intent_confidence = 0.88
            
            # Use ML if no heuristic hit
            if intent_code == 0:
                if intent_model is not None:
                    feature_vector = self._prepare_feature_vector(features, intent_model.features)
                    intent_code = int(intent_model.predict(feature_vector)[0])
                    try:
                        intent_proba = intent_model.predict_proba(feature_vector)
                        intent_confidence = float(np.max(intent_proba[0]))
                    except:
                        intent_confidence = 0.7
                else:
                    intent_confidence = 0.5
            
            if anomaly_model is not None:
                feature_vector = self._prepare_feature_vector(features, anomaly_model.features)
                anomaly_label = anomaly_model.predict(feature_vector)[0]
                try:
                    anomaly_proba = anomaly_model.predict_proba(feature_vector)
                    anomaly_score = float(anomaly_proba[0][1])
                except:
                    anomaly_score = 0.8 if anomaly_label == -1 else 0.2
            elif intent_code >= 4:
                anomaly_score = 0.9
                anomaly_label = -1
                
            intent_label = self._get_intent_label(intent_code)
            
            # Step 4: Compute risk score
            context_record = {
                'resignation_flag': 0,
                'recent_role_change': 0,
                'department_change': 0,
                'device_id': log.get('device_id', 'unknown'),
                'user': log.get('user', 'unknown'),
            }
            
            risk_score, risk_level, factors = self.risk_engine.compute_risk_score(
                anomaly_score=anomaly_score,
                intent_code=intent_code,
                intent_confidence=intent_confidence,
                record=context_record,
                features=features
            )
            
            # Step 5: Generate explanations
            explanations = self._generate_explanations(
                log=log,
                features=features,
                anomaly_score=anomaly_score,
                anomaly_label=anomaly_label,
                intent_label=intent_label,
                intent_confidence=intent_confidence,
                risk_score=risk_score,
                risk_level=risk_level,
                factors=factors
            )
            
            return {
                'risk_score': float(risk_score),
                'risk_level': risk_level,
                'intent_code': int(intent_code),
                'intent_label': intent_label,
                'intent_confidence': float(intent_confidence),
                'anomaly_score': float(anomaly_score),
                'anomaly_label': 'anomaly' if anomaly_label == -1 else 'normal',
                'explanations': explanations,
                'factors': [
                    {
                        'factor': str(f.get('factor', 'Unknown')),
                        'score': float(f.get('score', 0.0))
                    }
                    for f in factors
                ],
                'timestamp': datetime.now().isoformat(),
            }
        
        except Exception as e:
            # Return safe default on error
            print(f"Error in analyze_log: {str(e)}")
            return {
                'risk_score': 20.0,
                'risk_level': 'LOW',
                'intent_code': 0,
                'intent_label': 'Normal',
                'intent_confidence': 0.5,
                'anomaly_score': 0.3,
                'anomaly_label': 'normal',
                'explanations': [f'Error analyzing log: {str(e)[:100]}'],
                'factors': [],
                'timestamp': datetime.now().isoformat(),
                'error': str(e)
            }
    
    def _prepare_feature_vector(
        self,
        features: Dict[str, float],
        required_features: List[str]
    ) -> pd.DataFrame:
        """
        Prepare feature vector for model inference.
        
        Args:
            features: Parsed features dict
            required_features: Model's expected features
            
        Returns:
            DataFrame in expected format for model.predict()
        """
        # Create feature vector with required features
        feature_dict = {}
        for feat in required_features:
            if feat in features:
                feature_dict[feat] = features[feat]
            else:
                # Fill missing features with 0
                feature_dict[feat] = 0.0
        
        # Convert to DataFrame (models expect DataFrame)
        return pd.DataFrame([feature_dict])
    
    def _get_intent_label(self, intent_code: int) -> str:
        """Get human-readable intent label with enhanced terminal threat support."""
        labels = {
            0: 'Normal',
            1: 'Careless',
            2: 'Suspicious Execution',
            3: 'Malicious Activity',
            4: 'Reverse Shell Attempt',
            5: 'Privilege Escalation',
            6: 'Defense Evasion',
            7: 'Persistence Mechanism'
        }
        return labels.get(int(intent_code), 'Unknown')
    
    def _generate_explanations(
        self,
        log: Dict[str, Any],
        features: Dict[str, float],
        anomaly_score: float,
        anomaly_label: str,
        intent_label: str,
        intent_confidence: float,
        risk_score: float,
        risk_level: str,
        factors: List[Dict[str, Any]]
    ) -> List[str]:
        """
        Generate human-readable explanations for the prediction.
        
        Args:
            log: Original log
            features: Parsed features
            Various prediction outputs
            
        Returns:
            List of explanation strings
        """
        explanations = []
        
        # Risk level explanation
        explanations.append(f'Risk classification: {risk_level} ({risk_score:.1f}/100)')
        
        # Anomaly explanation
        if anomaly_label == -1 and anomaly_score > 0.5:
            anomaly_event = log.get('message', 'Activity')[:50]
            explanations.append(f'Unusual activity pattern detected: {anomaly_event}...')
        
        # Intent explanation
        if intent_label in ['Suspicious', 'Malicious']:
            explanations.append(f'Behavioral pattern indicates {intent_label.lower()} intent')
        
        # Feature-based explanations
        feature_explanations = self._explain_features(features, log)
        explanations.extend(feature_explanations)
        
        # Contributing factors
        if factors:
            top_factor = max(factors, key=lambda x: abs(x.get('score', 0)))
            if top_factor.get('score', 0) != 0:
                explanations.append(f"Primary concern: {top_factor.get('factor', 'Unknown')}")
        
        return explanations[:5]  # Limit to top 5 explanations
    
    def _explain_features(
        self,
        features: Dict[str, float],
        log: Dict[str, Any]
    ) -> List[str]:
        """
        Generate feature-based explanations.
        
        Args:
            features: Parsed features
            log: Original log
            
        Returns:
            List of explanation strings
        """
        explanations = []
        
        # Check for multiple suspicious features
        suspicious_features = [
            ('failed_login', 'Multiple failed login attempts detected'),
            ('is_nmap', 'Network scanning activity detected'),
            ('usb_activity', 'USB device or removable media activity'),
            ('privilege_escalation', 'Privilege escalation or elevated access attempt'),
            ('suspicious_command', 'Suspicious system command or script detected'),
            ('data_transfer', 'Large data transfer or download'),
            ('after_hours', 'Activity occurring outside normal business hours'),
        ]
        
        for feature_name, explanation in suspicious_features:
            if features.get(feature_name, 0) > 0.5:
                explanations.append(explanation)
        
        # Severity multiplier
        if features.get('severity_multiplier', 0) > 1.0:
            explanations.append('Multiple security concerns in single event')
        
        return explanations
    
    def analyze_batch(self, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze multiple logs efficiently.
        
        Args:
            logs: List of raw logs
            
        Returns:
            List of analysis results
        """
        return [self.analyze_log(log) for log in logs]


# Global pipeline instance
_pipeline: Optional[RealtimePipeline] = None


def get_realtime_pipeline() -> RealtimePipeline:
    """Get or create the realtime pipeline instance."""
    global _pipeline
    if _pipeline is None:
        _pipeline = RealtimePipeline()
    return _pipeline
