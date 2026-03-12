"""
Risk Scoring Engine

Combines anomaly detection scores, intent classification, and contextual
factors to produce a unified risk score (0-100 scale).
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum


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


if __name__ == "__main__":
    # Test the risk scoring engine
    print("Testing Risk Scoring Engine...")
    
    # Create sample data
    sample_record = {
        'user_id': 'emp_0102',
        'resignation_flag': 1,
        'recent_role_change': 0,
        'usb_usage': 1,
        'vpn_unusual_location': 1,
        'after_hours_activity': 1,
        'access_level': 'Admin'
    }
    
    engine = RiskScoringEngine()
    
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
