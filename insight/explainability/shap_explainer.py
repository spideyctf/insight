"""
Explainability Module

Provides SHAP-based explanations for insider threat predictions,
making model decisions interpretable for SOC analysts.
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple, Any
import shap
import warnings
from dataclasses import dataclass, asdict
import json

# Suppress SHAP warnings
warnings.filterwarnings('ignore', category=UserWarning)


@dataclass
class FeatureExplanation:
    """Explanation for a single feature's contribution."""
    feature_name: str
    feature_value: float
    shap_value: float
    contribution: str  # 'increases_risk' or 'decreases_risk'
    human_readable: str


@dataclass
class PredictionExplanation:
    """Complete explanation for a prediction."""
    user_id: str
    prediction: str
    confidence: float
    base_value: float
    predicted_value: float
    top_features: List[FeatureExplanation]
    summary: str


class SHAPExplainer:
    """
    SHAP-based explainability for insider threat models.
    
    Provides human-readable explanations for why a user was
    flagged as a potential threat.
    """
    
    # Human-readable feature descriptions
    FEATURE_DESCRIPTIONS = {
        'login_hour_scaled': 'Login time',
        'failed_logins_scaled': 'Failed login attempts',
        'file_access_count_scaled': 'File access activity',
        'download_volume_mb_scaled': 'Download volume',
        'department_access_count_scaled': 'Cross-department access',
        'email_external_count_scaled': 'External communications',
        'tenure_days_scaled': 'Employment tenure',
        'device_type_encoded': 'Device type',
        'department_encoded': 'Department',
        'role_encoded': 'Role',
        'access_level_encoded': 'Access level',
        'usb_usage': 'USB device usage',
        'after_hours_activity': 'After-hours activity',
        'vpn_unusual_location': 'Unusual VPN location',
        'resignation_flag': 'Resignation submitted',
        'recent_role_change': 'Recent role change'
    }
    
    def __init__(self, model: Any, feature_names: List[str]):
        """
        Initialize the SHAP explainer.
        
        Args:
            model: Trained model (RandomForest, IsolationForest, etc.)
            feature_names: List of feature names used by the model
        """
        self.model = model
        self.feature_names = feature_names
        self.explainer = None
        self.background_data = None
        self.is_initialized = False
    
    def initialize(
        self,
        background_data: np.ndarray,
        max_samples: int = 100
    ) -> 'SHAPExplainer':
        """
        Initialize the SHAP explainer with background data.
        
        Args:
            background_data: Background data for SHAP calculations
            max_samples: Maximum background samples to use
            
        Returns:
            Self
        """
        # Sample background data if too large
        if len(background_data) > max_samples:
            indices = np.random.choice(
                len(background_data),
                size=max_samples,
                replace=False
            )
            self.background_data = background_data[indices]
        else:
            self.background_data = background_data
        
        # Create TreeExplainer for tree-based models
        try:
            self.explainer = shap.TreeExplainer(self.model)
        except:
            # Fallback to KernelExplainer for other models
            self.explainer = shap.KernelExplainer(
                self.model.predict_proba if hasattr(self.model, 'predict_proba') else self.model.predict,
                self.background_data
            )
        
        self.is_initialized = True
        return self
    
    def explain_instance(
        self,
        instance: np.ndarray,
        class_index: int = None
    ) -> Tuple[np.ndarray, float]:
        """
        Get SHAP values for a single instance.
        
        Args:
            instance: Feature values for one record
            class_index: Class to explain (for classification)
            
        Returns:
            Tuple of (shap_values, base_value)
        """
        if not self.is_initialized:
            raise ValueError("Explainer not initialized. Call initialize() first.")
        
        instance = instance.reshape(1, -1)
        shap_values = self.explainer.shap_values(instance)
        
        # Handle multi-class output
        if isinstance(shap_values, list):
            if class_index is not None:
                shap_values = shap_values[class_index]
            else:
                # Use the predicted class
                shap_values = shap_values[-1]  # Highest risk class
        
        base_value = self.explainer.expected_value
        if isinstance(base_value, np.ndarray):
            base_value = base_value[class_index] if class_index is not None else base_value[-1]
        
        return shap_values.flatten(), float(base_value)
    
    def _create_human_readable(
        self,
        feature_name: str,
        feature_value: float,
        shap_value: float
    ) -> str:
        """
        Create a human-readable explanation for a feature.
        
        Args:
            feature_name: Name of the feature
            feature_value: Value of the feature
            shap_value: SHAP value (contribution)
            
        Returns:
            Human-readable explanation string
        """
        description = self.FEATURE_DESCRIPTIONS.get(feature_name, feature_name)
        
        # Handle binary features
        if feature_name in ['usb_usage', 'after_hours_activity', 'vpn_unusual_location',
                           'resignation_flag', 'recent_role_change']:
            if feature_value == 1:
                if shap_value > 0:
                    return f"{description} detected (increases risk)"
                else:
                    return f"{description} detected (context reduces risk)"
            else:
                return f"No {description.lower()}"
        
        # Handle scaled/continuous features
        if 'scaled' in feature_name:
            if shap_value > 0.1:
                return f"High {description.lower()} (unusual pattern)"
            elif shap_value < -0.1:
                return f"Normal {description.lower()}"
            else:
                return f"Typical {description.lower()}"
        
        return f"{description}: {feature_value:.2f}"
    
    def explain_prediction(
        self,
        instance: np.ndarray,
        instance_data: Dict,
        prediction: int,
        confidence: float,
        top_n: int = 5
    ) -> PredictionExplanation:
        """
        Generate a complete explanation for a prediction.
        
        Args:
            instance: Feature array
            instance_data: Original record data
            prediction: Predicted class
            confidence: Prediction confidence
            top_n: Number of top features to include
            
        Returns:
            PredictionExplanation object
        """
        shap_values, base_value = self.explain_instance(instance, class_index=prediction)
        
        # Pair features with SHAP values
        feature_impacts = list(zip(self.feature_names, instance.flatten(), shap_values))
        
        # Sort by absolute SHAP value
        feature_impacts.sort(key=lambda x: abs(x[2]), reverse=True)
        
        # Create feature explanations
        top_features = []
        for feat_name, feat_value, shap_val in feature_impacts[:top_n]:
            explanation = FeatureExplanation(
                feature_name=feat_name,
                feature_value=float(feat_value),
                shap_value=float(shap_val),
                contribution='increases_risk' if shap_val > 0 else 'decreases_risk',
                human_readable=self._create_human_readable(feat_name, feat_value, shap_val)
            )
            top_features.append(explanation)
        
        # Generate summary
        intent_labels = {0: 'Normal', 1: 'Careless', 2: 'Suspicious', 3: 'Malicious'}
        prediction_label = intent_labels.get(prediction, 'Unknown')
        
        risk_factors = [f.human_readable for f in top_features if f.shap_value > 0]
        
        summary = f"User classified as '{prediction_label}' with {confidence:.0%} confidence. "
        if risk_factors:
            summary += "Key risk indicators: " + "; ".join(risk_factors[:3])
        
        return PredictionExplanation(
            user_id=instance_data.get('user_id', 'unknown'),
            prediction=prediction_label,
            confidence=confidence,
            base_value=base_value,
            predicted_value=base_value + sum(shap_values),
            top_features=top_features,
            summary=summary
        )
    
    def get_feature_importance_summary(
        self,
        X: np.ndarray,
        max_samples: int = 100
    ) -> Dict[str, float]:
        """
        Get global feature importance from SHAP values.
        
        Args:
            X: Feature matrix
            max_samples: Maximum samples to analyze
            
        Returns:
            Dictionary of feature importance scores
        """
        if len(X) > max_samples:
            indices = np.random.choice(len(X), size=max_samples, replace=False)
            X_sample = X[indices]
        else:
            X_sample = X
        
        shap_values = self.explainer.shap_values(X_sample)
        
        # Handle multi-class
        if isinstance(shap_values, list):
            # Average across classes
            shap_values = np.mean([np.abs(sv) for sv in shap_values], axis=0)
        else:
            shap_values = np.abs(shap_values)
        
        # Mean absolute SHAP value per feature
        importance = np.mean(shap_values, axis=0)
        
        return dict(sorted(
            zip(self.feature_names, importance),
            key=lambda x: x[1],
            reverse=True
        ))
    
    def format_explanation_text(
        self,
        explanation: PredictionExplanation
    ) -> str:
        """
        Format an explanation as readable text.
        
        Args:
            explanation: PredictionExplanation object
            
        Returns:
            Formatted text string
        """
        lines = [
            f"User: {explanation.user_id}",
            f"Classification: {explanation.prediction}",
            f"Confidence: {explanation.confidence:.0%}",
            "",
            "Explanation:",
        ]
        
        for feat in explanation.top_features:
            symbol = "▲" if feat.contribution == 'increases_risk' else "▼"
            lines.append(f"  {symbol} {feat.human_readable}")
        
        lines.extend(["", f"Summary: {explanation.summary}"])
        
        return "\n".join(lines)
    
    def to_dict(self, explanation: PredictionExplanation) -> Dict:
        """
        Convert explanation to dictionary format.
        
        Args:
            explanation: PredictionExplanation object
            
        Returns:
            Dictionary representation
        """
        return {
            'user_id': explanation.user_id,
            'prediction': explanation.prediction,
            'confidence': explanation.confidence,
            'base_value': explanation.base_value,
            'predicted_value': explanation.predicted_value,
            'top_features': [asdict(f) for f in explanation.top_features],
            'summary': explanation.summary
        }


def create_explainer(
    model: Any,
    feature_names: List[str],
    background_data: np.ndarray
) -> SHAPExplainer:
    """
    Convenience function to create and initialize a SHAP explainer.
    
    Args:
        model: Trained model
        feature_names: Feature names
        background_data: Background data for SHAP
        
    Returns:
        Initialized SHAPExplainer
    """
    explainer = SHAPExplainer(model, feature_names)
    explainer.initialize(background_data)
    return explainer


if __name__ == "__main__":
    # Test the explainability module
    print("Testing SHAP Explainability Module...")
    
    from insight.data.generator import generate_sample_dataset
    from insight.preprocessing.pipeline import DataPreprocessor
    from insight.models.intent_classifier import IntentClassifier
    from sklearn.model_selection import train_test_split
    
    # Generate and preprocess data
    df, _ = generate_sample_dataset(num_users=200, days=7)
    
    preprocessor = DataPreprocessor()
    df_processed = preprocessor.fit_transform(df)
    
    # Train classifier
    classifier = IntentClassifier()
    classifier.fit(df_processed)
    
    # Get features
    X, feature_names = preprocessor.get_feature_matrix(df_processed)
    
    # Create explainer
    explainer = SHAPExplainer(classifier.model, feature_names)
    explainer.initialize(X[:100])
    
    # Explain a prediction
    test_idx = 0
    test_instance = X[test_idx]
    test_record = df_processed.iloc[test_idx].to_dict()
    
    prediction = classifier.model.predict(test_instance.reshape(1, -1))[0]
    confidence = classifier.model.predict_proba(test_instance.reshape(1, -1)).max()
    
    explanation = explainer.explain_prediction(
        test_instance,
        test_record,
        prediction,
        confidence
    )
    
    print("\n" + explainer.format_explanation_text(explanation))
    
    # Get global feature importance
    print("\n\nGlobal Feature Importance:")
    importance = explainer.get_feature_importance_summary(X[:100])
    for feat, imp in list(importance.items())[:10]:
        print(f"  {feat}: {imp:.4f}")
