"""
Anomaly Detection Model

Implements Isolation Forest for detecting anomalous user behavior
patterns that may indicate insider threats.
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os


class AnomalyDetector:
    """
    Isolation Forest-based anomaly detector for insider threat detection.
    
    Identifies users whose behavior patterns deviate significantly
    from the norm.
    """
    
    # Default features for anomaly detection
    DEFAULT_FEATURES = [
        'login_hour_scaled',
        'failed_logins_scaled',
        'file_access_count_scaled',
        'download_volume_mb_scaled',
        'department_access_count_scaled',
        'usb_usage',
        'after_hours_activity',
        'vpn_unusual_location',
        'resignation_flag',
        'recent_role_change'
    ]
    
    def __init__(
        self,
        contamination: float = 0.1,
        n_estimators: int = 100,
        max_samples: str = 'auto',
        random_state: int = 42,
        features: Optional[List[str]] = None
    ):
        """
        Initialize the anomaly detector.
        
        Args:
            contamination: Expected proportion of outliers (0.0 to 0.5)
            n_estimators: Number of isolation trees
            max_samples: Number of samples to draw for each tree
            random_state: Random seed for reproducibility
            features: List of features to use (uses DEFAULT_FEATURES if None)
        """
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.random_state = random_state
        self.features = features or self.DEFAULT_FEATURES
        
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            max_samples=max_samples,
            random_state=random_state,
            n_jobs=-1
        )
        
        self.scaler = StandardScaler()
        self.is_fitted = False
        self.feature_importances_: Optional[Dict[str, float]] = None
    
    def _prepare_features(
        self,
        df: pd.DataFrame,
        fit_scaler: bool = False
    ) -> np.ndarray:
        """
        Prepare features for the model.
        
        Args:
            df: Input DataFrame
            fit_scaler: Whether to fit the scaler
            
        Returns:
            Feature matrix
        """
        # Get available features
        available_features = [f for f in self.features if f in df.columns]
        
        if len(available_features) == 0:
            raise ValueError(f"None of the required features found in DataFrame. Expected: {self.features}")
        
        X = df[available_features].values
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0)
        
        return X, available_features
    
    def fit(self, df: pd.DataFrame) -> 'AnomalyDetector':
        """
        Fit the anomaly detector on training data.
        
        Args:
            df: Training DataFrame with preprocessed features
            
        Returns:
            Self
        """
        X, used_features = self._prepare_features(df, fit_scaler=True)
        
        self.model.fit(X)
        self.is_fitted = True
        self.used_features_ = used_features
        
        # Compute feature importances (based on average path length contribution)
        self._compute_feature_importances(X)
        
        return self
    
    def _compute_feature_importances(self, X: np.ndarray) -> None:
        """
        Compute approximate feature importances.
        
        Uses the change in anomaly score when each feature is permuted.
        """
        base_scores = self.model.decision_function(X)
        importances = {}
        
        for i, feature in enumerate(self.used_features_):
            X_permuted = X.copy()
            np.random.shuffle(X_permuted[:, i])
            permuted_scores = self.model.decision_function(X_permuted)
            
            # Importance = change in score
            importances[feature] = np.mean(np.abs(base_scores - permuted_scores))
        
        # Normalize
        total = sum(importances.values())
        if total > 0:
            importances = {k: v / total for k, v in importances.items()}
        
        self.feature_importances_ = importances
    
    def predict(self, df: pd.DataFrame) -> np.ndarray:
        """
        Predict anomaly labels.
        
        Args:
            df: DataFrame with preprocessed features
            
        Returns:
            Array of predictions (1 = normal, -1 = anomaly)
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        X, _ = self._prepare_features(df)
        return self.model.predict(X)
    
    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        """
        Get anomaly probability scores.
        
        Args:
            df: DataFrame with preprocessed features
            
        Returns:
            Array of anomaly scores (higher = more anomalous)
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        X, _ = self._prepare_features(df)
        
        # decision_function returns negative scores for anomalies
        # We convert to a 0-1 probability-like score
        scores = -self.model.decision_function(X)
        
        # Normalize to 0-1 range
        min_score = scores.min()
        max_score = scores.max()
        
        if max_score - min_score > 0:
            scores = (scores - min_score) / (max_score - min_score)
        else:
            scores = np.zeros_like(scores)
        
        return scores
    
    def get_anomaly_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Get detailed anomaly analysis for each record.
        
        Args:
            df: DataFrame with preprocessed features
            
        Returns:
            DataFrame with anomaly scores and labels
        """
        predictions = self.predict(df)
        scores = self.predict_proba(df)
        
        results = pd.DataFrame({
            'user_id': df['user_id'].values,
            'anomaly_label': predictions,
            'anomaly_score': scores,
            'is_anomaly': (predictions == -1).astype(int)
        })
        
        return results
    
    def get_feature_importances(self) -> Dict[str, float]:
        """
        Get feature importances.
        
        Returns:
            Dictionary of feature -> importance
        """
        if self.feature_importances_ is None:
            raise ValueError("Feature importances not computed. Fit the model first.")
        
        return dict(sorted(
            self.feature_importances_.items(),
            key=lambda x: x[1],
            reverse=True
        ))
    
    def save(self, path: str) -> None:
        """
        Save the fitted model to disk.
        
        Args:
            path: Path to save the model
        """
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else '.', exist_ok=True)
        joblib.dump({
            'model': self.model,
            'scaler': self.scaler,
            'features': self.features,
            'used_features': self.used_features_,
            'feature_importances': self.feature_importances_,
            'is_fitted': self.is_fitted
        }, path)
    
    def load(self, path: str) -> None:
        """
        Load a fitted model from disk.
        
        Args:
            path: Path to the saved model
        """
        data = joblib.load(path)
        self.model = data['model']
        self.scaler = data['scaler']
        self.features = data['features']
        self.used_features_ = data['used_features']
        self.feature_importances_ = data['feature_importances']
        self.is_fitted = data['is_fitted']


def train_anomaly_detector(
    df: pd.DataFrame,
    contamination: float = 0.1,
    features: Optional[List[str]] = None
) -> Tuple[AnomalyDetector, pd.DataFrame]:
    """
    Convenience function to train an anomaly detector.
    
    Args:
        df: Training DataFrame
        contamination: Expected outlier proportion
        features: Features to use
        
    Returns:
        Tuple of (trained detector, anomaly scores DataFrame)
    """
    detector = AnomalyDetector(
        contamination=contamination,
        features=features
    )
    
    detector.fit(df)
    scores = detector.get_anomaly_scores(df)
    
    return detector, scores


if __name__ == "__main__":
    # Test the anomaly detector
    from insight.data.generator import generate_sample_dataset
    from insight.preprocessing.pipeline import DataPreprocessor
    
    print("Testing Anomaly Detector...")
    
    # Generate and preprocess data
    df, _ = generate_sample_dataset(num_users=200, days=14)
    
    preprocessor = DataPreprocessor()
    df_processed = preprocessor.fit_transform(df)
    
    # Train anomaly detector
    detector = AnomalyDetector(contamination=0.15)
    detector.fit(df_processed)
    
    # Get predictions
    scores = detector.get_anomaly_scores(df_processed)
    
    print(f"\nTotal records: {len(scores)}")
    print(f"Anomalies detected: {scores['is_anomaly'].sum()}")
    print(f"Anomaly rate: {scores['is_anomaly'].mean():.2%}")
    
    print(f"\nFeature Importances:")
    for feature, importance in detector.get_feature_importances().items():
        print(f"  {feature}: {importance:.3f}")
