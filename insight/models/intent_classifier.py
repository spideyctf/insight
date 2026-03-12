"""
Intent Classification Model

Implements Random Forest classifier for categorizing user intent
into Normal, Careless, Suspicious, or Malicious categories.
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import cross_val_score
import joblib
import os


class IntentClassifier:
    """
    Random Forest classifier for insider threat intent classification.
    
    Classifies user behavior into four categories:
    - Normal (0): Standard user behavior
    - Careless (1): Unintentional policy violations
    - Suspicious (2): Potentially harmful behavior
    - Malicious (3): Deliberate malicious activity
    """
    
    # Intent class labels
    INTENT_LABELS = {
        0: 'Normal',
        1: 'Careless',
        2: 'Suspicious',
        3: 'Malicious'
    }
    
    # Default features for classification
    DEFAULT_FEATURES = [
        'login_hour_scaled',
        'failed_logins_scaled',
        'file_access_count_scaled',
        'download_volume_mb_scaled',
        'department_access_count_scaled',
        'email_external_count_scaled',
        'tenure_days_scaled',
        'device_type_encoded',
        'department_encoded',
        'role_encoded',
        'access_level_encoded',
        'usb_usage',
        'after_hours_activity',
        'vpn_unusual_location',
        'resignation_flag',
        'recent_role_change'
    ]
    
    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: Optional[int] = 15,
        min_samples_split: int = 5,
        min_samples_leaf: int = 2,
        class_weight: str = 'balanced',
        random_state: int = 42,
        features: Optional[List[str]] = None
    ):
        """
        Initialize the intent classifier.
        
        Args:
            n_estimators: Number of trees in the forest
            max_depth: Maximum depth of trees
            min_samples_split: Minimum samples to split a node
            min_samples_leaf: Minimum samples in a leaf
            class_weight: Weight strategy for imbalanced classes
            random_state: Random seed for reproducibility
            features: List of features to use
        """
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.class_weight = class_weight
        self.random_state = random_state
        self.features = features or self.DEFAULT_FEATURES
        
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_split=min_samples_split,
            min_samples_leaf=min_samples_leaf,
            class_weight=class_weight,
            random_state=random_state,
            n_jobs=-1
        )
        
        self.is_fitted = False
        self.feature_importances_: Optional[Dict[str, float]] = None
        self.classes_: Optional[np.ndarray] = None
    
    def _prepare_features(self, df: pd.DataFrame) -> Tuple[np.ndarray, List[str]]:
        """
        Prepare features for the model.
        
        Args:
            df: Input DataFrame
            
        Returns:
            Tuple of (feature matrix, list of used features)
        """
        available_features = [f for f in self.features if f in df.columns]
        
        if len(available_features) == 0:
            raise ValueError(f"None of the required features found. Expected: {self.features}")
        
        X = df[available_features].values
        X = np.nan_to_num(X, nan=0.0)
        
        return X, available_features
    
    def fit(
        self,
        df: pd.DataFrame,
        target_column: str = 'intent_code'
    ) -> 'IntentClassifier':
        """
        Fit the classifier on training data.
        
        Args:
            df: Training DataFrame
            target_column: Name of the target column
            
        Returns:
            Self
        """
        X, used_features = self._prepare_features(df)
        y = df[target_column].values
        
        self.model.fit(X, y)
        self.is_fitted = True
        self.used_features_ = used_features
        self.classes_ = self.model.classes_
        
        # Store feature importances
        self.feature_importances_ = dict(zip(
            used_features,
            self.model.feature_importances_
        ))
        
        return self
    
    def predict(self, df: pd.DataFrame) -> np.ndarray:
        """
        Predict intent classes.
        
        Args:
            df: DataFrame with features
            
        Returns:
            Array of predicted intent codes
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        X, _ = self._prepare_features(df)
        return self.model.predict(X)
    
    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        """
        Get prediction probabilities for each class.
        
        Args:
            df: DataFrame with features
            
        Returns:
            Array of shape (n_samples, n_classes) with probabilities
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        X, _ = self._prepare_features(df)
        return self.model.predict_proba(X)
    
    def predict_intent(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Get detailed intent predictions with labels and confidence.
        
        Args:
            df: DataFrame with features
            
        Returns:
            DataFrame with predictions
        """
        predictions = self.predict(df)
        probabilities = self.predict_proba(df)
        
        results = pd.DataFrame({
            'user_id': df['user_id'].values,
            'intent_code': predictions,
            'intent_label': [self.INTENT_LABELS.get(p, 'Unknown') for p in predictions],
            'confidence': probabilities.max(axis=1),
            'prob_normal': probabilities[:, 0] if 0 in self.classes_ else 0,
            'prob_careless': probabilities[:, 1] if 1 in self.classes_ else 0,
            'prob_suspicious': probabilities[:, 2] if 2 in self.classes_ else 0,
            'prob_malicious': probabilities[:, 3] if 3 in self.classes_ else 0
        })
        
        return results
    
    def evaluate(
        self,
        df: pd.DataFrame,
        target_column: str = 'intent_code'
    ) -> Dict:
        """
        Evaluate the classifier on test data.
        
        Args:
            df: Test DataFrame
            target_column: Target column name
            
        Returns:
            Dictionary with evaluation metrics
        """
        y_true = df[target_column].values
        y_pred = self.predict(df)
        
        return {
            'classification_report': classification_report(
                y_true, y_pred,
                target_names=list(self.INTENT_LABELS.values()),
                output_dict=True
            ),
            'confusion_matrix': confusion_matrix(y_true, y_pred).tolist()
        }
    
    def cross_validate(
        self,
        df: pd.DataFrame,
        target_column: str = 'intent_code',
        cv: int = 5
    ) -> Dict:
        """
        Perform cross-validation.
        
        Args:
            df: DataFrame with features and target
            target_column: Target column name
            cv: Number of folds
            
        Returns:
            Dictionary with CV scores
        """
        X, _ = self._prepare_features(df)
        y = df[target_column].values
        
        scores = cross_val_score(self.model, X, y, cv=cv, scoring='f1_weighted')
        
        return {
            'cv_scores': scores.tolist(),
            'mean_score': scores.mean(),
            'std_score': scores.std()
        }
    
    def get_feature_importances(self) -> Dict[str, float]:
        """
        Get feature importances.
        
        Returns:
            Dictionary of feature -> importance
        """
        if self.feature_importances_ is None:
            raise ValueError("Feature importances not available. Fit the model first.")
        
        return dict(sorted(
            self.feature_importances_.items(),
            key=lambda x: x[1],
            reverse=True
        ))
    
    def get_top_features(self, n: int = 10) -> List[Tuple[str, float]]:
        """
        Get top N most important features.
        
        Args:
            n: Number of top features to return
            
        Returns:
            List of (feature_name, importance) tuples
        """
        importances = self.get_feature_importances()
        return list(importances.items())[:n]
    
    def save(self, path: str) -> None:
        """
        Save the fitted model to disk.
        
        Args:
            path: Path to save the model
        """
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else '.', exist_ok=True)
        joblib.dump({
            'model': self.model,
            'features': self.features,
            'used_features': self.used_features_,
            'feature_importances': self.feature_importances_,
            'classes': self.classes_,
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
        self.features = data['features']
        self.used_features_ = data['used_features']
        self.feature_importances_ = data['feature_importances']
        self.classes_ = data['classes']
        self.is_fitted = data['is_fitted']


def train_intent_classifier(
    df: pd.DataFrame,
    target_column: str = 'intent_code',
    features: Optional[List[str]] = None
) -> Tuple[IntentClassifier, Dict]:
    """
    Convenience function to train an intent classifier.
    
    Args:
        df: Training DataFrame
        target_column: Target column name
        features: Features to use
        
    Returns:
        Tuple of (trained classifier, evaluation metrics)
    """
    classifier = IntentClassifier(features=features)
    classifier.fit(df, target_column)
    
    # Cross-validate
    cv_results = classifier.cross_validate(df, target_column)
    
    return classifier, cv_results


if __name__ == "__main__":
    # Test the intent classifier
    from insight.data.generator import generate_sample_dataset
    from insight.preprocessing.pipeline import DataPreprocessor
    from sklearn.model_selection import train_test_split
    
    print("Testing Intent Classifier...")
    
    # Generate and preprocess data
    df, _ = generate_sample_dataset(num_users=500, days=14)
    
    preprocessor = DataPreprocessor()
    df_processed = preprocessor.fit_transform(df)
    
    # Split data
    train_df, test_df = train_test_split(
        df_processed, test_size=0.2, random_state=42,
        stratify=df_processed['intent_code']
    )
    
    # Train classifier
    classifier = IntentClassifier()
    classifier.fit(train_df)
    
    # Evaluate
    eval_results = classifier.evaluate(test_df)
    
    print(f"\nClassification Report:")
    for intent, metrics in eval_results['classification_report'].items():
        if isinstance(metrics, dict):
            print(f"  {intent}: F1={metrics.get('f1-score', 0):.3f}")
    
    print(f"\nTop Features:")
    for feature, importance in classifier.get_top_features(10):
        print(f"  {feature}: {importance:.3f}")
    
    # Get predictions
    predictions = classifier.predict_intent(test_df)
    print(f"\nPrediction distribution:")
    print(predictions['intent_label'].value_counts())
