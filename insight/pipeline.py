"""
InSight Pipeline Orchestrator

Main module that orchestrates the complete insider threat detection pipeline,
from data generation through risk assessment and explanation.
"""

import os
import pandas as pd
import numpy as np
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from dataclasses import dataclass, asdict
import json


@dataclass
class PipelineConfig:
    """Configuration for the InSight pipeline."""
    num_users: int = 500
    days: int = 30
    contamination: float = 0.1
    risk_threshold: float = 50.0
    output_dir: str = "insight/output"
    model_dir: str = "insight/models/saved"
    random_state: int = 42


@dataclass 
class PipelineResult:
    """Result container for pipeline execution."""
    total_users: int
    total_records: int
    high_risk_count: int
    critical_count: int
    intent_distribution: Dict[str, int]
    risk_distribution: Dict[str, int]
    top_risk_users: List[Dict]
    feature_importance: Dict[str, float]
    execution_time: float
    timestamp: str


@dataclass
class RealtimeResult:
    """Result container for real-time event processing."""
    user_id: str
    risk_score: float
    risk_level: str
    intent: str
    intent_confidence: float
    alert: bool
    severity: str
    anomaly_score: float
    explanation: List[str]
    attack_indicators: Dict[str, bool]
    timestamp: str


class InsightPipeline:
    """
    Complete InSight pipeline orchestrator.
    
    Manages the end-to-end flow of:
    1. Data generation/loading
    2. Preprocessing
    3. Feature engineering
    4. Anomaly detection
    5. Intent classification
    6. Risk scoring
    7. Explanation generation
    """
    
    def __init__(self, config: Optional[PipelineConfig] = None):
        """
        Initialize the pipeline.
        
        Args:
            config: Pipeline configuration
        """
        self.config = config or PipelineConfig()
        
        # Pipeline components
        self.data_generator = None
        self.preprocessor = None
        self.feature_engineer = None
        self.anomaly_detector = None
        self.intent_classifier = None
        self.risk_engine = None
        self.explainer = None
        
        # Data containers
        self.raw_data: Optional[pd.DataFrame] = None
        self.processed_data: Optional[pd.DataFrame] = None
        self.anomaly_scores: Optional[pd.DataFrame] = None
        self.intent_predictions: Optional[pd.DataFrame] = None
        self.risk_scores: Optional[pd.DataFrame] = None
        
        self.is_trained = False
    
    def generate_data(self) -> pd.DataFrame:
        """Generate synthetic enterprise data."""
        from insight.data.generator import SyntheticDataGenerator
        
        print(f"Generating synthetic data for {self.config.num_users} users over {self.config.days} days...")
        
        self.data_generator = SyntheticDataGenerator(seed=self.config.random_state)
        self.raw_data = self.data_generator.generate_dataset(
            num_users=self.config.num_users,
            days=self.config.days
        )
        
        print(f"Generated {len(self.raw_data)} activity records")
        return self.raw_data
    
    def load_data(self, filepath: str) -> pd.DataFrame:
        """Load data from file."""
        print(f"Loading data from {filepath}...")
        
        if filepath.endswith('.csv'):
            self.raw_data = pd.read_csv(filepath)
        elif filepath.endswith('.parquet'):
            self.raw_data = pd.read_parquet(filepath)
        else:
            raise ValueError(f"Unsupported file format: {filepath}")
        
        print(f"Loaded {len(self.raw_data)} records")
        return self.raw_data
    
    def preprocess(self) -> pd.DataFrame:
        """Preprocess the raw data."""
        from insight.preprocessing.pipeline import DataPreprocessor
        
        if self.raw_data is None:
            raise ValueError("No data available. Call generate_data() or load_data() first.")
        
        print("Preprocessing data...")
        
        self.preprocessor = DataPreprocessor()
        self.processed_data = self.preprocessor.fit_transform(self.raw_data)
        
        print(f"Preprocessed data shape: {self.processed_data.shape}")
        return self.processed_data
    
    def engineer_features(self) -> pd.DataFrame:
        """Apply feature engineering."""
        from insight.features.engineering import FeatureEngineer
        
        if self.processed_data is None:
            raise ValueError("No processed data available. Call preprocess() first.")
        
        print("Engineering features...")
        
        self.feature_engineer = FeatureEngineer()
        self.processed_data = self.feature_engineer.fit_transform(self.processed_data)
        
        new_features = self.feature_engineer.get_engineered_feature_names()
        print(f"Added {len(new_features)} engineered features")
        
        return self.processed_data
    
    def detect_anomalies(self) -> pd.DataFrame:
        """Run anomaly detection."""
        from insight.models.anomaly_detector import AnomalyDetector
        
        if self.processed_data is None:
            raise ValueError("No processed data available.")
        
        print("Detecting anomalies...")
        
        self.anomaly_detector = AnomalyDetector(
            contamination=self.config.contamination
        )
        self.anomaly_detector.fit(self.processed_data)
        self.anomaly_scores = self.anomaly_detector.get_anomaly_scores(self.processed_data)
        
        anomaly_count = self.anomaly_scores['is_anomaly'].sum()
        print(f"Detected {anomaly_count} anomalies ({anomaly_count/len(self.anomaly_scores):.1%})")
        
        return self.anomaly_scores
    
    def classify_intent(self) -> pd.DataFrame:
        """Run intent classification."""
        from insight.models.intent_classifier import IntentClassifier
        
        if self.processed_data is None:
            raise ValueError("No processed data available.")
        
        print("Classifying user intent...")
        
        self.intent_classifier = IntentClassifier()
        self.intent_classifier.fit(self.processed_data)
        self.intent_predictions = self.intent_classifier.predict_intent(self.processed_data)
        
        print("Intent distribution:")
        for intent, count in self.intent_predictions['intent_label'].value_counts().items():
            print(f"  {intent}: {count} ({count/len(self.intent_predictions):.1%})")
        
        return self.intent_predictions
    
    def compute_risk_scores(self) -> pd.DataFrame:
        """Compute risk scores."""
        from insight.scoring.risk_engine import RiskScoringEngine
        
        if self.anomaly_scores is None or self.intent_predictions is None:
            raise ValueError("Run anomaly detection and intent classification first.")
        
        print("Computing risk scores...")
        
        self.risk_engine = RiskScoringEngine()
        self.risk_scores = self.risk_engine.score_dataframe(
            self.processed_data,
            self.anomaly_scores,
            self.intent_predictions
        )
        
        # Merge with original data
        self.risk_scores = self.risk_scores.merge(
            self.processed_data[['user_id', 'department', 'role', 'access_level']].drop_duplicates(),
            on='user_id',
            how='left'
        )
        
        print("Risk level distribution:")
        for level, count in self.risk_scores['risk_level'].value_counts().items():
            print(f"  {level}: {count}")
        
        return self.risk_scores
    
    def initialize_explainer(self) -> None:
        """Initialize the SHAP explainer."""
        from insight.explainability.shap_explainer import SHAPExplainer
        
        if self.intent_classifier is None or self.preprocessor is None:
            raise ValueError("Train models first.")
        
        print("Initializing explainer...")
        
        X, feature_names = self.preprocessor.get_feature_matrix(self.processed_data)
        
        self.explainer = SHAPExplainer(
            self.intent_classifier.model,
            feature_names
        )
        self.explainer.initialize(X[:100])
        
        print("Explainer initialized")
    
    def get_user_explanation(self, user_id: str) -> Dict:
        """
        Get explanation for a specific user.
        
        Args:
            user_id: User identifier
            
        Returns:
            Dictionary with explanation details
        """
        if self.explainer is None:
            self.initialize_explainer()
        
        # Get user data
        user_mask = self.processed_data['user_id'] == user_id
        if not user_mask.any():
            raise ValueError(f"User {user_id} not found")
        
        user_data = self.processed_data[user_mask].iloc[0]
        user_record = user_data.to_dict()
        
        X, feature_names = self.preprocessor.get_feature_matrix(
            self.processed_data[user_mask]
        )
        
        # Get predictions
        prediction = self.intent_classifier.model.predict(X)[0]
        confidence = self.intent_classifier.model.predict_proba(X).max()
        
        # Generate explanation
        explanation = self.explainer.explain_prediction(
            X[0],
            user_record,
            prediction,
            confidence
        )
        
        # Get risk score
        risk_data = self.risk_scores[self.risk_scores['user_id'] == user_id]
        if len(risk_data) > 0:
            risk_score = risk_data['risk_score'].iloc[0]
            risk_level = risk_data['risk_level'].iloc[0]
        else:
            risk_score = 0
            risk_level = 'Unknown'
        
        return {
            'user_id': user_id,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'intent': explanation.prediction,
            'confidence': confidence,
            'explanation': self.explainer.format_explanation_text(explanation),
            'top_factors': [
                {'factor': f.human_readable, 'impact': f.contribution}
                for f in explanation.top_features
            ]
        }
    
    def run_realtime(self, log_event: Dict) -> RealtimeResult:
        """
        Process a single log event in real-time.
        
        Performs end-to-end processing: preprocess → feature engineering →
        anomaly detection → intent classification → risk scoring → explanation.
        
        Args:
            log_event: Dictionary with user activity data
                Expected keys: user_id, login_hour, failed_logins, device_type,
                file_access_count, usb_usage, download_volume_mb, 
                department_access_count, email_external_count, department, role,
                access_level, tenure_days, resignation_flag, recent_role_change,
                after_hours_activity, vpn_unusual_location
        
        Returns:
            RealtimeResult with risk assessment and explanation
        """
        from datetime import datetime
        
        if not self.is_trained:
            raise ValueError(
                "Models not trained. Call run_full_pipeline() or load_models() first."
            )
        
        try:
            # Create DataFrame from single event
            df_event = pd.DataFrame([log_event])
            
            # ========== PREPROCESSING ==========
            df_processed = self.preprocessor.transform(df_event)
            
            # ========== FEATURE ENGINEERING ==========
            df_features = self.feature_engineer.transform(df_processed)
            
            # Get required columns for models
            feature_matrix, used_features = self._get_feature_matrix_for_models(df_features)
            
            # ========== ANOMALY DETECTION ==========
            anomaly_pred = self.anomaly_detector.predict(df_features)
            anomaly_score = self.anomaly_detector.predict_proba(df_features)
            is_anomaly = anomaly_pred[0] == -1
            
            # ========== INTENT CLASSIFICATION ==========
            intent_pred = self.intent_classifier.predict(df_features)[0]
            intent_proba = self.intent_classifier.predict_proba(df_features)[0]
            intent_confidence = intent_proba.max()
            intent_label = self.intent_classifier.INTENT_LABELS.get(
                intent_pred, "Unknown"
            )
            
            # ========== RISK SCORING ==========
            risk_assessment = self.risk_engine.compute_risk(
                df_features.iloc[0],
                anomaly_score[0],
                intent_pred,
                intent_confidence
            )
            
            risk_score = risk_assessment.risk_score
            risk_level = risk_assessment.risk_level
            
            # ========== ALERT LOGIC ==========
            alert = risk_score > 75
            severity = "CRITICAL" if risk_score > 85 else "HIGH" if risk_score > 75 else "MEDIUM"
            
            # ========== ATTACK DETECTION ==========
            attack_indicators = {
                'brute_force': int(df_features.iloc[0].get('brute_force_flag', 0)) == 1,
                'process_scan': int(df_features.iloc[0].get('process_risk_flag', 0)) == 1,
                'exfiltration': int(df_features.iloc[0].get('exfiltration_flag', 0)) == 1,
                'anomaly': is_anomaly
            }
            
            # ========== EXPLANATION GENERATION ==========
            explanation_texts = []
            
            # Add risk factors
            if df_features.iloc[0].get('brute_force_flag', 0) > 0:
                explanation_texts.append(f"High failed login attempts detected (count: {log_event.get('failed_logins', 0)})")
            
            if df_features.iloc[0].get('exfiltration_flag', 0) > 0:
                explanation_texts.append(f"Potential data exfiltration: high file access ({log_event.get('file_access_count', 0)}) + high downloads ({log_event.get('download_volume_mb', 0)} MB) + USB usage")
            
            if df_features.iloc[0].get('process_risk_flag', 0) > 0:
                explanation_texts.append("Suspicious process detected (nmap/scan)")
            
            if is_anomaly:
                explanation_texts.append("Behavior pattern deviates from user's baseline")
            
            if log_event.get('usb_usage', 0) > 0:
                explanation_texts.append("USB device usage detected")
            
            if log_event.get('after_hours_activity', 0) > 0:
                explanation_texts.append("Activity detected outside business hours")
            
            if log_event.get('resignation_flag', 0) > 0:
                explanation_texts.append("User has submitted resignation")
            
            if log_event.get('recent_role_change', 0) > 0:
                explanation_texts.append("Recent role change detected")
            
            # If no specific factors, add general explanation
            if not explanation_texts:
                explanation_texts.append(
                    f"Risk classification based on {intent_label} behavior pattern"
                )
            
            # ========== COMPILE RESULT ==========
            result = RealtimeResult(
                user_id=log_event.get('user_id', 'unknown'),
                risk_score=float(risk_score),
                risk_level=risk_level,
                intent=intent_label,
                intent_confidence=float(intent_confidence),
                alert=alert,
                severity=severity,
                anomaly_score=float(anomaly_score[0]),
                explanation=explanation_texts,
                attack_indicators=attack_indicators,
                timestamp=datetime.now().isoformat()
            )
            
            return result
            
        except Exception as e:
            print(f"Error processing real-time event: {str(e)}")
            raise
    
    def _get_feature_matrix_for_models(
        self, 
        df: pd.DataFrame
    ) -> Tuple[np.ndarray, List[str]]:
        """
        Extract feature matrix for model prediction.
        
        Args:
            df: Processed feature DataFrame
            
        Returns:
            Tuple of (feature matrix, feature names)
        """
        # Use the features from anomaly detector
        available_features = [
            f for f in self.anomaly_detector.features 
            if f in df.columns
        ]
        
        X = df[available_features].values
        X = np.nan_to_num(X, nan=0.0)
        
        return X, available_features
    
    def run_full_pipeline(self) -> PipelineResult:
        """
        Run the complete pipeline end-to-end.
        
        Returns:
            PipelineResult with summary statistics
        """
        import time
        start_time = time.time()
        
        print("\n" + "="*60)
        print("InSight - Insider Threat Detection Pipeline")
        print("="*60 + "\n")
        
        # Execute pipeline stages
        self.generate_data()
        self.preprocess()
        self.engineer_features()
        self.detect_anomalies()
        self.classify_intent()
        self.compute_risk_scores()
        self.initialize_explainer()
        
        self.is_trained = True
        
        # Compile results
        execution_time = time.time() - start_time
        
        high_risk = self.risk_scores[self.risk_scores['risk_score'] >= self.config.risk_threshold]
        critical = self.risk_scores[self.risk_scores['risk_level'] == 'Critical']
        
        result = PipelineResult(
            total_users=self.config.num_users,
            total_records=len(self.raw_data),
            high_risk_count=len(high_risk),
            critical_count=len(critical),
            intent_distribution=self.intent_predictions['intent_label'].value_counts().to_dict(),
            risk_distribution=self.risk_scores['risk_level'].value_counts().to_dict(),
            top_risk_users=high_risk.nlargest(10, 'risk_score').to_dict('records'),
            feature_importance=self.intent_classifier.get_feature_importances(),
            execution_time=execution_time,
            timestamp=datetime.now().isoformat()
        )
        
        print("\n" + "="*60)
        print("Pipeline Execution Complete")
        print("="*60)
        print(f"\nExecution Time: {execution_time:.2f} seconds")
        print(f"Total Records Processed: {result.total_records}")
        print(f"High Risk Users: {result.high_risk_count}")
        print(f"Critical Risk Users: {result.critical_count}")
        
        return result
    
    def get_high_risk_users(self, threshold: float = None) -> pd.DataFrame:
        """
        Get users above risk threshold.
        
        Args:
            threshold: Risk score threshold (uses config default if None)
            
        Returns:
            DataFrame of high-risk users
        """
        threshold = threshold or self.config.risk_threshold
        return self.risk_scores[
            self.risk_scores['risk_score'] >= threshold
        ].sort_values('risk_score', ascending=False)
    
    def generate_dashboard(self, output_path: str = None) -> str:
        """
        Generate an HTML dashboard.
        
        Args:
            output_path: Output file path
            
        Returns:
            Path to generated dashboard
        """
        from insight.dashboard.dashboard import save_dashboard
        
        if not self.is_trained:
            raise ValueError("Pipeline not run. Call run_full_pipeline() first.")
        
        output_path = output_path or os.path.join(
            self.config.output_dir,
            'dashboard.html'
        )
        
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else '.', exist_ok=True)
        
        high_risk = self.get_high_risk_users().head(20).to_dict('records')
        
        save_dashboard(
            output_path,
            self.risk_scores['risk_level'].value_counts().to_dict(),
            self.intent_predictions['intent_label'].value_counts().to_dict(),
            high_risk,
            self.intent_classifier.get_feature_importances()
        )
        
        print(f"Dashboard saved to: {output_path}")
        return output_path
    
    def save_results(self, output_dir: str = None) -> Dict[str, str]:
        """
        Save all results to files.
        
        Args:
            output_dir: Output directory
            
        Returns:
            Dictionary of output file paths
        """
        output_dir = output_dir or self.config.output_dir
        os.makedirs(output_dir, exist_ok=True)
        
        paths = {}
        
        # Save risk scores
        risk_path = os.path.join(output_dir, 'risk_scores.csv')
        self.risk_scores.to_csv(risk_path, index=False)
        paths['risk_scores'] = risk_path
        
        # Save high-risk users
        high_risk_path = os.path.join(output_dir, 'high_risk_users.csv')
        self.get_high_risk_users().to_csv(high_risk_path, index=False)
        paths['high_risk_users'] = high_risk_path
        
        # Save feature importance
        importance_path = os.path.join(output_dir, 'feature_importance.json')
        with open(importance_path, 'w') as f:
            json.dump(self.intent_classifier.get_feature_importances(), f, indent=2)
        paths['feature_importance'] = importance_path
        
        print(f"Results saved to: {output_dir}")
        return paths
    
    def save_models(self, model_dir: str = None) -> Dict[str, str]:
        """
        Save trained models.
        
        Args:
            model_dir: Model output directory
            
        Returns:
            Dictionary of model file paths
        """
        model_dir = model_dir or self.config.model_dir
        os.makedirs(model_dir, exist_ok=True)
        
        paths = {}
        
        # Save preprocessor
        preprocessor_path = os.path.join(model_dir, 'preprocessor.joblib')
        self.preprocessor.save(preprocessor_path)
        paths['preprocessor'] = preprocessor_path
        
        # Save anomaly detector
        anomaly_path = os.path.join(model_dir, 'anomaly_detector.joblib')
        self.anomaly_detector.save(anomaly_path)
        paths['anomaly_detector'] = anomaly_path
        
        # Save intent classifier
        classifier_path = os.path.join(model_dir, 'intent_classifier.joblib')
        self.intent_classifier.save(classifier_path)
        paths['intent_classifier'] = classifier_path
        
        print(f"Models saved to: {model_dir}")
        return paths


def run_insight_pipeline(
    num_users: int = 500,
    days: int = 30,
    output_dir: str = "insight/output"
) -> Tuple[InsightPipeline, PipelineResult]:
    """
    Convenience function to run the full InSight pipeline.
    
    Args:
        num_users: Number of users to simulate
        days: Number of days to simulate
        output_dir: Output directory
        
    Returns:
        Tuple of (pipeline, result)
    """
    config = PipelineConfig(
        num_users=num_users,
        days=days,
        output_dir=output_dir
    )
    
    pipeline = InsightPipeline(config)
    result = pipeline.run_full_pipeline()
    
    return pipeline, result


if __name__ == "__main__":
    # Run demo
    pipeline, result = run_insight_pipeline(num_users=200, days=14)
    
    # Show sample explanations
    print("\n" + "="*60)
    print("Sample User Explanations")
    print("="*60)
    
    high_risk = pipeline.get_high_risk_users().head(3)
    
    for _, user in high_risk.iterrows():
        user_id = user['user_id']
        explanation = pipeline.get_user_explanation(user_id)
        
        print(f"\n{explanation['explanation']}")
        print("-" * 40)
    
    # Save results
    pipeline.save_results()
    pipeline.generate_dashboard()
