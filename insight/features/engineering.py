"""
Feature Engineering Module

Extracts and engineers features from raw activity data for
insider threat detection.
"""

import pandas as pd
import numpy as np
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta


class FeatureEngineer:
    """
    Feature engineering for insider threat detection.
    
    Extracts behavioral, temporal, and contextual features from
    user activity data.
    """
    
    def __init__(self):
        """Initialize the feature engineer."""
        self.feature_stats: Dict = {}
        self.is_fitted = False
    
    def _compute_time_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract time-based features from login times.
        
        Args:
            df: Input DataFrame with login_time column
            
        Returns:
            DataFrame with time features added
        """
        df = df.copy()
        
        if 'login_time' in df.columns:
            df['login_time'] = pd.to_datetime(df['login_time'])
            
            # Hour-based features
            df['hour_sin'] = np.sin(2 * np.pi * df['login_hour'] / 24)
            df['hour_cos'] = np.cos(2 * np.pi * df['login_hour'] / 24)
            
            # Day of week
            df['day_of_week'] = df['login_time'].dt.dayofweek
            df['is_weekend'] = (df['day_of_week'] >= 5).astype(int)
            
            # Business hours flag (9 AM - 6 PM)
            df['is_business_hours'] = (
                (df['login_hour'] >= 9) & (df['login_hour'] <= 18)
            ).astype(int)
            
            # Late night flag (10 PM - 6 AM)
            df['is_late_night'] = (
                (df['login_hour'] >= 22) | (df['login_hour'] <= 6)
            ).astype(int)
        
        return df
    
    def _compute_access_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Compute access pattern features.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with access features
        """
        df = df.copy()
        
        # File access intensity
        df['file_access_intensity'] = df['file_access_count'] / (df['tenure_days'] + 1)
        
        # Download per file access ratio
        df['download_per_file'] = df['download_volume_mb'] / (df['file_access_count'] + 1)
        
        # Cross-department access ratio
        df['cross_dept_ratio'] = df['department_access_count'] / 8  # Normalize by total depts
        
        # External communication ratio
        if 'email_external_count' in df.columns:
            df['external_comm_intensity'] = df['email_external_count'] / (df['tenure_days'] + 1) * 100
        
        return df
    
    def _compute_risk_indicators(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Compute risk indicator features.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with risk indicator features
        """
        df = df.copy()
        
        # Failed login rate
        df['failed_login_rate'] = df['failed_logins'] / 10  # Normalize
        
        # USB and after-hours combination (high risk)
        df['usb_after_hours'] = df['usb_usage'] * df['after_hours_activity']
        
        # Unusual location with high activity
        if 'vpn_unusual_location' in df.columns:
            df['unusual_location_high_activity'] = (
                df['vpn_unusual_location'] * 
                (df['file_access_count'] > df['file_access_count'].median()).astype(int)
            )
        
        # Resignation with high download
        df['resignation_high_download'] = (
            df['resignation_flag'] * 
            (df['download_volume_mb'] > df['download_volume_mb'].median()).astype(int)
        )
        
        # Role change with unusual access
        df['role_change_unusual_access'] = (
            df['recent_role_change'] * 
            (df['department_access_count'] > 1).astype(int)
        )
        
        return df
    
    def _compute_behavioral_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Compute behavioral anomaly scores.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with behavioral scores
        """
        df = df.copy()
        
        # Activity volume score (normalized)
        df['activity_volume_score'] = (
            0.3 * self._normalize(df['file_access_count']) +
            0.3 * self._normalize(df['download_volume_mb']) +
            0.2 * self._normalize(df['email_external_count']) +
            0.2 * self._normalize(df['department_access_count'])
        )
        
        # Time anomaly score
        df['time_anomaly_score'] = (
            0.5 * df['is_late_night'] +
            0.3 * df['is_weekend'] +
            0.2 * df['after_hours_activity']
        )
        
        # Access anomaly score
        df['access_anomaly_score'] = (
            0.4 * self._normalize(df['cross_dept_ratio']) +
            0.3 * df['usb_usage'] +
            0.3 * self._normalize(df['failed_login_rate'])
        )
        
        # Context risk score
        df['context_risk_score'] = (
            0.5 * df['resignation_flag'] +
            0.3 * df['recent_role_change'] +
            0.2 * df.get('vpn_unusual_location', 0)
        )
        
        # Combined behavioral score
        df['combined_behavioral_score'] = (
            0.25 * df['activity_volume_score'] +
            0.25 * df['time_anomaly_score'] +
            0.25 * df['access_anomaly_score'] +
            0.25 * df['context_risk_score']
        )
        
        return df
    
    def _compute_attack_specific_flags(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Compute attack-specific feature flags for threat detection.
        
        Detects:
        - Brute Force attacks (high failed login attempts)
        - Nmap Scan (process detection)
        - Data Exfiltration (high file access + download + usb)
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with attack flags
        """
        df = df.copy()
        
        # ========== BRUTE FORCE ATTACK DETECTION ==========
        # High failed login attempts threshold
        failed_logins_threshold = df['failed_logins'].quantile(0.85)
        df['brute_force_flag'] = (df['failed_logins'] > failed_logins_threshold).astype(int)
        
        # Brute force score (normalized)
        df['brute_force_score'] = self._normalize(df['failed_logins'])
        
        # ========== NMAP SCAN DETECTION ==========
        # Check for 'nmap' or 'scan' process indicators
        # This would be populated if process name is captured in logs
        if 'process_name' in df.columns:
            df['process_risk_flag'] = (
                df['process_name'].str.contains('nmap', case=False, na=False) |
                df['process_name'].str.contains('scan', case=False, na=False) |
                df['process_name'].str.contains('enum', case=False, na=False)
            ).astype(int)
        else:
            # Fallback: infer from access pattern anomalies
            df['process_risk_flag'] = 0
        
        # ========== DATA EXFILTRATION DETECTION ==========
        # Multiple indicators combined
        file_access_threshold = df['file_access_count'].quantile(0.80)
        download_threshold = df['download_volume_mb'].quantile(0.80)
        
        # Exfiltration flag: high file access + high download + usb
        df['exfiltration_flag'] = (
            (df['file_access_count'] > file_access_threshold) &
            (df['download_volume_mb'] > download_threshold) &
            (df['usb_usage'] > 0)
        ).astype(int)
        
        # Exfiltration score: weighted combination
        df['exfiltration_score'] = (
            0.4 * self._normalize(df['file_access_count']) +
            0.4 * self._normalize(df['download_volume_mb']) +
            0.2 * df['usb_usage']
        )
        
        # Combined attack risk
        df['attack_risk_score'] = (
            0.35 * df['brute_force_score'] +
            0.30 * df.get('process_risk_flag', 0) +
            0.35 * df['exfiltration_score']
        )
        
        return df
    
    def _normalize(self, series: pd.Series) -> pd.Series:
        """
        Normalize a series to [0, 1] range.
        
        Args:
            series: Input series
            
        Returns:
            Normalized series
        """
        min_val = series.min()
        max_val = series.max()
        
        if max_val - min_val == 0:
            return pd.Series(0.5, index=series.index)
        
        return (series - min_val) / (max_val - min_val)
    
    def _compute_user_baseline_features(
        self,
        df: pd.DataFrame,
        window_days: int = 7
    ) -> pd.DataFrame:
        """
        Compute features based on user's historical baseline.
        
        Args:
            df: Input DataFrame (should be sorted by timestamp)
            window_days: Window for computing rolling statistics
            
        Returns:
            DataFrame with baseline deviation features
        """
        df = df.copy()
        
        # Group by user and compute rolling statistics
        for col in ['file_access_count', 'download_volume_mb', 'failed_logins']:
            if col in df.columns:
                # User-specific mean
                user_means = df.groupby('user_id')[col].transform('mean')
                user_stds = df.groupby('user_id')[col].transform('std').fillna(1)
                
                # Deviation from personal baseline
                df[f'{col}_deviation'] = (df[col] - user_means) / (user_stds + 0.001)
                
                # Flag if significantly above baseline
                df[f'{col}_above_baseline'] = (df[f'{col}_deviation'] > 2).astype(int)
        
        return df
    
    def fit_transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Fit the feature engineer and transform the data.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with engineered features
        """
        # Store statistics for later use
        self.feature_stats = {
            'file_access_median': df['file_access_count'].median(),
            'download_median': df['download_volume_mb'].median(),
            'email_external_median': df.get('email_external_count', pd.Series([0])).median()
        }
        self.is_fitted = True
        
        return self.transform(df)
    
    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Transform data with feature engineering.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with engineered features
        """
        # Apply all feature engineering steps
        df = self._compute_time_features(df)
        df = self._compute_access_features(df)
        df = self._compute_risk_indicators(df)
        df = self._compute_behavioral_scores(df)
        df = self._compute_attack_specific_flags(df)
        df = self._compute_user_baseline_features(df)
        
        return df
    
    def get_engineered_feature_names(self) -> List[str]:
        """
        Get the list of engineered feature names.
        
        Returns:
            List of feature column names
        """
        return [
            # Time features
            'hour_sin', 'hour_cos', 'day_of_week', 'is_weekend',
            'is_business_hours', 'is_late_night',
            
            # Access features
            'file_access_intensity', 'download_per_file',
            'cross_dept_ratio', 'external_comm_intensity',
            
            # Risk indicators
            'failed_login_rate', 'usb_after_hours',
            'unusual_location_high_activity',
            'resignation_high_download', 'role_change_unusual_access',
            
            # Behavioral scores
            'activity_volume_score', 'time_anomaly_score',
            'access_anomaly_score', 'context_risk_score',
            'combined_behavioral_score',
            
            # Attack-specific flags
            'brute_force_flag', 'brute_force_score',
            'process_risk_flag',
            'exfiltration_flag', 'exfiltration_score',
            'attack_risk_score',
            
            # Baseline features
            'file_access_count_deviation', 'file_access_count_above_baseline',
            'download_volume_mb_deviation', 'download_volume_mb_above_baseline',
            'failed_logins_deviation', 'failed_logins_above_baseline'
        ]


def engineer_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, FeatureEngineer]:
    """
    Convenience function to engineer features.
    
    Args:
        df: Input DataFrame
        
    Returns:
        Tuple of (DataFrame with features, FeatureEngineer instance)
    """
    engineer = FeatureEngineer()
    df_engineered = engineer.fit_transform(df)
    return df_engineered, engineer


if __name__ == "__main__":
    # Test the feature engineer
    from insight.data.generator import generate_sample_dataset
    
    print("Testing Feature Engineer...")
    df, _ = generate_sample_dataset(num_users=100, days=7)
    
    engineer = FeatureEngineer()
    df_engineered = engineer.fit_transform(df)
    
    print(f"\nOriginal shape: {df.shape}")
    print(f"Engineered shape: {df_engineered.shape}")
    print(f"\nNew columns added:")
    new_cols = set(df_engineered.columns) - set(df.columns)
    for col in sorted(new_cols):
        print(f"  - {col}")
