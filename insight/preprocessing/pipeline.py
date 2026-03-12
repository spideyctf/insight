"""
Data Preprocessing Pipeline

Handles data cleaning, normalization, encoding, and preparation
for the ML models.
"""

import pandas as pd
import numpy as np
from typing import Dict, List, Optional, Tuple
from sklearn.preprocessing import StandardScaler, LabelEncoder, MinMaxScaler
from sklearn.model_selection import train_test_split
import joblib
import os


class DataPreprocessor:
    """
    Comprehensive data preprocessing pipeline for insider threat detection.
    """
    
    # Columns that require scaling
    NUMERIC_COLUMNS = [
        'login_hour', 'failed_logins', 'file_access_count', 
        'download_volume_mb', 'department_access_count',
        'email_external_count', 'tenure_days'
    ]
    
    # Columns that require encoding
    CATEGORICAL_COLUMNS = [
        'device_type', 'department', 'role', 'access_level'
    ]
    
    # Binary columns (no transformation needed)
    BINARY_COLUMNS = [
        'usb_usage', 'after_hours_activity', 'vpn_unusual_location',
        'resignation_flag', 'recent_role_change'
    ]
    
    # Target columns
    TARGET_COLUMNS = ['intent', 'intent_code']
    
    def __init__(self):
        """Initialize the preprocessor with empty transformers."""
        self.scalers: Dict[str, StandardScaler] = {}
        self.encoders: Dict[str, LabelEncoder] = {}
        self.is_fitted = False
        self.feature_columns: List[str] = []
        
    def _validate_dataframe(self, df: pd.DataFrame) -> None:
        """Validate that required columns exist."""
        required_cols = self.NUMERIC_COLUMNS + self.CATEGORICAL_COLUMNS + self.BINARY_COLUMNS
        missing = set(required_cols) - set(df.columns)
        if missing:
            raise ValueError(f"Missing required columns: {missing}")
    
    def _handle_missing_values(self, df: pd.DataFrame) -> pd.DataFrame:
        """Handle missing values in the dataset."""
        df = df.copy()
        
        # Numeric columns: fill with median
        for col in self.NUMERIC_COLUMNS:
            if col in df.columns:
                df[col] = df[col].fillna(df[col].median())
        
        # Categorical columns: fill with mode
        for col in self.CATEGORICAL_COLUMNS:
            if col in df.columns:
                df[col] = df[col].fillna(df[col].mode()[0] if not df[col].mode().empty else 'Unknown')
        
        # Binary columns: fill with 0
        for col in self.BINARY_COLUMNS:
            if col in df.columns:
                df[col] = df[col].fillna(0).astype(int)
        
        return df
    
    def _remove_outliers(
        self,
        df: pd.DataFrame,
        columns: List[str],
        n_std: float = 3.0
    ) -> pd.DataFrame:
        """
        Remove outliers using z-score method.
        
        Args:
            df: Input DataFrame
            columns: Columns to check for outliers
            n_std: Number of standard deviations for threshold
            
        Returns:
            DataFrame with outliers removed
        """
        df = df.copy()
        
        for col in columns:
            if col in df.columns:
                mean = df[col].mean()
                std = df[col].std()
                df = df[np.abs(df[col] - mean) <= n_std * std]
        
        return df
    
    def _scale_numeric_columns(
        self,
        df: pd.DataFrame,
        fit: bool = True
    ) -> pd.DataFrame:
        """
        Scale numeric columns using StandardScaler.
        
        Args:
            df: Input DataFrame
            fit: Whether to fit the scalers (True for training data)
            
        Returns:
            DataFrame with scaled numeric columns
        """
        df = df.copy()
        
        for col in self.NUMERIC_COLUMNS:
            if col in df.columns:
                if fit:
                    self.scalers[col] = StandardScaler()
                    df[f'{col}_scaled'] = self.scalers[col].fit_transform(
                        df[[col]]
                    )
                else:
                    if col in self.scalers:
                        df[f'{col}_scaled'] = self.scalers[col].transform(
                            df[[col]]
                        )
                    else:
                        raise ValueError(f"Scaler not fitted for column: {col}")
        
        return df
    
    def _encode_categorical_columns(
        self,
        df: pd.DataFrame,
        fit: bool = True
    ) -> pd.DataFrame:
        """
        Encode categorical columns using LabelEncoder.
        
        Args:
            df: Input DataFrame
            fit: Whether to fit the encoders (True for training data)
            
        Returns:
            DataFrame with encoded categorical columns
        """
        df = df.copy()
        
        for col in self.CATEGORICAL_COLUMNS:
            if col in df.columns:
                if fit:
                    self.encoders[col] = LabelEncoder()
                    df[f'{col}_encoded'] = self.encoders[col].fit_transform(
                        df[col].astype(str)
                    )
                else:
                    if col in self.encoders:
                        # Handle unseen labels
                        le = self.encoders[col]
                        df[f'{col}_encoded'] = df[col].astype(str).apply(
                            lambda x: le.transform([x])[0] 
                            if x in le.classes_ 
                            else -1
                        )
                    else:
                        raise ValueError(f"Encoder not fitted for column: {col}")
        
        return df
    
    def fit_transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Fit the preprocessor and transform the data.
        
        Args:
            df: Input DataFrame (training data)
            
        Returns:
            Preprocessed DataFrame
        """
        self._validate_dataframe(df)
        
        # Handle missing values
        df = self._handle_missing_values(df)
        
        # Scale numeric columns
        df = self._scale_numeric_columns(df, fit=True)
        
        # Encode categorical columns
        df = self._encode_categorical_columns(df, fit=True)
        
        self.is_fitted = True
        
        # Store feature columns for later use
        self.feature_columns = (
            [f'{col}_scaled' for col in self.NUMERIC_COLUMNS if col in df.columns] +
            [f'{col}_encoded' for col in self.CATEGORICAL_COLUMNS if col in df.columns] +
            [col for col in self.BINARY_COLUMNS if col in df.columns]
        )
        
        return df
    
    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Transform new data using fitted preprocessor.
        
        Args:
            df: Input DataFrame (new data)
            
        Returns:
            Preprocessed DataFrame
        """
        if not self.is_fitted:
            raise ValueError("Preprocessor not fitted. Call fit_transform first.")
        
        self._validate_dataframe(df)
        
        # Handle missing values
        df = self._handle_missing_values(df)
        
        # Scale numeric columns
        df = self._scale_numeric_columns(df, fit=False)
        
        # Encode categorical columns
        df = self._encode_categorical_columns(df, fit=False)
        
        return df
    
    def get_feature_matrix(
        self,
        df: pd.DataFrame
    ) -> Tuple[np.ndarray, List[str]]:
        """
        Extract the feature matrix for ML models.
        
        Args:
            df: Preprocessed DataFrame
            
        Returns:
            Tuple of (feature matrix, feature names)
        """
        available_features = [col for col in self.feature_columns if col in df.columns]
        X = df[available_features].values
        return X, available_features
    
    def get_feature_names(self) -> List[str]:
        """Get the list of feature column names."""
        return self.feature_columns
    
    def prepare_train_test_split(
        self,
        df: pd.DataFrame,
        target_column: str = 'intent_code',
        test_size: float = 0.2,
        random_state: int = 42
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, List[str]]:
        """
        Prepare train/test split from preprocessed data.
        
        Args:
            df: Preprocessed DataFrame
            target_column: Name of target column
            test_size: Proportion for test set
            random_state: Random seed
            
        Returns:
            Tuple of (X_train, X_test, y_train, y_test, feature_names)
        """
        X, feature_names = self.get_feature_matrix(df)
        y = df[target_column].values
        
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        
        return X_train, X_test, y_train, y_test, feature_names
    
    def save(self, path: str) -> None:
        """
        Save the fitted preprocessor to disk.
        
        Args:
            path: Path to save the preprocessor
        """
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else '.', exist_ok=True)
        joblib.dump({
            'scalers': self.scalers,
            'encoders': self.encoders,
            'feature_columns': self.feature_columns,
            'is_fitted': self.is_fitted
        }, path)
    
    def load(self, path: str) -> None:
        """
        Load a fitted preprocessor from disk.
        
        Args:
            path: Path to the saved preprocessor
        """
        data = joblib.load(path)
        self.scalers = data['scalers']
        self.encoders = data['encoders']
        self.feature_columns = data['feature_columns']
        self.is_fitted = data['is_fitted']


def preprocess_dataset(
    df: pd.DataFrame,
    preprocessor: Optional[DataPreprocessor] = None,
    fit: bool = True
) -> Tuple[pd.DataFrame, DataPreprocessor]:
    """
    Convenience function to preprocess a dataset.
    
    Args:
        df: Input DataFrame
        preprocessor: Optional existing preprocessor
        fit: Whether to fit the preprocessor
        
    Returns:
        Tuple of (preprocessed DataFrame, preprocessor)
    """
    if preprocessor is None:
        preprocessor = DataPreprocessor()
    
    if fit:
        df_processed = preprocessor.fit_transform(df)
    else:
        df_processed = preprocessor.transform(df)
    
    return df_processed, preprocessor


if __name__ == "__main__":
    # Test the preprocessor
    from insight.data.generator import generate_sample_dataset
    
    print("Testing Data Preprocessor...")
    df, _ = generate_sample_dataset(num_users=100, days=7)
    
    preprocessor = DataPreprocessor()
    df_processed = preprocessor.fit_transform(df)
    
    print(f"\nOriginal shape: {df.shape}")
    print(f"Processed shape: {df_processed.shape}")
    print(f"\nFeature columns: {len(preprocessor.get_feature_names())}")
    print(f"Features: {preprocessor.get_feature_names()}")
    
    X, feature_names = preprocessor.get_feature_matrix(df_processed)
    print(f"\nFeature matrix shape: {X.shape}")
