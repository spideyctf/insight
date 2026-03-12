"""
Tests for the preprocessing pipeline.
"""

import pytest
import pandas as pd
import numpy as np
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from insight.data.generator import SyntheticDataGenerator
from insight.preprocessing.pipeline import DataPreprocessor, preprocess_dataset


@pytest.fixture
def sample_data():
    """Generate sample dataset for testing."""
    generator = SyntheticDataGenerator(seed=42)
    return generator.generate_dataset(num_users=50, days=7)


class TestDataPreprocessor:
    """Tests for DataPreprocessor class."""
    
    def test_initialization(self):
        """Test preprocessor initialization."""
        preprocessor = DataPreprocessor()
        assert not preprocessor.is_fitted
        assert len(preprocessor.scalers) == 0
        assert len(preprocessor.encoders) == 0
    
    def test_fit_transform(self, sample_data):
        """Test fit_transform creates expected output."""
        preprocessor = DataPreprocessor()
        df_processed = preprocessor.fit_transform(sample_data)
        
        assert preprocessor.is_fitted
        assert len(df_processed) == len(sample_data)
        
        # Check scaled columns exist
        for col in DataPreprocessor.NUMERIC_COLUMNS:
            if col in sample_data.columns:
                assert f'{col}_scaled' in df_processed.columns
        
        # Check encoded columns exist
        for col in DataPreprocessor.CATEGORICAL_COLUMNS:
            if col in sample_data.columns:
                assert f'{col}_encoded' in df_processed.columns
    
    def test_transform_without_fit(self, sample_data):
        """Test transform raises error if not fitted."""
        preprocessor = DataPreprocessor()
        
        with pytest.raises(ValueError):
            preprocessor.transform(sample_data)
    
    def test_transform_after_fit(self, sample_data):
        """Test transform works after fit."""
        preprocessor = DataPreprocessor()
        preprocessor.fit_transform(sample_data)
        
        # Transform new data
        new_data = sample_data.head(10).copy()
        df_transformed = preprocessor.transform(new_data)
        
        assert len(df_transformed) == 10
    
    def test_get_feature_matrix(self, sample_data):
        """Test feature matrix extraction."""
        preprocessor = DataPreprocessor()
        df_processed = preprocessor.fit_transform(sample_data)
        
        X, feature_names = preprocessor.get_feature_matrix(df_processed)
        
        assert isinstance(X, np.ndarray)
        assert len(feature_names) > 0
        assert X.shape[0] == len(sample_data)
        assert X.shape[1] == len(feature_names)
    
    def test_prepare_train_test_split(self, sample_data):
        """Test train/test split preparation."""
        preprocessor = DataPreprocessor()
        df_processed = preprocessor.fit_transform(sample_data)
        
        X_train, X_test, y_train, y_test, feature_names = preprocessor.prepare_train_test_split(
            df_processed, test_size=0.2
        )
        
        assert len(X_train) + len(X_test) == len(sample_data)
        assert len(y_train) == len(X_train)
        assert len(y_test) == len(X_test)
    
    def test_save_and_load(self, sample_data, tmp_path):
        """Test saving and loading preprocessor."""
        preprocessor = DataPreprocessor()
        preprocessor.fit_transform(sample_data)
        
        # Save
        save_path = str(tmp_path / "preprocessor.joblib")
        preprocessor.save(save_path)
        
        # Load
        new_preprocessor = DataPreprocessor()
        new_preprocessor.load(save_path)
        
        assert new_preprocessor.is_fitted
        assert len(new_preprocessor.scalers) == len(preprocessor.scalers)
        assert len(new_preprocessor.encoders) == len(preprocessor.encoders)


class TestPreprocessDataset:
    """Tests for preprocess_dataset convenience function."""
    
    def test_preprocess_dataset(self, sample_data):
        """Test convenience function works."""
        df_processed, preprocessor = preprocess_dataset(sample_data)
        
        assert preprocessor.is_fitted
        assert len(df_processed) == len(sample_data)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
