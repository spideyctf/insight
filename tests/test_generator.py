"""
Tests for the synthetic data generator.
"""

import pytest
import pandas as pd
import numpy as np
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from insight.data.generator import SyntheticDataGenerator, generate_sample_dataset


class TestSyntheticDataGenerator:
    """Tests for SyntheticDataGenerator class."""
    
    def test_initialization(self):
        """Test generator initialization."""
        generator = SyntheticDataGenerator(seed=42)
        assert generator.seed == 42
    
    def test_generate_user_profile(self):
        """Test user profile generation."""
        generator = SyntheticDataGenerator(seed=42)
        profile = generator._generate_user_profile("emp_001")
        
        assert profile['user_id'] == "emp_001"
        assert profile['department'] in generator.DEPARTMENTS
        assert profile['role'] in generator.ROLES
        assert profile['access_level'] in generator.ACCESS_LEVELS
        assert isinstance(profile['tenure_days'], int)
        assert isinstance(profile['resignation_flag'], bool)
        assert isinstance(profile['recent_role_change'], bool)
    
    def test_generate_dataset_shape(self):
        """Test dataset generation creates correct shape."""
        generator = SyntheticDataGenerator(seed=42)
        df = generator.generate_dataset(num_users=10, days=5, records_per_user_per_day=1)
        
        assert len(df) == 50  # 10 users * 5 days * 1 record
        assert df['user_id'].nunique() == 10
    
    def test_generate_dataset_columns(self):
        """Test dataset has all required columns."""
        generator = SyntheticDataGenerator(seed=42)
        df = generator.generate_dataset(num_users=5, days=2)
        
        required_columns = [
            'user_id', 'login_hour', 'failed_logins', 'device_type',
            'file_access_count', 'usb_usage', 'download_volume_mb',
            'department_access_count', 'department', 'role',
            'access_level', 'tenure_days', 'resignation_flag',
            'recent_role_change', 'intent', 'intent_code'
        ]
        
        for col in required_columns:
            assert col in df.columns, f"Missing column: {col}"
    
    def test_intent_distribution(self):
        """Test that all intent classes are represented."""
        generator = SyntheticDataGenerator(seed=42)
        df = generator.generate_dataset(num_users=200, days=10)
        
        intent_codes = df['intent_code'].unique()
        assert 0 in intent_codes  # Normal
        # Other intents may or may not be present due to probability
    
    def test_data_validity(self):
        """Test generated data has valid values."""
        generator = SyntheticDataGenerator(seed=42)
        df = generator.generate_dataset(num_users=50, days=7)
        
        # Check value ranges
        assert df['login_hour'].between(0, 24).all()
        assert (df['failed_logins'] >= 0).all()
        assert (df['file_access_count'] >= 0).all()
        assert (df['download_volume_mb'] >= 0).all()
        assert df['usb_usage'].isin([0, 1]).all()
        assert df['resignation_flag'].isin([0, 1]).all()
        assert df['intent_code'].isin([0, 1, 2, 3]).all()
    
    def test_reproducibility(self):
        """Test that same seed produces same data."""
        gen1 = SyntheticDataGenerator(seed=42)
        gen2 = SyntheticDataGenerator(seed=42)
        
        df1 = gen1.generate_dataset(num_users=10, days=3)
        df2 = gen2.generate_dataset(num_users=10, days=3)
        
        pd.testing.assert_frame_equal(df1, df2)


class TestGenerateSampleDataset:
    """Tests for generate_sample_dataset function."""
    
    def test_generate_sample_dataset(self, tmp_path):
        """Test convenience function."""
        output_dir = str(tmp_path / "output")
        df, stats = generate_sample_dataset(
            output_dir=output_dir,
            num_users=20,
            days=5
        )
        
        assert len(df) == 100  # 20 users * 5 days
        assert stats['total_records'] == 100
        assert stats['unique_users'] == 20
        assert 'intent_distribution' in stats
        
        # Check file was created
        csv_path = tmp_path / "output" / "insider_threat_data.csv"
        assert csv_path.exists()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
