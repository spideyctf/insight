"""
Synthetic Enterprise Dataset Generator

Generates realistic insider threat simulation data for training and testing
the InSight detection system.
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Tuple
import random
import os


class SyntheticDataGenerator:
    """
    Generates synthetic enterprise user activity data with configurable
    insider threat patterns.
    """
    
    # Configuration constants
    DEPARTMENTS = ['Engineering', 'Finance', 'HR', 'Sales', 'Marketing', 'IT', 'Legal', 'Operations']
    ROLES = ['Junior', 'Senior', 'Lead', 'Manager', 'Director', 'VP']
    DEVICE_TYPES = ['Desktop', 'Laptop', 'Mobile', 'Tablet']
    ACCESS_LEVELS = ['Basic', 'Standard', 'Elevated', 'Admin', 'Super Admin']
    
    # Intent class definitions
    INTENT_CLASSES = {
        'Normal': 0,
        'Careless': 1,
        'Suspicious': 2,
        'Malicious': 3
    }
    
    def __init__(self, seed: int = 42):
        """
        Initialize the generator with a random seed for reproducibility.
        
        Args:
            seed: Random seed for reproducibility
        """
        self.seed = seed
        np.random.seed(seed)
        random.seed(seed)
        
    def _generate_user_profile(self, user_id: str) -> Dict:
        """Generate a static user profile."""
        return {
            'user_id': user_id,
            'department': random.choice(self.DEPARTMENTS),
            'role': random.choice(self.ROLES),
            'access_level': random.choice(self.ACCESS_LEVELS),
            'tenure_days': random.randint(30, 3650),
            'resignation_flag': random.random() < 0.05,  # 5% resignation rate
            'recent_role_change': random.random() < 0.1  # 10% recent change
        }
    
    def _generate_normal_behavior(self, user_profile: Dict) -> Dict:
        """Generate normal user behavior patterns."""
        # Normal working hours (8 AM - 6 PM)
        login_hour = np.random.normal(9, 1)
        login_hour = max(8, min(18, login_hour))
        
        return {
            'login_hour': login_hour,
            'failed_logins': np.random.poisson(0.5),
            'file_access_count': np.random.poisson(15),
            'usb_usage': 0 if random.random() > 0.1 else 1,
            'download_volume_mb': np.random.exponential(50),
            'department_access': 1,  # Own department
            'email_external_count': np.random.poisson(5),
            'after_hours_activity': 0,
            'vpn_unusual_location': 0
        }
    
    def _generate_careless_behavior(self, user_profile: Dict) -> Dict:
        """Generate careless user behavior (unintentional policy violations)."""
        login_hour = np.random.normal(9, 2)
        
        return {
            'login_hour': login_hour,
            'failed_logins': np.random.poisson(2),  # More failed attempts
            'file_access_count': np.random.poisson(25),
            'usb_usage': 1 if random.random() > 0.5 else 0,  # More USB usage
            'download_volume_mb': np.random.exponential(150),  # Higher downloads
            'department_access': random.randint(1, 2),  # Occasional cross-dept
            'email_external_count': np.random.poisson(10),
            'after_hours_activity': 1 if random.random() > 0.7 else 0,
            'vpn_unusual_location': 0
        }
    
    def _generate_suspicious_behavior(self, user_profile: Dict) -> Dict:
        """Generate suspicious user behavior patterns."""
        # Unusual hours
        login_hour = random.choice([random.randint(0, 6), random.randint(20, 23)])
        
        return {
            'login_hour': login_hour,
            'failed_logins': np.random.poisson(4),
            'file_access_count': np.random.poisson(50),  # High file access
            'usb_usage': 1 if random.random() > 0.3 else 0,
            'download_volume_mb': np.random.exponential(500),  # Very high
            'department_access': random.randint(2, 4),  # Multiple depts
            'email_external_count': np.random.poisson(20),
            'after_hours_activity': 1,
            'vpn_unusual_location': 1 if random.random() > 0.5 else 0
        }
    
    def _generate_malicious_behavior(self, user_profile: Dict) -> Dict:
        """Generate malicious insider behavior patterns."""
        # Very unusual hours
        login_hour = random.choice([random.randint(0, 5), random.randint(22, 23)])
        
        return {
            'login_hour': login_hour,
            'failed_logins': np.random.poisson(6),
            'file_access_count': np.random.poisson(100),  # Massive file access
            'usb_usage': 1,  # Always USB
            'download_volume_mb': np.random.exponential(2000),  # Huge downloads
            'department_access': random.randint(4, 8),  # Many departments
            'email_external_count': np.random.poisson(30),
            'after_hours_activity': 1,
            'vpn_unusual_location': 1
        }
    
    def _assign_intent(self, user_profile: Dict) -> str:
        """
        Assign an intent class based on user profile and random factors.
        
        Users with resignation flags or recent role changes have higher
        probability of suspicious/malicious behavior.
        """
        # Base probabilities
        probabilities = [0.70, 0.15, 0.10, 0.05]  # Normal, Careless, Suspicious, Malicious
        
        # Adjust for risk factors
        if user_profile['resignation_flag']:
            probabilities = [0.30, 0.20, 0.30, 0.20]
            
        if user_profile['recent_role_change']:
            probabilities = [0.50, 0.25, 0.15, 0.10]
            
        # High access level increases risk
        if user_profile['access_level'] in ['Admin', 'Super Admin']:
            probabilities[2] += 0.05
            probabilities[3] += 0.05
            probabilities[0] -= 0.10
            
        # Normalize probabilities
        total = sum(probabilities)
        probabilities = [p/total for p in probabilities]
        
        return np.random.choice(
            list(self.INTENT_CLASSES.keys()),
            p=probabilities
        )
    
    def generate_activity_record(
        self,
        user_profile: Dict,
        intent: str,
        timestamp: datetime
    ) -> Dict:
        """
        Generate a single activity record for a user.
        
        Args:
            user_profile: User's static profile
            intent: Intent class (Normal, Careless, Suspicious, Malicious)
            timestamp: Timestamp for the record
            
        Returns:
            Dictionary containing the activity record
        """
        # Generate behavior based on intent
        behavior_generators = {
            'Normal': self._generate_normal_behavior,
            'Careless': self._generate_careless_behavior,
            'Suspicious': self._generate_suspicious_behavior,
            'Malicious': self._generate_malicious_behavior
        }
        
        behavior = behavior_generators[intent](user_profile)
        
        # Construct login time
        login_time = timestamp.replace(
            hour=int(behavior['login_hour']),
            minute=random.randint(0, 59)
        )
        
        # Create activity record
        record = {
            'user_id': user_profile['user_id'],
            'timestamp': timestamp,
            'login_time': login_time,
            'login_hour': behavior['login_hour'],
            'failed_logins': max(0, behavior['failed_logins']),
            'device_type': random.choice(self.DEVICE_TYPES),
            'file_access_count': max(0, behavior['file_access_count']),
            'usb_usage': behavior['usb_usage'],
            'download_volume_mb': max(0, behavior['download_volume_mb']),
            'department_access_count': behavior['department_access'],
            'email_external_count': max(0, behavior['email_external_count']),
            'after_hours_activity': behavior['after_hours_activity'],
            'vpn_unusual_location': behavior['vpn_unusual_location'],
            'department': user_profile['department'],
            'role': user_profile['role'],
            'access_level': user_profile['access_level'],
            'tenure_days': user_profile['tenure_days'],
            'resignation_flag': int(user_profile['resignation_flag']),
            'recent_role_change': int(user_profile['recent_role_change']),
            'intent': intent,
            'intent_code': self.INTENT_CLASSES[intent]
        }
        
        return record
    
    def generate_dataset(
        self,
        num_users: int = 500,
        days: int = 30,
        records_per_user_per_day: int = 1
    ) -> pd.DataFrame:
        """
        Generate a complete synthetic dataset.
        
        Args:
            num_users: Number of unique users
            days: Number of days to simulate
            records_per_user_per_day: Activity records per user per day
            
        Returns:
            DataFrame containing all activity records
        """
        records = []
        start_date = datetime.now() - timedelta(days=days)
        
        # Generate user profiles
        user_profiles = {}
        for i in range(num_users):
            user_id = f"emp_{str(i+1).zfill(4)}"
            user_profiles[user_id] = self._generate_user_profile(user_id)
        
        # Generate activity records
        for day in range(days):
            current_date = start_date + timedelta(days=day)
            
            for user_id, profile in user_profiles.items():
                # Assign intent (may vary day to day with some probability)
                intent = self._assign_intent(profile)
                
                for _ in range(records_per_user_per_day):
                    record = self.generate_activity_record(
                        profile, intent, current_date
                    )
                    records.append(record)
        
        df = pd.DataFrame(records)
        
        # Sort by timestamp and user
        df = df.sort_values(['timestamp', 'user_id']).reset_index(drop=True)
        
        return df
    
    def save_dataset(
        self,
        df: pd.DataFrame,
        output_path: str,
        format: str = 'csv'
    ) -> str:
        """
        Save the generated dataset to file.
        
        Args:
            df: DataFrame to save
            output_path: Output file path
            format: File format ('csv', 'parquet', 'json')
            
        Returns:
            Path to saved file
        """
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else '.', exist_ok=True)
        
        if format == 'csv':
            df.to_csv(output_path, index=False)
        elif format == 'parquet':
            df.to_parquet(output_path, index=False)
        elif format == 'json':
            df.to_json(output_path, orient='records', indent=2)
        else:
            raise ValueError(f"Unsupported format: {format}")
            
        return output_path
    
    def get_dataset_statistics(self, df: pd.DataFrame) -> Dict:
        """
        Calculate statistics about the generated dataset.
        
        Args:
            df: DataFrame to analyze
            
        Returns:
            Dictionary containing dataset statistics
        """
        return {
            'total_records': len(df),
            'unique_users': df['user_id'].nunique(),
            'date_range': {
                'start': df['timestamp'].min(),
                'end': df['timestamp'].max()
            },
            'intent_distribution': df['intent'].value_counts().to_dict(),
            'department_distribution': df['department'].value_counts().to_dict(),
            'resignation_count': df['resignation_flag'].sum(),
            'role_change_count': df['recent_role_change'].sum(),
            'avg_file_access': df['file_access_count'].mean(),
            'avg_download_volume': df['download_volume_mb'].mean()
        }


def generate_sample_dataset(
    output_dir: str = "insight/data/generated",
    num_users: int = 500,
    days: int = 30
) -> Tuple[pd.DataFrame, Dict]:
    """
    Convenience function to generate and save a sample dataset.
    
    Args:
        output_dir: Directory to save the dataset
        num_users: Number of users to simulate
        days: Number of days to simulate
        
    Returns:
        Tuple of (DataFrame, statistics dict)
    """
    generator = SyntheticDataGenerator(seed=42)
    df = generator.generate_dataset(num_users=num_users, days=days)
    
    # Save in multiple formats
    os.makedirs(output_dir, exist_ok=True)
    generator.save_dataset(df, f"{output_dir}/insider_threat_data.csv", 'csv')
    
    stats = generator.get_dataset_statistics(df)
    
    return df, stats


if __name__ == "__main__":
    # Generate sample dataset
    print("Generating synthetic insider threat dataset...")
    df, stats = generate_sample_dataset()
    
    print(f"\nDataset Statistics:")
    print(f"  Total Records: {stats['total_records']}")
    print(f"  Unique Users: {stats['unique_users']}")
    print(f"\nIntent Distribution:")
    for intent, count in stats['intent_distribution'].items():
        print(f"  {intent}: {count}")
    
    print(f"\nDataset saved to insight/data/generated/")
