#!/usr/bin/env python
"""
Convert raw device logs (JSON) to training dataset (CSV).

Takes real logs from devices and converts them to a features-based
training dataset with synthetic threat labels for model training.
"""

import json
import os
import glob
import pandas as pd
import numpy as np
from datetime import datetime
from insight.features.log_parser import LogParser


def load_all_logs(logs_dir="insight/logs"):
    """Load all JSON logs from devices."""
    all_logs = []
    
    for json_file in glob.glob(os.path.join(logs_dir, "*_logs.json")):
        device_id = os.path.basename(json_file).replace("_logs.json", "")
        print(f"Loading logs from {device_id}...", end=" ")
        
        try:
            with open(json_file, 'r') as f:
                logs = json.load(f)
            
            print(f"✓ {len(logs)} logs")
            all_logs.extend(logs)
        except Exception as e:
            print(f"✗ Error: {e}")
    
    return all_logs


def generate_synthetic_labels(features_list, device_id):
    """
    Generate synthetic threat labels based on log patterns.
    
    Real device logs will have some correlation with threat level:
    - High anomaly scores + suspicious patterns -> higher threat
    - Normal patterns -> lower threat
    """
    labels = []
    
    for features in features_list:
        # Calculate threat score from features
        threat_indicators = (
            features.get('failed_login', 0) +
            features.get('is_nmap', 0) +
            features.get('usb_activity', 0) +
            features.get('privilege_escalation', 0) +
            features.get('suspicious_command', 0) +
            features.get('data_transfer', 0)
        )
        
        after_hours = features.get('after_hours', 0)
        severity_mult = features.get('severity_multiplier', 0)
        
        # Intent classification (0-3)
        # Normal, Careless, Suspicious, Malicious
        intent_code = 0
        
        if threat_indicators >= 2 and severity_mult > 0:
            intent_code = 3  # Malicious
        elif threat_indicators >= 1 and (after_hours or severity_mult > 0):
            intent_code = 2  # Suspicious
        elif threat_indicators >= 1:
            intent_code = 1  # Careless
        else:
            intent_code = 0  # Normal
        
        # Map intent code to label
        intent_labels = {0: "Normal", 1: "Careless", 2: "Suspicious", 3: "Malicious"}
        
        labels.append({
            'intent_code': intent_code,
            'intent_label': intent_labels[intent_code],
            'threat_score': min(threat_indicators / 6.0 * 100, 100),
        })
    
    return labels


def convert_logs_to_features(logs):
    """Convert raw logs to feature vectors."""
    parser = LogParser()
    features_list = []
    
    for log in logs:
        try:
            features = parser.parse_log(log)
            features.update({
                'device_id': log.get('device_id', 'unknown'),
                'hostname': log.get('hostname', 'unknown'),
                'user': log.get('user', 'unknown'),
                'severity': log.get('severity', 'UNKNOWN'),
            })
            features_list.append(features)
        except Exception as e:
            print(f"Error parsing log: {e}")
            continue
    
    return features_list


def create_training_dataset(logs, output_path="data.csv"):
    """Create a training dataset from raw logs in preprocessor schema."""
    print(f"\n📊 Converting {len(logs)} logs to features...")
    features_list = convert_logs_to_features(logs)
    
    print(f"✓ Generated {len(features_list)} feature vectors")
    
    print(f"🏷️  Generating synthetic threat labels...")
    labels = generate_synthetic_labels(features_list, device_id="mixed")
    
    # Generate synthetic user behavioral data for preprocessor
    print(f"👤 Generating user behavioral features...")
    
    df_data = []
    users = ['emp_001', 'emp_002', 'emp_003', 'emp_004', 'emp_005']
    departments = ['IT', 'Finance', 'HR', 'Sales', 'Operations']
    roles = ['Analyst', 'Engineer', 'Manager', 'Director', 'Intern']
    access_levels = ['Basic', 'Advanced', 'Administrative', 'Executive']
    device_types = ['Laptop', 'Desktop', 'Workstation', 'VM']
    
    for i, (features, label) in enumerate(zip(features_list, labels)):
        user_id = users[i % len(users)]
        
        row = {
            # Required by preprocessor - numeric
            'login_hour': features.get('hour_of_day', 9.0),
            'failed_logins': features.get('failed_login', 0) * np.random.randint(0, 3),
            'file_access_count': int(features.get('file_access', 0) * np.random.randint(5, 50)),
            'download_volume_mb': features.get('data_transfer', 0) * np.random.uniform(10, 100),
            'department_access_count': int(np.random.uniform(1, 10)),
            'email_external_count': int(features.get('data_transfer', 0) * np.random.randint(0, 10)),
            'tenure_days': np.random.randint(30, 1825),
            
            # Required by preprocessor - categorical
            'device_type': device_types[i % len(device_types)],
            'department': departments[i % len(departments)],
            'role': roles[i % len(roles)],
            'access_level': access_levels[(i % len(departments)) % len(access_levels)],
            
            # Required by preprocessor - binary
            'usb_usage': int(features.get('usb_activity', 0)),
            'after_hours_activity': int(features.get('after_hours', 0)),
            'vpn_unusual_location': int(features.get('severity_multiplier', 0) > 0),
            'resignation_flag': 0,
            'recent_role_change': 0,
            
            # Target
            'intent_code': label['intent_code'],
            'intent_label': label['intent_label'],
            'threat_score': label['threat_score'],
            
            # Metadata & time
            'user_id': user_id,
            'device_id': features.get('device_id', 'unknown'),
            'timestamp': pd.Timestamp.now(),
            'login_time': pd.Timestamp(
                year=2026,
                month=3,
                day=(i % 28) + 1,
                hour=int(features.get('hour_of_day', 9))
            ),
        }
        df_data.append(row)
    
    df = pd.DataFrame(df_data)
    
    # Save to CSV
    df.to_csv(output_path, index=False)
    print(f"\n✅ Dataset saved to {output_path}")
    print(f"   Rows: {len(df)}")
    print(f"   Columns: {len(df.columns)}")
    print(f"\n   Label distribution:")
    print(df['intent_label'].value_counts())
    print(f"\n   Columns: {list(df.columns)}")
    
    return df


if __name__ == "__main__":
    print("🔄 Loading logs from devices...")
    logs = load_all_logs()
    print(f"✓ Total logs loaded: {len(logs)}")
    
    if logs:
        df = create_training_dataset(logs)
    else:
        print("❌ No logs found!")
