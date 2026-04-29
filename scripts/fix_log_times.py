import json
import os
from datetime import datetime, timedelta

def fix_timestamps():
    log_files = [
        'insight/logs/kaliVM1_logs.json',
        'insight/logs/kaliVM_logs.json',
        'insight/logs/office-pc-02_logs.json'
    ]
    
    now = datetime.now()
    # Start logs from 2 hours ago
    start_time = now - timedelta(hours=2)
    
    for log_path in log_files:
        if not os.path.exists(log_path):
            print(f"Skipping {log_path} (not found)")
            continue
            
        with open(log_path, 'r') as f:
            data = json.load(f)
            
        print(f"Updating {len(data)} logs in {log_path}...")
        
        for i, log in enumerate(data):
            # Space logs out by 10 seconds each
            log_time = start_time + timedelta(seconds=i * 10)
            log['timestamp'] = log_time.isoformat()
            
        with open(log_path, 'w') as f:
            json.dump(data, f, indent=4)
            
    print("All timestamps updated to current time.")

if __name__ == "__main__":
    fix_timestamps()
