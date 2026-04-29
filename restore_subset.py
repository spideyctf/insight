import json
import os

backup_dir = "backup log files v1"
active_dir = "insight/logs"

for filename in os.listdir(backup_dir):
    if filename.endswith(".json"):
        with open(os.path.join(backup_dir, filename), "r") as f:
            logs = json.load(f)
        
        # Filter for alerts (HIGH/CRITICAL)
        security_logs = [l for l in logs if l.get("severity") in ["HIGH", "CRITICAL"]]
        # Filter for normal logs
        normal_logs = [l for l in logs if l.get("severity") not in ["HIGH", "CRITICAL"]]
        
        # Take up to 50 alerts and 50 normal logs
        subset = security_logs[:50] + normal_logs[-50:]
        
        with open(os.path.join(active_dir, filename), "w") as f:
            json.dump(subset, f, indent=2)

print(f"Successfully processed and restored subsets to {active_dir}")
