#!/usr/bin/env python
"""
Real-Time Integration Example

Demonstrates how to use the InSight system for real-time insider threat detection
with live log ingestion, attack simulation, and monitoring.

Quick Start:
    1. Start the API:
       python -m uvicorn insight.api.main:app --reload
    
    2. Train the models (first time only):
       curl -X POST "http://localhost:8000/train?num_users=500&days=30"
    
    3. Open the live dashboard in a browser:
       insight/realtime_dashboard.html
    
    4. Start the agent in another terminal:
       python scripts/agent.py --duration 5
    
    5. View API docs:
       http://localhost:8000/docs
"""

import requests
import json
import time
from typing import Dict, Optional


class RealtimeIntegrationExample:
    """Example showing full real-time integration."""
    
    def __init__(self, api_url: str = "http://localhost:8000"):
        """Initialize example."""
        self.api_url = api_url
        self.headers = {"Content-Type": "application/json"}
    
    def print_header(self, text: str):
        """Print a formatted header."""
        print("\n" + "="*70)
        print(f"  {text}")
        print("="*70 + "\n")
    
    def example_1_train_models(self):
        """Example 1: Train models on synthetic data."""
        self.print_header("EXAMPLE 1: Train Models")
        
        print("Training models on synthetic data...")
        print("(This happens once at API startup)\n")
        
        try:
            response = requests.post(
                f"{self.api_url}/train",
                params={"num_users": 500, "days": 30},
                timeout=60
            )
            response.raise_for_status()
            result = response.json()
            print(f"✅ Models trained successfully!")
            print(f"   - Records: {result['num_users']} users × {result['days']} days")
            print(f"   - Timestamp: {result['timestamp']}")
            return True
        except Exception as e:
            print(f"❌ Error training models: {e}")
            return False
    
    def example_2_analyze_single_user(self):
        """Example 2: Analyze a single user activity."""
        self.print_header("EXAMPLE 2: Analyze Single User Activity")
        
        # Normal user activity
        normal_activity = {
            "user_id": "emp_001",
            "login_hour": 9.5,
            "failed_logins": 0,
            "device_type": "Desktop",
            "file_access_count": 25,
            "usb_usage": 0,
            "download_volume_mb": 50.0,
            "department_access_count": 1,
            "email_external_count": 5,
            "department": "Engineering",
            "role": "Engineer",
            "access_level": "Elevated",
            "tenure_days": 1825,
            "resignation_flag": 0,
            "recent_role_change": 0,
            "after_hours_activity": 0,
            "vpn_unusual_location": 0
        }
        
        print("Sending normal user activity for analysis...\n")
        
        try:
            response = requests.post(
                f"{self.api_url}/analyze",
                json=normal_activity,
                headers=self.headers,
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            
            print(f"User ID: {result['user_id']}")
            print(f"Risk Score: {result['risk_score']:.1f}/100")
            print(f"Risk Level: {result['risk_level']}")
            print(f"Intent: {result['intent']}")
            print(f"Confidence: {result['confidence']:.1%}")
            print(f"\nExplanation:")
            for factor in result['explanation'][:3]:
                print(f"  - {factor['factor']}")
            
        except Exception as e:
            print(f"❌ Error analyzing user: {e}")
    
    def example_3_ingest_realtime_event(self):
        """Example 3: Ingest a real-time log event via /ingest endpoint."""
        self.print_header("EXAMPLE 3: Real-Time Log Ingestion")
        
        # Simulated brute force attack
        brute_force_event = {
            "user_id": "emp_042",
            "login_hour": 22.5,
            "failed_logins": 35,  # HIGH - indicates attack
            "device_type": "VPN",
            "file_access_count": 5,
            "usb_usage": 0,
            "download_volume_mb": 25.0,
            "department_access_count": 1,
            "email_external_count": 0,
            "department": "Finance",
            "role": "Analyst",
            "access_level": "Standard",
            "tenure_days": 365,
            "resignation_flag": 0,
            "recent_role_change": 0,
            "after_hours_activity": 1,
            "vpn_unusual_location": 1,
            "process_name": "cmd.exe"
        }
        
        print("Ingesting real-time log event (Brute Force Attack simulation)...\n")
        
        try:
            response = requests.post(
                f"{self.api_url}/ingest",
                json=brute_force_event,
                headers=self.headers,
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            
            self._print_ingest_result(result)
            
        except Exception as e:
            print(f"❌ Error ingesting event: {e}")
    
    def example_4_detect_exfiltration(self):
        """Example 4: Detect data exfiltration attack."""
        self.print_header("EXAMPLE 4: Detect Data Exfiltration")
        
        # Simulated data exfiltration
        exfil_event = {
            "user_id": "emp_156",
            "login_hour": 20.0,
            "failed_logins": 0,
            "device_type": "Laptop",
            "file_access_count": 250,  # VERY HIGH
            "usb_usage": 1,  # USB detected
            "download_volume_mb": 1500.0,  # VERY HIGH
            "department_access_count": 4,
            "email_external_count": 2,
            "department": "Engineering",
            "role": "Engineer",
            "access_level": "Elevated",
            "tenure_days": 730,
            "resignation_flag": 1,  # Resignation = high risk
            "recent_role_change": 0,
            "after_hours_activity": 1,
            "vpn_unusual_location": 0,
            "process_name": "explorer.exe"
        }
        
        print("Ingesting log event (Data Exfiltration simulation)...\n")
        
        try:
            response = requests.post(
                f"{self.api_url}/ingest",
                json=exfil_event,
                headers=self.headers,
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            
            self._print_ingest_result(result)
            
        except Exception as e:
            print(f"❌ Error ingesting event: {e}")
    
    def example_5_get_high_risk_users(self):
        """Example 5: Query high-risk users from cache."""
        self.print_header("EXAMPLE 5: Query High-Risk Users")
        
        print("Fetching high-risk users (threshold=50)...\n")
        
        try:
            response = requests.get(
                f"{self.api_url}/users/high-risk",
                params={"threshold": 50, "limit": 10},
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            
            users = result.get('users', [])
            total = result.get('total_count', 0)
            
            print(f"Found {total} high-risk users (showing top 10):\n")
            
            for i, user in enumerate(users, 1):
                severity = "🚨" if user['risk_score'] > 75 else "⚠️"
                print(f"{i}. {severity} {user['user_id']}")
                print(f"   Score: {user['risk_score']:.1f} | "
                      f"Level: {user['risk_level']} | "
                      f"Intent: {user['intent']}")
            
        except Exception as e:
            print(f"❌ Error fetching high-risk users: {e}")
    
    def example_6_get_risk_distribution(self):
        """Example 6: Get risk level distribution."""
        self.print_header("EXAMPLE 6: Risk Distribution Statistics")
        
        print("Fetching risk distribution statistics...\n")
        
        try:
            response = requests.get(
                f"{self.api_url}/stats/risk-distribution",
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            
            dist = result.get('distribution', {})
            total = result.get('total_analyzed', 0)
            
            print(f"Total analyzed: {total}\n")
            for level, count in dist.items():
                pct = (count / total * 100) if total > 0 else 0
                print(f"{level:12} : {count:5} ({pct:5.1f}%)")
            
        except Exception as e:
            print(f"❌ Error fetching distribution: {e}")
    
    def _print_ingest_result(self, result: Dict):
        """Helper to print ingest result."""
        user_id = result['user_id']
        risk_score = result['risk_score']
        risk_level = result['risk_level']
        alert = result['alert']
        severity = result['severity']
        intent = result['intent']
        
        # Status emoji
        if alert:
            status = "🚨 ALERT"
            color_code = "\033[91m"  # Red
        elif risk_level == 'High':
            status = "⚠️  WARNING"
            color_code = "\033[93m"  # Yellow
        else:
            status = "✅ OK"
            color_code = "\033[92m"  # Green
        
        reset_code = "\033[0m"
        
        print(f"{color_code}{status}{reset_code} {user_id}")
        print(f"  Risk Score: {risk_score:.1f}/100 ({risk_level})")
        print(f"  Intent: {intent}")
        if alert:
            print(f"  Severity: {severity}")
        
        # Attack indicators
        indicators = result.get('attack_indicators', {})
        if any(indicators.values()):
            print(f"\n  🔍 Attack Indicators:")
            if indicators.get('brute_force'):
                print(f"    - Brute Force Attack Detected")
            if indicators.get('process_scan'):
                print(f"    - Suspicious Process (Nmap/Scan)")
            if indicators.get('exfiltration'):
                print(f"    - Data Exfiltration Detected")
            if indicators.get('anomaly'):
                print(f"    - Behavioral Anomaly")
        
        # Explanations
        explanations = result.get('explanation', [])
        if explanations:
            print(f"\n  📋 Explanation:")
            for exp in explanations[:3]:
                print(f"    - {exp}")
    
    def run_all_examples(self):
        """Run all examples sequentially."""
        print("\n" + "="*70)
        print("  InSight Real-Time Integration Examples")
        print("="*70)
        print("\nMake sure the API is running:")
        print("  python -m uvicorn insight.api.main:app --reload\n")
        
        # Check API availability
        try:
            response = requests.get(f"{self.api_url}/health", timeout=5)
            print(f"✅ API is running at {self.api_url}\n")
        except:
            print(f"❌ Cannot reach API at {self.api_url}")
            print("Start the API with: python -m uvicorn insight.api.main:app --reload")
            return
        
        # Run examples
        if not self.example_1_train_models():
            return
        
        time.sleep(1)
        self.example_2_analyze_single_user()
        time.sleep(1)
        self.example_3_ingest_realtime_event()
        time.sleep(1)
        self.example_4_detect_exfiltration()
        time.sleep(1)
        self.example_5_get_high_risk_users()
        time.sleep(1)
        self.example_6_get_risk_distribution()
        
        self.print_header("All Examples Complete!")
        
        print("\n📊 Next Steps:")
        print("\n1. Open the live dashboard:")
        print("   Open insight/realtime_dashboard.html in your browser")
        print("\n2. Start the real-time agent:")
        print("   python scripts/agent.py --duration 10")
        print("\n3. Simulate specific attacks:")
        print("   python scripts/agent.py --attack brute_force --burst 5")
        print("   python scripts/agent.py --attack exfiltration --burst 5")
        print("   python scripts/agent.py --attack nmap_scan --burst 5")
        print("\n4. View API documentation:")
        print(f"   {self.api_url}/docs")
        print("\n" + "="*70 + "\n")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run real-time integration examples")
    parser.add_argument('--url', default='http://localhost:8000', help='API URL')
    parser.add_argument('--example', type=int, help='Run specific example (1-6)')
    
    args = parser.parse_args()
    
    example = RealtimeIntegrationExample(api_url=args.url)
    
    if args.example:
        method_name = f"example_{args.example}"
        if hasattr(example, method_name):
            getattr(example, method_name)()
        else:
            print(f"Example {args.example} not found. Available: 1-6")
    else:
        example.run_all_examples()
