#!/usr/bin/env python
"""
InSight Real-Time Agent

Simulates real-time user activity logs with attack scenarios:
- Brute Force Attack
- Nmap Scan (Insider Recon)
- Data Exfiltration

Sends logs to the API /ingest endpoint every 3-5 seconds.
"""

import requests
import random
import time
import argparse
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from enum import Enum


class AttackType(Enum):
    """Attack types that can be simulated."""
    BRUTE_FORCE = "brute_force"
    NMAP_SCAN = "nmap_scan"
    EXFILTRATION = "exfiltration"
    NORMAL = "normal"


class SimulatedUser:
    """Simulated user for generating realistic logs."""
    
    def __init__(self, user_id: str, department: str, role: str):
        """
        Initialize a simulated user.
        
        Args:
            user_id: Unique user identifier
            department: Department the user belongs to
            role: User's role
        """
        self.user_id = user_id
        self.department = department
        self.role = role
        self.access_level = self._get_access_level(role)
        self.tenure_days = random.randint(30, 3650)  # 1 month to 10 years
        self.resignation_flag = random.randint(0, 15)  # 1 in 15 chance
        self.recent_role_change = random.randint(0, 10)  # 1 in 10 chance
    
    def _get_access_level(self, role: str) -> str:
        """Map role to access level."""
        level_map = {
            'Analyst': 'Standard',
            'Manager': 'Elevated',
            'Admin': 'Administrator',
            'Contractor': 'Limited',
            'Engineer': 'Elevated'
        }
        return level_map.get(role, 'Standard')
    
    def generate_normal_activity(self) -> Dict:
        """Generate normal user activity."""
        return {
            'user_id': self.user_id,
            'login_hour': random.uniform(9, 18),
            'failed_logins': random.randint(0, 2),
            'device_type': random.choice(['Desktop', 'Laptop', 'VPN']),
            'file_access_count': random.randint(5, 50),
            'usb_usage': 0,
            'download_volume_mb': random.uniform(10, 200),
            'department_access_count': random.randint(1, 3),
            'email_external_count': random.randint(0, 10),
            'department': self.department,
            'role': self.role,
            'access_level': self.access_level,
            'tenure_days': self.tenure_days,
            'resignation_flag': 0,
            'recent_role_change': 0,
            'after_hours_activity': 0,
            'vpn_unusual_location': 0,
            'process_name': 'explorer.exe'
        }
    
    def generate_brute_force_attack(self) -> Dict:
        """Generate brute force attack pattern."""
        return {
            'user_id': self.user_id,
            'login_hour': datetime.now().hour + random.uniform(-0.5, 0.5),
            'failed_logins': random.randint(15, 50),  # HIGH failed logins
            'device_type': 'VPN',
            'file_access_count': random.randint(2, 10),
            'usb_usage': 0,
            'download_volume_mb': random.uniform(5, 50),
            'department_access_count': 1,
            'email_external_count': 0,
            'department': self.department,
            'role': self.role,
            'access_level': self.access_level,
            'tenure_days': self.tenure_days,
            'resignation_flag': 0,
            'recent_role_change': 0,
            'after_hours_activity': random.randint(0, 1),
            'vpn_unusual_location': random.randint(0, 1),
            'process_name': 'cmd.exe'
        }
    
    def generate_nmap_scan_attack(self) -> Dict:
        """Generate nmap scan (insider recon) pattern."""
        return {
            'user_id': self.user_id,
            'login_hour': datetime.now().hour + random.uniform(-0.5, 0.5),
            'failed_logins': random.randint(0, 3),
            'device_type': 'Laptop',
            'file_access_count': random.randint(20, 80),
            'usb_usage': 0,
            'download_volume_mb': random.uniform(50, 300),
            'department_access_count': random.randint(3, 8),  # High cross-dept access
            'email_external_count': 0,
            'department': self.department,
            'role': self.role,
            'access_level': self.access_level,
            'tenure_days': self.tenure_days,
            'resignation_flag': 0,
            'recent_role_change': 0,
            'after_hours_activity': 1,
            'vpn_unusual_location': 0,
            'process_name': 'nmap.exe'  # Key indicator
        }
    
    def generate_exfiltration_attack(self) -> Dict:
        """Generate data exfiltration pattern."""
        return {
            'user_id': self.user_id,
            'login_hour': datetime.now().hour + random.uniform(-0.5, 0.5),
            'failed_logins': random.randint(0, 2),
            'device_type': random.choice(['Laptop', 'Desktop']),
            'file_access_count': random.randint(100, 500),  # VERY HIGH file access
            'usb_usage': 1,  # USB device detected
            'download_volume_mb': random.uniform(500, 2000),  # VERY HIGH downloads
            'department_access_count': random.randint(2, 6),
            'email_external_count': random.randint(0, 5),
            'department': self.department,
            'role': self.role,
            'access_level': self.access_level,
            'tenure_days': self.tenure_days,
            'resignation_flag': random.randint(0, 1),  # Often combined with exfiltration
            'recent_role_change': 0,
            'after_hours_activity': 1,
            'vpn_unusual_location': 0,
            'process_name': 'explorer.exe'
        }


class RealTimeAgent:
    """Real-time agent that sends log events to the API."""
    
    # Sample users and departments
    USERS = [
        ('emp_001', 'Engineering', 'Engineer'),
        ('emp_002', 'Finance', 'Analyst'),
        ('emp_003', 'IT', 'Admin'),
        ('emp_004', 'Sales', 'Manager'),
        ('emp_005', 'HR', 'Manager'),
        ('emp_006', 'Engineering', 'Contractor'),
        ('emp_007', 'Finance', 'Analyst'),
        ('emp_008', 'IT', 'Engineer'),
    ]
    
    def __init__(
        self,
        api_url: str = "http://localhost:8000",
        interval_min: float = 3,
        interval_max: float = 5,
        attack_probability: float = 0.3
    ):
        """
        Initialize the real-time agent.
        
        Args:
            api_url: Base URL of the InSight API
            interval_min: Minimum interval between log sends (seconds)
            interval_max: Maximum interval between log sends (seconds)
            attack_probability: Probability of sending an attack log (0-1)
        """
        self.api_url = api_url
        self.interval_min = interval_min
        self.interval_max = interval_max
        self.attack_probability = attack_probability
        self.ingest_endpoint = f"{api_url}/ingest"
        
        # Initialize simulated users
        self.users = [SimulatedUser(uid, dept, role) for uid, dept, role in self.USERS]
        
        # Statistics
        self.messages_sent = 0
        self.attacks_simulated = {
            'brute_force': 0,
            'nmap_scan': 0,
            'exfiltration': 0,
            'normal': 0
        }
    
    def select_attack_type(self) -> AttackType:
        """Select a random attack type weighted towards normalactivity."""
        rand = random.random()
        
        # 70% normal, 10% each for attacks
        if rand < 0.7:
            return AttackType.NORMAL
        elif rand < 0.8:
            return AttackType.BRUTE_FORCE
        elif rand < 0.9:
            return AttackType.NMAP_SCAN
        else:
            return AttackType.EXFILTRATION
    
    def generate_log_event(self, attack_type: Optional[AttackType] = None) -> Dict:
        """
        Generate a log event.
        
        Args:
            attack_type: Specific attack type to simulate, or None for random
            
        Returns:
            Log event dictionary
        """
        user = random.choice(self.users)
        attack_type = attack_type or self.select_attack_type()
        
        if attack_type == AttackType.NORMAL:
            return user.generate_normal_activity()
        elif attack_type == AttackType.BRUTE_FORCE:
            return user.generate_brute_force_attack()
        elif attack_type == AttackType.NMAP_SCAN:
            return user.generate_nmap_scan_attack()
        elif attack_type == AttackType.EXFILTRATION:
            return user.generate_exfiltration_attack()
    
    def send_log_event(self, log_event: Dict) -> Optional[Dict]:
        """
        Send a log event to the API.
        
        Args:
            log_event: Log event to send
            
        Returns:
            API response dictionary, or None if failed
        """
        try:
            response = requests.post(
                self.ingest_endpoint,
                json=log_event,
                timeout=10
            )
            response.raise_for_status()
            
            self.messages_sent += 1
            result = response.json()
            
            # Update statistics
            attack_type = self._infer_attack_type(log_event)
            self.attacks_simulated[attack_type] += 1
            
            return result
            
        except requests.exceptions.ConnectionError:
            print(f"❌ Connection error: Cannot reach API at {self.api_url}")
            print("   Make sure the API is running: python -m uvicorn insight.api.main:app --reload")
            return None
        except requests.exceptions.Timeout:
            print(f"⏱️  Request timeout to {self.ingest_endpoint}")
            return None
        except requests.exceptions.HTTPError as e:
            print(f"❌ HTTP error: {e.response.status_code} - {e.response.text}")
            return None
        except Exception as e:
            print(f"❌ Error sending log event: {str(e)}")
            return None
    
    def _infer_attack_type(self, log_event: Dict) -> str:
        """Infer the attack type from log event features."""
        failed_logins = log_event.get('failed_logins', 0)
        file_access = log_event.get('file_access_count', 0)
        usb_usage = log_event.get('usb_usage', 0)
        download_vol = log_event.get('download_volume_mb', 0)
        process_name = log_event.get('process_name', '')
        
        if failed_logins > 10:
            return 'brute_force'
        elif 'nmap' in process_name.lower():
            return 'nmap_scan'
        elif file_access > 100 and download_vol > 500 and usb_usage:
            return 'exfiltration'
        else:
            return 'normal'
    
    def _format_response(self, response: Dict) -> str:
        """Format API response for display."""
        risk_score = response.get('risk_score', 0)
        risk_level = response.get('risk_level', 'Unknown')
        alert = response.get('alert', False)
        severity = response.get('severity', '')
        
        # Color codes
        if alert:
            status_emoji = "🚨"
            status_color = f"\033[91m{severity}\033[0m"  # Red
        elif risk_level == 'High':
            status_emoji = "⚠️"
            status_color = f"\033[93m{risk_level}\033[0m"  # Yellow
        else:
            status_emoji = "✅"
            status_color = f"\033[92m{risk_level}\033[0m"  # Green
        
        explanation = "\n     - " + "\n     - ".join(response.get('explanation', []))
        
        return (
            f"{status_emoji} User: {response['user_id']} | "
            f"Score: {risk_score:.1f} | "
            f"Status: {status_color} | "
            f"Intent: {response.get('intent', 'Unknown')}"
            f"\n     Explanation:{explanation}"
        )
    
    def run_continuous(self, duration_minutes: Optional[float] = None, specific_attack: Optional[str] = None):
        """
        Run the agent in continuous mode.
        
        Args:
            duration_minutes: How long to run (None for infinite)
            specific_attack: Specific attack type to simulate continuously
        """
        print("\n" + "="*70)
        print("InSight Real-Time Agent - Active Monitoring")
        print("="*70)
        print(f"API Endpoint: {self.ingest_endpoint}")
        print(f"Interval: {self.interval_min}-{self.interval_max} seconds")
        if specific_attack:
            print(f"Mode: Simulating {specific_attack}")
        print("="*70 + "\n")
        
        start_time = time.time()
        attack_type_enum = None
        
        if specific_attack:
            try:
                attack_type_enum = AttackType[specific_attack.upper()]
            except KeyError:
                print(f"❌ Unknown attack type: {specific_attack}")
                print(f"   Available types: {', '.join([a.name.lower() for a in AttackType])}")
                return
        
        try:
            while True:
                # Check duration limit
                if duration_minutes:
                    elapsed = (time.time() - start_time) / 60
                    if elapsed >= duration_minutes:
                        break
                
                # Generate and send log event
                log_event = self.generate_log_event(attack_type_enum)
                
                print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Sending log event...")
                response = self.send_log_event(log_event)
                
                if response:
                    formatted = self._format_response(response)
                    print(formatted)
                
                # Wait before next event
                wait_time = random.uniform(self.interval_min, self.interval_max)
                time.sleep(wait_time)
        
        except KeyboardInterrupt:
            print("\n\n" + "="*70)
            print("Agent Stopped by User")
            print("="*70 + "\n")
        
        finally:
            self._print_statistics()
    
    def _print_statistics(self):
        """Print agent statistics."""
        print("\nAgent Statistics:")
        print(f"  Total messages sent: {self.messages_sent}")
        print(f"  Attack breakdown:")
        for attack_type, count in self.attacks_simulated.items():
            if count > 0:
                print(f"    - {attack_type}: {count}")
    
    def run_burst(self, n_events: int = 10, attack_type: Optional[str] = None):
        """
        Send a burst of events.
        
        Args:
            n_events: Number of events to send
            attack_type: Specific attack type, or None for mix
        """
        print(f"\n📤 Sending {n_events} events...\n")
        
        attack_type_enum = None
        if attack_type:
            try:
                attack_type_enum = AttackType[attack_type.upper()]
            except KeyError:
                print(f"❌ Unknown attack type: {attack_type}")
                return
        
        for i in range(n_events):
            log_event = self.generate_log_event(attack_type_enum)
            response = self.send_log_event(log_event)
            
            if response:
                print(f"{i+1}/{n_events}: {response['user_id']} - "
                      f"Risk: {response['risk_score']:.1f} - "
                      f"Alert: {'🚨' if response['alert'] else '✅'}")
            
            time.sleep(0.5)
        
        print(f"\n✅ Sent {n_events} events")
        self._print_statistics()


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="InSight Real-Time Agent - Simulate user activity logs"
    )
    parser.add_argument(
        '--url',
        default='http://localhost:8000',
        help='API base URL (default: http://localhost:8000)'
    )
    parser.add_argument(
        '--duration',
        type=float,
        help='Run duration in minutes (default: infinite)'
    )
    parser.add_argument(
        '--burst',
        type=int,
        help='Send N events in burst mode (instead of continuous)'
    )
    parser.add_argument(
        '--attack',
        choices=['brute_force', 'nmap_scan', 'exfiltration', 'normal'],
        help='Simulate specific attack type continuously'
    )
    parser.add_argument(
        '--interval-min',
        type=float,
        default=3,
        help='Minimum interval between events in seconds (default: 3)'
    )
    parser.add_argument(
        '--interval-max',
        type=float,
        default=5,
        help='Maximum interval between events in seconds (default: 5)'
    )
    
    args = parser.parse_args()
    
    # Create and run agent
    agent = RealTimeAgent(
        api_url=args.url,
        interval_min=args.interval_min,
        interval_max=args.interval_max
    )
    
    if args.burst:
        agent.run_burst(n_events=args.burst, attack_type=args.attack)
    else:
        agent.run_continuous(
            duration_minutes=args.duration,
            specific_attack=args.attack
        )


if __name__ == "__main__":
    main()
