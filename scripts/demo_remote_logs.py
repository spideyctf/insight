#!/usr/bin/env python
"""
Remote Log Collection - Demo & Testing Script

Demonstrates the complete remote log collection system:
1. Sends test logs from a simulated "remote device"
2. Queries the logs via API
3. Shows statistics and analysis

Usage:
    python scripts/demo_remote_logs.py

Prerequisites:
    - API must be running: python -m uvicorn insight.api.main:app --reload
"""

import requests
import json
import time
from datetime import datetime, timedelta
from typing import List, Dict, Any

API_URL = "http://localhost:8000"


class LogSimulator:
    """Simulates a remote device sending logs."""
    
    def __init__(self, device_id: str, api_url: str = API_URL):
        """Initialize simulator."""
        self.device_id = device_id
        self.api_url = api_url
        self.ingest_url = f"{api_url}/api/logs/ingest"
    
    def send_windows_logs(self):
        """Send simulated Windows Event Viewer logs."""
        logs = [
            {
                'source': 'windows_event_viewer',
                'logfile': 'Security',
                'timestamp': datetime.now().isoformat(),
                'event_id': 4624,
                'type': 'Success Audit',
                'severity': 'LOW',
                'message': 'An account was successfully logged on.',
                'user': 'DOMAIN\\admin',
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'os': 'Windows'
            },
            {
                'source': 'windows_event_viewer',
                'logfile': 'Security',
                'timestamp': (datetime.now() + timedelta(seconds=5)).isoformat(),
                'event_id': 4688,
                'type': 'Information',
                'severity': 'LOW',
                'message': 'A new process has been created.',
                'user': 'DOMAIN\\user',
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'os': 'Windows'
            },
            {
                'source': 'windows_event_viewer',
                'logfile': 'System',
                'timestamp': (datetime.now() + timedelta(seconds=10)).isoformat(),
                'event_id': 1000,
                'type': 'Error',
                'severity': 'HIGH',
                'message': 'The system has rebooted without cleanly shutting down first.',
                'user': 'System',
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'os': 'Windows'
            }
        ]
        
        payload = {
            'device_id': self.device_id,
            'hostname': f'{self.device_id}-pc',
            'os': 'Windows 10',
            'logs': logs,
            'timestamp': datetime.now().isoformat()
        }
        
        return self._send(payload)
    
    def send_linux_logs(self):
        """Send simulated Linux syslog entries."""
        logs = [
            {
                'source': 'linux_syslog',
                'log_type': 'syslog',
                'timestamp': datetime.now().isoformat(),
                'device_id': self.device_id,
                'hostname': self.device_id,
                'severity': 'LOW',
                'message': 'kernel: [1234.567] TCP established'
            },
            {
                'source': 'linux_syslog',
                'log_type': 'auth',
                'timestamp': (datetime.now() + timedelta(seconds=3)).isoformat(),
                'device_id': self.device_id,
                'hostname': self.device_id,
                'severity': 'MEDIUM',
                'message': 'sshd[1234]: Failed password for root from 192.168.1.50'
            },
            {
                'source': 'linux_syslog',
                'log_type': 'auth',
                'timestamp': (datetime.now() + timedelta(seconds=6)).isoformat(),
                'device_id': self.device_id,
                'hostname': self.device_id,
                'severity': 'LOW',
                'message': 'sudo: user : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/usr/bin/id'
            }
        ]
        
        payload = {
            'device_id': self.device_id,
            'hostname': self.device_id,
            'os': 'Linux Ubuntu 22.04',
            'logs': logs,
            'timestamp': datetime.now().isoformat()
        }
        
        return self._send(payload)
    
    def send_suspicious_logs(self):
        """Send logs indicating suspicious activity."""
        logs = [
            {
                'source': 'windows_event_viewer',
                'logfile': 'Security',
                'timestamp': datetime.now().isoformat(),
                'event_id': 4625,
                'type': 'Failure Audit',
                'severity': 'CRITICAL',
                'message': 'An account failed to log on. Failed logins: 15',
                'user': 'UNKNOWN\\attacker',
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'os': 'Windows'
            },
            {
                'source': 'application_log',
                'app': 'insight-app',
                'timestamp': (datetime.now() + timedelta(seconds=2)).isoformat(),
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'severity': 'HIGH',
                'message': 'Unauthorized file access attempt from user emp_042 (200+ files in 60 seconds)'
            },
            {
                'source': 'application_log',
                'app': 'insight-app',
                'timestamp': (datetime.now() + timedelta(seconds=4)).isoformat(),
                'device_id': self.device_id,
                'hostname': f'{self.device_id}-pc',
                'severity': 'CRITICAL',
                'message': 'Data exfiltration detected: 1.5GB downloaded to USB device'
            }
        ]
        
        payload = {
            'device_id': self.device_id,
            'hostname': f'{self.device_id}-pc',
            'os': 'Windows 10',
            'logs': logs,
            'timestamp': datetime.now().isoformat()
        }
        
        return self._send(payload)
    
    def _send(self, payload: Dict[str, Any]) -> bool:
        """Send logs to API."""
        try:
            response = requests.post(self.ingest_url, json=payload, timeout=5)
            
            if response.status_code == 200:
                result = response.json()
                print(f"✅ {result['message']}")
                return True
            else:
                print(f"❌ Failed with status {response.status_code}: {response.text}")
                return False
        
        except Exception as e:
            print(f"❌ Error sending logs: {e}")
            return False


class LogAnalyzer:
    """Analyzes collected logs."""
    
    def __init__(self, api_url: str = API_URL):
        """Initialize analyzer."""
        self.api_url = api_url
        self.base_url = f"{api_url}/api/logs"
    
    def list_devices(self):
        """List all connected devices."""
        print("\n" + "="*80)
        print("📱 Connected Devices")
        print("="*80)
        
        try:
            response = requests.get(f"{self.base_url}/devices", timeout=5)
            data = response.json()
            
            if data['total_devices'] == 0:
                print("No connected devices yet")
                return
            
            for device in data['devices']:
                print(f"\n🖥️  {device['device_id']}")
                print(f"   Hostname: {device['hostname']}")
                print(f"   OS: {device['os']}")
                print(f"   Logs: {device['log_count']}")
                print(f"   Last Update: {device['last_update']}")
        
        except Exception as e:
            print(f"❌ Error: {e}")
    
    def show_summary(self):
        """Show log summary."""
        print("\n" + "="*80)
        print("📊 Log Summary")
        print("="*80)
        
        try:
            response = requests.get(f"{self.base_url}/summary", timeout=5)
            data = response.json()
            
            print(f"\n📈 Total Logs: {data['total_logs']}")
            
            print(f"\n🖥️  By Device:")
            for device, count in sorted(data['by_device'].items()):
                print(f"   • {device}: {count}")
            
            print(f"\n📋 By Source:")
            for source, count in sorted(data['by_source'].items()):
                print(f"   • {source}: {count}")
            
            print(f"\n⚠️  By Severity:")
            for severity, count in sorted(data['by_severity'].items()):
                level = "🔴" if severity == "CRITICAL" else "🟠" if severity == "HIGH" else "🟡"
                print(f"   {level} {severity}: {count}")
        
        except Exception as e:
            print(f"❌ Error: {e}")
    
    def show_device_logs(self, device_id: str, limit: int = 20):
        """Show logs from specific device."""
        print("\n" + "="*80)
        print(f"📋 Logs from {device_id} (Latest {limit})")
        print("="*80)
        
        try:
            response = requests.get(
                f"{self.base_url}",
                params={'device_id': device_id, 'limit': limit},
                timeout=5
            )
            data = response.json()
            
            if not data.get('logs'):
                print("No logs found")
                return
            
            print(f"\n📊 Total: {data['total_logs']} logs\n")
            
            for i, log in enumerate(data['logs'][:limit], 1):
                timestamp = log.get('timestamp', 'N/A')[:19]
                source = log.get('source', 'unknown')
                severity = log.get('severity', '?')
                message = log.get('message', '')[:70]
                
                # Color code by severity
                severity_icon = {
                    'CRITICAL': '🔴',
                    'HIGH': '🟠',
                    'MEDIUM': '🟡',
                    'LOW': '🟢'
                }.get(severity, '⚪')
                
                print(f"{i:2}. {severity_icon} [{timestamp}] {source}")
                print(f"    {message}...")
                if severity != 'LOW':
                    print(f"    ⚠️  Severity: {severity}")
                print()
        
        except Exception as e:
            print(f"❌ Error: {e}")
    
    def show_suspicious_logs(self):
        """Show only suspicious (HIGH/CRITICAL) logs."""
        print("\n" + "="*80)
        print("🚨 Suspicious Activity (HIGH/CRITICAL)")
        print("="*80)
        
        try:
            # Get all high severity logs
            response = requests.get(
                f"{self.base_url}",
                params={'limit': 1000},
                timeout=5
            )
            data = response.json()
            
            suspicious = [
                log for log in data.get('logs', [])
                if log.get('severity') in ['HIGH', 'CRITICAL']
            ]
            
            if not suspicious:
                print("\n✅ No suspicious activity detected!")
                return
            
            print(f"\n⚠️  Found {len(suspicious)} suspicious logs\n")
            
            for i, log in enumerate(suspicious, 1):
                timestamp = log.get('timestamp', 'N/A')[:19]
                device = log.get('device_id', 'unknown')
                severity = log.get('severity', '?')
                message = log.get('message', '')
                
                icon = '🔴' if severity == 'CRITICAL' else '🟠'
                
                print(f"{i}. {icon} {severity} - {device} ({timestamp})")
                print(f"   {message}\n")
        
        except Exception as e:
            print(f"❌ Error: {e}")


def main():
    """Run the demo."""
    print("\n" + "="*80)
    print("  InSight Remote Log Collection - Demo & Test")
    print("="*80)
    
    # Check if API is running
    try:
        response = requests.get(f"{API_URL}/health", timeout=2)
        if response.status_code == 200:
            print(f"✅ API is running at {API_URL}")
        else:
            print(f"❌ API is not responding correctly")
            return
    except Exception as e:
        print(f"❌ Cannot connect to API at {API_URL}")
        print(f"   Make sure it's running: python -m uvicorn insight.api.main:app --reload")
        return
    
    # Simulate logs from different devices
    print("\n" + "="*80)
    print("STEP 1: Simulate Logs from Remote Devices")
    print("="*80)
    
    # Windows device
    print("\n📤 Sending logs from Windows device (vm-01)...")
    sim_win = LogSimulator("vm-01")
    sim_win.send_windows_logs()
    
    print("📤 Sending additional logs from Windows device...")
    time.sleep(1)
    sim_win.send_suspicious_logs()
    
    # Linux device
    print("\n📤 Sending logs from Linux device (linux-srv-01)...")
    sim_linux = LogSimulator("linux-srv-01")
    sim_linux.send_linux_logs()
    
    # Another Windows device
    print("\n📤 Sending logs from another Windows device (office-pc-02)...")
    sim_win2 = LogSimulator("office-pc-02")
    sim_win2.send_windows_logs()
    
    # Analyze collected logs
    print("\n" + "="*80)
    print("STEP 2: Analyze Collected Logs")
    print("="*80)
    
    time.sleep(1)
    analyzer = LogAnalyzer()
    
    # Show connected devices
    analyzer.list_devices()
    
    # Show summary
    analyzer.show_summary()
    
    # Show details per device
    print("\n" + "="*80)
    print("STEP 3: Detailed View per Device")
    print("="*80)
    
    analyzer.show_device_logs("vm-01", limit=10)
    analyzer.show_device_logs("linux-srv-01", limit=10)
    
    # Show suspicious logs
    analyzer.show_suspicious_logs()
    
    # Next steps
    print("\n" + "="*80)
    print("📝 Next Steps")
    print("="*80)
    print("""
1. View logs interactively:
   python scripts/log_viewer.py

2. Query specific device:
   python scripts/log_viewer.py --device vm-01

3. Export logs to CSV:
   python scripts/log_viewer.py --device vm-01 --export

4. Test with real remote agent:
   - On remote device: python scripts/log_collector_agent.py --host <your_ip> --device-id <name>
   - On main PC: python scripts/log_viewer.py (for interactive viewing)

5. View API documentation:
   http://localhost:8000/docs

6. Read full documentation:
   REMOTE_LOG_COLLECTION.md
    """)


if __name__ == "__main__":
    main()
