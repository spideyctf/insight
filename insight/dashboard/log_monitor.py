#!/usr/bin/env python3
"""
Queue & Freshness Monitoring for Dashboard

Fetches log queue status and file freshness from the API
and displays them in the dashboard.

Usage:
    # In your dashboard generation code:
    import requests
    from insight.dashboard.dashboard import DashboardGenerator
    
    queue_data = requests.get("http://localhost:8000/api/logs/queue-status").json()
    file_data = requests.get("http://localhost:8000/api/logs/file-info").json()
    
    html = DashboardGenerator.generate_dashboard_html(
        risk_distribution={...},
        intent_distribution={...},
        high_risk_users=[...],
        feature_importance={...},
        queue_data=queue_data,      # NEW: Optional
        file_data=file_data         # NEW: Optional
    )
"""

import requests
import json
from typing import Optional, Dict, Any


class LogMonitor:
    """Helper class to fetch log monitoring data from the API."""
    
    def __init__(self, api_url: str = "http://localhost:8000"):
        self.api_url = api_url
    
    def get_queue_status(self) -> Optional[Dict[str, Any]]:
        """
        Fetch write queue status.
        
        Returns:
            Queue status data or None on error
        """
        try:
            response = requests.get(f"{self.api_url}/api/logs/queue-status", timeout=5)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"⚠️  Could not fetch queue status: {e}")
            return None
    
    def get_file_info(self) -> Optional[Dict[str, Any]]:
        """
        Fetch log file information.
        
        Returns:
            File info data or None on error
        """
        try:
            response = requests.get(f"{self.api_url}/api/logs/file-info", timeout=5)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"⚠️  Could not fetch file info: {e}")
            return None
    
    def get_dedup_stats(self) -> Optional[Dict[str, Any]]:
        """
        Fetch deduplication statistics.
        
        Returns:
            Dedup stats data or None on error
        """
        try:
            response = requests.get(f"{self.api_url}/api/logs/deduplication-stats", timeout=5)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"⚠️  Could not fetch dedup stats: {e}")
            return None
    
    def get_all_monitoring_data(self) -> Dict[str, Any]:
        """
        Fetch all monitoring data at once.
        
        Returns:
            Dict with queue_data, file_data, dedup_stats
        """
        return {
            'queue_data': self.get_queue_status(),
            'file_data': self.get_file_info(),
            'dedup_stats': self.get_dedup_stats()
        }
    
    def print_status(self) -> None:
        """Print a quick status summary to console."""
        print("\n" + "="*60)
        print("LOG MONITORING STATUS")
        print("="*60)
        
        # Queue status
        queue_data = self.get_queue_status()
        if queue_data:
            print(f"\n📤 Write Queue:")
            print(f"   Total devices: {queue_data['total_devices']}")
            print(f"   Logs pending: {queue_data['total_logs_in_queue']}")
            for device_id, info in queue_data['devices'].items():
                status = "✓" if info['logs_in_queue'] == 0 else "⚠"
                print(f"   {status} {device_id}: {info['logs_in_queue']} logs in queue")
        
        # File info
        file_data = self.get_file_info()
        if file_data:
            print(f"\n📝 Log Files:")
            print(f"   Total devices: {file_data['total_devices']}")
            for device_id, info in file_data['devices'].items():
                if info['file_exists']:
                    fresh = "🔥" if info['last_modified_age_seconds'] and info['last_modified_age_seconds'] < 5 else "✓"
                    age = info['last_modified_age_seconds']
                    print(f"   {fresh} {device_id}: {age}s old ({info['file_size_kb']} KB, {info['logs_in_file']} logs)")
                else:
                    print(f"   ✗ {device_id}: FILE MISSING")
        
        # Dedup stats
        dedup_data = self.get_dedup_stats()
        if dedup_data:
            print(f"\n🔄 Deduplication:")
            print(f"   Devices tracked: {dedup_data['total_devices_tracked']}")
            for device_id, stats in dedup_data['devices'].items():
                ratio = stats['duplicate_ratio_percent']
                print(f"   {device_id}: {ratio:.1f}% duplicates ({stats['duplicates_filtered']}/{stats['total_seen']} filtered)")
        
        print("\n" + "="*60 + "\n")


def main():
    """CLI for log monitoring."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Log Queue & Freshness Monitor")
    parser.add_argument("--api", default="http://localhost:8000", help="API base URL")
    parser.add_argument("--queue", action="store_true", help="Show queue status")
    parser.add_argument("--files", action="store_true", help="Show file info")
    parser.add_argument("--dedup", action="store_true", help="Show dedup stats")
    parser.add_argument("--all", action="store_true", help="Show all (default)")
    
    args = parser.parse_args()
    
    monitor = LogMonitor(args.api)
    
    if args.all or not any([args.queue, args.files, args.dedup]):
        monitor.print_status()
    else:
        if args.queue:
            queue = monitor.get_queue_status()
            if queue:
                print("\n" + json.dumps(queue, indent=2))
        if args.files:
            files = monitor.get_file_info()
            if files:
                print("\n" + json.dumps(files, indent=2))
        if args.dedup:
            dedup = monitor.get_dedup_stats()
            if dedup:
                print("\n" + json.dumps(dedup, indent=2))


if __name__ == "__main__":
    main()
