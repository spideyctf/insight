#!/usr/bin/env python
"""
Remote Log Viewer

Interactive viewer for logs collected from remote devices.

Usage:
    python scripts/log_viewer.py
    
Commands:
    devices - List all connected devices
    logs <device_id> - View logs from specific device
    summary - Show log summary
    export <device_id> - Export logs to CSV
    clear <device_id> - Clear logs for device
    help - Show this help
    exit - Exit viewer
"""

import requests
import json
from datetime import datetime
from typing import List, Dict, Any

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None

class RemoteLogViewer:
    """Interactive viewer for remote logs."""
    
    def __init__(self, api_url: str = "http://localhost:8000"):
        """Initialize log viewer."""
        self.api_url = api_url
        self.base_url = f"{api_url}/api/logs"
    
    def get_devices(self) -> Dict[str, Any]:
        """Get list of connected devices."""
        try:
            response = requests.get(f"{self.base_url}/devices")
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def get_logs(
        self,
        device_id: str = None,
        limit: int = 100,
        source: str = None,
        severity: str = None
    ) -> Dict[str, Any]:
        """Get logs with optional filters."""
        try:
            params = {"limit": limit}
            if device_id:
                params["device_id"] = device_id
            if source:
                params["source"] = source
            if severity:
                params["severity"] = severity
            
            response = requests.get(f"{self.base_url}", params=params)
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def get_summary(self) -> Dict[str, Any]:
        """Get log summary."""
        try:
            response = requests.get(f"{self.base_url}/summary")
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def clear_logs(self, device_id: str = None) -> Dict[str, Any]:
        """Clear logs for device or all."""
        try:
            params = {}
            if device_id:
                params["device_id"] = device_id
            
            response = requests.delete(f"{self.base_url}/clear", params=params)
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def export_csv(self, device_id: str, filename: str = None):
        """Export logs to CSV."""
        import csv
        
        if not filename:
            filename = f"logs_{device_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        try:
            logs = self.get_logs(device_id=device_id, limit=10000)
            
            if "error" in logs:
                print(f"❌ Error: {logs['error']}")
                return
            
            if not logs.get("logs"):
                print(f"No logs to export for {device_id}")
                return
            
            # Write to CSV
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=logs["logs"][0].keys()
                )
                writer.writeheader()
                writer.writerows(logs["logs"])
            
            print(f"✅ Exported {len(logs['logs'])} logs to {filename}")
        
        except Exception as e:
            print(f"❌ Error exporting: {e}")
    
    def print_devices(self):
        """Print connected devices in formatted table."""
        data = self.get_devices()
        
        if "error" in data:
            print(f"❌ Error: {data['error']}")
            return
        
        if not data.get("devices"):
            print("📭 No connected devices")
            return
        
        print(f"\n📊 Connected Devices ({data['total_devices']})")
        print("=" * 80)
        
        table_data = []
        for device in data["devices"]:
            table_data.append([
                device["device_id"],
                device["hostname"],
                device["os"],
                device["log_count"],
                device["last_update"][:19]  # Truncate timestamp
            ])
        
        headers = ["Device ID", "Hostname", "OS", "Log Count", "Last Update"]
        print(tabulate(table_data, headers=headers, tablefmt="grid"))
        print()
    
    def print_summary(self):
        """Print log summary."""
        data = self.get_summary()
        
        if "error" in data:
            print(f"❌ Error: {data['error']}")
            return
        
        print(f"\n📈 Log Summary")
        print("=" * 80)
        print(f"Total Logs: {data['total_logs']}")
        print(f"\nBy Device:")
        for device, count in data["by_device"].items():
            print(f"  • {device}: {count}")
        
        print(f"\nBy Source:")
        for source, count in data["by_source"].items():
            print(f"  • {source}: {count}")
        
        print(f"\nBy Severity:")
        for severity, count in data["by_severity"].items():
            print(f"  • {severity}: {count}")
        
        print()
    
    def print_logs(
        self,
        device_id: str,
        limit: int = 50,
        source: str = None,
        severity: str = None
    ):
        """Print logs in formatted view."""
        data = self.get_logs(device_id, limit=limit, source=source, severity=severity)
        
        if "error" in data:
            print(f"❌ Error: {data['error']}")
            return
        
        print(f"\n📋 Logs from {device_id} ({data['total_logs']} total)")
        print("=" * 100)
        
        if not data.get("logs"):
            print("No logs found")
            return
        
        for i, log in enumerate(data["logs"][:limit], 1):
            timestamp = log.get("timestamp", "N/A")[:19]
            source = log.get("source", "N/A")
            severity = log.get("severity", "N/A")
            message = log.get("message", "")[:80]
            
            print(f"\n[{i}] {timestamp} | {source} | {severity}")
            print(f"    Message: {message}")
            if log.get("event_id"):
                print(f"    Event ID: {log['event_id']}")
            if log.get("user"):
                print(f"    User: {log['user']}")
        
        print()
    
    def interactive(self):
        """Run interactive mode."""
        print("\n" + "="*80)
        print("  InSight Remote Log Viewer")
        print("="*80)
        print(f"API: {self.api_url}")
        print("Type 'help' for commands\n")
        
        while True:
            try:
                cmd = input("insight-logs> ").strip().lower()
                
                if not cmd:
                    continue
                
                parts = cmd.split(maxsplit=1)
                command = parts[0]
                arg = parts[1] if len(parts) > 1 else None
                
                if command == "help":
                    print("""
Commands:
  devices              - List all connected devices
  logs <device_id>     - View logs from device
  logs <device_id> <N> - View last N logs from device
  summary              - Show log summary
  export <device_id>   - Export logs to CSV
  clear <device_id>    - Clear logs for device
  clear                - Clear all logs
  high-risk            - Show HIGH and CRITICAL logs
  exit/quit            - Exit viewer
                    """)
                
                elif command == "devices":
                    self.print_devices()
                
                elif command == "summary":
                    self.print_summary()
                
                elif command == "logs":
                    if not arg:
                        print("❌ Usage: logs <device_id> [limit]")
                        continue
                    
                    parts = arg.split()
                    device_id = parts[0]
                    limit = int(parts[1]) if len(parts) > 1 else 50
                    
                    self.print_logs(device_id, limit=limit)
                
                elif command == "export":
                    if not arg:
                        print("❌ Usage: export <device_id>")
                        continue
                    self.export_csv(arg)
                
                elif command == "clear":
                    if arg:
                        confirm = input(f"Clear logs for {arg}? (yes/no): ")
                        if confirm.lower() == "yes":
                            result = self.clear_logs(arg)
                            if "error" not in result:
                                print(f"✅ {result.get('message', 'Cleared')}")
                            else:
                                print(f"❌ Error: {result['error']}")
                    else:
                        confirm = input("Clear ALL logs? (yes/no): ")
                        if confirm.lower() == "yes":
                            result = self.clear_logs()
                            if "error" not in result:
                                print(f"✅ {result.get('message', 'Cleared')}")
                            else:
                                print(f"❌ Error: {result['error']}")
                
                elif command == "high-risk":
                    devices = self.get_devices()
                    for device in devices.get("devices", []):
                        self.print_logs(
                            device["device_id"],
                            limit=20,
                            severity="HIGH"
                        )
                
                elif command in ["exit", "quit"]:
                    print("👋 Goodbye!")
                    break
                
                else:
                    print(f"❌ Unknown command: {command}. Type 'help' for commands.")
            
            except KeyboardInterrupt:
                print("\n👋 Goodbye!")
                break
            except Exception as e:
                print(f"❌ Error: {e}")


def main():
    """CLI entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Remote Log Viewer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Interactive mode (recommended)
  python scripts/log_viewer.py
  
  # Query logs from specific device
  python scripts/log_viewer.py --device vm-01 --limit 50
  
  # Export logs to CSV
  python scripts/log_viewer.py --device vm-01 --export
  
  # Get summary
  python scripts/log_viewer.py --summary
        """
    )
    
    parser.add_argument("--api", default="http://localhost:8000", help="API URL")
    parser.add_argument("--device", help="Device ID to query")
    parser.add_argument("--limit", type=int, default=50, help="Number of logs to show")
    parser.add_argument("--summary", action="store_true", help="Show summary only")
    parser.add_argument("--export", action="store_true", help="Export to CSV")
    parser.add_argument("--severity", help="Filter by severity (HIGH, CRITICAL, etc.)")
    
    args = parser.parse_args()
    
    viewer = RemoteLogViewer(args.api)
    
    # If no specific query, use interactive mode
    if not args.device and not args.summary:
        viewer.interactive()
    else:
        # Command-line mode
        if args.summary:
            viewer.print_summary()
        
        if args.device:
            if args.export:
                viewer.export_csv(args.device)
            else:
                viewer.print_logs(args.device, limit=args.limit, severity=args.severity)


if __name__ == "__main__":
    try:
        from tabulate import tabulate
    except ImportError:
        print("Installing dependencies...")
        import subprocess
        subprocess.check_call(["pip", "install", "tabulate"])
        from tabulate import tabulate
    
    main()
