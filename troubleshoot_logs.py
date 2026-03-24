#!/usr/bin/env python
"""Troubleshoot missing nmap logs from Kali VM."""

import requests
import json
from pathlib import Path
from datetime import datetime

API_URL = "http://localhost:8000"

def check_api_status():
    """Check if API is responsive."""
    try:
        resp = requests.get(f"{API_URL}/docs", timeout=5)
        return resp.status_code == 200
    except:
        return False

def check_queue_status():
    """Check what devices are in the write queue."""
    try:
        resp = requests.get(f"{API_URL}/api/logs/queue-status", timeout=5)
        data = resp.json()
        return data.get('devices', {})
    except Exception as e:
        return f"Error: {e}"

def check_file_info():
    """Check what log files exist on disk."""
    try:
        resp = requests.get(f"{API_URL}/api/logs/file-info", timeout=5)
        data = resp.json()
        return data.get('devices', {})
    except Exception as e:
        return f"Error: {e}"

def check_storage_files():
    """List all stored log files."""
    logs_dir = Path("insight/logs")
    if not logs_dir.exists():
        return f"Directory {logs_dir} does not exist!"
    
    files = {}
    for f in logs_dir.glob("*_logs.json"):
        files[f.name] = {
            "size_kb": f.stat().st_size / 1024,
            "modified": datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
        }
    return files or "No log files found"

def search_for_nmap_logs():
    """Search all stored logs for nmap content."""
    logs_dir = Path("insight/logs")
    results = {}
    
    for log_file in logs_dir.glob("*_logs.json"):
        try:
            with open(log_file) as f:
                logs = json.load(f)
            
            nmap_count = 0
            for log in logs:
                log_str = json.dumps(log).lower()
                if "nmap" in log_str or "port" in log_str or "scan" in log_str:
                    nmap_count += 1
            
            results[log_file.name] = {
                "total_logs": len(logs),
                "nmap_related": nmap_count,
            }
        except Exception as e:
            results[log_file.name] = f"Error reading: {e}"
    
    return results

def main():
    print("=" * 60)
    print("InSight Log Troubleshooting")
    print("=" * 60)
    
    print("\n1. API STATUS:")
    api_ok = check_api_status()
    print(f"   API Responsive: {'✓ YES' if api_ok else '✗ NO'}")
    
    print("\n2. WRITE QUEUE STATUS:")
    queue = check_queue_status()
    if isinstance(queue, dict):
        if queue:
            for device, info in queue.items():
                logs_in_queue = info.get('logs_in_queue', 0)
                status = "⚠️ PENDING" if logs_in_queue > 0 else "✓ EMPTY"
                print(f"   {device}: {logs_in_queue} logs {status}")
        else:
            print("   No devices in queue (empty)")
    else:
        print(f"   ERROR: {queue}")
    
    print("\n3. STORED LOG FILES:")
    storage = check_storage_files()
    if isinstance(storage, dict):
        for filename, info in storage.items():
            print(f"   {filename}")
            print(f"     Size: {info['size_kb']:.1f} KB")
            print(f"     Modified: {info['modified']}")
    else:
        print(f"   {storage}")
    
    print("\n4. LOG FILE INFO (from API):")
    files = check_file_info()
    if isinstance(files, dict):
        for device, info in files.items():
            exists = "YES ✓" if info.get('file_exists') else "NO ✗"
            age_sec = info.get('last_modified_age_seconds', 'N/A')
            freshness = info.get('freshness_status', 'UNKNOWN')
            print(f"   {device}")
            print(f"     Exists: {exists}")
            print(f"     Age: {age_sec}s")
            print(f"     Status: {freshness}")
    else:
        print(f"   ERROR: {files}")
    
    print("\n5. SEARCH FOR NMAP LOGS:")
    nmap_search = search_for_nmap_logs()
    if isinstance(nmap_search, dict):
        found_any = False
        for filename, info in nmap_search.items():
            if isinstance(info, dict):
                if info.get('nmap_related', 0) > 0:
                    print(f"   ✓ {filename}: {info['nmap_related']} nmap-related logs found!")
                    found_any = True
                    continue
            print(f"   ✗ {filename}: No nmap logs")
        if not found_any:
            print("   NO nmap logs found in any stored files")
    
    print("\n" + "=" * 60)
    print("DIAGNOSIS:")
    print("=" * 60)
    
    if not api_ok:
        print("⚠️  API is not responding. Start it with:")
        print("   python -m uvicorn insight.api.main:app --host 0.0.0.0 --port 8000")
    
    if isinstance(queue, dict) and 's' not in queue and 'kali-vm-01' not in queue:
        print("⚠️  No devices sending logs. Check network connectivity from Kali VM.")
        print("   Device ID 's' should show up in queue after sending logs.")
    elif isinstance(queue, dict) and 's' in queue and queue['s']['logs_in_queue'] > 0:
        print(f"ℹ️  Device 's' has {queue['s']['logs_in_queue']} logs in queue (not yet written to disk).")
        print("   They will be flushed soon.")
    elif not nmap_search or (isinstance(nmap_search, dict) and all(
        isinstance(v, dict) and v.get('nmap_related', 0) == 0 for v in nmap_search.values()
    )):
        print("⚠️  No nmap logs found in storage. Possible causes:")
        print("   1. Nmap scan output isn't being captured by log collectors")
        print("   2. Device 's' hasn't connected to API yet")
        print("   3. Logs are in queue but not yet flushed to disk")
        print("\nNext steps:")
        print("   • Verify Kali VM is configured to send logs to this API")
        print("   • Check firewall rules (port 8000)")
        print("   • Run: tail -f insight/logs/s_logs.json (wait for file to appear)")
        print("   • Re-run nmap scan and observe in real-time")

if __name__ == "__main__":
    main()
