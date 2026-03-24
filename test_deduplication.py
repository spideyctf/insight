#!/usr/bin/env python3
"""
Deduplication System Test & Demo

This script demonstrates the log deduplication system in action.
It creates test log entries, sends them through the API, and verifies
that duplicates are correctly identified and filtered.

Usage:
    python test_deduplication.py
"""

import json
import requests
import time
import hashlib
from datetime import datetime
from typing import List, Dict, Any

# Configure API endpoint
API_BASE_URL = "http://localhost:8000"
API_LOGS_INGEST = f"{API_BASE_URL}/api/logs/ingest"
API_DEDUP_STATS = f"{API_BASE_URL}/api/logs/deduplication-stats"

# Test device ID
TEST_DEVICE_ID = "test-device-001"
TEST_HOSTNAME = "workstation-001"
TEST_OS = "Windows 10"


def create_test_log_entry(
    source: str = "windows_event_viewer",
    event_id: int = 4625,
    message: str = "An account failed to log on",
    severity: str = "MEDIUM",
    username: str = "john.doe",
    source_ip: str = "192.168.1.100",
    # Slight variations to test dedup
    offset: int = 0,
) -> Dict[str, Any]:
    """Create a test log entry."""
    timestamp = datetime.now().isoformat()
    
    return {
        "source": source,
        "event_id": event_id,
        "message": message,
        "severity": severity,
        "logfile": "Security.evtx",
        "username": username,
        "source_ip": source_ip,
        "timestamp": timestamp,
        "extra": {
            "offset": offset,
            "test_run_id": datetime.now().strftime("%Y%m%d_%H%M%S")
        }
    }


def create_batch_with_duplicates(batch_size: int = 100) -> List[Dict[str, Any]]:
    """
    Create a batch with realistic duplicates.
    
    Simulates:
    - Multiple failed login attempts from same user/IP (20%)
    - Repeated system events (30%)  
    - Unique application logs (50%)
    """
    logs = []
    
    # 1. Duplicate failed login attempts (20%)
    for i in range(int(batch_size * 0.2)):
        logs.append(create_test_log_entry(
            username="john.doe",
            source_ip="192.168.1.100",
            offset=i
        ))
    
    # 2. Repeated system events (30%)
    for i in range(int(batch_size * 0.3)):
        logs.append(create_test_log_entry(
            event_id=1000,
            message="System event occurred",
            username="SYSTEM",
            source_ip="127.0.0.1",
            offset=i
        ))
    
    # 3. Unique application logs (50%)
    for i in range(int(batch_size * 0.5)):
        logs.append(create_test_log_entry(
            source="application_log",
            event_id=2000 + i,
            message=f"Application event {i}",
            username=f"user_{i}",
            source_ip=f"192.168.1.{100 + (i % 100)}",
            offset=i
        ))
    
    return logs


def send_logs_batch(logs: List[Dict[str, Any]], batch_num: int = 1) -> Dict[str, Any]:
    """Send a batch of logs to the API."""
    payload = {
        "device_id": TEST_DEVICE_ID,
        "hostname": TEST_HOSTNAME,
        "os": TEST_OS,
        "logs": logs,
        "timestamp": datetime.now().isoformat()
    }
    
    print(f"\n[BATCH {batch_num}] Sending {len(logs)} logs...")
    
    try:
        response = requests.post(API_LOGS_INGEST, json=payload)
        response.raise_for_status()
        
        result = response.json()
        print(f"  ✓ Response: {result['status']}")
        print(f"    Message: {result['message']}")
        return result
    except Exception as e:
        print(f"  ✗ Error: {e}")
        return None


def get_dedup_stats() -> Dict[str, Any]:
    """Get current deduplication statistics."""
    try:
        response = requests.get(API_DEDUP_STATS)
        response.raise_for_status()
        return response.json()
    except Exception as e:
        print(f"Error fetching stats: {e}")
        return None


def print_dedup_stats(stats: Dict[str, Any]) -> None:
    """Pretty print deduplication statistics."""
    if not stats:
        print("❌ Could not fetch statistics")
        return
    
    print("\n" + "="*70)
    print("DEDUPLICATION STATISTICS")
    print("="*70)
    print(f"Status: {stats['status']}")
    print(f"Total devices tracked: {stats['total_devices_tracked']}")
    print(f"Dedup window: {stats['deduplication_window_seconds']}s")
    print(f"Report time: {stats['timestamp']}")
    
    devices = stats.get('devices', {})
    if not devices:
        print("No device statistics available yet.")
        return
    
    for device_id, dev_stats in devices.items():
        print(f"\n  Device: {device_id}")
        print(f"    Total logs seen: {dev_stats['total_seen']:,}")
        print(f"    Duplicates filtered: {dev_stats['duplicates_filtered']:,}")
        print(f"    Duplicate ratio: {dev_stats['duplicate_ratio_percent']:.2f}%")
        print(f"    Unique logs stored: {dev_stats['unique_logs_percent']:.2f}%")
        print(f"    Cache size: {dev_stats['cache_size']:,} unique hashes")
        
        # Calculate storage savings
        if dev_stats['total_seen'] > 0:
            avg_bytes_per_log = 500  # Rough estimate
            saved_bytes = dev_stats['duplicates_filtered'] * avg_bytes_per_log
            saved_mb = saved_bytes / (1024 * 1024)
            print(f"    Est. storage saved: ~{saved_mb:.2f} MB")


def test_scenario_1_basic_duplicates():
    """Test Scenario 1: Basic duplicate detection"""
    print("\n" + "="*70)
    print("TEST SCENARIO 1: Basic Duplicate Detection")
    print("="*70)
    print("Sending 100 logs with 50% duplicates...")
    
    logs = create_batch_with_duplicates(100)
    send_logs_batch(logs, batch_num=1)
    
    # Wait for async processing
    time.sleep(2)
    
    print("\n📊 Checking deduplication statistics...")
    stats = get_dedup_stats()
    print_dedup_stats(stats)


def test_scenario_2_repeated_batches():
    """Test Scenario 2: Repeated batches (tests historical dedup)"""
    print("\n" + "="*70)
    print("TEST SCENARIO 2: Repeated Batches (Historical Dedup)")
    print("="*70)
    
    print("Sending SAME 100 logs 3 times in succession...")
    print("Expected: After 1st batch, 2nd & 3rd batches should be ~100% deduplicated")
    
    logs = create_batch_with_duplicates(100)
    
    for batch_num in range(1, 4):
        send_logs_batch(logs, batch_num=batch_num)
        time.sleep(0.5)
    
    time.sleep(2)
    
    print("\n📊 Checking deduplication statistics...")
    stats = get_dedup_stats()
    print_dedup_stats(stats)


def test_scenario_3_different_logs():
    """Test Scenario 3: Completely different logs (no duplicates)"""
    print("\n" + "="*70)
    print("TEST SCENARIO 3: Different Logs (No Duplicates)")
    print("="*70)
    
    print("Sending 200 completely unique logs...")
    print("Expected: ~0% duplicates")
    
    logs = []
    for i in range(200):
        logs.append(create_test_log_entry(
            event_id=9000 + i,
            message=f"Unique event {i}",
            username=f"unique_user_{i}",
            source_ip=f"10.0.{i//256}.{i%256}",
            offset=i
        ))
    
    send_logs_batch(logs, batch_num=1)
    time.sleep(2)
    
    print("\n📊 Checking deduplication statistics...")
    stats = get_dedup_stats()
    print_dedup_stats(stats)


def test_scenario_4_mixed_loads():
    """Test Scenario 4: Mixed real-world patterns"""
    print("\n" + "="*70)
    print("TEST SCENARIO 4: Mixed Real-World Patterns")
    print("="*70)
    
    print("Sending multiple batches with varying duplicate patterns...")
    
    # Batch 1: Mostly duplicates (high repetition)
    print("\nBatch 1: High repetition (80% duplicates)")
    logs1 = []
    for i in range(100):
        logs1.append(create_test_log_entry(
            event_id=5000,
            message="Failed login attempt",
            username="attacker",
            source_ip="203.0.113.50" if i < 80 else f"203.0.113.{50+i}",
            offset=i
        ))
    send_logs_batch(logs1, batch_num=1)
    time.sleep(0.5)
    
    # Batch 2: Mostly unique
    print("\nBatch 2: Low repetition (5% duplicates)")
    logs2 = []
    for i in range(100):
        logs2.append(create_test_log_entry(
            event_id=6000 + i,
            message=f"Event {i}",
            username=f"user_{i}",
            source_ip=f"192.168.{i//256}.{i%256}",
            offset=i
        ))
    send_logs_batch(logs2, batch_num=2)
    time.sleep(0.5)
    
    # Batch 3: Medium (30% duplicates from both previous batches)
    print("\nBatch 3: Medium (30% cross-batch duplicates)")
    logs3 = logs1[:30] + logs2[:20] + create_batch_with_duplicates(50)
    send_logs_batch(logs3, batch_num=3)
    
    time.sleep(2)
    
    print("\n📊 Checking deduplication statistics...")
    stats = get_dedup_stats()
    print_dedup_stats(stats)


def main():
    """Run deduplication tests."""
    print("\n" + "="*70)
    print("InSight Log Deduplication System - Test Suite")
    print("="*70)
    
    # Check API connectivity
    print("\n🔍 Checking API connectivity...")
    try:
        response = requests.get(f"{API_BASE_URL}/status")
        print(f"  ✓ API is up (status: {response.status_code})")
    except Exception as e:
        print(f"  ✗ Cannot connect to API: {e}")
        print(f"    Make sure the API is running at {API_BASE_URL}")
        return
    
    # Run test scenarios
    try:
        test_scenario_1_basic_duplicates()
        
        input("\nPress Enter to continue to Scenario 2...")
        test_scenario_2_repeated_batches()
        
        input("\nPress Enter to continue to Scenario 3...")
        test_scenario_3_different_logs()
        
        input("\nPress Enter to continue to Scenario 4...")
        test_scenario_4_mixed_loads()
        
    except KeyboardInterrupt:
        print("\n\n🛑 Test interrupted by user")
    except Exception as e:
        print(f"\n❌ Error during testing: {e}")
        import traceback
        traceback.print_exc()
    
    # Final statistics
    print("\n" + "="*70)
    print("FINAL DEDUPLICATION SUMMARY")
    print("="*70)
    final_stats = get_dedup_stats()
    print_dedup_stats(final_stats)
    
    print("\n✅ Test suite completed!")
    print("\nFor more information, see LOG_DEDUPLICATION.md")


if __name__ == "__main__":
    main()
