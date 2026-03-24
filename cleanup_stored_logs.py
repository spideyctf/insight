#!/usr/bin/env python3
"""
Log Deduplication Cleanup Utility

Scans existing log files in storage and removes duplicates,
preserving the first occurrence of each unique log.

Usage:
    python cleanup_stored_logs.py
    
This will:
1. Scan insight/logs/ directory for all device log files
2. Load each file and identify duplicates
3. Remove duplicates (keep first occurrence)
4. Write deduplicated logs back to disk
5. Report statistics on cleanup
"""

import json
import os
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Tuple

# Import deduplication functions from API
from insight.api.main import generate_log_fingerprint


def load_logs_from_file(filepath: str) -> Tuple[List[Dict[str, Any]], int]:
    """Load logs from JSON file."""
    try:
        with open(filepath, 'r') as f:
            logs = json.load(f)
        return logs, 0
    except Exception as e:
        print(f"  ❌ Error loading {filepath}: {e}")
        return [], 1


def deduplicate_stored_logs(logs: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int, Dict[str, int]]:
    """
    Deduplicate stored logs by fingerprint.
    
    Returns:
        Tuple of (deduplicated_logs, duplicates_removed, stats_by_source)
    """
    seen_hashes = {}  # hash -> (index, first_log)
    deduplicated = []
    duplicates_by_source = {}
    
    for idx, log in enumerate(logs):
        fingerprint = generate_log_fingerprint(log)
        
        if fingerprint not in seen_hashes:
            # First occurrence - keep it
            seen_hashes[fingerprint] = idx
            deduplicated.append(log)
            
            # Track by source
            source = log.get('source', 'unknown')
            if source not in duplicates_by_source:
                duplicates_by_source[source] = {'kept': 0, 'removed': 0}
            duplicates_by_source[source]['kept'] += 1
        else:
            # Duplicate - discard
            source = log.get('source', 'unknown')
            if source not in duplicates_by_source:
                duplicates_by_source[source] = {'kept': 0, 'removed': 0}
            duplicates_by_source[source]['removed'] += 1
    
    duplicates_removed = len(logs) - len(deduplicated)
    return deduplicated, duplicates_removed, duplicates_by_source


def save_logs_to_file(filepath: str, logs: List[Dict[str, Any]]) -> bool:
    """Save deduplicated logs back to file."""
    try:
        with open(filepath, 'w') as f:
            json.dump(logs, f, default=str, indent=2)
        return True
    except Exception as e:
        print(f"  ❌ Error saving {filepath}: {e}")
        return False


def cleanup_all_logs(logs_directory: str = "insight/logs") -> Dict[str, Any]:
    """
    Scan and clean all log files in the logs directory.
    
    Args:
        logs_directory: Path to logs directory
        
    Returns:
        Summary statistics
    """
    if not os.path.exists(logs_directory):
        print(f"❌ Logs directory not found: {logs_directory}")
        return {}
    
    # Find all log files
    log_files = list(Path(logs_directory).glob("*_logs.json"))
    
    if not log_files:
        print(f"⚠️  No log files found in {logs_directory}")
        return {}
    
    print(f"Found {len(log_files)} log files to process\n")
    
    total_stats = {
        'devices_processed': 0,
        'total_logs_before': 0,
        'total_logs_after': 0,
        'total_duplicates_removed': 0,
        'devices': {},
        'errors': 0
    }
    
    for log_file in sorted(log_files):
        device_id = log_file.stem.replace('_logs', '')
        
        print(f"🔍 Processing {device_id}...")
        
        # Load logs
        logs, load_error = load_logs_from_file(str(log_file))
        if load_error:
            total_stats['errors'] += 1
            continue
        
        if not logs:
            print(f"  ℹ️  No logs in file\n")
            continue
        
        print(f"  📊 Before: {len(logs):,} logs")
        
        # Deduplicate
        deduplicated, dup_count, stats_by_source = deduplicate_stored_logs(logs)
        
        print(f"  📊 After: {len(deduplicated):,} logs")
        print(f"  🗑️  Removed: {dup_count:,} duplicates ({dup_count/len(logs)*100:.1f}%)")
        
        # Show per-source stats
        for source, source_stats in stats_by_source.items():
            total = source_stats['kept'] + source_stats['removed']
            if source_stats['removed'] > 0:
                dup_ratio = source_stats['removed'] / total * 100
                print(f"    • {source}: {source_stats['kept']} kept, {source_stats['removed']} removed ({dup_ratio:.1f}%)")
        
        # Save if changes were made
        if dup_count > 0:
            if save_logs_to_file(str(log_file), deduplicated):
                print(f"  ✅ Saved deduplicated logs")
            else:
                total_stats['errors'] += 1
        else:
            print(f"  ℹ️  No duplicates found")
        
        # Update statistics
        total_stats['devices_processed'] += 1
        total_stats['total_logs_before'] += len(logs)
        total_stats['total_logs_after'] += len(deduplicated)
        total_stats['total_duplicates_removed'] += dup_count
        total_stats['devices'][device_id] = {
            'logs_before': len(logs),
            'logs_after': len(deduplicated),
            'duplicates_removed': dup_count,
            'duplicate_ratio_percent': dup_count / len(logs) * 100 if logs else 0,
            'source_stats': stats_by_source
        }
        
        print()
    
    return total_stats


def print_summary(stats: Dict[str, Any]) -> None:
    """Print cleanup summary."""
    if not stats:
        return
    
    print("=" * 70)
    print("DEDUPLICATION CLEANUP SUMMARY")
    print("=" * 70)
    
    print(f"Devices processed: {stats['devices_processed']}")
    print(f"Errors: {stats['errors']}")
    print()
    
    print(f"Total logs before: {stats['total_logs_before']:,}")
    print(f"Total logs after: {stats['total_logs_after']:,}")
    print(f"Total duplicates removed: {stats['total_duplicates_removed']:,}")
    
    if stats['total_logs_before'] > 0:
        dup_ratio = stats['total_duplicates_removed'] / stats['total_logs_before'] * 100
        print(f"Overall duplicate ratio: {dup_ratio:.2f}%")
    
    print()
    print("Storage Savings (estimated):")
    avg_bytes_per_log = 800  # Rough estimate for analyzed logs
    saved_bytes = stats['total_duplicates_removed'] * avg_bytes_per_log
    saved_kb = saved_bytes / 1024
    saved_mb = saved_kb / 1024
    
    if saved_mb > 1:
        print(f"  ~{saved_mb:.2f} MB")
    elif saved_kb > 1:
        print(f"  ~{saved_kb:.2f} KB")
    else:
        print(f"  ~{saved_bytes:.0f} bytes")
    
    print()
    print("Per-Device Breakdown:")
    print("-" * 70)
    
    for device_id, dev_stats in stats['devices'].items():
        dup_ratio = dev_stats['duplicate_ratio_percent']
        print(f"{device_id}:")
        print(f"  {dev_stats['logs_before']:,} → {dev_stats['logs_after']:,} "
              f"({dev_stats['duplicates_removed']:,} removed, {dup_ratio:.1f}%)")


def main():
    """Run cleanup."""
    print("\n" + "=" * 70)
    print("InSight Log Deduplication Cleanup Utility")
    print("=" * 70)
    print()
    
    # Prompt for confirmation
    print("This utility will:")
    print("1. Scan all log files in insight/logs/")
    print("2. Identify duplicate logs by fingerprint")
    print("3. Remove duplicates (keeping first occurrence)")
    print("4. Rewrite deduplicated logs to disk")
    print()
    
    response = input("Continue? (yes/no): ").strip().lower()
    if response not in ['yes', 'y']:
        print("Cancelled.")
        return
    
    print()
    
    # Run cleanup
    stats = cleanup_all_logs()
    
    # Print summary
    print_summary(stats)
    
    if stats['devices_processed'] > 0:
        print("\n✅ Cleanup completed successfully!")
        print(f"Processed {stats['devices_processed']} device(s)")
        
        if stats['total_duplicates_removed'] > 0:
            print(f"Removed {stats['total_duplicates_removed']:,} duplicate log entries")
        else:
            print("No duplicates found")
    else:
        print("\n❌ Cleanup failed or no logs to process")
    
    print("\nFor more information, see LOG_DEDUPLICATION.md")


if __name__ == "__main__":
    main()
