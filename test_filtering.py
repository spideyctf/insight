#!/usr/bin/env python
"""Test script to verify log filtering works correctly."""

import sys
sys.path.insert(0, 'd:\\TheLobe\\Projects\\insight-xai-insider-threat-detection')

from scripts.log_collector_agent import RemoteLogAgent

# Create an agent instance
agent = RemoteLogAgent(
    api_host="192.168.29.60",
    api_port=8000,
    device_id="test-device"
)

# Test logs
test_logs = [
    # Security-relevant logs (should be KEPT)
    {
        'source': 'linux_syslog',
        'message': 'sudo: user1: command="/bin/bash" ; USER="root"',
        'timestamp': '2024-01-01T00:00:00',
        'severity': 'MEDIUM',
        'log_type': 'auth'
    },
    {
        'source': 'linux_syslog',
        'message': 'sshd[1234]: Failed password for root from 192.168.1.1',
        'timestamp': '2024-01-01T00:00:01',
        'severity': 'HIGH',
        'log_type': 'auth'
    },
    {
        'source': 'linux_syslog',
        'message': 'bash: process started: /usr/bin/nmap -p 22,80,443 192.168.1.0/24',
        'timestamp': '2024-01-01T00:00:02',
        'severity': 'HIGH',
        'log_type': 'syslog'
    },
    {
        'source': 'linux_syslog',
        'message': 'chmod 600 /etc/shadow: permission changed',
        'timestamp': '2024-01-01T00:00:03',
        'severity': 'CRITICAL',
        'log_type': 'syslog'
    },
    {
        'source': 'linux_syslog',
        'message': 'connection established: 192.168.1.1:22 -> 10.0.0.1:443',
        'timestamp': '2024-01-01T00:00:04',
        'severity': 'MEDIUM',
        'log_type': 'syslog'
    },
    
    # Noise logs (should be FILTERED OUT)
    {
        'source': 'linux_syslog',
        'message': 'kernel: NMI watchdog: BUG: soft lockup - CPU#0 stuck for 32s!',
        'timestamp': '2024-01-01T00:00:05',
        'severity': 'MEDIUM',
        'log_type': 'kernel'
    },
    {
        'source': 'linux_syslog',
        'message': 'kernel: kvm: unreachable code: 0x8a54',
        'timestamp': '2024-01-01T00:00:06',
        'severity': 'LOW',
        'log_type': 'kernel'
    },
    {
        'source': 'linux_syslog',
        'message': 'systemd[1]: Started heartbeat probing service.',
        'timestamp': '2024-01-01T00:00:07',
        'severity': 'LOW',
        'log_type': 'syslog'
    },
    {
        'source': 'linux_syslog',
        'message': '[DEBUG] telemetry: internal trace log from library',
        'timestamp': '2024-01-01T00:00:08',
        'severity': 'LOW',
        'log_type': 'syslog'
    },
    {
        'source': 'linux_syslog',
        'message': 'kernel: page alloc: CPU 0 order=2 free_count=1024',
        'timestamp': '2024-01-01T00:00:09',
        'severity': 'LOW',
        'log_type': 'kernel'
    },
]

# Test filtering
print("=" * 70)
print("LOG FILTERING TEST")
print("=" * 70)
print(f"\nTotal test logs: {len(test_logs)}")

kept = []
filtered = []

for i, log in enumerate(test_logs):
    is_relevant = agent._is_security_relevant(log)
    
    if is_relevant:
        kept.append(log)
        print(f"\n✓ KEPT   [{i+1}] {log['message'][:60]}...")
    else:
        filtered.append(log)
        print(f"\n✗ FILTERED [{i+1}] {log['message'][:60]}...")

print("\n" + "=" * 70)
print("FILTERING RESULTS")
print("=" * 70)
print(f"Total logs: {len(test_logs)}")
print(f"Kept (security-relevant): {len(kept)} ({100*len(kept)//len(test_logs)}%)")
print(f"Filtered (noise): {len(filtered)} ({100*len(filtered)//len(test_logs)}%)")

print("\n✓ Security-relevant logs:")
for log in kept:
    print(f"  - {log['message'][:70]}")

print("\n✗ Filtered noise logs:")
for log in filtered:
    print(f"  - {log['message'][:70]}")

print("\n" + "=" * 70)
print("TEST COMPLETE")
print("=" * 70)

# Verify expected results
expected_kept = 5  # sudo, failed password, nmap, chmod, connection
expected_filtered = 5  # kernel NMI, kernel kvm, heartbeat, debug, page alloc

if len(kept) == expected_kept and len(filtered) == expected_filtered:
    print("\n✓ PASSED: Filtering works correctly!")
    sys.exit(0)
else:
    print(f"\n✗ FAILED: Expected {expected_kept} kept, {expected_filtered} filtered")
    print(f"         Got {len(kept)} kept, {len(filtered)} filtered")
    sys.exit(1)
