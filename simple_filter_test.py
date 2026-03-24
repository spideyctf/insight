#!/usr/bin/env python
"""Direct test of filtering keywords."""

# Security-relevant keywords
SECURITY_KEYWORDS = [
    'auth', 'login', 'sudo', 'su ', 'password', 'failed', 'failure',
    'denied', 'permission', 'unauthorized', 'invalid', 'error',
    'authentication', 'session', 'ssh', 'sshd', 'pam',
    'executed', 'command', 'bash', 'shell', 'exec', 'spawn',
    'process', 'started', 'killed', 'crashed', 'exit', 'signal',
    'file', 'chmod', 'chown', 'access', 'write', 'read',
    'created', 'deleted', 'modified', 'removed',
    'connection', 'port', 'address', 'tcp', 'udp', 'socket',
    'connect', 'listen', 'accept', 'network', 'ip', 'address',
    'service', 'installed', 'removed', 'upgraded', 'package', 'apt', 'dpkg',
    'attack', 'intrusion', 'breach', 'threat', 'exploit', 'vulnerability',
    'certificate', 'ssl', 'tls', 'encryption', 'key',
    'warning', 'critical', 'alert', 'suspicious', 'abnormal',
    'anomaly', 'unusual', 'unexpected'
]

NOISE_KEYWORDS = [
    'kernel', 'kvm', 'nmi', 'memory', 'scheduling', 'cpu', 'irq',
    'smmu', 'paging', 'swap', 'oom', 'page', 'cache',
    'heartbeat', 'keepalive', 'health', 'probe', 'init',
    'systemd', 'upstart', 'cron', 'timer', 'periodic',
    'debug', 'trace', 'verbose', 'telemetry',
    'temperature', 'fan', 'battery', 'acpi', 'pci', 'usb',
    'hardware', 'device', 'peripheral'
]

def test_filter(message):
    """Test if a message would be filtered."""
    msg_lower = message.lower()
    
    # Check noise keywords first
    for keyword in NOISE_KEYWORDS:
        if keyword in msg_lower:
            return False, "NOISE"
    
    # Check security keywords
    for keyword in SECURITY_KEYWORDS:
        if keyword in msg_lower:
            return True, keyword
    
    return False, "NO_MATCH"

# Test cases
tests = [
    ("sudo user1 executed /bin/bash", True),
    ("sshd: Failed password for root", True),
    ("bash: process started", True),
    ("chmod 600 /etc/shadow", True),
    ("kernel: NMI watchdog", False),
    ("kernel: kvm memory issue", False),
    ("heartbeat keepalive", False),
    ("[DEBUG] telemetry trace", False),
    ("connection established", True),
    ("authentication error: denied", True),
]

print("FILTERING TEST RESULTS")
print("=" * 70)

passed = 0
for msg, expected in tests:
    is_kept, reason = test_filter(msg)
    status = "✓" if is_kept == expected else "✗"
    result = "KEPT" if is_kept else "FILTERED"
    print(f"{status} {result:8} ({reason:15}) - {msg[:50]}")
    if is_kept == expected:
        passed += 1

print("=" * 70)
print(f"Passed: {passed}/{len(tests)}")
if passed == len(tests):
    print("✓ All tests passed!")
else:
    print(f"✗ {len(tests) - passed} tests failed")
