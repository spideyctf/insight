#!/usr/bin/env python
"""
Pre-flight checks for Fluent Bit Log Collector

Verifies all dependencies and system configuration before starting.
Run this BEFORE running fluent_bit_log_collector.py
"""

import sys
import shutil
import subprocess
import os
import requests
import argparse
from pathlib import Path


def check_fluent_bit():
    """Check if fluent-bit binary is installed and accessible."""
    print("Checking Fluent Bit installation...", end=" ")
    
    fb_path = shutil.which("fluent-bit")
    if not fb_path:
        print("❌ NOT FOUND")
        print("  → Install with: sudo apt-get install -y fluent-bit")
        return False
    
    try:
        result = subprocess.run(
            ["fluent-bit", "--version"],
            capture_output=True,
            text=True,
            timeout=5
        )
        version = result.stdout.strip().split('\n')[0] if result.stdout else "unknown"
        print(f"✓ ({version})")
        return True
    except Exception as e:
        print(f"❌ Error: {e}")
        return False


def check_python_modules():
    """Check if required Python modules are installed."""
    modules = {
        "psutil": "pip install psutil",
        "requests": "pip install requests",
    }
    
    all_ok = True
    for module, install_cmd in modules.items():
        print(f"Checking {module} module...", end=" ")
        try:
            __import__(module)
            print("✓")
        except ImportError:
            print(f"❌ NOT FOUND")
            print(f"  → Install with: {install_cmd}")
            all_ok = False
    
    return all_ok


def check_log_files():
    """Check if common log files are readable."""
    log_files = [
        "/var/log/audit/audit.log",
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/messages",
        "/var/log/syslog",
    ]
    
    print("\nChecking log file permissions:")
    found_any = False
    
    for log_file in log_files:
        path = Path(log_file)
        
        if path.exists():
            found_any = True
            if os.access(path, os.R_OK):
                print(f"  ✓ {log_file} (readable)")
            else:
                print(f"  ⚠ {log_file} (not readable)")
                print(f"    → Try: sudo setfacl -m u:$USER:r {log_file}")
        else:
            print(f"  - {log_file} (not found)")
    
    if not found_any:
        print("  ❌ No log files found!")
        print("  → This system may not have syslog or auditd configured")
        return False
    
    return True


def check_api_endpoint(host: str, port: int, ssl: bool = False):
    """Check if API endpoint is reachable."""
    scheme = "https" if ssl else "http"
    api_url = f"{scheme}://{host}:{port}"
    
    print(f"\nChecking API endpoint ({api_url})...", end=" ")
    
    try:
        response = requests.get(
            f"{api_url}/api/health",
            timeout=5,
            verify=False
        )
        if response.status_code == 200:
            print("✓ (reachable)")
            return True
        else:
            print(f"❌ (HTTP {response.status_code})")
            return False
    except requests.ConnectionError:
        print("❌ (connection refused)")
        return False
    except requests.Timeout:
        print("❌ (timeout)")
        return False
    except Exception as e:
        print(f"⚠ ({type(e).__name__}: {str(e)[:50]})")
        return False


def check_permissions():
    """Check if script directory is writable."""
    script_dir = Path(__file__).parent
    state_dir = script_dir / ".fluent-bit-state"
    
    print(f"\nChecking write permissions:")
    print(f"  Script dir: {script_dir}", end=" ")
    
    if os.access(script_dir, os.W_OK):
        print("✓")
    else:
        print("❌")
        return False
    
    # Try to create state dir
    try:
        state_dir.mkdir(exist_ok=True, parents=True)
        print(f"  State dir: {state_dir} ✓")
        return True
    except Exception as e:
        print(f"  State dir: ❌ ({e})")
        return False


def check_systemd():
    """Check if journalctl/systemd is available."""
    print("\nChecking systemd/journalctl...", end=" ")
    
    try:
        result = subprocess.run(
            ["journalctl", "--version"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            print("✓ (available)")
            return True
        else:
            print("⚠ (not available)")
            return False
    except Exception:
        print("⚠ (not available)")
        return False


def check_auditd():
    """Check if auditd is running."""
    print("Checking auditd daemon...", end=" ")
    
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "auditd"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            print("✓ (running)")
            return True
        else:
            print("⚠ (not running)")
            print("  → Start with: sudo systemctl start auditd")
            return False
    except Exception:
        print("⚠ (cannot check)")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Pre-flight checks for Fluent Bit Log Collector"
    )
    parser.add_argument("--host", default="127.0.0.1", help="API host to check")
    parser.add_argument("--port", type=int, default=8000, help="API port to check")
    parser.add_argument("--ssl", action="store_true", help="Use HTTPS for API check")
    parser.add_argument("--skip-api", action="store_true", help="Skip API endpoint check")
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("Fluent Bit Log Collector - Pre-flight Checks")
    print("=" * 60 + "\n")
    
    results = {
        "Fluent Bit": check_fluent_bit(),
        "Python Modules": check_python_modules(),
        "Log Files": check_log_files(),
        "Write Permissions": check_permissions(),
        "systemd/journalctl": check_systemd(),
        "auditd": check_auditd(),
    }
    
    if not args.skip_api:
        results["API Endpoint"] = check_api_endpoint(args.host, args.port, args.ssl)
    
    print("\n" + "=" * 60)
    print("Summary:")
    print("=" * 60)
    
    for check, result in results.items():
        status = "✓" if result else "❌"
        print(f"  {status} {check}")
    
    critical_passed = all([
        results.get("Fluent Bit", False),
        results.get("Python Modules", False),
        results.get("Write Permissions", False),
    ])
    
    print("\n" + "=" * 60)
    
    if critical_passed:
        print("✓ All critical checks passed!")
        print("\nReady to start collector:")
        print("  python fluent_bit_log_collector.py \\")
        print(f"    --device-id kali-vm-01 \\")
        print(f"    --host {args.host} \\")
        print(f"    --port {args.port}")
        return 0
    else:
        print("❌ Some critical checks failed!")
        print("Please fix the issues above and run again.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
