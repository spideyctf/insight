#!/usr/bin/env python
"""
Fluent Bit Log Collector for InSight SOC

Orchestrates Fluent Bit for multi-source log collection (auditd, journalctl, syslog)
with API integration, state persistence, and automatic retries.

Architecture:
- Fluent Bit daemon collects logs from multiple sources (auditd, journalctl, syslog)
- Python wrapper manages Fluent Bit lifecycle and API communication
- Offline buffering if API is unavailable
- State persistence for cursor-based log tailing

Features:
- Multi-source log collection (auditd, journalctl, syslog)
- Automatic Fluent Bit daemon management
- HTTP output to InSight API with retry logic
- Local file backups for debugging
- Offline buffering and persistence
- Signal handling for graceful shutdown
- Health checks and status monitoring

Usage:
    # Start collector with API endpoint
    python fluent_bit_log_collector.py --device-id kali-vm-01 \\
        --host 192.168.29.60 --port 8000 --interval 30
    
    # With SSL
    python fluent_bit_log_collector.py --device-id server-01 \\
        --host api.example.com --port 443 --ssl
    
    # Check status
    python fluent_bit_log_collector.py --status --device-id kali-vm-01
    
    # Stop daemon
    python fluent_bit_log_collector.py --stop
"""

import os
import sys
import json
import time
import signal
import argparse
import logging
import platform
import subprocess
import requests
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict, field
from enum import Enum
import tempfile
import shutil
import psutil
from collections import defaultdict
try:
    from http.server import HTTPServer, BaseHTTPRequestHandler
    from urllib.parse import urlparse
except ImportError:
    from BaseHTTPServer import HTTPServer, BaseHTTPRequestHandler
    from urlparse import urlparse


# ============================================================
# Constants
# ============================================================
SCRIPT_DIR = Path(__file__).parent
FLUENTBIT_CONFIG = SCRIPT_DIR / "fluent-bit.conf"
PARSERS_CONFIG = SCRIPT_DIR / "parsers.conf"
STATE_DIR = SCRIPT_DIR / ".fluent-bit-state"
PID_FILE = STATE_DIR / "fluent-bit.pid"
LOG_FILE = STATE_DIR / "fluent-bit.log"


# ============================================================
# Setup Logging
# ============================================================
def setup_logging(log_level=logging.INFO):
    """Configure logging with both file and console output."""
    STATE_DIR.mkdir(exist_ok=True, parents=True)
    
    logger = logging.getLogger("FluentBitCollector")
    logger.setLevel(log_level)
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    console_format = logging.Formatter(
        '[%(asctime)s] [%(levelname)s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)
    
    # File handler
    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setLevel(log_level)
    file_handler.setFormatter(console_format)
    logger.addHandler(file_handler)
    
    return logger


logger = setup_logging()


# ============================================================
# Log Batching Server (Transforms Fluent Bit output to API format)
# ============================================================
class LogBatchingServer(BaseHTTPRequestHandler):
    """HTTP server that receives logs from Fluent Bit and batches them for the API."""
    
    # Class variables (shared across all instances)
    device_id = "unknown"
    hostname = "unknown"
    os_type = "unknown"
    api_client = None
    log_buffer = defaultdict(list)
    buffer_lock = threading.Lock()
    last_flush = time.time()
    flush_interval = 5  # seconds
    batch_size = 10
    
    def do_POST(self):
        """Handle POST requests from Fluent Bit."""
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            
            data = json.loads(body)
            
            # Fluent Bit sends as [[timestamp, record], [timestamp, record], ...]
            # or as a single record depending on configuration
            if isinstance(data, list) and data and isinstance(data[0], list):
                # Multiple records
                records = [record for _, record in data]
            elif isinstance(data, dict):
                # Single record
                records = [data]
            else:
                records = []
            
            # Add to buffer
            with LogBatchingServer.buffer_lock:
                for record in records:
                    LogBatchingServer.log_buffer[LogBatchingServer.device_id].append(record)
                
                # Check if should flush
                should_flush = (
                    len(LogBatchingServer.log_buffer[LogBatchingServer.device_id]) >= LogBatchingServer.batch_size or
                    (time.time() - LogBatchingServer.last_flush) >= LogBatchingServer.flush_interval
                )
                
                if should_flush:
                    self._flush_logs()
            
            # Send 200 OK
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                "status": "ok",
                "records_received": len(records),
                "batch_size": len(LogBatchingServer.log_buffer[LogBatchingServer.device_id])
            }).encode())
            
        except Exception as e:
            logger.error(f"Error in batching server: {e}")
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(e)}).encode())
    
    @staticmethod
    def _flush_logs():
        """Flush buffered logs to the InSight API."""
        device_id = LogBatchingServer.device_id
        logs_to_send = LogBatchingServer.log_buffer[device_id]
        
        if not logs_to_send or not LogBatchingServer.api_client:
            return
        
        try:
            # Transform logs to API format
            payload = {
                "device_id": device_id,
                "hostname": LogBatchingServer.hostname,
                "os": LogBatchingServer.os_type,
                "logs": logs_to_send,
                "timestamp": datetime.now().isoformat()
            }
            
            # Send to API
            response = requests.post(
                f"{LogBatchingServer.api_client.base_url}/api/logs/ingest",
                json=payload,
                timeout=10
            )
            
            if response.status_code == 200:
                logger.info(f"[FORWARDER] Sent {len(logs_to_send)} logs to API (batch: {len(logs_to_send)})")
                LogBatchingServer.log_buffer[device_id] = []
            else:
                logger.warning(f"[FORWARDER] API returned {response.status_code}: {response.text}")
        
        except Exception as e:
            logger.error(f"[FORWARDER] Failed to send logs: {e}")
        
        finally:
            LogBatchingServer.last_flush = time.time()
    
    def log_message(self, format, *args):
        """Suppress default HTTP server logging."""
        pass  # Suppress access logs


class BatchingHTTPServer(threading.Thread):
    """Run the log batching server in a separate thread."""
    
    def __init__(self, device_id: str, hostname: str, os_type: str, api_client, port: int = 9001):
        super().__init__(daemon=True)
        self.port = port
        self.server = None
        self.running = False
        
        # Set class variables
        LogBatchingServer.device_id = device_id
        LogBatchingServer.hostname = hostname
        LogBatchingServer.os_type = os_type
        LogBatchingServer.api_client = api_client
    
    def run(self):
        """Run the HTTP server."""
        try:
            self.server = HTTPServer(('127.0.0.1', self.port), LogBatchingServer)
            self.running = True
            logger.info(f"✓ Log batching server started on 127.0.0.1:{self.port}")
            self.server.serve_forever()
        except Exception as e:
            logger.error(f"Failed to start batching server: {e}")
            self.running = False
    
    def stop(self):
        """Stop the HTTP server."""
        if self.server:
            self.server.shutdown()
            self.running = False
            logger.info("Log batching server stopped")


# ============================================================
# Data Classes
# ============================================================
@dataclass
class FluentBitConfig:
    """Fluent Bit configuration parameters."""
    device_id: str
    hostname: str
    os_type: str
    api_host: str
    api_port: int
    api_ssl: bool
    flush_interval: int = 1
    mem_buf_limit: str = "50MB"
    parsers_file: Path = PARSERS_CONFIG
    config_file: Path = FLUENTBIT_CONFIG


# ============================================================
# Fluent Bit Manager
# ============================================================
class FluentBitManager:
    """Manages Fluent Bit daemon lifecycle and configuration."""
    
    def __init__(self, config: FluentBitConfig):
        self.config = config
        self.process = None
        self.is_running = False
        self.logger = logger
        self._setup_signal_handlers()
    
    def _setup_signal_handlers(self):
        """Setup graceful shutdown on SIGTERM and SIGINT."""
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """Handle termination signals."""
        self.logger.info(f"Received signal {signum}, shutting down...")
        self.stop()
        sys.exit(0)
    
    def _generate_config(self) -> str:
        """Generate dynamic Fluent Bit configuration."""
        api_scheme = "https" if self.config.api_ssl else "http"
        
        config_content = f"""[SERVICE]
    Flush         {self.config.flush_interval}
    Log_Level     info
    Daemon        Off
    Parsers_File  {self.config.parsers_file}
    HTTP_Server   On
    HTTP_Listen   0.0.0.0
    HTTP_Port     2020


# ============================================================
# INPUT: auditd logs
# ============================================================
[INPUT]
    Name              tail
    Path              /var/log/audit/audit.log
    Parser            auditd
    Tag               auditd.*
    Refresh_Interval  5
    Mem_Buf_Limit     {self.config.mem_buf_limit}
    Skip_Long_Lines   On
    DB                /tmp/fluent-bit-auditd.db
    DB.Sync           Normal


# ============================================================
# INPUT: journalctl (systemd logs)
# ============================================================
[INPUT]
    Name              systemd
    Tag               systemd.*
    Path              /var/log/journal
    Read_From_Tail    On
    Strip_Underscores On
    DB                /tmp/fluent-bit-journalctl.db
    DB.Sync           Normal


# ============================================================
# INPUT: syslog and auth logs
# ============================================================
[INPUT]
    Name              tail
    Path              /var/log/auth.log,/var/log/secure,/var/log/messages,/var/log/syslog
    Parser            syslog
    Tag               syslog.*
    Refresh_Interval  5
    Mem_Buf_Limit     {self.config.mem_buf_limit}
    Skip_Long_Lines   On
    DB                /tmp/fluent-bit-syslog.db
    DB.Sync           Normal


# ============================================================
# FILTER: Add metadata
# ============================================================
[FILTER]
    Name    record_modifier
    Match   *
    Record  source               fluent-bit
    Record  device_id            {self.config.device_id}
    Record  hostname             {self.config.hostname}
    Record  os                   {self.config.os_type}


# ============================================================
# OUTPUT: HTTP to Local Log Batching Server
# ============================================================
# Logs are sent to local Python server which batches and forwards to API
[OUTPUT]
    Name            http
    Match           *
    Host            127.0.0.1
    Port            9001
    URI             /logs
    Format          json_lines
    json_date_key   ingested_at
    
    # Retry configuration
    Retry_Limit     5
    
    # Headers
    Header          Content-Type application/json


# ============================================================
# OUTPUT: Local file backup
# ============================================================
[OUTPUT]
    Name            file
    Match           *
    Path            {STATE_DIR}/logs-%Y%m%d-%H%M%S.json
    Format          json_lines
"""
        return config_content
    
    def _write_config(self) -> Path:
        """Write dynamic configuration to temporary file."""
        config_dir = tempfile.gettempdir()
        config_path = Path(config_dir) / f"fluent-bit-{self.config.device_id}.conf"
        
        config_content = self._generate_config()
        config_path.write_text(config_content)
        
        self.logger.debug(f"Generated Fluent Bit config: {config_path}")
        return config_path
    
    def start(self) -> bool:
        """Start Fluent Bit daemon."""
        if self.is_running:
            self.logger.warning("Fluent Bit is already running")
            return True
        
        STATE_DIR.mkdir(exist_ok=True, parents=True)
        
        try:
            config_path = self._write_config()
            
            # Try to find fluent-bit binary
            fluentbit_cmd = self._find_fluentbit()
            if not fluentbit_cmd:
                self.logger.error("fluent-bit binary not found in PATH")
                return False
            
            # Start Fluent Bit process with sudo for log file access
            # Required because /var/log/audit/audit.log is root-readable only
            cmd = [
                "sudo",
                "-n",  # Non-interactive (fail if password needed)
                fluentbit_cmd,
                "-c", str(config_path),
                "-v"
            ]
            
            self.logger.info(f"Starting Fluent Bit: {' '.join(cmd)}")
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            
            # Check if process started successfully (give it 2 seconds)
            time.sleep(0.5)
            if self.process.poll() is not None:
                # Process already exited - get error message
                _, stderr = self.process.communicate()
                error_msg = stderr.strip() if stderr else "Unknown error"
                self.logger.error(f"Fluent Bit failed to start: {error_msg}")
                if "sudo" in error_msg.lower():
                    self.logger.error("SOLUTION: Configure passwordless sudo for Fluent Bit:")
                    self.logger.error("  1. Run: sudo visudo")
                    self.logger.error("  2. Add line: %adm ALL=(ALL) NOPASSWD: /usr/local/bin/fluent-bit")
                    self.logger.error("  3. Add user to adm group: sudo usermod -aG adm $USER")
                return False
            
            # Save PID
            PID_FILE.write_text(str(self.process.pid))
            self.is_running = True
            
            self.logger.info(f"✓ Fluent Bit started with PID {self.process.pid}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to start Fluent Bit: {e}")
            return False
    
    def stop(self) -> bool:
        """Stop Fluent Bit daemon."""
        if not self.is_running:
            self.logger.warning("Fluent Bit is not running")
            return True
        
        try:
            if self.process:
                self.process.terminate()
                self.process.wait(timeout=5)
            
            self.is_running = False
            PID_FILE.unlink(missing_ok=True)
            self.logger.info("✓ Fluent Bit stopped")
            return True
            
        except subprocess.TimeoutExpired:
            self.logger.warning("Fluent Bit did not terminate, killing forcefully...")
            if self.process:
                self.process.kill()
            self.is_running = False
            return False
        except Exception as e:
            self.logger.error(f"Error stopping Fluent Bit: {e}")
            return False
    
    def get_status(self) -> Dict[str, Any]:
        """Get Fluent Bit daemon status."""
        status = {
            "running": self.is_running,
            "pid": None,
            "uptime": None,
            "memory_mb": None,
            "cpu_percent": None
        }
        
        if PID_FILE.exists():
            try:
                pid = int(PID_FILE.read_text().strip())
                process = psutil.Process(pid)
                
                status["pid"] = pid
                status["running"] = process.is_running()
                status["memory_mb"] = process.memory_info().rss / 1024 / 1024
                status["cpu_percent"] = process.cpu_percent(interval=0.1)
                
                with_stats = "(started at " + datetime.fromtimestamp(process.create_time()).isoformat() + ")"
                status["uptime"] = int(time.time() - process.create_time())
                
            except (ValueError, psutil.NoSuchProcess):
                pass
        
        return status
    
    @staticmethod
    def _find_fluentbit() -> Optional[str]:
        """Find fluent-bit binary in system PATH."""
        import shutil
        return shutil.which("fluent-bit")
    
    def health_check(self) -> bool:
        """Check if Fluent Bit is healthy."""
        try:
            response = requests.get("http://127.0.0.1:2020/api/v1/health", timeout=2)
            return response.status_code == 200
        except Exception:
            return False


# ============================================================
# API Client
# ============================================================
class APIClient:
    """HTTP client for communicating with InSight API."""
    
    def __init__(self, host: str, port: int, ssl: bool = False, device_id: str = ""):
        self.scheme = "https" if ssl else "http"
        self.host = host
        self.port = port
        self.device_id = device_id
        self.base_url = f"{self.scheme}://{host}:{port}"
        self.logger = logger
    
    def health_check(self) -> Tuple[bool, str]:
        """Check API health."""
        try:
            response = requests.get(
                f"{self.base_url}/health",
                timeout=5
            )
            return response.status_code == 200, response.text
        except Exception as e:
            return False, str(e)
    
    def get_config(self) -> Optional[Dict]:
        """Get InSight configuration from API."""
        try:
            response = requests.get(
                f"{self.base_url}/status",
                timeout=5
            )
            if response.status_code == 200:
                return response.json()
        except Exception as e:
            self.logger.warning(f"Failed to get config: {e}")
        return None


# ============================================================
# Main Collector Orchestrator
# ============================================================
class FluentBitLogCollector:
    """Main orchestrator for Fluent Bit-based log collection."""
    
    def __init__(self, config: FluentBitConfig):
        self.config = config
        self.fb_manager = FluentBitManager(config)
        self.api_client = APIClient(
            config.api_host,
            config.api_port,
            config.api_ssl,
            config.device_id
        )
        self.logger = logger
        self.batching_server = BatchingHTTPServer(
            config.device_id,
            config.hostname,
            config.os_type,
            self.api_client,
            port=9001
        )
    
    def run(self):
        """Start the collector and run monitoring loop."""
        self.logger.info("=" * 60)
        self.logger.info("InSight Fluent Bit Log Collector v1.0")
        self.logger.info("=" * 60)
        
        # Check API connectivity
        health, msg = self.api_client.health_check()
        if not health:
            self.logger.warning(f"⚠ API health check failed: {msg}")
        else:
            self.logger.info("✓ API is reachable")
        
        # Start log batching server (bridges Fluent Bit to InSight API)
        self.logger.info("Starting log batching server...")
        self.batching_server.start()
        time.sleep(0.5)  # Give server time to start
        
        if not self.batching_server.running:
            self.logger.error("Failed to start log batching server")
            sys.exit(1)
        
        # Start Fluent Bit
        if not self.fb_manager.start():
            self.logger.error("Failed to start Fluent Bit")
            self.batching_server.stop()
            sys.exit(1)
        
        # Monitoring loop
        self.logger.info("Starting log collection... (Press Ctrl+C to stop)")
        try:
            while True:
                time.sleep(5)
                
                # Check health
                if not self.fb_manager.health_check():
                    self.logger.warning("⚠ Fluent Bit health check failed")
                
                # Flush any remaining logs
                with LogBatchingServer.buffer_lock:
                    pending = len(LogBatchingServer.log_buffer.get(self.config.device_id, []))
                    if pending > 0 and (time.time() - LogBatchingServer.last_flush) > 10:
                        LogBatchingServer._flush_logs()
                
                # Log status periodically
                status = self.fb_manager.get_status()
                if status["running"]:
                    self.logger.debug(
                        f"Status: running | PID: {status['pid']} | "
                        f"Memory: {status['memory_mb']:.1f}MB | "
                        f"CPU: {status['cpu_percent']:.1f}%"
                    )
        
        except KeyboardInterrupt:
            self.logger.info("Shutting down...")
            self.batching_server.stop()
            self.fb_manager.stop()
            sys.exit(0)
    
    def show_status(self):
        """Display current collector status."""
        status = self.fb_manager.get_status()
        config = self.api_client.get_config()
        
        print("\n" + "=" * 60)
        print("InSight Fluent Bit Collector Status")
        print("=" * 60)
        
        print(f"\nConfiguration:")
        print(f"  Device ID: {self.config.device_id}")
        print(f"  Hostname: {self.config.hostname}")
        print(f"  OS Type: {self.config.os_type}")
        print(f"  API: {self.config.api_host}:{self.config.api_port}")
        
        print(f"\nFluent Bit Status:")
        print(f"  Running: {'Yes ✓' if status['running'] else 'No ✗'}")
        if status['pid']:
            print(f"  PID: {status['pid']}")
            print(f"  Memory: {status['memory_mb']:.1f} MB")
            print(f"  CPU: {status['cpu_percent']:.1f}%")
            print(f"  Uptime: {status['uptime']} seconds")
        
        print(f"\nKey Locations:")
        print(f"  State Dir: {STATE_DIR}")
        print(f"  Log File: {LOG_FILE}")
        
        if config:
            print(f"\nServer Configuration:")
            print(f"  Write Batch Size: {config.get('write_batch_size', 'N/A')}")
            print(f"  Write Timeout: {config.get('write_timeout_seconds', 'N/A')}s")
        
        print()


# ============================================================
# CLI
# ============================================================
def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="InSight Fluent Bit Log Collector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Start collector
  python fluent_bit_log_collector.py --device-id kali-vm-01 \\
      --host 192.168.29.60 --port 8000 --interval 30
  
  # Check status
  python fluent_bit_log_collector.py --status --device-id kali-vm-01
  
  # Stop daemon
  python fluent_bit_log_collector.py --stop
"""
    )
    
    parser.add_argument("--device-id", required=False, help="Device identifier")
    parser.add_argument("--host", default="127.0.0.1", help="API host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="API port (default: 8000)")
    parser.add_argument("--ssl", action="store_true", help="Use HTTPS")
    parser.add_argument("--interval", type=int, default=30, help="Flush interval in seconds (default: 30)")
    parser.add_argument("--status", action="store_true", help="Show collector status")
    parser.add_argument("--stop", action="store_true", help="Stop the collector")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    
    args = parser.parse_args()
    
    # Configure logging
    if args.debug:
        logger.setLevel(logging.DEBUG)
        for handler in logger.handlers:
            handler.setLevel(logging.DEBUG)
    
    # Status command
    if args.status:
        if not args.device_id:
            parser.error("--device-id is required for --status")
        
        config = FluentBitConfig(
            device_id=args.device_id,
            hostname=platform.node(),
            os_type=platform.system(),
            api_host=args.host,
            api_port=args.port,
            api_ssl=args.ssl
        )
        collector = FluentBitLogCollector(config)
        collector.show_status()
        return
    
    # Stop command
    if args.stop:
        manager = FluentBitManager(FluentBitConfig(
            device_id="default",
            hostname=platform.node(),
            os_type=platform.system(),
            api_host=args.host,
            api_port=args.port,
            api_ssl=args.ssl
        ))
        manager.stop()
        return
    
    # Run command (default)
    if not args.device_id:
        parser.error("--device-id is required to start the collector")
    
    config = FluentBitConfig(
        device_id=args.device_id,
        hostname=platform.node(),
        os_type=platform.system(),
        api_host=args.host,
        api_port=args.port,
        api_ssl=args.ssl,
        flush_interval=args.interval
    )
    
    collector = FluentBitLogCollector(config)
    collector.run()


if __name__ == "__main__":
    main()
