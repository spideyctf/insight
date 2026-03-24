# Fluent Bit Log Collector Setup Guide

## Overview

The Fluent Bit-based collector replaces the unified SOC collector with a lightweight, production-ready log aggregation solution. It features:

- **Multi-source collection**: auditd, journalctl, syslog (auth.log, secure, messages)
- **Fluent Bit daemon**: Native C-based log processor (low overhead)
- **Python orchestrator**: Manages daemon lifecycle and API communication
- **Offline buffering**: Automatically buffers logs when API is unavailable
- **State persistence**: Cursor-based log tailing to prevent duplicates

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     System Log Sources                       │
│  (auditd, journalctl, syslog, auth.log, secure, messages)   │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
         ┌───────────────────────────┐
         │  Fluent Bit Daemon        │
         │ ═════════════════════════ │
         │ • Tail logs               │
         │ • Parse with regex        │
         │ • Add metadata            │
         │ • Buffer to disk if down  │
         └────────────┬──────────────┘
                      │
                      ▼
      ┌─────────────────────────────┐
      │  Python Orchestrator        │
      │ (fluent_bit_log_collector)  │
      │ ═════════════════════════   │
      │ • Manage daemon lifecycle   │
      │ • Monitor health            │
      │ • Handle signals            │
      └────────────┬────────────────┘
                   │
                   ▼
         ┌──────────────────────┐
         │  InSight API         │
         │ /api/logs/ingest     │
         │ ════════════════════ │
         │ • SOC Filter         │
         │ • ML Pipeline        │
         │ • Risk Scoring       │
         │ • Persistence        │
         └──────────────────────┘
```

## Installation

### 1. Install Fluent Bit

**On Ubuntu/Debian:**
```bash
curl https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh
sudo systemctl start fluent-bit
```

**On CentOS/RHEL:**
```bash
wget https://packages.fluentbit.io/centos/fluent-bit.repo -O /etc/yum.repos.d/fluent-bit.repo
sudo yum install -y td-agent-bit
sudo systemctl start td-agent-bit
```

**On Kali/Debian (without system integration):**
```bash
sudo apt-get update
sudo apt-get install -y fluent-bit
```

### 2. Verify Installation

```bash
fluent-bit --version
which fluent-bit
```

### 3. Install Python Dependencies

```bash
pip install requests psutil
```

## Configuration Files

The collector uses three configuration files:

### fluent-bit.conf
Main Fluent Bit configuration containing:
- **SERVICE**: Global settings, daemon mode, HTTP server
- **INPUT plugins**:
  - `tail` for auditd, syslog, auth.log
  - `systemd` for journalctl
- **FILTER plugins**: Add metadata (device_id, hostname, os)
- **OUTPUT plugins**:
  - `http` output to InSight API
  - `file` output for local backup

### parsers.conf
Log parsing rules:
- **auditd parser**: Regex for auditd format
- **syslog parsers**: RFC 3164 and ISO 8601 formats
- **json parser**: For pre-structured logs
- **Multiline parser**: For stack traces

### fluent_bit_log_collector.py
Python orchestrator that:
- Generates dynamic Fluent Bit config
- Manages daemon lifecycle
- Monitors health and status
- Handles graceful shutdown

## Usage

### Starting the Collector

```bash
# Basic usage (Linux)
python fluent_bit_log_collector.py \
  --device-id kali-vm-01 \
  --host 192.168.29.60 \
  --port 8000

# With custom flush interval
python fluent_bit_log_collector.py \
  --device-id server-01 \
  --host api.example.com \
  --port 8000 \
  --interval 30

# With SSL
python fluent_bit_log_collector.py \
  --device-id secure-server \
  --host api.example.com \
  --port 443 \
  --ssl
```

### Checking Status

```bash
python fluent_bit_log_collector.py --status --device-id kali-vm-01
```

Output:
```
============================================================
InSight Fluent Bit Collector Status
============================================================

Configuration:
  Device ID: kali-vm-01
  Hostname: bb
  OS Type: Linux
  API: 192.168.29.60:8000

Fluent Bit Status:
  Running: Yes ✓
  PID: 12345
  Memory: 15.3 MB
  CPU: 0.2%
  Uptime: 3600 seconds

Key Locations:
  State Dir: /path/to/scripts/.fluent-bit-state
  Log File: /path/to/scripts/.fluent-bit-state/fluent-bit.log
```

### Stopping the Collector

```bash
python fluent_bit_log_collector.py --stop
```

## Log Flow

### 1. Collection
- Fluent Bit tails `/var/log/audit/audit.log`, `/var/log/auth.log`, etc.
- Uses cursor-based tailing (DB files in `/tmp/`) to track position
- Only reads new log lines after startup

### 2. Parsing
- **auditd logs**: Regex extracts message type, timestamp, sequence
- **syslog logs**: Regex extracts priority, timestamp, hostname, program, message
- **systemd logs**: JSON parsing from journal

### 3. Enrichment
- Adds metadata: `device_id`, `hostname`, `os`, `source: fluent-bit`
- Adds collection timestamp

### 4. Output
**Primary**: HTTP POST to `/api/logs/ingest`
- Batched every 1 second (configurable)
- Automatic retry (5 attempts)
- Buffered to `/tmp/fluent-bit-offload/` if API unavailable

**Secondary**: Local JSON backup to `.fluent-bit-state/logs-*.json`

## API Integration

The collector sends logs to the API in this format:

```json
{
  "device_id": "kali-vm-01",
  "hostname": "bb",
  "os": "Linux",
  "logs": [
    {
      "source": "fluent-bit",
      "message": "sudo[7492]: pam_unix(sudo:session): session opened for user root",
      "timestamp": "2026-03-24T11:27:27.010967",
      "severity": "MEDIUM",
      "logfile": "/var/log/audit/audit.log",
      "msg_type": "CRED_ACQ",
      "sequence": "12345"
    },
    ...
  ],
  "timestamp": "2026-03-24T20:57:27.148502"
}
```

The API then applies:
1. ✅ SOC Filter (security-relevant logs only)
2. ✅ ML Pipeline (anomaly detection, intent classification)
3. ✅ Risk Scoring (CRITICAL, HIGH, MEDIUM, LOW)
4. ✅ Persistence (stores to device-specific JSON)

## State and Persistence

### State Directory: `.fluent-bit-state/`

```
.fluent-bit-state/
├── fluent-bit.pid          # Process ID
├── fluent-bit.log          # Collector logs
└── logs-*.json             # Backup logs (daily rotation)
```

### Fluent Bit State: `/tmp/`

```
/tmp/
├── fluent-bit-auditd.db    # auditd cursor position
├── fluent-bit-journalctl.db  # journalctl cursor position
├── fluent-bit-syslog.db    # syslog cursor position
└── fluent-bit-offload/     # Offline buffering
```

## Troubleshooting

### Logs not appearing

1. **Check Fluent Bit is running:**
   ```bash
   python fluent_bit_log_collector.py --status --device-id kali-vm-01
   ```

2. **Check API connectivity:**
   ```bash
   curl http://192.168.29.60:8000/api/health
   ```

3. **Check log file permissions:**
   ```bash
   ls -la /var/log/audit/audit.log
   ls -la /var/log/auth.log
   ```

4. **Check Fluent Bit logs:**
   ```bash
   tail -f .fluent-bit-state/fluent-bit.log
   ```

### High memory usage

- Reduce `Mem_Buf_Limit` in `fluent-bit.conf` (default: 50MB)
- Increase `Flush` interval (default: 1 second)
- Check for large log files with `du -sh /var/log/`

### Logs are duplicated

- Fluent Bit uses cursor tracking in `/tmp/` to prevent duplicates
- If cursors are deleted, simply restart the collector
- Old duplicates in API can be cleaned with the status endpoint

## Comparison: Unified SOC Collector vs Fluent Bit

| Feature | Unified SOC | Fluent Bit |
|---------|------------|-----------|
| Language | Python | C (daemon) |
| Memory | ~50MB | ~15MB |
| Collection | ~30 sec interval | Real-time (1 sec flush) |
| Sources | Limited (journalctl, bash, /proc) | Comprehensive (auditd, syslog, systemd) |
| Parsing | Simple regex | Advanced with plugins |
| Offline buffering | Manual | Automatic |
| State persistence | Custom implementation | Built-in cursor tracking |
| Production-ready | MVP | Enterprise |
| Maintenance | Custom code | Community-supported |

## Migration Path

**If you want to keep the unified collector temporarily:**

1. ✅ Backups created:
   - `unified_soc_collector.py.backup`
   - `enhanced_soc_collector.py.backup`
   - `log_collector_agent.py.backup`

2. Run Fluent Bit side-by-side (different devices):
   ```bash
   # Terminal 1: Old collector for device A
   python unified_soc_collector.py --device-id device-a ...
   
   # Terminal 2: New Fluent Bit for device B
   python fluent_bit_log_collector.py --device-id kali-vm-01 ...
   ```

3. Validate results match
4. Gradually migrate to Fluent Bit only

## Production Deployment

### systemd Service (Linux)

Create `/etc/systemd/system/insight-collector.service`:

```ini
[Unit]
Description=InSight Fluent Bit Log Collector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=insight
WorkingDirectory=/opt/insight/scripts
ExecStart=/usr/bin/python3 fluent_bit_log_collector.py \
  --device-id kali-vm-01 \
  --host 192.168.29.60 \
  --port 8000
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable insight-collector
sudo systemctl start insight-collector
sudo systemctl status insight-collector
```

## Additional Resources

- **Fluent Bit Docs**: https://docs.fluentbit.io/
- **Fluent Bit Configuration**: https://docs.fluentbit.io/manual/administration/configuring-fluent-bit
- **auditd Log Format**: https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/6/html/security_guide/sec-Understanding_Audit_Log_Files
- **InSight API**: See `/api/logs/ingest` endpoint documentation
