# Log Queue & File Freshness Monitoring

## Overview

The dashboard now includes **real-time monitoring** of:
1. **Write Queue Status** - How many logs are pending processing per device
2. **Log File Freshness** - When log files were last updated and their size

These are integrated into the existing InSight dashboard alongside threat analysis charts.

## New API Endpoints

### 1. Queue Status

**Endpoint:** `GET /api/logs/queue-status`

Get write queue status for all devices.

**Response:**
```json
{
  "status": "ok",
  "total_devices": 2,
  "total_logs_in_queue": 145,
  "devices": {
    "device-001": {
      "logs_in_queue": 85,
      "last_write_time": "2026-03-24T21:15:30.123456",
      "time_since_last_write_seconds": 12.3,
      "will_flush_at_seconds": 17.7,
      "will_flush_when": "17.7s (timeout)",
      "write_batch_size": 100,
      "write_timeout_seconds": 30
    },
    "device-002": {
      "logs_in_queue": 60,
      "last_write_time": "2026-03-24T21:14:45.654321",
      "time_since_last_write_seconds": 57.1,
      "will_flush_at_seconds": 0.0,
      "will_flush_when": "BATCH_FULL",
      "write_batch_size": 100,
      "write_timeout_seconds": 30
    }
  }
}
```

**Interpretation:**
- If `logs_in_queue == 0`: Device has no pending logs (recently flushed)
- If `logs_in_queue >= write_batch_size`: Batch is full, will flush immediately
- `will_flush_when` shows estimated time or reason for next flush
- High queue sizes may indicate processing backlog

### 2. File Info

**Endpoint:** `GET /api/logs/file-info`

Get metadata about stored log files on disk.

**Response:**
```json
{
  "status": "ok",
  "total_devices": 2,
  "devices": {
    "device-001": {
      "file_path": "insight/logs/device-001_logs.json",
      "file_exists": true,
      "file_size_bytes": 524288,
      "file_size_kb": 512.0,
      "last_modified_time": "2026-03-24T21:15:30.123456",
      "last_modified_age_seconds": 12.3,
      "logs_in_file": 847,
      "in_memory_cache_size": 145,
      "is_stale": false,
      "freshness_status": "✅ RECENT (< 15s)"
    },
    "device-002": {
      "file_path": "insight/logs/device-002_logs.json",
      "file_exists": false,
      "file_size_bytes": 0,
      "file_size_kb": 0.0,
      "last_modified_time": "N/A",
      "last_modified_age_seconds": null,
      "logs_in_file": 0,
      "in_memory_cache_size": 0,
      "is_stale": true,
      "freshness_status": "FILE_MISSING"
    }
  }
}
```

**Interpretation:**
- **Freshness Levels:**
  - 🔥 FRESH (< 5s) - Recently updated
  - ✅ RECENT (< 15s) - Acceptably current
  - ⚠️ AGING (< 30s) - Getting old
  - ❌ STALE (> 30s) - Not recently updated
- If `file_exists: false`: No logs received yet or logs not written
- `logs_in_file` vs `in_memory_cache_size`: Difference indicates unsaved logs

## Using in Dashboard

### Python Integration

```python
from insight.dashboard.dashboard import DashboardGenerator
from insight.dashboard.log_monitor import LogMonitor

# Fetch monitoring data
monitor = LogMonitor("http://localhost:8000")
queue_data = monitor.get_queue_status()
file_data = monitor.get_file_info()

# Generate dashboard with monitoring charts
html = DashboardGenerator.generate_dashboard_html(
    risk_distribution={...},
    intent_distribution={...},
    high_risk_users=[...],
    feature_importance={...},
    queue_data=queue_data,      # NEW: Optional monitoring
    file_data=file_data         # NEW: Optional monitoring
)

# Save dashboard
with open("dashboard.html", "w") as f:
    f.write(html)
```

### Monitoring via CLI

```bash
# Quick status summary
python insight/dashboard/log_monitor.py

# Show only queue status
python insight/dashboard/log_monitor.py --queue

# Show only file info
python insight/dashboard/log_monitor.py --files

# Show dedup stats
python insight/dashboard/log_monitor.py --dedup

# JSON output
python insight/dashboard/log_monitor.py --all --queue
```

## Dashboard Charts

### Write Queue Status Chart
- **Type**: Horizontal bar chart
- **Data**: Logs pending per device
- **Colors**:
  - 🟢 Green (0 logs): Queue empty
  - 🟡 Yellow (< 50 logs): Filling up
  - 🔴 Red (≥ 50 logs): Backed up
- **Use case**: Detect processing bottlenecks

### Log File Freshness Chart
- **Type**: Vertical bar chart
- **Data**: Time since last log file update
- **Colors**:
  - 🟢 Green (< 5s): Fresh logs
  - 🔵 Blue (< 15s): Recent
  - 🟡 Yellow (< 30s): Aging
  - 🔴 Red (> 30s): Stale
- **Use case**: Verify logs are being persisted in real-time

## Health Indicators

### Good Health Signs
- ✅ Queue empty or < 50 logs
- ✅ Log files updated within last 5 seconds
- ✅ File size steadily increasing (new logs arriving)
- ✅ Duplicate ratio stable and reasonable (< 20%)

### Warning Signs
- ⚠️ Queue growing (> 100 logs pending)
- ⚠️ Log files aging (> 30s since update)
- ⚠️ No log file created yet (device never sent logs)
- ⚠️ Duplicate ratio very high (> 50%)

## Configuration

### Adjust Write Parameters

In [insight/api/main.py](insight/api/main.py):

```python
state.write_batch_size = 100          # Flush when queue reaches this size
state.write_timeout = 30              # Flush after this many seconds
state.max_logs_per_device = 5000      # Max logs in memory per device
```

### Adjust Freshness Thresholds

In [insight/dashboard/dashboard.py](dashboard.py):

Modify the color thresholds in `create_file_freshness_chart()`:
- Fresh: < 5s
- Recent: < 15s
- Aging: < 30s
- Stale: > 30s

## Troubleshooting

### Issue: Queue growing unbounded

**Cause**: Logs processing slower than ingestion

**Solutions**:
1. Check API logs for errors
2. Verify database/storage is responsive
3. Increase `write_batch_size` temporarily
4. Check system resources (disk space, CPU, memory)

### Issue: Log files missing or stale

**Cause**: Logs not being written to disk

**Solutions**:
1. Verify `insight/logs/` directory exists and is writable
2. Check for disk space issues
3. Verify file permissions
4. Review API error logs

### Issue: Perpetually high duplicate ratio

**Cause**: Log sources generating many identical events

**Solutions**:
1. This may be normal for certain event types
2. Adjust `dedup_window_seconds` if needed
3. Review log sources for consolidation opportunities
4. This helps storage efficiency, not a problem

## Monitoring Strategy

### Continuous Monitoring
1. Dashboard auto-refreshes every 30 seconds
2. Open dashboard in always-visible tab
3. Set alerts on freshness/queue thresholds

### Alert Thresholds

Consider alerting when:
- Queue > 500 logs for more than 5 minutes
- Log file staleness > 2 minutes (likely stuck)
- Duplicate ratio drops below 5% (unusual)

### Audit Trail

Log for compliance:
```bash
# Export current stats
curl http://localhost:8000/api/logs/queue-status > queue_$(date +%s).json
curl http://localhost:8000/api/logs/file-info > files_$(date +%s).json
curl http://localhost:8000/api/logs/deduplication-stats > dedup_$(date +%s).json
```

## Integration with Cleanup

See [LOG_DEDUPLICATION.md](../LOG_DEDUPLICATION.md) for:
- Deduplication statistics endpoint
- Cleanup utility for existing logs
- Test suite for dedup validation

---

**Last Updated**: 2026-03-24  
**Version**: 1.0  
**Related Files**:
- [insight/api/main.py](../api/main.py) - API endpoints
- [insight/dashboard/dashboard.py](dashboard.py) - Dashboard charts
- [insight/dashboard/log_monitor.py](log_monitor.py) - Monitoring helper
- [LOG_DEDUPLICATION.md](../LOG_DEDUPLICATION.md) - Dedup documentation
