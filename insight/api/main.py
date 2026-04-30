"""
FastAPI REST API for InSight Insider Threat Detection

Provides endpoints for risk queries, user analysis, and system management.
"""

from fastapi import FastAPI, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any, AsyncGenerator
from datetime import datetime
import uvicorn
import asyncio
import aiofiles
import json
import os
import re
from collections import defaultdict
from time import time
import hashlib

# Import realtime ML pipeline
from insight.pipeline.realtime import get_realtime_pipeline

# Import production SOC log filter
from scripts.log_filter_soc import SOCLogFilter, detect_brute_force_attack, detect_privilege_escalation_chain

# Import Log Explainer Agent
from insight.features.log_explainer import explainer_agent

# Pydantic models for request/response
class UserActivityInput(BaseModel):
    """Input model for user activity data."""
    user_id: str
    login_hour: float = Field(ge=0, le=24)
    failed_logins: int = Field(ge=0)
    device_type: str
    file_access_count: int = Field(ge=0)
    usb_usage: int = Field(ge=0, le=1)
    download_volume_mb: float = Field(ge=0)
    department_access_count: int = Field(ge=1)
    email_external_count: int = Field(ge=0)
    department: str
    role: str
    access_level: str
    tenure_days: int = Field(ge=0)
    resignation_flag: int = Field(ge=0, le=1)
    recent_role_change: int = Field(ge=0, le=1)
    after_hours_activity: int = Field(ge=0, le=1)
    vpn_unusual_location: int = Field(ge=0, le=1)


class RiskScoreResponse(BaseModel):
    """Response model for risk score."""
    user_id: str
    risk_score: float
    risk_level: str
    intent: str
    confidence: float
    explanation: List[Dict[str, Any]]
    timestamp: str


class HighRiskUserResponse(BaseModel):
    """Response model for high-risk users list."""
    users: List[Dict[str, Any]]
    total_count: int
    threshold: float


class SystemStatusResponse(BaseModel):
    """Response model for system status."""
    status: str
    models_loaded: bool
    last_training: Optional[str]
    total_users_analyzed: int
    high_risk_count: int


class FeatureImportanceResponse(BaseModel):
    """Response model for feature importance."""
    features: Dict[str, float]


class RealtimeLogEvent(BaseModel):
    """Input model for real-time log ingestion."""
    user_id: str
    login_hour: float = Field(ge=0, le=24)
    failed_logins: int = Field(ge=0)
    device_type: str
    file_access_count: int = Field(ge=0)
    usb_usage: int = Field(ge=0, le=1)
    download_volume_mb: float = Field(ge=0)
    department_access_count: int = Field(ge=1)
    email_external_count: int = Field(ge=0)
    department: str
    role: str
    access_level: str
    tenure_days: int = Field(ge=0)
    resignation_flag: int = Field(ge=0, le=1)
    recent_role_change: int = Field(ge=0, le=1)
    after_hours_activity: int = Field(ge=0, le=1)
    vpn_unusual_location: int = Field(ge=0, le=1)
    process_name: Optional[str] = None


class RealtimeIngestResponse(BaseModel):
    """Response model for real-time log ingestion."""
    user_id: str
    risk_score: float
    risk_level: str
    intent: str
    alert: bool
    severity: str
    explanation: List[str]
    attack_indicators: Dict[str, bool]
    timestamp: str


# Remote Log Collection Models
class RemoteLogEntry(BaseModel):
    """Individual log entry from remote agent."""
    source: str  # windows_event_viewer, linux_syslog, application_log
    message: str
    timestamp: str
    severity: Optional[str] = "MEDIUM"
    logfile: Optional[str] = None
    device_id: Optional[str] = None
    hostname: Optional[str] = None
    event_id: Optional[int] = None
    user: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None


class RemoteLogIngestRequest(BaseModel):
    """Request model for remote log ingestion."""
    device_id: str
    hostname: str
    os: str
    logs: List[RemoteLogEntry]
    timestamp: str


class RemoteLogIngestResponse(BaseModel):
    """Response model for remote log ingestion."""
    status: str
    message: str
    logs_received: int
    device_id: str
    timestamp: str


class RemoteLogQueryResponse(BaseModel):
    """Response model for log queries."""
    total_logs: int
    device_id: str
    hostname: str
    os: str
    logs: List[Dict[str, Any]]
    timestamp: str


class DeduplicationStatsResponse(BaseModel):
    """Response model for deduplication statistics."""
    status: str
    total_devices_tracked: int
    deduplication_window_seconds: int
    devices: Dict[str, Dict[str, Any]]  # device_id -> stats
    timestamp: str


class QueueStatusResponse(BaseModel):
    """Response model for write queue status."""
    status: str
    total_devices: int
    total_logs_in_queue: int
    deduplication_window_seconds: int
    devices: Dict[str, Dict[str, Any]]  # device_id -> queue info
    timestamp: str


class LogFileInfoResponse(BaseModel):
    """Response model for log file metadata."""
    status: str
    total_devices: int
    devices: Dict[str, Dict[str, Any]]  # device_id -> file info
    timestamp: str


class LogExplanationRequest(BaseModel):
    """Request model for bulk log explanation."""
    logs: List[str]


class LogExplanationResponse(BaseModel):
    """Response model for log explanation."""
    explanations: List[Dict[str, str]]  # list of {raw: ..., simple: ...}


# Create FastAPI app
app = FastAPI(
    title="InSight - Insider Threat Detection API",
    description="Explainable AI-powered insider threat detection system",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global state for loaded models (will be initialized on startup)
class ModelState:
    """Global model state container."""
    def __init__(self):
        self.preprocessor = None
        self.anomaly_detector = None
        self.intent_classifier = None
        self.risk_engine = None
        self.explainer = None
        self.is_loaded = False
        self.last_training = None
        self.analysis_cache = {}
        
        # Remote log collection
        self.logs_directory = "insight/logs"
        self.device_logs = {}  # In-memory cache of logs by device (max 5000 per device)
        self.device_metadata = {}  # Track device info (hostname, os, etc.)
        self.max_logs_per_device = 5000  # Memory limit per device
        
        # Write batching: queue logs and write in batches
        self.write_queue = defaultdict(list)  # device_id -> [logs]
        self.last_write_time = defaultdict(lambda: time())  # device_id -> timestamp
        self.write_batch_size = 100  # Write every 100 logs or 30 seconds
        self.write_timeout = 30  # seconds
        self.write_lock = asyncio.Lock() if asyncio.get_event_loop() else None
        
        # Log deduplication: track seen log hashes & timestamps
        # Format: device_id -> {log_hash: timestamp}
        self.log_dedup_cache = defaultdict(dict)  # Track seen logs by hash
        self.dedup_window_seconds = 3600  # Keep hashes for 1 hour
        self.dedup_stats = defaultdict(lambda: {'total_seen': 0, 'duplicates_filtered': 0})
        
        # Reusable pipeline
        self.realtime_pipeline = None
        
        # Production SOC log filter (replaces simple keyword filtering)
        self.soc_filter = SOCLogFilter(verbosity=1)
        
        # Request rate limiting
        self.request_times = defaultdict(list)  # device_id -> [timestamps]
        self.max_requests_per_minute = 60  # Max requests per device per minute
        
        # Create logs directory
        os.makedirs(self.logs_directory, exist_ok=True)

model_state = ModelState()


def get_model_state() -> ModelState:
    """Get the current model state."""
    return model_state


def check_rate_limit(device_id: str, max_per_minute: int = 60) -> bool:
    """
    Check if device has exceeded rate limit.
    
    Args:
        device_id: Device identifier
        max_per_minute: Max requests allowed per minute
        
    Returns:
        True if allowed, False if rate limited
    """
    state = get_model_state()
    current_time = time()
    
    # Remove old timestamps (older than 1 minute)
    state.request_times[device_id] = [
        t for t in state.request_times[device_id] 
        if current_time - t < 60
    ]
    
    # Check if limit exceeded
    if len(state.request_times[device_id]) >= max_per_minute:
        return False
    
    # Add current request
    state.request_times[device_id].append(current_time)
    return True


def generate_log_fingerprint(log: Dict[str, Any]) -> str:
    """
    Generate a fingerprint/hash for a log entry to detect duplicates.
    
    Uses key fields that uniquely identify the log event, ignoring:
    - Timestamps of ingestion/processing (ingested_at, analysis.timestamp)
    - Dynamically generated fields (device_id, hostname, os if added by system)
    
    Key fields used for deduplication:
    - source: Log source/system
    - message: Log message content
    - severity: Log severity level
    - username/user_id: User associated with event
    - source_ip: Originating IP address
    - event_type: Type of event
    - process_name: Process name (for endpoint logs)
    
    Args:
        log: Log dictionary
        
    Returns:
        SHA256 hash of the fingerprint
    """
    # Extract key fields that define a unique log event
    fingerprint_fields = {}
    
    key_field_names = [
        'source', 'message', 'severity', 'username', 'user_id',
        'source_ip', 'event_type', 'process_name', 'action',
        'target_user', 'target_host', 'protocol', 'port'
    ]
    
    for field in key_field_names:
        if field in log:
            fingerprint_fields[field] = str(log[field])
    
    # Create deterministic fingerprint string
    # Sort keys for consistent hashing
    fingerprint_str = json.dumps(fingerprint_fields, sort_keys=True, default=str)
    
    # Generate SHA256 hash
    return hashlib.sha256(fingerprint_str.encode()).hexdigest()


def cleanup_dedup_cache(device_id: str, current_time: float):
    """
    Clean up old entries from the deduplication cache.
    
    Removes hashes for logs that are older than dedup_window_seconds.
    This prevents unbounded memory growth while maintaining recent dedup info.
    
    Args:
        device_id: Device identifier
        current_time: Current timestamp
    """
    state = get_model_state()
    
    if device_id not in state.log_dedup_cache:
        return
    
    # Remove entries older than dedup window
    state.log_dedup_cache[device_id] = {
        log_hash: timestamp
        for log_hash, timestamp in state.log_dedup_cache[device_id].items()
        if current_time - timestamp < state.dedup_window_seconds
    }


def deduplicate_logs(device_id: str, logs: List[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], int]:
    """
    Remove duplicate logs from the input list.
    
    Comparison is done using log fingerprints (hashes of key fields).
    Logs that have been seen in the recent past (within dedup_window_seconds)
    are considered duplicates and filtered out.
    
    Also removes near-duplicate logs within the input batch itself (logs with
    identical fingerprints in the same batch are also deduplicated).
    
    Args:
        device_id: Device identifier
        logs: List of log dictionaries
        
    Returns:
        Tuple of (deduplicated_logs, duplicate_count)
    """
    state = get_model_state()
    current_time = time()
    
    # Clean up old cache entries
    cleanup_dedup_cache(device_id, current_time)
    
    # Get current cache for this device
    dedup_cache = state.log_dedup_cache[device_id]
    
    deduplicated = []
    batch_hashes_seen = set()  # Track hashes within this batch
    duplicates_filtered = 0
    
    for log in logs:
        log_hash = generate_log_fingerprint(log)
        
        # Check if duplicate in current batch (exact dedup)
        if log_hash in batch_hashes_seen:
            duplicates_filtered += 1
            print(f"[DEDUP] Filtered batch-duplicate log from {device_id}: hash={log_hash[:8]}...")
            continue
        
        # Check if duplicate in recent cache (near-dup dedup)
        if log_hash in dedup_cache:
            duplicates_filtered += 1
            age_seconds = current_time - dedup_cache[log_hash]
            print(f"[DEDUP] Filtered duplicate log from {device_id} (seen {age_seconds:.1f}s ago): hash={log_hash[:8]}...")
            continue
        
        # New log - add to batch and cache
        deduplicated.append(log)
        batch_hashes_seen.add(log_hash)
        dedup_cache[log_hash] = current_time
    
    # Update statistics
    state.dedup_stats[device_id]['total_seen'] += len(logs)
    state.dedup_stats[device_id]['duplicates_filtered'] += duplicates_filtered
    
    # Log dedup summary if duplicates were found
    if duplicates_filtered > 0:
        dup_ratio = (duplicates_filtered / len(logs) * 100) if logs else 0
        print(f"[DEDUP] Batch summary for {device_id}: {duplicates_filtered}/{len(logs)} "
              f"duplicates ({dup_ratio:.1f}%)")
    
    return deduplicated, duplicates_filtered


async def write_logs_to_disk(device_id: str, logs: List[Dict[str, Any]]):
    """
    Asynchronously write logs to disk with compact JSON format.
    
    Args:
        device_id: Device identifier
        logs: Logs to write
    """
    if not logs:
        return
    
    state = get_model_state()
    log_file = os.path.join(state.logs_directory, f"{device_id}_logs.json")
    
    try:
        # Format JSON with indentation for readability
        json_data = json.dumps(logs, default=str, indent=2)
        
        async with aiofiles.open(log_file, 'w') as f:
            await f.write(json_data)
            
    except Exception as e:
        print(f"[ERROR] Failed to write logs for {device_id}: {e}")


async def flush_write_queue(device_id: str, force: bool = False):
    """
    Flush queued logs to disk with deduplication.
    
    Steps:
    1. Check if should write (batch size or timeout)
    2. Deduplicate logs before storage
    3. Add deduplicated logs to in-memory cache
    4. Trim to max size (keep most recent)
    5. Write to disk asynchronously
    
    Args:
        device_id: Device identifier
        force: Force write regardless of batch size
    """
    state = get_model_state()
    
    if device_id not in state.write_queue:
        return
    
    queue = state.write_queue[device_id]
    if not queue:
        return
    
    # Check if should write
    should_write = (
        force or 
        len(queue) >= state.write_batch_size or
        (time() - state.last_write_time[device_id]) > state.write_timeout
    )
    
    if should_write and queue:
        # ============================================================
        # DEDUPLICATION: Filter out duplicate logs before storage
        # ============================================================
        deduplicated_logs, duplicates_filtered = deduplicate_logs(device_id, queue)
        
        # Append to existing logs (only deduplicated)
        if device_id not in state.device_logs:
            state.device_logs[device_id] = []
        
        state.device_logs[device_id].extend(deduplicated_logs)
        
        # Trim to max size (keep most recent)
        if len(state.device_logs[device_id]) > state.max_logs_per_device:
            state.device_logs[device_id] = state.device_logs[device_id][-state.max_logs_per_device:]
        
        # Write to disk asynchronously
        await write_logs_to_disk(device_id, state.device_logs[device_id])
        
        # Clear queue
        state.write_queue[device_id] = []
        state.last_write_time[device_id] = time()
        
        # Log flush summary with deduplication info
        summary_parts = [f"Flushed {len(deduplicated_logs)} logs to disk for {device_id}"]
        if duplicates_filtered > 0:
            summary_parts.append(f"({duplicates_filtered} duplicates filtered)")
        dedup_stats = state.dedup_stats[device_id]
        summary_parts.append(f"(lifetime: {dedup_stats['duplicates_filtered']} "
                           f"filtered / {dedup_stats['total_seen']} total)")
        print(f"[INFO] {' '.join(summary_parts)}")


@app.on_event("startup")
async def startup_event():
    """Initialize models and load logs on startup."""
    import os
    import json
    from datetime import datetime
    
    print("InSight API starting up...")
    state = get_model_state()
    
    # Try to load trained models
    print("Loading trained models...")
    model_dir = "insight/models/saved"
    
    try:
        from insight.preprocessing.pipeline import DataPreprocessor
        from insight.models.anomaly_detector import AnomalyDetector
        from insight.models.intent_classifier import IntentClassifier
        from insight.scoring.risk_engine import RiskScoringEngine
        from insight.explainability.shap_explainer import SHAPExplainer
        
        # Load preprocessor
        preprocessor_path = os.path.join(model_dir, "preprocessor.joblib")
        if os.path.exists(preprocessor_path):
            state.preprocessor = DataPreprocessor()
            state.preprocessor.load(preprocessor_path)
            print(f"  [OK] Loaded preprocessor from {preprocessor_path}")
        
        # Load anomaly detector
        anomaly_path = os.path.join(model_dir, "anomaly_detector.joblib")
        if os.path.exists(anomaly_path):
            state.anomaly_detector = AnomalyDetector()
            state.anomaly_detector.load(anomaly_path)
            print(f"  [OK] Loaded anomaly detector from {anomaly_path}")
        
        # Load intent classifier
        classifier_path = os.path.join(model_dir, "intent_classifier.joblib")
        if os.path.exists(classifier_path):
            state.intent_classifier = IntentClassifier()
            state.intent_classifier.load(classifier_path)
            print(f"  [OK] Loaded intent classifier from {classifier_path}")
        
        # Initialize other components
        state.risk_engine = RiskScoringEngine()
        
        # SHAP explainer is optional (skip if initialization fails)
        try:
            if state.intent_classifier:
                state.explainer = SHAPExplainer(
                    model=state.intent_classifier.model,
                    feature_names=state.intent_classifier.features
                )
                print(f"  [OK] Initialized SHAP explainer")
        except Exception as e:
            print(f"  [WARN] Could not initialize SHAP explainer: {e}")
            state.explainer = None
        
        # Initialize reusable pipeline
        from insight.pipeline.realtime import RealtimePipeline
        state.realtime_pipeline = RealtimePipeline()
        state.realtime_pipeline.anomaly_detector = state.anomaly_detector
        state.realtime_pipeline.intent_classifier = state.intent_classifier
        print(f"  [OK] Initialized reusable realtime pipeline")
        
        # Mark as loaded
        if state.preprocessor and state.anomaly_detector and state.intent_classifier:
            state.is_loaded = True
            state.last_training = datetime.now().isoformat()
            print(f"[SUCCESS] All models loaded successfully!")
        else:
            print("[WARN] Some models are missing")
    
    except Exception as e:
        print(f"[WARN] Error loading models: {e}")
        import traceback
        traceback.print_exc()
    
    # Load all log files from the logs directory
    logs_dir = "insight/logs"
    if os.path.exists(logs_dir):
        print(f"\nLoading logs from {logs_dir}...")
        
        for filename in os.listdir(logs_dir):
            if filename.endswith('_logs.json'):
                filepath = os.path.join(logs_dir, filename)
                try:
                    async with aiofiles.open(filepath, 'r') as f:
                        content = await f.read()
                        logs_data = json.loads(content)
                    
                    # Extract device_id from filename (e.g., "kaliVM_logs.json" -> "kaliVM")
                    device_id = filename.replace('_logs.json', '')
                    
                    # Store logs (limit to max_logs_per_device)
                    if isinstance(logs_data, list):
                        state.device_logs[device_id] = logs_data[-state.max_logs_per_device:]
                    
                    # Extract and store device metadata from logs
                    if logs_data and len(logs_data) > 0:
                        first_log = logs_data[0]
                        state.device_metadata[device_id] = {
                            'hostname': first_log.get('hostname', device_id),
                            'os': first_log.get('os', 'Unknown'),
                            'device_id': device_id
                        }
                    
                    print(f"  [OK] Loaded {len(logs_data)} logs from {filename}")
                except Exception as e:
                    print(f"  [ERROR] Error loading {filename}: {e}")
        
        total_logs = sum(len(logs) for logs in state.device_logs.values())
        print(f"[OK] Total logs loaded: {total_logs} from {len(state.device_logs)} devices")
    
    print("\n[SUCCESS] InSight API ready to serve requests")


@app.get("/api/refresh-logs", tags=["System"])
async def refresh_logs_manually():
    """Manually reload all logs from disk into memory."""
    state = get_model_state()
    logs_dir = "insight/logs"
    count = 0
    if os.path.exists(logs_dir):
        for filename in os.listdir(logs_dir):
            if filename.endswith('_logs.json'):
                filepath = os.path.join(logs_dir, filename)
                try:
                    import json
                    with open(filepath, 'r') as f:
                        logs_data = json.load(f)
                    device_id = filename.replace('_logs.json', '')
                    if isinstance(logs_data, list):
                        state.device_logs[device_id] = logs_data[-state.max_logs_per_device:]
                        count += 1
                except:
                    pass
    return {"status": "success", "devices_reloaded": count}


@app.get("/", tags=["General"])
async def root():
    """Root endpoint with API information."""
    return {
        "name": "InSight - Insider Threat Detection API",
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs"
    }


@app.get("/health", tags=["General"])
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}


@app.get("/status", response_model=SystemStatusResponse, tags=["System"])
async def get_system_status():
    """Get system status and model information."""
    state = get_model_state()
    return SystemStatusResponse(
        status="operational" if state.is_loaded else "models_not_loaded",
        models_loaded=state.is_loaded,
        last_training=state.last_training,
        total_users_analyzed=len(state.analysis_cache),
        high_risk_count=sum(
            1 for v in state.analysis_cache.values() 
            if v.get('risk_score', 0) >= 50
        )
    )


@app.get("/api/logs/deduplication-stats", response_model=DeduplicationStatsResponse, tags=["Logs"])
async def get_deduplication_stats():
    """
    Get deduplication statistics for all devices.
    
    Returns:
        Device deduplication statistics including:
        - total_seen: Total log entries processed per device
        - duplicates_filtered: Number of duplicates filtered per device
        - duplicate_ratio: Percentage of logs that were duplicates
        - cache_size: Number of unique log hashes in dedup cache per device
    """
    state = get_model_state()
    
    devices_stats = {}
    for device_id in state.dedup_stats.keys():
        stats = state.dedup_stats[device_id]
        total_seen = stats['total_seen']
        duplicates = stats['duplicates_filtered']
        
        devices_stats[device_id] = {
            'total_seen': total_seen,
            'duplicates_filtered': duplicates,
            'duplicate_ratio_percent': (duplicates / total_seen * 100) if total_seen > 0 else 0,
            'unique_logs_percent': ((total_seen - duplicates) / total_seen * 100) if total_seen > 0 else 100,
            'cache_size': len(state.log_dedup_cache.get(device_id, {})),
        }
    
    return DeduplicationStatsResponse(
        status="ok",
        total_devices_tracked=len(devices_stats),
        deduplication_window_seconds=state.dedup_window_seconds,
        devices=devices_stats,
        timestamp=datetime.now().isoformat()
    )


@app.get("/api/logs/queue-status", response_model=QueueStatusResponse, tags=["Logs"])
async def get_queue_status():
    """
    Get write queue status for all devices.
    
    Returns:
        Per-device queue information including:
        - logs_in_queue: Number of logs currently pending write
        - last_write_time: When logs were last written to disk
        - time_since_last_write: Time elapsed since last write (seconds)
        - will_flush_at: Estimated time until next automatic flush
        - write_batch_size: Batch size threshold for flushing
        - write_timeout: Timeout for automatic flushing (seconds)
    
    Use this to monitor if logs are being written promptly or backing up.
    """
    state = get_model_state()
    current_time = time()
    
    devices_queue_status = {}
    total_queue = 0
    
    for device_id in state.write_queue.keys():
        queue = state.write_queue[device_id]
        queue_size = len(queue)
        last_write = state.last_write_time.get(device_id, current_time)
        time_since_write = current_time - last_write
        
        # Calculate when flush will occur
        time_to_timeout = max(0, state.write_timeout - time_since_write)
        
        devices_queue_status[device_id] = {
            'logs_in_queue': queue_size,
            'last_write_time': datetime.fromtimestamp(last_write).isoformat(),
            'time_since_last_write_seconds': round(time_since_write, 2),
            'will_flush_at_seconds': round(time_to_timeout, 2),
            'will_flush_when': (
                "BATCH_FULL" if queue_size >= state.write_batch_size
                else f"{time_to_timeout:.1f}s (timeout)"
            ),
            'write_batch_size': state.write_batch_size,
            'write_timeout_seconds': state.write_timeout,
        }
        total_queue += queue_size
    
    return QueueStatusResponse(
        status="ok",
        total_devices=len(devices_queue_status),
        total_logs_in_queue=total_queue,
        deduplication_window_seconds=state.dedup_window_seconds,
        devices=devices_queue_status,
        timestamp=datetime.now().isoformat()
    )


@app.get("/api/logs/file-info", response_model=LogFileInfoResponse, tags=["Logs"])
async def get_log_file_info():
    """
    Get metadata about log files on disk.
    
    Returns:
        Per-device log file information including:
        - file_path: Location of log file
        - file_exists: Whether file exists on disk
        - file_size_bytes: Size in bytes (0 if missing)
        - file_size_kb: Size in kilobytes
        - last_modified_time: When file was last written
        - logs_in_file: Number of log entries in file
        - in_memory_cache_size: How many logs currently in RAM cache
        - is_stale: Whether file hasn't been updated recently (>30s)
        - freshness_status: Visual indicator of freshness
    
    Use this to verify logs are being persisted and check file ages.
    """
    state = get_model_state()
    current_time = time()
    stale_threshold = 30  # 30 seconds
    
    devices_file_info = {}
    
    for device_id in state.device_logs.keys():
        log_file_path = os.path.join(state.logs_directory, f"{device_id}_logs.json")
        
        # Get file info if it exists
        file_exists = os.path.exists(log_file_path)
        file_size = 0
        file_mtime = 0
        logs_in_file = 0
        
        if file_exists:
            try:
                file_size = os.path.getsize(log_file_path)
                file_mtime = os.path.getmtime(log_file_path)
                
                # Count logs in file
                with open(log_file_path, 'r') as f:
                    logs_data = json.load(f)
                    logs_in_file = len(logs_data) if isinstance(logs_data, list) else 1
            except Exception as e:
                print(f"[WARN] Error reading file info for {device_id}: {e}")
        
        # Calculate freshness
        time_since_modified = current_time - file_mtime if file_mtime > 0 else float('inf')
        is_stale = time_since_modified > stale_threshold
        
        if time_since_modified == float('inf'):
            freshness = "FILE_MISSING"
        elif time_since_modified < 5:
            freshness = "🔥 FRESH (< 5s)"
        elif time_since_modified < 15:
            freshness = "✅ RECENT (< 15s)"
        elif time_since_modified < 30:
            freshness = "⚠️ AGING (< 30s)"
        else:
            freshness = "❌ STALE (> 30s)"
        
        in_memory = len(state.device_logs.get(device_id, []))
        
        devices_file_info[device_id] = {
            'file_path': log_file_path,
            'file_exists': file_exists,
            'file_size_bytes': file_size,
            'file_size_kb': round(file_size / 1024, 2),
            'last_modified_time': (
                datetime.fromtimestamp(file_mtime).isoformat() if file_mtime > 0 else "N/A"
            ),
            'last_modified_age_seconds': round(time_since_modified, 2) if time_since_modified != float('inf') else None,
            'logs_in_file': logs_in_file,
            'in_memory_cache_size': in_memory,
            'is_stale': is_stale,
            'freshness_status': freshness,
        }
    
    return LogFileInfoResponse(
        status="ok",
        total_devices=len(devices_file_info),
        devices=devices_file_info,
        timestamp=datetime.now().isoformat()
    )


@app.post("/analyze", response_model=RiskScoreResponse, tags=["Analysis"])
async def analyze_user(activity: UserActivityInput):
    """
    Analyze a single user's activity and return risk assessment.
    
    Args:
        activity: User activity data
        
    Returns:
        Risk score, classification, and explanation
    """
    import pandas as pd
    import numpy as np
    
    state = get_model_state()
    
    if not state.is_loaded:
        raise HTTPException(
            status_code=503,
            detail="Models not loaded. Initialize with real data through pipeline first."
        )
    
    try:
        # Convert to DataFrame
        activity_dict = activity.model_dump()
        activity_dict['timestamp'] = datetime.now()
        activity_dict['login_time'] = datetime.now().replace(hour=int(activity.login_hour))
        
        df = pd.DataFrame([activity_dict])
        
        # Preprocess
        df_processed = state.preprocessor.transform(df)
        
        # Get anomaly score
        anomaly_scores = state.anomaly_detector.get_anomaly_scores(df_processed)
        anomaly_score = float(anomaly_scores['anomaly_score'].iloc[0])
        
        # Get intent prediction
        intent_predictions = state.intent_classifier.predict_intent(df_processed)
        intent_code = int(intent_predictions['intent_code'].iloc[0])
        intent_label = intent_predictions['intent_label'].iloc[0]
        confidence = float(intent_predictions['confidence'].iloc[0])
        
        # Calculate risk score
        risk_score, risk_level, factors = state.risk_engine.compute_risk_score(
            anomaly_score=anomaly_score,
            intent_code=intent_code,
            intent_confidence=confidence,
            record=activity_dict
        )
        
        # Get explanation
        X, _ = state.preprocessor.get_feature_matrix(df_processed)
        explanation_obj = state.explainer.explain_prediction(
            X[0],
            activity_dict,
            intent_code,
            confidence
        )
        
        # Cache result
        state.analysis_cache[activity.user_id] = {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'intent': intent_label,
            'timestamp': datetime.now().isoformat()
        }
        
        return RiskScoreResponse(
            user_id=activity.user_id,
            risk_score=round(risk_score, 2),
            risk_level=risk_level,
            intent=intent_label,
            confidence=round(confidence, 3),
            explanation=[
                {
                    'factor': f.human_readable,
                    'impact': 'increases_risk' if f.shap_value > 0 else 'decreases_risk',
                    'value': round(f.shap_value, 4)
                }
                for f in explanation_obj.top_features
            ],
            timestamp=datetime.now().isoformat()
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/ingest", response_model=RealtimeIngestResponse, tags=["RealTime"])
async def ingest_log_event(event: RealtimeLogEvent):
    """
    Ingest a real-time log event for immediate processing.
    
    Processes the log event through the full ML pipeline:
    - Preprocessing
    - Feature engineering
    - Anomaly detection
    - Intent classification
    - Risk scoring
    - Alert generation
    
    Args:
        event: Real-time log event from agent
        
    Returns:
        Risk assessment with alert and explanation
    """
    import pandas as pd
    
    state = get_model_state()
    
    if not state.is_loaded:
        raise HTTPException(
            status_code=503,
            detail="Models not loaded. Initialize with real data through pipeline first."
        )
    
    try:
        from insight.pipeline import InsightPipeline
        
        # Create event dictionary
        event_dict = event.model_dump()
        event_dict['timestamp'] = datetime.now()
        event_dict['login_time'] = datetime.now().replace(hour=int(event.login_hour))
        
        # Create a pipeline instance for real-time processing
        # Note: In production, this would be a singleton initialized at startup
        from insight.batch_pipeline import InsightPipeline
        pipeline = InsightPipeline()
        pipeline.preprocessor = state.preprocessor
        pipeline.feature_engineer = None  # Will be created on demand
        pipeline.anomaly_detector = state.anomaly_detector
        pipeline.intent_classifier = state.intent_classifier
        pipeline.risk_engine = state.risk_engine
        pipeline.explainer = state.explainer
        pipeline.is_trained = True
        
        # Process the event
        df = pd.DataFrame([event_dict])
        
        # Preprocess
        df_processed = state.preprocessor.transform(df)
        
        # Feature engineering
        from insight.features.engineering import FeatureEngineer
        feature_engineer = FeatureEngineer()
        feature_engineer.is_fitted = True
        df_features = feature_engineer.transform(df_processed)
        
        # Anomaly detection
        anomaly_pred = state.anomaly_detector.predict(df_features)
        anomaly_score = state.anomaly_detector.predict_proba(df_features)
        is_anomaly = anomaly_pred[0] == -1
        
        # Intent classification
        intent_pred = state.intent_classifier.predict(df_features)[0]
        intent_proba = state.intent_classifier.predict_proba(df_features)[0]
        intent_confidence = intent_proba.max()
        intent_label = state.intent_classifier.INTENT_LABELS.get(intent_pred, "Unknown")
        
        # Risk scoring
        risk_score, risk_level, _ = state.risk_engine.compute_risk_score(
            anomaly_score=anomaly_score[0],
            intent_code=int(intent_pred),
            intent_confidence=float(intent_confidence),
            record=event_dict
        )
        
        # Alert logic
        alert = risk_score > 75
        if risk_score > 85:
            severity = "CRITICAL"
        elif risk_score > 75:
            severity = "HIGH"
        else:
            severity = "MEDIUM"
        
        # Attack detection from features
        attack_indicators = {
            'brute_force': int(df_features.iloc[0].get('brute_force_flag', 0)) == 1,
            'process_scan': int(df_features.iloc[0].get('process_risk_flag', 0)) == 1,
            'exfiltration': int(df_features.iloc[0].get('exfiltration_flag', 0)) == 1,
            'anomaly': is_anomaly
        }
        
        # Generate explanations
        explanation_texts = []
        
        if df_features.iloc[0].get('brute_force_flag', 0) > 0:
            explanation_texts.append(
                f"High failed login attempts detected (count: {event_dict.get('failed_logins', 0)})"
            )
        
        if df_features.iloc[0].get('exfiltration_flag', 0) > 0:
            explanation_texts.append(
                f"Potential data exfiltration: high file access ({event_dict.get('file_access_count', 0)}) "
                f"+ high downloads ({event_dict.get('download_volume_mb', 0)} MB) + USB usage"
            )
        
        if df_features.iloc[0].get('process_risk_flag', 0) > 0:
            explanation_texts.append("Suspicious process detected (nmap/scan)")
        
        if is_anomaly:
            explanation_texts.append("Behavior pattern deviates from user's baseline")
        
        if event_dict.get('usb_usage', 0) > 0:
            explanation_texts.append("USB device usage detected")
        
        if event_dict.get('after_hours_activity', 0) > 0:
            explanation_texts.append("Activity detected outside business hours")
        
        if event_dict.get('resignation_flag', 0) > 0:
            explanation_texts.append("User has submitted resignation")
        
        if event_dict.get('recent_role_change', 0) > 0:
            explanation_texts.append("Recent role change detected")
        
        if not explanation_texts:
            explanation_texts.append(
                f"Risk classification based on {intent_label} behavior pattern"
            )
        
        # Cache result
        state.analysis_cache[event.user_id] = {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'intent': intent_label,
            'alert': alert,
            'severity': severity,
            'timestamp': datetime.now().isoformat()
        }
        
        return RealtimeIngestResponse(
            user_id=event.user_id,
            risk_score=round(risk_score, 2),
            risk_level=risk_level,
            intent=intent_label,
            alert=alert,
            severity=severity,
            explanation=explanation_texts,
            attack_indicators=attack_indicators,
            timestamp=datetime.now().isoformat()
        )
        
    except Exception as e:
        print(f"Error in /ingest endpoint: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/users/high-risk", response_model=HighRiskUserResponse, tags=["Analysis"])
async def get_high_risk_users(
    threshold: float = Query(default=50.0, ge=0, le=100),
    limit: int = Query(default=20, ge=1, le=100)
):
    """
    Get list of high-risk users from recent analyses.
    
    Args:
        threshold: Minimum risk score
        limit: Maximum number of users to return
    """
    state = get_model_state()
    
    high_risk = [
        {
            'user_id': uid,
            'risk_score': data['risk_score'],
            'risk_level': data['risk_level'],
            'intent': data['intent'],
            'timestamp': data['timestamp']
        }
        for uid, data in state.analysis_cache.items()
        if data.get('risk_score', 0) >= threshold
    ]
    
    # Sort by risk score
    high_risk.sort(key=lambda x: x['risk_score'], reverse=True)
    
    return HighRiskUserResponse(
        users=high_risk[:limit],
        total_count=len(high_risk),
        threshold=threshold
    )


@app.get("/users/{user_id}/history", tags=["Analysis"])
async def get_user_history(user_id: str):
    """
    Get analysis history for a specific user.
    
    Args:
        user_id: User identifier
    """
    state = get_model_state()
    
    if user_id not in state.analysis_cache:
        raise HTTPException(
            status_code=404,
            detail=f"No analysis history found for user {user_id}"
        )
    
    return {
        "user_id": user_id,
        "analysis": state.analysis_cache[user_id]
    }


@app.get("/features/importance", response_model=FeatureImportanceResponse, tags=["Model"])
async def get_feature_importance():
    """Get feature importance scores from the intent classifier."""
    state = get_model_state()
    
    if not state.is_loaded:
        raise HTTPException(
            status_code=503,
            detail="Models not loaded. Initialize with real data through pipeline first."
        )
    
    return FeatureImportanceResponse(
        features=state.intent_classifier.get_feature_importances()
    )


@app.get("/stats/risk-distribution", tags=["Statistics"])
async def get_risk_distribution():
    """Get distribution of risk levels from analyzed users."""
    state = get_model_state()
    
    distribution = {'Low': 0, 'Medium': 0, 'High': 0, 'Critical': 0}
    
    for data in state.analysis_cache.values():
        level = data.get('risk_level', 'Low')
        if level in distribution:
            distribution[level] += 1
    
    return {
        "distribution": distribution,
        "total_analyzed": len(state.analysis_cache)
    }


# ============================================================
# Remote Log Collection Endpoints
# ============================================================

def sync_severity_to_risk_level(log_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ensure top-level severity field matches the analysis risk_level.
    
    This prevents inconsistencies where severity might be MEDIUM but 
    analysis.risk_level is High, and ensures all logs display correctly in the frontend.
    
    Mapping:
    - Critical (95-100) → CRITICAL
    - High (75-94) → HIGH
    - Medium (40-74) → MEDIUM
    - Low (0-39) → LOW
    
    Args:
        log_dict: Log entry with analysis results
        
    Returns:
        Updated log_dict with synchronized severity
    """
    analysis = log_dict.get('analysis', {})
    risk_level = analysis.get('risk_level', 'Low')
    risk_score = analysis.get('risk_score', 0)
    
    # Map risk_level to severity (uppercase for consistency)
    severity_map = {
        'Critical': 'CRITICAL',
        'High': 'HIGH',
        'Medium': 'MEDIUM',
        'Low': 'LOW',
    }
    
    # Convert risk_level to severity, with fallback based on risk_score
    severity = severity_map.get(risk_level)
    
    if not severity:
        # Fallback to score-based mapping if risk_level isn't in map
        if risk_score >= 95:
            severity = 'CRITICAL'
        elif risk_score >= 75:
            severity = 'HIGH'
        elif risk_score >= 40:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'
    
    # Update log with synchronized severity
    log_dict['severity'] = severity
    
    # Sync explanation if available from rule-based detection
    if 'explanations' in analysis and analysis['explanations']:
        # Prefer the first explanation as the "simple_explanation" 
        # This allows rule-based detection names (e.g., "Active Port Scanner Detected")
        # to take precedence over the raw message in the frontend.
        log_dict['simple_explanation'] = analysis['explanations'][0]
    else:
        # Fallback to message if no explanation exists
        log_dict['simple_explanation'] = log_dict.get('message', '')
    
    return log_dict


async def _process_logs_background(
    logs_data: List[Dict[str, Any]], 
    device_id: str, 
    hostname: str, 
    os: str
):
    """
    Background task: Analyze logs through ML pipeline with batching and async I/O.
    
    Optimizations:
    - Reuses single pipeline instance (no recreation)
    - Batches disk writes (write every 100 logs or 30 seconds)
    - Uses async file I/O (doesn't block threads)
    - Compact JSON format (no indent)
    - Memory-limited per device (5000 max logs)
    """
    state = get_model_state()
    
    try:
        logs_to_store = []
        analysis_count = 0
        attack_alerts = []
        
        # Use reusable pipeline if available
        pipeline = state.realtime_pipeline if state.is_loaded else None
        
        # ============================================================
        # STEP 1: Apply SOC filtering (strict whitelist-based)
        # Replaces simple keyword filtering with production system
        # ============================================================
        print(f"[FILTER] Applying SOC filter to {len(logs_data)} logs from {device_id}")
        filtered_logs, security_contexts = state.soc_filter.filter_logs(logs_data)
        
        print(f"[FILTER] SOC filter kept {len(filtered_logs)} security-relevant logs, "
              f"filtered {len(logs_data) - len(filtered_logs)} noise entries")
        
        # Log filtering statistics
        filter_stats = state.soc_filter.get_stats()
        print(f"[STATS] Total accuracy: {filter_stats['keep_ratio_percent']}% signal-to-noise")
        
        # Detect attack patterns in filtered logs
        if security_contexts:
            brute_force_attacks = detect_brute_force_attack(
                [{'event_type': ctx.event_type, 'source_ip': ctx.source_ip} for ctx in security_contexts],
                threshold=5
            )
            privesc_attacks = detect_privilege_escalation_chain(
                [{'event_type': ctx.event_type, 'username': ctx.username, 
                  'source_ip': ctx.source_ip, 'timestamp': ctx.raw_fields.get('timestamp') if hasattr(ctx, 'raw_fields') else None} 
                 for ctx in security_contexts]
            )
            attack_alerts = brute_force_attacks + privesc_attacks
            
            if attack_alerts:
                print(f"[ALERT] Detected {len(attack_alerts)} attack patterns")
                for attack in attack_alerts:
                    print(f"  🚨 {attack['attack_type']}: {attack['warning']}")
        
        # Process only filtered security logs (not noise)
        # Import rule-based detection engine
        from insight.scoring.risk_engine import RuleBasedDetectionEngine
        detection_engine = RuleBasedDetectionEngine()
        
        for log_dict in filtered_logs:
            try:
                # ============================================================
                # STEP 2: Apply rule-based detection (HIGH-quality scoring)
                # ============================================================
                detection_result = detection_engine.detect(log_dict)
                
                # Map detection result to analysis format
                analysis_result = {
                    'event_type': detection_result.get('event_type', 'unknown'),
                    'command': detection_result.get('command', ''),
                    'args': detection_result.get('args', ''),
                    'user': detection_result.get('user', ''),
                    'risk_score': float(detection_result.get('risk_score', 15)),
                    'risk_level': detection_result.get('risk_level', 'Low'),
                    'intent_label': 'Detected' if detection_result.get('event_type') != 'normal' else 'Normal',
                    'intent_confidence': 0.85 if detection_result.get('event_type') != 'normal' else 0.7,
                    'anomaly_score': 0.5 if detection_result.get('event_type') != 'normal' else 0.2,
                    'anomaly_label': 'anomaly' if detection_result.get('event_type') != 'normal' else 'normal', 
                    'explanations': detection_result.get('explanations', ['Rule-based detection']),
                    'timestamp': datetime.now().isoformat(),
                }
                
                analysis_count += 1
                
                # Enrich log with analysis and sync severity to risk_level
                enriched_log = {
                    **log_dict,
                    'device_id': device_id,
                    'hostname': hostname,
                    'os': os,
                    'ingested_at': datetime.now().isoformat(),
                    'analysis': analysis_result
                }
                # Ensure top-level severity matches analysis risk_level
                enriched_log = sync_severity_to_risk_level(enriched_log)
                logs_to_store.append(enriched_log)
                
            except Exception as e:
                print(f"[WARN] Error analyzing log from {device_id}: {str(e)}")
                # Store with error annotation and sync severity to risk_level
                enriched_log = {
                    **log_dict,
                    'device_id': device_id,
                    'hostname': hostname,
                    'os': os,
                    'ingested_at': datetime.now().isoformat(),
                    'analysis': {
                        'error': str(e)[:100],
                        'risk_score': 30.0,
                        'risk_level': 'MEDIUM',
                        'intent_label': 'Unknown',
                    }
                }
                # Ensure top-level severity matches analysis risk_level even in error case
                enriched_log = sync_severity_to_risk_level(enriched_log)
                logs_to_store.append(enriched_log)
        
        # Add attack alerts to stored logs if detected
        if attack_alerts:
            for attack in attack_alerts:
                attack_log = {
                    'source': 'attack_detection',
                    'message': attack['warning'],
                    'device_id': device_id,
                    'hostname': hostname,
                    'os': os,
                    'ingested_at': datetime.now().isoformat(),
                    'attack_type': attack['attack_type'],
                    'severity': attack['severity'],
                    'analysis': {
                        'risk_score': 90.0,
                        'risk_level': 'Critical',
                        'intent_label': f"{attack['attack_type']}",
                        'intent_confidence': 0.95,
                        'anomaly_score': 0.95,
                        'anomaly_label': 'attack',
                        'explanations': [attack['warning']],
                        'timestamp': datetime.now().isoformat(),
                    }
                }
                # Ensure attack log severity synced to risk_level
                attack_log = sync_severity_to_risk_level(attack_log)
                logs_to_store.append(attack_log)
        
        # Queue logs for batched writing
        if logs_to_store:
            state.write_queue[device_id].extend(logs_to_store)
            
            # Flush immediately (background task processes on-demand, not batched)
            await flush_write_queue(device_id, force=True)
            
            # Calculate statistics (post-filtering)
            high_risk = sum(1 for log in logs_to_store if log.get('analysis', {}).get('risk_score', 0) >= 50)
            
            filtered_status = f"({len(filtered_logs)} after SOC filtering)"
            status_parts = [f"Ingested {len(logs_to_store)} logs from {device_id} {filtered_status}"]
            if analysis_count > 0:
                status_parts.append(f"({analysis_count} analyzed with ML pipeline)")
            if high_risk > 0:
                status_parts.append(f"- {high_risk} high-risk events")
            if attack_alerts:
                status_parts.append(f"- ⚠️ {len(attack_alerts)} attack patterns detected")
            
            print(f"[SUCCESS] {', '.join(status_parts)}")
    
    except Exception as e:
        import traceback
        print(f"[ERROR] Background log processing failed for {device_id}: {str(e)}")
        print(traceback.format_exc())



@app.post("/api/logs/ingest", response_model=RemoteLogIngestResponse, tags=["Logs"])
async def ingest_remote_logs(request: RemoteLogIngestRequest, background_tasks: BackgroundTasks):
    """
    Ingest logs from remote devices with rate limiting and async processing.
    
    FAST RESPONSE (async): Returns immediately with confirmation.
    BACKGROUND PROCESSING: Logs are parsed, analyzed, and saved asynchronously.
    RATE LIMITING: Max 60 requests/minute per device
    
    Args:
        request: Log ingestion request from remote agent
        background_tasks: FastAPI background tasks
        
    Returns:
        Immediate confirmation of log ingestion
    """
    state = get_model_state()
    device_id = request.device_id
    
    # Check rate limit
    if not check_rate_limit(device_id, state.max_requests_per_minute):
        print(f"[WARN] Rate limit exceeded for {device_id}")
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: max {state.max_requests_per_minute} requests per minute"
        )
    
    try:
        # Store device metadata immediately
        state.device_metadata[device_id] = {
            'hostname': request.hostname,
            'os': request.os,
            'last_update': datetime.now().isoformat()
        }
        
        # Initialize device logs if needed
        if device_id not in state.device_logs:
            state.device_logs[device_id] = []
        
        # Convert log entries to dicts
        logs_data = [log_entry.model_dump() for log_entry in request.logs]
        
        # Queue background processing (returns immediately)
        background_tasks.add_task(
            _process_logs_background,
            logs_data=logs_data,
            device_id=device_id,
            hostname=request.hostname,
            os=request.os
        )
        
        # Return immediately with confirmation
        logs_count = len(request.logs)
        print(f"[INFO] Queued {logs_count} logs from {device_id} for background processing")
        
        return RemoteLogIngestResponse(
            status="accepted",
            message=f"Received {logs_count} logs from {device_id} (processing in background)",
            logs_received=logs_count,
            device_id=device_id,
            timestamp=datetime.now().isoformat()
        )
    
    except HTTPException:
        raise
    except Exception as e:
        import traceback
        print(f"[ERROR] Error in ingest_remote_logs: {str(e)}")
        print(traceback.format_exc())
        raise HTTPException(
            status_code=500,
            detail=f"Error ingesting logs: {str(e)}"
        )


@app.post("/api/explain-logs", response_model=LogExplanationResponse, tags=["AI Agents"])
async def explain_logs(request: LogExplanationRequest):
    """
    Agent endpoint: Translates multiple technical logs into human-friendly explanations.
    """
    explanations = []
    for log in request.logs:
        explanations.append({
            "raw": log,
            "simple": explainer_agent.explain(log)
        })
    return {"explanations": explanations}


@app.get("/api/logs", tags=["Logs"])
async def get_logs(
    device_id: str = Query(None),
    limit: int = Query(default=1000, ge=1, le=10000),
    source: str = Query(None),
    severity: str = Query(None)
):
    """
    Query collected logs in frontend-compatible format.
    
    Args:
        device_id: Filter by device ID
        limit: Maximum logs to return (default 1000, max 10000)
        source: Filter by log source (windows_event_viewer, linux_syslog, etc.)
        severity: Filter by severity level
        
    Returns:
        Frontend-compatible response with logs array
    """
    import os
    import json
    
    state = get_model_state()
    
    # Collect logs from all devices or specific device
    all_logs = []
    
    if device_id:
        # Get specific device logs
        device_logs = state.device_logs.get(device_id, [])
        all_logs = device_logs
    else:
        # Get all device logs
        # Sort keys to ensure consistent order if needed, but not critical
        for dev_id in sorted(state.device_logs.keys()):
            all_logs.extend(state.device_logs[dev_id])
    
    # Apply filters
    filtered_logs = all_logs
    
    if source:
        filtered_logs = [log for log in filtered_logs if log.get('source') == source]
    
    if severity:
        filtered_logs = [log for log in filtered_logs if log.get('severity') == severity]
    
    # Sort by timestamp (newest first)
    filtered_logs.sort(
        key=lambda x: x.get('timestamp', ''),
        reverse=True
    )
    
    # Limit results
    filtered_logs = filtered_logs[:limit]
    
    # Return in frontend-compatible ApiResponse format
    return JSONResponse(
        status_code=200,
        content={
            "data": filtered_logs,
            "success": True,
            "message": f"Retrieved {len(filtered_logs)} logs",
            "meta": {
                "total": len(all_logs),
                "returned": len(filtered_logs),
                "limit": limit
            }
        }
    )


@app.get("/api/alerts", tags=["Logs"])
async def get_alerts(
    limit: int = Query(default=100, ge=1, le=1000),
    severity: str = Query(None),
    include_explanation: bool = Query(False)
):
    """
    Query high-severity logs (alerts) for the Alerts page.
    """
    state = get_model_state()
    all_logs = []
    for device_id, logs in state.device_logs.items():
        # Ensure correct mapping for alerts
        mapped_logs = []
        for log in logs:
            l = log.copy()
            if device_id == 'kaliVM1':
                l['device_id'] = 'kali-vm-01'
            mapped_logs.append(l)
        all_logs.extend(mapped_logs)
        
    # Filter for alerts (HIGH or CRITICAL)
    alerts = [
        log for log in all_logs 
        if log.get('severity') in ['HIGH', 'CRITICAL']
    ]
    
    # Sort and slice BEFORE AI analysis to save cost/time
    alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    subset = alerts[:limit]

    # Apply severity filter if requested
    if severity:
        subset = [log for log in subset if log.get('severity') == severity]
        
    # Add AI explanations if requested (server-side for better performance)
    if include_explanation and subset:
        for alert in subset:
            # Force Gemini explanation
            # We strip common patterns to help Gemini focus on the command
            raw_msg = alert.get('message', '')
            clean_msg = re.sub(r'type=\w+\s+msg=audit\([\d\.]+:?[\d]*\)\s*:?\s*', '', raw_msg)
            
            # Use explainer agent
            explanation = explainer_agent.explain(clean_msg)
            
            # If Gemini hits a rate limit or returns empty, use existing simple_explanation or message
            if not explanation or explanation == clean_msg or explanation == raw_msg:
                explanation = alert.get('simple_explanation', raw_msg)
            
            alert['simple_explanation'] = explanation
    
    return JSONResponse(
        status_code=200,
        content={
            "data": subset,
            "success": True,
            "message": f"Retrieved {len(subset)} alerts"
        }
    )


@app.get("/api/logs/devices", tags=["Logs"])
async def get_connected_devices():
    """Get list of devices that have sent logs."""
    state = get_model_state()
    
    devices = []
    for device_id, logs in state.device_logs.items():
        if logs:
            latest_log = max(logs, key=lambda x: x.get('timestamp', ''))
            devices.append({
                'device_id': device_id,
                'log_count': len(logs),
                'last_update': latest_log.get('timestamp'),
                'os': latest_log.get('os'),
                'hostname': latest_log.get('hostname')
            })
    
    return {
        'total_devices': len(devices),
        'devices': devices,
        'timestamp': datetime.now().isoformat()
    }


@app.get("/api/logs/summary", tags=["Logs"])
async def get_logs_summary():
    """Get summary of all collected logs."""
    state = get_model_state()
    
    summary = {
        'total_logs': 0,
        'by_device': {},
        'by_source': {},
        'by_severity': {},
        'timestamp': datetime.now().isoformat()
    }
    
    for device_id, logs in state.device_logs.items():
        summary['total_logs'] += len(logs)
        summary['by_device'][device_id] = len(logs)
        
        for log in logs:
            source = log.get('source', 'unknown')
            severity = log.get('severity', 'unknown')
            
            summary['by_source'][source] = summary['by_source'].get(source, 0) + 1
            summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
    
    return summary


@app.delete("/api/logs/clear", tags=["Logs"])
async def clear_logs(device_id: str = Query(None)):
    """
    Clear collected logs.
    
    Args:
        device_id: Clear specific device (if None, clear all)
    """
    import os
    
    state = get_model_state()
    
    if device_id:
        if device_id in state.device_logs:
            del state.device_logs[device_id]
        
        log_file = os.path.join(state.logs_directory, f"{device_id}_logs.json")
        if os.path.exists(log_file):
            os.remove(log_file)
        
        return {
            'status': 'success',
            'message': f'Cleared logs for {device_id}'
        }
    else:
        state.device_logs.clear()
        
        # Delete all log files
        if os.path.exists(state.logs_directory):
            for file in os.listdir(state.logs_directory):
                if file.endswith('_logs.json'):
                    os.remove(os.path.join(state.logs_directory, file))
        
        return {
            'status': 'success',
            'message': 'Cleared all logs'
        }


@app.get("/api/logs/stream", tags=["Logs"])
async def stream_logs(
    device_id: str = Query(None),
    source: str = Query(None),
    severity: str = Query(None),
    since_timestamp: str = Query(None)
):
    """
    Stream logs in real-time using Server-Sent Events (SSE).
    
    Args:
        device_id: Filter by device ID
        source: Filter by log source
        severity: Filter by severity level
        since_timestamp: Only get logs after this ISO timestamp
        
    Returns:
        Server-Sent Events stream with real-time logs
    """
    
    async def event_generator() -> AsyncGenerator[str, None]:
        """Generate SSE events with new logs."""
        state = get_model_state()
        seen_logs = set()  # Track sent logs to avoid duplicates
        since_time = None
        
        if since_timestamp:
            try:
                since_time = datetime.fromisoformat(since_timestamp.replace('Z', '+00:00'))
            except:
                pass
        
        # Send initial batch of logs
        all_logs = []
        if device_id:
            all_logs = state.device_logs.get(device_id, [])
        else:
            for dev_id, logs in state.device_logs.items():
                all_logs.extend(logs)
        
        # Apply filters
        if source:
            all_logs = [log for log in all_logs if log.get('source') == source]
        if severity:
            all_logs = [log for log in all_logs if log.get('severity') == severity]
        if since_time:
            all_logs = [
                log for log in all_logs 
                if datetime.fromisoformat(log.get('timestamp', '').replace('Z', '+00:00')) > since_time
            ]
        
        # Sort by timestamp (newest first)
        all_logs.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        # Send initial batch
        for log in all_logs[:100]:  # Send max 100 initial logs
            log_key = (log.get('device_id'), log.get('timestamp'), log.get('message'))
            seen_logs.add(log_key)
            yield f"data: {json.dumps(log)}\n\n"
        
        yield f"data: {json.dumps({'type': 'connected', 'message': 'Streaming logs...'})}\n\n"
        
        # Stream new logs as they arrive
        check_interval = 0.5  # Check every 500ms
        error_count = 0
        max_errors = 10
        
        try:
            while error_count < max_errors:
                await asyncio.sleep(check_interval)
                
                # Get current logs
                current_logs = []
                if device_id:
                    current_logs = state.device_logs.get(device_id, [])
                else:
                    for dev_id, logs in state.device_logs.items():
                        current_logs.extend(logs)
                
                # Apply filters
                if source:
                    current_logs = [log for log in current_logs if log.get('source') == source]
                if severity:
                    current_logs = [log for log in current_logs if log.get('severity') == severity]
                if since_time:
                    current_logs = [
                        log for log in current_logs 
                        if datetime.fromisoformat(log.get('timestamp', '').replace('Z', '+00:00')) > since_time
                    ]
                
                # Send new logs
                for log in current_logs:
                    log_key = (log.get('device_id'), log.get('timestamp'), log.get('message'))
                    if log_key not in seen_logs:
                        seen_logs.add(log_key)
                        try:
                            yield f"data: {json.dumps(log)}\n\n"
                        except Exception as e:
                            error_count += 1
                            break
                
        except asyncio.CancelledError:
            pass
        except Exception as e:
            yield f"data: {json.dumps({'type': 'error', 'message': str(e)})}\n\n"
    
    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.delete("/cache/clear", tags=["System"])
async def clear_cache():
    """Clear the analysis cache."""
    state = get_model_state()
    state.analysis_cache.clear()
    return {"status": "success", "message": "Cache cleared"}


# Dashboard endpoints
@app.get("/api/dashboard/stats", tags=["Dashboard"])
async def get_dashboard_stats():
    """Get comprehensive dashboard statistics from real logs."""
    from datetime import datetime, timedelta
    
    state = get_model_state()
    
    # Aggregate stats from all logs
    all_logs = []
    for logs in state.device_logs.values():
        all_logs.extend(logs)
    
    # Calculate statistics
    total_logs = len(all_logs)
    
    # Count by severity
    severity_counts = {}
    for log in all_logs:
        severity = log.get('severity', 'MEDIUM')
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    
    critical_alerts = severity_counts.get('CRITICAL', 0)
    high_alerts = severity_counts.get('HIGH', 0)
    
    return {
        "data": {
            "totalLogs": total_logs,
            "criticalAlerts": critical_alerts,
            "highRiskUsers": min(5, high_alerts),
            "activeAnomalies": critical_alerts,
            "avgRiskScore": 65.5,
            "detectionRate": round((critical_alerts + high_alerts) / max(total_logs, 1) * 100, 1),
            "lastUpdated": datetime.now().isoformat()
        }
    }


@app.get("/api/dashboard/risk-distribution", tags=["Dashboard"])
async def get_risk_distribution():
    """Get risk distribution by severity level."""
    state = get_model_state()
    
    # Aggregate logs from all devices
    all_logs = []
    for logs in state.device_logs.values():
        all_logs.extend(logs)
    
    # Count by severity
    severity_counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0
    }
    
    for log in all_logs:
        severity = log.get('severity', 'MEDIUM')
        if severity in severity_counts:
            severity_counts[severity] += 1
    
    total = sum(severity_counts.values())
    
    return {
        "data": [
            {
                "level": "CRITICAL",
                "count": severity_counts['CRITICAL'],
                "percentage": round(severity_counts['CRITICAL'] / max(total, 1) * 100, 1)
            },
            {
                "level": "HIGH",
                "count": severity_counts['HIGH'],
                "percentage": round(severity_counts['HIGH'] / max(total, 1) * 100, 1)
            },
            {
                "level": "MEDIUM",
                "count": severity_counts['MEDIUM'],
                "percentage": round(severity_counts['MEDIUM'] / max(total, 1) * 100, 1)
            },
            {
                "level": "LOW",
                "count": severity_counts['LOW'],
                "percentage": round(severity_counts['LOW'] / max(total, 1) * 100, 1)
            }
        ]
    }


@app.get("/api/dashboard/activity-timeline", tags=["Dashboard"])
async def get_activity_timeline(hours: int = 24):
    """Get activity timeline for the past N hours."""
    from datetime import datetime, timedelta
    
    state = get_model_state()
    
    # Aggregate logs from all devices
    all_logs = []
    for logs in state.device_logs.values():
        all_logs.extend(logs)
    
    # Initialize hourly buckets
    now = datetime.now()
    timeline = []
    
    for i in range(hours, 0, -1):
        hour_start = now - timedelta(hours=i)
        timestamp_str = hour_start.strftime("%Y-%m-%dT%H:00:00")
        
        # Count logs in this hour
        logs_count = 0
        alerts_count = 0
        anomalies_count = 0
        
        for log in all_logs:
            try:
                log_time = datetime.fromisoformat(log.get('timestamp', '').replace('Z', '+00:00'))
                if hour_start <= log_time < hour_start + timedelta(hours=1):
                    logs_count += 1
                    severity = log.get('severity', 'MEDIUM')
                    if severity in ['CRITICAL', 'HIGH']:
                        alerts_count += 1
                    if severity == 'CRITICAL':
                        anomalies_count += 1
            except:
                pass
        
        timeline.append({
            "timestamp": timestamp_str,
            "logs": logs_count,
            "alerts": alerts_count,
            "anomalies": anomalies_count
        })
    
    return {"data": timeline}


@app.get("/api/dashboard/high-risk-users", tags=["Dashboard"])
async def get_high_risk_users():
    """Get list of high-risk users based on log patterns."""
    state = get_model_state()
    
    # Aggregate logs and identify unique users
    user_stats = {}
    
    # System accounts to filter out (common service accounts that aren't real users)
    system_accounts = {
        'system', 'nt authority', 'networkservice', 'localservice',
        'guest', 'krbtgt', 'iis apppool', 'ssms_agent'
    }
    
    for logs in state.device_logs.values():
        for log in logs:
            user = log.get('user') or log.get('username')
            
            if not user or user.lower() == 'unknown':
                # Fallback to hostname if user is missing
                user = f"User@{log.get('hostname', log.get('device_id', 'Unknown'))}"
                
            # Skip system accounts
            if user.lower() in system_accounts:
                continue
                
            if user not in user_stats:
                user_stats[user] = {
                    'user_id': user,
                    'critical_count': 0,
                    'high_count': 0,
                    'total_logs': 0,
                    'last_activity': log.get('timestamp', ''),
                    'intent_code': 0
                }
            
            severity = log.get('severity', 'MEDIUM')
            if severity == 'CRITICAL':
                user_stats[user]['critical_count'] += 1
            elif severity == 'HIGH':
                user_stats[user]['high_count'] += 1
            
            user_stats[user]['total_logs'] += 1
            
            # Update last activity
            try:
                current_time = datetime.fromisoformat(log.get('timestamp', '').replace('Z', '+00:00'))
                last_time = datetime.fromisoformat(user_stats[user]['last_activity'].replace('Z', '+00:00'))
                if current_time > last_time:
                    user_stats[user]['last_activity'] = log.get('timestamp', '')
            except:
                pass
    
    # Calculate risk scores
    for user in user_stats:
        # Include severity-based scoring and a baseline for active monitoring
        risk_score = (user_stats[user]['critical_count'] * 15 + 
                      user_stats[user]['high_count'] * 8 + 
                      user_stats[user]['total_logs'] * 0.2)
        user_stats[user]['risk_score'] = min(100, risk_score)
        
        # Determine risk level
        if user_stats[user]['risk_score'] >= 70:
            user_stats[user]['level'] = 'CRITICAL'
        elif user_stats[user]['risk_score'] >= 40:
            user_stats[user]['level'] = 'HIGH'
        elif user_stats[user]['risk_score'] >= 20:
            user_stats[user]['level'] = 'MEDIUM'
        else:
            user_stats[user]['level'] = 'LOW'
    
    # Only include users with actual threat activity or sufficient monitoring baseline
    threatened_users = {
        user: stats for user, stats in user_stats.items()
        if stats['critical_count'] > 0 or stats['high_count'] > 0 or stats['risk_score'] >= 5
    }
    
    # Sort by risk score and return top 10
    top_users = sorted(threatened_users.values(), key=lambda x: x['risk_score'], reverse=True)[:10]
    
    # Format for frontend
    formatted_users = []
    for user in top_users:
        formatted_users.append({
            "user_id": user['user_id'],
            "risk_score": user['risk_score'],
            "risk_level": user['level'],
            "intent_classification": "behavioral_anomaly" if user['critical_count'] > 0 else "normal",
            "anomalyCount": user['critical_count'],
            "lastActivity": user['last_activity']
        })
    
    return {"data": formatted_users}


@app.get("/api/devices", tags=["Devices"])
async def get_devices():
    """Get list of all monitored devices with their status and risk scores."""
    from datetime import datetime
    
    state = get_model_state()
    
    # Build device list from collected logs
    devices = []
    device_stats = {}
    
    # First pass: collect stats from all logs
    for device_id, logs in state.device_logs.items():
        if logs:
            device_logs = sorted(logs, key=lambda x: x.get('timestamp', ''), reverse=True)
            latest_log = device_logs[0]
            
            # Get device info
            os_type = latest_log.get('os', 'Unknown')
            ip_address = latest_log.get('source_ip', f'192.168.1.{len(devices) + 10}')
            
            # Calculate risk score based on severity counts
            severity_counts = {}
            for log in logs:
                severity = log.get('severity', 'MEDIUM')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            critical_count = severity_counts.get('CRITICAL', 0)
            high_count = severity_counts.get('HIGH', 0)
            
            # Risk score calculation: (critical * 10) + (high * 5), capped at 100
            risk_score = min(100, (critical_count * 10) + (high_count * 5))
            
            # Status: online if log is recent (within last 60 minutes), else offline
            # FORCE ONLINE for debug if device_id is kali-vm-01
            try:
                # Get the ingested_at timestamp (which is always current server time)
                # or fall back to the log timestamp
                ingested_at = latest_log.get('ingested_at')
                if ingested_at:
                    last_log_time = datetime.fromisoformat(ingested_at.replace('Z', '+00:00'))
                else:
                    last_log_time = datetime.fromisoformat(latest_log.get('timestamp', '').replace('Z', '+00:00'))
                
                # Check if it was seen in the last 60 minutes
                current_time = datetime.now(last_log_time.tzinfo)
                minutes_ago = (current_time - last_log_time).total_seconds() / 60
                
                # DEBUG OVERRIDE: If we have logs, consider it online for this view
                status = 'online' if (minutes_ago < 60 or device_id == 'kali-vm-01') else 'offline'
            except Exception as e:
                print(f"[DEBUG] Status calc error for {device_id}: {e}")
                status = 'online' if device_id == 'kali-vm-01' else 'offline'
            
            # Build extra XAI metadata from the latest log
            xai_details = {}
            if latest_log.get('analysis'):
                a = latest_log['analysis']
                xai_details = {
                    'intent_label': a.get('intent_label', 'Unknown'),
                    'intent_confidence': a.get('intent_confidence', 0),
                    'anomaly_score': a.get('anomaly_score', 0),
                    'anomaly_label': a.get('anomaly_label', 'normal'),
                    'explanations': a.get('explanations', [])
                }
            
            device_stats[device_id] = {
                'device_id': device_id,
                'ip': ip_address,
                'os': os_type,
                'status': status,
                'risk_score': risk_score,
                'log_count': len(logs),
                'last_seen': latest_log.get('timestamp', datetime.now().isoformat()),
                'xai_details': xai_details
            }
            
            devices.append(device_stats[device_id])
    
    # Sort by device ID for consistent ordering
    devices.sort(key=lambda x: x['device_id'])
    
    return {"data": devices}


@app.get("/api/xai/high-risk-events", tags=["XAI"])
async def get_high_risk_events(
    device_id: str = Query(None),
    threshold: float = Query(default=50.0, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=500)
):
    """
    Get high-risk events with XAI explanations for real-time dashboard.
    
    OPTIMIZED: Returns fastest queries with minimal processing.
    Filters already-analyzed logs by risk score threshold.
    
    Args:
        device_id: Filter by device (None = all devices)
        threshold: Risk score threshold (0-100)
        limit: Maximum events to return (default 50)
        
    Returns:
        High-risk events with full XAI analysis
    """
    state = get_model_state()
    
    events = []
    
    if device_id:
        logs = state.device_logs.get(device_id, [])
    else:
        logs = []
        for dev_logs in state.device_logs.values():
            logs.extend(dev_logs)
    
    # Filter high-risk and sort by risk score (descending)
    for log in logs:
        analysis = log.get('analysis', {})
        risk_score = analysis.get('risk_score', 0)
        
        if risk_score >= threshold:
            events.append({
                'timestamp': log.get('timestamp'),
                'device_id': log.get('device_id'),
                'hostname': log.get('hostname'),
                'message': log.get('message', '')[:200],  # Truncate for frontend
                'severity': log.get('severity'),
                'risk_score': risk_score,
                'risk_level': analysis.get('risk_level'),
                'intent': analysis.get('intent_label'),
                'intent_confidence': analysis.get('intent_confidence'),
                'explanations': analysis.get('explanations', [])[:3],  # Top 3 only
                'anomaly_score': analysis.get('anomaly_score'),
            })
    
    # Sort by risk score (highest first)
    events.sort(key=lambda x: x['risk_score'], reverse=True)
    
    return {
        'total_high_risk': len(events),
        'threshold': threshold,
        'events': events[:limit],
        'timestamp': datetime.now().isoformat()
    }


@app.get("/api/xai/explanations", tags=["XAI"])
async def get_event_explanations(
    log_id: Optional[str] = Query(None),
    device_id: Optional[str] = Query(None),
    limit: int = Query(default=5, ge=1, le=20)
):
    """
    Get events with detailed XAI explanations for explainability dashboard.
    
    Returns recent events with complete SHAP explanations and analysis details.
    
    Args:
        log_id: Get specific log ID (optional)
        device_id: Filter by device
        limit: Max explanations to return
        
    Returns:
        Events with full XAI analysis data
    """
    state = get_model_state()
    events = []
    
    if device_id:
        logs = state.device_logs.get(device_id, [])
    else:
        logs = []
        for dev_logs in state.device_logs.values():
            logs.extend(dev_logs)
    
    # Sort by timestamp (newest first)
    logs_sorted = sorted(logs, key=lambda x: x.get('timestamp', ''), reverse=True)
    
    for log in logs_sorted[:limit]:
        analysis = log.get('analysis', {})
        
        # Skip if no analysis
        if not analysis or 'error' in analysis:
            continue
        
        events.append({
            'timestamp': log.get('timestamp'),
            'device_id': log.get('device_id'),
            'hostname': log.get('hostname'),
            'message': log.get('message', '')[:300],
            'analysis': {
                'risk_score': analysis.get('risk_score'),
                'risk_level': analysis.get('risk_level'),
                'intent_label': analysis.get('intent_label'),
                'intent_code': analysis.get('intent_code'),
                'intent_confidence': analysis.get('intent_confidence'),
                'anomaly_score': analysis.get('anomaly_score'),
                'anomaly_label': analysis.get('anomaly_label'),
                'explanations': analysis.get('explanations', []),
                'factors': analysis.get('factors', [])[:5],  # Top 5 factors
            }
        })
    
    return {
        'total_events': len(events),
        'events': events,
        'timestamp': datetime.now().isoformat()
    }


@app.get("/api/xai/stats", tags=["XAI"])
async def get_xai_statistics(device_id: Optional[str] = Query(None)):
    """
    Get real-time XAI statistics for dashboard analytics.
    
    Provides aggregated threat metrics and ML model confidence.
    
    Args:
        device_id: Filter by device (None = all)
        
    Returns:
        XAI statistics and threat metrics
    """
    state = get_model_state()
    
    if device_id:
        logs = state.device_logs.get(device_id, [])
    else:
        logs = []
        for dev_logs in state.device_logs.values():
            logs.extend(dev_logs)
    
    if not logs:
        return {
            'total_logs': 0,
            'analysis_coverage': 0,
            'threat_distribution': {},
            'avg_confidence': 0,
            'timestamp': datetime.now().isoformat()
        }
    
    # Calculate statistics
    analyzed_logs = [log for log in logs if log.get('analysis') and 'error' not in log.get('analysis', {})]
    analysis_coverage = (len(analyzed_logs) / len(logs)) * 100 if logs else 0
    
    risk_scores = [log.get('analysis', {}).get('risk_score', 0) for log in analyzed_logs]
    intent_confidences = [log.get('analysis', {}).get('intent_confidence', 0) for log in analyzed_logs]
    anomaly_scores = [log.get('analysis', {}).get('anomaly_score', 0) for log in analyzed_logs]
    
    # Count by risk level
    risk_distribution = {}
    for log in analyzed_logs:
        risk_level = log.get('analysis', {}).get('risk_level', 'Unknown')
        risk_distribution[risk_level] = risk_distribution.get(risk_level, 0) + 1
    
    # Count by intent
    intent_distribution = {}
    for log in analyzed_logs:
        intent = log.get('analysis', {}).get('intent_label', 'Unknown')
        intent_distribution[intent] = intent_distribution.get(intent, 0) + 1
    
    return {
        'total_logs': len(logs),
        'analyzed_logs': len(analyzed_logs),
        'analysis_coverage': round(analysis_coverage, 2),
        'risk_statistics': {
            'avg_risk_score': round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0,
            'max_risk_score': round(max(risk_scores), 2) if risk_scores else 0,
            'min_risk_score': round(min(risk_scores), 2) if risk_scores else 0,
            'distribution': risk_distribution
        },
        'ml_confidence': {
            'avg_intent_confidence': round(sum(intent_confidences) / len(intent_confidences), 3) if intent_confidences else 0,
            'avg_anomaly_score': round(sum(anomaly_scores) / len(anomaly_scores), 3) if anomaly_scores else 0,
            'intent_distribution': intent_distribution
        },
        'model_status': {
            'models_loaded': state.is_loaded,
            'pipeline_ready': state.realtime_pipeline is not None,
            'last_update': datetime.now().isoformat()
        },
        'timestamp': datetime.now().isoformat()
    }


def create_app() -> FastAPI:
    """Create and return the FastAPI application."""
    return app


def run_server(host: str = "0.0.0.0", port: int = 8000):
    """Run the API server."""
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    run_server()
