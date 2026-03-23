"""
FastAPI REST API for InSight Insider Threat Detection

Provides endpoints for risk queries, user analysis, and system management.
"""

from fastapi import FastAPI, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
import uvicorn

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
        self.device_logs = {}  # In-memory cache of logs by device
        self.device_metadata = {}  # Track device info (hostname, os, etc.)
        
        # Create logs directory
        import os
        os.makedirs(self.logs_directory, exist_ok=True)

model_state = ModelState()


def get_model_state() -> ModelState:
    """Get the current model state."""
    return model_state


@app.on_event("startup")
async def startup_event():
    """Initialize models on startup."""
    print("InSight API starting up...")
    # Models will be loaded when train endpoint is called
    # or can be loaded from saved files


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


@app.post("/train", tags=["Training"])
async def train_models(
    num_users: int = Query(default=500, ge=100, le=5000),
    days: int = Query(default=30, ge=7, le=365)
):
    """
    Train models on synthetic data.
    
    Args:
        num_users: Number of users to simulate
        days: Number of days of data to generate
    """
    try:
        from insight.data.generator import SyntheticDataGenerator
        from insight.preprocessing.pipeline import DataPreprocessor
        from insight.models.anomaly_detector import AnomalyDetector
        from insight.models.intent_classifier import IntentClassifier
        from insight.scoring.risk_engine import RiskScoringEngine
        from insight.explainability.shap_explainer import SHAPExplainer
        
        state = get_model_state()
        
        # Generate synthetic data
        generator = SyntheticDataGenerator(seed=42)
        df = generator.generate_dataset(num_users=num_users, days=days)
        
        # Preprocess
        state.preprocessor = DataPreprocessor()
        df_processed = state.preprocessor.fit_transform(df)
        
        # Train anomaly detector
        state.anomaly_detector = AnomalyDetector(contamination=0.1)
        state.anomaly_detector.fit(df_processed)
        
        # Train intent classifier
        state.intent_classifier = IntentClassifier()
        state.intent_classifier.fit(df_processed)
        
        # Initialize risk engine
        state.risk_engine = RiskScoringEngine()
        
        # Initialize explainer
        X, feature_names = state.preprocessor.get_feature_matrix(df_processed)
        state.explainer = SHAPExplainer(state.intent_classifier.model, feature_names)
        state.explainer.initialize(X[:100])
        
        state.is_loaded = True
        state.last_training = datetime.now().isoformat()
        
        return {
            "status": "success",
            "message": f"Models trained on {len(df)} records",
            "num_users": num_users,
            "days": days,
            "timestamp": state.last_training
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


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
            detail="Models not loaded. Call /train first."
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
            detail="Models not loaded. Call /train first."
        )
    
    try:
        from insight.pipeline import InsightPipeline
        
        # Create event dictionary
        event_dict = event.model_dump()
        event_dict['timestamp'] = datetime.now()
        event_dict['login_time'] = datetime.now().replace(hour=int(event.login_hour))
        
        # Create a pipeline instance for real-time processing
        # Note: In production, this would be a singleton initialized at startup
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
            detail="Models not loaded. Call /train first."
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

@app.post("/api/logs/ingest", response_model=RemoteLogIngestResponse, tags=["Logs"])
async def ingest_remote_logs(request: RemoteLogIngestRequest):
    """
    Ingest logs from remote devices.
    
    Args:
        request: Log ingestion request from remote agent
        
    Returns:
        Confirmation of log ingestion
    """
    import json
    import os
    
    state = get_model_state()
    
    try:
        device_id = request.device_id
        
        # Store device metadata
        state.device_metadata[device_id] = {
            'hostname': request.hostname,
            'os': request.os,
            'last_update': datetime.now().isoformat()
        }
        
        # Store logs in memory
        if device_id not in state.device_logs:
            state.device_logs[device_id] = []
        
        state.device_logs[device_id].extend([log.model_dump() for log in request.logs])
        
        # Keep only recent logs (last 10k)
        if len(state.device_logs[device_id]) > 10000:
            state.device_logs[device_id] = state.device_logs[device_id][-10000:]
        
        # Save to JSON file as backup
        log_file = os.path.join(state.logs_directory, f"{device_id}_logs.json")
        
        with open(log_file, 'w') as f:
            json.dump(state.device_logs[device_id], f, indent=2)
        
        return RemoteLogIngestResponse(
            status="success",
            message=f"Received {len(request.logs)} logs from {device_id}",
            logs_received=len(request.logs),
            device_id=device_id,
            timestamp=datetime.now().isoformat()
        )
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error ingesting logs: {str(e)}"
        )


@app.get("/api/logs", response_model=RemoteLogQueryResponse, tags=["Logs"])
async def get_logs(
    device_id: str = Query(None),
    limit: int = Query(default=1000, ge=1, le=10000),
    source: str = Query(None),
    severity: str = Query(None)
):
    """
    Query collected logs.
    
    Args:
        device_id: Filter by device ID
        limit: Maximum logs to return
        source: Filter by log source (windows_event_viewer, linux_syslog, etc.)
        severity: Filter by severity level
        
    Returns:
        Filtered logs
    """
    import os
    import json
    
    state = get_model_state()
    
    # Collect logs from all devices or specific device
    all_logs = []
    
    if device_id:
        # Get specific device logs
        device_logs = state.device_logs.get(device_id, [])
        
        # Also try loading from file
        log_file = os.path.join(state.logs_directory, f"{device_id}_logs.json")
        if os.path.exists(log_file):
            try:
                with open(log_file, 'r') as f:
                    file_logs = json.load(f)
                    device_logs = file_logs
            except:
                pass
        
        all_logs = device_logs
    else:
        # Get all device logs
        for dev_id, logs in state.device_logs.items():
            all_logs.extend(logs)
    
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
    
    # Get device metadata
    device_meta = state.device_metadata.get(device_id, {}) if device_id else {}
    
    return RemoteLogQueryResponse(
        total_logs=len(filtered_logs),
        device_id=device_id or "all",
        hostname=device_meta.get('hostname', 'N/A') if device_id else "N/A",
        os=device_meta.get('os', 'N/A') if device_id else "N/A",
        logs=filtered_logs,
        timestamp=datetime.now().isoformat()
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


@app.delete("/cache/clear", tags=["System"])
async def clear_cache():
    """Clear the analysis cache."""
    state = get_model_state()
    state.analysis_cache.clear()
    return {"status": "success", "message": "Cache cleared"}


def create_app() -> FastAPI:
    """Create and return the FastAPI application."""
    return app


def run_server(host: str = "0.0.0.0", port: int = 8000):
    """Run the API server."""
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    run_server()
