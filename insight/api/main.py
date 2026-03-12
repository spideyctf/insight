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
