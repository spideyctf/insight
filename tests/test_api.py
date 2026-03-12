"""
Tests for the API endpoints.
"""

import pytest
from fastapi.testclient import TestClient
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from insight.api.main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


class TestAPIEndpoints:
    """Tests for API endpoints."""
    
    def test_root_endpoint(self, client):
        """Test root endpoint returns API info."""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "name" in data
        assert "version" in data
        assert "status" in data
    
    def test_health_check(self, client):
        """Test health check endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data
    
    def test_status_before_training(self, client):
        """Test status shows models not loaded initially."""
        response = client.get("/status")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "models_not_loaded"
        assert data["models_loaded"] == False
    
    def test_analyze_without_training(self, client):
        """Test analyze returns error without training."""
        activity = {
            "user_id": "emp_001",
            "login_hour": 9.0,
            "failed_logins": 0,
            "device_type": "Laptop",
            "file_access_count": 10,
            "usb_usage": 0,
            "download_volume_mb": 50.0,
            "department_access_count": 1,
            "email_external_count": 5,
            "department": "Engineering",
            "role": "Senior",
            "access_level": "Standard",
            "tenure_days": 365,
            "resignation_flag": 0,
            "recent_role_change": 0,
            "after_hours_activity": 0,
            "vpn_unusual_location": 0
        }
        
        response = client.post("/analyze", json=activity)
        assert response.status_code == 503  # Service unavailable
    
    def test_train_endpoint(self, client):
        """Test model training endpoint."""
        response = client.post("/train?num_users=100&days=7")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
        assert "timestamp" in data
    
    def test_analyze_after_training(self, client):
        """Test analysis after training models."""
        # First train
        client.post("/train?num_users=100&days=7")
        
        # Then analyze
        activity = {
            "user_id": "emp_test",
            "login_hour": 23.0,
            "failed_logins": 5,
            "device_type": "Laptop",
            "file_access_count": 100,
            "usb_usage": 1,
            "download_volume_mb": 2000.0,
            "department_access_count": 4,
            "email_external_count": 20,
            "department": "Engineering",
            "role": "Senior",
            "access_level": "Admin",
            "tenure_days": 365,
            "resignation_flag": 1,
            "recent_role_change": 0,
            "after_hours_activity": 1,
            "vpn_unusual_location": 1
        }
        
        response = client.post("/analyze", json=activity)
        assert response.status_code == 200
        data = response.json()
        
        assert data["user_id"] == "emp_test"
        assert "risk_score" in data
        assert "risk_level" in data
        assert "intent" in data
        assert "confidence" in data
        assert "explanation" in data
        assert 0 <= data["risk_score"] <= 100
    
    def test_high_risk_users(self, client):
        """Test high-risk users endpoint."""
        client.post("/train?num_users=100&days=7")
        
        response = client.get("/users/high-risk?threshold=50&limit=10")
        assert response.status_code == 200
        data = response.json()
        
        assert "users" in data
        assert "total_count" in data
        assert "threshold" in data
    
    def test_feature_importance(self, client):
        """Test feature importance endpoint."""
        client.post("/train?num_users=100&days=7")
        
        response = client.get("/features/importance")
        assert response.status_code == 200
        data = response.json()
        
        assert "features" in data
        assert isinstance(data["features"], dict)
    
    def test_risk_distribution(self, client):
        """Test risk distribution endpoint."""
        response = client.get("/stats/risk-distribution")
        assert response.status_code == 200
        data = response.json()
        
        assert "distribution" in data
        assert "total_analyzed" in data
    
    def test_clear_cache(self, client):
        """Test cache clearing endpoint."""
        response = client.delete("/cache/clear")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
