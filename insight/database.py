"""
Database module for InSight.

Provides SQLAlchemy models and database operations for
persisting user risk assessments and alerts.
"""

from sqlalchemy import create_engine, Column, Integer, Float, String, DateTime, JSON, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
from typing import List, Optional, Dict
import os

Base = declarative_base()


class UserRiskAssessment(Base):
    """SQLAlchemy model for user risk assessments."""
    
    __tablename__ = 'user_risk_assessments'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(50), index=True, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False)
    intent_code = Column(Integer, nullable=False)
    intent_label = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False)
    anomaly_score = Column(Float)
    explanation = Column(JSON)
    contributing_factors = Column(JSON)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    is_acknowledged = Column(Boolean, default=False)
    acknowledged_by = Column(String(100))
    acknowledged_at = Column(DateTime)
    notes = Column(String(1000))


class Alert(Base):
    """SQLAlchemy model for security alerts."""
    
    __tablename__ = 'alerts'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(50), index=True, nullable=False)
    alert_type = Column(String(50), nullable=False)  # 'high_risk', 'critical', 'anomaly'
    severity = Column(String(20), nullable=False)    # 'low', 'medium', 'high', 'critical'
    title = Column(String(200), nullable=False)
    description = Column(String(2000))
    risk_score = Column(Float)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    is_resolved = Column(Boolean, default=False)
    resolved_by = Column(String(100))
    resolved_at = Column(DateTime)
    resolution_notes = Column(String(2000))


class DatabaseManager:
    """
    Database manager for InSight.
    
    Handles all database operations for storing and retrieving
    risk assessments and alerts.
    """
    
    def __init__(self, database_url: str = None):
        """
        Initialize the database manager.
        
        Args:
            database_url: SQLAlchemy database URL
        """
        self.database_url = database_url or os.getenv(
            'DATABASE_URL',
            'sqlite:///insight.db'
        )
        
        self.engine = create_engine(self.database_url)
        self.SessionLocal = sessionmaker(bind=self.engine)
    
    def create_tables(self) -> None:
        """Create all database tables."""
        Base.metadata.create_all(self.engine)
    
    def get_session(self):
        """Get a database session."""
        return self.SessionLocal()
    
    def save_risk_assessment(
        self,
        user_id: str,
        risk_score: float,
        risk_level: str,
        intent_code: int,
        intent_label: str,
        confidence: float,
        anomaly_score: float = None,
        explanation: List[Dict] = None,
        contributing_factors: List[Dict] = None
    ) -> int:
        """
        Save a risk assessment to the database.
        
        Args:
            user_id: User identifier
            risk_score: Risk score (0-100)
            risk_level: Risk level string
            intent_code: Intent classification code
            intent_label: Intent classification label
            confidence: Classification confidence
            anomaly_score: Optional anomaly score
            explanation: Optional SHAP explanation
            contributing_factors: Optional contributing factors
            
        Returns:
            ID of the created record
        """
        session = self.get_session()
        
        try:
            assessment = UserRiskAssessment(
                user_id=user_id,
                risk_score=risk_score,
                risk_level=risk_level,
                intent_code=intent_code,
                intent_label=intent_label,
                confidence=confidence,
                anomaly_score=anomaly_score,
                explanation=explanation,
                contributing_factors=contributing_factors
            )
            
            session.add(assessment)
            session.commit()
            
            return assessment.id
        finally:
            session.close()
    
    def create_alert(
        self,
        user_id: str,
        alert_type: str,
        severity: str,
        title: str,
        description: str = None,
        risk_score: float = None
    ) -> int:
        """
        Create a new security alert.
        
        Args:
            user_id: User identifier
            alert_type: Type of alert
            severity: Alert severity
            title: Alert title
            description: Optional description
            risk_score: Optional associated risk score
            
        Returns:
            ID of the created alert
        """
        session = self.get_session()
        
        try:
            alert = Alert(
                user_id=user_id,
                alert_type=alert_type,
                severity=severity,
                title=title,
                description=description,
                risk_score=risk_score
            )
            
            session.add(alert)
            session.commit()
            
            return alert.id
        finally:
            session.close()
    
    def get_user_assessments(
        self,
        user_id: str,
        limit: int = 100
    ) -> List[UserRiskAssessment]:
        """
        Get risk assessments for a user.
        
        Args:
            user_id: User identifier
            limit: Maximum records to return
            
        Returns:
            List of UserRiskAssessment objects
        """
        session = self.get_session()
        
        try:
            return session.query(UserRiskAssessment)\
                .filter(UserRiskAssessment.user_id == user_id)\
                .order_by(UserRiskAssessment.timestamp.desc())\
                .limit(limit)\
                .all()
        finally:
            session.close()
    
    def get_high_risk_assessments(
        self,
        threshold: float = 50.0,
        limit: int = 100
    ) -> List[UserRiskAssessment]:
        """
        Get high-risk assessments above threshold.
        
        Args:
            threshold: Minimum risk score
            limit: Maximum records to return
            
        Returns:
            List of UserRiskAssessment objects
        """
        session = self.get_session()
        
        try:
            return session.query(UserRiskAssessment)\
                .filter(UserRiskAssessment.risk_score >= threshold)\
                .order_by(UserRiskAssessment.risk_score.desc())\
                .limit(limit)\
                .all()
        finally:
            session.close()
    
    def get_unresolved_alerts(
        self,
        severity: str = None,
        limit: int = 100
    ) -> List[Alert]:
        """
        Get unresolved alerts.
        
        Args:
            severity: Optional severity filter
            limit: Maximum records to return
            
        Returns:
            List of Alert objects
        """
        session = self.get_session()
        
        try:
            query = session.query(Alert).filter(Alert.is_resolved == False)
            
            if severity:
                query = query.filter(Alert.severity == severity)
            
            return query.order_by(Alert.created_at.desc()).limit(limit).all()
        finally:
            session.close()
    
    def resolve_alert(
        self,
        alert_id: int,
        resolved_by: str,
        resolution_notes: str = None
    ) -> bool:
        """
        Mark an alert as resolved.
        
        Args:
            alert_id: Alert ID
            resolved_by: Username of resolver
            resolution_notes: Optional notes
            
        Returns:
            True if successful
        """
        session = self.get_session()
        
        try:
            alert = session.query(Alert).filter(Alert.id == alert_id).first()
            
            if alert:
                alert.is_resolved = True
                alert.resolved_by = resolved_by
                alert.resolved_at = datetime.utcnow()
                alert.resolution_notes = resolution_notes
                session.commit()
                return True
            
            return False
        finally:
            session.close()


def get_database_manager(database_url: str = None) -> DatabaseManager:
    """
    Get a database manager instance.
    
    Args:
        database_url: Optional database URL
        
    Returns:
        DatabaseManager instance
    """
    return DatabaseManager(database_url)


if __name__ == "__main__":
    # Test database operations
    print("Testing database module...")
    
    db = DatabaseManager("sqlite:///test_insight.db")
    db.create_tables()
    
    # Save a test assessment
    assessment_id = db.save_risk_assessment(
        user_id="emp_test",
        risk_score=75.5,
        risk_level="High",
        intent_code=2,
        intent_label="Suspicious",
        confidence=0.85,
        anomaly_score=0.72,
        explanation=[{"factor": "Test factor", "impact": "increases_risk"}]
    )
    
    print(f"Created assessment ID: {assessment_id}")
    
    # Create a test alert
    alert_id = db.create_alert(
        user_id="emp_test",
        alert_type="high_risk",
        severity="high",
        title="High risk user detected",
        description="User emp_test flagged with 75.5 risk score",
        risk_score=75.5
    )
    
    print(f"Created alert ID: {alert_id}")
    
    # Query assessments
    assessments = db.get_high_risk_assessments(threshold=50)
    print(f"High risk assessments: {len(assessments)}")
    
    # Clean up test database
    import os
    os.remove("test_insight.db")
    print("Test completed successfully!")
