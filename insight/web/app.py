"""
Streamlit web application for InSight Insider Threat Detection.

Provides an interactive web interface for running the detection pipeline,
viewing results, and exploring explanations.
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from insight.data.generator import generate_sample_dataset
from insight.preprocessing.pipeline import DataPreprocessor
from insight.models.anomaly_detector import AnomalyDetector
from insight.models.intent_classifier import IntentClassifier
from insight.scoring.risk_engine import RiskScoringEngine
from insight.explainability.shap_explainer import SHAPExplainer


def main():
    """Main Streamlit application."""
    st.set_page_config(
        page_title="InSight - Insider Threat Detection",
        page_icon="🔍",
        layout="wide",
        initial_sidebar_state="expanded"
    )

    st.title("🔍 InSight - Insider Threat Detection System")
    st.markdown("**Explainable AI for Detecting Insider Threats**")

    # Sidebar configuration
    st.sidebar.header("Configuration")

    # Dataset generation parameters
    st.sidebar.subheader("Dataset Generation")
    num_users = st.sidebar.slider("Number of Users", 50, 1000, 200, 50)
    days = st.sidebar.slider("Number of Days", 7, 90, 30, 7)

    # Model parameters
    st.sidebar.subheader("Model Parameters")
    contamination = st.sidebar.slider("Anomaly Contamination", 0.01, 0.2, 0.1, 0.01)
    random_state = st.sidebar.slider("Random State", 0, 100, 42, 1)

    # Run button
    if st.sidebar.button("🚀 Run Detection Pipeline", type="primary"):
        run_pipeline(num_users, days, contamination, random_state)


def run_pipeline(num_users: int, days: int, contamination: float, random_state: int):
    """Run the complete detection pipeline."""
    with st.spinner("Generating synthetic dataset..."):
        # Generate dataset
        dataset = generate_sample_dataset(num_users=num_users, days=days, random_state=random_state)
        st.success(f"Generated dataset with {len(dataset)} records")

    with st.spinner("Preprocessing data..."):
        # Preprocess data
        preprocessor = DataPreprocessor()
        processed_data = preprocessor.fit_transform(dataset)
        st.success("Data preprocessing completed")

    with st.spinner("Training anomaly detector..."):
        # Train anomaly detector
        anomaly_detector = AnomalyDetector(contamination=contamination, random_state=random_state)
        anomaly_scores = anomaly_detector.fit_predict(processed_data)
        st.success("Anomaly detection completed")

    with st.spinner("Training intent classifier..."):
        # Train intent classifier
        intent_classifier = IntentClassifier(random_state=random_state)
        intent_predictions = intent_classifier.fit_predict(processed_data)
        st.success("Intent classification completed")

    with st.spinner("Calculating risk scores..."):
        # Calculate risk scores
        risk_engine = RiskScoringEngine()
        risk_results = risk_engine.calculate_risk_scores(
            processed_data, anomaly_scores, intent_predictions
        )
        st.success("Risk scoring completed")

    with st.spinner("Generating explanations..."):
        # Generate explanations
        explainer = SHAPExplainer()
        explanations = explainer.explain_predictions(processed_data, risk_results)
        st.success("Explanations generated")

    # Display results
    display_results(dataset, processed_data, risk_results, explanations)


def display_results(original_data: pd.DataFrame, processed_data: pd.DataFrame,
                   risk_results: dict, explanations: dict):
    """Display the pipeline results in the Streamlit interface."""

    st.header("📊 Results Overview")

    # Summary metrics
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Total Users", len(original_data['user_id'].unique()))

    with col2:
        high_risk = sum(1 for r in risk_results['risk_scores'] if r['risk_level'] == 'High')
        st.metric("High Risk Users", high_risk)

    with col3:
        critical = sum(1 for r in risk_results['risk_scores'] if r['risk_level'] == 'Critical')
        st.metric("Critical Users", critical)

    with col4:
        avg_score = np.mean([r['risk_score'] for r in risk_results['risk_scores']])
        st.metric("Avg Risk Score", ".3f")

    # Risk distribution chart
    st.subheader("Risk Level Distribution")
    risk_counts = {}
    for result in risk_results['risk_scores']:
        level = result['risk_level']
        risk_counts[level] = risk_counts.get(level, 0) + 1

    fig_risk = px.bar(
        x=list(risk_counts.keys()),
        y=list(risk_counts.values()),
        title="Risk Level Distribution",
        labels={'x': 'Risk Level', 'y': 'Number of Users'},
        color=list(risk_counts.keys()),
        color_discrete_map={
            'Low': 'green',
            'Medium': 'yellow',
            'High': 'orange',
            'Critical': 'red'
        }
    )
    st.plotly_chart(fig_risk, use_container_width=True)

    # High risk users table
    st.subheader("🚨 High Risk Users")
    high_risk_users = [
        r for r in risk_results['risk_scores']
        if r['risk_level'] in ['High', 'Critical']
    ]

    if high_risk_users:
        # Convert to DataFrame for display
        df_high_risk = pd.DataFrame(high_risk_users)
        df_high_risk = df_high_risk[['user_id', 'risk_score', 'risk_level', 'intent']]
        df_high_risk = df_high_risk.sort_values('risk_score', ascending=False)

        st.dataframe(df_high_risk, use_container_width=True)

        # Detailed view for selected user
        selected_user = st.selectbox(
            "Select a user for detailed analysis:",
            df_high_risk['user_id'].tolist()
        )

        if selected_user:
            display_user_details(selected_user, original_data, explanations)
    else:
        st.info("No high-risk users detected!")


def display_user_details(user_id: str, original_data: pd.DataFrame, explanations: dict):
    """Display detailed analysis for a specific user."""
    st.subheader(f"👤 User Analysis: {user_id}")

    # User activity data
    user_data = original_data[original_data['user_id'] == user_id]

    col1, col2 = st.columns(2)

    with col1:
        st.metric("Total Activities", len(user_data))
        st.metric("Department", user_data['department'].iloc[0] if not user_data.empty else "N/A")
        st.metric("Role", user_data['role'].iloc[0] if not user_data.empty else "N/A")

    with col2:
        failed_logins = user_data['failed_logins'].sum()
        st.metric("Failed Logins", failed_logins)
        usb_usage = user_data['usb_usage'].sum()
        st.metric("USB Usage Events", usb_usage)

    # Activity timeline
    st.subheader("Activity Timeline")
    if not user_data.empty:
        # Convert timestamp if needed
        if 'timestamp' in user_data.columns:
            user_data = user_data.copy()
            user_data['timestamp'] = pd.to_datetime(user_data['timestamp'])

            fig_timeline = px.scatter(
                user_data,
                x='timestamp',
                y='file_access_count',
                title=f"File Access Activity for {user_id}",
                labels={'file_access_count': 'File Access Count', 'timestamp': 'Time'}
            )
            st.plotly_chart(fig_timeline, use_container_width=True)

    # Explanations
    if user_id in explanations:
        st.subheader("🤖 AI Explanations")
        user_explanation = explanations[user_id]

        # Feature importance
        if 'feature_importance' in user_explanation:
            st.write("**Key Factors Contributing to Risk Score:**")
            importance_df = pd.DataFrame(
                list(user_explanation['feature_importance'].items()),
                columns=['Feature', 'Importance']
            )
            importance_df = importance_df.sort_values('Importance', ascending=False)

            fig_importance = px.bar(
                importance_df.head(10),
                x='Importance',
                y='Feature',
                orientation='h',
                title="Top 10 Feature Importances"
            )
            st.plotly_chart(fig_importance, use_container_width=True)

        # SHAP values
        if 'shap_values' in user_explanation:
            st.write("**SHAP Explanation:**")
            st.json(user_explanation['shap_values'])


if __name__ == "__main__":
    main()