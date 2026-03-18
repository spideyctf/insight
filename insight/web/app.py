"""
Flask web application for InSight Insider Threat Detection.

Provides an interactive web interface for running the detection pipeline,
viewing results, and exploring explanations.
"""

from flask import Flask, render_template, request, jsonify, session
import pandas as pd
import numpy as np
import plotly
import plotly.express as px
import plotly.graph_objects as go
import json
from datetime import datetime
import sys
import os
from flask_cors import CORS

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, project_root)

try:
    from insight.data.generator import generate_sample_dataset
    from insight.preprocessing.pipeline import DataPreprocessor
    from insight.models.anomaly_detector import AnomalyDetector
    from insight.models.intent_classifier import IntentClassifier
    from insight.scoring.risk_engine import RiskScoringEngine
    from insight.explainability.shap_explainer import SHAPExplainer
    DEPENDENCIES_OK = True
except ImportError as e:
    print(f"Warning: Some dependencies not available: {e}")
    DEPENDENCIES_OK = False

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes
app.secret_key = 'insight-secret-key-2024'


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('index.html')


@app.route('/api/run_pipeline', methods=['POST'])
def run_pipeline():
    """API endpoint to run the detection pipeline."""
    if not DEPENDENCIES_OK:
        return jsonify({
            'success': False,
            'error': 'Required dependencies not installed. Please install: pip install shap lime scikit-learn pandas numpy plotly flask'
        })
    
    try:
        data = request.get_json()

        num_users = int(data.get('num_users', 200))
        days = int(data.get('days', 30))
        contamination = float(data.get('contamination', 0.1))
        random_state = int(data.get('random_state', 42))

        # Run pipeline
        results = execute_pipeline(num_users, days, contamination, random_state)

        # Store results in session for later access
        session['pipeline_results'] = results

        return jsonify({
            'success': True,
            'results': results
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        })


@app.route('/api/user_details/<user_id>')
def get_user_details(user_id):
    """Get detailed analysis for a specific user."""
    try:
        if 'pipeline_results' not in session:
            return jsonify({'error': 'No pipeline results available'})

        results = session['pipeline_results']
        original_data = pd.DataFrame(results['original_data'])

        user_data = original_data[original_data['user_id'] == user_id]
        if user_data.empty:
            return jsonify({'error': 'User not found'})

        # Get user metrics
        user_info = {
            'user_id': user_id,
            'total_activities': len(user_data),
            'department': user_data['department'].iloc[0],
            'role': user_data['role'].iloc[0],
            'failed_logins': int(user_data['failed_logins'].sum()),
            'usb_usage': int(user_data['usb_usage'].sum())
        }

        # Activity timeline data
        if 'timestamp' in user_data.columns:
            timeline_data = []
            for _, row in user_data.iterrows():
                timeline_data.append({
                    'timestamp': row['timestamp'],
                    'file_access': row['file_access_count']
                })
            user_info['timeline'] = timeline_data

        return jsonify(user_info)

    except Exception as e:
        return jsonify({'error': str(e)})


def execute_pipeline(num_users: int, days: int, contamination: float, random_state: int):
    """Execute the complete detection pipeline."""
    # Generate dataset
    dataset, _ = generate_sample_dataset(num_users=num_users, days=days)

    # Preprocess data
    preprocessor = DataPreprocessor()
    processed_data = preprocessor.fit_transform(dataset)

    # Train anomaly detector
    anomaly_detector = AnomalyDetector(contamination=contamination, random_state=random_state)
    anomaly_detector.fit(processed_data)
    anomaly_scores = anomaly_detector.get_anomaly_scores(processed_data)

    # Train intent classifier
    intent_classifier = IntentClassifier(random_state=random_state)
    intent_classifier.fit(processed_data)
    intent_predictions = intent_classifier.predict_intent(processed_data)

    # Calculate risk scores
    risk_engine = RiskScoringEngine()
    risk_df = risk_engine.score_dataframe(processed_data, anomaly_scores, intent_predictions)
    
    # Convert to the expected format
    risk_results = {
        'risk_scores': risk_df.to_dict('records')
    }

    # Generate explanations (simplified for now)
    explanations = {}  # TODO: Implement proper explanations

    # Prepare results for frontend
    results = {
        'summary': {
            'total_users': len(risk_df['user_id'].unique()),
            'high_risk_users': len(risk_df[risk_df['risk_level'].isin(['High', 'Critical'])]),
            'critical_users': len(risk_df[risk_df['risk_level'] == 'Critical']),
            'avg_risk_score': float(risk_df['risk_score'].mean())
        },
        'risk_distribution': {},
        'high_risk_users': [],
        'original_data': dataset.to_dict('records')
    }

    # Risk distribution
    for level in risk_df['risk_level'].unique():
        results['risk_distribution'][level] = int((risk_df['risk_level'] == level).sum())

    # High risk users
    high_risk_df = risk_df[risk_df['risk_level'].isin(['High', 'Critical'])].copy()
    high_risk_df = high_risk_df.sort_values('risk_score', ascending=False)
    
    for _, row in high_risk_df.iterrows():
        results['high_risk_users'].append({
            'user_id': row['user_id'],
            'risk_score': float(row['risk_score']),
            'risk_level': row['risk_level'],
            'intent': row.get('intent_label', 'Unknown')
        })

    return results


@app.route('/api/risk_chart')
def get_risk_chart():
    """Get risk distribution chart data."""
    if 'pipeline_results' not in session:
        return jsonify({'error': 'No pipeline results available. Please run the pipeline first.'})

    results = session['pipeline_results']
    
    # Create sample chart data if no real data
    risk_counts = results.get('risk_distribution', {'Low': 10, 'Medium': 20, 'High': 5, 'Critical': 2})
    
    # Create plotly chart
    fig = px.bar(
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

    return jsonify(plotly.utils.plotly_to_json(fig))


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)