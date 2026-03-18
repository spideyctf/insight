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
import requests
from flask_cors import CORS

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, project_root)

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes
app.secret_key = 'insight-secret-key-2024'

# FastAPI server configuration
API_BASE_URL = "http://localhost:8000"  # Default FastAPI server URL


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('index.html')


@app.route('/api/run_pipeline', methods=['POST'])
def run_pipeline():
    """API endpoint to run the detection pipeline."""
    try:
        data = request.get_json()

        num_users = int(data.get('num_users', 200))
        days = int(data.get('days', 30))
        contamination = float(data.get('contamination', 0.1))
        random_state = int(data.get('random_state', 42))

        # Call FastAPI pipeline endpoint
        params = {
            'num_users': num_users,
            'days': days,
            'contamination': contamination,
            'random_state': random_state
        }
        
        response = requests.post(f"{API_BASE_URL}/pipeline", params=params)
        
        if response.status_code == 200:
            result = response.json()
            # Store results in session for later access
            session['pipeline_results'] = result['results']
            return jsonify(result)
        else:
            return jsonify({
                'success': False,
                'error': f'API call failed: {response.text}'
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
        # Call FastAPI user details endpoint
        response = requests.get(f"{API_BASE_URL}/user_details/{user_id}")
        
        if response.status_code == 200:
            return jsonify(response.json())
        else:
            return jsonify({'error': f'API call failed: {response.text}'})

    except Exception as e:
        return jsonify({'error': str(e)})


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)