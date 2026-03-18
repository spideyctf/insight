#!/usr/bin/env python
"""
InSight - Explainable Insider Threat Detection System

Main entry point for running the InSight system.

Usage:
    python run.py --mode pipeline     # Run full pipeline
    python run.py --mode api          # Start API server
    python run.py --mode demo         # Run demo with sample data
"""

import argparse
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run_pipeline(args):
    """Run the full detection pipeline."""
    from insight.pipeline import run_insight_pipeline
    
    print("\nStarting InSight Pipeline...")
    print(f"Users: {args.users}, Days: {args.days}")
    
    pipeline, result = run_insight_pipeline(
        num_users=args.users,
        days=args.days,
        output_dir=args.output
    )
    
    # Save results
    pipeline.save_results()
    
    # Generate dashboard
    if args.dashboard:
        pipeline.generate_dashboard()
    
    # Save models
    if args.save_models:
        pipeline.save_models()
    
    print("\nPipeline completed successfully!")
    print(f"\nSummary:")
    print(f"  High Risk Users: {result.high_risk_count}")
    print(f"  Critical Users: {result.critical_count}")
    print(f"  Execution Time: {result.execution_time:.2f}s")


def run_api(args):
    """Start the FastAPI server."""
    from insight.api.main import run_server
    
    print(f"\nStarting InSight API Server on {args.host}:{args.port}")
    print("API documentation available at: http://{0}:{1}/docs".format(args.host, args.port))
    
    run_server(host=args.host, port=args.port)


def run_web(args):
    """Start the web interface."""
    from insight.web.app import app
    
    print(f"\nStarting InSight Web Interface on http://localhost:{args.port}")
    print("Make sure the API server is running on port 8000")
    print("API server can be started with: python run.py --mode api")
    
    app.run(host='0.0.0.0', port=args.port, debug=args.debug)


def run_demo(args):
    """Run a demo of the system."""
    print("\n" + "="*60)
    print("InSight - Explainable Insider Threat Detection Demo")
    print("="*60)
    
    # Generate sample data
    from insight.data.generator import generate_sample_dataset
    
    print("\n1. Generating synthetic enterprise data...")
    df, stats = generate_sample_dataset(num_users=100, days=7)
    print(f"   Generated {stats['total_records']} records for {stats['unique_users']} users")
    
    # Run preprocessing
    from insight.preprocessing.pipeline import DataPreprocessor
    
    print("\n2. Preprocessing data...")
    preprocessor = DataPreprocessor()
    df_processed = preprocessor.fit_transform(df)
    print(f"   Processed shape: {df_processed.shape}")
    
    # Run anomaly detection
    from insight.models.anomaly_detector import AnomalyDetector
    
    print("\n3. Detecting anomalies...")
    detector = AnomalyDetector(contamination=0.1)
    detector.fit(df_processed)
    anomaly_scores = detector.get_anomaly_scores(df_processed)
    anomaly_count = anomaly_scores['is_anomaly'].sum()
    print(f"   Detected {anomaly_count} anomalies")
    
    # Run intent classification
    from insight.models.intent_classifier import IntentClassifier
    
    print("\n4. Classifying user intent...")
    classifier = IntentClassifier()
    classifier.fit(df_processed)
    predictions = classifier.predict_intent(df_processed)
    
    print("   Intent distribution:")
    for intent, count in predictions['intent_label'].value_counts().items():
        print(f"     {intent}: {count}")
    
    # Compute risk scores
    from insight.scoring.risk_engine import RiskScoringEngine
    
    print("\n5. Computing risk scores...")
    risk_engine = RiskScoringEngine()
    risk_scores = risk_engine.score_dataframe(df_processed, anomaly_scores, predictions)
    
    print("   Risk distribution:")
    for level, count in risk_scores['risk_level'].value_counts().items():
        print(f"     {level}: {count}")
    
    # Show top risk users
    print("\n6. Top 5 High-Risk Users:")
    print("-" * 60)
    
    top_users = risk_scores.nlargest(5, 'risk_score')
    for _, user in top_users.iterrows():
        print(f"   {user['user_id']}: Score={user['risk_score']:.1f}, "
              f"Level={user['risk_level']}, Intent={user['intent_label']}")
    
    # Generate explanation for top user
    from insight.explainability.shap_explainer import SHAPExplainer
    
    print("\n7. Generating explanation for top risk user...")
    print("-" * 60)
    
    top_user_id = top_users.iloc[0]['user_id']
    top_user_idx = df_processed[df_processed['user_id'] == top_user_id].index[0]
    
    X, feature_names = preprocessor.get_feature_matrix(df_processed)
    
    explainer = SHAPExplainer(classifier.model, feature_names)
    explainer.initialize(X[:50])
    
    user_data = df_processed.iloc[top_user_idx].to_dict()
    prediction = classifier.model.predict(X[top_user_idx].reshape(1, -1))[0]
    confidence = classifier.model.predict_proba(X[top_user_idx].reshape(1, -1)).max()
    
    explanation = explainer.explain_prediction(
        X[top_user_idx],
        user_data,
        prediction,
        confidence
    )
    
    print(explainer.format_explanation_text(explanation))
    
    print("\n" + "="*60)
    print("Demo completed successfully!")
    print("="*60)
    print("\nNext Steps:")
    print("  1. Run 'python run.py --mode pipeline' for full pipeline")
    print("  2. Run 'python run.py --mode api' to start the API server")
    print("  3. Check insight/output/ for generated reports")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="InSight - Explainable Insider Threat Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py --mode demo                    Run quick demo
  python run.py --mode pipeline --users 500    Run full pipeline
  python run.py --mode api --port 8000         Start API server
        """
    )
    
    parser.add_argument(
        '--mode',
        choices=['pipeline', 'api', 'demo', 'web'],
        default='demo',
        help='Operation mode (default: demo)'
    )
    
    # Pipeline arguments
    parser.add_argument(
        '--users',
        type=int,
        default=500,
        help='Number of users to simulate (default: 500)'
    )
    parser.add_argument(
        '--days',
        type=int,
        default=30,
        help='Number of days to simulate (default: 30)'
    )
    parser.add_argument(
        '--output',
        type=str,
        default='insight/output',
        help='Output directory (default: insight/output)'
    )
    parser.add_argument(
        '--dashboard',
        action='store_true',
        default=True,
        help='Generate dashboard (default: True)'
    )
    parser.add_argument(
        '--save-models',
        action='store_true',
        default=False,
        help='Save trained models (default: False)'
    )
    
    # API arguments
    parser.add_argument(
        '--host',
        type=str,
        default='0.0.0.0',
        help='API host (default: 0.0.0.0)'
    )
    parser.add_argument(
        '--port',
        type=int,
        default=8000,
        help='API port (default: 8000)'
    )
    
    # Web arguments
    parser.add_argument(
        '--web-port',
        type=int,
        default=5000,
        help='Web interface port (default: 5000)'
    )
    parser.add_argument(
        '--debug',
        action='store_true',
        default=False,
        help='Enable debug mode for web interface'
    )
    
    args = parser.parse_args()
    
    if args.mode == 'pipeline':
        run_pipeline(args)
    elif args.mode == 'api':
        run_api(args)
    elif args.mode == 'demo':
        run_demo(args)
    elif args.mode == 'web':
        # Set web port
        args.port = args.web_port
        run_web(args)


if __name__ == "__main__":
    main()
