#!/usr/bin/env python
"""
InSight - Explainable Insider Threat Detection System

Main entry point for running the InSight system.

Usage:
    python run.py --mode api          # Start API server (default)
    python run.py --mode pipeline     # Run full pipeline with real data
"""

import argparse
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run_pipeline(args):
    """Run the full detection pipeline with real data."""
    from insight.batch_pipeline import InsightPipeline, PipelineConfig
    
    print("\nStarting InSight Pipeline...")
    print(f"Input: {args.input}")
    
    config = PipelineConfig(output_dir=args.output)
    pipeline = InsightPipeline(config)
    
    # Load real data
    pipeline.load_data(args.input)
    
    # Run pipeline steps
    pipeline.preprocess()
    pipeline.engineer_features()
    pipeline.detect_anomalies()
    pipeline.classify_intent()
    pipeline.compute_risk_scores()
    
    # Save results
    pipeline.save_results()
    
    # Generate dashboard
    if args.dashboard:
        pipeline.generate_dashboard()
    
    # Save models
    if args.save_models:
        pipeline.save_models()
    
    result = pipeline.get_result()
    
    print("\nPipeline completed successfully!")
    print(f"\nSummary:")
    print(f"  Total Records: {result.total_records}")
    print(f"  High Risk Users: {result.high_risk_count}")
    print(f"  Critical Users: {result.critical_count}")
    print(f"  Execution Time: {result.execution_time:.2f}s")


def run_api(args):
    """Start the FastAPI server."""
    from insight.api.main import run_server
    
    print(f"\nStarting InSight API Server on {args.host}:{args.port}")
    print("API documentation available at: http://{0}:{1}/docs".format(args.host, args.port))
    
    run_server(host=args.host, port=args.port)



def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="InSight - Explainable Insider Threat Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py --mode api              Start API server (default)
  python run.py --mode pipeline         Run full pipeline with real data
        """
    )
    
    parser.add_argument(
        '--mode',
        choices=['pipeline', 'api'],
        default='api',
        help='Operation mode (default: api)'
    )
    
    # Pipeline arguments
    parser.add_argument(
        '--input',
        type=str,
        default=None,
        help='Input data file (CSV or Parquet) for pipeline'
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
    
    args = parser.parse_args()
    
    if args.mode == 'pipeline':
        if args.input is None:
            print("Error: --input is required for pipeline mode")
            print("Usage: python run.py --mode pipeline --input <data_file>")
            sys.exit(1)
        run_pipeline(args)
    elif args.mode == 'api':
        run_api(args)


if __name__ == "__main__":
    main()
