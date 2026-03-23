#!/usr/bin/env python
"""
Generate Real-Time Dashboard

Creates an HTML dashboard file for live monitoring of real-time risk scores.

Usage:
    python scripts/generate_dashboard.py
"""

import os
import sys
from insight.dashboard.dashboard import save_realtime_dashboard


def main():
    """Generate the real-time dashboard."""
    output_path = os.path.join("insight", "realtime_dashboard.html")
    
    print("Generating real-time dashboard...")
    print(f"Output: {output_path}\n")
    
    try:
        saved_path = save_realtime_dashboard(
            output_path=output_path,
            api_url="http://localhost:8000",
            poll_interval_ms=2000
        )
        
        print(f"✅ Dashboard generated successfully!")
        print(f"   Open in browser: file://{os.path.abspath(saved_path)}")
        print(f"\n   Make sure the API is running:")
        print(f"   python -m uvicorn insight.api.main:app --reload")
        
    except Exception as e:
        print(f"❌ Error generating dashboard: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
