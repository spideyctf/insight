"""
SOC Dashboard for InSight

Provides a web-based dashboard for Security Operations Center analysts
to monitor and investigate insider threats.
"""

import plotly.graph_objects as go
import plotly.express as px
from typing import Dict, List, Optional, Any
import pandas as pd
import json


class DashboardCharts:
    """
    Chart generators for the SOC dashboard.
    
    Creates interactive Plotly visualizations for insider threat monitoring.
    """
    
    # Color scheme for risk levels
    RISK_COLORS = {
        'Low': '#2ECC71',
        'Medium': '#F1C40F',
        'High': '#E67E22',
        'Critical': '#E74C3C'
    }
    
    # Color scheme for intents
    INTENT_COLORS = {
        'Normal': '#2ECC71',
        'Careless': '#3498DB',
        'Suspicious': '#E67E22',
        'Malicious': '#E74C3C'
    }
    
    @staticmethod
    def create_live_alert_feed(high_risk_users: List[Dict], max_items: int = 10) -> go.Figure:
        """
        Create a real-time alert feed visualization.
        
        Args:
            high_risk_users: List of high-risk users
            max_items: Maximum items to show
            
        Returns:
            Plotly figure
        """
        users = high_risk_users[:max_items]
        
        if not users:
            fig = go.Figure()
            fig.add_annotation(
                text="No alerts at this time",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        user_ids = [u['user_id'] for u in users]
        risk_scores = [u['risk_score'] for u in users]
        risk_levels = [u.get('risk_level', 'Unknown') for u in users]
        
        colors = [DashboardCharts.RISK_COLORS.get(l, '#95A5A6') for l in risk_levels]
        
        fig = go.Figure(data=[go.Bar(
            y=user_ids,
            x=risk_scores,
            orientation='h',
            marker_color=colors,
            text=[f'{score:.1f}' for score in risk_scores],
            textposition='auto',
            hovertemplate='<b>%{y}</b><br>Risk Score: %{x:.2f}<extra></extra>'
        )])
        
        fig.update_layout(
            title='🚨 Live Alert Feed',
            xaxis_title='Risk Score',
            yaxis_title='User ID',
            xaxis=dict(range=[0, 100]),
            height=400,
            margin=dict(l=100, r=20, t=50, b=40),
            showlegend=False
        )
        
        return fig
    
    @staticmethod
    def create_risk_gauge(risk_score: float, user_id: str) -> go.Figure:
        """
        Create a risk score gauge chart.
        
        Args:
            risk_score: Risk score (0-100)
            user_id: User identifier
            
        Returns:
            Plotly figure
        """
        # Determine color based on score
        if risk_score < 25:
            color = DashboardCharts.RISK_COLORS['Low']
        elif risk_score < 50:
            color = DashboardCharts.RISK_COLORS['Medium']
        elif risk_score < 75:
            color = DashboardCharts.RISK_COLORS['High']
        else:
            color = DashboardCharts.RISK_COLORS['Critical']
        
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=risk_score,
            domain={'x': [0, 1], 'y': [0, 1]},
            title={'text': f"Risk Score: {user_id}", 'font': {'size': 16}},
            gauge={
                'axis': {'range': [0, 100], 'tickwidth': 1},
                'bar': {'color': color},
                'bgcolor': 'white',
                'borderwidth': 2,
                'bordercolor': 'gray',
                'steps': [
                    {'range': [0, 25], 'color': '#E8F8F5'},
                    {'range': [25, 50], 'color': '#FCF3CF'},
                    {'range': [50, 75], 'color': '#FDEBD0'},
                    {'range': [75, 100], 'color': '#FDEDEC'}
                ],
                'threshold': {
                    'line': {'color': 'red', 'width': 4},
                    'thickness': 0.75,
                    'value': 75
                }
            }
        ))
        
        fig.update_layout(
            paper_bgcolor='white',
            height=300,
            margin=dict(l=20, r=20, t=50, b=20)
        )
        
        return fig
    
    @staticmethod
    def create_risk_distribution_pie(distribution: Dict[str, int]) -> go.Figure:
        """
        Create a pie chart of risk level distribution.
        
        Args:
            distribution: Dict of risk_level -> count
            
        Returns:
            Plotly figure
        """
        labels = list(distribution.keys())
        values = list(distribution.values())
        colors = [DashboardCharts.RISK_COLORS.get(l, '#95A5A6') for l in labels]
        
        fig = go.Figure(data=[go.Pie(
            labels=labels,
            values=values,
            hole=0.4,
            marker=dict(colors=colors),
            textinfo='label+percent',
            textposition='outside'
        )])
        
        fig.update_layout(
            title='Risk Level Distribution',
            showlegend=True,
            height=400,
            margin=dict(l=20, r=20, t=50, b=20)
        )
        
        return fig
    
    @staticmethod
    def create_intent_distribution_bar(distribution: Dict[str, int]) -> go.Figure:
        """
        Create a bar chart of intent classification distribution.
        
        Args:
            distribution: Dict of intent -> count
            
        Returns:
            Plotly figure
        """
        labels = list(distribution.keys())
        values = list(distribution.values())
        colors = [DashboardCharts.INTENT_COLORS.get(l, '#95A5A6') for l in labels]
        
        fig = go.Figure(data=[go.Bar(
            x=labels,
            y=values,
            marker_color=colors,
            text=values,
            textposition='auto'
        )])
        
        fig.update_layout(
            title='Intent Classification Distribution',
            xaxis_title='Intent',
            yaxis_title='Count',
            height=400,
            margin=dict(l=40, r=20, t=50, b=40)
        )
        
        return fig
    
    @staticmethod
    def create_feature_importance_chart(
        features: Dict[str, float],
        top_n: int = 10
    ) -> go.Figure:
        """
        Create a horizontal bar chart of feature importance.
        
        Args:
            features: Dict of feature_name -> importance
            top_n: Number of top features to show
            
        Returns:
            Plotly figure
        """
        # Sort and get top N
        sorted_features = sorted(features.items(), key=lambda x: x[1], reverse=True)[:top_n]
        
        names = [f[0] for f in sorted_features][::-1]
        values = [f[1] for f in sorted_features][::-1]
        
        fig = go.Figure(data=[go.Bar(
            x=values,
            y=names,
            orientation='h',
            marker_color='#3498DB',
            text=[f'{v:.3f}' for v in values],
            textposition='auto'
        )])
        
        fig.update_layout(
            title='Feature Importance',
            xaxis_title='Importance Score',
            yaxis_title='Feature',
            height=400,
            margin=dict(l=150, r=20, t=50, b=40)
        )
        
        return fig
    
    @staticmethod
    def create_risk_timeline(
        data: List[Dict],
        time_column: str = 'timestamp',
        risk_column: str = 'risk_score'
    ) -> go.Figure:
        """
        Create a timeline chart of risk scores.
        
        Args:
            data: List of records with timestamp and risk score
            time_column: Name of timestamp column
            risk_column: Name of risk score column
            
        Returns:
            Plotly figure
        """
        df = pd.DataFrame(data)
        
        if len(df) == 0:
            fig = go.Figure()
            fig.add_annotation(
                text="No data available",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatter(
            x=df[time_column],
            y=df[risk_column],
            mode='lines+markers',
            name='Risk Score',
            line=dict(color='#E74C3C', width=2),
            marker=dict(size=8)
        ))
        
        # Add threshold line
        fig.add_hline(
            y=50, line_dash="dash", line_color="orange",
            annotation_text="Alert Threshold"
        )
        fig.add_hline(
            y=75, line_dash="dash", line_color="red",
            annotation_text="Critical Threshold"
        )
        
        fig.update_layout(
            title='Risk Score Timeline',
            xaxis_title='Time',
            yaxis_title='Risk Score',
            yaxis=dict(range=[0, 100]),
            height=400,
            margin=dict(l=40, r=20, t=50, b=40)
        )
        
        return fig
    
    @staticmethod
    def create_explanation_waterfall(
        factors: List[Dict],
        base_value: float = 50
    ) -> go.Figure:
        """
        Create a waterfall chart showing factor contributions.
        
        Args:
            factors: List of factor dicts with 'factor' and 'score' keys
            base_value: Base risk score
            
        Returns:
            Plotly figure
        """
        measure = ['absolute'] + ['relative'] * len(factors) + ['total']
        x = ['Base'] + [f['factor'][:20] for f in factors] + ['Final Score']
        y = [base_value] + [f['score'] for f in factors] + [0]
        
        colors = ['#3498DB']  # Base
        colors.extend(['#E74C3C' if f['score'] > 0 else '#2ECC71' for f in factors])
        colors.append('#9B59B6')  # Final
        
        fig = go.Figure(go.Waterfall(
            name="Risk Factors",
            orientation="v",
            measure=measure,
            x=x,
            y=y,
            connector={"line": {"color": "gray"}},
            decreasing={"marker": {"color": "#2ECC71"}},
            increasing={"marker": {"color": "#E74C3C"}},
            totals={"marker": {"color": "#9B59B6"}}
        ))
        
        fig.update_layout(
            title='Risk Factor Contribution',
            showlegend=False,
            height=400,
            margin=dict(l=40, r=20, t=50, b=100),
            xaxis_tickangle=-45
        )
        
        return fig
    
    @staticmethod
    def create_high_risk_users_table(
        users: List[Dict]
    ) -> go.Figure:
        """
        Create a table of high-risk users.
        
        Args:
            users: List of user risk data
            
        Returns:
            Plotly figure
        """
        if not users:
            fig = go.Figure()
            fig.add_annotation(
                text="No high-risk users detected",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        # Prepare data
        user_ids = [u['user_id'] for u in users]
        risk_scores = [u['risk_score'] for u in users]
        risk_levels = [u['risk_level'] for u in users]
        intents = [u['intent'] for u in users]
        
        # Color-code risk levels
        level_colors = [DashboardCharts.RISK_COLORS.get(l, '#95A5A6') for l in risk_levels]
        
        fig = go.Figure(data=[go.Table(
            header=dict(
                values=['User ID', 'Risk Score', 'Risk Level', 'Intent'],
                fill_color='#2C3E50',
                font=dict(color='white', size=12),
                align='left',
                height=35
            ),
            cells=dict(
                values=[user_ids, risk_scores, risk_levels, intents],
                fill_color=[['white'] * len(users), ['white'] * len(users),
                           level_colors, ['white'] * len(users)],
                align='left',
                height=30
            )
        )])
        
        fig.update_layout(
            title='High Risk Users',
            height=400,
            margin=dict(l=20, r=20, t=50, b=20)
        )
        
        return fig

    @staticmethod
    def create_queue_status_chart(queue_data: Dict[str, Any]) -> go.Figure:
        """
        Create a chart showing log queue status per device.
        
        Args:
            queue_data: Queue status response from API
            
        Returns:
            Plotly figure
        """
        if queue_data['total_devices'] == 0:
            fig = go.Figure()
            fig.add_annotation(
                text="No devices with pending logs",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        devices = queue_data['devices']
        device_names = list(devices.keys())
        queue_sizes = [devices[d]['logs_in_queue'] for d in device_names]
        flush_times = [devices[d]['will_flush_at_seconds'] for d in device_names]
        
        # Color code based on queue size
        colors = []
        for size in queue_sizes:
            if size == 0:
                colors.append('#2ECC71')  # Green
            elif size < 50:
                colors.append('#F1C40F')  # Yellow
            else:
                colors.append('#E74C3C')  # Red
        
        fig = go.Figure(data=[go.Bar(
            x=device_names,
            y=queue_sizes,
            marker_color=colors,
            text=[f'{s} logs' for s in queue_sizes],
            textposition='auto',
            hovertemplate='<b>%{x}</b><br>Queued: %{y} logs<extra></extra>'
        )])
        
        fig.update_layout(
            title='📤 Write Queue Status',
            xaxis_title='Device',
            yaxis_title='Logs Pending',
            height=300,
            margin=dict(l=40, r=20, t=50, b=60),
            xaxis_tickangle=-45
        )
        
        return fig
    
    @staticmethod
    def create_file_freshness_chart(file_data: Dict[str, Any]) -> go.Figure:
        """
        Create a chart showing log file freshness.
        
        Args:
            file_data: File info response from API
            
        Returns:
            Plotly figure
        """
        if file_data['total_devices'] == 0:
            fig = go.Figure()
            fig.add_annotation(
                text="No log files yet",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        devices = file_data['devices']
        device_names = []
        file_ages = []
        file_sizes = []
        colors = []
        
        for device_id, info in devices.items():
            if info['file_exists']:
                device_names.append(device_id)
                age = info['last_modified_age_seconds']
                file_ages.append(age if age is not None else 0)
                file_sizes.append(info['file_size_kb'])
                
                # Color code freshness
                if age < 5:
                    colors.append('#2ECC71')  # Green - Fresh
                elif age < 15:
                    colors.append('#3498DB')  # Blue - Recent
                elif age < 30:
                    colors.append('#F1C40F')  # Yellow - Aging
                else:
                    colors.append('#E74C3C')  # Red - Stale
        
        if not device_names:
            fig = go.Figure()
            fig.add_annotation(
                text="No active log files",
                xref="paper", yref="paper",
                x=0.5, y=0.5, showarrow=False
            )
            return fig
        
        fig = go.Figure(data=[go.Bar(
            x=device_names,
            y=file_ages,
            marker_color=colors,
            text=[f'{int(a)}s' for a in file_ages],
            textposition='auto',
            hovertemplate='<b>%{x}</b><br>Age: %{y:.1f}s<extra></extra>'
        )])
        
        fig.update_layout(
            title='📝 Log File Freshness (seconds since update)',
            xaxis_title='Device',
            yaxis_title='Age (seconds)',
            height=300,
            margin=dict(l=40, r=20, t=50, b=60),
            xaxis_tickangle=-45
        )
        
        return fig


class DashboardGenerator:
    """
    Generates complete HTML dashboard pages.
    """
    @staticmethod
    def generate_dashboard_html(
        risk_distribution: Dict[str, int],
        intent_distribution: Dict[str, int],
        high_risk_users: List[Dict],
        feature_importance: Dict[str, float],
        queue_data: Optional[Dict[str, Any]] = None,
        file_data: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Generate a complete dashboard HTML page.
        
        Args:
            risk_distribution: Risk level distribution
            intent_distribution: Intent distribution
            high_risk_users: List of high-risk users
            feature_importance: Feature importance scores
            queue_data: Write queue status (optional)
            file_data: Log file info (optional)
            
        Returns:
            HTML string
        """
        charts = DashboardCharts()
        
        # Generate charts
        risk_pie = charts.create_risk_distribution_pie(risk_distribution)
        intent_bar = charts.create_intent_distribution_bar(intent_distribution)
        feature_chart = charts.create_feature_importance_chart(feature_importance)
        users_table = charts.create_high_risk_users_table(high_risk_users)
        
        # Generate optional monitoring charts
        queue_chart_html = ""
        file_chart_html = ""
        
        if queue_data:
            queue_chart = charts.create_queue_status_chart(queue_data)
            queue_chart_html = f'<div class="card">{queue_chart.to_html(full_html=False, include_plotlyjs=False)}</div>'
        
        if file_data:
            file_chart = charts.create_file_freshness_chart(file_data)
            file_chart_html = f'<div class="card">{file_chart.to_html(full_html=False, include_plotlyjs=False)}</div>'
        
        # Convert to HTML
        risk_pie_html = risk_pie.to_html(full_html=False, include_plotlyjs=False)
        intent_bar_html = intent_bar.to_html(full_html=False, include_plotlyjs=False)
        feature_chart_html = feature_chart.to_html(full_html=False, include_plotlyjs=False)
        users_table_html = users_table.to_html(full_html=False, include_plotlyjs=False)
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>InSight - SOC Dashboard</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #ECF0F1;
            color: #2C3E50;
        }}
        .header {{
            background: linear-gradient(135deg, #2C3E50 0%, #34495E 100%);
            color: white;
            padding: 20px;
            text-align: center;
        }}
        .header h1 {{
            font-size: 28px;
            margin-bottom: 5px;
        }}
        .header p {{
            font-size: 14px;
            opacity: 0.8;
        }}
        .dashboard {{
            padding: 20px;
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 20px;
            max-width: 1600px;
            margin: 0 auto;
        }}
        .card {{
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            padding: 20px;
        }}
        .card-full {{
            grid-column: span 2;
        }}
        .stats-row {{
            display: flex;
            gap: 20px;
            margin-bottom: 20px;
            padding: 0 20px;
        }}
        .stat-card {{
            flex: 1;
            background: white;
            border-radius: 8px;
            padding: 20px;
            text-align: center;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        .stat-card h3 {{
            font-size: 32px;
            color: #3498DB;
        }}
        .stat-card p {{
            color: #7F8C8D;
            margin-top: 5px;
        }}
        .stat-card.critical h3 {{
            color: #E74C3C;
        }}
        .stat-card.high h3 {{
            color: #E67E22;
        }}
        .stat-card.medium h3 {{
            color: #F1C40F;
        }}
        .stat-card.low h3 {{
            color: #2ECC71;
        }}
        @media (max-width: 1200px) {{
            .dashboard {{
                grid-template-columns: 1fr;
            }}
            .card-full {{
                grid-column: span 1;
            }}
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ InSight - SOC Dashboard</h1>
        <p>Explainable Insider Threat Detection System</p>
    </div>
    
    <div class="stats-row">
        <div class="stat-card">
            <h3>{sum(risk_distribution.values())}</h3>
            <p>Total Users Analyzed</p>
        </div>
        <div class="stat-card critical">
            <h3>{risk_distribution.get('Critical', 0)}</h3>
            <p>Critical Risk</p>
        </div>
        <div class="stat-card high">
            <h3>{risk_distribution.get('High', 0)}</h3>
            <p>High Risk</p>
        </div>
        <div class="stat-card medium">
            <h3>{risk_distribution.get('Medium', 0)}</h3>
            <p>Medium Risk</p>
        </div>
        <div class="stat-card low">
            <h3>{risk_distribution.get('Low', 0)}</h3>
            <p>Low Risk</p>
        </div>
    </div>
    
    <div class="dashboard">
        <div class="card">
            {risk_pie_html}
        </div>
        <div class="card">
            {intent_bar_html}
        </div>
        <div class="card">
            {feature_chart_html}
        </div>
        <div class="card">
            {users_table_html}
        </div>
        {queue_chart_html}
        {file_chart_html}
    </div>
    
    <script>
        // Auto-refresh every 30 seconds
        setTimeout(function() {{
            location.reload();
        }}, 30000);
    </script>
</body>
</html>
"""
        return html
    
    @staticmethod
    def generate_user_detail_html(
        user_id: str,
        risk_score: float,
        risk_level: str,
        intent: str,
        confidence: float,
        explanation: List[Dict],
        factors: List[Dict]
    ) -> str:
        """
        Generate a detailed user analysis HTML page.
        
        Args:
            user_id: User identifier
            risk_score: Risk score
            risk_level: Risk level
            intent: Intent classification
            confidence: Classification confidence
            explanation: SHAP explanation
            factors: Risk contributing factors
            
        Returns:
            HTML string
        """
        charts = DashboardCharts()
        
        # Generate gauge and waterfall
        gauge = charts.create_risk_gauge(risk_score, user_id)
        waterfall = charts.create_explanation_waterfall(factors)
        
        gauge_html = gauge.to_html(full_html=False, include_plotlyjs=False)
        waterfall_html = waterfall.to_html(full_html=False, include_plotlyjs=False)
        
        # Generate explanation list
        explanation_items = '\n'.join([
            f'<li class="{"risk" if e.get("impact") == "increases_risk" else "safe"}">'
            f'{e["factor"]}</li>'
            for e in explanation
        ])
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>InSight - User Analysis: {user_id}</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #ECF0F1;
            color: #2C3E50;
        }}
        .header {{
            background: linear-gradient(135deg, #2C3E50 0%, #34495E 100%);
            color: white;
            padding: 20px;
        }}
        .header h1 {{ font-size: 24px; }}
        .header .back {{ color: #3498DB; text-decoration: none; }}
        .content {{
            padding: 20px;
            max-width: 1200px;
            margin: 0 auto;
        }}
        .user-info {{
            background: white;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .user-info h2 {{ font-size: 28px; }}
        .badge {{
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: bold;
            color: white;
        }}
        .badge.critical {{ background: #E74C3C; }}
        .badge.high {{ background: #E67E22; }}
        .badge.medium {{ background: #F1C40F; color: #2C3E50; }}
        .badge.low {{ background: #2ECC71; }}
        .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
        .card {{
            background: white;
            border-radius: 8px;
            padding: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        .card h3 {{ margin-bottom: 15px; color: #2C3E50; }}
        .explanation-list {{ list-style: none; }}
        .explanation-list li {{
            padding: 10px;
            margin: 5px 0;
            border-radius: 4px;
        }}
        .explanation-list li.risk {{
            background: #FDEDEC;
            border-left: 4px solid #E74C3C;
        }}
        .explanation-list li.safe {{
            background: #E8F8F5;
            border-left: 4px solid #2ECC71;
        }}
        .meta {{ color: #7F8C8D; margin-top: 10px; }}
    </style>
</head>
<body>
    <div class="header">
        <a href="/" class="back">← Back to Dashboard</a>
        <h1>User Analysis: {user_id}</h1>
    </div>
    
    <div class="content">
        <div class="user-info">
            <div>
                <h2>{user_id}</h2>
                <p class="meta">Intent: {intent} (Confidence: {confidence:.0%})</p>
            </div>
            <span class="badge {risk_level.lower()}">{risk_level} Risk: {risk_score:.0f}</span>
        </div>
        
        <div class="grid">
            <div class="card">
                {gauge_html}
            </div>
            <div class="card">
                <h3>Key Risk Indicators</h3>
                <ul class="explanation-list">
                    {explanation_items}
                </ul>
            </div>
            <div class="card" style="grid-column: span 2;">
                {waterfall_html}
            </div>
        </div>
    </div>
</body>
</html>
"""
        return html


def save_dashboard(
    output_path: str,
    risk_distribution: Dict[str, int],
    intent_distribution: Dict[str, int],
    high_risk_users: List[Dict],
    feature_importance: Dict[str, float]
) -> str:
    """
    Save a dashboard HTML file.
    
    Args:
        output_path: Path to save the HTML file
        risk_distribution: Risk level distribution
        intent_distribution: Intent distribution
        high_risk_users: List of high-risk users
        feature_importance: Feature importance scores
        
    Returns:
        Path to saved file
    """
    html = DashboardGenerator.generate_dashboard_html(
        risk_distribution,
        intent_distribution,
        high_risk_users,
        feature_importance
    )
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    
    return output_path


def generate_realtime_dashboard_html(
    api_url: str = "http://localhost:8000",
    poll_interval_ms: int = 2000
) -> str:
    """
    Generate a real-time dashboard HTML with live polling.
    
    Args:
        api_url: Base URL of the API
        poll_interval_ms: Polling interval in milliseconds
        
    Returns:
        HTML string with live polling
    """
    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>InSight - Live Monitor</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #0F1419;
            color: #ECF0F1;
        }}
        .header {{
            background: linear-gradient(135deg, #2C3E50 0%, #34495E 100%);
            color: white;
            padding: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .header h1 {{
            font-size: 28px;
        }}
        .status-badge {{
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            background: #27AE60;
            color: white;
            font-size: 12px;
            font-weight: bold;
        }}
        .status-badge.updating {{
            animation: pulse 1s infinite;
        }}
        @keyframes pulse {{
            0%, 100% {{ opacity: 1; }}
            50% {{ opacity: 0.7; }}
        }}
        .dashboard {{
            padding: 20px;
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 20px;
            max-width: 1600px;
            margin: 0 auto;
        }}
        .card {{
            background: #1E2630;
            border-radius: 8px;
            border: 1px solid #2C3E50;
            padding: 20px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.3);
        }}
        .card-full {{
            grid-column: span 2;
        }}
        .card h2 {{
            font-size: 16px;
            margin-bottom: 15px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #3498DB;
        }}
        .alert-feed {{
            max-height: 400px;
            overflow-y: auto;
        }}
        .alert-item {{
            background: #0F1419;
            border-left: 4px solid;
            padding: 12px;
            margin-bottom: 10px;
            border-radius: 4px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .alert-item.critical {{
            border-color: #E74C3C;
            background: rgba(231, 76, 60, 0.1);
        }}
        .alert-item.high {{
            border-color: #E67E22;
            background: rgba(230, 126, 34, 0.1);
        }}
        .alert-item.medium {{
            border-color: #F1C40F;
            background: rgba(241, 196, 15, 0.1);
        }}
        .alert-user {{
            font-weight: bold;
            font-size: 14px;
        }}
        .alert-score {{
            background: #2C3E50;
            padding: 6px 12px;
            border-radius: 4px;
            font-size: 12px;
            font-family: monospace;
        }}
        .stats-row {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin-bottom: 20px;
            padding: 0 20px;
        }}
        .stat-card {{
            background: #1E2630;
            border-radius: 8px;
            border: 1px solid #2C3E50;
            padding: 20px;
            text-align: center;
        }}
        .stat-card h3 {{
            font-size: 32px;
            margin-bottom: 5px;
        }}
        .stat-card p {{
            color: #95A5A6;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .stat-card.critical h3 {{ color: #E74C3C; }}
        .stat-card.high h3 {{ color: #E67E22; }}
        .stat-card.medium h3 {{ color: #F1C40F; }}
        .stat-card.low h3 {{ color: #2ECC71; }}
        .error {{
            background: #5D4037;
            border: 1px solid #C62828;
            color: #FFCDD2;
            padding: 12px;
            border-radius: 4px;
            margin: 20px;
        }}
        #feed-container, #statsContainer {{
            min-height: 200px;
        }}
        @media (max-width: 1200px) {{
            .dashboard {{
                grid-template-columns: 1fr;
            }}
            .card-full {{
                grid-column: span 1;
            }}
            .stats-row {{
                grid-template-columns: repeat(2, 1fr);
            }}
        }}
    </style>
</head>
<body>
    <div class="header">
        <div>
            <h1>🛡️ InSight - Live Monitor</h1>
            <p style="font-size: 12px; margin-top: 5px; opacity: 0.8;">Real-Time Insider Threat Detection</p>
        </div>
        <div class="status-badge updating">🔄 LIVE</div>
    </div>
    
    <div class="stats-row" id="statsContainer">
        <div class="stat-card">
            <h3 id="statTotal">0</h3>
            <p>Events Analyzed</p>
        </div>
        <div class="stat-card critical">
            <h3 id="statCritical">0</h3>
            <p>Critical Alerts</p>
        </div>
        <div class="stat-card high">
            <h3 id="statHigh">0</h3>
            <p>High Risk</p>
        </div>
        <div class="stat-card medium">
            <h3 id="statMedium">0</h3>
            <p>Medium Risk</p>
        </div>
    </div>
    
    <div class="dashboard">
        <div class="card card-full">
            <h2>📊 Real-Time Alert Feed</h2>
            <div class="alert-feed" id="feed-container">
                <p style="color: #95A5A6; text-align: center; padding: 20px;">Loading alerts...</p>
            </div>
        </div>
    </div>
    
    <script>
        const API_URL = "{api_url}";
        const POLL_INTERVAL = {poll_interval_ms};
        let lastUpdate = Date.now();
        
        async function fetchHighRiskUsers() {{
            try {{
                const response = await fetch(`${{API_URL}}/users/high-risk?threshold=50&limit=20`);
                if (!response.ok) {{
                    throw new Error(`HTTP ${{response.status}}`);
                }}
                return await response.json();
            }} catch (error) {{
                console.error('Error fetching high-risk users:', error);
                return null;
            }}
        }}
        
        async function fetchRiskDistribution() {{
            try {{
                const response = await fetch(`${{API_URL}}/stats/risk-distribution`);
                if (!response.ok) {{
                    throw new Error(`HTTP ${{response.status}}`);
                }}
                return await response.json();
            }} catch (error) {{
                console.error('Error fetching risk distribution:', error);
                return null;
            }}
        }}
        
        async function updateDashboard() {{
            const riskData = await fetchRiskDistribution();
            const usersData = await fetchHighRiskUsers();
            
            if (!riskData || !usersData) {{
                document.getElementById('feed-container').innerHTML = 
                    '<div class="error">⚠️ Cannot connect to API. Is it running on {api_url}?</div>';
                return;
            }}
            
            // Update stats
            const dist = riskData.distribution || {{}};
            const total = riskData.total_analyzed || 0;
            
            document.getElementById('statTotal').textContent = total;
            document.getElementById('statCritical').textContent = dist['Critical'] || 0;
            document.getElementById('statHigh').textContent = dist['High'] || 0;
            document.getElementById('statMedium').textContent = dist['Medium'] || 0;
            
            // Update alert feed
            const users = usersData.users || [];
            if (users.length === 0) {{
                document.getElementById('feed-container').innerHTML = 
                    '<p style="color: #95A5A6; text-align: center; padding: 20px;">No alerts at this time</p>';
                return;
            }}
            
            let html = '';
            for (const user of users) {{
                const severity = user.risk_score > 85 ? 'critical' : user.risk_score > 75 ? 'high' : 'medium';
                html += `
                    <div class="alert-item ${{severity}}">
                        <div class="alert-user">
                            ${{user.user_id}}<br/>
                            <span style="font-size: 11px; color: #95A5A6;">Intent: ${{user.intent}}</span>
                        </div>
                        <div class="alert-score">${{user.risk_score.toFixed(1)}}</div>
                    </div>
                `;
            }}
            document.getElementById('feed-container').innerHTML = html;
            lastUpdate = Date.now();
        }}
        
        // Initial load
        updateDashboard();
        
        // Poll for updates
        setInterval(updateDashboard, POLL_INTERVAL);
    </script>
</body>
</html>
"""
    return html


def save_realtime_dashboard(
    output_path: str,
    api_url: str = "http://localhost:8000",
    poll_interval_ms: int = 2000
) -> str:
    """
    Save a real-time dashboard HTML file.
    
    Args:
        output_path: Path to save the HTML file
        api_url: Base URL of the API
        poll_interval_ms: Polling interval in milliseconds
        
    Returns:
        Path to saved file
    """
    html = generate_realtime_dashboard_html(api_url, poll_interval_ms)
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    
    return output_path


if __name__ == "__main__":
    # Test dashboard generation
    print("Generating test dashboard...")
    
    # Sample data
    risk_dist = {'Low': 350, 'Medium': 100, 'High': 40, 'Critical': 10}
    intent_dist = {'Normal': 350, 'Careless': 75, 'Suspicious': 50, 'Malicious': 25}
    
    high_risk = [
        {'user_id': 'emp_0102', 'risk_score': 85, 'risk_level': 'Critical', 'intent': 'Malicious'},
        {'user_id': 'emp_0234', 'risk_score': 78, 'risk_level': 'High', 'intent': 'Suspicious'},
        {'user_id': 'emp_0156', 'risk_score': 72, 'risk_level': 'High', 'intent': 'Suspicious'},
    ]
    
    features = {
        'download_volume_mb_scaled': 0.18,
        'file_access_count_scaled': 0.15,
        'resignation_flag': 0.12,
        'usb_usage': 0.10,
        'after_hours_activity': 0.09,
        'department_access_count_scaled': 0.08,
        'vpn_unusual_location': 0.07,
        'failed_logins_scaled': 0.06,
        'login_hour_scaled': 0.05,
        'recent_role_change': 0.04
    }
    
    output = save_dashboard(
        'insight/dashboard/output/dashboard.html',
        risk_dist,
        intent_dist,
        high_risk,
        features
    )
    
    print(f"Dashboard saved to: {output}")
