"""Setup Kibana dashboards and visualizations for SIEM."""
import requests
import json
from typing import Dict, Any

KIBANA_URL = "http://localhost:5601"
KIBANA_API = f"{KIBANA_URL}/api"


def create_index_pattern(name: str, title: str, time_field: str = "timestamp") -> Dict[str, Any]:
    """Create Kibana index pattern."""
    url = f"{KIBANA_API}/saved_objects/index-pattern/{name}"
    
    data = {
        "attributes": {
            "title": title,
            "timeFieldName": time_field,
        }
    }
    
    headers = {
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }
    
    response = requests.post(url, json=data, headers=headers)
    print(f"Created index pattern: {name} - Status: {response.status_code}")
    return response.json() if response.status_code in [200, 201] else {}


def create_visualization(viz_id: str, viz_config: Dict[str, Any]) -> Dict[str, Any]:
    """Create Kibana visualization."""
    url = f"{KIBANA_API}/saved_objects/visualization/{viz_id}"
    
    headers = {
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }
    
    response = requests.post(url, json=viz_config, headers=headers)
    print(f"Created visualization: {viz_id} - Status: {response.status_code}")
    return response.json() if response.status_code in [200, 201] else {}


def create_dashboard(dashboard_id: str, dashboard_config: Dict[str, Any]) -> Dict[str, Any]:
    """Create Kibana dashboard."""
    url = f"{KIBANA_API}/saved_objects/dashboard/{dashboard_id}"
    
    headers = {
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }
    
    response = requests.post(url, json=dashboard_config, headers=headers)
    print(f"Created dashboard: {dashboard_id} - Status: {response.status_code}")
    return response.json() if response.status_code in [200, 201] else {}


def setup_siem_dashboards():
    """Setup complete SIEM dashboard suite."""
    
    print("Setting up Kibana dashboards for SIEM...")
    print("=" * 60)
    
    # 1. Create Index Patterns
    print("\n1. Creating Index Patterns...")
    create_index_pattern("siem-logs", "siem-logs-*", "timestamp")
    create_index_pattern("siem-alerts", "siem-alerts-*", "timestamp")
    
    # 2. Create Visualizations
    print("\n2. Creating Visualizations...")
    
    # Alerts by Severity (Pie Chart)
    alerts_by_severity = {
        "attributes": {
            "title": "Alerts by Severity",
            "visState": json.dumps({
                "type": "pie",
                "params": {
                    "type": "pie",
                    "addTooltip": True,
                    "addLegend": True,
                    "legendPosition": "right",
                    "isDonut": True,
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric"},
                    {
                        "id": "2",
                        "enabled": True,
                        "type": "terms",
                        "schema": "segment",
                        "params": {"field": "severity.keyword", "size": 5, "order": "desc"},
                    },
                ],
            }),
            "uiStateJSON": "{}",
            "description": "Distribution of alerts by severity level",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "siem-alerts",
                    "query": {"query": "", "language": "kuery"},
                })
            },
        }
    }
    create_visualization("alerts-by-severity", alerts_by_severity)
    
    # Alerts Over Time (Line Chart)
    alerts_over_time = {
        "attributes": {
            "title": "Alerts Over Time",
            "visState": json.dumps({
                "type": "line",
                "params": {
                    "type": "line",
                    "grid": {"categoryLines": False},
                    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom"}],
                    "valueAxes": [{"id": "ValueAxis-1", "type": "value", "position": "left"}],
                    "seriesParams": [{"data": {"id": "1"}, "type": "line", "mode": "normal"}],
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric"},
                    {
                        "id": "2",
                        "enabled": True,
                        "type": "date_histogram",
                        "schema": "segment",
                        "params": {"field": "timestamp", "interval": "auto"},
                    },
                ],
            }),
            "uiStateJSON": "{}",
            "description": "Alert trends over time",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "siem-alerts",
                    "query": {"query": "", "language": "kuery"},
                })
            },
        }
    }
    create_visualization("alerts-over-time", alerts_over_time)
    
    # Top Source IPs (Bar Chart)
    top_source_ips = {
        "attributes": {
            "title": "Top Source IPs",
            "visState": json.dumps({
                "type": "histogram",
                "params": {
                    "type": "histogram",
                    "grid": {"categoryLines": False},
                    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left"}],
                    "valueAxes": [{"id": "ValueAxis-1", "type": "value", "position": "bottom"}],
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric"},
                    {
                        "id": "2",
                        "enabled": True,
                        "type": "terms",
                        "schema": "segment",
                        "params": {"field": "source_ip.keyword", "size": 10, "order": "desc"},
                    },
                ],
            }),
            "uiStateJSON": "{}",
            "description": "Top 10 source IPs in alerts",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "siem-alerts",
                    "query": {"query": "", "language": "kuery"},
                })
            },
        }
    }
    create_visualization("top-source-ips", top_source_ips)
    
    # 3. Create Main Dashboard
    print("\n3. Creating Main SIEM Dashboard...")
    
    main_dashboard = {
        "attributes": {
            "title": "SIEM Security Overview",
            "description": "Main security monitoring dashboard",
            "panelsJSON": json.dumps([
                {
                    "version": "8.0.0",
                    "gridData": {"x": 0, "y": 0, "w": 24, "h": 12, "i": "1"},
                    "panelIndex": "1",
                    "embeddableConfig": {},
                    "panelRefName": "panel_1",
                },
                {
                    "version": "8.0.0",
                    "gridData": {"x": 24, "y": 0, "w": 24, "h": 12, "i": "2"},
                    "panelIndex": "2",
                    "embeddableConfig": {},
                    "panelRefName": "panel_2",
                },
                {
                    "version": "8.0.0",
                    "gridData": {"x": 0, "y": 12, "w": 48, "h": 15, "i": "3"},
                    "panelIndex": "3",
                    "embeddableConfig": {},
                    "panelRefName": "panel_3",
                },
            ]),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"},
                    "filter": [],
                })
            },
        },
        "references": [
            {"name": "panel_1", "type": "visualization", "id": "alerts-by-severity"},
            {"name": "panel_2", "type": "visualization", "id": "alerts-over-time"},
            {"name": "panel_3", "type": "visualization", "id": "top-source-ips"},
        ],
    }
    
    create_dashboard("siem-main-dashboard", main_dashboard)
    
    print("\n" + "=" * 60)
    print("✓ Kibana dashboards setup complete!")
    print(f"\nAccess your dashboards at: {KIBANA_URL}/app/dashboards")
    print("\nDashboards created:")
    print("  - SIEM Security Overview (Main)")
    print("\nVisualizations created:")
    print("  - Alerts by Severity")
    print("  - Alerts Over Time")
    print("  - Top Source IPs")
    print("\nIndex Patterns created:")
    print("  - siem-logs-*")
    print("  - siem-alerts-*")


if __name__ == "__main__":
    try:
        setup_siem_dashboards()
    except requests.exceptions.ConnectionError:
        print("❌ Error: Could not connect to Kibana")
        print("Make sure Kibana is running on http://localhost:5601")
    except Exception as e:
        print(f"❌ Error setting up dashboards: {e}")
