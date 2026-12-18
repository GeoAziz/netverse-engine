import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_incident_report_requires_authentication():
    r = requests.post(
        f"{API}/incidents",
        json={"title": "Test incident", "description": "Test"},
    )
    assert r.status_code == 401
