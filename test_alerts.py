import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_alert_webhook_requires_authentication():
    r = requests.post(f"{API}/alerts/webhook", json={"event": "test_alert", "severity": "high"})
    assert r.status_code == 401
