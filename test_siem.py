import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_forward_to_siem_requires_authentication():
    r = requests.post(f"{API}/siem/forward", json={"event": "test_siem", "severity": "info"})
    assert r.status_code == 401
