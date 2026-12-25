import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_start_proxy():
    r = requests.post(f"{API}/proxy/start")
    assert r.status_code == 401

def test_stop_proxy():
    r = requests.post(f"{API}/proxy/stop")
    assert r.status_code == 401
