import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_get_network_logs():
    r = requests.get(f"{API}/logs/network")
    assert r.status_code == 401

def test_get_logs_summary():
    r = requests.get(f"{API}/logs/summary")
    assert r.status_code == 401

def test_capture_status_requires_authentication():
    r = requests.get(f"{API}/capture/status")
    assert r.status_code == 401

def test_capture_start_requires_authentication():
    r = requests.post(f"{API}/capture/start")
    assert r.status_code == 401

def test_capture_stop_requires_authentication():
    r = requests.post(f"{API}/capture/stop")
    assert r.status_code == 401
