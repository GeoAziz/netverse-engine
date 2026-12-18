import os
import pytest
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

@pytest.mark.skip(reason="AI analysis endpoints are implemented in Next.js/Genkit, not netverse-engine")
def test_analyze_packet():
    r = requests.post(f"{API}/ai/analyze-packet", json={"packet_data": {"source_ip": "8.8.8.8"}})
    assert r.status_code == 200
    assert "analysis" in r.json()

@pytest.mark.skip(reason="AI analysis endpoints are implemented in Next.js/Genkit, not netverse-engine")
def test_analyze_incident():
    r = requests.post(f"{API}/ai/analyze-incident", json={"incident_data": {"incident_id": "test-incident"}})
    assert r.status_code == 200
    assert "analysis" in r.json()
