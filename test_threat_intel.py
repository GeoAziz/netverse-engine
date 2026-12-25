import os
import requests

API = f"{os.getenv('API_URL', 'http://localhost:18000').rstrip('/')}/api/v1"

def test_get_threat_feeds_requires_authentication():
    r = requests.get(f"{API}/threat-feeds/list")
    assert r.status_code == 401

def test_upload_threat_feed_requires_authentication():
    files = {'file': ('test-feed.txt', b'1.2.3.4\n5.6.7.8', 'text/plain')}
    r = requests.post(f"{API}/threat-feeds/upload", files=files)
    assert r.status_code == 401
