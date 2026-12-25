import os
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
import main


def test_metrics_endpoint_reports_route_template_and_request_duration():
    client = TestClient(main.app)

    assert client.get("/health/live").status_code == 200
    response = client.get("/metrics")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert (
        'netverse_http_requests_total{method="GET",path="/health/live",status="200"}'
        in response.text
    )
    assert (
        'netverse_http_request_duration_seconds_count{method="GET",path="/health/live"}'
        in response.text
    )
