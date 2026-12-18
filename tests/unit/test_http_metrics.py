import os
import sys
import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

main_path = Path(__file__).resolve().parents[2] / "main.py"
spec = importlib.util.spec_from_file_location(
    "netverse_backend_metrics_app", main_path
)
if spec is None or spec.loader is None:
    raise ImportError("Unable to load backend application for metrics test")
main = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = main
spec.loader.exec_module(main)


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
