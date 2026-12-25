from services import database


class QueryApiStub:
    def __init__(self):
        self.query_text = None

    def query(self, org, query):
        self.org = org
        self.query_text = query
        return []


def test_network_log_query_uses_flux_limit_offset(monkeypatch):
    query_api = QueryApiStub()
    service = database.InfluxDBService.__new__(database.InfluxDBService)
    service.client = object()
    service.query_api = query_api
    monkeypatch.setattr(database.settings, "INFLUXDB_BUCKET", "network-logs")
    monkeypatch.setattr(database.settings, "INFLUXDB_ORG", "netverse")

    assert service.query_network_logs(limit=25, offset=10) == []
    assert query_api.org == "netverse"
    assert "|> limit(n: 25, offset: 10)" in query_api.query_text
    assert "|> offset(" not in query_api.query_text
