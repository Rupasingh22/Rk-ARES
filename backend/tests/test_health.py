from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint_returns_ok() -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200

    payload = response.json()
    assert payload["status"] == "ok"
    assert "service" in payload
    assert "version" in payload
    assert "environment" in payload
    assert "timestamp" in payload


def test_unknown_route_returns_standard_error() -> None:
    response = client.get("/api/v1/nonexistent")
    assert response.status_code == 404
