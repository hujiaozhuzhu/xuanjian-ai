"""Tests for the web console FastAPI app.

Uses fastapi TestClient. Tests cover:
- ``GET /api/v1/scans`` without key (localhost → 200)
- ``POST /api/v1/scans`` missing target → 422
- ``GET /api/v1/config`` key is masked
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from xuanjian.web.app import create_app, reset_settings


@pytest.fixture
def client():
    """TestClient with fresh settings (no API key, localhost)."""
    reset_settings()
    app = create_app()
    # TestClient runs as localhost so auth-free mode applies
    with TestClient(app) as c:
        yield c
    reset_settings()


class TestScans:
    """Scans endpoint tests."""

    def test_list_scans_no_key_local(self, client):
        """Red line #2/#3: localhost without key → 200."""
        resp = client.get("/api/v1/scans")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)

    def test_create_scan_missing_target(self, client):
        """POST /scans without target → 422."""
        resp = client.post("/api/v1/scans", json={})
        # Pydantic validation error → 422 from FastAPI
        assert resp.status_code == 422

    def test_create_scan_success(self, client):
        """POST /scans with valid body → 201."""
        resp = client.post(
            "/api/v1/scans",
            json={
                "target": "/workspace/<CLIENT>/app",
                "target_kind": "source",
                "engines": ["sast"],
            },
        )
        assert resp.status_code == 201
        data = resp.json()
        assert "scan_id" in data
        assert data["status"] == "running"
        assert data["target"] == "/workspace/<CLIENT>/app"

    def test_get_scan_not_found(self, client):
        resp = client.get("/api/v1/scans/nonexistent-id")
        assert resp.status_code == 404

    def test_get_scan_findings_pagination(self, client):
        """GET /scans/{id}/findings supports pagination."""
        # First create a scan
        resp = client.post(
            "/api/v1/scans",
            json={"target": "test", "target_kind": "source", "engines": ["sast"]},
        )
        scan_id = resp.json()["scan_id"]

        resp2 = client.get(f"/api/v1/scans/{scan_id}/findings?page=1&size=10")
        assert resp2.status_code == 200
        data = resp2.json()
        assert "total" in data
        assert "items" in data
        assert data["page"] == 1
        assert data["size"] == 10


class TestConfig:
    """Config endpoint tests."""

    def test_get_config_key_masked(self, client):
        """Red line #9: API key must be masked in response."""
        resp = client.get("/api/v1/config")
        assert resp.status_code == 200
        data = resp.json()
        # Key should be masked or show unset message
        key = data["api_key"]
        assert "sk-" not in key or key == "(unset — localhost auth-free, remote requires key)"
        # Should not contain a raw key pattern
        assert not key.startswith("sk-")
        assert "version" in data
        assert data["version"] == "6.0.0"

    def test_get_config_has_switches(self, client):
        """Config should expose PoC and mobile toggles."""
        resp = client.get("/api/v1/config")
        data = resp.json()
        assert "enable_poc_gen" in data
        assert data["enable_poc_gen"] is False  # red line #8: default off
        assert "enable_mobile_unpack" in data

    def test_put_config_toggle_poc(self, client):
        """PUT /config can toggle PoC generation."""
        resp = client.put("/api/v1/config", json={"enable_poc_gen": True})
        assert resp.status_code == 200
        data = resp.json()
        assert data["enable_poc_gen"] is True
        assert "enable_poc_gen" in data["changed"]

    def test_put_config_invalid_port(self, client):
        """Invalid port → 422."""
        resp = client.put("/api/v1/config", json={"web_port": 80})
        assert resp.status_code == 422


class TestHealth:
    """Health check test."""

    def test_health(self, client):
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


class TestReports:
    """Reports endpoint tests."""

    def test_generate_report_scan_not_found(self, client):
        resp = client.post(
            "/api/v1/reports",
            json={"scan_id": "nonexistent", "template": "nsfocus", "format": "html"},
        )
        assert resp.status_code == 404

    def test_generate_report_invalid_format(self, client):
        resp = client.post(
            "/api/v1/reports",
            json={"scan_id": "x", "template": "nsfocus", "format": "pdf"},
        )
        assert resp.status_code == 422

    def test_generate_report_html(self, client):
        """Generate an HTML report for a real scan."""
        # Create scan first
        scan_resp = client.post(
            "/api/v1/scans",
            json={"target": "test-app", "target_kind": "source", "engines": ["sast"]},
        )
        scan_id = scan_resp.json()["scan_id"]

        resp = client.post(
            "/api/v1/reports",
            json={"scan_id": scan_id, "template": "nsfocus", "format": "html"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert data["format"] == "html"
        assert "download_url" in data


class TestPathTraversal:
    """Red line #4: path traversal protection."""

    def test_report_download_traversal_blocked(self, client):
        """Filename with .. should be rejected."""
        resp = client.get("/api/v1/reports/../../../etc/passwd")
        assert resp.status_code in (400, 404)
