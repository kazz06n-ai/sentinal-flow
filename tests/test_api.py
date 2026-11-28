"""Tests for SentinelFlow FastAPI REST endpoints."""

import os
from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
import pytest
from sentinelflow.api.main import app
import sentinelflow.api.main as api_main
from tests.test_decision import create_mock_bundle


@pytest.fixture(autouse=True)
def inject_test_bundle():
    # Inject mock bundle into API module for testing without requiring disk bundle
    mock_bundle = create_mock_bundle()
    api_main.MODEL_BUNDLE = mock_bundle
    yield
    api_main.MODEL_BUNDLE = None


def test_health_endpoint():
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["model_version"] == "1.0.0-test"
    assert "classes" in data


def test_score_valid_flow():
    client = TestClient(app)
    bundle = api_main.MODEL_BUNDLE
    valid_features = {col: 100.0 for col in bundle["feature_names"]}

    response = client.post("/score", json={"features": valid_features})
    assert response.status_code == 200
    data = response.json()
    assert "label" in data
    assert "anomaly_score" in data
    assert "confidence" in data
    assert "reason" in data


def test_score_malformed_flow_missing_features():
    client = TestClient(app)
    # Send empty features dict -> should raise 422
    response = client.post("/score", json={"features": {}})
    assert response.status_code == 422
    data = response.json()
    assert "Missing required flow features" in data["detail"]


def test_alerts_endpoint():
    client = TestClient(app)
    response = client.get("/alerts?limit=10")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
