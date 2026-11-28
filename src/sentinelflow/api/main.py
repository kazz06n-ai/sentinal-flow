"""SentinelFlow FastAPI Serving Application."""

from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sentinelflow.models.decision import decide

# Global in-memory alert history (capped at 1000)
ALERTS: List[Dict[str, Any]] = []

# Model bundle holder
MODEL_BUNDLE: Optional[Dict[str, Any]] = None
BUNDLE_PATH = os.getenv("SENTINELFLOW_BUNDLE_PATH", "models/sentinelflow_v1.joblib")


def get_bundle() -> Dict[str, Any]:
    """Load model bundle singleton."""
    global MODEL_BUNDLE
    if MODEL_BUNDLE is None:
        if not Path(BUNDLE_PATH).exists():
            raise RuntimeError(f"Model bundle not found at '{BUNDLE_PATH}'. Run bundle build first.")
        MODEL_BUNDLE = joblib.load(BUNDLE_PATH)
    return MODEL_BUNDLE


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load model bundle at startup if present."""
    if Path(BUNDLE_PATH).exists():
        try:
            get_bundle()
        except Exception:
            pass
    yield


app = FastAPI(
    title="SentinelFlow",
    description="ML-Powered Network Threat Analytics Platform — Catch more, explain why.",
    version="1.0.0",
    lifespan=lifespan,
)

# Enable CORS for dashboard interaction
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class Flow(BaseModel):
    features: Dict[str, float] = Field(
        ...,
        description="Dictionary mapping network flow feature names to their numeric values.",
    )


class FlowResponse(BaseModel):
    label: str
    class_name: Optional[str] = Field(None, alias="class")
    confidence: float
    anomaly_score: float
    reason: str

    model_config = {
        "populate_by_name": True,
    }


@app.get("/health")
def health() -> Dict[str, Any]:
    """Healthcheck endpoint returning service status and model bundle version."""
    try:
        bundle = get_bundle()
        return {
            "status": "ok",
            "model_version": bundle.get("version", "1.0.0"),
            "features_expected": len(bundle.get("feature_names", [])),
            "classes": bundle.get("classes", []).tolist() if hasattr(bundle.get("classes", []), "tolist") else bundle.get("classes", []),
        }
    except Exception as exc:
        return {"status": "starting", "detail": str(exc)}


@app.post("/score")
def score(flow: Flow) -> Dict[str, Any]:
    """Score an incoming network flow record."""
    bundle = get_bundle()
    expected_features = bundle["feature_names"]
    missing = set(expected_features) - set(flow.features.keys())

    if missing:
        sample_missing = sorted(list(missing))[:10]
        raise HTTPException(
            status_code=422,
            detail=f"Missing required flow features (total {len(missing)} missing): {sample_missing}",
        )

    # Form single-row DataFrame with strict column order
    row_df = pd.DataFrame([flow.features])[expected_features]
    result = decide(bundle, row_df)

    if result["label"] != "benign":
        ALERTS.append(result)
        # Cap alert buffer at 1000 items
        if len(ALERTS) > 1000:
            del ALERTS[:-1000]

    return result


@app.get("/alerts")
def get_alerts(limit: int = Query(50, ge=1, le=1000)) -> List[Dict[str, Any]]:
    """Retrieve recent intrusion and zero-day anomaly alerts."""
    return ALERTS[-limit:]


@app.delete("/alerts")
def clear_alerts() -> Dict[str, str]:
    """Clear in-memory alert history."""
    ALERTS.clear()
    return {"status": "cleared"}
