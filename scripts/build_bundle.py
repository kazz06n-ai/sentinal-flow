"""SentinelFlow Bundle Builder.

Step 25: Utility script to build or rebuild models/sentinelflow_v1.joblib.
"""

from pathlib import Path
from sentinelflow.models.decision import decide
from scripts.train_models import run_training_pipeline
import joblib


def main():
    print("Executing bundle rebuild...")
    run_training_pipeline()
    bundle_path = Path("models/sentinelflow_v1.joblib")
    if bundle_path.exists():
        print(f"Bundle successfully verified at {bundle_path}")
        bundle = joblib.load(bundle_path)
        print(f"Bundle contents: keys={list(bundle.keys())}, version={bundle['version']}")
    else:
        raise FileNotFoundError(f"Failed to find created bundle at {bundle_path}")


if __name__ == '__main__':
    main()
