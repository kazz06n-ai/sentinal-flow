"""SentinelFlow Bundle Builder.

Step 25: Utility script to build or rebuild models/sentinelflow_v1.joblib.
"""

from pathlib import Path
import sys

# Ensure project root is on sys.path when invoked as `python scripts/build_bundle.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import joblib
from scripts.train_models import run_training_pipeline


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
