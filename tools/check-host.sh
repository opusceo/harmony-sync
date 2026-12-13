#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pytest -q tests
python3 tools/release_preflight.py --project app
for suite in experiments/H013-1B/live/timing02/test_wake_guard.mjs experiments/{H013-1B,H013-1D,H013-2-EE,H017-1,P1,P2,P3,P4,P5,P6,P61}/test_*.mjs; do
  echo "Running $suite"
  node "$suite"
done
