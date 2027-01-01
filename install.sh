#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
/usr/bin/python3 -B test_watch.py
bash install-dashboard.sh
bash agent.sh install
open "$HOME/Applications/AI Privacy Watch.app"
