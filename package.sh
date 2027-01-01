#!/bin/bash
# Build the Apple silicon release using an isolated portable runtime.
set -euo pipefail
cd "$(dirname "$0")"
[[ "$(uname -m)" == arm64 ]] || { echo "Build on an Apple silicon Mac."; exit 1; }
work=$(mktemp -d)
export UV_PYTHON_INSTALL_DIR="$work/runtime"
uv python install --no-bin 3.12.16
uv venv --managed-python --python 3.12.16 "$work/env"
py="$work/env/bin/python"
uv pip install --python "$py" --only-binary :all: -r build-requirements.txt
"$py" -B test_watch.py
"$py" -m PyInstaller --noconfirm --onedir --name WatchScanner --log-level WARN \
  --exclude-module tkinter --exclude-module unittest --distpath "$work" \
  --specpath "$work" --workpath "$work/intermediate" watch.py
mkdir "$work/Notices"
cp "$work/runtime"/cpython-3.12.16-*/lib/python3.12/LICENSE.txt "$work/Notices/CPython.txt"
cp "$work/env"/lib/python3.12/site-packages/pyinstaller-*.dist-info/licenses/COPYING.txt "$work/Notices/PyInstaller.txt"
bash install-dashboard.sh package "$work"
cp "$work/AI-Privacy-Watch-Apple-Silicon.zip" .
shasum -a 256 AI-Privacy-Watch-Apple-Silicon.zip
