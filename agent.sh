#!/bin/bash
set -eu
umask 077
label=local.ai-privacy-watch
domain="gui/$(id -u)"
state="$HOME/Library/Application Support/AI Privacy Watch"
plist="$HOME/Library/LaunchAgents/$label.plist"
case "${1:-}" in
  install|remove) ;;
  *) echo 'Use install or remove' >&2; exit 2 ;;
esac
if [[ "$1" == install ]]; then
  /usr/bin/python3 -I -B "$(dirname "$0")/watch.py" migrate
fi
if launchctl print "$domain/$label" >/dev/null 2>&1; then
  launchctl bootout "$domain/$label"
fi
if [[ "$1" == remove ]]; then
  /usr/bin/unlink "$plist" 2>/dev/null || test ! -e "$plist"
  echo "Stopped. Local files retained at $state"
  exit
fi
mkdir -p "$state" "$HOME/Library/LaunchAgents"
/usr/bin/install -m 600 "$(dirname "$0")/watch.py" "$state/watch.py"
/usr/bin/python3 -I - "$label" "$state" "$plist" <<'PY'
import plistlib,sys
label,state,plist=sys.argv[1:]
with open(plist, "wb") as f:
    plistlib.dump(dict(Label=label,RunAtLoad=True,StartInterval=60,ThrottleInterval=2,ProcessType="Background",
                       ProgramArguments=["/usr/bin/python3","-I","-B",state+"/watch.py"]),f)
PY
launchctl bootstrap "$domain" "$plist"
