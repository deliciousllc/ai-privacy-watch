#!/bin/bash
# Run as the normal user. Only the exact hosts edits and cache flush require sudo.
set -eu
case "${1:-}" in
  block)
    if ! grep -Eq '^[[:space:]]*[^#[:space:]]+[[:space:]]+s-cdn\.anthropic\.com([[:space:]]|$)' /etc/hosts; then
      sudo /bin/sh -c 'printf "\n0.0.0.0 s-cdn.anthropic.com # ai-privacy-watch\n:: s-cdn.anthropic.com # ai-privacy-watch\n" >> /etc/hosts'
    else
      echo "Existing entry found. Leaving it unchanged."
    fi ;;
  undo)
    sudo /usr/bin/sed -i '' -e '/^0\.0\.0\.0 s-cdn\.anthropic\.com # ai-privacy-watch$/d' -e '/^:: s-cdn\.anthropic\.com # ai-privacy-watch$/d' /etc/hosts ;;
  *) echo 'Use block or undo' >&2; exit 2 ;;
esac
sudo /usr/bin/dscacheutil -flushcache
sudo /usr/bin/killall -HUP mDNSResponder
if [[ "$1" == block ]]; then
  /usr/bin/dscacheutil -q host -a name s-cdn.anthropic.com
fi
