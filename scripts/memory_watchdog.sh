#!/bin/bash
# Log Windows host commit headroom every 20 s; stop llama-server if it drops below 4 GB. Ends when PILOT_DONE exists.
# usage: scripts/memory_watchdog.sh <cache_dir>
CACHE=$(realpath "$1")
while [ ! -f "$CACHE/PILOT_DONE" ]; do
  free=$(powershell.exe -NoProfile -Command "[math]::Round((Get-CimInstance Win32_OperatingSystem).FreeVirtualMemory/1MB,1)" 2>/dev/null | tr -d '\r' | grep -E '^[0-9.]+$')
  echo "$(date -u +%FT%TZ) commit_free_GB=${free:-?}" >> "$CACHE/watchdog.log"
  if [ -n "$free" ] && awk "BEGIN{exit !($free < 4)}"; then
    echo "$(date -u +%FT%TZ) LOW MEMORY: stopping llama-server" >> "$CACHE/watchdog.log"
    pkill -f llama-server
  fi
  sleep 20
done
