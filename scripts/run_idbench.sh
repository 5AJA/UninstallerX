#!/bin/bash
# Start llama-server for one model, run idbench item files against it, stop the server.
# usage: scripts/run_idbench.sh <llama-server> <model.gguf> <label> <out_dir> <items.jsonl>...
set -u
SERVER=$1; MODEL=$2; LABEL=$3; OUT=$4; shift 4
PORT=${PORT:-18090}
mkdir -p "$OUT"
"$SERVER" -m "$MODEL" -c 4096 -t 4 -np 1 --host 127.0.0.1 --port "$PORT" --no-webui --reasoning off \
  > "$OUT/$LABEL.server.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null' EXIT
for _ in $(seq 1 300); do curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && break; sleep 1; done
curl -sf "http://127.0.0.1:$PORT/health" >/dev/null || { echo "server for $LABEL did not become healthy"; exit 1; }
sha256sum "$MODEL" > "$OUT/$LABEL.model.sha256"
for items in "$@"; do
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -m uxeval.idbench run --items "$items" \
    --url "http://127.0.0.1:$PORT" --label "$LABEL" --out "$OUT" || echo "idbench run failed for $LABEL $items"
done
