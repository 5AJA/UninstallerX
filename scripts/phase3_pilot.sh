#!/bin/bash
# Phase 3 model pilot. Resumable: verified downloads and finished models are skipped.
# usage (from the v2 folder): scripts/phase3_pilot.sh <cache_dir>
set -u
CACHE=$(realpath "$1"); OUT=results/phase3
mkdir -p "$CACHE/llama" "$CACHE/models" "$OUT"
LLAMA_TGZ="$CACHE/llama/llama-b12843-bin-ubuntu-x64.tar.gz"
if [ ! -f "$CACHE/llama/ok" ]; then
  curl -sL --retry 3 -C - -o "$LLAMA_TGZ" https://github.com/ggml-org/llama.cpp/releases/download/b12843/llama-b12843-bin-ubuntu-x64.tar.gz
  echo "742c6c06c363a6f58812d3bef9862a98d3c204ee167cc22edfaa9b1b9e9d386f  $LLAMA_TGZ" | sha256sum -c - || exit 1
  tar xzf "$LLAMA_TGZ" -C "$CACHE/llama" && touch "$CACHE/llama/ok"
fi
SERVER="$CACHE/llama/llama-b12843/llama-server"

fetch() {  # repo rev file sha
  local f="$CACHE/models/$3"
  [ -f "$f.ok" ] && return 0
  curl -sL --retry 5 -C - -o "$f" "https://huggingface.co/$1/resolve/$2/$3"
  echo "$4  $f" | sha256sum -c - && touch "$f.ok"
}

valid() {  # file: a non-empty summary JSON with n > 0 (an empty file left by a crash is not "done")
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get('n',0)>0 else 1)" "$1" 2>/dev/null
}
run_model() {  # label model_path : run only the item files whose summary is missing or invalid
  local todo=()
  for items in fixtures/idbench/idbench-val.jsonl fixtures/idbench/idbench-experiment.jsonl; do
    valid "$OUT/$1-$(basename "$items" .jsonl).summary.json" || todo+=("$items")
  done
  if [ ${#todo[@]} -eq 0 ]; then echo "skip $1 (done)"; return 0; fi
  echo "run $1 ${todo[*]} $(date -u +%FT%TZ)"
  scripts/run_idbench.sh "$SERVER" "$2" "$1" "$OUT" "${todo[@]}"
}

done_already() { valid "$OUT/$1-idbench-val.summary.json" && valid "$OUT/$1-idbench-experiment.summary.json"; }
stage() {  # label repo rev file sha : skip download and run when results exist
  if done_already "$1"; then echo "skip $1 (done)"; return 0; fi
  fetch "$2" "$3" "$4" "$5" && run_model "$1" "$CACHE/models/$4"
}

# In the recorded run (2026-11-29) this file came from the v1 release folder; its SHA-256 is the one checked here.
stage granite-4.2-3b-q4km ibm-granite/granite-4.2-3b-GGUF c40945d71cd90f249a56985e8155551a9188dc30 granite-4.2-3b-Q4_K_M.gguf \
  e0406663965846ae22a403456eb826ccce5f450840491f71952f18a7cb78e7d5
stage qwen3-4b-q4km Qwen/Qwen3-4B-GGUF bc640142c66e1fdd12af0bd68f40445458f3869b Qwen3-4B-Q4_K_M.gguf \
  7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5
stage granite-4.2-8b-q4km ibm-granite/granite-4.2-8b-GGUF 93f3f6a8938ee922b784cf4e5b4203cd3428df8f granite-4.2-8b-Q4_K_M.gguf \
  16a9369d0805f80b7377d25d87f937a90c05dc04ad79173a52001e42c9aab311
stage qwen3-8b-q4km Qwen/Qwen3-8B-GGUF 7c41481f57cb95916b40956ab2f0b139b296d974 Qwen3-8B-Q4_K_M.gguf \
  d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785
stage gemma-4-e4b-q4_0 google/gemma-4-E4B-it-qat-q4_0-gguf 4b4a2c1d584be7264f87aac328a1bc739ce81b6c gemma-4-E4B_q4_0-it.gguf \
  676c35070db6dbe52f93e9c864ee0fba4eddea94b9c875d9cb10daff453fbaee
echo "PILOT_DONE $(date -u +%FT%TZ)"
touch "$CACHE/PILOT_DONE"
