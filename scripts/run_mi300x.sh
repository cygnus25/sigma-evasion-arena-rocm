#!/usr/bin/env bash
# End-to-end MI300X (ROCm 10.2) runner for sigma-evasion-arena-rocm.
set -euo pipefail

cd "$(dirname "$0")/.."
REAL_DIR="${REAL_DIR:-/rag_data}"
MODELS=("Qwen/Qwen2.5-7B-Instruct" "Qwen/Qwen2.5-32B-Instruct")
if [ "${RUN_72B:-1}" = "1" ]; then
  MODELS+=("Qwen/Qwen2.5-72B-Instruct")
fi

mkdir -p .pydeps results
python3 -m pip install -q --target .pydeps pysigma==2.5.0 pysigma-backend-sqlite==2.3.0 python-evtx pyyaml
export PYTHONPATH="$PWD/.pydeps:$PWD/src:${PYTHONPATH:-}"

for MODEL in "${MODELS[@]}"; do
  echo "=== Arena Serving $MODEL ==="
  vllm serve "$MODEL" --dtype bfloat16 --max-model-len 16384 --gpu-memory-utilization 0.85 --enable-prefix-caching --port 8000 > "results/vllm_$(basename "$MODEL").log" 2>&1 &
  VPID=$!
  trap 'kill $VPID 2>/dev/null || true' EXIT

  for _ in $(seq 1 180); do
    if curl -sf http://127.0.0.1:8000/v1/models >/dev/null; then
      break
    fi
    sleep 2
  done

  python3 scripts/run_arena_mi300x.py --real-dir "$REAL_DIR" --model "$MODEL" --max-rules 20 --out results
  kill "$VPID" 2>/dev/null || true
  wait "$VPID" 2>/dev/null || true
  sleep 4
done

echo "ALL ARENA BENCHMARKS COMPLETE"
