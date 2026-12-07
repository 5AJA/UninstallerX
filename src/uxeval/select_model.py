"""Apply the pre-registered model selection rule (docs/EVALUATION.md §6) to idbench val results.

    PYTHONPATH=src python3 -m uxeval.select_model results/phase3
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

FILE_BYTES = {  # from the Hugging Face file listings recorded in docs/EXPERIMENTS.md
    "granite-4.2-3b-q4km": 2244011552, "qwen3-4b-q4km": 2497280256, "granite-4.2-8b-q4km": 5347917952,
    "qwen3-8b-q4km": 5027783488, "gemma-4-e4b-q4_0": 5154941280,
}


def load(results: Path) -> dict[str, dict]:
    out = {}
    for p in sorted(results.glob("*-idbench-val.summary.json")):
        label = p.name.removesuffix("-idbench-val.summary.json")
        s = json.loads(p.read_text(encoding="utf-8"))
        rows = [json.loads(l) for l in (results / f"{label}-idbench-val.rows.jsonl").read_text(encoding="utf-8").splitlines()]
        exp_p = results / f"{label}-idbench-experiment.summary.json"
        out[label] = {"summary": s, "rows": rows,
                      "experiment": json.loads(exp_p.read_text(encoding="utf-8")) if exp_p.exists() else None}
    return out


def select(models: dict[str, dict]) -> tuple[list[dict], str | None]:
    table = []
    for label, m in models.items():
        s = m["summary"]
        n = s["n"]
        acc, wrong = s["accuracy"]["k"] / n, s["wrong_pick"]["k"] / n
        excluded = []
        if s["valid_json"]["k"] / n < 0.95:
            excluded.append("valid_json<95%")
        if s["errors"] > 0:
            excluded.append("errors>0")
        if s["median_seconds"] > 30:
            excluded.append("median>30s")
        table.append({"model": label, "n": n, "accuracy": s["accuracy"]["k"], "wrong_pick": s["wrong_pick"]["k"],
                      "score": acc - 2 * wrong, "median_s": s["median_seconds"], "bytes": FILE_BYTES.get(label),
                      "excluded": excluded})
    eligible = [t for t in table if not t["excluded"]]
    if not eligible:
        return table, None
    best = max(t["score"] for t in eligible)
    n = eligible[0]["n"]
    near = [t for t in eligible if best - t["score"] <= 1 / n + 1e-9]
    chosen = min(near, key=lambda t: (t["bytes"] or float("inf")))
    for t in table:
        t["within_one_item_of_best"] = t in near
    return sorted(table, key=lambda t: -t["score"]), chosen["model"]


def wrong_pick_overlap(models: dict[str, dict]) -> dict[str, list[str]]:
    return {label: sorted(r["item_id"] for r in m["rows"] if r["wrong_pick"]) for label, m in models.items()}


def main() -> None:
    results = Path(sys.argv[1])
    models = load(results)
    table, chosen = select(models)
    print(json.dumps({"table": table, "chosen": chosen, "wrong_picks": wrong_pick_overlap(models),
                      "experiment_by_group": {k: {g: (v["k"], v["n"]) for g, v in m["experiment"]["by_group"].items()}
                                              for k, m in models.items() if m["experiment"]}},
                     indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
