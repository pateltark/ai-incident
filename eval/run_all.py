import argparse, json
from pathlib import Path

from . import adapters
from . import judge as judge_mod
from .detector_eval import load_faults, match_incidents
from .metrics import eval_retrieval, mean, percentile, pct, calibration
from .validator import check_report
from datetime import timedelta
from .detector_eval import _aware


EVAL_DIR = Path(__file__).parent
MODES = ["vector", "vector_any_service", "token_overlap"]    # EDIT: retriever variants for the ablation table


def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        out.append("| " + " | ".join("-" if v is None else str(v) for v in r) + " |")
    return "\n".join(out)


def run_variant(name, labels, use_retrieval, use_judge, refresh):
    cache = EVAL_DIR / f"reports_{name}.jsonl"
    if refresh and cache.exists():
        cache.unlink()
    done = {}
    if cache.exists():
        for line in cache.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done[r["incident_id"]] = r

    records = []
    with cache.open("a", encoding="utf-8") as f:
        for i, (iid, truth) in enumerate(labels.items(), 1):
            if iid in done:
                records.append(done[iid])
                continue
            print(f"[{name}] {i}/{len(labels)} incident {iid}")
            try:
                g = adapters.generate_report(iid, use_retrieval)
                rec = {"incident_id": iid, "truth": truth,
                       **check_report(g["raw"], g["fetched_log_ids"], g["retrieved_ids"], truth),
                       "latency_s": g.get("latency_s"), "tokens": g.get("tokens")}
                if use_judge and rec["schema_ok"]:
                    rec["judge"] = judge_mod.judge(truth, g["logs_text"], g["similar_text"], rec["report"])
            except Exception as e:
                rec = {"incident_id": iid, "truth": truth, "error": str(e), "schema_ok": False,
                       "category_correct": False, "hallucinated": False, "confidence": None,
                       "latency_s": None, "tokens": None}
            f.write(json.dumps(rec) + "\n")
            records.append(rec)
    return records


def summarize(recs):
    n = len(recs)
    judged = [r["judge"] for r in recs if r.get("judge")]
    return {
        "n": n,
        "schema_valid_%": pct(sum(r["schema_ok"] for r in recs), n),
        "root_cause_acc_%": pct(sum(r["category_correct"] for r in recs), n),
        "hallucination_%": pct(sum(r["hallucinated"] for r in recs), n),
        "groundedness_1to5": mean([j.get("groundedness") for j in judged]),
        "solution_rel_1to5": mean([j.get("solution_relevant") for j in judged]),
        "latency_p50_s": percentile([r.get("latency_s") for r in recs], 50),
        "latency_p95_s": percentile([r.get("latency_s") for r in recs], 95),
        "tokens_avg": mean([r.get("tokens") for r in recs]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--limit", type=int, default=0, help="only generate reports for N incidents")
    ap.add_argument("--no-judge", action="store_true")
    ap.add_argument("--skip-reports", action="store_true", help="detector + retriever only")
    ap.add_argument("--refresh", action="store_true", help="ignore cached reports")
    a = ap.parse_args()

    md = ["# Evaluation results\n"]

    faults = load_faults(EVAL_DIR / "ground_truth.jsonl")
    incidents = adapters.fetch_incidents()
    if faults:
        t0 = min(f["start"] for f in faults) - timedelta(minutes=1)
        incidents = [i for i in incidents if _aware(i["started_at"]) >= t0]   
    all_labels, instance, det = match_incidents(incidents, faults)
    md += ["## Detector", md_table(list(det.keys()), [list(det.values())]), ""]
    print("detector:", det)

    # relevance groups = same service AND same fault type (production retriever filters by service)
    svc = {i["id"]: i["service"] for i in incidents}
    groups = {iid: f"{svc[iid]}|{ft}" for iid, ft in all_labels.items()}
    by_inst = {}
    for iid, inst in instance.items():
        by_inst.setdefault(inst, set()).add(iid)
    siblings = {iid: by_inst[inst] - {iid} for iid, inst in instance.items()}
    adapters.CANDIDATES = set(all_labels)
    adapters.SIBLINGS = siblings

    rows = []
    for mode in MODES:
        res = eval_retrieval(groups, lambda iid, k, m=mode: adapters.search_similar(iid, k, m),
                             a.k, siblings)
        print(mode, res)
        rows.append([mode] + [res.get(h) for h in
                              [f"Hit@{a.k}", f"Precision@{a.k}", f"Recall@{a.k}", "MRR", f"nDCG@{a.k}", "queries"]])
    md += ["## Retriever (leave-one-out; relevant = same service + same fault type; same-fault siblings excluded)",
           md_table(["mode", f"Hit@{a.k}", f"P@{a.k}", f"R@{a.k}", "MRR", f"nDCG@{a.k}", "queries"], rows), ""]

    if not a.skip_reports:
        labels = dict(all_labels)
        if a.limit:
            labels = dict(list(labels.items())[: a.limit])
        variants = {"no_retrieval": False, "with_retrieval": True}
        sums, all_recs = {}, {}
        for name, use_ret in variants.items():
            recs = run_variant(name, labels, use_ret, not a.no_judge, a.refresh)
            sums[name], all_recs[name] = summarize(recs), recs
        headers = ["variant"] + list(next(iter(sums.values())).keys())
        md += ["## LLM report quality", md_table(headers, [[n] + list(s.values()) for n, s in sums.items()]), ""]
        md += ["## Confidence calibration (with_retrieval)",
               md_table(["confidence", "reports", "accuracy_%"], calibration(all_recs["with_retrieval"])), ""]
        fails = sorted({r["truth"] for r in all_recs["with_retrieval"] if not r["category_correct"]})
        md += [f"Fault types with at least one wrong root cause: {', '.join(fails) or 'none'}", ""]

    md += ["_Data is simulated. Labels come from the simulator's injected faults._"]
    (EVAL_DIR / "results.md").write_text("\n".join(md), encoding="utf-8")
    print("\nWrote eval/results.md")


if __name__ == "__main__":
    main()