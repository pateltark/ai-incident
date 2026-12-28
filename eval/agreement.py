import csv, json, random, sys
from pathlib import Path

D = Path(__file__).parent

def export(n=20):
    recs = [json.loads(l) for l in (D / "reports_with_retrieval.jsonl").read_text(encoding="utf-8").splitlines()]
    recs = [r for r in recs if r.get("judge")]
    random.seed(1)
    sample = random.sample(recs, min(n, len(recs)))
    with open(D / "manual_sample.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["incident_id", "truth", "root_cause", "solution", "judge_groundedness", "manual_groundedness"])
        for r in sample:
            w.writerow([r["incident_id"], r["truth"], r["report"]["root_cause"],
                        r["report"]["solution"], r["judge"]["groundedness"], ""])
    print("Fill manual_groundedness (1-5) in eval/manual_sample.csv, then run: python -m eval.agreement score")

def score():
    rows = [r for r in csv.DictReader(open(D / "manual_sample.csv", encoding="utf-8")) if r["manual_groundedness"]]
    exact = sum(int(r["judge_groundedness"]) == int(r["manual_groundedness"]) for r in rows)
    within1 = sum(abs(int(r["judge_groundedness"]) - int(r["manual_groundedness"])) <= 1 for r in rows)
    print(f"n={len(rows)}  exact agreement={100*exact/len(rows):.0f}%  within ±1={100*within1/len(rows):.0f}%")

if __name__ == "__main__":
    export() if len(sys.argv) < 2 or sys.argv[1] == "export" else score()