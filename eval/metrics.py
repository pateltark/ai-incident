import math, statistics as st


def recall_at_k(ranked, relevant, k):
    return len(set(ranked[:k]) & relevant) / len(relevant) if relevant else 0.0

def precision_at_k(ranked, relevant, k):
    return len(set(ranked[:k]) & relevant) / k

def hit_at_k(ranked, relevant, k):
    return float(bool(set(ranked[:k]) & relevant))

def mrr(ranked, relevant):
    for i, r in enumerate(ranked, 1):
        if r in relevant:
            return 1 / i
    return 0.0

def ndcg_at_k(ranked, relevant, k):
    dcg = sum(1 / math.log2(i + 1) for i, r in enumerate(ranked[:k], 1) if r in relevant)
    ideal = sum(1 / math.log2(i + 1) for i in range(1, min(len(relevant), k) + 1))
    return dcg / ideal if ideal else 0.0


def eval_retrieval(labels: dict, search_fn, k=5, siblings=None):
    """labels: {incident_id: group}. Relevant = same group, minus siblings
    (other incidents from the same injected fault, which are never fair answers)."""
    siblings = siblings or {}
    rows = []
    for qid, grp in labels.items():
        relevant = {i for i, g in labels.items() if g == grp and i != qid} - siblings.get(qid, set())
        if not relevant:
            continue
        ranked = [r for r in search_fn(qid, k) if r != qid]
        rows.append({
            f"Hit@{k}": hit_at_k(ranked, relevant, k),
            f"Precision@{k}": precision_at_k(ranked, relevant, k),
            f"Recall@{k}": recall_at_k(ranked, relevant, k),
            "MRR": mrr(ranked, relevant),
            f"nDCG@{k}": ndcg_at_k(ranked, relevant, k),
        })
    if not rows:
        return {}
    out = {m: round(st.mean(r[m] for r in rows), 3) for m in rows[0]}
    out["queries"] = len(rows)
    return out


def mean(vals):
    vals = [v for v in vals if v is not None]
    return round(st.mean(vals), 3) if vals else None

def percentile(vals, p):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    return round(vals[min(len(vals) - 1, int(round(p / 100 * (len(vals) - 1))))], 2)

def pct(a, b):
    return round(100 * a / b, 1) if b else None


def calibration(records):
    """Accuracy per confidence bucket. Accuracy should rise with confidence."""
    buckets = [("0.0-0.5", 0, 0.5), ("0.5-0.8", 0.5, 0.8), ("0.8-1.0", 0.8, 1.01)]
    rows = []
    for name, lo, hi in buckets:
        grp = [r for r in records if r.get("confidence") is not None and lo <= r["confidence"] < hi]
        rows.append([name, len(grp), pct(sum(r["category_correct"] for r in grp), len(grp))])
    return rows