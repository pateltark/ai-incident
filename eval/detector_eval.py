import json
from datetime import datetime, timezone


def _aware(dt):
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def load_faults(path):
    faults = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line)
                d["start"] = _aware(d["start"])
                faults.append(d)
    return faults


def match_incidents(incidents, faults, window_s=600):
    labels, instance, per_fault = {}, {}, {}
    for inc in incidents:
        t = _aware(inc["started_at"])
        best = None
        for idx, f in enumerate(faults):
            if f["service"] != inc["service"]:
                continue
            dt = (t - f["start"]).total_seconds()
            if -5 <= dt <= window_s and (best is None or dt < best[1]):
                best = (idx, dt)
        if best:
            labels[inc["id"]] = faults[best[0]]["fault_type"]
            instance[inc["id"]] = best[0]
            per_fault.setdefault(best[0], []).append(best[1])

    n_f, n_i = len(faults), len(incidents)
    ttd = sorted(min(v) for v in per_fault.values())
    metrics = {
        "faults_injected": n_f,
        "incidents_opened": n_i,
        "recall_%": round(100 * len(per_fault) / n_f, 1) if n_f else None,
        "precision_%": round(100 * len(labels) / n_i, 1) if n_i else None,
        "mttd_median_s": round(ttd[len(ttd) // 2], 1) if ttd else None,
        "duplicate_incidents": sum(len(v) - 1 for v in per_fault.values()),
    }
    return labels, instance, metrics