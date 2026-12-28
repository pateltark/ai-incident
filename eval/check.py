import json
from pathlib import Path
from db import get_connection

gt = Path("eval/ground_truth.jsonl")
rows = [json.loads(l) for l in gt.read_text(encoding="utf-8").splitlines() if l.strip()] if gt.exists() else []
print("ground truth rows in eval/:", len(rows))
for r in rows[-5:]:
    print("  ", r)

with get_connection() as cur:
    cur.execute("SELECT now()")
    print("db now():", cur.fetchone()[0])
    cur.execute("""SELECT i.id, s.name, i.rule, i.status, i.started_at
                   FROM incidents i JOIN services s ON s.id = i.service_id
                   ORDER BY i.started_at DESC LIMIT 8""")
    print("latest incidents:")
    for r in cur.fetchall():
        print("  ", r)