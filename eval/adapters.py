"""Wires the eval harness to your db.py. Uses the same .env as db.py."""
import json, os, re, time
from datetime import timedelta

from groq import Groq

from db import get_connection, fetch_evidence, find_similar_incidents, get_incident_embedding
from .validator import FAULT_TYPES

GEN_MODEL = os.getenv("GEN_MODEL", "openai/gpt-oss-20b")
MAX_EVIDENCE_CHARS = 12000
EVAL_WINDOW_MIN = 10          # evidence window = started_at .. started_at + 10 min

CANDIDATES = None             # set by run_all: ids of labeled incidents
SIBLINGS = {}                 # set by run_all: {incident_id: ids from the same injected fault}

_client = None

SYSTEM = f"""You are an SRE assistant investigating an incident. Use ONLY the evidence given.
Reply with ONLY a JSON object (no markdown) with exactly these keys:
{{"symptoms": str,
  "root_cause_category": one of {FAULT_TYPES},
  "root_cause": str,
  "solution": str,
  "evidence_log_ids": [request_id values or evidence section names you relied on, copied exactly],
  "similar_incident_ids": [ids of similar past incidents you relied on, copied exactly; [] if none],
  "confidence": number between 0 and 1}}
Never invent ids. If the evidence is weak, lower the confidence."""


def fetch_incidents() -> list[dict]:
    with get_connection() as cur:
        cur.execute("""
            SELECT i.id, s.name, i.started_at
            FROM public.incidents i JOIN public.services s ON s.id = i.service_id
            ORDER BY i.started_at""")
        return [{"id": r[0], "service": r[1], "started_at": r[2]} for r in cur.fetchall()]


def _load_incident(iid):
    with get_connection() as cur:
        cur.execute("""
            SELECT s.name, i.rule, i.fingerprint, i.started_at
            FROM public.incidents i JOIN public.services s ON s.id = i.service_id
            WHERE i.id = %s""", (iid,))
        r = cur.fetchone()
    return {"incident_id": iid, "service": r[0], "rule": r[1],
            "fingerprint": r[2], "started_at": r[3]}


def _tokens(text):
    return set(re.findall(r"[a-z_]{3,}", (text or "").lower()))


def search_similar(incident_id, k: int = 5, mode: str = "vector") -> list:
    """Modes: vector (your production retriever), vector_any_service (no service filter),
    token_overlap (keyword baseline)."""
    sib = list(SIBLINGS.get(incident_id, set()) | {incident_id})
    cand = list(CANDIDATES) if CANDIDATES is not None else None

    with get_connection() as cur:
        cur.execute("""
            SELECT s.name, i.signature_text
            FROM public.incidents i JOIN public.services s ON s.id = i.service_id
            WHERE i.id = %s""", (incident_id,))
        svc, sig = cur.fetchone()

        if mode in ("vector", "vector_any_service"):
            cur.execute("""
                SELECT i.id
                FROM public.incidents i JOIN public.services s ON s.id = i.service_id
                WHERE i.embedding IS NOT NULL
                  AND NOT (i.id = ANY(%s))
                  AND (%s::int[] IS NULL OR i.id = ANY(%s::int[]))
                  AND (%s OR s.name = %s)
                ORDER BY i.embedding <=> (SELECT embedding FROM public.incidents WHERE id = %s)
                LIMIT %s""",
                (sib, cand, cand, mode == "vector_any_service", svc, incident_id, k))
            return [r[0] for r in cur.fetchall()]

        if mode == "token_overlap":
            cur.execute("""
                SELECT i.id, i.signature_text
                FROM public.incidents i JOIN public.services s ON s.id = i.service_id
                WHERE s.name = %s AND i.signature_text IS NOT NULL""", (svc,))
            rows = cur.fetchall()
        else:
            raise ValueError(f"unknown mode {mode}")

    q = _tokens(sig)
    scored = []
    for iid, text in rows:
        if iid in sib or (cand is not None and iid not in CANDIDATES):
            continue
        t = _tokens(text)
        scored.append((len(q & t) / len(q | t) if (q | t) else 0.0, iid))
    scored.sort(reverse=True)
    return [iid for _, iid in scored[:k]]


def _collect_ids(obj, out):
    if isinstance(obj, dict):
        for key, v in obj.items():
            if key in ("request_id", "sample_request_id") and v:
                out.add(str(v))
            _collect_ids(v, out)
    elif isinstance(obj, list):
        for x in obj:
            _collect_ids(x, out)


def _chat(prompt):
    global _client
    if _client is None:
        _client = Groq(api_key=os.environ["GROQ_API_KEY"])
    for attempt in range(5):
        try:
            r = _client.chat.completions.create(
                model=GEN_MODEL, temperature=0,
                messages=[{"role": "system", "content": SYSTEM},
                          {"role": "user", "content": prompt}])
            return r.choices[0].message.content or "", getattr(r.usage, "total_tokens", None)
        except Exception as e:
            wait = 5 * (attempt + 1)
            print(f"LLM call failed ({e}); retrying in {wait}s")
            time.sleep(wait)
    raise RuntimeError("LLM failed after 5 retries")


def _first_json(text):
    m = re.search(r"\{.*\}", text, re.S)
    return m.group(0) if m else text


def generate_report(incident_id, use_retrieval: bool = True) -> dict:
    t0 = time.time()
    inc = _load_incident(incident_id)
    inc["resolved_at"] = inc["started_at"] + timedelta(minutes=EVAL_WINDOW_MIN)

    ev = fetch_evidence(inc)                                  # your real evidence collector
    ev_text = json.dumps(ev, default=str)[:MAX_EVIDENCE_CHARS]

    ids = set()
    _collect_ids(ev, ids)
    fetched = {x for x in ids if x in ev_text}                # only ids the LLM actually saw
    sections = list(ev) + (list(ev["evidence"]) if isinstance(ev.get("evidence"), dict) else [])
    fetched |= {s for s in sections if s in ev_text}

    retrieved, similar_text = set(), ""
    if use_retrieval:
        emb, svc = get_incident_embedding(incident_id)        # your real retriever
        sib = SIBLINGS.get(incident_id, set())
        sims = find_similar_incidents(emb, svc, exclude_incident_id=incident_id,
                                      limit=3 + len(sib))
        sims = [s for s in sims if s["incident_id"] not in sib][:3]
        retrieved = {str(s["incident_id"]) for s in sims}
        similar_text = "\n\n".join(
            f"[incident {s['incident_id']}] similarity {s['similarity']}\n"
            f"root cause: {s['root_cause']}\nresolution: {s['resolution']}" for s in sims)

    prompt = (f"INCIDENT: service={inc['service']} rule={inc['rule']}\n\n"
              f"EVIDENCE (JSON):\n{ev_text}\n\n"
              f"SIMILAR PAST INCIDENTS (verified):\n{similar_text or '(none)'}")
    raw, tokens = _chat(prompt)

    return {"raw": _first_json(raw), "fetched_log_ids": fetched, "retrieved_ids": retrieved,
            "logs_text": ev_text, "similar_text": similar_text,
            "latency_s": round(time.time() - t0, 2), "tokens": tokens}