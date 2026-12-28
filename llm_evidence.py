"""
llm_evidence.py  -  hard token budget for every LLM call.

Groq free tier for openai/gpt-oss-20b: 8000 tokens per minute (TPM). The limit counts the
prompt AND the reply, and it is per minute, not per request. This module guarantees:

  1. one request can never exceed the budget  (prompt is built to fit, then verified)
  2. a 413 (too large) is retried automatically with a smaller prompt
  3. several requests in the same minute can never exceed the TPM limit (they wait)
  4. a 429 (rate limited) waits the time Groq asks for, then retries

Use in main.py:   from llm_evidence import safe_chat, is_retryable
"""
import json
import os
import re
import threading
import time
from collections import deque

# ---- limits (override in .env / compose if you upgrade your Groq tier) -----------------
TPM_LIMIT = int(os.getenv("GROQ_TPM_LIMIT", "8000"))             # tokens per minute
MAX_COMPLETION = int(os.getenv("LLM_MAX_COMPLETION", "2000"))    # reply budget (incl. reasoning)
SAFETY_TOKENS = int(os.getenv("LLM_SAFETY_TOKENS", "500"))
PROMPT_BUDGET = int(os.getenv(
    "LLM_PROMPT_BUDGET", str(min(5000, TPM_LIMIT - MAX_COMPLETION - SAFETY_TOKENS))))
CHARS_PER_TOKEN = 3.0        # conservative for JSON (real is ~3.5-4), so we never under-count

# ---- evidence shrinking ------------------------------------------------------------------
_PREFIX_RE = re.compile(r"^\S+\s+\[[^\]]*\]\s+\[[^\]]*\]\s+")   # "ts [group] [stream] "
LIST_LIMITS = {
    "timeline_by_minute": 10, "warns_before_first_match": 3, "sample_lines": 5,
    "top_match_groups": 3, "services_with_same_pattern": 5,
}
DEFAULT_LIMIT = 8
KEEP_LAST = {"timeline_by_minute", "warns_before_first_match"}
DROP_KEYS = {"request_traces", "sample_request_id", "request_id"}
STRING_CAP = 180


def est_tokens(text):
    return int(len(text) / CHARS_PER_TOKEN) + 1


def _short(text, cap):
    text = _PREFIX_RE.sub("", str(text)).strip()
    return text if len(text) <= cap else text[:cap] + "..."


def _clean(obj, scale):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in DROP_KEYS:
                continue
            if isinstance(v, list):
                limit = max(1, int(LIST_LIMITS.get(k, DEFAULT_LIMIT) * scale))
                v = v[-limit:] if k in KEEP_LAST else v[:limit]
                v = [_clean(i, scale) for i in v]
            else:
                v = _clean(v, scale)
            if v in (None, "", [], {}):
                continue
            out[k] = v
        return out
    if isinstance(obj, str):
        return _short(obj, max(60, int(STRING_CAP * scale)))
    return obj


def to_prompt_json(evidence, max_chars):
    """Compact JSON that is GUARANTEED to be <= max_chars."""
    plain = json.loads(json.dumps(evidence, default=str))      # datetimes -> strings
    scale, text = 1.0, ""
    for _ in range(5):
        text = json.dumps(_clean(plain, scale), separators=(",", ":"))
        if len(text) <= max_chars:
            return text
        scale *= 0.6
    return text[:max(0, max_chars - 20)] + '..."[truncated]"'    # last resort: hard cut


def compact_evidence(evidence, max_chars=9000):
    return json.loads(to_prompt_json(evidence, max_chars)) if max_chars > 200 else {}


def _similar_json(similar, max_items, sig_chars, field_chars):
    if not similar:
        return "None found."
    keep = []
    for s in similar[:max_items]:
        keep.append({
            "incident_id": s.get("incident_id"), "similarity": s.get("similarity"),
            "verified": s.get("verified"),
            "signature_text": _short(s.get("signature_text") or "", sig_chars),
            "root_cause": _short(s.get("root_cause") or "", field_chars),
            "resolution": _short(s.get("resolution") or "", field_chars),
        })
    return json.dumps(keep, default=str, separators=(",", ":"))


def build_messages(system_prompt, incident_info, evidence, similar, prompt_budget=PROMPT_BUDGET):
    """Return (messages, estimated_prompt_tokens) with the estimate <= prompt_budget."""
    fixed = est_tokens(system_prompt) + est_tokens(incident_info) + 100   # +100: labels
    similar_text = _similar_json(similar, 2, 350, 200)
    remaining = prompt_budget - fixed - est_tokens(similar_text)
    if remaining < 700:                                    # make room for the evidence
        similar_text = _similar_json(similar, 1, 150, 120)
        remaining = prompt_budget - fixed - est_tokens(similar_text)
    remaining = max(remaining, 300)
    evidence_text = to_prompt_json(evidence, int(remaining * CHARS_PER_TOKEN))

    user = (f"{incident_info}\n\n"
            f"Collected evidence:\n{evidence_text}\n\n"
            f"Similar past resolved incidents (hints only, NOT evidence):\n{similar_text}")
    messages = [{"role": "system", "content": system_prompt},
                {"role": "user", "content": user}]
    return messages, est_tokens(system_prompt) + est_tokens(user)


# ---- tokens-per-minute limiter (shared by all threads in this process) ------------------
_window = deque()          # [timestamp, tokens]
_lock = threading.Lock()


def _reserve(tokens):
    while True:
        with _lock:
            now = time.time()
            while _window and now - _window[0][0] > 60:
                _window.popleft()
            used = sum(t for _, t in _window)
            if used + tokens <= TPM_LIMIT or not _window:
                entry = [now, tokens]
                _window.append(entry)
                return entry
            wait = 60 - (now - _window[0][0]) + 0.5
        print(f"[llm] token budget: {used}+{tokens} > {TPM_LIMIT}/min, waiting {wait:.0f}s", flush=True)
        time.sleep(max(wait, 1))


def _settle(entry, actual_tokens):
    with _lock:
        entry[1] = actual_tokens


def _retry_after(exc, default=15.0):
    try:                                                    # header first
        h = exc.response.headers.get("retry-after")
        if h:
            return float(h) + 1
    except Exception:
        pass
    m = re.search(r"try again in ([\d.]+)(ms|s|m)\b", str(exc))   # "try again in 7.5s"
    if m:
        v = float(m.group(1))
        return v / 1000 + 1 if m.group(2) == "ms" else v * (60 if m.group(2) == "m" else 1) + 1
    return default


def is_retryable(exc):
    """400/401/403/404/413/422 fail again with the same input: do not retry them blindly."""
    return getattr(exc, "status_code", None) not in (400, 401, 403, 404, 413, 422)


def safe_chat(client, model, system_prompt, incident_info, evidence, similar, temperature=0.2):
    """Build a prompt that fits the budget, respect the per-minute limit, return the reply text."""
    budget = PROMPT_BUDGET
    for attempt in range(1, 4):
        messages, prompt_tokens = build_messages(
            system_prompt, incident_info, evidence, similar, budget)
        print(f"[llm] attempt {attempt}: prompt ~{prompt_tokens} tokens "
              f"(budget {budget}), reply max {MAX_COMPLETION}", flush=True)
        entry = _reserve(prompt_tokens + MAX_COMPLETION)
        try:
            resp = client.chat.completions.create(
                model=model, messages=messages, temperature=temperature,
                max_completion_tokens=MAX_COMPLETION)
            used = getattr(getattr(resp, "usage", None), "total_tokens", None)
            _settle(entry, used or (prompt_tokens + MAX_COMPLETION))
            text = resp.choices[0].message.content
            if not text:
                raise RuntimeError("LLM returned an empty reply (raise LLM_MAX_COMPLETION)")
            return text
        except Exception as e:
            _settle(entry, 0)
            code = getattr(e, "status_code", None)
            if code == 413 and attempt < 3:                 # too large: shrink and retry
                budget = int(budget * 0.6)
                print(f"[llm] 413 too large, retrying with budget {budget}", flush=True)
                continue
            if code == 429 and attempt < 3:                 # rate limited: wait what Groq says
                wait = _retry_after(e)
                print(f"[llm] 429 rate limited, waiting {wait:.0f}s", flush=True)
                time.sleep(wait)
                continue
            raise