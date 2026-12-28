import json, os, re
from groq import Groq

# Use a LARGER/different model than the one that writes the reports
JUDGE_MODEL = os.getenv("JUDGE_MODEL", "openai/gpt-oss-120b")
_client = None

PROMPT = """You are grading an incident report written by an AI.
TRUE FAULT: {truth}

EVIDENCE LOGS THE AI SAW:
{logs}

SIMILAR PAST INCIDENTS THE AI SAW:
{similar}

REPORT:
{report}

Score strictly. Return JSON only:
{{"groundedness": <1-5, 5 = every claim supported by the evidence above>,
  "solution_relevant": <1-5, 5 = the fix clearly addresses the true fault>,
  "unsupported_claims": [<short strings>],
  "reason": "<one sentence>"}}"""


def judge(truth, logs_text, similar_text, report: dict):
    global _client
    if _client is None:
        _client = Groq(api_key=os.environ["GROQ_API_KEY"])
    prompt = PROMPT.format(
        truth=truth, logs=logs_text[:6000],
        similar=similar_text[:3000] or "(none)",
        report=json.dumps(report, indent=2),
    )
    try:
        r = _client.chat.completions.create(
            model=JUDGE_MODEL, temperature=0,
            messages=[{"role": "user", "content": prompt}],
        )
        txt = r.choices[0].message.content
        m = re.search(r"\{.*\}", txt, re.S)
        return json.loads(m.group(0)) if m else None
    except Exception as e:
        print("judge failed:", e)
        return None