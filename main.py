from typing import Optional
from langgraph.graph import StateGraph, END
from pydantic import BaseModel
from groq import Groq
from dotenv import load_dotenv
import os
import json
import sys
from datetime import datetime
from db import (fetch_evidence, parse_report, save_investigation_result,
                get_incident_embedding, find_similar_incidents)
from db import get_connection
from llm_evidence import safe_chat, is_retryable      # hard token budget for every LLM call
import threading
import queue
import time

_agent_q = queue.Queue()
_worker_started = False

load_dotenv()

client = Groq(api_key=os.getenv("GROQ_API_KEY"))
LLM_MODEL = os.getenv("LLM_MODEL", "openai/gpt-oss-20b")


# The AI suggestion is stored on the incident row in 5 columns, separate from the
# human-confirmed root_cause / resolution (the LLM only suggests).
AI_COLUMNS = ["ai_symptoms", "ai_root_cause", "ai_solution", "ai_evidence", "ai_confidence"]


def ensure_ai_columns():
    """Create the ai_* columns ONCE, at startup, and only if they are missing.

    ALTER TABLE takes an exclusive lock on `incidents` even when the column already
    exists, so it must never run while an incident is being handled (it waits for
    every open transaction and blocks the agent's last step).
    """
    with get_connection() as cur:
        cur.execute(
            """
            SELECT column_name FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'incidents'
              AND column_name = ANY(%s);
            """,
            (AI_COLUMNS,),
        )
        have = {r[0] for r in cur.fetchall()}
        missing = [c for c in AI_COLUMNS if c not in have]
        if missing:
            cur.execute("ALTER TABLE public.incidents " +
                        ", ".join(f"ADD COLUMN IF NOT EXISTS {c} text" for c in missing) + ";")


ensure_ai_columns()


# 1. State definition with report field added
class InvestigationState(BaseModel):
    incident_id: int
    service_name: str
    rule: str
    fingerprint: str
    started_at: datetime
    resolved_at: Optional[datetime] = None
    error_rate: Optional[float] = None
    new_error_type: Optional[str] = None
    similar_incidents: Optional[list] = None
    evidence: Optional[dict] = None
    report: Optional[str] = None  # the generated LLM report

    symptoms: Optional[str] = None
    root_cause: Optional[str] = None
    solution: Optional[str] = None
    evidence_summary: Optional[str] = None
    confidence: Optional[str] = None



class InvestigationOutput(BaseModel):
    symptoms: str = Field(min_length=5, max_length=1000)
    root_cause: str = Field(min_length=5, max_length=2000)
    solution: str = Field(min_length=5, max_length=2000)
    evidence: str = Field(min_length=5, max_length=3000)
    confidence: Literal["HIGH", "MEDIUM", "LOW"]


# First node: fetches evidence for ANY rule (db.fetch_evidence routes by rule)
def find_log(state: InvestigationState) -> dict:
    incident = {
        "incident_id": state.incident_id,
        "service": state.service_name,
        "rule": state.rule,
        "fingerprint": state.fingerprint,
        "started_at": state.started_at,
        "resolved_at": state.resolved_at,
    }

    evidence = fetch_evidence(incident)

    # one short line instead of dumping the whole evidence dict into the container logs
    if evidence:
        size = len(json.dumps(evidence, default=str))
        print(f"[agent] evidence collected for incident {state.incident_id}: {size} chars "
              f"(the LLM gets a compacted copy)")
    else:
        print(f"[agent] no evidence found for incident {state.incident_id}")

    return {"evidence": evidence}


SUMMARIZER_SYSTEM_PROMPT = """
You are the Report Agent of an AI Incident Copilot.

You receive:
- incident details (rule, service, timing)
- evidence collected from logs for THIS incident
- similar past resolved incidents, if any (hints only)

Your job is to create a SHORT incident report for THIS incident.

Rules:
- The evidence collected for this incident is the source of truth.
- Never invent logs, errors, timestamps, metrics, causes, or fixes.
- Clearly separate observed symptoms from the root cause.
- If the root cause cannot be established, say it is uncertain.
- If no specific solution can be confidently recommended, say so.
- Keep the report concise and technically useful.
- Do not mention internal tools, agents, prompts, vector databases, RAG, or system state.
- If "recent_changes" in the evidence is not empty, mention the change as a possible trigger, not as proven cause.

Similar past incidents:
- Each past incident has: incident_id, similarity (0 to 1), signature_text (the error
  templates seen then, <NUM>/<ID>/<IP> are placeholders), root_cause, resolution,
  and verified ("confirmed" = checked by a human, "inferred" = an earlier guess).
- They are hints, not evidence. Never treat a past cause or fix as fact for this incident.
- A past incident is relevant only if its signature_text describes the same kind of
  errors as the current evidence (same failing component and same error pattern).
  A high similarity score alone is not enough. If the errors differ, ignore it.
- If a relevant past incident AND the current evidence both point to the same cause:
  state that cause, mention the past incident, e.g. "Matches incident #12, which was
  caused by ...", and you may recommend the same fix, e.g. "The fix used in
  incident #12 was ...".
- If the current evidence does not support the past cause, do not present it as the
  root cause. Write "Unable to determine from available evidence." and then add one
  sentence, e.g. "A similar past incident (#12) was caused by ...". Do not present its fix as confirmed.
- Past incidents with verified "inferred" or similarity below 0.85 count as weaker hints.
- Never give HIGH confidence based on a past incident alone. HIGH needs strong
  support from the current evidence. A match with the past incident that is also
  supported by the current evidence can be MEDIUM or HIGH.
- If "None found." is given, or none are relevant, do not mention past incidents at all.
- Past incident ids may be mentioned; nothing else about how they were found.

Use exactly this format:

Incident Report

Symptoms:
<1-3 sentences describing the observed problem/symptoms>

Root cause:
<1-2 sentences explaining the identified cause, or "Unable to determine from available evidence">

Solution:
<1-3 actionable sentences describing the fix, or "No specific fix can be confidently recommended">

Evidence:
- <short evidence point>
- <short evidence point>
- <short evidence point>

Confidence:
<HIGH / MEDIUM / LOW>
"""


# Retriever Node

def find_similar(state: InvestigationState) -> dict:
    embedding, service_name = get_incident_embedding(state.incident_id)
    similar = find_similar_incidents(
        embedding, service_name, exclude_incident_id=state.incident_id
    )
    print(f"[agent] similar incidents found: {len(similar)}")
    return {"similar_incidents": similar}


# LLM node: the prompt is built inside safe_chat so it can never exceed the token budget
def summerize_llm(state: InvestigationState) -> dict:
    resolved = state.resolved_at.isoformat() if state.resolved_at else "still open"

    incident_info = (
        f"Incident ID: {state.incident_id}\n"
        f"Service: {state.service_name}\n"
        f"Rule triggered: {state.rule}\n"
        f"Started at: {state.started_at.isoformat()}\n"
        f"Resolved at: {resolved}\n"
        f"Error rate: {state.error_rate if state.error_rate is not None else 'n/a'}\n"
        f"New error type: {state.new_error_type or 'n/a'}"
    )

    text = safe_chat(
        client, LLM_MODEL,
        SUMMARIZER_SYSTEM_PROMPT, incident_info,
        state.evidence, state.similar_incidents,
    )
    p = parse_report(text)

    return {
        "report": text,
        "symptoms": p.get("symptoms"),
        "root_cause": p.get("root_cause"),
        "solution": p.get("solution"),
        "evidence_summary": p.get("evidence"),
        "confidence": p.get("confidence"),
    }


def save_report(state: InvestigationState) -> dict:
    save_investigation_result(
        state.incident_id,
        symptoms=state.symptoms,
        evidence=state.evidence_summary,
    )
    with get_connection() as cur:
        cur.execute(
            """
            UPDATE public.incidents
            SET ai_symptoms = %s,
                ai_root_cause = %s,
                ai_solution = %s,
                ai_evidence = %s,
                ai_confidence = %s
            WHERE id = %s;
            """,
            (state.symptoms, state.root_cause, state.solution,
             state.evidence_summary, state.confidence, state.incident_id),
        )
    return {}


# Graph Definition
graph = StateGraph(InvestigationState)

graph.add_node("find_log_node", find_log)
graph.add_node("find_similar_node", find_similar)
graph.add_node("summerize_llm_node", summerize_llm)
graph.add_node("save_report_node", save_report)

graph.set_entry_point("find_log_node")
graph.add_edge("find_log_node", "find_similar_node")
graph.add_edge("find_similar_node", "summerize_llm_node")
graph.add_edge("summerize_llm_node", "save_report_node")
graph.add_edge("save_report_node", END)

app = graph.compile()


def load_state(incident_id: int) -> InvestigationState:
    """Builds the state from the incidents table, so nothing is typed by hand."""
    with get_connection() as cur:
        cur.execute(
            """
            SELECT s.name, i.rule, i.fingerprint, i.started_at, i.resolved_at
            FROM public.incidents i JOIN public.services s ON s.id = i.service_id
            WHERE i.id = %s;
            """,
            (incident_id,),
        )
        name, rule, fp, started_at, resolved_at = cur.fetchone()
    return InvestigationState(
        incident_id=incident_id, service_name=name, rule=rule,
        fingerprint=fp, started_at=started_at, resolved_at=resolved_at,
    )


def investigate(incident_id: int) -> dict:
    return app.invoke(load_state(incident_id))


def _agent_worker():
    while True:
        alert = _agent_q.get()
        incident_id = alert["incident_id"]
        for attempt in range(1, 4):
            try:
                print(f"\n[agent] investigating incident {incident_id} "
                      f"({alert['service_name']}/{alert['rule']}), attempt {attempt} ...")
                final = investigate(incident_id)
                print(f"\n===== INCIDENT REPORT (incident {incident_id}) =====\n"
                      f"{final['report']}\n=====\n")
                break
            except Exception as e:
                print(f"[agent] incident {incident_id} attempt {attempt} failed: {e}")
                if not is_retryable(e):       # 413 / 400 / 401 ... fail again with the same input
                    print(f"[agent] incident {incident_id}: not retrying this error")
                    break
                time.sleep(20 * attempt)      # wait longer after every failure
        time.sleep(3)                          # small gap between incidents


def handle_incident_opened(alert: dict):
    """Called when an incident opens. Puts it in a queue; ONE worker investigates them in order."""
    global _worker_started
    if not _worker_started:
        _worker_started = True
        threading.Thread(target=_agent_worker, daemon=True, name="agent").start()
    _agent_q.put(alert)


if __name__ == "__main__":          # python main.py <incident_id>  -> test one incident by hand
    incident_id = int(sys.argv[1]) if len(sys.argv) > 1 else 1161
    final_state = investigate(incident_id)
    print(final_state["report"])



# from typing import Optional, Dict, Any
# from langgraph.graph import StateGraph, END
# from pydantic import BaseModel
# from groq import Groq
# from dotenv import load_dotenv
# import os
# import re
# import json
# from datetime import datetime
# from db import (fetch_evidence, parse_report, save_investigation_result,
#                 get_incident_embedding, find_similar_incidents)
# from db import get_connection
# import threading
# import queue
# import time

# _agent_q = queue.Queue()
# _worker_started = False

# load_dotenv()

# client = Groq(api_key=os.getenv("GROQ_API_KEY"))


# # The AI suggestion is stored on the incident row in 5 columns, separate from the
# # human-confirmed root_cause / resolution (the LLM only suggests).
# AI_COLUMNS = ["ai_symptoms", "ai_root_cause", "ai_solution", "ai_evidence", "ai_confidence"]


# def ensure_ai_columns():
#     """Create the ai_* columns ONCE, at startup, and only if they are missing.

#     ALTER TABLE takes an exclusive lock on `incidents` even when the column already
#     exists, so it must never run while an incident is being handled (it waits for
#     every open transaction and blocks the agent's last step).
#     """
#     with get_connection() as cur:
#         cur.execute(
#             """
#             SELECT column_name FROM information_schema.columns
#             WHERE table_schema = 'public' AND table_name = 'incidents'
#               AND column_name = ANY(%s);
#             """,
#             (AI_COLUMNS,),
#         )
#         have = {r[0] for r in cur.fetchall()}
#         missing = [c for c in AI_COLUMNS if c not in have]
#         if missing:
#             cur.execute("ALTER TABLE public.incidents " +
#                         ", ".join(f"ADD COLUMN IF NOT EXISTS {c} text" for c in missing) + ";")


# ensure_ai_columns()


# # 1. State definition with report field added
# class InvestigationState(BaseModel):
#     incident_id: int
#     service_name: str
#     rule: str
#     fingerprint: str
#     started_at: datetime
#     resolved_at: Optional[datetime] = None
#     error_rate: Optional[float] = None
#     new_error_type: Optional[str] = None
#     similar_incidents: Optional[list] = None
#     evidence: Optional[dict] = None
#     report: Optional[str] = None  # Added field to store the generated LLM report


#     symptoms: Optional[str] = None
#     root_cause: Optional[str] = None
#     solution: Optional[str] = None
#     evidence_summary: Optional[str] = None
#     confidence: Optional[str] = None






# # First node: fetches evidence for ANY rule (db.fetch_evidence routes by rule)
# def find_log(state: InvestigationState) -> dict:
#     incident = {
#         "incident_id": state.incident_id,
#         "service": state.service_name,
#         "rule": state.rule,
#         "fingerprint": state.fingerprint,
#         "started_at": state.started_at,
#         "resolved_at": state.resolved_at,
        
#     }

#     evidence = fetch_evidence(incident)

#     if evidence:
#         print (evidence)

#     else:

#         print ("Nothing")

#     return {"evidence": evidence}


# SUMMARIZER_SYSTEM_PROMPT = """
# You are the Report Agent of an AI Incident Copilot.

# You receive:
# - incident details (rule, service, timing)
# - evidence collected from logs for THIS incident
# - similar past resolved incidents, if any (hints only)

# Your job is to create a SHORT incident report for THIS incident.

# Rules:
# - The evidence collected for this incident is the source of truth.
# - Never invent logs, errors, timestamps, metrics, causes, or fixes.
# - Clearly separate observed symptoms from the root cause.
# - If the root cause cannot be established, say it is uncertain.
# - If no specific solution can be confidently recommended, say so.
# - Keep the report concise and technically useful.
# - Do not mention internal tools, agents, prompts, vector databases, RAG, or system state.
# - If "recent_changes" in the evidence is not empty, mention the change as a possible trigger, not as proven cause.

# Similar past incidents:
# - Each past incident has: incident_id, similarity (0 to 1), signature_text (the error
#   templates seen then, <NUM>/<ID>/<IP> are placeholders), root_cause, resolution,
#   and verified ("confirmed" = checked by a human, "inferred" = an earlier guess).
# - They are hints, not evidence. Never treat a past cause or fix as fact for this incident.
# - A past incident is relevant only if its signature_text describes the same kind of
#   errors as the current evidence (same failing component and same error pattern).
#   A high similarity score alone is not enough. If the errors differ, ignore it.
# - If a relevant past incident AND the current evidence both point to the same cause:
#   state that cause, mention the past incident, e.g. "Matches incident #12, which was
#   caused by ...", and you may recommend the same fix, e.g. "The fix used in
#   incident #12 was ...".
# - If the current evidence does not support the past cause, do not present it as the
#   root cause. Write "Unable to determine from available evidence." and then add one
#   sentence, e.g. "A similar past incident (#12) was caused by ...". Do not present its fix as confirmed.
# - Past incidents with verified "inferred" or similarity below 0.85 count as weaker hints.
# - Never give HIGH confidence based on a past incident alone. HIGH needs strong
#   support from the current evidence. A match with the past incident that is also
#   supported by the current evidence can be MEDIUM or HIGH.
# - If "None found." is given, or none are relevant, do not mention past incidents at all.
# - Past incident ids may be mentioned; nothing else about how they were found.

# Use exactly this format:

# Incident Report

# Symptoms:
# <1-3 sentences describing the observed problem/symptoms>

# Root cause:
# <1-2 sentences explaining the identified cause, or "Unable to determine from available evidence">

# Solution:
# <1-3 actionable sentences describing the fix, or "No specific fix can be confidently recommended">

# Evidence:
# - <short evidence point>
# - <short evidence point>
# - <short evidence point>

# Confidence:
# <HIGH / MEDIUM / LOW>
# """


# # Retriver Node

# def find_similar(state: InvestigationState) -> dict:
#     embedding, service_name = get_incident_embedding(state.incident_id)
#     similar = find_similar_incidents(
#         embedding, service_name, exclude_incident_id=state.incident_id
#     )
#     print(f"similar incidents found: {len(similar)}")
#     return {"similar_incidents": similar}




# # 2. Fixed node signature: accepts only `state` and returns a dict state update
# def summerize_llm(state: InvestigationState) -> dict:
#     logs = state.evidence  # Extract evidence directly from graph state
#     resolved = state.resolved_at.isoformat() if state.resolved_at else "still open"

#     incident_info = (
#         f"Incident ID: {state.incident_id}\n"
#         f"Service: {state.service_name}\n"
#         f"Rule triggered: {state.rule}\n"
#         f"Started at: {state.started_at.isoformat()}\n"
#         f"Resolved at: {resolved}\n"
#         f"Error rate: {state.error_rate if state.error_rate is not None else 'n/a'}\n"
#         f"New error type: {state.new_error_type or 'n/a'}"
#     )

#     similar = state.similar_incidents
#     similar_text = json.dumps(similar, default=str, indent=2) if similar else "None found."

#     messages = [
#         {"role": "system", "content": SUMMARIZER_SYSTEM_PROMPT},
#         {
#             "role": "user",
#             "content": (
#                 f"{incident_info}\n\n"
#                 f"Collected evidence:\n{json.dumps(logs, default=str, indent=2)}\n\n"
#                 f"Similar past resolved incidents (hints only, NOT evidence):\n{similar_text}"
#             ),
#         },
#     ]

#     response = client.chat.completions.create(
#         model="openai/gpt-oss-20b",
#         messages=messages,
#         temperature=0.2,
#     )

#     text = response.choices[0].message.content
#     p = parse_report(text)
    


#     return {
#         "report": text,
#         "symptoms": p.get("symptoms"),
#         "root_cause": p.get("root_cause"),
#         "solution": p.get("solution"),
#         "evidence_summary": p.get("evidence"),
#         "confidence": p.get("confidence"),
#     }



# def save_report(state: InvestigationState) -> dict:
#     save_investigation_result(
#         state.incident_id,
#         symptoms=state.symptoms,
#         evidence=state.evidence_summary,
#     )
#     with get_connection() as cur:
#         cur.execute(
#             """
#             UPDATE public.incidents
#             SET ai_symptoms = %s,
#                 ai_root_cause = %s,
#                 ai_solution = %s,
#                 ai_evidence = %s,
#                 ai_confidence = %s
#             WHERE id = %s;
#             """,
#             (state.symptoms, state.root_cause, state.solution,
#              state.evidence_summary, state.confidence, state.incident_id),
#         )
#     return {}

# # Graph Definition
# graph = StateGraph(InvestigationState)

# graph.add_node("find_log_node", find_log)
# graph.add_node("find_similar_node", find_similar)
# graph.add_node("summerize_llm_node", summerize_llm)
# graph.add_node("save_report_node",save_report)

# graph.set_entry_point("find_log_node")
# graph.add_edge("find_log_node", "find_similar_node")
# graph.add_edge("find_similar_node", "summerize_llm_node")
# graph.add_edge("summerize_llm_node", "save_report_node")
# graph.add_edge("save_report_node", END)

# app = graph.compile()




# def load_state(incident_id: int) -> InvestigationState:
#     """Builds the state from the incidents table, so nothing is typed by hand."""
#     with get_connection() as cur:
#         cur.execute(
#             """
#             SELECT s.name, i.rule, i.fingerprint, i.started_at, i.resolved_at
#             FROM public.incidents i JOIN public.services s ON s.id = i.service_id
#             WHERE i.id = %s;
#             """,
#             (incident_id,),
#         )
#         name, rule, fp, started_at, resolved_at = cur.fetchone()
#     return InvestigationState(
#         incident_id=incident_id, service_name=name, rule=rule,
#         fingerprint=fp, started_at=started_at, resolved_at=resolved_at,
#     )


# def investigate(incident_id: int) -> dict:
#     return app.invoke(load_state(incident_id))


# def _agent_worker():
#     while True:
#         alert = _agent_q.get()
#         incident_id = alert["incident_id"]
#         for attempt in range(1, 4):
#             try:
#                 print(f"\n[agent] investigating incident {incident_id} "
#                       f"({alert['service_name']}/{alert['rule']}), attempt {attempt} ...")
#                 final = investigate(incident_id)
#                 print(f"\n===== INCIDENT REPORT (incident {incident_id}) =====\n"
#                       f"{final['report']}\n=====\n")
#                 break
#             except Exception as e:
#                 print(f"[agent] incident {incident_id} attempt {attempt} failed: {e}")
#                 time.sleep(20 * attempt)      # wait longer after every failure
#         time.sleep(3)                          # small gap between incidents


# def handle_incident_opened(alert: dict):
#     """Called when an incident opens. Puts it in a queue; ONE worker investigates them in order."""
#     global _worker_started
#     if not _worker_started:
#         _worker_started = True
#         threading.Thread(target=_agent_worker, daemon=True, name="agent").start()
#     _agent_q.put(alert)


# # def handle_incident_opened(alert: dict):
# #     """Called by console.py when an incident opens. Runs in a background thread
# #     so the console doesn't freeze while the LLM works."""
# #     incident_id = alert["incident_id"]

# #     def run():
# #         try:
# #             print(f"\n[agent] investigating incident {incident_id} "
# #                   f"({alert['service_name']}/{alert['rule']}) ...")
# #             final = investigate(incident_id)
# #             print(f"\n===== INCIDENT REPORT (incident {incident_id}) =====\n"
# #                   f"{final['report']}\n=====\n")
# #         except Exception as e:
# #             print(f"\n[agent] investigation of incident {incident_id} failed: {e}\n")

# #     threading.Thread(target=run, daemon=True).start()


# if __name__ == "__main__":          # python agent.py -> test one incident by hand
#     final_state = investigate(1161)
#     print(final_state["report"])