import json, re
from pydantic import BaseModel, Field

# EDIT: must match the fault_type names your simulator writes
FAULT_TYPES = [
    "dependency_failure",
    "resource_exhaustion",
    "queue_backlog",
    "auth_failure_spike",
    "application_bug",
]

RESOLUTIONS = {
    "dependency_failure": ("A downstream dependency was refusing or timing out connections",
                           "Restored or failed over the dependency, then raised timeouts and retries"),
    "resource_exhaustion": ("The service ran out of memory, connections or disk",
                            "Freed or increased the exhausted resource and restarted the service"),
    "auth_failure_spike": ("A burst of failed logins or invalid tokens",
                           "Blocked the offending source and rotated the affected credentials"),
    "queue_backlog": ("Consumers fell behind and messages piled up in the queue",
                      "Scaled consumers and drained the dead-letter queue"),
    "application_bug": ("A code defect raised an unhandled exception after a release",
                        "Rolled back the release and fixed the failing handler"),
}


# Paste this into your summarizer prompt so the LLM returns checkable JSON
REPORT_JSON_INSTRUCTIONS = f"""Reply with ONLY a JSON object, no markdown, with exactly these keys:
{{"symptoms": str,
  "root_cause_category": one of {FAULT_TYPES},
  "root_cause": str,
  "solution": str,
  "evidence_log_ids": [ids of log lines you used, copied exactly from the evidence],
  "similar_incident_ids": [ids of past incidents you used, copied exactly; [] if none],
  "confidence": number between 0 and 1}}
Only cite ids that appear in the evidence you were given."""


class Report(BaseModel):
    symptoms: str
    root_cause_category: str
    root_cause: str
    solution: str
    evidence_log_ids: list[str] = []
    similar_incident_ids: list[str] = []
    confidence: float = Field(ge=0, le=1)


def _extract_json(raw: str) -> dict:
    raw = raw.strip()
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.M).strip()
    return json.loads(raw)


def check_report(raw, fetched_log_ids, retrieved_ids, truth_category):
    """Pure-code checks. No LLM cost."""
    res = {
        "schema_ok": False, "category_valid": False, "category_correct": False,
        "fake_log_citations": 0, "fake_incident_citations": 0,
        "has_evidence": False, "hallucinated": False,
        "confidence": None, "report": None,
    }
    try:
        data = _extract_json(raw)
        data["similar_incident_ids"] = [str(x) for x in data.get("similar_incident_ids", [])]
        data["evidence_log_ids"] = [str(x) for x in data.get("evidence_log_ids", [])]
        rep = Report(**data)
    except Exception:
        return res

    fetched = {str(x) for x in fetched_log_ids}
    retrieved = {str(x) for x in retrieved_ids}

    res["schema_ok"] = True
    res["report"] = rep.model_dump()
    res["confidence"] = rep.confidence
    res["category_valid"] = rep.root_cause_category in FAULT_TYPES
    res["category_correct"] = rep.root_cause_category == truth_category
    res["fake_log_citations"] = len(set(rep.evidence_log_ids) - fetched)
    res["fake_incident_citations"] = len(set(rep.similar_incident_ids) - retrieved)
    res["has_evidence"] = len(rep.evidence_log_ids) > 0
    res["hallucinated"] = (res["fake_log_citations"] + res["fake_incident_citations"]) > 0
    return res