from pathlib import Path

from db import resolve_incident
from . import adapters
from .detector_eval import load_faults, match_incidents

# EDIT: one entry per fault_type your simulator writes
RESOLUTIONS = {
    "dependency_failure": ("A downstream dependency was refusing or timing out connections",
                           "Restored or failed over the dependency, then raised timeouts and retries"),
    "resource_exhaustion": ("The service ran out of memory, connections or disk",
                            "Freed or increased the exhausted resource and restarted the service"),
    "auth_failure_spike": ("A burst of failed logins or invalid tokens",
                           "Blocked the offending source and rotated the affected credentials"),
    "queue_backlog": ("Consumers fell behind and messages piled up in the queue",
                      "Scaled consumers and drained the dead-letter queue"),
}


def main():
    faults = load_faults(Path(__file__).parent / "ground_truth.jsonl")
    labels, _, _ = match_incidents(adapters.fetch_incidents(), faults)
    done = 0
    for iid, ft in labels.items():
        name = ft.replace("_", " ")
        rc, res = RESOLUTIONS.get(ft, (f"Injected fault: {name}", f"Applied the standard runbook for {name}"))
        done += bool(resolve_incident(iid, rc, res))
    print(f"resolved {done} of {len(labels)} labeled incidents")


if __name__ == "__main__":
    main()