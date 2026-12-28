# Evaluation results

## Detector
| faults_injected | incidents_opened | recall_% | precision_% | mttd_median_s | duplicate_incidents |
|---|---|---|---|---|---|
| 0 | 52 | - | 0.0 | - | 0 |

## Retriever (leave-one-out; relevant = same service + same fault type; same-fault siblings excluded)
| mode | Hit@5 | P@5 | R@5 | MRR | nDCG@5 | queries |
|---|---|---|---|---|---|---|
| vector | - | - | - | - | - | - |
| vector_any_service | - | - | - | - | - | - |
| token_overlap | - | - | - | - | - | - |

## LLM report quality
| variant | n | schema_valid_% | root_cause_acc_% | hallucination_% | groundedness_1to5 | solution_rel_1to5 | latency_p50_s | latency_p95_s | tokens_avg |
|---|---|---|---|---|---|---|---|---|---|
| no_retrieval | 0 | - | - | - | - | - | - | - | - |
| with_retrieval | 0 | - | - | - | - | - | - | - | - |

## Confidence calibration (with_retrieval)
| confidence | reports | accuracy_% |
|---|---|---|
| 0.0-0.5 | 0 | - |
| 0.5-0.8 | 0 | - |
| 0.8-1.0 | 0 | - |

Fault types with at least one wrong root cause: none

_Data is simulated. Labels come from the simulator's injected faults._