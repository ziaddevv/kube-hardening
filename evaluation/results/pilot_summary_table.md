# Phase 8C Pilot Statistical Summary

Paired pilot scenarios (`n=6`): N1_boutique_frontend, N3_incomplete_obs, N4_unauthorized_traffic, R1_inventory_reader, R2_pod_observer, R4_rare_worker

## Approach Comparison (Paired Pilot Scenarios)

| Approach | Runs | Valid | Failed | Abstained | Macro Precision | Macro Recall | Macro F1 | Micro F1 | Rare Pres. | Mean Latency (s) | Total Cost (USD) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `M1_deterministic` | 6 | 6 | 0 | 0 | 0.9697 | 0.8820 | 0.9115 | 0.9118 | 0.0000 | 0.00s | \$0.0000 |
| `M2_kubeguard_chain` | 6 | 0 | 0 | 4 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | N/A | 92.28s | \$0.9949 |
| `M3_argus_agent` | 6 | 4 | 0 | 2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 87.28s | \$1.4894 |
