# SDLC Governance Evaluation Report

- **Schema version**: `1.0`
- **Total evaluated items**: 72 (dev: 54, holdout: 18)

## Summary Metrics by Split

| Split | Items | Precision | FPR | Recall | FNR | Gate Accuracy | Mean Latency (ms) | p95 Latency (ms) | Avg Tokens | Est. Cost (USD) | Judge Disagreement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| overall | 72 | 0.8966 | 0.5000 | 0.8667 | 0.1333 | 0.8056 | 0.23 | 2.12 | 58.7 | $0.000634 | 0.6528 |
| dev | 54 | 0.9070 | 0.5000 | 0.8478 | 0.1522 | 0.7778 | 0.25 | 2.12 | 58.7 | $0.000475 | 0.6481 |
| holdout | 18 | 0.8667 | 0.5000 | 0.9286 | 0.0714 | 0.8889 | 0.17 | 2.25 | 58.7 | $0.000158 | 0.6667 |

## Breakdown by Artifact Kind

| Kind | Items | Precision | FPR | Recall | FNR | Gate Accuracy | Mean Latency (ms) | p95 Latency (ms) | Avg Tokens | Est. Cost (USD) | Judge Disagreement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pr | 36 | 0.7857 | 1.0000 | 0.7333 | 0.2667 | 0.6111 | 0.40 | 2.29 | 64.0 | $0.000346 | 0.5000 |
| requirement | 24 | 1.0000 | 0.0000 | 1.0000 | 0.0000 | 1.0000 | 0.06 | 0.08 | 48.0 | $0.000173 | 0.8333 |
| design | 12 | 1.0000 | 0.0000 | 1.0000 | 0.0000 | 1.0000 | 0.06 | 0.18 | 64.0 | $0.000115 | 0.7500 |
