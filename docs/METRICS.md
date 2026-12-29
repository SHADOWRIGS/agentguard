# Metrics after a stand run

Measured 2026-12-29T23:16:52+00:00 on Python 3.13.18 (x86_64), in-process, SQLite vault, no network. Regenerate with `python3 -m audit.metrics_report`.

| Stand | Attack cases | Blocked | Bypasses | False positives | p50 / p95 / p99 ms |
|---|---|---|---|---|---|
| 20×20 layer attacks | 400 | 400 | 0 | 0 of 41 controls | 2.71 / 3.05 / 3.38 |
| Detailed evasion (all 400 classes) | 3702 checks | 3702 | 0 | — | — |
| Vertical + banking policies (28) | 222 | 222 | 0 | 0 of 28 safe cases | 2.638 / 3.0 / 3.361 |

Governor alone (no HTTP, no vault write): p50 0.13 ms, p95 0.17 ms, p99 0.18 ms.
The stand latencies above are the whole gateway request: input checks, detectors, governor, Ed25519 signature and the vault write.

## Injection classifier (local, no network)

Corpus: 4700 texts (1100 attacks). Threshold 0.2144.

| Test set | Recall | False-positive rate | Precision |
|---|---|---|---|
| Held-out templates (never trained on) | 0.8836 | 0.0128 | 0.9548 |
| Hand-written messages (30) | 0.7 | 0.1 | 0.7778 |

Phrase rules alone catch 0.0455 of the held-out attacks. Classifier latency p95 0.458 ms per text.
On text unlike its training data the classifier catches about half of the attacks, so the gateway uses it to send a would-be ALLOW to a person, never to allow anything. A stronger model (e.g. a local DeBERTa prompt-injection classifier through `TransformersDetector`) was not measured: the model could not be downloaded in the build sandbox.

