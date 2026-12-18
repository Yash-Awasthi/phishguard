# A/B and adversarial evaluation

Date: 17 December 2026. Model: bundled `v1` after the model-integrity rework (61 features, scheme and `www.` excluded; test F1 0.9659). Data: held-out test split of the bundled 414,931-row snapshot, rebuilt with the same grouped split as training (62,604 rows). The earlier sweep on the 321,269-row snapshot (F1 0.9834) is superseded; see `docs/MODEL_AUDIT.md` for why that figure was inflated.

## Blend weight

`scripts/evaluate_variants.py` recomputes the held-out probabilities for each numeric/text blend weight, selects thresholds on the validation split and reports test metrics plus a probe set of ten ordinary benign login/account pages and five phishing samples.

| Numeric weight | Suspicious | Phishing | Validation F1 | Test F1 | Precision | Recall | FPR | FNR | Benign probe false positives |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0.20 | 0.22 | 0.47 | 0.9637 | 0.9629 | 0.9605 | 0.9652 | 3.84% | 3.48% | 8 |
| 0.30 | 0.23 | 0.48 | 0.9669 | 0.9650 | 0.9634 | 0.9666 | 3.55% | 3.34% | 8 |
| **0.40 (bundled)** | **0.22** | **0.47** | **0.9677** | **0.9659** | **0.9634** | **0.9685** | **3.56%** | **3.15%** | **8** |
| 0.50 | 0.24 | 0.49 | 0.9668 | 0.9648 | 0.9648 | 0.9648 | 3.40% | 3.52% | 7 |
| 0.60 | 0.23 | 0.48 | 0.9638 | 0.9621 | 0.9609 | 0.9632 | 3.79% | 3.68% | 6 |
| 0.70 | 0.21 | 0.46 | 0.9585 | 0.9567 | 0.9525 | 0.9610 | 4.64% | 3.90% | 6 |

The bundled weight of 0.4 gives the best validation and test F1 of the candidates (0.9677 and 0.9659) and the lowest false-negative rate (3.15%). Weights above 0.4 lower the false-positive rate slightly (0.50 reaches 3.40%) but cost recall and overall F1; weights below 0.4 lose F1. Eight of the ten ordinary benign probe pages are flagged at weight 0.4, unchanged from 0.3; those are the known deep-link false positives that the allow list handles.

## Popular-domain guard

The false positives are concentrated on popular domains: 317 of the 1,134 benign test pages blocked at `0.47` are under a Tranco top-10,000 domain, while 393 of the 29,823 blocked phishing pages are. The guard downgrades a block-level score on those domains to a warning unless a hard signal (IP host, punycode, brand lookalike, shortener) fired.

| Outcome on the test split | Without guard | With guard |
| --- | --- | --- |
| Benign pages blocked | 1,134 of 31,811 (3.56%) | 817 of 31,811 (2.57%) |
| Phishing pages blocked | 29,823 of 30,793 (96.85%) | 29,430 of 30,793 (95.57%) |
| Phishing pages receiving a warning | 970 | 1,363 |
| Benign pages receiving any warning or block | 2,843 | 2,843 |

The guard does not change the warning band, so risky-band recall is unchanged. It trades 393 block-level phishing verdicts for a 28% reduction in blocked benign pages, concentrated on sites staff use every day. `PHISHGUARD_POPULAR_DOMAIN_GUARD=0` restores model-only blocking.

## Adversarial suite

`tests/test_adversarial.py` covers malformed and hostile URLs (empty, wrong scheme, spaces, control characters, header injection, oversized input, protocol-relative), negation and boundary samples, bulk invalid-item handling with no partial history rows, allow list precedence when a domain is on both lists, CSV formula neutralisation, HTML escaping of stored notes, auth and role checks, model-version path traversal, console login lockout and reset, HSTS on HTTPS, production docs gating, popular-domain guard behaviour and hard-signal detection.

All cases pass in the current build. The guard expectation for `https://github.com/login` is a warning, not an allowance; the allow list is still the mechanism for a team that never wants a specific domain flagged.

## Threshold sweep

Run with `uv run python scripts/evaluate_variants.py --weights 0.2 0.3 0.4 0.5 0.6 0.7 --sweep-thresholds`. The phishing band was swept first, then the suspicious band at the validation-selected phishing threshold.

| Phishing threshold | Precision | Recall | F1 | FPR | Benign flagged | Phishing caught |
| --- | --- | --- | --- | --- | --- | --- |
| 0.45 | 0.9606 | 0.9703 | 0.9654 | 3.86% | 1,227 | 29,877 |
| 0.50 | 0.9667 | 0.9641 | 0.9654 | 3.22% | 1,024 | 29,688 |
| 0.55 | 0.9721 | 0.9566 | 0.9643 | 2.66% | 847 | 29,458 |
| 0.60 | 0.9765 | 0.9481 | 0.9621 | 2.21% | 702 | 29,195 |
| 0.65 | 0.9804 | 0.9376 | 0.9586 | 1.81% | 576 | 28,873 |

| Suspicious threshold | Phishing caught | Phishing missed | Benign warned | Benign risky share |
| --- | --- | --- | --- | --- |
| 0.18 | 30,538 | 255 | 3,418 | 10.74% |
| 0.22 | 30,468 | 325 | 2,843 | 8.94% |
| 0.26 | 30,392 | 401 | 2,394 | 7.53% |
| 0.30 | 30,303 | 490 | 2,049 | 6.44% |
| 0.35 | 30,191 | 602 | 1,705 | 5.36% |

The shipped phishing threshold of 0.47 sits at the top of the F1 curve (0.9659). A threshold of 0.50 matches the same F1 with slightly lower FPR (3.22% vs 3.56%) but lower recall; 0.55 to 0.65 trade further recall for precision and FPR. The shipped 0.47 keeps recall highest, since a missed phishing page is the costlier error at the shipped trade-off, and the popular-domain guard covers popular sites before blocking. The suspicious threshold 0.22 flags 8.94% of benign test URLs; raising it to 0.30 drops that to 6.44% but misses 165 more phishing pages. Both thresholds match the model metadata and the model card.
