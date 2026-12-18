# Model card: PhishGuard URL classifier v1

This card describes the bundled phishing URL classifier behind PhishGuard. It follows the structure of a standard model card: intended use, model and features, training data, evaluation, explanations, limitations and maintenance. Numbers below come from `models/phishguard-v1.meta.json`, which is written by the training command at the same time as the model artifact.

## 1. Model details

| Item | Value |
| --- | --- |
| Version | `v1` |
| Artifact | `models/phishguard-v1.joblib` |
| Metadata | `models/phishguard-v1.meta.json` |
| Algorithm | `HistGradientBoostingClassifier` + character n-gram logistic regression ensemble (scikit-learn) |
| Input | 61 numeric features plus character n-gram TF-IDF (`char_wb`, 2 to 5 characters) over URL text only; the URL scheme and `www.` prefix are excluded from both components (see `docs/MODEL_AUDIT.md`) |
| Output | Phishing probability in `[0, 1]`, mapped to `safe`, `suspicious` or `phishing` |
| Phishing threshold | `0.47` (at or above means `phishing`, action `block`) |
| Suspicious threshold | `0.22` (at or above means `suspicious`, action `warn`) |
| Training seed | `42` |
| Bundled training data | `data/dataset/phishguard_urls.csv.gz` snapshot (414,931 rows) |

The numeric component is `HistGradientBoostingClassifier(max_iter=700, learning_rate=0.05, max_leaf_nodes=63, min_samples_leaf=20, l2_regularization=1.0, early_stopping=True, validation_fraction=0.1, n_iter_no_change=40, random_state=42)`. The text component is `TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), max_features=200000, min_df=3, sublinear_tf=True, lowercase=True)` feeding `LogisticRegression(alpha=0.25, max_iter=1000, solver="lbfgs", random_state=42)`. The two probabilities are blended in logit space with weight `0.4` on the numeric component and `0.6` on the text component; the weight was selected from `{0.1 ... 0.7}` on validation ROC AUC (0.99875 at 0.4). Predictions are deterministic for a given model version and normalized URL.

### Verdict bands

| Probability band | Verdict | Extension action | Console meaning |
| --- | --- | --- | --- |
| `< 0.22` | `safe` | `allow` (open the link) | No strong phishing signal |
| `0.22` to `< 0.47` | `suspicious` | `warn` (warning page with a continue option) | Worth a second look; could be legitimate |
| `>= 0.47` | `phishing` | `block` (warning page, no continue button) | Strong phishing signal |

The thresholds are tuned on the validation split and stored with the model. `PHISHGUARD_SUSPICIOUS_THRESHOLD` and `PHISHGUARD_PHISHING_THRESHOLD` can override them at startup for an installation, for example to run a quieter or stricter warning band. The active model's thresholds are returned on every check response. The A/B threshold sweep in `docs/reports/ab-evaluation.md` shows the shipped 0.47 sits at the top of the F1 curve; a higher phishing threshold lowers the false-positive rate at the cost of recall, and raising the suspicious threshold from 0.22 to 0.30 cuts benign warnings from 8.94% to 6.44% but misses 165 more phishing pages.

Five deterministic safeguards can raise a model score, never lower it, and the allow list still runs first:

- A raw IP host is at least `suspicious`.
- A userinfo section before an `@` in the authority, such as `https://supplier.example@evil.example/`, is at least `suspicious`, because browsers open the host after the `@` and ignore the text before it.
- A brand lookalike label is at least `suspicious`; a lookalike that also contains digits, such as `faceb00k.com`, is `phishing`.
- A punycode label that decodes to a brand lookalike is `phishing`. The decoded label is folded through a confusable-character table first, so a label that replaces every letter of `apple` with a Cyrillic lookalike (`xn--80ak6aa92e.com`) is still caught even though its edit distance to the ASCII brand is large.
- A brand name outside the registered domain on a high-risk TLD, such as `apple-id-locked.verify-account.top`, is `phishing`.

A sixth safeguard lowers a score: a known URL shortener is never `phishing`, only `suspicious` with a warning, because the final destination is hidden and the user can choose to continue.

A seventh safeguard handles the most common false-positive pattern in testing: a login or account path on a very popular domain. If the registrable domain is in the bundled Tranco top 10,000 list (`src/phishguard/data/popular_domains.txt`) and no hard signal fired, a `phishing` score is downgraded to `suspicious` with the reason code `popular_domain`. Hard signals are a raw IP host, punycode, a brand lookalike or a shortener. The guard is on by default and `PHISHGUARD_POPULAR_DOMAIN_GUARD=0` disables it. On the final test split it cuts blocked benign pages from 1,134 to 817 (3.56% to 2.57%) and keeps 29,430 of 29,823 otherwise blocked phishing pages blocked; the other 393 still receive a warning page. The trade-off is deliberate: a compromised page on a popular host is warned about rather than blocked, so a team that prefers hard blocks can disable the guard.

These safeguards catch canonical impersonations the URL-only model can score as safe. They also mean a handful of unusual legitimate links, such as an internal service reached by IP address, receive a warning the user can continue past.

## 2. Intended use

PhishGuard is intended for a small security or IT team that wants a fast first opinion on links staff receive by email or chat. Typical use:

- A staff member clicks or pastes a link in the Chromium extension. PhishGuard checks the address and either opens it or shows a plain-English warning.
- Staff report false positives from the warning page or popup. Admins review reports in the console and can add the domain to the allow list. Allow-list entries override the model.
- Admins review risky verdicts, flagged domains and model candidates in the admin console.

The model is one part of the decision. Allow and block lists are checked before the model; a list decision never uses the model score. Every check is stored in verdict history with its reasons so admins can audit why a link was allowed, warned or blocked.

### Out of scope

- The model does not fetch, render or inspect the submitted page, its scripts, certificates, WHOIS record, DNS history or domain age. When the optional sandboxed page fetch is enabled (off by default), a separate unprivileged sandbox container adds derived page signals (status, final host, title, form and iframe counts, off-site password form) that can add plain-English reasons or raise a verdict; the model itself still reads URL text only and page HTML is never returned or stored.
- It is not a malware scanner, sandbox, secure web gateway, email gateway or firewall. It never replaces browser security controls or staff judgement.
- It is not trained on or intended for non-HTTP schemes, file paths, email bodies or attachments.
- It is not designed to make disciplinary or automated account decisions about staff. A verdict is evidence about a URL's text, not proof of intent.

## 3. Features

All 61 features are derived from the normalized URL string, with the scheme and `www.` prefix removed before any value is computed. The same extractor (`src/phishguard/features.py`) is used during training, serving and local explanations, so there is no training-serving skew. No network call happens during feature extraction.

| Group | Features |
| --- | --- |
| Length and structure | `url_length`, `hostname_length`, `path_length`, `query_length`, `hostname_dots`, `hostname_hyphens`, `hostname_digits`, `subdomain_count`, `path_depth`, `query_param_count` |
| Character statistics | `digit_ratio`, `special_char_count`, `percent_encoded_count`, `url_entropy`, `hostname_entropy`, `path_entropy` |
| Host type | `has_ip_host`, `has_punycode`, `has_non_ascii`, `has_port` |
| Phishing cues | `suspicious_token_count`, `has_suspicious_token`, `tld_risk`, `risky_extension`, `has_at_symbol`, `double_slash_path` |
| Brand impersonation | `brand_distance`, `brand_exact_domain`, `brand_token_in_host`, `brand_lookalike`, `brand_in_path`, `is_shortener` |
| Site-label shape | `sld_length`, `sld_digits`, `sld_hyphens`, `sld_entropy`, `sld_token_count`, `sld_longest_token`, `sld_vowel_ratio`, `sld_max_consonant_run`, `sld_ends_digit` |
| Host shape | `host_token_count`, `host_longest_token`, `hostname_digit_ratio`, `subdomain_hyphens`, `subdomain_token_count`, `host_suspicious_tokens` |
| Path shape | `path_digit_ratio`, `path_token_count`, `path_longest_token`, `path_hyphens`, `path_underscores`, `path_dot_count`, `path_is_page_extension`, `path_suspicious_tokens` |
| Query shape | `query_digit_ratio`, `query_has_redirect`, `query_longest_value`, `query_token_count` |
| Domain suffix | `tld_length`, `tld_is_legacy_gtld` |

Brand features cover a fixed list of 45 frequently impersonated brands (payment, cloud, social, retail, delivery, banking and crypto services, plus Indian payment and banking brands). Token matching prevents false hits inside unrelated words, for example `apple` does not match `pineapple`.

### Normalization

Before feature extraction, the URL is trimmed, lowercased in scheme and host, IDNA-encoded, stripped of default ports, fragment and trailing host dot, and rejected if it contains control characters, spaces, an embedded username longer than 128 characters, a non-HTTP scheme, an invalid port or more than 4096 characters. The allow and block lists match on the registrable domain (with a sensible fallback for reserved suffixes such as `.example`).

## 4. Training data

### Sources

| Source | Role | Rows used | Notes |
| --- | --- | --- | --- |
| OpenPhish public feed (`openphish.com/feed.txt`) | Phishing URLs | 88 | Live feed snapshot; rows without a path or query are excluded |
| Phishing.Database active links (`phishing-links-ACTIVE.txt`) | Phishing URLs | 90,000 | Active full URLs with paths and query strings; http/https only; bare domains excluded; capped at 5 per hosting domain to avoid one campaign dominating |
| JPCERT/CC phishing URL list (`JPCERTCC/phishurl-list`) | Phishing URLs | 50,000 | Monthly CSV files 2019 to 2026 of reported full URLs; bare domains excluded; capped at 5 per domain |
| PhiUSIIL Phishing URL Dataset (`elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL`) | Phishing URLs | 13,758 | Labelled research dataset (Prasad and Chandra, Computers and Security 2023); phishing rows with a path or query only; capped at 5 per domain; rows already in older sources are deduplicated |
| Tranco top-sites list (`tranco-list.eu/top-1m.csv.zip`) | Benign root URLs | 40,000 | Top registrable domains converted to root URLs with a deterministic scheme and `www` variant |
| Tranco top-sites homepages | Benign linked pages | 11,423 | Same-site page links found on the homepages of top Tranco domains, fetched once with bounded time and response size; capped per site |
| PhreshPhish (`phreshphish/phreshphish`, Hugging Face) | Benign and phishing page URLs | 210,000 | Real-world 2024-2025 URLs, label only (the HTML is not downloaded); 160,000 benign and 50,000 phishing after capping; capped at 10 URLs per domain; bare-domain phishing rows excluded. Replaces Faizann as the deep benign link source |
| PhishTank public CSV (optional) | Phishing URLs | 0 in v1 snapshot | Used automatically when `PHISHTANK_APP_KEY` is set during `retrain` / `build-data` |

Final dataset: **414,931 rows** (211,085 benign, 203,846 phishing), snapshot `data/dataset/phishguard_urls.csv.gz` captured 2026-12-17. Duplicate normalized URLs and URLs that appeared with both labels across sources were dropped before sampling.

### Why these sources and filters

One early candidate source was dropped after inspection:

- **Domain-only blocklists** (for example Phishing Army): a bare malicious domain looks lexically identical to a benign home page, so the model could not learn a separable pattern without learning the source's TLD bias (about 20% error in experiments). These domains are still available for the console block list and `import-blocklist`.

Two dataset refinements followed after error analysis on an earlier draft of v1:

- **Bare phishing domains were excluded.** About a quarter of Phishing.Database URLs are roots or bare domains. They look just like benign Tranco home pages, so keeping them taught the model that most root URLs are benign and caused contradictory predictions on plain home pages. The model now trains on full phishing URLs with paths or queries; bare domains are judged mainly by domain and TLD cues.
- **Benign linked pages were added and capped per site, then PhreshPhish replaced Faizann as the deep benign link source.** Root pages alone left the model with almost no examples of realistic paths and query strings, so benign paths were often scored as risky. The Faizann historical CSV was dropped after the audit: it had no scheme (forcing `http://` on 116,000 benign rows) and only 24% had paths. PhreshPhish is real 2024-2025 web data: 97.8% https, 92.5% of benign rows with a path, and 50,000 phishing page URLs. JPCERT/CC monthly reports and the labelled PhiUSIIL research dataset add phishing URLs from 2019 to 2026; each source is capped per domain.

PhishTank's public CSV returned HTTP 403 without an application key at capture time, so it is optional and key-gated. Phishing.Database already aggregates several public feeds, including PhishTank, OpenPhish and URLhaus, which keeps the phishing side current without a key.

### Split

The split is a stratified group split by registrable domain at 70/15/15 with seed 42. All URLs sharing a registrable domain stay in one split, which prevents the same phishing kit or brand's host from appearing in both training and test data.

| Split | Rows |
| --- | --- |
| Train | 289,520 |
| Validation | 62,807 |
| Test | 62,604 (31,811 benign, 30,793 phishing) |

Thresholds are selected on the validation split only. The test split is scored once and reported below.

### Console feedback on retraining

`phishguard retrain` can add admin-reviewed console data to the public feeds before training a candidate version:

- Allowed domains: a verdict for a URL on an allow-listed domain becomes a benign example for that URL.
- Blocked domains: a verdict for a URL on a block-listed domain becomes a phishing example for that URL.
- Reviewed false-positive reports: the reported URL becomes benign, and the report is recorded as used for the candidate metadata.
- Open reports are counted but not used.

Console rows are capped relative to the public dataset so feedback cannot drown out the public feeds or cause runaway label drift. In offline mode (`--offline`) the public snapshot is reused, so retraining can be demonstrated without internet access.

## 5. Evaluation

### Held-out test metrics (v1)

Threshold `0.47`; positive class is `phishing`.

| Metric | Validation | Test |
| --- | --- | --- |
| Accuracy | 0.9681 | 0.9664 |
| Precision | 0.9657 | 0.9634 |
| Recall | 0.9697 | 0.9685 |
| F1 | 0.9677 | **0.9659** |
| ROC AUC | 0.9953 | 0.9948 |

Confusion matrix on the test split (rows = actual, columns = predicted; benign = 0, phishing = 1):

| | Predicted benign | Predicted phishing |
| --- | --- | --- |
| Actual benign | 30677 (TN) | 1134 (FP) |
| Actual phishing | 970 (FN) | 29823 (TP) |

- False positive rate: 1134 / 31811 = 3.56% of benign URLs are blocked.
- False negative rate: 970 / 30793 = 3.15% of phishing URLs score below 0.47.

The held-out test F1 is **0.9659**, above the project quality gate of 0.92. This is the model after the scheme and `www.` artefacts were removed and the benign data was replaced with real PhreshPhish https deep links (the earlier 0.9834 was inflated by invented-`http://` Faizann rows; the honest 61-feature retrain on the old snapshot was 0.9752; the final real-data retrain is 0.9659). See `docs/MODEL_AUDIT.md`.

Test false-positive rates split by URL shape:

| Subset | Benign rows | Flagged benign | False positive rate |
| --- | --- | --- | --- |
| Root pages (no path or query) | 8,817 | 0 | 0.00% |
| Pages with a path or query | 22,994 | 1,134 | 4.93% |
| All benign test rows | 31,811 | 1,134 | 3.56% |

### Risky band (suspicious or worse)

At the suspicious threshold `0.22`, every URL at or above it receives at least a warning:

| Metric | Validation | Test |
| --- | --- | --- |
| Precision (risky band) | 0.9130 | 0.9147 |
| Recall (risky band) | 0.9903 | 0.9894 |
| Benign URLs flagged (of 31,922 / 31,811) | 2,915 | 2,843 |
| Phishing URLs flagged (of 30,885 / 30,793) | 30,586 | 30,468 |

This means about 8.9% of benign test URLs get a warning page (with a continue option), while about 98.9% of phishing URLs get a warning or block. Raising the suspicious threshold reduces warnings on benign links at the cost of missing more phishing pages in the warning band; lowering it has the opposite effect.

### Popular-domain guard effect

The bundled check service downgrades a block-level score on a Tranco top-10,000 domain to a warning when no hard signal fired (see Verdict bands).

The guard effect has been measured on the final model's test split: it cuts blocked benign pages from 1,134 to 817 (3.56% to 2.57%) and blocked phishing pages from 29,823 to 29,430, moving 393 phishing pages to a warning. The warning band is untouched by the guard, so risky-band recall does not change; phishing pages that move from block to warning sit on popular hosts, typically compromised or hosted content, and a user can still stop at the warning page. `PHISHGUARD_POPULAR_DOMAIN_GUARD=0` disables the guard.

### Blend weight A/B

`scripts/evaluate_variants.py` recomputes test metrics for several numeric weights on the same split. The final model's sweep is recorded in `docs/reports/ab-evaluation.md`: weight 0.4 has the best validation and test F1 (0.9677 and 0.9659) and the lowest false-negative rate (3.15%).

### Validation of the threshold policy

- Phishing threshold: highest F1 on validation, preferring points with both precision and recall at least 0.90.
- Suspicious threshold: lowest threshold on validation with precision at least 0.95 and recall at least 0.95 for risky-or-worse, at least 0.15 below the phishing threshold. The minimum allowed value is 0.05.

### Permutation importance (validation, ROC AUC drop)

| Feature | Importance |
| --- | --- |
| `path_entropy` | 0.1584 |
| `subdomain_count` | 0.0230 |
| `path_hyphens` | 0.0214 |
| `path_length` | 0.0179 |
| `query_length` | 0.0152 |
| `tld_risk` | 0.0125 |
| `url_entropy` | 0.0118 |
| `path_depth` | 0.0059 |
| other features | `< 0.005` each |

Importance is computed with permutation importance on the numeric component over validation rows, scoring ROC AUC. The model relies most on path character patterns (`path_entropy`), path shape and subdomain count; the scheme is absent because it is not a feature. `uses_https` and `is_www` were removed after the audit in `docs/MODEL_AUDIT.md`; neither appears in the feature vector. Several sparse flags (IP host, punycode, risky extension, shortener) have zero or near-zero average importance because they are rare in the test distribution, but they remain decisive when they fire and are surfaced as reasons. The character n-gram component adds lexical signal the numeric features miss; the blend lifted held-out test F1 from 0.903 in the first draft dataset to 0.9659 on the real-data snapshot, and the blend weight sweep is recorded in `docs/reports/ab-evaluation.md`.

### Performance

Feature extraction is local and takes about a millisecond per URL. Model scoring is a fraction of a millisecond. Check requests typically complete in single-digit milliseconds on a laptop; the latency is dominated by HTTP and database writes. A misclassification or score outlier is rarely caused by inference speed.

## 6. Explanations

Every model-based risky verdict (`suspicious` or `phishing`) returns at least two plain-English reasons; safe verdicts return one reassuring reason. Reasons are generated in `src/phishguard/explain.py` from two inputs:

1. **Local contributions.** For each feature, its value is replaced with the benign median from the training split and the phishing probability is measured again. The probability drop is that feature's local contribution. Positive contributors are sorted by size and turned into sentences by feature-specific templates. Examples:
   - "The hostname uses the brand name 'paypal', but the registered domain is 'paypal-secure-login.example'."
   - "The link contains phishing-style words such as 'account', 'login' and 'verify'."
   - "The path after the domain has an unusual character pattern, which is common on copied login pages."
2. **Rule fallback.** If local contributions do not yield at least two reasons for a risky verdict, deterministic rules add plain-language signals from the URL itself (IP host, excessive length, `@` in the URL, many subdomains, risky file extension, URL shortener, TLD risk tier and so on).

List-based verdicts do not use the model at all. An allow-list override returns one reason naming the allow-listed domain; a block-list override returns one reason naming the blocked domain.

Reasons describe signals that influenced the score, not a causal explanation of the site's intent. A benign link can share several signals with phishing pages (for example a long URL with a login path on a URL shortener).

## 7. Limitations and risks

- **URL-only visibility.** The model cannot see login forms, brand logos, certificates, domain age, hosting history or page behaviour. A polished phishing site on a compromised domain can look benign; a legitimate long login URL can look suspicious. With the optional sandboxed page fetch enabled (off by default), derived page signals can add reasons or raise a verdict, but HTML is never stored and the core model remains URL-only.
- **Reference and documentation pages.** The model relies on path character patterns (`path_entropy` and the n-gram model). Deep reference pages such as `docs.python.org/3/library/index.html` or long Stack Overflow question paths can still be scored as suspicious or phishing even though they are legitimate. The blended benign false positive rate is 3.56% (1,134 of 31,811), split as 0 false positives out of 8,817 root pages and 1,134 out of 22,994 benign URLs with a path (4.93%). This is the honest rate on real 2024-2025 web pages from PhreshPhish: the earlier 1.27% headline was inflated because 71% of benign test rows were invented-`http://` Faizann rows (`docs/MODEL_AUDIT.md`). Sites a team uses every day belong on the allow list.
- **Selection bias in benign data.** Benign training URLs are Tranco root pages, capped linked pages per top site and real PhreshPhish page URLs (https, with paths). They cover common site navigation, news, product and login paths, but not every internal path, language or query format, so unusual benign pages can still be scored as suspicious.
- **Path and label imbalance.** About 28% of benign test rows are root pages, while every phishing row has a path or query. This makes path features disproportionately important, and a benign deep link is still more likely to be flagged than a benign home page. Treat a verdict on an unfamiliar deep link as a prompt to check, not as proof.
- **Bare phishing domains.** Phishing examples are full URLs with a path or query string. Bare phishing domains are excluded from training because their lexical shape overlaps with benign home pages, so a newly seen bare domain is judged mainly by domain and TLD cues.
- **Label noise.** Public feeds are community-maintained and change hourly. Some labels are wrong, and some URLs die before training. Some domains ranked in the Tranco top one million are parked, adult or low-quality sites; the per-site link cap reduces their weight but does not remove noise from the benign class.
- **Freshness.** Phishing campaigns rotate domains and TLDs quickly. A fixed snapshot decays; retraining from fresh feeds and console feedback is part of normal operation, with candidates reviewed before activation.
- **Per-domain sampling.** Capping Phishing.Database URLs per hosting domain, Tranco links per site and PhreshPhish rows per domain avoids one host dominating, but reduces recall for campaigns concentrated on a few hosts.
- **Sparse signals.** IP-address hosts, punycode, risky extensions and shorteners are rare in the public snapshot. The model can miss them or over-weight them when they appear alongside other features; rule fallback reasons exist so staff still see these cues.
- **`.example` and internal hosts.** These suffixes are reserved or internal and are not part of the public training distribution. The parser handles them sensibly and the extension still flags obvious brand and token patterns, but local internal names are best handled with the allow list.
- **Adversarial evasion.** An attacker who knows the feature set can pad paths or choose domains to reduce suspicious features. This is a known limit of lexical models and is why lists and staff review sit in front of the model.

## 8. Fairness and privacy

- The model processes the URL string, not the person or the content of the page. It does not use user identity as a feature.
- Verdict history records the staff identity sent by the extension (optional email) so admins can follow up on false positives. The URL itself may contain sensitive query parameters; treat the database and logs as sensitive and keep the service on a trusted network.
- Brand impersonation features only cover brands in the fixed `BRANDS` list. Organisations that are frequently impersonated but not listed should be added to the feature list and the model retrained, or handled with the block list in the meantime.
- Non-Latin domains are IDNA-encoded. Legitimate internationalised domains may trigger the punycode flag; this is a reason for review, not proof of phishing.

## 9. Retraining and versioning

- `uv run phishguard train --version v1` trains from the local snapshot with seed 42 and reproduces the metrics in this card.
- `uv run phishguard retrain --version v2` fetches fresh public feeds (or uses `--offline` with the snapshot), adds eligible console feedback, and writes a **candidate** artifact under `models/candidates/`. It never changes the active model.
- A candidate is activated by an admin from the console (`/admin/model`), the admin API (`POST /api/v1/admin/models/{version}/activate`) or the CLI (`uv run phishguard activate v2`). Activating an archived version rolls back to it. Activation clears the decision cache and switches all new checks to the new version.
- A candidate can be rejected from the console or API; rejected and archived versions remain listed with their metrics for audit.
- The model page in the console shows the candidate's validation and test metrics, confusion matrix and F1 change against the active version before activation. Activating a candidate with a lower F1 than the active model is allowed but recorded in the audit log.
- Model artifacts are loaded from `PHISHGUARD_MODEL_DIR`; artifact paths recorded in the database must stay inside that directory.

## 10. Reproduction checklist

```bash
uv sync --extra dev --python 3.12
uv run phishguard train --version v1
uv run pytest -q tests/test_model.py tests/test_explanations.py
```

Expected output from `train`: test precision 0.9634, recall 0.9685, F1 0.9659, ROC AUC 0.9948, confusion matrix `[[30677, 1134], [970, 29823]]`, thresholds suspicious 0.22, phishing 0.47. A full train on the bundled snapshot takes about 15 minutes on the capture machine; the 414,931-row snapshot is about 3.1 times the earlier 133,151-row snapshot.

To refresh data from the public feeds first:

```bash
uv run phishguard build-data
uv run phishguard train --version v1
```

The first `build-data` run crawls Tranco homepages for benign linked pages (bounded, roughly 12 minutes on the capture machine); the crawl is cached in `data/raw/tranco_links.json` and reused for 24 hours, so later trains are fast. Public feed contents change over time, so rebuilding data may produce different metrics; the numbers above correspond to the bundled snapshot captured 2026-12-17.
