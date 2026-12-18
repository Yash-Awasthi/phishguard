# Model integrity audit

Date: 17 December 2026. Scope: bundled v1 model (`models/phishguard-v1.joblib`) and the 321,269-row snapshot (`data/dataset/phishguard_urls.csv.gz`). Every number below was measured on that snapshot and model; probes are single-URL scores through the classifier's own feature and text pipeline.

## What the model is

Two components blended in logit space (`src/phishguard/training.py:1339-1388`):

- Numeric: `HistGradientBoostingClassifier` on 63 engineered URL features (`src/phishguard/features.py:25-89`).
- Text: `TfidfVectorizer(analyzer="char_wb", ngram_range=(2,5), max_features=200000)` into `LogisticRegression(alpha=0.25)`.
- Blend weight 0.4 numeric / 0.6 text; thresholds 0.27 suspicious, 0.59 phishing.
- Split: stratified group split by registrable domain, 70/15/15.

Component F1 on the held-out test split: numeric only 0.9632, text only 0.9732, blended 0.9834. The blend adds real value; the problem is what both components are allowed to see.

## Finding 1: the scheme is a dataset format artefact

- The Faizann benign CSV has no scheme on 419,550 of 420,464 rows, and `_parse_faizann_benign` prepends `http://` to every usable row (`src/phishguard/training.py:776-777`). That forces 116,000 benign training rows (the largest benign source) to `http://` by code, not by what the web serves.
- Tranco roots get a hash-invented scheme, 25% `http` (`_tranco_url`, `src/phishguard/training.py:203-207`).
- Result in the snapshot: benign 24.7% https, phishing 77.2% https.
- `uses_https` is the second-highest permutation importance feature (0.0606) in `models/phishguard-v1.meta.json`.
- Flipping only the scheme moves real benign URLs by up to 0.65 probability:

| URL | https score | http score |
| --- | --- | --- |
| `docs.python.org/3/library/index.html` | 0.714 | 0.061 |
| `github.com/torvalds/linux/blob/master/README` | 0.691 | 0.087 |
| `stackoverflow.com/questions/12345678/how-do-i-do-x` | 0.660 | 0.042 |
| `www.reddit.com/r/cybersecurity/comments/abcdef/ask_me_anything/` | 0.066 | 0.403 |

## Finding 2: `www.` is a source fingerprint

- Share of rows whose host starts with `www.`: Faizann benign 0.0%, Tranco roots 25.1%, Tranco linked pages 59.2%, phishing feeds 10.2-18.7%.
- `is_www` is the third-highest numeric feature (0.0123).

## Finding 3: benign true-negative rate depends on which feed a row came from

Per-source flag rates on the held-out test split at the shipped thresholds:

| Source | Rows | Flagged | Rate |
| --- | --- | --- | --- |
| `tranco` (root pages) | 5,985 | 0 | 0.00% |
| `faizann_benign` (invented `http://`) | 18,898 | 65 | 0.34% |
| `tranco_links` (real https deep links) | 1,735 | 272 | 15.68% |

The headline 1.27% benign false-positive rate is the weighted average of rows that are mostly invented-scheme `http://` links. On the https-only slice the benign flag rate is 4.35% (271 of 6,237). Excluding Faizann rows, the benign flag rate is 3.52% (272 of 7,720). On the live Tranco crawl links it is 15.68%.

Phishing detection on the same split is genuinely high: per-source caught rates 98.56% (JPCERT), 98.31% (Phishing.Database), 95.72% (PhiUSIIL), 92.00% (OpenPhish, 25 rows).

## Finding 4: ordinary benign https URLs score as phishing

| URL | Score | Verdict |
| --- | --- | --- |
| `login.microsoftonline.com/common/oauth2/v2.0/authorize?...` | 0.953 | phishing |
| `accounts.google.com/signin/v2/identifier?...` | 0.952 | phishing |
| `cloudflare.com/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=8a3f` | 0.901 | phishing |
| `docs.python.org/3/library/index.html` | 0.714 | phishing |
| `github.com/torvalds/linux/blob/master/README` | 0.691 | phishing |
| `stackoverflow.com/questions/12345678/how-do-i-do-x` | 0.660 | phishing |
| `www.amazon.com/gp/aw/d/B08N5WRWNW/ref=psdc_123_t1_B07FZ8S74R` | 0.560 | suspicious |
| `www.bankofamerica.com/online-banking/sign-in/` | 0.504 | suspicious |
| `www.dropbox.com/s/abcdef123456/my-document-final-v2.pdf?dl=0` | 0.558 | suspicious |

Some of these are popular domains covered by the popular-domain guard at runtime, but the guard only downgrades phishing to suspicious; a deep link on an ordinary domain still warns.

## Finding 5: path templates partly encode the source

Frequent path prefixes: benign `()`, `index.php/`, `sports/m`, `showthread.php/`, `cgi/bin/`; phishing `wp/content/`, `jp/`, `login.php/`, `wp/admin/`. The character n-gram model can key on feeder-specific path vocabulary rather than structural phishing cues.

## Experiment: cleaned features on the same split

Same 321,269-row snapshot, same domain-grouped split, same model family (HistGradientBoosting + char n-gram logistic regression, blend weight chosen on validation AUC, threshold chosen on validation F1). The "cleaned" run removes `uses_https` and `is_www` from the numeric vector (63 to 61 features) and strips the scheme and `www.` prefix from the text input.

| Run | Features | Test F1 | Precision | Recall | AUC | Threshold | `tranco_links` benign flagged | `faizann` benign flagged | https-only benign flagged | phishing caught (https-only) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | 63, raw text | 0.9832 | 0.9856 | 0.9808 | 0.9986 | 0.60 | 15.62% (271/1,735) | 0.32% (61/18,898) | 4.33% (270/6,237) | 99.14% |
| Cleaned | 61, scheme-stripped text | 0.9751 | 0.9798 | 0.9704 | 0.9974 | 0.63 | 10.66% (185/1,735) | 1.47% (278/18,898) | 2.97% (185/6,237) | 97.12% |
| Cleaned, logistic regression | 61, scheme-stripped text | 0.9697 | 0.9711 | 0.9683 | 0.9961 | 0.57 | 19.54% (339/1,735) | 1.65% (312/18,898) | 5.63% (351/6,237) | 97.26% |
| Cleaned, ExtraTrees | 61, scheme-stripped text | 0.9804 | 0.9811 | 0.9797 | 0.9983 | 0.57 | 18.67% (324/1,735) | 0.59% (112/18,898) | 5.19% (324/6,237) | 99.20% |

Reading the table:

- The cleaned model still clears the 0.92 F1 gate comfortably (0.9751), so the task is genuinely learnable from URL structure without the scheme or `www.` clues.
- Removing the shortcuts cuts false positives on the links that matter most, real https deep links on popular sites: 15.62% to 10.66% flagged, and the https-only benign flagged share falls 4.33% to 2.97%, at a cost of about 0.8 points of F1 and 2 points of https phishing recall.
- The `faizann` flag rate rises because those rows were previously the easiest negatives in the dataset (forced `http://`, no `www.`). That is the honest cost of stopping the model from exploiting the feed format, and it confirms the baseline's headline number was flattered by those rows.

Next experiments queued: logistic regression and ExtraTrees on the cleaned 61 features, then a dataset rebuild that stops inventing schemes, then retraining and threshold selection on the cleaned validation split.

## Cleaned retrain on the old snapshot (17 December 2026, superseded)

The decisions above were applied to the codebase and the bundled v1 model was retrained on the same snapshot with the cleaned pipeline:

- `src/phishguard/features.py`: `uses_https` and `is_www` removed (61 features); every string-derived count now uses `model_text()`, which strips the scheme and a leading `www.`; `FeatureSet.text()` feeds the character n-gram model.
- `src/phishguard/training.py`: `_feature_matrix` uses `features.text()`; `_tranco_url` returns a fixed `https://{domain}/`; `_parse_faizann_benign` prefixes scheme-less rows with `https://` (the old snapshot rows keep their stored `http://`, but the scheme and `www.` are no longer inputs to either component).
- `src/phishguard/explain.py`: `uses_https` template and `is_www` branch removed.
- `src/phishguard/ml.py`: text prediction uses `features.text()`.

Retrained v1 (same 321,269-row snapshot, same domain split, 61 features, scheme-stripped text):

| Metric | Value |
| --- | --- |
| Accuracy | 0.9770 |
| Precision | 0.9793 |
| Recall | 0.9711 |
| F1 | 0.9752 |
| ROC AUC | 0.9974 |
| False positive rate | 1.78% (475 of 26,618) |
| False negative rate | 2.89% (668 of 23,127) |
| Thresholds | 0.45 suspicious, 0.63 phishing |
| Blend weight | 0.4 numeric (validation AUC 0.99731) |
| Confusion matrix | `[[26143, 475], [668, 22459]]` |

Top permutation importance after retraining: `path_entropy` 0.1256, `path_longest_token` 0.0185, `tld_is_legacy_gtld` 0.0173, `path_hyphens` 0.0120, `suspicious_token_count` 0.0100. The scheme and `www.` are absent from the feature list and the importances.

This intermediate cleaned retrain scored F1 0.9752 on the old snapshot, against the 0.92 gate. It was superseded by the real-data rework below: the bundled `models/phishguard-v1.joblib` and `models/phishguard-v1.meta.json` come from the final retrain on the real-data snapshot and score F1 0.9659.

## Real-data rework: PhreshPhish replaces Faizann (17 December 2026)

The decisions above were then applied to the data itself. The Faizann source was dropped and PhreshPhish (`phreshphish/phreshphish`, CC BY 4.0) was added:

- Why: Faizann had no scheme on 419,550 of 420,464 rows and only about 24% of its benign rows had a path; 116,000 of the 167,423 benign rows of the old snapshot came from it. PhreshPhish is real 2024-2025 web data: 97.8% https benign, 92.5% of benign rows with a path, plus 298k phishing page URLs. URL-only CSV exports of the train and test splits were made with HTTP range reads (only the `url`, `label`, `date`, `target`, `lang` columns, not the 36 GB of HTML): 498,255 train rows and 168,060 test rows.
- Parser: `_parse_phreshphish` in `src/phishguard/training.py` reads `data/raw/phreshphish_test.csv` and `phreshphish_train.csv` (columns `url,label,...`), keeps both classes, excludes bare-domain phishing rows to match the other feed parsers, caps rows at 10 per registered domain, and only adds phishing domains to the exclusion set used by benign sources.
- Caps: `TARGET_PHRESH_BENIGN = 160000`, `TARGET_PHRESH_PHISHING = 50000`, both filled in the final snapshot (160,000 benign + 50,000 phishing rows).
- `_parse_faizann_benign`, `_tranco_domain_set`, `TARGET_FAIZANN_BENIGN` and `MAX_FAIZANN_PER_DOMAIN` were removed from `src/phishguard/training.py`.

Snapshot after the rework: 414,931 rows (211,085 benign, 203,846 phishing); split 289,520 / 62,807 / 62,604. Sources: OpenPhish 88, Phishing.Database 90,000, JPCERT 50,000, PhiUSIIL 13,758, PhreshPhish 210,000 (160,000 benign + 50,000 phishing), Tranco links 11,085, Tranco roots 40,000.

Bundled v1 retrained on the real-data snapshot (61 features, scheme-stripped text, seed 42):

| Metric | Value |
| --- | --- |
| Accuracy | 0.9664 |
| Precision | 0.9634 |
| Recall | 0.9685 |
| F1 | 0.9659 |
| ROC AUC | 0.9948 |
| Validation F1 | 0.9677 |
| False positive rate | 3.56% (1,134 of 31,811) |
| False negative rate | 3.15% (970 of 30,793) |
| Root pages flagged | 0 of 8,817 |
| Pages with a path flagged | 1,134 of 22,994 (4.93%) |
| Risky band (suspicious or worse) | precision 0.9147, recall 0.9894; 2,843 of 31,811 benign, 30,468 of 30,793 phishing |
| Thresholds | 0.22 suspicious, 0.47 phishing |
| Blend weight | 0.4 numeric (validation AUC 0.99528) |
| Confusion matrix | `[[30677, 1134], [970, 29823]]` |

An intermediate retrain (408,375-row snapshot, before bare-domain PhreshPhish phishing rows were excluded) gave per-source test rates of: phishing caught JPCERT 97.71%, Phishing.Database 97.62%, PhiUSIIL 93.52%, PhreshPhish phishing 84.66%; benign flagged PhreshPhish 4.87%, Tranco 3.65%, Tranco crawl links 17.38%. The final model's root-page subset reports 0 of 8,817 flagged. The lower phishing recall on PhreshPhish rows is expected: those are recent page URLs, harder than older feed rows, and PhreshPhish contributes the honest benign distribution the previous 0.9834 was missing.

The model-card F1 fell from 0.9834 to 0.9659 while real benign deep links went from 15.62% flagged (old model on crawl links) to 4.93% on PhreshPhish pages; the old number was measured on a test set dominated by invented-`http://` rows. 0.9659 is the honest figure to report.

Top permutation importance after the final retrain: `path_entropy` 0.1584, `subdomain_count` 0.0230, `path_hyphens` 0.0214, `path_length` 0.0179, `query_length` 0.0152, `tld_risk` 0.0125, `url_entropy` 0.0118, `path_depth` 0.0059. Neither scheme nor `www.` appears.

## Decisions taken

1. Remove `uses_https` and `is_www` from the numeric feature list and strip the scheme and `www.` from the text-model input, so neither component can key on feed format. Update `explain.py` templates and tests in the same change.
2. Stop inventing schemes. `_parse_faizann_benign` must not prepend `http://`; `_tranco_url` must not hash a fake scheme mix. Use the scheme recorded in the source or drop the row.
3. Rebuild benign deep-link data from real URLs (expand the bounded Tranco homepage crawl; add a public deep-link source if reachable).
4. Re-evaluate on four views: full test split, https-only slice, real crawl-link slice, and base-rate-adjusted precision/recall at phishing prevalence 0.05%-5% (the PhreshPhish protocol). Report all four in the model card.
5. Choose the algorithm by measured results on the de-artefacted data: logistic regression, HistGradientBoosting, ExtraTrees, and a calibrated variant.
6. Retune thresholds on the cleaned validation split and record the before/after honestly in `docs/MODEL_CARD.md` and `CHANGELOG.md`.

## Not yet decided

- Whether to drop the Faizann source entirely once enough real https deep links are collected. Decide after the expanded crawl; if Faizann rows remain, they must be capped and their scheme must be real.
- Whether the popular-domain guard stays as-is once the model no longer relies on scheme; re-measure its effect after retraining.

## Blockers and reference data needed

- Common Crawl index API returns 502/504 from this network, so the Common Crawl CDX path for real deep URLs is not usable here.
- Hugging Face `phreshphish/phreshphish` is reachable via API, but its test Parquet files are 55-480 MB each and the datasets-server row API hits a 300 MB scan limit. A direct Parquet download or a smaller benign-URL reference set is needed.
- If the expanded crawl does not give enough real https deep links, the user can supply a reference benign deep-link dataset (for example a top-sites URL list with paths) as a file to add to `data/raw/`.

## Reproducibility

The audit scripts are in the scratch folder: `analyze_bias.py` (source-by-source shape), `artifact_audit.py` (per-source flag rates and slices), `scheme_audit.py` (scheme ablation), `deep_links.py` (crawl-link scores), `www_audit.py` (www share), `build_cache.py` (321,269 x 63 feature cache). They read the committed snapshot and model artifact and write nothing to the repository.

## References

- PhreshPhish, arXiv:2507.10854: realistic base rates (0.05%-5%), difficulty filtering, temporally disjoint test split.
- Paul et al., ACTA Innovations 64(3s), 2026: PhiUSIIL collection-artefact audit; a depth-3 tree on three prefix features reaches 99.4% accuracy on PhiUSIIL, and removing the prefix drops cross-dataset AUC to 0.50-0.74.
- Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", USENIX Security 2022: spurious correlations from sampling and collection bias.
