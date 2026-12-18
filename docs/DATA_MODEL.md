# Data model

SQLite database created automatically on first start. All timestamps are stored as naive UTC through SQLAlchemy `DateTime`; API output appends `Z` to ISO-8601 strings.

## 1. Tables

### `verdicts`

Every check creates exactly one row, including cache hits and list overrides.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer PK | Autoincrement. Returned as `verdict_id`. |
| `checked_at` | datetime | UTC, indexed. |
| `url` | text | Original submitted URL (trimmed). |
| `normalized_url` | text | Scheme/host normalized, fragment removed. |
| `hostname` | text | Lowercase host, punycode form for IDNs. |
| `domain` | text | Registrable domain (eTLD+1), or host for IP literals. Indexed. |
| `user` | text | Staff email from `X-User-Email`/`user_email`, or `extension` / `admin`. |
| `api_client` | text | `admin` or `extension` from requests; `seed` for demo rows created by `seed-demo`; the console has no check path. |
| `verdict` | text | `safe`, `suspicious`, `phishing`. Indexed. |
| `action` | text | `allow`, `warn`, `block`. |
| `score` | float | Probability of phishing in `[0, 1]`; 1.0 for block list, 0.0 for allow list. |
| `source` | text | `allowlist`, `blocklist`, `model`. |
| `model_version` | text | Active model version for every verdict, including list overrides. |
| `reasons_json` | text | JSON array of `{code, text, contribution}`. |
| `features_json` | text nullable | JSON object of feature name → value for model decisions. |
| `page_signals_json` | text nullable | Derived page signals when the optional sandboxed page fetch was enabled for this verdict (`status`, `final_host`, `title`, `password_fields`, `form_count`, `form_posts_other_domain`, `external_script_hosts`, `iframe_count`, `hidden_iframe_count`). Never contains HTML. Added to existing SQLite databases on startup. |
| `cached` | boolean | True when the model result came from the TTL cache. |
| `latency_ms` | float | Check service processing time, excluding network. |

Indexes: `checked_at`, `domain`, `verdict`, and a composite index on `(verdict, checked_at)` for dashboard queries.

### `list_entries`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer PK | |
| `kind` | text | `allow` or `block`. |
| `domain` | text | Normalized domain pattern: lowercase hostname or registrable domain, no scheme/path/wildcard. Unique together with `kind`. |
| `note` | text | Optional reason entered by the admin. |
| `created_by` | text | `admin` or admin label. |
| `created_at` | datetime | |

Matching rule: an entry matches a hostname if `hostname == entry` or `hostname.endswith("." + entry)`. Entries are stored lowercase. Conflict rule: a domain (or a subdomain relationship) that overlaps the other list is rejected by the service with a clear message. If both somehow exist due to manual DB edit, allow wins.

### `reports`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer PK | |
| `verdict_id` | integer FK → `verdicts.id` | Unique: one report per verdict. |
| `reporter_email` | text | Staff email if configured, otherwise an empty string. |
| `note` | text | Optional explanation from staff. |
| `status` | text | `open`, `reviewed`, `dismissed`. Indexed. |
| `created_at` | datetime | |
| `reviewed_at` | datetime nullable | |
| `reviewed_by` | text nullable | |

A `reviewed` report signals that the admin agreed it was a false positive. When the admin uses "Allow domain and mark reviewed", the domain is added to the allow list and the report becomes `reviewed` atomically. Reports never change historical verdicts.

### `model_versions`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer PK | |
| `version` | text unique | e.g. `v1`, `v20261215-153000`. |
| `status` | text | `active`, `candidate`, `archived`, `rejected`. Only one `active`. |
| `artifact_path` | text | Relative to `PHISHGUARD_MODEL_DIR`, e.g. `phishguard-v1.joblib` or `candidates/v20261215-153000.joblib`. |
| `threshold_suspicious` | float | Bundled v1: 0.22 (environment override available). |
| `threshold_phishing` | float | Bundled v1: 0.47 (environment override available). |
| `metrics_json` | text | Test metrics: accuracy, precision, recall, f1, roc_auc, confusion matrix, split sizes. |
| `metadata_json` | text | Full metadata copy for the console. |
| `notes` | text | Who created it and how. |
| `created_at` | datetime | |
| `activated_at` | datetime nullable | |
| `created_by` | text | `training`, `retrain`, or `bootstrap`. |

Feature importances and dataset sources live inside `metadata_json`.

### `audit_log`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer PK | |
| `created_at` | datetime | Indexed. |
| `actor` | text | `admin`, `retrain`, `bootstrap`, `extension`. |
| `action` | text | e.g. `list.add`, `list.delete`, `report.status`, `model.activate`, `model.candidate`. |
| `target` | text | Domain, report ID, model version. |
| `detail_json` | text | Small JSON object with before/after context. |

## 2. Relationships

```mermaid
erDiagram
    VERDICTS ||--o| REPORTS : "may have one"
    MODEL_VERSIONS ||--o{ VERDICTS : "model_version name"
    LIST_ENTRIES {
        int id PK
        string kind
        string domain
        string note
        string created_by
        datetime created_at
    }
    VERDICTS {
        int id PK
        datetime checked_at
        string url
        string normalized_url
        string hostname
        string domain
        string user
        string verdict
        string action
        float score
        string source
        string model_version
        text reasons_json
        text features_json
        bool cached
        float latency_ms
    }
    REPORTS {
        int id PK
        int verdict_id FK
        string reporter_email
        text note
        string status
        datetime created_at
        datetime reviewed_at
        string reviewed_by
    }
    MODEL_VERSIONS {
        int id PK
        string version
        string status
        string artifact_path
        float threshold_suspicious
        float threshold_phishing
        text metrics_json
        text metadata_json
        text notes
        datetime created_at
        datetime activated_at
        string created_by
    }
    AUDIT_LOG {
        int id PK
        datetime created_at
        string actor
        string action
        string target
        text detail_json
    }
```

## 3. Model artifact metadata

Each joblib artifact has a sibling JSON metadata file (bundled: `models/phishguard-v1.meta.json`, candidates: `models/candidates/<version>.meta.json`). The metadata is the source for the model page and model card:

```json
{
  "version": "v1",
  "created_at": "2026-12-15T22:57:17Z",
  "algorithm": "HistGradientBoostingClassifier + character n-gram logistic regression ensemble",
  "threshold_suspicious": 0.22,
  "threshold_phishing": 0.47,
  "feature_names": ["..."],
  "model_params": {
    "numeric": {"...": "..."},
    "text": {"vectorizer": {"...": "..."}, "classifier": {"...": "..."}},
    "blend_weight": 0.4
  },
  "metrics": {
    "test": {
      "accuracy": 0.0,
      "precision": 0.0,
      "recall": 0.0,
      "f1": 0.0,
      "roc_auc": 0.0,
      "confusion_matrix": [[0, 0], [0, 0]],
      "support": {"benign": 0, "phishing": 0},
      "risky_band": {"threshold_suspicious": 0.22, "precision": 0.0, "recall": 0.0}
    },
    "validation": {"...": "..."},
    "test_subsets": {"root_pages": {"...": "..."}, "pages_with_path": {"...": "..."}}
  },
  "dataset": {
    "sources": [{"name": "...", "url": "...", "rows": 0, "captured_at": "..."}],
    "counts": {"benign": 0, "phishing": 0, "split": {"train": 0, "validation": 0, "test": 0}}
  },
  "feature_importance": {"feature_name": 0.0},
  "reference_benign": {"feature_name": 0.0},
  "known_weaknesses": ["..."]
}
```

Confusion matrix layout is `[[TN, FP], [FN, TP]]` with benign as the negative class and phishing as the positive class. Artifacts store a scikit-learn bundle dict: `{model, text_model, blend_weight, feature_names, reference_benign, threshold_suspicious, threshold_phishing, version}`. `load_artifact` validates this structure and runs smoke predictions for both components before activation.

## 4. Data retention and reset

- No automatic deletion in the database schema; operators prune verdict history and attached reports with `python -m phishguard.cli prune --days N --apply`, and take consistent backups with `python -m phishguard.cli backup --output FILE` (see `docs/OPERATIONS.md`).
- Reset local state: `docker compose down -v` removes the database and model volume (the bundled model is restored from the image on next start).
- Export history: the console exports filtered verdict rows as CSV at `/admin/verdicts.csv` (up to 20,000 rows per request), or query `verdicts` directly; JSON export is not part of v1.
