# Day 2 — final model, explanations, overrides and cache

## What I did

- Finalised the model card for the bundled model: 61 URL-only features plus a character n-gram component, thresholds of 0.22 for suspicious and 0.47 for phishing, and the held-out test and validation numbers (after the 17 December audit and real-data rework; the Day 2 figures were 63 features and 0.27/0.59 before that audit).
- Implemented local explanations by perturbing features against a benign reference, with feature-specific plain-English templates. A rule fallback guarantees at least two reasons for any risky verdict.
- Added the API layer around the model: key authentication with admin and extension roles, rate limiting, and a TTL cache keyed by model version plus normalized URL.
- Added allow and block lists, checked before the cache with allow taking precedence, plus verdict history, staff reports and JSON error responses.
- Added tests for the extractor, explanations, overrides, cache, authentication and the check endpoint.

## What I learned or what blocked me

- Checking the allow and block lists before the cache matters. Otherwise a cached phishing verdict would keep overriding an allow entry added after the check.
- Keying the cache on the model version means activation of a new model cannot serve stale verdicts, which later became the basis for clearing the cache on activation.
- No blocking issue; the main open risk is the false-positive behaviour on deep benign paths already recorded on Day 1.

## Next day

- Build the Chromium MV3 extension: click interception with an enable toggle, right-click check, popup, warning page, report form, options, badge and icons.
- Build the admin console: signed session cookie and CSRF, dashboard, verdicts, flagged domains, lists, reports, model versions and audit log.
- Verify that a false-positive report from the warning page arrives in the console.
