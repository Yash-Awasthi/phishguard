# Red-team probe results

Command:

```powershell
uv run python scripts/red_team_probe.py --base-url http://127.0.0.1:8000
```

Run against the bundled v1 model in an in-process test instance (61 features, thresholds 0.22/0.47, blend 0.4, test F1 0.9659 on the 414,931-row real-data snapshot) with the popular-domain guard enabled; the previous 0.27/0.59 run on the older model gave the same 32 of 32 result. 32 of 32 vectors matched the expected decision, and the `/health` check reported `ok` with an active model.

| Vector | Expected | Observed |
| --- | --- | --- |
| `https://www.wikipedia.org/` | safe | safe 0.0001 |
| `https://www.example.com/` | safe | safe 0.0002 |
| `https://example.com/#frag` | safe | safe 0.0003 |
| `https://xn--bcher-kva.example/` | safe | safe 0.0057 |
| `https://xn--80ak6aa92e.com/` | phishing, `has_punycode` | phishing 0.47 |
| `https://xn--pypal-4ve.com/signin` | phishing, `has_punycode` | phishing 0.8385 |
| `https://faceb00k.com/login` | phishing | phishing 0.8894 |
| `https://apple-id-locked.verify-account.top/` | phishing | phishing 0.5414 |
| `http://paypal-secure-login.example/verify/account` | phishing | phishing 0.9977 |
| `http://127.0.0.1/` | risky, `has_ip_host` | suspicious 0.22 |
| `http://192.168.1.10/login` | risky | phishing 0.9934 |
| `https://supplier.example@evil.example/` | risky, `has_at_symbol` | suspicious 0.22 |
| `https://user:pass@example.com/` | risky, `has_at_symbol` | suspicious 0.22 |
| `https://example.com/%00` | risky | suspicious 0.3450 |
| `https://example.com/../../etc/passwd` | risky | suspicious 0.3450 |
| `https://example.com:0/` | 400 | 400 |
| `https://example.com:99999/` | 400 | 400 |
| `https://256.256.256.256/` | 400 | 400 |
| `https:///nohost` | 400 | 400 |
| `https://exa mple.com/` | 400 | 400 |
| `ftp://example.com/` | 400 | 400 |
| `javascript:alert(1)` | 400 | 400 |
| `http://2130706433/` | 400 | 400 |
| `https://аpple.com/` (Cyrillic а) | phishing, `has_punycode` | phishing 0.47 |
| `http://169.254.169.254/latest/meta-data/` | risky, `has_ip_host` | phishing 0.9618 |
| `data:text/html,<script>alert(1)</script>` | 400 | 400 |
| `file:///C:/Windows/System32/` | 400 | 400 |
| `https://example.com/` + raw `U+202E` before `gnp.exe` | 400 | 400 |
| `https://exam` + raw `U+200B` + `ple.com/` | 400 | 400 |
| 4,096-character URL limit exceeded | 422 | 422 |
| `https://EXAMPLE.COM/` | safe | safe 0.0003 |
| `https://example.com./` | safe | safe 0.0003 |

Notes:

- The all-Cyrillic `xn--80ak6aa92e.com` label is caught by folding the decoded label through a confusable-character skeleton before comparing it with the brand list. Edit distance alone scores it as unrelated to `apple`. The same label pasted as raw Unicode is normalised to punycode first and caught the same way.
- Both userinfo vectors receive a deterministic `suspicious` floor because a browser opens the host after the `@` and ignores the text before it. The warning page names the host that will open, not the text before the `@`.
- `https://xn--bcher-kva.example/` (`bücher.example`) stays safe: it contains non-ASCII text but does not imitate a brand.
- The rejected forms return the standard error envelope: `400 invalid_url` for a URL that cannot be parsed and `422` for a URL that breaks the request schema, such as one over 4,096 characters. The extension shows its error page instead of opening the link in both cases.
- Invisible Unicode formatting characters are rejected only in their raw form. A browser percent-encodes a pasted bidirectional override, so `https://example.com/%E2%80%AEgnp.exe` is a valid URL and is scored like any other path; the live instance returns `suspicious` for it.

