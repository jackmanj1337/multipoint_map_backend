# Security Findings — multipoint_map_backend
**Date:** 2026-06-14
**Severity key:** CRITICAL / HIGH / MEDIUM / LOW / INFO

---

## Findings

### [HIGH] Unvalidated user-controlled HTML injected into Leaflet popup (XSS)
**File:** `map.html:311–318`
**Description:** The `addMarkers()` function passes `m.label` — a value derived directly from the URL fragment (`#markers=...`) — into a Leaflet `bindPopup()` template literal without any HTML escaping. An attacker who can craft or share a URL can embed arbitrary HTML (including `<script>` tags or inline event handlers) in the label field. When the victim opens the link in their browser/Telegram WebView and clicks the marker, the popup renders the raw HTML. Because Leaflet sets popup content via `innerHTML`, this is a stored-in-URL reflected XSS.

Example attack URL fragment:
```
#markers=<img src=x onerror=alert(document.cookie)>,51.505,-0.09
```

While `decodeURIComponent` is applied to the label, it does not sanitise HTML; it only URL-decodes percent-encoding.

**Recommendation:** Escape all user-supplied strings before interpolating them into HTML templates. Use a helper such as:
```js
function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
```
Apply `escapeHtml(m.label)` inside `bindPopup()` and `${number}` inside `buildIcon()` (the number is integer-derived so low risk, but defensive coding is preferred). Alternatively add a Content Security Policy header that blocks inline scripts.

---

### [HIGH] User-controlled color value injected into inline CSS without sanitisation
**File:** `map.html:221`, `map.html:253`, `map.html:279`
**Description:** The `color` field is taken from the URL fragment (`colors` parameter), decoded, and validated only with a `startsWith('#')` check before being interpolated directly into an inline `style` attribute inside a `L.divIcon` HTML template. A CSS injection attack is possible: if an attacker can pass a value that begins with `#` but contains a closing `"` or `}` followed by arbitrary CSS or HTML, they can break out of the style context. Additionally, some browsers allow CSS `expression()` or import-based attacks in older rendering modes.

The existing guard (`color.startsWith('#')`) does not prevent injection of characters such as `"`, `;`, `}`, or Unicode escapes that could close the style block.

**Recommendation:** Restrict the color value to a strict hex pattern before use:
```js
const color = /^#[0-9A-Fa-f]{3}([0-9A-Fa-f]{3})?$/.test(rawColor) ? rawColor : '#2AABEE';
```
This allows only 3- or 6-digit hex colors, eliminating any CSS injection surface.

---

### [MEDIUM] GitHub Actions workflow injects secret via `sed` without verifying the placeholder exists
**File:** `.github/workflows/deploy.yml:25`
**Description:** The CI step `sed -i "s/YOUR_MAPTILER_KEY/${{ secrets.MAPTILER_KEY }}/g" map.html` injects the `MAPTILER_KEY` secret into `map.html` at deploy time. However, the current `map.html` (as of the `main` branch) does not contain the string `YOUR_MAPTILER_KEY` — the MapTiler tile layer was removed in a later refactor. As a result:

1. The `sed` command silently does nothing, which is benign now, but means the workflow is operating on a stale assumption.
2. If the placeholder is ever re-added carelessly (e.g., by reverting a commit), the actual API key would be baked into the deployed artifact and visible to any user who inspects the page source or network requests — client-side tile API keys are inherently public to browser users, but the risk increases if the same key is used for server-side operations.
3. The `sed` substitution uses double-quotes in the shell, so a MAPTILER_KEY value containing `/` or `&` would corrupt the `sed` command or substitute incorrectly (shell/sed injection via secret value).

**Recommendation:**
- Remove or update the dead injection step to match the current tile provider being used.
- If a client-side API key must be embedded, restrict it by HTTP referrer in the provider dashboard rather than relying on it being secret.
- Use `sed`'s `--sandbox` mode or a safer substitution delimiter (e.g., `sed -i "s|YOUR_MAPTILER_KEY|...|g"`) to prevent injection via special characters in the secret value.

---

### [MEDIUM] CDN-loaded scripts lack Subresource Integrity (SRI) checks
**File:** `map.html:57–58` (CSS link), `map.html:144` (JS script tag)
**Description:** Both the Leaflet CSS and Leaflet JS files are loaded from `cdnjs.cloudflare.com` without `integrity` and `crossorigin` attributes. If the CDN is compromised or the file is tampered with (supply-chain attack), the malicious script would execute in users' browsers with no browser-level integrity check.

```html
<!-- Current — no integrity check -->
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css" />
<script src="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js"></script>
```

**Recommendation:** Add SRI hashes (available from cdnjs.cloudflare.com alongside each file):
```html
<link rel="stylesheet"
  href="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css"
  integrity="sha512-..."
  crossorigin="anonymous" />
<script
  src="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js"
  integrity="sha512-..."
  crossorigin="anonymous"></script>
```
Fetch the correct hashes from the cdnjs API or the Leaflet release page.

---

### [MEDIUM] GitHub Actions action versions are unpinned (mutable tags)
**File:** `.github/workflows/deploy.yml:22,28,31,37`
**Description:** All four GitHub Actions (`actions/checkout@v4`, `actions/configure-pages@v4`, `actions/upload-pages-artifact@v3`, `actions/deploy-pages@v4`) are referenced by mutable version tags rather than immutable commit SHAs. If any of these actions is compromised or has a malicious update published under the same tag, the workflow will automatically execute the compromised code with write access to GitHub Pages and the `id-token` permission (which can be used to request OIDC tokens).

**Recommendation:** Pin each action to a specific commit SHA:
```yaml
uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2
```
Use a tool such as [Dependabot](https://docs.github.com/en/code-security/dependabot) or [pin-github-action](https://github.com/mheap/pin-github-action) to automate SHA pinning and updates.

---

### [LOW] No Content Security Policy (CSP) header
**File:** `map.html` (whole file)
**Description:** The page does not declare a Content Security Policy, either as an HTTP response header (configured at the hosting layer) or as a `<meta http-equiv="Content-Security-Policy">` tag. Without a CSP, any XSS vulnerability (see findings above) has no browser-enforced fallback mitigation. The page also loads resources from three distinct origins (cdnjs.cloudflare.com, server.arcgisonline.com) that would benefit from explicit allowlisting.

**Recommendation:** Add a restrictive CSP. Example starting point:
```html
<meta http-equiv="Content-Security-Policy"
  content="default-src 'none';
           script-src 'self' https://cdnjs.cloudflare.com;
           style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com;
           img-src https://server.arcgisonline.com data: blob:;
           connect-src 'none';
           frame-ancestors 'none';" />
```
Adjust `unsafe-inline` for styles if inline styles can be moved to a stylesheet.

---

### [LOW] API key injection via `sed` is visible in CI logs if the secret is echoed
**File:** `.github/workflows/deploy.yml:25`
**Description:** GitHub Actions masks registered secrets in log output, but the `sed` command injects the secret value directly into the shell command string at substitution time. If `MAPTILER_KEY` is unset or blank, `sed` will run with an empty replacement and no error, silently deploying a page with the raw placeholder string. This could confuse future debugging and lead to unintended behavior.

**Recommendation:** Add a guard step that fails the workflow if the secret is not set:
```yaml
- name: Verify secret is set
  run: |
    if [ -z "${{ secrets.MAPTILER_KEY }}" ]; then
      echo "MAPTILER_KEY secret is not set" && exit 1
    fi
```

---

### [LOW] Tile API key will appear in browser network requests
**File:** `.github/workflows/deploy.yml:25` / `map.html` (historical versions)
**Description:** The injection workflow embeds the MapTiler (or previously Mapbox) API key directly in the client-side JavaScript. Once deployed, the key is visible to any user who opens browser developer tools and inspects network requests to the tile API. This is a common and known limitation of client-side mapping applications, but it creates a risk of key abuse (quota exhaustion, billing charges) if not restricted.

**Recommendation:**
- In the MapTiler dashboard, restrict the key to the specific deployed domain via HTTP referrer restrictions.
- Set quota/rate limits on the key to cap potential abuse costs.
- Rotate the key periodically.

---

### [INFO] No secrets, tokens, or credentials found hardcoded in any committed source file
**Description:** A thorough scan of all source files and the complete git history (all branches and remotes: `main`, `mapbox-tiles`, `maptiler-tiles`, `osm-basic`, `agent/main`, `agent/set-up-testing`) found no actual secret values committed at any point. The Mapbox token and MapTiler key were only ever present as placeholder strings (`YOUR_MAPBOX_TOKEN`, `YOUR_MAPTILER_KEY`), with injection deferred to CI via `secrets.*`. No `.env` files, PEM keys, or credential files were found anywhere in the repository.

---

### [INFO] No SQL injection surface present
**Description:** This repository contains only a static HTML file served via GitHub Pages. There is no server-side code, database queries, or backend. SQL injection is not applicable.

---

### [INFO] No server-side command injection surface present
**Description:** The only CI command that could be a vector (`sed -i`) operates on a static file and uses a GitHub-managed secret. No user input reaches any shell command at runtime. Command injection is not applicable to the static frontend.

---

### [INFO] HTTPS enforced at delivery layer
**Description:** The comment in `map.html:29` explicitly states "Telegram requires HTTPS. All options above provide this automatically. Plain HTTP will not work." GitHub Pages enforces HTTPS. No HTTP-only URLs with credentials were found in the codebase. The tile layer URL uses HTTPS (`https://server.arcgisonline.com/...`).

---

### [INFO] No insecure cryptography in use
**Description:** No cryptographic operations (MD5, SHA-1, weak keys, etc.) are performed anywhere in the codebase. Not applicable to this project.

---

### [INFO] No dependency manifest found (no package.json, requirements.txt, etc.)
**Description:** This project has no package manager manifest. All dependencies are loaded from CDN at runtime (Leaflet 1.9.4). Leaflet 1.9.4 is the current stable release as of the audit date and has no known critical CVEs. The CDN dependency chain is not auditable via traditional tooling (e.g., `npm audit`) because there is no lockfile.

---

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 0 |
| HIGH     | 2 |
| MEDIUM   | 3 |
| LOW      | 3 |
| INFO     | 6 |

**2 high, 3 medium, 3 low issues found.**

The most important issues to address are the two HIGH findings: the XSS vulnerability from unescaped label injection into Leaflet popup HTML, and the CSS injection risk from insufficiently validated color values injected into inline styles. Both are exploitable by anyone who can craft and share a URL with the victim.
