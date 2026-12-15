# FunnelRecon v6 "Elite" — SydneySpider

Additive upgrade over v5. Every v5 flag, default and JSON field is preserved;
new active target traffic is opt-in or enabled through `-profile`.

## New packages (all stdlib-only, unit-tested)
- `internal/sources` — CertSpotter, HackerTarget, Anubis, urlscan, Wayback subdomains; keyed VirusTotal/SecurityTrails/Chaos; OTX + urlscan URL history.
- `internal/brute` — DNS-only wordlist brute force and altdns-style permutations with wildcard detection and custom resolvers.
- `internal/fingerprint` — ~100 tech/CDN/WAF/panel signatures with versions, title, passive header/cookie/CORS audit, Shodan-compatible favicon mmh3.
- `internal/jsintel` — LinkFinder-style endpoints, parameter mining, source-map discovery/parsing, cloud storage refs, in-scope/internal hosts, GraphQL ops.
- `internal/exposure` — 43 curated, content-verified exposure checks with soft-404 baseline; benign CORS origin-reflection probe.
- `internal/robots` — robots.txt and sitemap parsing.
- `internal/report` — Markdown, self-contained HTML dashboard, chain-ready artifact directory.
- `internal/notify` — Discord / Slack / generic webhook summaries.

## Scanner / CLI changes
- Scope: wildcard lines in `-l`, `-exclude` out-of-scope file enforced inside `Scope.Contains` (therefore at every HTTP/DNS boundary).
- Client: `FetchFull` (headers + extra request headers), program identification headers (`-H`, `-ua`) sent only to in-scope targets, new provider allowlist entries.
- Pipeline: multi-source enumeration with attribution → optional DNS discovery → fingerprinting probe → robots/sitemap seeds → crawl → archives (+OTX/urlscan) → JS + deep JS intel → source maps → forms → secrets → exposures/CORS → dedup → wordlists → prioritization → asset diff.
- Prioritized findings with next steps and per-host attack-surface scores.
- `-diff` also records hosts and findings (new `assets` table in the same SQLite file).
- `-monitor`, `-notify`, `-notify-min`, `-profile`, `-outdir`, `-silent`, `-top`; `-o` accepts `.md` and `.html`.

## v6.1 — ergonomics & reporting
- **Config file** (`-config`, `-save-config`): record default flags (`authorized`, `rps`, `workers`, `-H`, `profile`, `outdir`...) once instead of retyping. Command line overrides config; config overrides `-profile`. Searched at `./funnelrecon.conf`, `~/.funnelrecon.conf`, `~/.config/funnelrecon/config`.
- **`-show-secrets`**: masked secret previews (first/last chars, or `user:***@host` for URIs) plus exact source + line for reporting. The full credential is still never stored or printed; the preview + location is what a triager needs, and matches programs' "don't authenticate with found credentials" rules.

## Test status at packaging time
`go vet ./...` and `go test -race ./...` pass. The packaging sandbox had no
network, so PTerm, go-sqlite3 and x/net were replaced by local test shims
(a minimal HTML tree parser and a file-backed SQLite fake) that are **not
shipped**. An end-to-end `-profile deep` run against a local test site
produced the expected exposure, source-map, robots, JS-intel and report
outputs. Run `go mod tidy && make release` with the real dependencies.
