# FunnelRecon v6 — Cheat Sheet

Scoped bug-bounty recon. Everything it reports is an **unverified lead** —
confirm by hand, stay within program rules, never use discovered credentials.

---

## Quick start

```bash
# 1. Save your defaults once (so you stop retyping -authorized, -rps, -H...)
funnelrecon -authorized -rps 2 -workers 3 -H 'X-Bug-Bounty: yourhandle' \
  -profile standard -save-config

# 2. From now on, just name the target:
funnelrecon -d target.com -outdir out/target

# 3. Open the dashboard:
xdg-open out/target/report.html
```

No `-save-config`? Put `-authorized` in a shell shortcut instead:

```bash
echo 'recon(){ funnelrecon -authorized -rps 2 -workers 3 "$@"; }' >> ~/.bashrc
source ~/.bashrc
recon -d target.com -profile standard -outdir out/target
```

---

## Scope (pick ONE of -d / -l)

| Flag | Meaning |
| --- | --- |
| `-d target.com` | Root domain **and all subdomains** are in scope. |
| `-l scope.txt` | Only the hosts listed in the file. Lines may be exact (`api.target.com`) or wildcard (`*.target.com`). |
| `-exclude oos.txt` | Out-of-scope file. These hosts are **never** touched. Same syntax as scope. |
| `-authorized` | Required. Confirms you have permission for the whole scope. |

**scope.txt / oos.txt format:** one entry per line, `#` for comments.

```
*.target.com          # target.com + every subdomain
shop.target-cdn.com   # this exact host only
```

---

## Profiles (`-profile`) — presets you can still override

| Profile | What it does | Traffic to target |
| --- | --- | --- |
| `passive` | 3rd-party sources + archives, probe only. No crawl/JS/forms. | Very low |
| `standard` | v5 defaults + robots/sitemaps + favicon hashes. | Low |
| `deep` | standard + source maps, exposures, CORS, permutations, infra. Depth 3, bigger caps. | High |
| `all` | **everything** deep does + dns-history + internetdb + `-show-secrets`, biggest caps. | Very high |

Explicit flags always win over the profile. DNS brute force still needs `-brute`;
KEV tagging still needs `-kev-file`. **`-all` is a shortcut for `-profile all`.**

---

## Config file

Set defaults once; command line always overrides them.

```bash
funnelrecon <your usual flags> -save-config   # writes ~/.config/funnelrecon/config
```

Searched automatically at: `./funnelrecon.conf`, `~/.funnelrecon.conf`,
`~/.config/funnelrecon/config`. Point at another with `-config path`.

Format (`name value`, `#` comments). Example:

```
# ~/.config/funnelrecon/config
authorized true
rps 2
workers 3
H X-Bug-Bounty: yourhandle
profile standard
outdir out
```

---

## All flags by group

### Rate / resources (be gentle on live targets)
```
-rps 2            global requests/sec (1..100, default 5) — keep LOW on WAF'd sites
-workers 3        concurrent workers (1..128, default 12)
-depth 2          crawl depth (0..5)
-timeout 12s      per-request timeout
-max-hosts 50     cap enumerated hosts
-max-urls 5000    cap discovered URLs
-max-js 200       cap JS files analyzed
-max-body 8388608 max response bytes
-allow-private    allow private IPs (only for approved internal tests)
```

### Discovery sources
```
-no-extra-sources      disable v6 passive providers (CertSpotter, HackerTarget,
                       Anubis, urlscan, Wayback, + keyed VT/SecurityTrails/Chaos)
-no-archive            skip Wayback / Common Crawl
-max-archive 100       archive records per provider per host (0 disables)
-brute words.txt       DNS-ONLY subdomain brute force (opt-in, wildcard-filtered)
-max-brute 50000       cap brute entries per root
-permute               DNS-ONLY altdns-style name permutations (opt-in)
-max-permutations 5000 cap permutations per root
-resolvers res.txt     custom DNS resolver IPs for -brute/-permute
```

### Content analysis
```
-robots           robots.txt + sitemaps -> path leads / crawl seeds
-favicon          favicon hashes -> Shodan http.favicon.hash pivots
-sourcemaps       fetch in-scope JS source maps (original paths, routes, secrets)
-max-form-pages 50          cap HTML pages checked for forms (0 disables)
-max-secret-resources 80    extra text resources scanned for secrets (0 disables)
```

### Active checks (opt-in — confirm the program allows scanning)
```
-exposures             curated checks: .git, .env, actuator, swagger, debug, etc.
-cors                  benign Origin-reflection CORS probe (1-2 GETs/host)
-max-exposure-hosts 25 cap hosts receiving -exposures/-cors
```

### Secrets
```
-show-secrets     print MASKED preview + exact source:line (full value never stored)
```

### Infrastructure (opt-in)
```
-intel              current DNS (A/AAAA/CNAME) mapping
-intel-only         enumeration + probe + infra only; skip crawl
-dns-history        historical A/AAAA (needs SECURITYTRAILS_API_KEY)
-internetdb         passive ports/CPE/CVE from Shodan InternetDB
-kev-file kev.json  annotate CVEs with CISA KEV catalog
-map infra.dot      export host/IP/CNAME graph (view: dot -Tsvg infra.dot -o infra.svg)
-max-intel-hosts 20 / -max-intel-ips 30
-verify-ports -verify-ips ips.txt -ports 80,443   TCP connect, exact-IP allowlist only
```

### Output
```
-outdir out/target   write ALL artifacts (txt lists + report.json/.md/.html)
-o report.html       single file: .txt / .json / .md / .html by extension
-top 25              prioritized leads printed in terminal (0 hides)
-silent              pipe mode: only candidate URLs on stdout
-watcher             verbose: every request/status/discovery
```

### Monitoring
```
-diff                    track new endpoints/hosts/findings in SQLite
-diff-db path.sqlite     history file (keep one per program)
-monitor 6h              re-run on a schedule, alert on what's NEW (Ctrl+C stops)
-notify <webhook>        Discord/Slack/generic summary (or env FUNNELRECON_WEBHOOK)
-notify-min medium       minimum severity to notify
```

---

## Recipes

```bash
# First, safe pass on a new program
recon -d target.com -profile passive -outdir out/target

# Standard pass, saving everything
recon -d target.com -profile standard -show-secrets -outdir out/target

# Wildcard scope + out-of-scope file
recon -l scope.txt -exclude oos.txt -profile standard -outdir out/target

# Deep pass with DNS brute force (only if scanning is allowed)
recon -l scope.txt -exclude oos.txt -profile deep \
  -brute ~/wordlists/subs.txt -resolvers resolvers.txt -outdir out/deep

# Just a subdomain list, fast, piped to another tool
recon -d target.com -intel-only -silent > subs.txt

# Continuous monitoring with Discord alerts on new findings only
export FUNNELRECON_WEBHOOK='https://discord.com/api/webhooks/...'
recon -d target.com -profile standard -monitor 6h -diff-db ~/.fr/target.sqlite -outdir out/mon

# Infra map
recon -d target.com -intel-only -map out/infra.dot && dot -Tsvg out/infra.dot -o out/infra.svg
```

---

## Full-power recon (everything on)

> ⚠️ **Loud and aggressive.** Only run this where the program **explicitly
> allows automated scanning, brute force and active checks.** It sends a lot of
> traffic. Keep `-rps` low anyway. Not for exchanges/banks unless their rules
> clearly permit it.

**Short form — the `-all` flag turns on every capability:**

```bash
funnelrecon -d target.com -all \
  -brute ~/wordlists/subs.txt -kev-file ~/kev.json \
  -H 'X-Bug-Bounty: yourhandle' -rps 3 -outdir out/target
```

`-all` = deep crawl + every source + permutations + source maps + exposures +
CORS + secrets + infra + dns-history + internetdb, with big caps. It does **not**
set `-brute` (needs a wordlist) or `-kev-file` (needs the catalog) — add those
yourself. Everything after `-all` still overrides it, so `-rps 3` keeps it from
hammering the target. The long form below is the same thing written out:

**Prerequisites** (each part degrades gracefully if missing):
- A subdomain wordlist for `-brute` (e.g. SecLists `subdomains-top1million-110000.txt`)
- A resolvers file for speed/accuracy
- API keys exported for the richest sources + historical DNS + passive CVEs
- The CISA KEV catalog for `-kev-file`

```bash
# API keys unlock VirusTotal/SecurityTrails/Chaos, historical DNS and InternetDB
export VIRUSTOTAL_API_KEY=...   SECURITYTRAILS_API_KEY=...   CHAOS_API_KEY=...
export URLSCAN_API_KEY=...      OTX_API_KEY=...
export FUNNELRECON_WEBHOOK='https://discord.com/api/webhooks/...'

# Download the KEV catalog once (official CISA source)
wget -O ~/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

# One command, every capability turned on:
funnelrecon \
  -l scope.txt -exclude oos.txt -authorized \
  -profile deep \
  -brute ~/wordlists/subdomains-top110k.txt -max-brute 110000 \
  -permute -max-permutations 8000 \
  -resolvers ~/resolvers.txt \
  -robots -favicon -sourcemaps \
  -exposures -cors -max-exposure-hosts 100 \
  -max-secret-resources 300 -show-secrets \
  -intel -dns-history -internetdb -kev-file ~/kev.json \
  -map out/target/infra.dot -max-intel-hosts 150 -max-intel-ips 150 \
  -max-hosts 500 -max-urls 25000 -max-js 800 -depth 3 \
  -rps 5 -workers 20 -timeout 20s \
  -H 'X-Bug-Bounty: yourhandle' -ua 'FunnelRecon (yourhandle)' \
  -diff -diff-db ~/.fr/target.sqlite \
  -notify "$FUNNELRECON_WEBHOOK" -notify-min low \
  -watcher -outdir out/target

# Render the infra map afterwards:
dot -Tsvg out/target/infra.dot -o out/target/infra.svg
```

**What this turns on:** every passive + keyed subdomain source, DNS brute force
and permutations, full crawl (depth 3), archives, JS + deep JS intel, source
maps, forms, secret scanning with masked previews, robots/sitemaps, favicon
Shodan pivots, exposure + CORS checks, current + historical DNS, InternetDB
ports/CVEs with KEV tagging, an infrastructure graph, diffing against history,
and a webhook alert — all written to `out/target/`.

**Tune it down** for a WAF'd or stricter target: drop `-exposures -cors -brute
-permute`, lower `-rps 2 -workers 3`, and switch `-profile deep` → `standard`.

> With `-diff` set (as above), re-running the same command later alerts you only
> on **new** hosts/endpoints/findings — ideal with `-monitor 12h` for continuous
> coverage.

---

## AI triage (optional)

Let a free LLM read the **recon summary** (never raw secrets — only masked
previews and metadata) and hand you a ranked, explained shortlist with manual
next steps. The AI triages; **you still verify and report**.

**Test your keys first:**

```bash
funnelrecon -ai-check          # pings each provider, shows OK/fail + model
```

Get a free key from any one of these and export it:

```bash
export GROQ_API_KEY=...        # fastest free tier
export GEMINI_API_KEY=...      # Google AI Studio free tier
export MISTRAL_API_KEY=...     # also: CEREBRAS / TOGETHER / OPENROUTER / OPENAI
```

Then add `-ai` to any scan:

```bash
funnelrecon -d target.com -authorized -profile standard -outdir out/target -ai
```

| Flag | Meaning |
| --- | --- |
| `-ai` | run triage after the scan (needs a key). Writes `out/.../ai-triage.md`. |
| `-ai-provider` | `auto` (default, tries all keys with failover) or force `groq`/`gemini`/`mistral`/`cerebras`/`together`/`openrouter`/`openai`/`ollama`. |
| `-ai-model` | override the default model. |
| `-ai-task` | `triage` (default), `plan` (manual test plan), `report` (report skeleton), or `all` (team mode). |
| `-ai-all` | every configured provider runs the **same** task **in parallel** (second opinions). |
| `-ai-local` | use a local Ollama (`$OLLAMA_HOST` or `localhost:11434`) — fully offline, no API key. |
| `-ai-check` | ping every configured provider, print OK/fail + the model used, and exit. Run this first to test your keys. |
| `-ai-chat` | open an interactive AI chat in the terminal; type questions, `/exit` to quit. |
| `-ai-context <file>` | load a report (e.g. `out/t/report.json`) into `-ai-chat` so you can ask about real findings. |

**Running several at once (multitasking):**
- `-ai-all` → every provider runs the *same* task **concurrently**, so you get
  multiple opinions on one report (they all finish about as fast as the slowest).
- `-ai-task all` → **team mode**: the three jobs (triage, plan, report) are
  split across your providers and run **in parallel** — e.g. Groq triages while
  Gemini plans while Mistral drafts the report. With one key, that one model
  does all three at once.
- plain `-ai` → one provider, with the others as automatic **failover** on
  rate-limit/error.

**Model names change often** (providers retire them monthly). You don't need to
track that: FunnelRecon ships current defaults and, if a model has been retired,
it automatically queries the provider's model list and picks a working one. To
force a specific model, use `-ai-model <id>`.

**What it will NOT do:** send requests to the target, run exploits, or submit
reports. It only reads FunnelRecon's output and advises. That keeps you inside
program rules — which reject automated/AI-only submissions.

```bash
# Second opinions: every provider runs triage in parallel
funnelrecon -d target.com -authorized -profile deep -outdir out/t -ai -ai-all

# Team mode: triage + plan + report split across providers, all at once
funnelrecon -d target.com -authorized -profile deep -outdir out/t -ai -ai-task all

# Fully local/offline triage via Ollama (no data leaves your machine):
funnelrecon -d target.com -authorized -outdir out/t -ai -ai-local

# Interactive chat about a finished scan's findings:
funnelrecon -ai-chat -ai-context out/t/report.json
```

---

## What `-outdir` gives you (chain into other tools)

```
subdomains.txt        all discovered hosts        new-subdomains.txt   (with -diff)
live-urls.txt         reachable hosts             nuclei-targets.txt   -> nuclei -l
endpoints.txt         all endpoints               new-endpoints.txt    (with -diff)
param-candidates.txt  URLs with risky params      apis.txt             API-like paths
wordlist-params.txt   target-specific params      wordlist-paths.txt   -> ffuf FUZZ
js-files.txt          analyzed JS                 js-hosts.txt         hosts only seen in JS
cloud-refs.txt        S3/GCS/Azure buckets        sourcemaps.txt       exposed source maps
high-value.txt        admin/devops surfaces       favicon-pivots.txt   Shodan queries
robots-leads.txt      robots/sitemap paths        report.json/.md/.html
```

Chaining (run only what the program allows):

```bash
nuclei -l out/target/nuclei-targets.txt -rl 5
ffuf -u https://target.com/FUZZ -w out/target/wordlist-paths.txt -rate 5
arjun -i out/target/apis.txt -w out/target/wordlist-params.txt
```

---

## API keys (optional — more sources)

Add to `~/.bashrc`, then `source ~/.bashrc`. Each key is sent only to its own provider.

```bash
export VIRUSTOTAL_API_KEY=...
export SECURITYTRAILS_API_KEY=...     # also enables -dns-history
export CHAOS_API_KEY=...
export URLSCAN_API_KEY=...
export OTX_API_KEY=...
export FUNNELRECON_WEBHOOK='https://discord.com/api/webhooks/...'
```

---

## Tips

- **Start passive, go slower than you think.** `-rps 2 -workers 3` on real
  targets. Exchanges/banks behind Cloudflare will block fast scans and may ban
  your IP.
- **Check the program rules first.** Many forbid automated scanning or brute
  force. If so, skip `-exposures`, `-brute`, `-permute`, `-profile deep`.
- **Leads are not bugs.** A red tag means a parameter *name* looks risky, not
  that it's exploitable. Confirm every finding manually (Burp, your own test
  account) before reporting.
- **Secrets:** `-show-secrets` shows a masked preview + exact source:line. Open
  that URL yourself to grab the full value for your PoC — don't paste live keys
  into reports, and don't authenticate with them.
- **Triage order:** open `report.html`, sort by severity, then dig into
  `high-value.txt`, `apis.txt`, `js-hosts.txt`, `sourcemaps.txt`.
- **Re-scans:** reuse the same `-diff-db` per program so `-monitor`/`-diff` only
  surface what's genuinely new.
- **Identify yourself:** many programs require it — `-H 'X-Bug-Bounty: handle'`
  or `-ua '...'`. These go to the target only, never to providers.

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `command not found` after a flag like `deep]` | Don't type the help screen's `[ ]` or `|`. Write a real value: `-profile standard`. |
| `./funnelrecon: No such file or directory` | Not built or wrong folder. Rebuild: `CGO_ENABLED=1 go build -o funnelrecon ./cmd/funnelrecon`. |
| `gcc not found` | `sudo apt install -y build-essential`, rebuild with `CGO_ENABLED=1`. |
| Getting blocked / 403s | Lower `-rps`, drop active flags, set a `-H`/`-ua` the program expects. |
| `funnelrecon -h` lacks `-show-secrets` | You're on an older build; rebuild from the latest source. |
| Want to stop typing `-authorized` | `-save-config` once, or the `recon()` shell shortcut above. |

---

*FunnelRecon by SydneySpider — authorized reconnaissance, unverified findings only.*
