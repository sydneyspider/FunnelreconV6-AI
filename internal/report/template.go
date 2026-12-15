package report

const htmlTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FunnelRecon {{.R.Version}} — {{join .R.Scope ", "}}</title>
<style>
:root{--bg:#0b0f14;--panel:#121821;--line:#1f2a37;--text:#d6e2ee;--muted:#7f8ea3;--cyan:#38d6e8;
--crit:#ff3d71;--high:#ff7a45;--med:#ffc53d;--low:#69b1ff;--info:#8c9db5}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{padding:28px 32px 18px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#0f1620,#0b0f14)}
h1{margin:0;font-size:22px;color:var(--cyan);letter-spacing:.5px}h2{font-size:15px;margin:28px 0 10px;color:var(--cyan);text-transform:uppercase;letter-spacing:1px}
.sub{color:var(--muted);margin-top:6px}.wrap{padding:0 32px 48px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-top:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card b{display:block;font-size:24px}.card span{color:var(--muted);font-size:12px;text-transform:uppercase}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;color:#0b0f14}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}.low{background:var(--low)}.info{background:var(--info)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;cursor:pointer}
td.t{word-break:break-all;max-width:520px}.muted{color:var(--muted)}.next{color:#9fb3c8;font-size:12px}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 12px}
input,select{background:var(--panel);border:1px solid var(--line);color:var(--text);padding:7px 10px;border-radius:8px;font:inherit}
.tag{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 6px;margin:1px;font-size:12px;color:#b9c7d6}
.new{color:#0b0f14;background:#5cf2a5;border-radius:6px;padding:0 6px;font-size:11px;font-weight:700}
.note{border-left:3px solid var(--med);padding:8px 12px;background:#17130a;color:#e9d9a6;margin-top:16px;border-radius:0 8px 8px 0}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:8px 0}summary{cursor:pointer;color:var(--cyan)}
</style></head><body>
<header><h1>▼ FunnelRecon {{.R.Version}}</h1>
<div class="sub">Scope: {{join .R.Scope ", "}}{{if .R.OutOfScope}} · excluded: {{join .R.OutOfScope ", "}}{{end}} · {{.R.ScannedAt.Format "2006-01-02 15:04 MST"}} · by SydneySpider</div>
<div class="cards">
<div class="card"><b>{{.R.Statistics.LiveHosts}}/{{.R.Statistics.DiscoveredHosts}}</b><span>live / hosts</span></div>
<div class="card"><b>{{.R.Statistics.URLs}}</b><span>endpoints</span></div>
<div class="card"><b>{{.R.Statistics.JSFiles}}</b><span>JS analyzed</span></div>
<div class="card"><b>{{.R.Statistics.Params}}</b><span>params mined</span></div>
<div class="card"><b style="color:var(--crit)">{{index .Counts "critical"}}</b><span>critical</span></div>
<div class="card"><b style="color:var(--high)">{{index .Counts "high"}}</b><span>high</span></div>
<div class="card"><b style="color:var(--med)">{{index .Counts "medium"}}</b><span>medium</span></div>
<div class="card"><b style="color:var(--low)">{{index .Counts "low"}}</b><span>low</span></div>
</div>
<div class="note">All entries are <b>unverified leads</b>. Severity is a triage hint, not impact. Confirm manually within program rules; never use discovered credentials.</div>
</header>
<div class="wrap">
<h2>Prioritized leads ({{len .R.Findings}})</h2>
<div class="bar"><input id="q" placeholder="filter… (host, title, category)" size="40">
<select id="sev"><option value="">all severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
<label class="muted"><input type="checkbox" id="onlynew"> new only</label></div>
<table id="f"><thead><tr><th>Sev</th><th>Category</th><th>Lead</th><th>Target</th></tr></thead><tbody>
{{range .R.Findings}}<tr data-sev="{{.Severity}}" data-new="{{.New}}"><td><span class="sev {{.Severity}}">{{.Severity}}</span></td><td>{{.Category}}</td>
<td>{{.Title}} {{if .New}}<span class="new">NEW</span>{{end}}{{if .Detail}}<div class="muted">{{.Detail}}</div>{{end}}{{if .Next}}<div class="next">→ {{.Next}}</div>{{end}}</td><td class="t">{{.Target}}</td></tr>
{{end}}</tbody></table>

<h2>Attack surface ranking</h2>
<table><thead><tr><th>Score</th><th>Host</th><th>Status</th><th>Title</th><th>Tech</th></tr></thead><tbody>
{{range .R.HostScores}}<tr><td>{{.Score}}</td><td class="t">{{.Host}}</td><td>{{if .Status}}{{.Status}}{{end}}</td><td>{{.Title}}</td><td>{{range .Tech}}<span class="tag">{{.}}</span>{{end}}</td></tr>
{{end}}</tbody></table>

<h2>Host fingerprints</h2>
{{range .R.Profiles}}<details><summary>{{.Host}} — [{{.Status}}] {{.Title}}{{if .HighValue}} ⚑ {{join .HighValue ", "}}{{end}}</summary>
<div>URL: {{.URL}} · Server: {{.Server}} · {{.ContentLength}} bytes{{if .CDN}} · CDN: {{join .CDN ", "}}{{end}}{{if .WAF}} · WAF: {{join .WAF ", "}}{{end}}</div>
<div>{{range .Tech}}<span class="tag">{{.Name}}{{if .Version}} {{.Version}}{{end}}</span>{{end}}</div>
{{if .ShodanQuery}}<div>Favicon pivot: <code>{{.ShodanQuery}}</code></div>{{end}}
{{if .Interesting}}<div class="muted">{{join .Interesting " · "}}</div>{{end}}
{{range .Issues}}<div><span class="sev {{.Severity}}">{{.Severity}}</span> {{.ID}} — <span class="muted">{{.Detail}}</span></div>{{end}}
</details>{{end}}

{{if or .R.JSIntel.Hosts .R.JSIntel.GraphQLOps .R.JSIntel.CloudRefs}}<h2>JavaScript intelligence</h2>
{{if .R.JSIntel.Hosts}}<details open><summary>In-scope hosts referenced in JS ({{len .R.JSIntel.Hosts}})</summary>{{range .R.JSIntel.Hosts}}<span class="tag">{{.}}</span>{{end}}</details>{{end}}
{{if .R.JSIntel.CloudRefs}}<details><summary>Cloud storage references ({{len .R.JSIntel.CloudRefs}})</summary>{{range .R.JSIntel.CloudRefs}}<span class="tag">{{.}}</span>{{end}}</details>{{end}}
{{if .R.JSIntel.GraphQLOps}}<details><summary>GraphQL operations ({{len .R.JSIntel.GraphQLOps}})</summary>{{range .R.JSIntel.GraphQLOps}}<span class="tag">{{.}}</span>{{end}}</details>{{end}}
{{end}}
{{if .R.ParamWordlist}}<h2>Target-specific wordlists</h2>
<details><summary>Parameters ({{len .R.ParamWordlist}})</summary>{{range .R.ParamWordlist}}<span class="tag">{{.}}</span>{{end}}</details>
<details><summary>Path segments ({{len .R.PathWordlist}})</summary>{{range .R.PathWordlist}}<span class="tag">{{.}}</span>{{end}}</details>{{end}}
{{if .R.Warnings}}<h2>Coverage warnings ({{len .R.Warnings}})</h2><details><summary>show</summary>{{range .R.Warnings}}<div class="muted">{{.}}</div>{{end}}</details>{{end}}
</div>
<script>
(function(){var q=document.getElementById('q'),s=document.getElementById('sev'),n=document.getElementById('onlynew');
function f(){var t=q.value.toLowerCase(),v=s.value,o=n.checked;document.querySelectorAll('#f tbody tr').forEach(function(r){
var ok=(!t||r.textContent.toLowerCase().indexOf(t)>=0)&&(!v||r.dataset.sev===v)&&(!o||r.dataset.new==='true');r.style.display=ok?'':'none';});}
q.oninput=f;s.onchange=f;n.onchange=f;})();
</script></body></html>`
