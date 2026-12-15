// Shared scan configuration and JSON report models. The v4 secret finding
// type excludes raw credential material by design.
package scanner

import (
	"funnelrecon/internal/exposure"
	"funnelrecon/internal/fingerprint"
	"funnelrecon/internal/intelligence"
	"funnelrecon/internal/jsanalyzer"
	"funnelrecon/internal/secretanalyzer"
	"time"
)

// Config holds bounded scan settings. New network features must expose a cap.
type Config struct {
	Domain             string
	List               string
	Workers            int
	RPS                int
	MaxHosts           int
	MaxURLs            int
	MaxArchive         int
	MaxJS              int
	MaxDepth           int
	Timeout            time.Duration
	MaxBody            int64
	MaxFormPages       int
	MaxSecretResources int // Additional observed HTML/JSON/config URLs to inspect; 0 disables this pass.
	AllowPrivate       bool
	NoArchive          bool
	Watcher            bool
	OnEvent            func(string)
	Diff               bool
	DiffDB             string
	Out                string
	// Additive infrastructure collection. Disabled unless -intel (or a subflag).
	Intel         bool
	IntelOnly     bool
	DNSHistory    bool
	InternetDB    bool
	KEVFile       string
	MaxIntelHosts int
	MaxIntelIPs   int
	VerifyPorts   bool
	VerifyIPFile  string
	TCPPorts      string
	MapOut        string
	// v6 additions. Active features are opt-in (or enabled by -profile deep).
	Exclude          string            // out-of-scope host/wildcard file
	NoExtraSources   bool              // disable v6 passive subdomain/URL providers
	BruteWordlist    string            // DNS-only brute force wordlist (opt-in)
	MaxBrute         int               // cap on brute-force names per root
	Permute          bool              // altdns-style permutations of known names (DNS-only)
	MaxPermutations  int               // cap on permutation names
	Resolvers        string            // optional resolver list file
	Robots           bool              // fetch robots.txt + sitemap.xml per live host
	Favicon          bool              // fetch favicon for Shodan mmh3 pivot hash
	SourceMaps       bool              // fetch in-scope JS source maps referenced by JS
	Exposures        bool              // curated exposure checks (.git, .env, actuator...)
	CORS             bool              // one benign Origin-reflection probe per live host
	MaxExposureHosts int               // cap hosts receiving exposure/CORS checks
	UserAgent        string            // custom UA for in-scope requests
	Headers          map[string]string // program identification headers (-H)
	ShowSecrets      bool              // print MASKED secret previews for reporting (full value never stored)
}

// Candidate is an unverified parameter/path lead, NOT a confirmed finding.
type Candidate struct {
	Method  string   `json:"method,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	URL     string   `json:"url"`
	Source  []string `json:"source"`
	Signals []string `json:"signals"`
	Risk    string   `json:"risk"`
	Status  string   `json:"status"`
}

// Statistics summarizes completed work and coverage limits.
type Statistics struct {
	DiscoveredHosts          int `json:"discovered_hosts"`
	LiveHosts                int `json:"live_hosts"`
	URLs                     int `json:"urls"`
	JSFiles                  int `json:"js_files_analyzed"`
	Candidates               int `json:"candidates"`
	SecretIndicators         int `json:"secret_indicators"`
	SecretResourcesInspected int `json:"secret_resources_inspected,omitempty"`
	TakeoverCandidates       int `json:"takeover_candidates"`
	NewEndpoints             int `json:"new_endpoints,omitempty"`
	HTMLPagesInspected       int `json:"html_pages_inspected,omitempty"`
	Forms                    int `json:"forms_discovered,omitempty"`
	NakedAPIs                int `json:"potential_apis,omitempty"`
	InfraRecords             int `json:"infrastructure_dns_records,omitempty"`
	InfraIPs                 int `json:"infrastructure_ips,omitempty"`
	PassivePorts             int `json:"passive_port_observations,omitempty"`
	CVEReferences            int `json:"unverified_ip_cve_references,omitempty"`
	// v6
	BruteResolved     int `json:"dns_bruteforce_resolved,omitempty"`
	PermutationsFound int `json:"permutations_resolved,omitempty"`
	Exposures         int `json:"exposure_leads,omitempty"`
	CORSFindings      int `json:"cors_leads,omitempty"`
	SourceMaps        int `json:"source_maps,omitempty"`
	JSHosts           int `json:"js_referenced_hosts,omitempty"`
	CloudRefs         int `json:"cloud_storage_refs,omitempty"`
	HighValueSurfaces int `json:"high_value_surfaces,omitempty"`
	Params            int `json:"param_wordlist_size,omitempty"`
	RobotsLeads       int `json:"robots_sitemap_leads,omitempty"`
	NewHosts          int `json:"new_hosts,omitempty"`
	NewFindings       int `json:"new_findings,omitempty"`
}

// Report contains redacted findings and scoped discovery metadata only.
type Report struct {
	Tool           string                   `json:"tool"`
	Creator        string                   `json:"creator"`
	ScannedAt      time.Time                `json:"scanned_at"`
	Scope          []string                 `json:"scope"`
	LiveHosts      []string                 `json:"live_hosts"`
	Statistics     Statistics               `json:"statistics"`
	Candidates     []Candidate              `json:"candidates"`
	Forms          []FormFinding            `json:"forms,omitempty"`
	JSFindings     []jsanalyzer.Secret      `json:"js_findings"`
	SecretFindings []secretanalyzer.Finding `json:"secret_findings"`
	Takeovers      []TakeoverFinding        `json:"takeover_findings,omitempty"`
	NewEndpoints   []string                 `json:"new_endpoints,omitempty"`
	DiffEnabled    bool                     `json:"diff_enabled,omitempty"`
	Warnings       []string                 `json:"warnings,omitempty"`
	Infrastructure *intelligence.Report     `json:"infrastructure,omitempty"`
	// v6 additions (all additive; earlier fields are unchanged).
	Version       string                 `json:"version"`
	OutOfScope    []string               `json:"out_of_scope,omitempty"`
	Hosts         []string               `json:"hosts,omitempty"`
	HostSources   map[string][]string    `json:"host_sources,omitempty"`
	Profiles      []fingerprint.Profile  `json:"host_profiles,omitempty"`
	Exposures     []exposure.Finding     `json:"exposures,omitempty"`
	CORS          []exposure.CORSFinding `json:"cors_findings,omitempty"`
	JSIntel       JSIntelSummary         `json:"js_intel"`
	SourceMaps    []SourceMapFinding     `json:"source_maps,omitempty"`
	RobotsLeads   []string               `json:"robots_sitemap_leads,omitempty"`
	Endpoints     []string               `json:"endpoints,omitempty"`
	JSFiles       []string               `json:"js_files,omitempty"`
	ParamWordlist []string               `json:"param_wordlist,omitempty"`
	PathWordlist  []string               `json:"path_wordlist,omitempty"`
	NewHosts      []string               `json:"new_hosts,omitempty"`
	NewFindings   []string               `json:"new_findings,omitempty"`
	Findings      []Finding              `json:"prioritized_findings"`
	HostScores    []HostScore            `json:"host_scores,omitempty"`
}

// JSIntelSummary aggregates jsintel results across all analyzed JS.
type JSIntelSummary struct {
	Hosts        []string `json:"referenced_hosts,omitempty"`
	CloudRefs    []string `json:"cloud_storage_refs,omitempty"`
	InternalRefs []string `json:"internal_refs,omitempty"`
	GraphQLOps   []string `json:"graphql_operations,omitempty"`
}

// SourceMapFinding is an exposed, in-scope JavaScript source map.
type SourceMapFinding struct {
	URL         string   `json:"url"`
	Script      string   `json:"script"`
	Sources     int      `json:"original_sources"`
	SamplePaths []string `json:"sample_paths,omitempty"`
	HasContent  bool     `json:"embeds_source_content"`
}

// Finding is a prioritized, unverified lead shown in reports.
type Finding struct {
	Key      string `json:"key"`
	Severity string `json:"severity"` // critical | high | medium | low | info (TRIAGE hint)
	Category string `json:"category"`
	Title    string `json:"title"`
	Host     string `json:"host,omitempty"`
	Target   string `json:"target"`
	Detail   string `json:"detail,omitempty"`
	Next     string `json:"next_step,omitempty"`
	New      bool   `json:"new,omitempty"`
}

// HostScore ranks hosts by observed attack surface (heuristic).
type HostScore struct {
	Host     string   `json:"host"`
	Score    int      `json:"score"`
	Status   int      `json:"status,omitempty"`
	Title    string   `json:"title,omitempty"`
	Tech     []string `json:"tech,omitempty"`
	Findings int      `json:"findings"`
}
