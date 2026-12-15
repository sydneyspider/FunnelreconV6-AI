// Masked previews for -show-secrets. A preview reveals only a few edge
// characters (or, for connection URIs, replaces the password) so a report can
// demonstrate a real leak without this tool storing or printing the full
// credential. Retrieve the complete value yourself at the finding's source.
package secretanalyzer

import (
	"net/url"
	"strconv"
	"strings"
)

// Mask returns a short, safe-to-display excerpt of a matched secret.
func Mask(kind, value string) string {
	switch {
	case strings.Contains(kind, "Private key"):
		return "-----BEGIN PRIVATE KEY----- (" + strconv.Itoa(len(value)) + " chars, not shown)"
	case strings.Contains(kind, "URI with embedded password"):
		return maskURIPassword(value)
	default:
		return maskMiddle(value)
	}
}

// maskMiddle keeps a few leading/trailing characters and elides the rest.
// Short values reveal nothing but their presence.
func maskMiddle(v string) string {
	n := len(v)
	switch {
	case n <= 6:
		return "••••"
	case n <= 12:
		return v[:2] + "…" + v[n-2:]
	default:
		return v[:4] + "…" + v[n-4:]
	}
}

// maskURIPassword rewrites user:pass@host so the password becomes ***,
// which is the useful proof for a database/broker connection string.
func maskURIPassword(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return maskMiddle(raw)
	}
	// Rebuild without url encoding so the preview shows literal "***".
	masked := u.Scheme + "://" + u.User.Username() + ":***@" + u.Host + u.Path
	if u.RawQuery != "" {
		masked += "?" + u.RawQuery
	}
	return masked
}
