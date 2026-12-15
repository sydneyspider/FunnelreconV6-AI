// Scoped HTTP client: redirect constraints, public-IP checks, timeouts,
// global request rate and bounded response bodies. All added fetches MUST
// call Client.Fetch; never use a default unscoped http.Get.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"funnelrecon/internal/sources"
	"funnelrecon/internal/utils"
)

type Client struct {
	HTTP         *http.Client
	Scope        utils.Scope
	limiter      <-chan time.Time
	ticker       *time.Ticker
	maxBody      int64
	allowPrivate bool
	OnEvent      func(string)
	// v6: identification headers many bug bounty programs require
	// (e.g. "X-Bug-Bounty: yourhandle"). Sent to in-scope targets only,
	// never to third-party providers.
	UserAgent    string
	ExtraHeaders map[string]string
}

func NewClient(scope utils.Scope, rps int, timeout time.Duration, allowPrivate bool, maxBody int64) *Client {
	if rps < 1 {
		rps = 1
	}
	if rps > 100 {
		rps = 100
	}
	ticker := time.NewTicker(time.Second / time.Duration(rps))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{MaxIdleConns: 128, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: timeout / 2, ResponseHeaderTimeout: timeout, DisableCompression: false}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if allowPrivate || utils.PublicIP(ip) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
		}
		return nil, fmt.Errorf("no permitted address for %s", host)
	}
	c := &Client{Scope: scope, limiter: ticker.C, ticker: ticker, maxBody: maxBody, allowPrivate: allowPrivate}
	c.HTTP = &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if c.OnEvent != nil {
			c.OnEvent("REDIRECT " + safeWatchURL(req.URL))
		}
		if len(via) >= 3 {
			return errors.New("redirect limit exceeded")
		}
		// API provider redirects are allowed only to the original provider.
		original := via[0].URL.Hostname()
		if isProvider(original) {
			if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), original) || req.URL.Port() != via[0].URL.Port() {
				return errors.New("provider redirected to another host")
			}
			return nil
		}
		if !scope.ContainsURL(req.URL.String()) || (!allowPrivate && unusualPort(req.URL)) {
			return errors.New("redirect escaped target scope")
		}
		return nil
	}}
	return c
}
func unusualPort(u *url.URL) bool {
	p := u.Port()
	return p != "" && !((u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443"))
}
func (c *Client) Close() { c.ticker.Stop(); c.HTTP.CloseIdleConnections() }

// Wait uses the SAME global request budget for optional explicit TCP connects.
func (c *Client) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.limiter:
		return nil
	}
}
func isProvider(h string) bool {
	switch h {
	case "crt.sh", "otx.alienvault.com", "web.archive.org", "index.commoncrawl.org", "api.securitytrails.com", "internetdb.shodan.io":
		return true
	}
	for _, p := range sources.Hosts {
		if h == p {
			return true
		}
	}
	return false
}

// Response is the full result of FetchFull.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

func (c *Client) Fetch(ctx context.Context, raw string, provider bool, maxSize int64) ([]byte, string, int, error) {
	r, err := c.do(ctx, raw, provider, maxSize, nil)
	if r.Header == nil {
		return r.Body, "", r.Status, err
	}
	return r.Body, r.Header.Get("Content-Type"), r.Status, err
}

// FetchFull is Fetch for in-scope targets that also returns headers and
// accepts extra request headers (used by fingerprinting, exposure and CORS
// checks). Non-2xx/3xx statuses are returned with an error AND the response.
func (c *Client) FetchFull(ctx context.Context, raw string, maxSize int64, headers map[string]string) (Response, error) {
	return c.do(ctx, raw, false, maxSize, headers)
}

func (c *Client) do(ctx context.Context, raw string, provider bool, maxSize int64, headers map[string]string) (Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Response{}, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return Response{}, errors.New("unsupported scheme")
	}
	if provider {
		if !isProvider(u.Hostname()) || u.Scheme != "https" {
			return Response{}, errors.New("untrusted provider URL")
		}
	} else if !c.Scope.ContainsURL(raw) || (!c.allowPrivate && unusualPort(u)) {
		return Response{}, errors.New("out-of-scope URL or nonstandard port")
	}
	if u.User != nil {
		return Response{}, errors.New("credentialed URL rejected")
	}
	select {
	case <-ctx.Done():
		return Response{}, ctx.Err()
	case <-c.limiter:
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return Response{}, err
	}
	if c.OnEvent != nil {
		c.OnEvent("GET " + safeWatchURL(u))
	}
	ua := "FunnelRecon/6.0 (authorized security research; SydneySpider)"
	if c.UserAgent != "" && !provider {
		ua = c.UserAgent
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html,application/json,application/javascript,text/javascript,*/*;q=0.5")
	if !provider {
		for k, v := range c.ExtraHeaders {
			req.Header.Set(k, v)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}
	switch u.Hostname() {
	case "www.virustotal.com":
		if key := os.Getenv("VIRUSTOTAL_API_KEY"); key != "" {
			req.Header.Set("x-apikey", key)
		}
	case "dns.projectdiscovery.io":
		if key := os.Getenv("CHAOS_API_KEY"); key != "" {
			req.Header.Set("Authorization", key)
		}
	case "urlscan.io":
		if key := os.Getenv("URLSCAN_API_KEY"); key != "" {
			req.Header.Set("API-Key", key)
		}
	}
	if u.Hostname() == "api.securitytrails.com" {
		if key := os.Getenv("SECURITYTRAILS_API_KEY"); key != "" {
			req.Header.Set("APIKEY", key)
		}
	}
	if u.Hostname() == "otx.alienvault.com" {
		if key := os.Getenv("OTX_API_KEY"); key != "" {
			req.Header.Set("X-OTX-API-KEY", key)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if c.OnEvent != nil {
			c.OnEvent("REQUEST ERROR " + safeWatchURL(u) + " (connection, timeout or scoped redirect)")
		}
		return Response{}, err
	}
	defer resp.Body.Close()
	if c.OnEvent != nil {
		c.OnEvent(fmt.Sprintf("HTTP %d %s", resp.StatusCode, safeWatchURL(u)))
	}
	if maxSize <= 0 || maxSize > c.maxBody {
		maxSize = c.maxBody
	}
	out := Response{Status: resp.StatusCode, Header: resp.Header}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return out, err
	}
	if int64(len(body)) > maxSize {
		return Response{Status: resp.StatusCode, Header: resp.Header}, fmt.Errorf("response over %s bytes", strconv.FormatInt(maxSize, 10))
	}
	out.Body = body
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return out, nil
}

// safeWatchURL avoids leaking credential-bearing query values in verbose output.
func safeWatchURL(u *url.URL) string {
	keys := make([]string, 0, len(u.Query()))
	for key := range u.Query() {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	path := utils.RedactEmbeddedTokens(u.EscapedPath())
	if path == "" {
		path = "/"
	}
	out := u.Scheme + "://" + u.Host + path
	if len(keys) > 0 {
		out += "?" + strings.Join(keys, "&") + "=[REDACTED values]"
	}
	return out
}

func safeWatchURLString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[invalid URL]"
	}
	return safeWatchURL(u)
}
