// Package notify posts short scan summaries to a user-configured webhook
// (Discord, Slack, or generic JSON). Messages contain hostnames, URLs and
// finding titles only — never secret values (FunnelRecon does not keep them).
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Payload builds the provider-specific JSON body.
func Payload(webhook, text string) ([]byte, error) {
	u, err := url.Parse(webhook)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("webhook must be an https URL")
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case strings.HasSuffix(host, "discord.com") || strings.HasSuffix(host, "discordapp.com"):
		return json.Marshal(map[string]string{"content": truncate(text, 1900), "username": "FunnelRecon"})
	case host == "hooks.slack.com":
		return json.Marshal(map[string]string{"text": truncate(text, 3800)})
	default:
		return json.Marshal(map[string]string{"text": truncate(text, 3800), "source": "FunnelRecon"})
	}
}

// Send posts text to the webhook with a short timeout.
func Send(ctx context.Context, webhook, text string) error {
	body, err := Payload(webhook, text)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook HTTP %d", resp.StatusCode)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-20] + "\n…(truncated)"
}
