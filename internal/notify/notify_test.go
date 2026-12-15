package notify

import (
	"strings"
	"testing"
)

func TestPayload(t *testing.T) {
	b, err := Payload("https://discord.com/api/webhooks/1/x", strings.Repeat("a", 3000))
	if err != nil || !strings.Contains(string(b), `"content"`) || len(b) > 2100 {
		t.Fatal(err, len(b))
	}
	b, _ = Payload("https://hooks.slack.com/services/x", "hi")
	if !strings.Contains(string(b), `"text":"hi"`) {
		t.Fatal(string(b))
	}
	if _, err := Payload("http://insecure.example/hook", "x"); err == nil {
		t.Fatal("http webhook must be rejected")
	}
}
