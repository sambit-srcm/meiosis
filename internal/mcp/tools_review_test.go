package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/internal/identity"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func TestReviewQueueListsCommittedOpenAttemptsNewestFirst(t *testing.T) {
	s, issuer := enforcingServer(t)
	older := seedDelivered(t, s, "Older", map[string]string{"src/a.go": "package a\n"}, false)
	newer := seedDelivered(t, s, "Newer", map[string]string{"src/a.go": "package a\n", "src/b.go": "package b\n"}, false)
	// Neither an attempt that has committed nothing nor an abandoned one waits for review.
	if _, err := s.Graph.OpenAttempt(context.Background(), graph.OpenAttemptParams{Intent: older.intent.ID, Author: s.Principal}, s.Key); err != nil {
		t.Fatal(err)
	}

	a := newAPI(t, s)
	bearer := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent))}
	status, out, _ := a.do("GET", "/api/v1/review-queue", nil, bearer)
	if status != 200 {
		t.Fatalf("status %d: %v", status, out)
	}
	res := out["result"].(map[string]any)
	items := res["attempts"].([]any)
	if len(items) != 2 || res["total"].(float64) != 2 {
		t.Fatalf("queue = %v, want the two committed attempts", res)
	}
	first := items[0].(map[string]any)
	if first["attempt"] != newer.attempt.ID || first["intent_title"] != "Newer" || first["author"] != s.Principal {
		t.Fatalf("first = %v, want the newer attempt", first)
	}
	files := first["files"].(map[string]any)
	evidence := first["evidence"].(map[string]any)
	if files["added"].(float64) != 2 || evidence["total"].(float64) != 1 || evidence["independent_passing"].(float64) != 1 {
		t.Fatalf("first = %v", first)
	}

	status, out, _ = a.do("GET", "/api/v1/review-queue?limit=1", nil, bearer)
	if status != 200 || len(out["result"].(map[string]any)["attempts"].([]any)) != 1 {
		t.Fatalf("limit=1: %d %v", status, out)
	}

	bound := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, older.intent.ID))}
	_, out, _ = a.do("GET", "/api/v1/review-queue", nil, bound)
	items = out["result"].(map[string]any)["attempts"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["attempt"] != older.attempt.ID {
		t.Fatalf("a bound token's queue = %v, want only its intent's attempt", items)
	}
}

func TestAttemptReviewDisclosesEveryLayerAndNeverThePrompt(t *testing.T) {
	s, issuer := enforcingServer(t)
	d := seedDelivered(t, s, "Fix auth", map[string]string{"src/a.go": "package a\n"}, false)
	a := newAPI(t, s)
	bearer := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent))}

	status, out, _ := a.do("GET", "/api/v1/attempts/"+d.attempt.ID, nil, bearer)
	if status != 200 {
		t.Fatalf("status %d: %v", status, out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "fix the bug") {
		t.Fatal("the review exposes the prompt text; only its digest is kept")
	}
	res := out["result"].(map[string]any)
	intent := res["intent"].(map[string]any)
	evidence := res["evidence"].(map[string]any)
	changes := res["changes"].(map[string]any)
	att := res["attestation"].(map[string]any)
	if intent["title"] != "Fix auth" || intent["goal"] != "g" {
		t.Fatalf("intent layer = %v", intent)
	}
	if len(evidence["records"].([]any)) != 1 || evidence["counts"].(map[string]any)["independent_passing"].(float64) != 1 {
		t.Fatalf("evidence layer = %v", evidence)
	}
	if f := changes["files"].([]any); len(f) != 1 || f[0].(map[string]any)["path"] != "src/a.go" || f[0].(map[string]any)["status"] != "added" {
		t.Fatalf("change layer = %v", changes)
	}
	if att["model"] != "claude-opus-5" || len(att["prompt_hash"].(string)) != 64 || att["transcript_retained"] != false {
		t.Fatalf("attestation layer = %v", att)
	}

	status, out, _ = a.do("GET", "/api/v1/attempts/"+d.attempt.ID+"/diff", nil, bearer)
	if status != 200 {
		t.Fatalf("diff: %d %v", status, out)
	}
	entry := out["result"].(map[string]any)["changes"].([]any)[0].(map[string]any)
	if !strings.Contains(entry["diff"].(string), "+package a") {
		t.Fatalf("diff layer = %v", entry)
	}

	status, out, _ = a.do("GET", "/api/v1/attempts/"+d.attempt.ID+"/standing", nil, bearer)
	if status != 200 || out["result"].(map[string]any)["state"] != "verified" {
		t.Fatalf("standing: %d %v", status, out)
	}
}

func TestReviewResourcesRefuseWhatTheyShould(t *testing.T) {
	s, issuer := enforcingServer(t)
	d := seedDelivered(t, s, "Fix auth", map[string]string{"src/a.go": "package a\n"}, false)
	a := newAPI(t, s)
	bearer := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent))}

	readOnly, err := identity.Issue(identity.IssueParams{
		Principal: s.Principal, Intent: specv1.CapabilityTokenAnyIntent, Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce},
		Operations: []string{"review_queue"}, TTL: time.Hour, IssuedBy: "human:lakin",
	}, issuer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	queueOnly, err := identity.Bearer(readOnly)
	if err != nil {
		t.Fatal(err)
	}
	other := seedDelivered(t, s, "Other", map[string]string{"src/b.go": "package b\n"}, false)
	bound := "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, d.intent.ID))

	for _, tc := range []struct {
		name, method, path string
		header             map[string]string
		status             int
	}{
		{"no token", "GET", "/api/v1/review-queue", nil, 401},
		{"garbage token", "GET", "/api/v1/review-queue", map[string]string{"Authorization": "Bearer not-a-token"}, 401},
		{"operation not granted", "GET", "/api/v1/attempts/" + d.attempt.ID, map[string]string{"Authorization": "Bearer " + queueOnly}, 403},
		{"another intent's attempt", "GET", "/api/v1/attempts/" + other.attempt.ID, map[string]string{"Authorization": bound}, 403},
		{"unknown attempt", "GET", "/api/v1/attempts/att_nope", bearer, 404},
		{"no such sub-resource", "GET", "/api/v1/attempts/" + d.attempt.ID + "/secrets", bearer, 404},
		{"nested path", "GET", "/api/v1/attempts/" + d.attempt.ID + "/diff/x", bearer, 404},
		{"bad limit", "GET", "/api/v1/review-queue?limit=-1", bearer, 400},
		{"mutation", "POST", "/api/v1/review-queue", bearer, 405},
		{"delete", "DELETE", "/api/v1/attempts/" + d.attempt.ID, bearer, 405},
		{"cross origin", "GET", "/api/v1/review-queue", map[string]string{"Authorization": bearer["Authorization"], "Origin": "https://evil.example"}, 403},
	} {
		status, out, _ := a.do(tc.method, tc.path, nil, tc.header)
		if status != tc.status {
			t.Errorf("%s: status %d (%v), want %d", tc.name, status, out, tc.status)
		}
	}
	if status, _, _ := a.do("GET", "/api/v1/review-queue", nil, map[string]string{"Authorization": "Bearer " + queueOnly}); status != 200 {
		t.Fatalf("a token granting review_queue is refused the queue: %d", status)
	}
}
