package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/identity"
	"github.com/mindfire-test/meiosis/internal/review"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

const hostileTask = `Fix <script>alert('x')</script> login`

// apiPost runs a tool through /api/v1 with a bearer token and returns its result.
func apiPost(t *testing.T, e *env, token, tool string, args map[string]any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(args)
	req, err := http.NewRequest(http.MethodPost, e.url+"/api/v1/tools/"+tool, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %v", tool, resp.StatusCode, out)
	}
	return out["result"].(map[string]any)
}

// page GETs a dashboard path, with the token as the HTTP Basic password when given.
func page(t *testing.T, e *env, path, token string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.SetBasicAuth("reviewer", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

// committedAttempt has the agent open, write and commit an attempt whose
// intent title and file content are hostile HTML.
func committedAttempt(t *testing.T, e *env, token string) string {
	t.Helper()
	opened := apiPost(t, e, token, "attempt_open", map[string]any{"task": hostileTask})
	id := opened["id"].(string)
	apiPost(t, e, token, "attempt_write", map[string]any{"attempt": id, "path": "web/login.html", "content": "<script>steal()</script>\n"})
	apiPost(t, e, token, "attempt_commit", map[string]any{"attempt": id, "model": "claude-opus-5", "model_ver": "1", "tools": []string{"edit"}, "prompt": "the secret prompt"})
	return id
}

func TestReviewDashboardRequiresATokenAndRendersEveryLayerSafely(t *testing.T) {
	e := newEnv(t, options{})
	token := bearer(t, e.agentToken())
	id := committedAttempt(t, e, token)

	resp, body := page(t, e, "/review/", "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("no credentials: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if strings.Contains(body, id) {
		t.Fatal("an unauthenticated page shows data")
	}
	if resp, _ = page(t, e, "/review/", "not-a-token"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a bad token: %d", resp.StatusCode)
	}

	for _, path := range []string{"/review/", "/review/attempts/" + id, "/review/attempts/" + id + "/diff"} {
		resp, body = page(t, e, path, token)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d\n%s", path, resp.StatusCode, body)
		}
		if resp.Header.Get("Content-Security-Policy") != review.ContentSecurityPolicy {
			t.Fatalf("%s: CSP = %q", path, resp.Header.Get("Content-Security-Policy"))
		}
		if strings.Contains(body, "<script") || strings.Contains(body, "the secret prompt") {
			t.Fatalf("%s: unescaped HTML or the prompt text in the page:\n%s", path, body)
		}
	}
	_, queue := page(t, e, "/review/", token)
	if !strings.Contains(queue, "Fix &lt;script&gt;") || !strings.Contains(queue, "/review/attempts/"+id) {
		t.Fatalf("the queue lacks the escaped attempt:\n%s", queue)
	}
	_, detail := page(t, e, "/review/attempts/"+id, token)
	for _, want := range []string{"Intent", "Evidence", "Files changed", "web/login.html", "Textual diff", "Agent attestation", "claude-opus-5", "Not retained", "Not delivered"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the attempt page lacks %q", want)
		}
	}
	if _, diff := page(t, e, "/review/attempts/"+id+"/diff", token); !strings.Contains(diff, "&#43;&lt;script&gt;steal()&lt;/script&gt;") {
		t.Fatalf("the diff is not shown escaped:\n%s", diff)
	}
}

func TestReviewDashboardHonoursTheTokensLimits(t *testing.T) {
	e := newEnv(t, options{})
	id := committedAttempt(t, e, bearer(t, e.agentToken()))

	// A token for another principal is refused by the API, so by the page.
	if resp, _ := page(t, e, "/review/", bearer(t, e.humanToken(nil))); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another principal's token: %d, want 403", resp.StatusCode)
	}
	// So is an operation the token does not grant.
	queueOnly := bearer(t, e.agentTokenWith([]string{"review_queue"}))
	if resp, _ := page(t, e, "/review/", queueOnly); resp.StatusCode != http.StatusOK {
		t.Fatalf("queue with review_queue granted: %d", resp.StatusCode)
	}
	if resp, body := page(t, e, "/review/attempts/"+id, queueOnly); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "attempt_review") {
		t.Fatalf("attempt page without attempt_review: %d\n%s", resp.StatusCode, body)
	}
	// mei token review mints exactly the reads the dashboard needs.
	reviewer := strings.TrimSpace(e.mei("token", "review", "--repo", e.root))
	for _, path := range []string{"/review/", "/review/attempts/" + id, "/review/attempts/" + id + "/diff"} {
		if resp, body := page(t, e, path, reviewer); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s with a review token: %d\n%s", path, resp.StatusCode, body)
		}
	}
	write, _ := http.NewRequest(http.MethodPost, e.url+"/api/v1/tools/attempt_open", strings.NewReader(`{"task":"sneak a write in"}`))
	write.Header.Set("Authorization", "Bearer "+reviewer)
	writeResp, err := http.DefaultClient.Do(write)
	if err != nil {
		t.Fatal(err)
	}
	_ = writeResp.Body.Close()
	if writeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("a review token opening an attempt: %d, want 403", writeResp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, e.url+"/review/", nil)
	req.SetBasicAuth("reviewer", bearer(t, e.agentToken()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d, want 405", resp.StatusCode)
	}
}

func TestReviewDashboardWithoutTokensServesThisMachine(t *testing.T) {
	e := newEnv(t, options{unauthenticated: true})
	if resp, body := page(t, e, "/review/", ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Review queue") {
		t.Fatalf("loopback, no tokens configured: %d\n%s", resp.StatusCode, body)
	}
}

// agentTokenWith issues a root token to the server's agent limited to ops.
func (e *env) agentTokenWith(ops []string) specv1.CapabilityToken {
	e.t.Helper()
	principal := e.agentToken().Principal
	return e.humanToken(func(p *identity.IssueParams) { p.Principal, p.Operations = principal, ops })
}
