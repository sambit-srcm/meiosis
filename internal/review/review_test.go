package review

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	attemptID = "att_abc123"
	hostile   = `<script>alert(1)</script>"><img src=x onerror=alert(2)>`
)

// fakeAPI answers the /api/v1 paths the dashboard calls with canned results,
// recording the Authorization header of each call.
type fakeAPI struct {
	results map[string]any        // path -> result
	errors  map[string]apiFailure // path -> failure
	auth    []string
	paths   []string
}

type apiFailure struct {
	status  int
	message string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.paths = append(f.paths, r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	if e, ok := f.errors[r.URL.Path]; ok {
		w.WriteHeader(e.status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "x", "message": e.message}})
		return
	}
	result, ok := f.results[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found", "message": "no pushes are recorded to the ref"}})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}

func hostileAPI() *fakeAPI {
	return &fakeAPI{results: map[string]any{
		"/api/v1/review-queue": map[string]any{"total": 1, "attempts": []any{map[string]any{
			"attempt": attemptID, "intent": "int_x", "intent_title": hostile, "author": hostile,
			"files": map[string]any{"added": 1}, "evidence": map[string]any{"total": 1, "independent_passing": 1},
		}}},
		"/api/v1/attempts/" + attemptID: map[string]any{
			"intent": map[string]any{
				"id": "int_x", "title": hostile, "goal": hostile, "acceptance": []any{map[string]any{"text": hostile}},
				"non_goals": []any{hostile}, "scope": map[string]any{"allow": []any{hostile}, "mode": "enforce"},
				"context_pins": []any{map[string]any{"ref": hostile, "kind": "spec", "digest": "ab"}},
				"created_by":   "human:lakin", "current_status": "attempting",
			},
			"attempt": map[string]any{
				"id": attemptID, "author": "agent:impl", "status": "open", "world": "w1", "base_world": "w0",
				"scope_violations": []any{map[string]any{"path": hostile, "reason": hostile}},
			},
			"committed": true,
			"evidence": map[string]any{
				"counts":  map[string]any{"total": 1, "counted": 1, "independent_passing": 1},
				"records": []any{map[string]any{"id": "ev_1", "kind": hostile, "outcome": "pass", "producer": hostile, "independent": true, "counted": true}},
			},
			"changes": map[string]any{
				"counts": map[string]any{"added": 2},
				"files": []any{
					map[string]any{"path": hostile, "status": "added", "after_size": 12},
					map[string]any{"path": "javascript:alert(3)", "status": "added", "after_size": 1},
				},
			},
			"attestation": map[string]any{
				"agent": "agent:impl", "model": hostile, "model_ver": "1", "tools": []any{hostile},
				"prompt_hash": strings.Repeat("ab", 32), "tokens_in": 10, "tokens_out": 20, "cost_micros": 1500, "transcript_retained": false,
			},
		},
		"/api/v1/attempts/" + attemptID + "/diff": map[string]any{
			"attempt": attemptID, "against": "base world w0",
			"changes": []any{map[string]any{"path": hostile, "status": "added", "diff": "--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+" + hostile + "\n"}},
		},
	}}
}

func newTestHandler(t *testing.T, api http.Handler, loopbackOnly bool) *Handler {
	t.Helper()
	h, err := New(Config{API: api, LoopbackOnly: loopbackOnly, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(t *testing.T, h http.Handler, path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:5555"
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPagesEscapeEverythingTheAPIReturns(t *testing.T) {
	h := newTestHandler(t, hostileAPI(), false)
	for _, path := range []string{"/review/", "/review/attempts/" + attemptID, "/review/attempts/" + attemptID + "/diff"} {
		rec := get(t, h, path, nil)
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d\n%s", path, rec.Code, body)
		}
		for _, bad := range []string{"<script", "<img", `href="javascript:`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: output contains %q unescaped", path, bad)
			}
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(body, "&#34;&gt;&lt;img") {
			t.Errorf("%s: the hostile value is not shown, escaped", path)
		}
	}
}

func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	h := newTestHandler(t, hostileAPI(), false)
	for _, path := range []string{"/review/", "/review/attempts/" + attemptID, "/review/nope", "/review/static/review.css"} {
		rec := get(t, h, path, nil)
		hdr := rec.Header()
		if hdr.Get("Content-Security-Policy") != ContentSecurityPolicy {
			t.Errorf("%s: CSP = %q", path, hdr.Get("Content-Security-Policy"))
		}
		if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("X-Frame-Options") != "DENY" || hdr.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers = %v", path, hdr)
		}
	}
	if !strings.Contains(ContentSecurityPolicy, "default-src 'none'") || strings.Contains(ContentSecurityPolicy, "script-src") || strings.Contains(ContentSecurityPolicy, "unsafe") {
		t.Fatalf("the policy must allow no script: %s", ContentSecurityPolicy)
	}
	if rec := get(t, h, "/review/", nil); rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("review pages must not be cached")
	}
	if rec := get(t, h, "/review/static/review.css", nil); !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("stylesheet content type = %q", rec.Header().Get("Content-Type"))
	}
}

// eventHandler matches an event-handler attribute inside a real tag. Escaped
// text cannot match: it has no raw "<".
var eventHandler = regexp.MustCompile(`<[^>]*\son[a-z]+\s*=`)

func TestNoPageHasScriptsInlineStylesOrRemoteResources(t *testing.T) {
	h := newTestHandler(t, hostileAPI(), false)
	for _, path := range []string{"/review/", "/review/attempts/" + attemptID, "/review/attempts/" + attemptID + "/diff", "/review/nope"} {
		body := get(t, h, path, nil).Body.String()
		for _, bad := range []string{"<script", " style=", "<style", "http://", "https://"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: contains %q", path, bad)
			}
		}
		if m := eventHandler.FindString(body); m != "" {
			t.Errorf("%s: contains an event handler: %s", path, m)
		}
	}
}

func TestTheCallersTokenIsPassedToTheAPIAndA401AsksForIt(t *testing.T) {
	api := hostileAPI()
	h := newTestHandler(t, api, false)

	get(t, h, "/review/", func(r *http.Request) { r.SetBasicAuth("anyone", "tok-basic") })
	get(t, h, "/review/", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok-bearer") })
	get(t, h, "/review/", nil)
	if api.auth[0] != "Bearer tok-basic" || api.auth[1] != "Bearer tok-bearer" || api.auth[2] != "" {
		t.Fatalf("API saw Authorization %q", api.auth)
	}

	api.errors = map[string]apiFailure{"/api/v1/review-queue": {http.StatusUnauthorized, "capability_token is required"}}
	rec := get(t, h, "/review/", nil)
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("401: status %d, WWW-Authenticate %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if !strings.Contains(rec.Body.String(), "mei token bearer") {
		t.Fatal("the sign-in page should say how to get a token")
	}
}

func TestAPIRefusalsAreShownAndServerFailuresAreNot(t *testing.T) {
	api := hostileAPI()
	h := newTestHandler(t, api, false)
	api.errors = map[string]apiFailure{
		"/api/v1/review-queue":          {http.StatusForbidden, "capability token does not permit this operation: " + hostile},
		"/api/v1/attempts/" + attemptID: {http.StatusInternalServerError, "sqlite: disk I/O error at /var/lib/meiosis/secret.db"},
	}
	rec := get(t, h, "/review/", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does not permit this operation") || strings.Contains(rec.Body.String(), "<script") {
		t.Fatalf("403: %d\n%s", rec.Code, rec.Body.String())
	}
	rec = get(t, h, "/review/attempts/"+attemptID, nil)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret.db") || strings.Contains(rec.Body.String(), "sqlite") {
		t.Fatalf("500 leaks its cause: %d\n%s", rec.Code, rec.Body.String())
	}
}

func TestOnlyReadsOfWellFormedPathsReachTheAPI(t *testing.T) {
	api := hostileAPI()
	h := newTestHandler(t, api, false)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/review/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: status %d, want 405", method, rec.Code)
		}
	}
	for _, path := range []string{"/review/attempts/..%2Fsecrets", "/review/attempts/att_ABC", "/review/attempts/int_x", "/review/attempts/" + attemptID + "/oplog", "/review/other"} {
		if rec := get(t, h, path, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, rec.Code)
		}
	}
	if len(api.paths) != 0 {
		t.Fatalf("refused requests reached the API: %v", api.paths)
	}
}

func TestWithoutTokensTheDashboardIsOnlyServedLocally(t *testing.T) {
	h := newTestHandler(t, hostileAPI(), true)
	if rec := get(t, h, "/review/", func(r *http.Request) { r.RemoteAddr = "10.1.2.3:4000" }); rec.Code != http.StatusForbidden {
		t.Fatalf("remote: status %d, want 403", rec.Code)
	}
	if rec := get(t, h, "/review/", func(r *http.Request) { r.RemoteAddr = "[::1]:4000" }); rec.Code != http.StatusOK {
		t.Fatalf("loopback: status %d, want 200", rec.Code)
	}
}

func TestTheAttemptPageDisclosesTheFiveLayersInOrder(t *testing.T) {
	h := newTestHandler(t, hostileAPI(), false)
	body := get(t, h, "/review/attempts/"+attemptID, nil).Body.String()
	last := -1
	for _, layer := range []string{"Intent", "Evidence", "Files changed", "Textual diff", "Agent attestation"} {
		i := strings.Index(body, layer+" ")
		if i < 0 {
			i = strings.Index(body, layer+"<")
		}
		if i < 0 || i < last {
			t.Fatalf("layer %q missing or out of order", layer)
		}
		last = i
	}
	for _, want := range []string{strings.Repeat("ab", 32), "Not retained", "Not delivered", "/review/attempts/" + attemptID + "/diff?path="} {
		if !strings.Contains(body, want) {
			t.Errorf("attempt page lacks %q", want)
		}
	}
}
