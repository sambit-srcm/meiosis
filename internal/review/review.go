// Package review serves the read-only review dashboard (FR-5.1): an HTML view
// of the review queue and of each attempt, disclosed layer by layer (intent,
// evidence, file changes, textual diff, agent attestation).
//
// Every page is built from the JSON API: the handler calls the /api/v1
// endpoints in process, with the caller's own credentials, and renders what
// they return. It holds no store and imports nothing of the domain, so the
// dashboard can show nothing the API would not, and every check the API makes
// (token, operation, intent binding) applies to the pages unchanged.
//
// Pages are rendered with html/template, which escapes every value for the
// context it lands in; no value is ever marked as trusted HTML. Responses carry
// a Content-Security-Policy that allows no script at all, and only the
// stylesheet served here.
package review

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Prefix is the path the dashboard is served under.
const Prefix = "/review/"

// ContentSecurityPolicy is sent with every response. No script may run, and
// the only resource a page may load is the stylesheet from this origin.
const ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

//go:embed templates/*.html static/review.css
var assets embed.FS

// Config is what the dashboard needs.
type Config struct {
	// API serves /api/v1/. Every page is built from its responses.
	API http.Handler
	// LoopbackOnly refuses requests from non-loopback addresses. Set it when
	// the server runs without capability tokens, so the dashboard is never
	// open to the network unauthenticated.
	LoopbackOnly bool
	Logger       *slog.Logger
}

// Handler serves the dashboard under Prefix.
type Handler struct {
	cfg   Config
	pages map[string]*template.Template
	css   []byte
}

var attemptIDPattern = regexp.MustCompile(`^att_[a-z0-9]{1,128}$`)

// New parses the templates and returns the dashboard handler.
func New(cfg Config) (*Handler, error) {
	if cfg.API == nil {
		return nil, errors.New("review: an API handler is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	h := &Handler{cfg: cfg, pages: map[string]*template.Template{}}
	for _, page := range []string{"queue", "attempt", "diff", "error"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("review: parse %s: %w", page, err)
		}
		h.pages[page] = t
	}
	css, err := fs.ReadFile(assets, "static/review.css")
	if err != nil {
		return nil, fmt.Errorf("review: read stylesheet: %w", err)
	}
	h.css = css
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secure(w.Header())
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		h.fail(w, http.StatusMethodNotAllowed, "The review dashboard is read-only. Changes are made through the API and the CLI.")
		return
	}
	if h.cfg.LoopbackOnly && !fromLoopback(r) {
		h.fail(w, http.StatusForbidden, "This server runs without capability tokens, so the review dashboard is only served to this machine. Configure an issuer key to serve it to others.")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, Prefix)
	if rest == "static/review.css" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(h.css)
		return
	}
	token := credentials(r)
	switch {
	case rest == "":
		h.queue(w, r, token)
	case strings.HasPrefix(rest, "attempts/"):
		id, sub, _ := strings.Cut(strings.TrimPrefix(rest, "attempts/"), "/")
		if !attemptIDPattern.MatchString(id) {
			h.fail(w, http.StatusNotFound, "No such page.")
			return
		}
		switch sub {
		case "":
			h.attempt(w, r, token, id)
		case "diff":
			h.diff(w, r, token, id)
		default:
			h.fail(w, http.StatusNotFound, "No such page.")
		}
	default:
		h.fail(w, http.StatusNotFound, "No such page.")
	}
}

func (h *Handler) queue(w http.ResponseWriter, r *http.Request, token string) {
	var q queueView
	if status, msg := h.fetch(r, token, "review-queue", nil, &q); status != http.StatusOK {
		h.fail(w, status, msg)
		return
	}
	h.render(w, "queue", "Review queue", q)
}

type attemptPage struct {
	Review       reviewView
	Standing     *standingView
	StandingNote string
}

func (h *Handler) attempt(w http.ResponseWriter, r *http.Request, token, id string) {
	page := attemptPage{}
	if status, msg := h.fetch(r, token, "attempts/"+id, nil, &page.Review); status != http.StatusOK {
		h.fail(w, status, msg)
		return
	}
	query := url.Values{}
	for _, key := range []string{"ref", "repo"} {
		if v := r.URL.Query().Get(key); v != "" {
			query.Set(key, v)
		}
	}
	var standing standingView
	switch status, msg := h.fetch(r, token, "attempts/"+id+"/standing", query, &standing); status {
	case http.StatusOK:
		page.Standing = &standing
	case http.StatusNotFound:
		page.StandingNote = "Not delivered: no push to the ref is recorded."
	default:
		page.StandingNote = "Standing is unavailable: " + msg
	}
	h.render(w, "attempt", page.Review.Intent.Title, page)
}

type diffPage struct {
	Attempt string
	Path    string
	Diff    diffView
}

func (h *Handler) diff(w http.ResponseWriter, r *http.Request, token, id string) {
	page := diffPage{Attempt: id, Path: r.URL.Query().Get("path")}
	query := url.Values{}
	if page.Path != "" {
		query.Set("path", page.Path)
	}
	if status, msg := h.fetch(r, token, "attempts/"+id+"/diff", query, &page.Diff); status != http.StatusOK {
		h.fail(w, status, msg)
		return
	}
	h.render(w, "diff", "Diff of "+shortID(id), page)
}

// fetch calls GET /api/v1/{path} in process with the caller's token and decodes
// the result into into. It returns the status, and for a failure the API's
// message, which is written for clients.
func (h *Handler) fetch(r *http.Request, token, path string, query url.Values, into any) (int, string) {
	req := r.Clone(r.Context())
	req.Method = http.MethodGet
	req.URL = &url.URL{Path: "/api/v1/" + path, RawQuery: query.Encode()}
	req.RequestURI = req.URL.RequestURI()
	req.Body = http.NoBody
	req.ContentLength = 0
	req.Header = http.Header{}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := &recorder{header: http.Header{}, status: http.StatusOK}
	h.cfg.API.ServeHTTP(rec, req)
	if rec.status != http.StatusOK {
		var e apiError
		_ = json.Unmarshal(rec.body.Bytes(), &e)
		if rec.status >= http.StatusInternalServerError {
			h.cfg.Logger.Error("review: API failure", "path", path, "status", rec.status, "code", e.Error.Code, "message", e.Error.Message)
			return rec.status, ""
		}
		return rec.status, e.Error.Message
	}
	var env apiEnvelope[json.RawMessage]
	err := json.Unmarshal(rec.body.Bytes(), &env)
	if err == nil {
		err = json.Unmarshal(env.Result, into)
	}
	if err != nil {
		h.cfg.Logger.Error("review: decode API response", "path", path, "err", err)
		return http.StatusInternalServerError, ""
	}
	return http.StatusOK, ""
}

type layoutData struct {
	Title string
	Page  any
}

func (h *Handler) render(w http.ResponseWriter, page, title string, data any) {
	var buf bytes.Buffer
	if err := h.pages[page].Execute(&buf, layoutData{Title: title, Page: data}); err != nil {
		h.cfg.Logger.Error("review: render", "page", page, "err", err)
		h.fail(w, http.StatusInternalServerError, "")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

type errorPage struct {
	Status  int
	Reason  string
	Message string
	SignIn  bool
}

// fail renders an error page. A 401 asks the browser for credentials the way
// git does: HTTP Basic, with the capability token as the password. Server
// failures say nothing about their cause; it is logged instead.
func (h *Handler) fail(w http.ResponseWriter, status int, message string) {
	page := errorPage{Status: status, Reason: http.StatusText(status), Message: message}
	switch {
	case status == http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", `Basic realm="meiosis review", charset="UTF-8"`)
		page.SignIn = true
	case status >= http.StatusInternalServerError:
		page.Message = "The server could not build this page. The cause is in its log."
	}
	var buf bytes.Buffer
	if err := h.pages["error"].Execute(&buf, layoutData{Title: page.Reason, Page: page}); err != nil {
		h.cfg.Logger.Error("review: render error page", "err", err)
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// secure sets the headers every dashboard response carries.
func secure(h http.Header) {
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// credentials extracts the capability token as git sends it: "Bearer <token>",
// or HTTP Basic with the token as the password.
func credentials(r *http.Request) string {
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(token)
	}
	if _, password, ok := r.BasicAuth(); ok {
		return strings.TrimSpace(password)
	}
	return ""
}

func fromLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// recorder captures an in-process API response.
type recorder struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if !r.wrote {
		r.status, r.wrote = status, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.body.Write(b)
}

// ---- template helpers -----------------------------------------------------

var funcs = template.FuncMap{
	"short":      shortID,
	"when":       func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"join":       strings.Join,
	"size":       humanSize,
	"lines":      diffLines,
	"state":      stateClass,
	"upper":      strings.ToUpper,
	"attemptURL": func(id string) string { return Prefix + "attempts/" + url.PathEscape(id) },
	"diffURL": func(id, path string) string {
		u := Prefix + "attempts/" + url.PathEscape(id) + "/diff"
		if path != "" {
			u += "?" + url.Values{"path": {path}}.Encode()
		}
		return u
	},
	"micros": func(m int64) string { return fmt.Sprintf("$%.4f", float64(m)/1e6) },
}

func shortID(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

func humanSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// stateClass maps a standing state to one of a fixed set of CSS classes, so no
// value from the API ever becomes a class name.
func stateClass(state string) string {
	switch state {
	case "verified", "stale", "unverified":
		return state
	}
	return "unknown"
}

type diffLine struct {
	Kind string // one of add, del, hunk, meta, ctx
	Text string
}

func diffLines(diff string) []diffLine {
	raw := strings.Split(strings.TrimSuffix(diff, "\n"), "\n")
	out := make([]diffLine, 0, len(raw))
	for _, l := range raw {
		kind := "ctx"
		switch {
		case strings.HasPrefix(l, "+++"), strings.HasPrefix(l, "---"), strings.HasPrefix(l, `\`):
			kind = "meta"
		case strings.HasPrefix(l, "@@"):
			kind = "hunk"
		case strings.HasPrefix(l, "+"):
			kind = "add"
		case strings.HasPrefix(l, "-"):
			kind = "del"
		}
		out = append(out, diffLine{Kind: kind, Text: l})
	}
	return out
}
