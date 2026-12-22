package review

import "time"

// The types below are the review pages' view of the /api/v1 JSON. They are
// decoded from the API's responses, never shared with the domain, so a page
// shows exactly what the API returned and nothing the API would not.

type apiEnvelope[T any] struct {
	Result T `json:"result"`
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type changeCounts struct {
	Added    int `json:"added"`
	Modified int `json:"modified"`
	Deleted  int `json:"deleted"`
}

type evidenceCounts struct {
	Total              int `json:"total"`
	Counted            int `json:"counted"`
	IndependentPassing int `json:"independent_passing"`
	Failing            int `json:"failing"`
}

type queueItem struct {
	Attempt         string         `json:"attempt"`
	Intent          string         `json:"intent"`
	IntentTitle     string         `json:"intent_title"`
	Author          string         `json:"author"`
	CreatedAt       time.Time      `json:"created_at"`
	World           string         `json:"world"`
	Files           changeCounts   `json:"files"`
	Evidence        evidenceCounts `json:"evidence"`
	ScopeViolations int            `json:"scope_violations"`
}

type queueView struct {
	Attempts []queueItem `json:"attempts"`
	Total    int         `json:"total"`
}

type criterion struct {
	Text string `json:"text"`
}

type scope struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
	Mode  string   `json:"mode"`
}

type contextPin struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
	Kind   string `json:"kind"`
}

type intentView struct {
	ID            string       `json:"id"`
	Repo          string       `json:"repo"`
	Title         string       `json:"title"`
	Goal          string       `json:"goal"`
	Acceptance    []criterion  `json:"acceptance"`
	NonGoals      []string     `json:"non_goals"`
	Scope         scope        `json:"scope"`
	ContextPins   []contextPin `json:"context_pins"`
	CreatedBy     string       `json:"created_by"`
	CreatedAt     time.Time    `json:"created_at"`
	CurrentStatus string       `json:"current_status"`
	SupersededBy  string       `json:"superseded_by"`
}

type scopeViolation struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type attemptView struct {
	ID              string           `json:"id"`
	Intent          string           `json:"intent"`
	Author          string           `json:"author"`
	World           string           `json:"world"`
	BaseWorld       string           `json:"base_world"`
	ForkedFrom      string           `json:"forked_from"`
	ScopeViolations []scopeViolation `json:"scope_violations"`
	Status          string           `json:"status"`
	CreatedAt       time.Time        `json:"created_at"`
}

type evidenceRecord struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Outcome      string `json:"outcome"`
	Producer     string `json:"producer"`
	Independent  bool   `json:"independent"`
	World        string `json:"world"`
	Fresh        bool   `json:"fresh"`
	SupersededBy string `json:"superseded_by"`
	Counted      bool   `json:"counted"`
}

type fileChange struct {
	Path       string `json:"path"`
	Status     string `json:"status"`
	BeforeSize int    `json:"before_size"`
	AfterSize  int    `json:"after_size"`
}

type attestation struct {
	Agent              string   `json:"agent"`
	Model              string   `json:"model"`
	ModelVer           string   `json:"model_ver"`
	Tools              []string `json:"tools"`
	PromptHash         string   `json:"prompt_hash"`
	Seed               *int64   `json:"seed"`
	RunBundle          string   `json:"run_bundle"`
	TokensIn           int64    `json:"tokens_in"`
	TokensOut          int64    `json:"tokens_out"`
	CostMicros         int64    `json:"cost_micros"`
	TranscriptRetained bool     `json:"transcript_retained"`
}

type reviewView struct {
	Intent    intentView  `json:"intent"`
	Attempt   attemptView `json:"attempt"`
	Committed bool        `json:"committed"`
	Evidence  struct {
		Counts  evidenceCounts   `json:"counts"`
		Records []evidenceRecord `json:"records"`
	} `json:"evidence"`
	Changes struct {
		Counts changeCounts `json:"counts"`
		Files  []fileChange `json:"files"`
	} `json:"changes"`
	Attestation *attestation `json:"attestation"`
}

type invalidation struct {
	Cause    string    `json:"cause"`
	Path     string    `json:"path"`
	Change   string    `json:"change"`
	Evidence string    `json:"evidence"`
	Pin      string    `json:"pin"`
	Commit   string    `json:"commit"`
	PushedBy string    `json:"pushed_by"`
	At       time.Time `json:"at"`
}

type pinStanding struct {
	Ref           string        `json:"ref"`
	Kind          string        `json:"kind"`
	Status        string        `json:"status"`
	InvalidatedBy *invalidation `json:"invalidated_by"`
}

type standingView struct {
	Repo   string `json:"repo"`
	Ref    string `json:"ref"`
	Head   string `json:"head"`
	State  string `json:"state"`
	Landed *struct {
		Commit   string    `json:"commit"`
		PushedBy string    `json:"pushed_by"`
		At       time.Time `json:"at"`
	} `json:"landed"`
	Unmet        []string      `json:"unmet"`
	Invalidation *invalidation `json:"invalidation"`
	Pins         []pinStanding `json:"pins"`
}

type diffEntry struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Diff   string `json:"diff"`
}

type diffView struct {
	Attempt   string         `json:"attempt"`
	Against   string         `json:"against"`
	Changes   []diffEntry    `json:"changes"`
	Counts    map[string]int `json:"counts"`
	Truncated bool           `json:"truncated"`
}
