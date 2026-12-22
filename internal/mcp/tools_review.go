package mcp

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// reviewTools returns the read-only tools behind the review surface (FR-5.1).
func reviewTools() map[string]tool {
	return map[string]tool{
		"review_queue": {
			description: "List the attempts waiting for review, newest first: open attempts that have committed a world. Each shows its intent, author, file-change counts, evidence counts and scope violations.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"limit": {"type": "integer", "minimum": 1, "description": "default 100"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["capability_token"]
			}`),
			handler: handleReviewQueue,
		},
		"attempt_review": {
			description: "Everything a reviewer reads about one attempt, in disclosure order: the intent (goal, acceptance, scope, non-goals, pinned context), the evidence summary, the file-level change summary, and the agent attestation with its prompt digest. The textual diff is workspace_diff with unified set.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt": {"type": "string"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "capability_token"]
			}`),
			handler: handleAttemptReview,
		},
	}
}

const defaultQueueLimit = 100

type reviewQueueArgs struct {
	Limit int `json:"limit,omitempty"`
}

func handleReviewQueue(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args reviewQueueArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "review_queue: " + err.Error()}
	}
	token, err := s.requireCapabilityToken(raw, "")
	if err != nil {
		return nil, err
	}
	// A token bound to an intent sees only that intent's attempts.
	intent := ""
	if s.IssuerKey != nil && token.Intent != specv1.CapabilityTokenAnyIntent {
		intent = token.Intent
	}
	items, err := s.Graph.ReviewQueue(ctx, intent)
	if err != nil {
		return nil, fmt.Errorf("review_queue: %w", err)
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultQueueLimit
	}
	total := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	return map[string]any{"attempts": items, "total": total}, nil
}

type attemptReviewArgs struct {
	Attempt string `json:"attempt"`
}

func handleAttemptReview(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args attemptReviewArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "attempt_review: " + err.Error()}
	}
	attempt, _, err := authorizeAttempt(ctx, s, raw, args.Attempt, "", "attempt_review")
	if err != nil {
		return nil, err
	}
	review, err := graph.BuildAttemptReview(ctx, s.Graph, attempt)
	if err != nil {
		return nil, fmt.Errorf("attempt_review: %w", err)
	}
	return review, nil
}
