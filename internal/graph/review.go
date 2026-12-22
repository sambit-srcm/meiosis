package graph

import (
	"context"
	"sort"
	"time"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// ChangeCounts counts an attempt's file changes against its base world.
type ChangeCounts struct {
	Added    int `json:"added"`
	Modified int `json:"modified"`
	Deleted  int `json:"deleted"`
}

// EvidenceCounts summarises an attempt's evidence as its report classifies it.
type EvidenceCounts struct {
	Total int `json:"total"`
	// Counted records may satisfy a policy (see EvidenceSummary.Counted).
	Counted int `json:"counted"`
	// IndependentPassing are counted records that pass and were produced by
	// someone other than the author: what a merge needs.
	IndependentPassing int `json:"independent_passing"`
	Failing            int `json:"failing"`
}

// ReviewQueueItem is one attempt waiting for review.
type ReviewQueueItem struct {
	Attempt         string           `json:"attempt"`
	Intent          string           `json:"intent"`
	IntentTitle     string           `json:"intent_title"`
	Author          string           `json:"author"`
	CreatedAt       time.Time        `json:"created_at"`
	World           specv1.WorldHash `json:"world"`
	Files           ChangeCounts     `json:"files"`
	Evidence        EvidenceCounts   `json:"evidence"`
	ScopeViolations int              `json:"scope_violations"`
}

// ReviewQueue lists the attempts waiting for review, newest first: open
// attempts that have committed a world. A non-empty intent restricts the queue
// to that intent's attempts.
func (s *Store) ReviewQueue(ctx context.Context, intent string) ([]ReviewQueueItem, error) {
	attempts, err := s.ListAttempts(ctx, intent)
	if err != nil {
		return nil, err
	}
	titles := map[string]string{}
	out := []ReviewQueueItem{}
	for _, a := range attempts {
		if a.Status != specv1.AttemptStatusOpen {
			continue
		}
		report, reportErr := BuildAttemptReport(ctx, s, a)
		if reportErr != nil {
			return nil, reportErr
		}
		if !report.Committed {
			continue
		}
		changes, changesErr := s.Changes(ctx, a.ID, "")
		if changesErr != nil {
			return nil, changesErr
		}
		title, ok := titles[a.Intent]
		if !ok {
			view, viewErr := s.GetIntentView(ctx, a.Intent)
			if viewErr != nil {
				return nil, viewErr
			}
			title, titles[a.Intent] = view.Title, view.Title
		}
		out = append(out, ReviewQueueItem{
			Attempt: a.ID, Intent: a.Intent, IntentTitle: title, Author: a.Author, CreatedAt: a.CreatedAt, World: a.World,
			Files: countChanges(changes), Evidence: countEvidence(report.Evidence), ScopeViolations: len(a.ScopeViolations),
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// ReviewEvidence is the evidence layer of a review.
type ReviewEvidence struct {
	Counts  EvidenceCounts    `json:"counts"`
	Records []EvidenceSummary `json:"records"`
}

// ReviewChanges is the change-summary layer of a review: file level only.
type ReviewChanges struct {
	Counts ChangeCounts `json:"counts"`
	Files  []FileChange `json:"files"`
}

// ReviewAttestation is the provenance layer of a review. The prompt itself is
// never stored (attempt_commit keeps only its digest), so there is no
// transcript to show.
type ReviewAttestation struct {
	specv1.Attestation
	TranscriptRetained bool `json:"transcript_retained"`
}

// AttemptReview is everything a reviewer reads about one attempt, in the order
// it is disclosed (FR-5.1): the intent, the evidence, the files changed, then
// (fetched separately, being large) the textual diff, and the agent's
// attestation.
type AttemptReview struct {
	Intent      IntentView         `json:"intent"`
	Attempt     specv1.Attempt     `json:"attempt"`
	Committed   bool               `json:"committed"`
	Evidence    ReviewEvidence     `json:"evidence"`
	Changes     ReviewChanges      `json:"changes"`
	Attestation *ReviewAttestation `json:"attestation"`
}

// BuildAttemptReview assembles the review of attempt.
func BuildAttemptReview(ctx context.Context, s *Store, attempt specv1.Attempt) (AttemptReview, error) {
	intent, err := s.GetIntentView(ctx, attempt.Intent)
	if err != nil {
		return AttemptReview{}, err
	}
	report, err := BuildAttemptReport(ctx, s, attempt)
	if err != nil {
		return AttemptReview{}, err
	}
	changes, err := s.Changes(ctx, attempt.ID, "")
	if err != nil {
		return AttemptReview{}, err
	}
	if changes == nil {
		changes = []FileChange{}
	}
	review := AttemptReview{
		Intent: intent, Attempt: attempt, Committed: report.Committed,
		Evidence: ReviewEvidence{Counts: countEvidence(report.Evidence), Records: report.Evidence},
		Changes:  ReviewChanges{Counts: countChanges(changes), Files: changes},
	}
	if report.Attestation != nil {
		review.Attestation = &ReviewAttestation{Attestation: *report.Attestation}
	}
	return review, nil
}

func countChanges(changes []FileChange) ChangeCounts {
	var c ChangeCounts
	for _, f := range changes {
		switch f.Status {
		case ChangeAdded:
			c.Added++
		case ChangeDeleted:
			c.Deleted++
		default:
			c.Modified++
		}
	}
	return c
}

func countEvidence(records []EvidenceSummary) EvidenceCounts {
	c := EvidenceCounts{Total: len(records)}
	for _, e := range records {
		if e.Counted {
			c.Counted++
			if e.Independent && e.Outcome == string(specv1.EvidenceOutcomePass) {
				c.IndependentPassing++
			}
		}
		if e.Outcome == string(specv1.EvidenceOutcomeFail) {
			c.Failing++
		}
	}
	return c
}
