package discover

import (
	"testing"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

func TestPairIssuesByMatchKey_usesAttributesKeyForSCA(t *testing.T) {
	created := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	remove := []snyk.IssueRecord{
		{ID: "rem-1", Key: "shared-key", CreatedAt: created},
		{ID: "rem-2", Key: "remove-only", CreatedAt: created},
	}
	keep := []snyk.IssueRecord{
		{ID: "keep-1", Key: "shared-key", CreatedAt: created},
		{ID: "keep-2", Key: "keep-only", CreatedAt: created},
	}

	got := pairIssuesByMatchKey(remove, keep)
	if len(got) != 3 {
		t.Fatalf("pairs = %d, want 3", len(got))
	}
	shared := got[2]
	if shared.key != "shared-key" || shared.removeIssue == nil || shared.keepIssue == nil {
		t.Fatalf("shared pair = %+v", shared)
	}
}

func TestPairIssuesByMatchKey_usesFingerprintForSAST(t *testing.T) {
	created := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	remove := []snyk.IssueRecord{
		{ID: "rem-1", Key: "proj-key-a", Fingerprint: "fp-shared", CreatedAt: created},
		{ID: "rem-2", Key: "proj-key-b", Fingerprint: "fp-remove-only", CreatedAt: created},
	}
	keep := []snyk.IssueRecord{
		{ID: "keep-1", Key: "proj-key-c", Fingerprint: "fp-shared", CreatedAt: created},
		{ID: "keep-2", Key: "proj-key-d", Fingerprint: "fp-keep-only", CreatedAt: created},
	}

	got := pairIssuesByMatchKey(remove, keep)
	if len(got) != 3 {
		t.Fatalf("pairs = %d, want 3", len(got))
	}

	var shared *issuePair
	for i := range got {
		if got[i].key == "fp-shared" {
			shared = &got[i]
			break
		}
	}
	if shared == nil || shared.removeIssue == nil || shared.keepIssue == nil {
		t.Fatalf("shared fingerprint pair missing: %+v", got)
	}
	if shared.removeIssue.Key == shared.keepIssue.Key {
		t.Fatalf("project keys should differ across projects: %+v", shared)
	}
}
