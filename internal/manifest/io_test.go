package manifest_test

import (
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
)

func TestApplyTargetsForAction_activateSelectsDeactivated(t *testing.T) {
	m := &manifest.Manifest{
		Version: manifest.CurrentVersion,
		Targets: []manifest.Target{
			{RemoveTargetID: "a", Status: manifest.StatusPending},
			{RemoveTargetID: "b", Status: manifest.StatusDeactivated},
			{RemoveTargetID: "c", Status: manifest.StatusDeleted},
		},
	}

	got := m.ApplyTargetsForAction("activate", false)
	if len(got) != 1 || got[0].RemoveTargetID != "b" {
		t.Fatalf("activate targets = %+v, want [b]", got)
	}
}

func TestApplyTargetsForAction_deleteSelectsPending(t *testing.T) {
	m := &manifest.Manifest{
		Version: manifest.CurrentVersion,
		Targets: []manifest.Target{
			{RemoveTargetID: "a", Status: manifest.StatusPending},
			{RemoveTargetID: "b", Status: manifest.StatusDeactivated},
		},
	}

	got := m.ApplyTargetsForAction("delete", false)
	if len(got) != 1 || got[0].RemoveTargetID != "a" {
		t.Fatalf("delete targets = %+v, want [a]", got)
	}
}
