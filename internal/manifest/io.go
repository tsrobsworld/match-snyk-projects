package manifest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Read loads and validates a manifest from path.
func Read(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest: decode: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Write atomically persists m to path.
func Write(path string, m *Manifest) error {
	if m == nil {
		return ErrNilManifest
	}
	if err := m.Validate(); err != nil {
		return err
	}

	m.RecomputeSummary()

	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("manifest: encode: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".manifest-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()

	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// UpdateTargetStatus sets status for a remove-side target in m.
func (m *Manifest) UpdateTargetStatus(
	orgID, targetID string,
	status Status,
	errMsg string,
	appliedAt *time.Time,
) error {
	if m == nil {
		return ErrNilManifest
	}
	if !status.Valid() {
		return ErrInvalidStatus
	}

	for i := range m.Targets {
		if m.Targets[i].SnykOrgID == orgID && m.Targets[i].RemoveTargetID == targetID {
			m.Targets[i].Status = status
			if errMsg == "" {
				m.Targets[i].Error = nil
			} else {
				m.Targets[i].Error = &errMsg
			}
			m.Targets[i].AppliedAt = appliedAt
			m.RecomputeSummary()
			return nil
		}
	}
	return ErrTargetNotFound
}

// ApplyTargetsForAction returns targets eligible for the given apply action.
func (m *Manifest) ApplyTargetsForAction(action string, resume bool) []Target {
	if m == nil {
		return nil
	}
	out := make([]Target, 0, len(m.Targets))
	for _, t := range m.Targets {
		switch action {
		case "activate":
			switch t.Status {
			case StatusDeactivated:
				out = append(out, t)
			case StatusFailed:
				if resume {
					out = append(out, t)
				}
			}
		default:
			switch t.Status {
			case StatusPending:
				out = append(out, t)
			case StatusFailed:
				if resume {
					out = append(out, t)
				}
			case StatusDeleted, StatusDeactivated, StatusSkipped:
			}
		}
	}
	return out
}
