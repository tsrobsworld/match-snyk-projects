package manifest

import "errors"

var (
	ErrNilManifest        = errors.New("manifest: nil manifest")
	ErrUnsupportedVersion = errors.New("manifest: unsupported version")
	ErrInvalidStatus      = errors.New("manifest: invalid target status")
	ErrTargetNotFound     = errors.New("manifest: target not found")
	ErrEmptyURL           = errors.New("manifest: empty url")
)
