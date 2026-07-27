package snyk

import (
	"strings"
	"time"
)

// Org is a Snyk organization from the REST API.
type Org struct {
	ID         string        `json:"id"`
	Type       string        `json:"type"`
	Attributes OrgAttributes `json:"attributes"`
}

// OrgAttributes holds org metadata.
type OrgAttributes struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// Target is a Snyk import target from the REST API.
type Target struct {
	ID            string               `json:"id"`
	Type          string               `json:"type"`
	Attributes    TargetAttributes     `json:"attributes"`
	Relationships *TargetRelationships `json:"relationships,omitempty"`
}

// TargetAttributes holds target fields from the API.
type TargetAttributes struct {
	URL         string    `json:"url"`
	DisplayName string    `json:"display_name"`
	IsPrivate   bool      `json:"is_private"`
	CreatedAt   time.Time `json:"created_at"`
}

// TargetRelationships links a target to its integration.
type TargetRelationships struct {
	Integration *IntegrationRelationship `json:"integration,omitempty"`
}

// IntegrationRelationship references the SCM integration for a target.
type IntegrationRelationship struct {
	Data *IntegrationData `json:"data,omitempty"`
}

// IntegrationData holds integration id and type from target relationships.
type IntegrationData struct {
	ID         string                    `json:"id"`
	Type       string                    `json:"type"`
	Attributes IntegrationDataAttributes `json:"attributes,omitempty"`
}

// IntegrationDataAttributes holds integration_type from expanded relationships.
type IntegrationDataAttributes struct {
	IntegrationType string `json:"integration_type"`
}

// Integration is an org SCM integration from the REST API.
type Integration struct {
	ID         string                `json:"id"`
	Type       string                `json:"type"`
	Attributes IntegrationAttributes `json:"attributes"`
}

// IntegrationAttributes holds integration metadata.
type IntegrationAttributes struct {
	IntegrationType string `json:"integration_type"`
	ProfileName     string `json:"profile_name"`
}

// Project is a Snyk project from the REST API.
type Project struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Attributes ProjectAttributes `json:"attributes"`
}

// ProjectAttributes holds project metadata from the REST API.
type ProjectAttributes struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Origin string `json:"origin"`
}

// ProductCategory returns "sast" for code analysis projects, otherwise "sca".
func (p Project) ProductCategory() string {
	if strings.EqualFold(strings.TrimSpace(p.Attributes.Type), "sast") {
		return "sast"
	}
	if strings.EqualFold(strings.TrimSpace(p.Type), "sast") {
		return "sast"
	}
	return "sca"
}

type projectListPage struct {
	Data  []Project `json:"data"`
	Links pageLinks `json:"links"`
}

type pageLinks struct {
	Next string `json:"next"`
}

type orgListPage struct {
	Data  []Org     `json:"data"`
	Links pageLinks `json:"links"`
}

type targetListPage struct {
	Data  []Target  `json:"data"`
	Links pageLinks `json:"links"`
}

type integrationListPage struct {
	Data  []Integration `json:"data"`
	Links pageLinks     `json:"links"`
}
