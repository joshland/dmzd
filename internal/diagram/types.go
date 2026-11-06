// SPDX-License-Identifier: GPL-2.0-only

// Package diagram builds the Archify architecture JSON (R-AI-6, `dmzctl diagram --format archify`) from the resolved model.
// The output holds addresses, zones, policy, routes and services, never a secret: no `*_file` path, no password, no key.
package diagram

// Architecture is the Archify `architecture` document (schema_version 1). Every object is closed (additionalProperties false
// upstream), so the struct has exactly the keys of the schema.
type Architecture struct {
	SchemaVersion int          `json:"schema_version"`
	DiagramType   string       `json:"diagram_type"`
	Meta          Meta         `json:"meta"`
	Layout        Layout       `json:"layout"`
	Components    []Component  `json:"components"`
	Boundaries    []Boundary   `json:"boundaries"`
	Connections   []Connection `json:"connections"`
	Cards         []Card       `json:"cards"`
}

// Meta is the title block: the hostname, the topology, the output file name and the animation.
type Meta struct {
	Title        string `json:"title"`
	Subtitle     string `json:"subtitle,omitempty"`
	Output       string `json:"output"`
	Animation    string `json:"animation,omitempty"`
	VisualPreset string `json:"visual_preset,omitempty"`
}

// Layout is the grid: Cols columns (1..12); each component says its row and column.
type Layout struct {
	Mode string `json:"mode"`
	Cols int    `json:"cols"`
}

// Component is one node. Type is one of frontend, backend, database, cloud, security, messagebus, external.
type Component struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label"`
	Sublabel string `json:"sublabel,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Row      int    `json:"row"`
	Col      int    `json:"col"`
	// Size is the box in pixels, [width, height]: wide enough for the longest of label and sublabel.
	Size []int `json:"size,omitempty"`
}

// Boundary groups components: a region or a security group, wrapping existing component ids.
type Boundary struct {
	Kind  string   `json:"kind"`
	Label string   `json:"label"`
	Wraps []string `json:"wraps"`
}

// Connection is an edge between two component ids. Variant is default, emphasis, security, or dashed.
type Connection struct {
	ID      string `json:"id"`
	From    string `json:"from"`
	To      string `json:"to"`
	Label   string `json:"label,omitempty"`
	Variant string `json:"variant"`
	// LabelDx and LabelDy move a label off the line's midpoint, so it sits beside the line and clear of both nodes.
	LabelDx int `json:"labelDx,omitempty"`
	LabelDy int `json:"labelDy,omitempty"`
}

// Card is a fact sheet beside the diagram: a coloured dot, a title and short items.
type Card struct {
	Dot   string   `json:"dot"`
	Title string   `json:"title"`
	Items []string `json:"items"`
}

// Component types, Connection variants and Boundary kinds of the Archify schema.
const (
	TypeFrontend   = "frontend"
	TypeBackend    = "backend"
	TypeDatabase   = "database"
	TypeCloud      = "cloud"
	TypeSecurity   = "security"
	TypeMessageBus = "messagebus"
	TypeExternal   = "external"

	VariantDefault  = "default"
	VariantEmphasis = "emphasis"
	VariantSecurity = "security"
	VariantDashed   = "dashed"

	KindRegion        = "region"
	KindSecurityGroup = "security-group"
)

// Types lists the component types the schema allows.
var Types = []string{TypeFrontend, TypeBackend, TypeDatabase, TypeCloud, TypeSecurity, TypeMessageBus, TypeExternal}

// Variants lists the connection variants the schema allows.
var Variants = []string{VariantDefault, VariantEmphasis, VariantSecurity, VariantDashed}

// Dots lists the card colours the schema allows.
var Dots = []string{"cyan", "emerald", "violet", "amber", "rose", "orange", "slate"}
