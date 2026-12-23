// Package scopedcases defines shared wire types and validation without a database or execution engine.
package scopedcases

import (
	"errors"
)

var ErrDenied = errors.New("case authority denied")

var ErrMissing = errors.New("case event is not visible")

var ErrVersion = errors.New("case event version changed")

var ErrInvalid = errors.New("invalid case catalog input")

var ErrRevision = errors.New("case revision changed")

const Browser = "view"

const Service = "service-read"

type Condition struct {
	Name     string `json:"name"`
	Current  string `json:"current"`
	Expected string `json:"expected"`
	Matches  bool   `json:"matches"`
}

type Card struct {
	Rank           int         `json:"rank"`
	Title          string      `json:"title"`
	Status         string      `json:"status"`
	Evidence       string      `json:"evidence"`
	Basis          string      `json:"basis"`
	Limitation     string      `json:"limitation"`
	Counterexample string      `json:"counterexample"`
	Conditions     []Condition `json:"conditions"`
}

type View struct {
	EventID string `json:"eventId"`
	Version string `json:"version"`
	Cards   []Card `json:"cards"`
}

type Reading struct {
	Credential, Purpose, EventID, Version string
}
