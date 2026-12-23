// Package releasereview defines shared wire types and validation without a database or execution engine.
package releasereview

import (
	"errors"
	"regexp"
	"time"
)

type Scope struct {
	Environment string `json:"environment"`
	Tenant      string `json:"tenant"`
	Track       string `json:"track"`
	Profile     string `json:"profile"`
}

type Reference struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	SHA      string `json:"sha256"`
}

type Object struct {
	Kind string `json:"kind"`
	SHA  string `json:"sha256"`
	Size int64  `json:"byteCount"`
}

type CatalogEntry struct {
	Reference
	Sequence        int64     `json:"sequence"`
	Role            string    `json:"role"`
	Scope           Scope     `json:"scope"`
	Signer          string    `json:"signer"`
	Schema          string    `json:"schema"`
	NotBefore       time.Time `json:"notBefore"`
	ExpiresAt       time.Time `json:"expiresAt"`
	PairSHA         string    `json:"pairSha256"`
	Floor           int64     `json:"floor"`
	State           string    `json:"state"`
	Objects         []Object  `json:"objects"`
	CanReadOriginal bool      `json:"canReadOriginal"`
}

var ErrHidden = errors.New("release review object is not visible")

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,79}$`)

func ValidID(value string) bool { return idPattern.MatchString(value) }

func ValidSHA(value string) bool { return digestPattern.MatchString(value) }

func (r Reference) Valid() bool {
	return ValidID(r.ID) && r.Revision > 0 && r.Revision <= MaxOrdinal && ValidSHA(r.SHA)
}

const MaxOrdinal = (1 << 53) - 1

type BatchView struct {
	ID              string `json:"id"`
	Frozen          int    `json:"frozen"`
	Claimed         int    `json:"claimed"`
	Effect          int    `json:"effect"`
	Receipts        int    `json:"receipts"`
	Observed        int    `json:"observed"`
	Healthy         int    `json:"healthy"`
	Unknown         int    `json:"unknown"`
	Missing         int    `json:"missing"`
	Concurrency     int    `json:"maxConcurrent"`
	Budget          int    `json:"budget"`
	CoveragePercent int    `json:"minimumCoveragePercent"`
	HealthyPercent  int    `json:"minimumHealthyPercent"`
	WindowSeconds   int    `json:"observationWindowSeconds"`
	State           string `json:"state"`
}

type PlanView struct {
	Reference
	Scope           Scope        `json:"scope"`
	Catalog         CatalogEntry `json:"catalog"`
	Rollback        CatalogEntry `json:"rollback"`
	Batches         []BatchView  `json:"batches"`
	State           string       `json:"state"`
	CanReadOriginal bool         `json:"canReadOriginal"`
	SingleTarget    string       `json:"-"`
}

type Query struct {
	Credential string
	Kind       string // index, catalog, plan
	Reference
	Original bool
}
