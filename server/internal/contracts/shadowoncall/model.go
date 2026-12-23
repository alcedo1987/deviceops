// Package shadowoncall defines shared wire types and validation without a database or execution engine.
package shadowoncall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

type Rule string

type Evidence struct {
	Source    string `json:"source"`
	Tick      int64  `json:"tick"`
	Received  *int64 `json:"receivedTick"`
	Freshness string `json:"freshness"`
	Claim     string `json:"claim"`
}

type Episode struct {
	ID         string     `json:"id"`
	Target     string     `json:"target"`
	Generation int        `json:"generation"`
	Rule       Rule       `json:"rule"`
	State      string     `json:"state"`
	Reason     string     `json:"reason"`
	First      int64      `json:"firstTick"`
	Updated    int64      `json:"updatedTick"`
	Hits       int        `json:"hits"`
	Revision   int        `json:"revision"`
	Inspect    string     `json:"inspect"`
	Evidence   []Evidence `json:"evidence,omitempty"`
}

type Observation struct {
	Schema     string `json:"schema"`
	Scope      string `json:"scope"`
	Target     string `json:"target"`
	Generation int    `json:"generation"`
	Source     string `json:"source"`
	Key        string `json:"sourceKey"`
	Revision   int    `json:"sourceRevision"`
	Observed   int64  `json:"observedTick"`
	Received   int64  `json:"receivedTick"`
	Kind       string `json:"claim"`
}

type Batch struct {
	Tick         int64         `json:"tick"`
	CollectorGap bool          `json:"collectorGap"`
	Observations []Observation `json:"observations"`
}

var ErrHidden = errors.New("shadow authority or scope unavailable")

var ErrInput = errors.New("invalid shadow input")

var alias = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

var eventID = regexp.MustCompile(`^obs-[a-f0-9]{24}$`)

const maxInputBytes = 256 << 10

func StrictJSON(r io.Reader, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil || len(raw) > maxInputBytes {
		return ErrInput
	}
	tokens := json.NewDecoder(bytes.NewReader(raw))
	if err = uniqueJSON(tokens, 0); err != nil {
		return ErrInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInput, err)
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInput
	}
	if b, ok := dst.(*Batch); ok {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["tick"] == nil ||
			fields["collectorGap"] == nil || fields["observations"] == nil || b.Observations == nil {
			return ErrInput
		}
		for _, name := range []string{"tick", "collectorGap"} {
			if bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
				return ErrInput
			}
		}
	}
	return nil
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return ErrInput
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return ErrInput
			}
			seen[name] = true
			if err = uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	case json.Delim('['):
		for d.More() {
			if err = uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return nil
}

type Query struct {
	Credential string
	Scope      string
	ID         string
	Revision   int
}

const Flag = "DEVICEOPS_LAB_SHADOW_ONCALL"

func ValidID(id string) bool { return eventID.MatchString(id) }

func ValidScope(scope string) bool { return alias.MatchString(scope) }

func FlagOn() bool { return os.Getenv(Flag) == "1" }
