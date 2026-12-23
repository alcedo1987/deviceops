package releasereview

import (
	"bytes"
	"encoding/base64"
	"fmt"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"time"
)

const planSchema = "deviceops.p5.m3.batchplan.v1"

type target struct {
	ID                string
	Generation, Grant int64
}

type batch struct {
	Name                                                                    string
	Targets                                                                 []target
	MaxConcurrent, Budget                                                   int
	MinimumCoveragePercent, MinimumHealthyPercent, ObservationWindowSeconds int
}

type batchPlan struct {
	Schema, ID, Tenant, Track, Profile, Release, Rollback, Action, OriginPlan string
	Revision                                                                  int64
	Batches                                                                   []batch
}

type signedEnvelope struct{ Actor, Body, Signature string }

func openEnvelope(raw, public []byte, actor string) ([]byte, bool) {
	var e signedEnvelope
	if decode(raw, &e) != nil || e.Actor != actor {
		return nil, false
	}
	body, err := base64.StdEncoding.Strict().DecodeString(e.Body)
	sig, sigErr := base64.StdEncoding.Strict().DecodeString(e.Signature)
	return body, err == nil && sigErr == nil && verified(public, m3Envelope+actor+"\x00", body, sig)
}

func readPlan(o original, r root) (batchPlan, error) {
	var p batchPlan
	if !o.Reference.Valid() || digest(o.Raw) != o.SHA || decode(o.Raw, &p) != nil ||
		p.Schema != planSchema || r.Scope.Environment != "lab" || p.Track != "local-test" || p.Track != r.Scope.Track ||
		p.Tenant != r.Scope.Tenant || p.Profile != r.Scope.Profile || p.ID != o.ID || p.Revision != o.Revision ||
		p.Action != "install-agent" || p.OriginPlan != "" || p.Release == p.Rollback ||
		!ValidSHA(p.Release) || !ValidSHA(p.Rollback) || len(p.Batches) == 0 || len(p.Batches) > 32 {
		return p, ErrHidden
	}
	body, ok := openEnvelope(o.Signature, r.Public, "publisher")
	var define struct {
		Command string
		RawPlan []byte
	}
	if !ok || decode(body, &define) != nil || define.Command != "define" || !bytes.Equal(define.RawPlan, o.Raw) {
		return p, ErrHidden
	}
	devices, batches := map[string]bool{}, map[string]bool{}
	for _, b := range p.Batches {
		if !ValidID(b.Name) || batches[b.Name] || len(b.Targets) < 1 || len(b.Targets) > 64 ||
			b.Budget < 1 || b.Budget > len(b.Targets) || b.MaxConcurrent < 1 || b.MaxConcurrent > b.Budget ||
			b.MinimumCoveragePercent < 1 || b.MinimumCoveragePercent > 100 ||
			b.MinimumHealthyPercent < 1 || b.MinimumHealthyPercent > 100 ||
			b.ObservationWindowSeconds < 1 || b.ObservationWindowSeconds > 300 {
			return p, ErrHidden
		}
		batches[b.Name] = true
		for _, t := range b.Targets {
			if !ValidID(t.ID) || t.Generation < 1 || t.Grant < 1 || devices[t.ID] {
				return p, ErrHidden
			}
			devices[t.ID] = true
		}
	}
	if len(devices) > 256 {
		return p, ErrHidden
	}
	return p, nil
}

// operation is a read-only copy of the accepted M3 ledger. The read model
// validates the plan/target/claim linkage and rechecks the original envelopes.
type operation struct {
	ID, Plan, Batch, Target                  string
	Generation, Grant, Fence                 int64
	ClaimedAt, EffectAt, ReceiptAt, HealthAt int64 // milliseconds, authority clock
	EffectSHA                                string
	Receipt, Health                          []byte
}

type evidenceRequest struct {
	Command, Plan, Batch, Op, Effect string
	Healthy                          *bool
}

func evidence(raw, key []byte, actor, command string, op operation) (evidenceRequest, bool) {
	var e evidenceRequest
	body, ok := openEnvelope(raw, key, actor)
	ok = ok && decode(body, &e) == nil && e.Command == command && e.Op == op.ID &&
		e.Plan == op.Plan && e.Batch == op.Batch && e.Effect == op.EffectSHA
	return e, ok
}

type BatchView = contract.BatchView

type PlanView = contract.PlanView

func project(p batchPlan, planSHA string, ops []operation, r root, now time.Time) []BatchView {
	byTarget := make(map[string][]operation)
	for _, op := range ops {
		byTarget[op.Target] = append(byTarget[op.Target], op)
	}
	result := make([]BatchView, 0, len(p.Batches))
	priorVerified := true
	for _, b := range p.Batches {
		v := BatchView{ID: b.Name, Frozen: len(b.Targets), Concurrency: b.MaxConcurrent, Budget: b.Budget,
			CoveragePercent: b.MinimumCoveragePercent, HealthyPercent: b.MinimumHealthyPercent,
			WindowSeconds: b.ObservationWindowSeconds, State: "PENDING"}
		for _, t := range b.Targets {
			matches := byTarget[t.ID]
			if len(matches) != 1 {
				continue
			}
			op := matches[0]
			// The immutable M3 operation identifier binds the batch and target
			// generation/authorization version before any report is counted.
			id := digest([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", planSHA, b.Name, t.ID, t.Generation, p.Action)))
			if op.ID != id || op.Plan != p.ID || op.Batch != b.Name || op.Generation != t.Generation ||
				op.Grant != t.Grant || op.Fence < 1 || op.ClaimedAt < 1 || op.ClaimedAt > now.UnixMilli() {
				continue
			}
			v.Claimed++
			if op.EffectSHA != digest([]byte(op.ID+"\x00synthetic-effect")) || op.EffectAt < op.ClaimedAt || op.EffectAt > now.UnixMilli() {
				v.Unknown++
				continue
			}
			v.Effect++
			if _, ok := evidence(op.Receipt, r.Edge, "edge", "receipt", op); !ok ||
				op.ReceiptAt < op.EffectAt || op.ReceiptAt > now.UnixMilli() {
				v.Unknown++
				continue
			}
			v.Receipts++
			h, ok := evidence(op.Health, r.Observer, "observer", "health", op)
			if !ok || bytes.Equal(r.Edge, r.Observer) || h.Healthy == nil || op.HealthAt < op.ReceiptAt ||
				op.HealthAt > now.UnixMilli() || op.HealthAt-op.EffectAt > int64(b.ObservationWindowSeconds)*1000 {
				continue
			}
			v.Observed++
			if *h.Healthy {
				v.Healthy++
			}
		}
		v.Missing = v.Frozen - v.Observed
		switch {
		case !priorVerified && v.Claimed == 0:
			v.State = "WAITING_PRIOR"
		case priorVerified && v.Claimed <= v.Budget && v.Unknown == 0 && v.Observed == v.Healthy &&
			v.Observed*100 >= v.Frozen*v.CoveragePercent && v.Healthy*100 >= v.Frozen*v.HealthyPercent:
			v.State = "VERIFIED"
		case !priorVerified || v.Claimed > 0:
			v.State = "HOLD"
		}
		priorVerified = priorVerified && v.State == "VERIFIED"
		result = append(result, v)
	}
	return result
}

// planSingleTarget is an internal attestation over the validated frozen plan.
func planSingleTarget(p batchPlan) string {
	var targetID string
	for _, b := range p.Batches {
		for _, target := range b.Targets {
			if targetID != "" && targetID != target.ID {
				return ""
			}
			targetID = target.ID
		}
	}
	return targetID
}
