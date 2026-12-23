package server

import (
	"context"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func validateConfigReviewArtifact(file *store.File, path string) error {
	_, err := readConfigArtifact(file, path)
	if err != nil {
		return store.ErrTerminalConfigConflict
	}
	return nil
}

// Only the authenticated mTLS carrier produces a review observation. No
// caller-supplied digest can replace a current device observation.
func (srv *Server) observeConfigReviewTarget(ctx context.Context, pg *store.PGStore, carrier *TerminalConfigCarrier,
	source store.TerminalConfigReviewSource, target store.TerminalConfigPreviewTarget) (store.TerminalConfigReviewObservation, error) {
	var out store.TerminalConfigReviewObservation
	if source.Spec.Binding == nil || target.State != "QUEUED" {
		return out, store.ErrOperationTarget
	}
	start, err := pg.TerminalConfigObservationEnrollment(ctx, source.PreviewID, target.DeviceID)
	if err != nil {
		return out, err
	}
	inspect := &v1.ConfigInspect{Target: &v1.ConfigInspect_Binding{Binding: configWireBinding(source.Spec.Binding)}}
	receipt, err := carrier.Inspect(ctx, target.DeviceID, capability.ActionConfigBusinessFile, inspect, func(check context.Context) error {
		_, p, err := srv.configWriteUser(check, source.Actor)
		if err != nil {
			return err
		}
		_, err = srv.authorizeConfigSpec(check, source.Actor, p, source.Spec, target, false)
		return err
	})
	if err != nil {
		return out, err
	}
	file := receipt.GetObservation().GetFile()
	if receipt.GetPhase() != v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED ||
		file.GetState() != v1.ConfigFileState_CONFIG_FILE_STATE_AVAILABLE || !terminalConfigDigest(file.GetSha256()) {
		return out, store.ErrOperationTarget
	}
	out, err = pg.TerminalConfigObservationEnrollment(ctx, source.PreviewID, target.DeviceID)
	if err != nil {
		return out, err
	}
	if out.EnrollmentID != start.EnrollmentID || !out.EnrollmentApprovedAt.Equal(start.EnrollmentApprovedAt) ||
		out.EnrollmentTokenSHA != start.EnrollmentTokenSHA {
		return out, store.ErrOperationTarget
	}
	out.ObservedAt = time.Now().UTC()
	copy(out.BaselineSHA256[:], file.GetSha256())
	return out, nil
}

func (srv *Server) withTerminalConfigReviewEvidence(ctx context.Context, actor store.RBACManagementActor,
	previewID, requestID string) (context.Context, error) {
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return ctx, store.ErrOperationDenied
	}
	source, err := pg.ReadTerminalConfigReviewSource(ctx, actor, previewID, requestID)
	if err != nil || source.PreviewID == "" {
		return ctx, err
	}
	m := srv.terminalConfig
	if !m.canStart() {
		return ctx, store.ErrOperationDenied
	}
	var targets []store.TerminalConfigPreviewTarget
	for _, target := range source.Spec.Targets {
		if target.State == "QUEUED" {
			targets = append(targets, target)
		}
	}
	// Fan out in bounded groups. The mTLS carrier itself also caps reads.
	proof := make([]store.TerminalConfigReviewObservation, len(targets))
	var wg sync.WaitGroup
	const concurrency = 8
	sem := make(chan struct{}, concurrency)
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			row, err := srv.observeConfigReviewTarget(ctx, pg, m.carrier, source, target)
			if err == nil {
				proof[i] = row
			}
		}()
	}
	wg.Wait()
	return store.WithTerminalConfigReviewEvidence(ctx, proof, "", validateConfigReviewArtifact), nil
}

type configClaimObservation struct {
	at    time.Time
	proof store.TerminalConfigReviewObservation
}

// A managed stream must continue servicing reads while the observation is
// pending on that same stream. Each lease owns at most one background read.
func (c *TerminalConfigCarrier) scheduledConfigReviewEvidence(ctx context.Context, id string, lease *terminalConfigLease) context.Context {
	backend, ok := c.backend.(*pgTerminalConfigBackend)
	if !ok || !backend.allowApply {
		return ctx
	}
	pg, ok := backend.server.store.(*store.PGStore)
	if !ok {
		return ctx
	}
	if lease.configClaimRead != nil {
		select {
		case lease.configClaimLast = <-lease.configClaimRead:
			lease.configClaimRead = nil
		default:
			return ctx
		}
	}
	prior := lease.configClaimLast
	if time.Since(prior.at) < max(2*c.poll, 2*time.Second) {
		if prior.proof.PreviewID == "" {
			return ctx
		}
		return store.WithTerminalConfigReviewEvidence(ctx, []store.TerminalConfigReviewObservation{prior.proof}, id, nil)
	}
	done := make(chan configClaimObservation, 1)
	lease.configClaimRead = done
	go func() {
		var out configClaimObservation
		defer func() {
			out.at = time.Now()
			done <- out
		}()
		short, cancel := context.WithTimeout(lease.ctx, terminalConfigReadTimeout)
		defer cancel()
		src, err := pg.ReadTerminalConfigClaimSource(short, id)
		if err != nil || src.PreviewID == "" {
			return
		}
		for _, row := range src.Spec.Targets {
			if row.DeviceID != id || row.State != "QUEUED" {
				continue
			}
			out.proof, _ = backend.server.observeConfigReviewTarget(short, pg, c, src, row)
			return
		}
	}()
	return ctx
}
