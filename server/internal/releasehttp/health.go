//go:build darwin || linux

package releasehttp

type VersionEvidence struct {
	Target                     Target
	Operation, Version, Signer string
	AppInstance                string
	ObservedMS                 int64
}

type Probe struct {
	Challenge  string
	IssuedMS   int64
	ObservedMS int64
	Success    bool
}

type Sample struct {
	Target                            Target
	Operation, AppInstance, Challenge string
	Slot                              int
	ObservedMS                        int64
	Success                           bool
}

type WindowEvidence struct {
	Target                     Target
	Operation, AppInstance     string
	StartMS, EndMS             int64
	Complete, Fatal, Quiescent bool
}

func healthDeadline(s *State, op *Operation) int64 {
	if op.Command.DeadlineMS-op.ResultAtMS <= s.Plan.Health.DeadlineMS {
		return op.Command.DeadlineMS
	}
	return op.ResultAtMS + s.Plan.Health.DeadlineMS
}

func (l *Ledger) ObserveVersion(v VersionEvidence) error {
	return l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		c := op.Command
		if s.Phase != "ACTIVE" || op.Conflict || op.Verdict != "" || op.Outcome != "INSTALLED" ||
			v.Target != c.Target || v.Operation != c.Operation || !validIDs(v.AppInstance) || v.AppInstance == c.BeforeApp ||
			v.ObservedMS < op.ResultAtMS || v.ObservedMS > now || now-v.ObservedMS > 15000 || now >= healthDeadline(s, op) {
			return false, ErrHold
		}
		if v.Version != c.Artifact.Version || v.Signer != c.Artifact.Signer {
			op.Verdict = "FAIL"
			s.Head.Version++
			return true, nil
		}
		if op.Version != nil {
			if *op.Version == v {
				return false, nil
			}
			return false, ErrConflict
		}
		op.Version = &v
		s.Head.Version++
		return true, nil
	})
}

func slotBounds(start int64, p HealthProfile, slot int) (int64, int64) {
	when := start + int64(slot)*p.WindowMS/2
	if slot == 1 {
		return when - p.SlotToleranceMS, when + p.SlotToleranceMS
	}
	return when, when + p.SlotToleranceMS
}

func (l *Ledger) IssueProbe(operation string, slot int) (string, error) {
	if slot < 0 || slot >= 3 {
		return "", ErrDenied
	}
	var challenge string
	err := l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if s.Phase != "ACTIVE" || op.Command.Operation != operation || op.Version == nil || op.Verdict != "" || now >= healthDeadline(s, op) {
			return false, ErrHold
		}
		from, until := slotBounds(op.Version.ObservedMS, s.Plan.Health, slot)
		if now < from || now > until {
			return false, ErrHold
		}
		probe := &op.Probes[slot]
		if probe.Challenge != "" {
			challenge = probe.Challenge
			return false, nil
		}
		var err error
		challenge, err = nonce()
		if err != nil {
			return false, err
		}
		*probe = Probe{Challenge: challenge, IssuedMS: now}
		s.Head.Version++
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return challenge, nil
}

func (l *Ledger) RecordSample(sample Sample) error {
	if sample.Slot < 0 || sample.Slot >= 3 {
		return ErrDenied
	}
	return l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if s.Phase != "ACTIVE" || op.Version == nil || op.Verdict != "" || sample.Target != op.Command.Target ||
			sample.Operation != op.Command.Operation || sample.AppInstance != op.Version.AppInstance || now >= healthDeadline(s, op) {
			return false, ErrHold
		}
		probe := &op.Probes[sample.Slot]
		from, until := slotBounds(op.Version.ObservedMS, s.Plan.Health, sample.Slot)
		if probe.ObservedMS != 0 || probe.Challenge == "" || sample.Challenge != probe.Challenge || sample.ObservedMS < probe.IssuedMS ||
			sample.ObservedMS < from || sample.ObservedMS > until || sample.ObservedMS > now || now-sample.ObservedMS > 15000 {
			return false, ErrDenied
		}
		probe.ObservedMS, probe.Success = sample.ObservedMS, sample.Success
		if !sample.Success {
			op.Verdict = "FAIL"
		}
		s.Head.Version++
		return true, nil
	})
}

func (l *Ledger) Verify(window WindowEvidence) error {
	return l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if s.Phase != "ACTIVE" || op.Version == nil || op.Conflict || op.Verdict != "" ||
			window.Target != op.Command.Target || window.Operation != op.Command.Operation || window.AppInstance != op.Version.AppInstance ||
			window.StartMS != op.Version.ObservedMS || window.EndMS < window.StartMS || window.EndMS > now ||
			now-window.EndMS > 15000 || now >= healthDeadline(s, op) {
			return false, ErrHold
		}
		if window.Fatal {
			op.Verdict = "FAIL"
		} else {
			if !window.Complete || !window.Quiescent || window.EndMS-window.StartMS < s.Plan.Health.WindowMS {
				return false, ErrHold
			}
			for _, probe := range op.Probes {
				if !probe.Success || probe.ObservedMS == 0 || probe.ObservedMS > window.EndMS {
					return false, ErrHold
				}
			}
			op.Verdict = "VERIFIED"
			if op.Purpose == "rollback" {
				op.Verdict = "ROLLBACK_VERIFIED"
			}
		}
		s.Head.Version++
		return true, nil
	})
}

// ExpireVerification closes the wave to new work without releasing its hold.
// The original receipts and resource occupancy still require drain evidence.
func (l *Ledger) ExpireVerification(head Head) error {
	return l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if s.Phase != "ACTIVE" || s.Head != head || op.Verdict != "" {
			return false, ErrConflict
		}
		deadline := op.Command.DeadlineMS
		if op.ResultAtMS != 0 {
			deadline = healthDeadline(s, op)
		}
		if now < deadline {
			return false, ErrDenied
		}
		op.Verdict = "INCONCLUSIVE_HOLD"
		s.Head.Version++
		s.Head.Freeze = s.Head.Version
		s.Phase = "FREEZING"
		return true, nil
	})
}
