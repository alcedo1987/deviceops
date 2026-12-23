package store

import "time"

const (
	moleResourceTTL = 600 * time.Second
	moleDesktopTTL  = 90 * time.Second
	moleProcessTTL  = 180 * time.Second
	moleFutureLimit = 5 * time.Second
)

type moleSampleTime struct {
	sampled  time.Time
	received time.Time
}

func (sample moleSampleTime) fresh(now time.Time, ttl time.Duration) bool {
	return !sample.sampled.IsZero() && !sample.received.IsZero() &&
		!sample.sampled.After(now.Add(moleFutureLimit)) && !sample.received.After(now.Add(moleFutureLimit)) &&
		now.Sub(sample.sampled) <= ttl && now.Sub(sample.received) <= ttl
}

type moleScoreInputs struct {
	resources      *MoleResources
	resourceTime   moleSampleTime
	peripherals    *MolePowerPeripherals
	peripheralTime moleSampleTime
	requiredMask   uint8
}

func scoreMole(now time.Time, in moleScoreInputs) MoleHealth {
	out := MoleHealth{
		ScoreVersion: 1,
		HealthGrade:  "insufficient_data",
		Freshness:    "unknown",
		ReasonCodes:  []string{},
	}
	total := 90
	if in.requiredMask != 0 {
		total += 10
	}

	var weight, weightedSum, resourceCount int
	var stale, peripheralFailed bool
	var oldest time.Time
	add := func(value, itemWeight int, sample time.Time) {
		weight += itemWeight
		weightedSum += itemWeight * value
		if oldest.IsZero() || sample.Before(oldest) {
			oldest = sample
		}
	}

	if r := in.resources; r != nil && r.Availability == MoleAvailable {
		for i, value := range [3]*uint16{r.CPUBP, r.MemoryBP, r.DiskBP} {
			if value == nil {
				continue
			}
			if !in.resourceTime.fresh(now, moleResourceTTL) {
				stale = true
				continue
			}
			if *value > 7000 {
				out.ReasonCodes = append(out.ReasonCodes, [3]string{"cpu_pressure", "memory_pressure", "disk_pressure"}[i])
			}
			resourceCount++
			add(moleResourcePoints(*value), 30, in.resourceTime.sampled)
		}
	}

	if result, valid := moleWorstRequiredPeripheral(in.requiredMask, in.peripherals); valid {
		if !in.peripheralTime.fresh(now, moleResourceTTL) {
			stale = true
		} else {
			switch result {
			case 1:
				add(100, 10, in.peripheralTime.sampled)
			case 2:
				add(50, 10, in.peripheralTime.sampled)
				out.ReasonCodes = append(out.ReasonCodes, "peripheral_degraded")
			case 3:
				add(0, 10, in.peripheralTime.sampled)
				peripheralFailed = true
				out.ReasonCodes = append(out.ReasonCodes, "peripheral_failed")
			}
		}
	}

	out.CoveragePercent = 100 * weight / total
	if resourceCount >= 2 && out.CoveragePercent >= 60 {
		score := (2*weightedSum + weight) / (2 * weight)
		out.Freshness = "fresh"
		if weight != total {
			score = min(score, 89)
			out.Freshness = "partial"
			out.ReasonCodes = append(out.ReasonCodes, "coverage_partial")
		}
		if peripheralFailed {
			score = min(score, 69)
		}
		switch {
		case score >= 90:
			out.HealthGrade = "healthy"
		case score >= 70:
			out.HealthGrade = "watch"
		default:
			out.HealthGrade = "degraded"
		}
		observedAt := oldest.UTC()
		out.Score, out.ObservedAt = &score, &observedAt
	} else {
		out.ReasonCodes = append(out.ReasonCodes, "coverage_low")
		switch {
		case weight != 0:
			out.Freshness = "partial"
		case stale:
			out.HealthGrade, out.Freshness = "stale", "stale"
		}
	}
	if stale {
		out.ReasonCodes = append(out.ReasonCodes, "sample_stale")
	}
	return out
}

func moleResourcePoints(value uint16) int {
	switch {
	case value <= 7000:
		return 100
	case value <= 8500:
		return 80
	case value <= 9500:
		return 50
	default:
		return 20
	}
}

func moleWorstRequiredPeripheral(mask uint8, p *MolePowerPeripherals) (uint8, bool) {
	if mask == 0 || p == nil || p.PeripheralAvailability != MoleAvailable {
		return 0, false
	}
	var seen, worst uint8
	for _, check := range p.PeripheralChecks {
		bit := uint8(1 << (check.ClassCode - 1))
		if mask&bit == 0 || check.Result < 1 || check.Result > 3 {
			continue
		}
		seen |= bit
		worst = max(worst, check.Result)
	}
	return worst, seen == mask
}
