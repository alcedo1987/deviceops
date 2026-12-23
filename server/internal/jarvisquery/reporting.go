package jarvisquery

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

const (
	DatasetDeliveryOutcomes = "delivery.device_outcomes"
	DatasetDeviceHealth     = "telemetry.device_health"
	DatasetFaultEvents      = "telemetry.fault_events"
	OutcomeCount            = "outcome_count"
	EventCount              = "event_count"
	FaultDefaultWindow      = 24 * time.Hour
	MaxFaultWindow          = 30 * FaultDefaultWindow
)

var (
	reportingDeviceStatuses = []string{"online", "offline", "error", "maintenance", "unknown"}
	deliveryStatuses        = []string{"pending", "ready", "downloading", "downloaded", "installing", "installed",
		"download_failed", "install_failed", "cancelled", "retrying", "needs_attended", "unknown"}
	deliveryErrorCodes = []string{"NETWORK_ERROR", "SERVER_ERROR", "STORAGE_ERROR", "CHECKSUM_FAILED", "INSTALL_ERROR", "BUSINESS_ERROR"}
	deliveryOutcomes   = []string{"success", "failed", "needs_attended"}
	faultTypes         = []string{"hardware", "software", "network", "medicine_stock", "unknown"}
	faultSeverities    = []string{"low", "medium", "high", "critical", "unknown"}
)

type reportingContract struct {
	actions, filters, metrics, groups []string
}

var reportingContracts = map[string]reportingContract{
	DatasetDeliveryOutcomes: {
		actions: []string{List, Aggregate},
		filters: []string{"task_id", "batch_id", "device_id", "name", "platform", "device_status",
			"outcome", "outcome_status", "error_code", "updated_at", "failed_at"},
		metrics: []string{OutcomeCount, DeviceCount},
		groups:  []string{"platform", "device_status", "outcome_status", "error_code"},
	},
	DatasetDeviceHealth: {
		actions: []string{Lookup},
		filters: []string{"device_id", "name"},
		metrics: []string{DeviceCount},
	},
	DatasetFaultEvents: {
		actions: []string{List, Aggregate},
		filters: []string{"device_id", "name", "platform", "device_status", "fault_type", "severity", "resolved", "occurred_at"},
		metrics: []string{EventCount},
		groups:  []string{"platform", "severity", "resolved", "fault_type"},
	},
}

func KnownDataset(id string) bool {
	_, reporting := reportingContracts[id]
	return id == DatasetDevices || reporting
}

func newReportingPlan(q Query, scope Scope) (AuthzQueryPlan, error) {
	contract, known := reportingContracts[q.DatasetID]
	if !known || q.DatasetVersion != DatasetVersion || q.RemoteSelection ||
		!slices.Contains(contract.actions, q.Action) || q.Limit < 0 || q.Limit > MaxLimit ||
		len(q.GroupBy) > 2 || len(q.Filters) > 8 ||
		q.Action != Aggregate && len(q.GroupBy) > 0 ||
		!distinctAllowed(q.GroupBy, contract.groups) || !distinctAllowed(q.Metrics, contract.metrics) {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}
	if q.DatasetID == DatasetDeviceHealth && (len(q.Filters) != 1 || q.Filters[0].Op != "eq") {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}

	fields := make(map[string]bool)
	type interval struct{ from, before time.Time }
	windows := make(map[string]interval)
	for _, f := range q.Filters {
		if !slices.Contains(contract.filters, f.Field) || !validValue(f.Value, 256) {
			return AuthzQueryPlan{}, ErrInvalidPlan
		}
		if reportingTimeField(f.Field) {
			window := windows[f.Field]
			bound, err := time.Parse(time.RFC3339Nano, f.Value)
			if err != nil || bound.Year() < 1 || bound.Year() > 9999 {
				return AuthzQueryPlan{}, ErrInvalidPlan
			}
			switch {
			case f.Op == "gte" && window.from.IsZero():
				window.from = bound
			case f.Op == "lt" && window.before.IsZero():
				window.before = bound
			default:
				return AuthzQueryPlan{}, ErrInvalidPlan
			}
			windows[f.Field] = window
			continue
		}
		if fields[f.Field] || !validReportingFilter(f) {
			return AuthzQueryPlan{}, ErrInvalidPlan
		}
		fields[f.Field] = true
	}
	if fields["outcome"] && fields["outcome_status"] {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}
	for _, window := range windows {
		if window.from.IsZero() || window.before.IsZero() || !window.before.After(window.from) ||
			q.DatasetID == DatasetFaultEvents && window.before.Sub(window.from) > MaxFaultWindow {
			return AuthzQueryPlan{}, ErrInvalidPlan
		}
	}

	q = cloneQuery(q)
	if q.Filters == nil {
		q.Filters = []Filter{}
	}
	if len(q.Metrics) == 0 {
		q.Metrics = slices.Clone(contract.metrics)
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	return AuthzQueryPlan{query: q, scope: scope.clone()}, nil
}

func distinctAllowed(values, allowed []string) bool {
	for i, value := range values {
		if !slices.Contains(allowed, value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func reportingTimeField(field string) bool {
	return field == "updated_at" || field == "failed_at" || field == "occurred_at"
}

func validReportingFilter(f Filter) bool {
	if f.Field == "device_id" {
		return f.Op == "eq" && validValue(f.Value, 100)
	}
	if f.Field == "name" || f.Field == "platform" {
		return validFilter(f)
	}
	if f.Op != "eq" {
		return false
	}
	switch f.Field {
	case "task_id", "batch_id":
		id, err := uuid.Parse(f.Value)
		return err == nil && id.String() == f.Value
	case "device_status":
		return slices.Contains(reportingDeviceStatuses, f.Value)
	case "outcome":
		return slices.Contains(deliveryOutcomes, f.Value)
	case "outcome_status":
		return slices.Contains(deliveryStatuses, f.Value)
	case "error_code":
		return slices.Contains(deliveryErrorCodes, f.Value)
	case "fault_type":
		return slices.Contains(faultTypes, f.Value)
	case "severity":
		return slices.Contains(faultSeverities, f.Value)
	case "resolved":
		return f.Value == "true" || f.Value == "false"
	}
	return false
}
