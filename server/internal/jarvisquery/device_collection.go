package jarvisquery

import "maps"

const (
	MaxCollectionContextBytes = 640
	MaxCollectionCount        = 1<<53 - 1

	TruncationQueryLimit    = "query_limit"
	TruncationPayloadBudget = "payload_budget"
	TruncationBoth          = "both"
)

// CollectionSummary contains only metrics from an authorized, persisted result.
// A missing map or key means no evidence. List pointers preserve zero and false.
type CollectionSummary struct {
	Version    int              `json:"v"`
	Total      int64            `json:"total"`
	Platform   map[string]int64 `json:"platform,omitempty"`
	Status     map[string]int64 `json:"status,omitempty"`
	Shown      *int64           `json:"shown,omitempty"`
	Limit      int              `json:"limit,omitempty"`
	HasMore    *bool            `json:"has_more,omitempty"`
	Truncation string           `json:"truncation,omitempty"`
}

func (s *CollectionSummary) Clone() *CollectionSummary {
	if s == nil {
		return nil
	}
	clone := *s
	clone.Platform, clone.Status = maps.Clone(s.Platform), maps.Clone(s.Status)
	if s.Shown != nil {
		shown := *s.Shown
		clone.Shown = &shown
	}
	if s.HasMore != nil {
		hasMore := *s.HasMore
		clone.HasMore = &hasMore
	}
	return &clone
}

func (s *CollectionSummary) Valid(action string) bool {
	if s == nil || s.Version != 1 || s.Total < 0 || s.Total > MaxCollectionCount ||
		!validMarginal(s.Platform, "platform", s.Total) || !validMarginal(s.Status, "status", s.Total) {
		return false
	}
	switch action {
	case Aggregate:
		return s.Shown == nil && s.HasMore == nil && s.Limit == 0 && s.Truncation == ""
	case List:
		if s.Shown == nil || s.HasMore == nil || s.Limit < 1 || s.Limit > MaxLimit ||
			*s.Shown < 0 || *s.Shown > int64(s.Limit) || *s.Shown > s.Total || *s.HasMore != (*s.Shown < s.Total) {
			return false
		}
		if !*s.HasMore {
			return s.Truncation == ""
		}
		if len(s.Platform) != 0 || len(s.Status) != 0 {
			return false
		}
		switch s.Truncation {
		case "":
			return true
		case TruncationQueryLimit:
			return *s.Shown == int64(s.Limit)
		case TruncationPayloadBudget:
			return s.Total <= int64(s.Limit)
		case TruncationBoth:
			return s.Total > int64(s.Limit) && *s.Shown < int64(s.Limit)
		default:
			return false
		}
	default:
		return false
	}
}

func validMarginal(counts map[string]int64, field string, total int64) bool {
	if counts == nil {
		return true
	}
	maxGroups := 5
	if field == "status" {
		maxGroups = 4
	}
	if len(counts) == 0 || len(counts) > maxGroups {
		return false
	}
	var sum int64
	for value, count := range counts {
		if !validFilter(Filter{Field: field, Op: "eq", Value: value}) || count < 0 || count > total-sum {
			return false
		}
		sum += count
	}
	return sum == total
}
