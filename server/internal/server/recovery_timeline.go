package server

import (
	"net/http"
	"net/url"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
)

const intelligenceTimelinePath = "/api/v1/ops/intelligence/recovery"

type recoveryPhase struct {
	Label  string     `json:"label"`
	Status string     `json:"status"`
	At     *time.Time `json:"at,omitempty"`
}

type recoveryTimeline struct {
	EventID string          `json:"event_id"`
	Version string          `json:"version"`
	State   string          `json:"state"`
	Message string          `json:"message"`
	Phases  []recoveryPhase `json:"phases"`
}

func projectRecovery(job labrecovery.Job) recoveryTimeline {
	view := recoveryTimeline{EventID: job.ID, Version: job.ProposalSHA256, State: job.State}
	completed := func(label string, at *time.Time) recoveryPhase {
		if at == nil || at.IsZero() {
			return recoveryPhase{Label: label, Status: "待完成"}
		}
		return recoveryPhase{Label: label, Status: "已记录", At: at}
	}
	view.Phases = []recoveryPhase{
		{Label: "故障立案", Status: "缺少故障证据"},
		completed("提案", &job.ProposedAt),
		completed("人工批准", job.ApprovedAt),
		completed("领取", job.ClaimedAt),
		completed("执行回执", job.EffectAt),
		completed("独立健康", job.HealthAt),
	}
	if job.Proposal != nil && len(job.Proposal.EvidenceRefs) != 0 {
		// This timestamp belongs to the proposal record, not an independent
		// fault probe. The isolated fixture records its references together.
		view.Phases[0] = completed("故障立案", &job.ProposedAt)
		view.Phases[0].Status = "随提案记录"
	}
	switch {
	case job.Effect == "unknown" || job.Effect == "failed" || job.Effect == "stopped":
		view.State = "HOLD"
		message := map[string]string{
			"unknown": "效果未知，已停止新派。请由值守人员核对原领取和回执。",
			"failed":  "恢复失败，已停止新派。请由值守人员核对原领取和回执。",
			"stopped": "执行已停止。请由值守人员核对原领取和回执。",
		}[job.Effect]
		view.Phases[4].Status = message
		view.Message = message
	case job.State == "HEALTHY":
		view.Message = "原回执和独立观察均已核对。"
	case job.StoppedAt != nil || job.State == "HOLD":
		view.State = "HOLD"
		view.Message = "当前已停派。请由值守人员核对资格、窗口和在途原账。"
	case job.State == "EXPIRED":
		view.Message = "提案已过期。请重新审阅当前事件。"
	case job.Proposal == nil:
		view.Phases[1].Status = "缺少可验证原文"
		view.Message = "证据不足。请补齐并核验提案原文。"
	case job.Recommendation != labrecovery.Restart:
		view.Message = "建议继续调查。没有可批准的恢复动作。"
	case job.EffectAt != nil:
		view.Message = "已收到执行回执，等待独立观察人提交健康证据。"
	case job.ClaimedAt != nil:
		view.Message = "设备已领取，等待原回执。"
	case job.ApprovedAt != nil:
		view.Message = "已批准，等待设备领取。"
	default:
		view.Message = "等待具名审批人核对原提案。"
	}
	return view
}

func (srv *Server) handleIntelligenceTimeline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u, ok := srv.intelligenceTarget(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("event_id")
	if r.URL.RawQuery != "" && (!labrecovery.ValidEvent(id) || r.URL.RawQuery != "event_id="+id) {
		writeError(w, http.StatusBadRequest, "BAD_EVENT_LINK", "事件引用无效")
		return
	}
	scope := labrecovery.Scope{Target: u.ServiceTarget}
	for _, grant := range u.LabelGrants {
		scope.Grants = append(scope.Grants, labrecovery.LabelGrant{Key: grant.Key, Value: grant.Value})
	}
	var job labrecovery.Job
	var err error
	if id == "" {
		var jobs []labrecovery.Job
		jobs, err = srv.recovery.List(r.Context(), scope, "")
		if err == nil && len(jobs) == 0 {
			err = labrecovery.ErrNotFound
		}
		if err == nil {
			job = jobs[0]
		}
	} else {
		job, err = srv.recovery.Get(r.Context(), scope, id)
	}
	if err != nil {
		writeRecoveryError(w, err)
		return
	}
	if job.Target != u.ServiceTarget {
		writeRecoveryError(w, labrecovery.ErrNotFound)
		return
	}
	link := url.Values{"event_id": {job.ID}, "version": {job.ProposalSHA256}}
	writeJSON(w, http.StatusOK, struct {
		recoveryTimeline
		DashboardPath string `json:"dashboard_path"`
	}{projectRecovery(job), "/dashboard/recovery?" + link.Encode()})
}
