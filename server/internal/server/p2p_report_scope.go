package server

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func p2pReportScope(w http.ResponseWriter, r *http.Request, allowPageShare bool) (store.P2PStatsQuery, bool) {
	w.Header().Set("Cache-Control", "no-store")
	denied := func() (store.P2PStatsQuery, bool) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前范围不可查看 P2P 监控")
		return store.P2PStatsQuery{}, false
	}
	p := principalFromRequest(r)
	scope, explicit := requestNodeScope(r)
	if !p.human || (!explicit && !p.hasScope()) || (p.share && !allowPageShare) {
		return denied()
	}
	q := store.P2PStatsQuery{LabelSelector: make(map[string]string)}
	if explicit {
		if !scope.Global {
			q.NodeScope = &scope
		}
	} else if !p.global {
		q.LabelGrants = p.labelGrants
	}

	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_LABEL_SELECTOR", "P2P 查询参数格式无效")
		return store.P2PStatsQuery{}, false
	}
	for key, values := range params {
		label, isLabel := strings.CutPrefix(key, "label.")
		if !isLabel {
			continue
		}
		label = strings.TrimSpace(label)
		value := strings.TrimSpace(values[0])
		if _, duplicate := q.LabelSelector[label]; duplicate || len(values) != 1 || label == "" || value == "" {
			writeError(w, http.StatusBadRequest, "INVALID_LABEL_SELECTOR", "标签筛选必须为不重复的 label.K=V")
			return store.P2PStatsQuery{}, false
		}
		q.LabelSelector[label] = value
	}
	for key, value := range q.LabelSelector {
		if !explicit && !p.canAccessLabel(key, value) {
			return denied()
		}
	}
	return q, true
}

func (srv *Server) readP2PReport(w http.ResponseWriter, r *http.Request, q store.P2PStatsQuery) (store.P2PStats, store.CellularUploadGuard, bool) {
	stats, err := srv.store.GetP2PStats(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询 P2P KPI 失败")
		return store.P2PStats{}, store.CellularUploadGuard{}, false
	}
	var offenders []store.CellularUploadOffender
	if pg, ok := srv.store.(*store.PGStore); ok {
		offenders, err = pg.GetScopedCellularUploadOffenders(r.Context(), q)
	} else {
		offenders, err = srv.store.GetCellularUploadOffenders(r.Context(), q.LabelSelector, q.LabelGrants...)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询蜂窝上传守门失败")
		return store.P2PStats{}, store.CellularUploadGuard{}, false
	}
	guard := store.CellularUploadGuard{DeviceCount: len(offenders), Devices: offenders}
	for _, offender := range offenders {
		guard.TotalBytes += offender.Bytes
	}
	return stats, guard, true
}
