package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

const jarvisFeedbackBytes = 128

type jarvisConsoleFeedbackKey struct{}

// WithJarvisConsoleFeedback carries the server-side feature gate. The zero
// value, including callers that have not set the gate, keeps feedback off.
func WithJarvisConsoleFeedback(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, jarvisConsoleFeedbackKey{}, enabled)
}

func jarvisConsoleFeedbackEnabled(ctx context.Context) bool {
	enabled, _ := ctx.Value(jarvisConsoleFeedbackKey{}).(bool)
	return enabled
}

type JarvisConsoleFeedbackReceipt struct {
	Value string `json:"value"`
}

type jarvisConsoleFeedback struct {
	Value      string    `json:"value"`
	RecordedAt time.Time `json:"recorded_at"`
}

func validJarvisConsoleFeedbackValue(value string) bool {
	return value == "helpful" || value == "not_helpful"
}

// Strictly decode optional metadata without rejecting the surrounding turn.
func decodeJarvisConsoleNamespace(raw []byte, maxBytes int, target any) bool {
	if len(raw) < 2 || len(raw) > maxBytes {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(target) == nil && dec.Decode(new(any)) == io.EOF
}

func parseJarvisConsoleFeedback(raw []byte) (jarvisConsoleFeedback, bool) {
	var parsed jarvisConsoleFeedback
	ok := decodeJarvisConsoleNamespace(raw, jarvisFeedbackBytes, &parsed) &&
		validJarvisConsoleFeedbackValue(parsed.Value) && !parsed.RecordedAt.IsZero()
	return parsed, ok
}

func (s storedJarvisConsoleTurn) acceptsFeedback() bool {
	if _, explanation := s.explanationSourceOrdinal(); !explanation || s.turn.RunID != "" {
		return false
	}
	var display struct {
		Message     string `json:"message"`
		Explanation *struct {
			Version         int             `json:"schema_version"`
			SourceOrdinal   int64           `json:"source_ordinal"`
			Recommendations json.RawMessage `json:"recommendations"`
		} `json:"explanation"`
	}
	if !decodeJarvisConsoleNamespace(s.meta.Display, 2048, &display) || display.Explanation == nil ||
		strings.TrimSpace(display.Message) == "" || len(display.Message) > 640 ||
		utf8.RuneCountInString(display.Message) > 200 || strings.ContainsFunc(display.Message, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}) {
		return false
	}
	raw := display.Explanation.Recommendations
	if len(raw) == 0 {
		return true
	}
	var recommendations []jarvisquery.DeviceRecommendation
	return decodeJarvisConsoleNamespace(raw, 512, &recommendations) && recommendations != nil &&
		len(recommendations) == len(s.storedExplanationRecommendations())
}

func (s storedJarvisConsoleTurn) projectFeedback(ctx context.Context, tx *sql.Tx, threadID string,
	current jarvisConsoleAuthorization, active bool, turn *JarvisConsoleTurn) {
	if !jarvisConsoleFeedbackEnabled(ctx) || turn.Masked {
		return
	}
	if !s.acceptsFeedback() {
		return
	}
	// Feedback is allowed on historical explanations as long as their source
	// has been rechecked by presentationWithLatest in the same transaction.
	allowed := active && jarvisConsoleCanRecommend(ctx, tx, current, threadID)
	turn.FeedbackAllowed = &allowed
	if allowed {
		if feedback, ok := parseJarvisConsoleFeedback(s.meta.Feedback); ok {
			turn.FeedbackValue = feedback.Value
		}
	}
}

// PutJarvisConsoleFeedback writes or reads the owner's single vote while
// holding the same thread and turn lock order as normal Console completion.
func (s *PGStore) PutJarvisConsoleFeedback(ctx context.Context, actor JarvisAgentActor, threadID string,
	ordinal int64, value string) (JarvisConsoleFeedbackReceipt, error) {
	var receipt JarvisConsoleFeedbackReceipt
	if !jarvisConsoleFeedbackEnabled(ctx) {
		return receipt, ErrJarvisAgentNotFound
	}
	if !canonicalAccountUUID(threadID) || ordinal < 1 || ordinal > jarvisConsoleMaxJSNumber || !validJarvisConsoleFeedbackValue(value) {
		return receipt, ErrJarvisAgentInvalid
	}
	var result error
	leaseErr := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, nil)
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		receipt, err = putJarvisConsoleFeedbackTx(held, tx, actor, threadID, ordinal, value)
		if err != nil {
			result = err
			return
		}
		result = tx.Commit()
	})
	if leaseErr != nil {
		return JarvisConsoleFeedbackReceipt{}, leaseErr
	}
	return receipt, result
}

func putJarvisConsoleFeedbackTx(ctx context.Context, tx *sql.Tx, actor JarvisAgentActor, threadID string,
	ordinal int64, value string) (JarvisConsoleFeedbackReceipt, error) {
	var receipt JarvisConsoleFeedbackReceipt
	writer, err := jarvisAgentAuthorityTx(ctx, tx, actor, true)
	if err != nil {
		return receipt, err
	}
	thread, err := jarvisAgentThreadTx(ctx, tx, writer, threadID, true)
	if err != nil {
		return receipt, err
	}
	if thread.Archived {
		return receipt, ErrJarvisAgentForbidden
	}
	reader, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return receipt, err
	}
	if _, err := jarvisAgentThreadTx(ctx, tx, reader, threadID, false); err != nil {
		return receipt, err
	}
	current, err := jarvisConsoleQueryAuthority(ctx, tx, reader)
	if err != nil {
		return receipt, err
	}
	entry, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND ordinal=$2 FOR UPDATE`, threadID, ordinal))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	if err != nil {
		return receipt, err
	}
	turn, err := entry.presentationWithLatest(ctx, tx, current, 0)
	if err != nil {
		return receipt, err
	}
	if turn.Masked {
		return receipt, ErrJarvisDatasetForbidden
	}
	if !entry.acceptsFeedback() {
		return receipt, ErrJarvisAgentNotFound
	}
	if len(entry.meta.Feedback) > 0 {
		feedback, ok := parseJarvisConsoleFeedback(entry.meta.Feedback)
		if !ok {
			return receipt, ErrRBACPolicyUnavailable
		}
		receipt.Value = feedback.Value
		if feedback.Value != value {
			return receipt, ErrJarvisAgentConflict
		}
		return receipt, nil
	}
	var storedValue string
	err = tx.QueryRowContext(ctx, `WITH vote AS (
		SELECT jsonb_build_object('value',$3::text,'recorded_at',clock_timestamp()) AS data
	) UPDATE jarvis.turns t SET meta=jsonb_set(t.meta,'{feedback_v1}',vote.data,true)
		FROM vote WHERE t.thread_id=$1 AND t.ordinal=$2 AND t.status='completed'
			AND NOT (t.meta ? 'feedback_v1') AND octet_length(vote.data::text)<=$4
		RETURNING t.meta #>> '{feedback_v1,value}'`, threadID, ordinal, value, jarvisFeedbackBytes).Scan(&storedValue)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrRBACPolicyUnavailable
	}
	return JarvisConsoleFeedbackReceipt{Value: storedValue}, err
}
