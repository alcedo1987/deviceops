package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var (
	ErrStrictCommandNotOwned       = errors.New("command does not belong to the device")
	ErrStrictCommandSettled        = errors.New("command is already settled")
	ErrStrictCommandNotDeliverable = errors.New("command is not eligible for strict delivery")
	ErrStrictEnrollmentInactive    = errors.New("device enrollment is inactive")
	ErrStrictCommandNotDispatched  = errors.New("command has no authorized delivery")
)

// RecordStrictCommandReceipt binds the terminal write to the authenticated
// device. The same result can be acknowledged again without changing the row.
func (s *PGStore) RecordStrictCommandReceipt(ctx context.Context, deviceID, token, commandID, status, message string) error {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeviceEffectRows(ctx, tx, []string{deviceID}, false); err != nil {
		return err
	}

	if err := lockStrictEnrollment(ctx, tx, deviceID, token); err != nil {
		return err
	}

	var previousStatus, previousMessage string
	err = tx.QueryRowContext(ctx, `
		SELECT status, COALESCE(result_message, '') FROM ops.commands
		WHERE command_id = $1 AND device_id = $2 AND command_type = $3 FOR UPDATE
	`, commandID, deviceID, device.CommandTypeUpdateConfig).Scan(&previousStatus, &previousMessage)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrStrictCommandNotOwned
	}
	if err != nil {
		return err
	}
	if previousStatus == device.CommandStatusPending {
		return ErrStrictCommandNotDispatched
	}
	if !strictCommandCanSettle(previousStatus) {
		if previousStatus == status && previousMessage == message {
			return nil
		}
		return ErrStrictCommandSettled
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ops.commands SET status = $3, result_message = $4, executed_at = NOW(), updated_at = NOW()
		WHERE command_id = $1 AND device_id = $2
	`, commandID, deviceID, status, message); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ops.command_authority SET settlement_state='settled',settled_at=clock_timestamp()
		WHERE command_id=$1 AND settlement_state IN ('claimed','effect_unknown')`, commandID); err != nil {
		return err
	}

	return tx.Commit()
}

// ReserveStrictCommandDelivery shares the enrollment row lock used by revoke.
// The command leaves the replay queue before any bytes reach the transport.
func (s *PGStore) ReserveStrictCommandDelivery(ctx context.Context, deviceID, token, commandID, payload string) (*device.Command, error) {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := lockDeviceEffectRows(ctx, tx, []string{deviceID}, false); err != nil {
		return nil, err
	}
	if err := deviceEffectConflict(ctx, tx, deviceID, deviceEffectLegacy); err != nil {
		return nil, err
	}
	if err := lockStrictEnrollment(ctx, tx, deviceID, token); err != nil {
		return nil, err
	}
	cmd, err := s.scanCommand(tx.QueryRowContext(ctx, `
		UPDATE ops.commands SET status = $5, updated_at = clock_timestamp()
		WHERE command_id = $1 AND device_id = $2 AND payload_json = $3
		  AND command_type = $4 AND status = $6 AND sent_at IS NULL
		  AND NOT EXISTS (SELECT FROM ops.command_authority a WHERE a.command_id=ops.commands.command_id)
		RETURNING id, command_id, device_id, command_type, payload_json, status, timeout_seconds,
		          issued_at, sent_at, executed_at, result_message, created_by, created_at, updated_at
	`, commandID, deviceID, payload, device.CommandTypeUpdateConfig, device.CommandStatusEffectUnknown, device.CommandStatusPending))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrStrictCommandNotDeliverable
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func lockStrictEnrollment(ctx context.Context, tx *sql.Tx, deviceID, token string) error {
	var storedToken string
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(device_token, '') FROM fleet.device_enrollments
		WHERE device_id = $1 AND status = $2 FOR UPDATE
	`, deviceID, EnrollmentStatusActive).Scan(&storedToken)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrStrictEnrollmentInactive
	}
	if err != nil {
		return err
	}
	if !strictTokenMatches(storedToken, token) {
		return ErrStrictEnrollmentInactive
	}
	return nil
}

func strictTokenMatches(storedToken, token string) bool {
	return storedToken != "" && subtle.ConstantTimeCompare([]byte(storedToken), []byte(token)) == 1
}

func strictCommandCanSettle(status string) bool {
	return status == device.CommandStatusEffectUnknown || status == device.CommandStatusSent || status == device.CommandStatusExecuting
}

func (s *MockStore) RecordStrictCommandReceipt(_ context.Context, deviceID, token, commandID, status, message string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.enrollments[deviceID]
	if rec.Status != EnrollmentStatusActive || !strictTokenMatches(rec.DeviceToken, token) {
		return ErrStrictEnrollmentInactive
	}
	for i := range s.commands {
		cmd := &s.commands[i]
		if cmd.CommandID != commandID || cmd.DeviceID != deviceID || cmd.CommandType != device.CommandTypeUpdateConfig {
			continue
		}
		if cmd.Status == device.CommandStatusPending {
			return ErrStrictCommandNotDispatched
		}
		if !strictCommandCanSettle(cmd.Status) {
			if cmd.Status == status && cmd.ResultMessage == message {
				return nil
			}
			return ErrStrictCommandSettled
		}
		now := time.Now()
		cmd.Status, cmd.ResultMessage = status, message
		cmd.ExecutedAt, cmd.UpdatedAt = &now, now
		return nil
	}
	return ErrStrictCommandNotOwned
}

func (s *MockStore) ReserveStrictCommandDelivery(_ context.Context, deviceID, token, commandID, payload string) (*device.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.enrollments[deviceID]
	if rec.Status != EnrollmentStatusActive || !strictTokenMatches(rec.DeviceToken, token) {
		return nil, ErrStrictEnrollmentInactive
	}
	for i := range s.commands {
		cmd := &s.commands[i]
		if cmd.CommandID == commandID && cmd.DeviceID == deviceID && cmd.PayloadJSON == payload &&
			cmd.CommandType == device.CommandTypeUpdateConfig && cmd.Status == device.CommandStatusPending && cmd.SentAt == nil {
			cmd.Status, cmd.UpdatedAt = device.CommandStatusEffectUnknown, time.Now()
			copy := *cmd
			return &copy, nil
		}
	}
	return nil, ErrStrictCommandNotDeliverable
}
