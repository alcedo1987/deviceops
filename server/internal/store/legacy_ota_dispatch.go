package store

import "context"

// IsOTAFixtureDevice separates synthetic OTA machines from direct legacy
// restart/install delivery. Provisioning an OTA fixture is a prior, explicit
// database setup step. Runtime HTTP/device APIs cannot create these identities.
func (s *PGStore) IsOTAFixtureDevice(ctx context.Context, deviceID string) (bool, error) {
	var present bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_fixture_devices WHERE device_id=$1)`, deviceID).Scan(&present)
	return present, err
}
