package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/google/uuid"
)

const (
	moleReadAction          = "mole.read"
	moleProcessesReadAction = "mole.process.read"
	moleProcessManageAction = "mole.process.manage"
)

func moleAuthorize(ctx context.Context, tx *sql.Tx, userID, deviceID, action string) error {
	if !moleValidDeviceID(deviceID) {
		return ErrMoleNotFound
	}
	capability, err := ReadRBACActionCapabilityTx(ctx, tx, userID, action)
	if err != nil {
		return err
	}
	if !capability.Allowed {
		return ErrMoleForbidden
	}
	if action == moleProcessManageAction {
		inventory, err := ReadRBACActionAuthorityTx(ctx, tx, userID, "device.read", []string{deviceID})
		if err != nil {
			return err
		}
		if !inventory.Allowed {
			return ErrMoleNotFound
		}
	}
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, userID, action, []string{deviceID})
	if err != nil {
		return err
	}
	if !authority.Allowed {
		return ErrMoleNotFound
	}
	return nil
}

func (s *PGStore) ReadMoleProcessProfile(ctx context.Context, userID, deviceID string, policy MolePolicy) (MoleProcessProfile, error) {
	return moleTx(ctx, s.db, false, true, func(held context.Context, tx *sql.Tx) (MoleProcessProfile, error) {
		if err := moleAuthorize(held, tx, userID, deviceID, moleProcessManageAction); err != nil {
			return MoleProcessProfile{}, err
		}
		epoch, err := moleReadEnrollment(held, tx, deviceID, false)
		if err != nil {
			return MoleProcessProfile{}, err
		}
		profile, err := moleReadProfile(held, tx, deviceID, epoch, policy, false)
		return profile.MoleProcessProfile, err
	})
}

func moleProfileUpdate(input MoleProcessProfileUpdate, policy MolePolicy) (mode uint8, aliases []uint16, err error) {
	if input.ExpectedRevision > moleMaxRevision {
		return 0, nil, ErrMoleInvalid
	}
	switch input.Mode {
	case MoleProcessOff:
	case MoleProcessCountsOnly:
		mode = 1
	case MoleProcessAliases:
		mode = 2
	default:
		return 0, nil, ErrMoleInvalid
	}
	if mode != 0 && !policy.ProcessEnabled {
		return 0, nil, ErrMoleForbidden
	}
	if mode != 2 {
		if len(input.AliasIDs) != 0 {
			return 0, nil, ErrMoleInvalid
		}
		return mode, []uint16{}, nil
	}
	if !moleAliasesAllowed(input.AliasIDs, policy) {
		return 0, nil, ErrMoleInvalid
	}
	aliases = slices.Clone(input.AliasIDs)
	slices.Sort(aliases)
	if len(slices.Compact(slices.Clone(aliases))) != len(aliases) {
		return 0, nil, ErrMoleInvalid
	}
	return mode, aliases, nil
}

func (s *PGStore) UpdateMoleProcessProfile(ctx context.Context, userID, deviceID string, in MoleProcessProfileUpdate, policy MolePolicy) (MoleProcessProfile, error) {
	return moleTx(ctx, s.db, true, false, func(held context.Context, tx *sql.Tx) (MoleProcessProfile, error) {
		var out MoleProcessProfile
		if err := moleAuthorize(held, tx, userID, deviceID, moleProcessManageAction); err != nil {
			return out, err
		}
		mode, aliases, err := moleProfileUpdate(in, policy)
		if err != nil {
			return out, err
		}
		epoch, err := moleReadEnrollment(held, tx, deviceID, true)
		if err != nil {
			return out, err
		}
		profile, err := moleReadProfile(held, tx, deviceID, epoch, policy, true)
		if err != nil {
			return out, err
		}
		if in.ExpectedRevision != profile.Revision || mode != 0 && !epoch.valid {
			return out, ErrMoleConflict
		}
		if profile.Mode == in.Mode && profile.storedMode == mode && slices.Equal(profile.AliasIDs, aliases) {
			return profile.MoleProcessProfile, nil
		}
		if profile.Revision == moleMaxRevision {
			return out, ErrMoleConflict
		}
		out = MoleProcessProfile{Revision: profile.Revision + 1, Mode: in.Mode, AliasIDs: aliases}
		// Reserve the final revision so an enabled profile can always be turned off.
		if out.Revision == moleMaxRevision && mode != 0 {
			return MoleProcessProfile{}, ErrMoleConflict
		}
		if epoch.valid {
			_, err = tx.ExecContext(held, `INSERT INTO telemetry.mole_device_profiles (device_id,profile_revision,enrollment_id,
				enrollment_approved_at,process_mode,required_peripheral_mask) VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT (device_id) DO UPDATE SET profile_revision=excluded.profile_revision,
					enrollment_id=excluded.enrollment_id,enrollment_approved_at=excluded.enrollment_approved_at,
					process_mode=excluded.process_mode,required_peripheral_mask=excluded.required_peripheral_mask`,
				deviceID, out.Revision, epoch.id, epoch.approved, mode, profile.required)
		} else {
			_, err = tx.ExecContext(held, `UPDATE telemetry.mole_device_profiles SET process_mode=0,profile_revision=$2 WHERE device_id=$1`,
				deviceID, out.Revision)
		}
		if err != nil {
			return out, err
		}
		if _, err := tx.ExecContext(held, "DELETE FROM telemetry.mole_profile_aliases WHERE device_id=$1", deviceID); err != nil {
			return out, err
		}
		for _, alias := range aliases {
			if _, err := tx.ExecContext(held, "INSERT INTO telemetry.mole_profile_aliases (device_id,app_alias_id) VALUES ($1,$2)", deviceID, alias); err != nil {
				return out, err
			}
		}
		if _, err := tx.ExecContext(held, "DELETE FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=4", deviceID); err != nil {
			return out, err
		}
		now, err := moleNow(held, tx)
		if err != nil {
			return out, err
		}
		_, err = tx.ExecContext(held, `INSERT INTO telemetry.mole_profile_audit (event_id,device_id,actor_user_id,
			old_revision,new_revision,old_mode,new_mode,changed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			uuid.New(), deviceID, userID, profile.Revision, out.Revision, profile.storedMode, mode, now)
		return out, err
	})
}
