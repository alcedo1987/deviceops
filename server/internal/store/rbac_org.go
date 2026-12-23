package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// RBACOrgUnitInput explicitly describes a department's name and placement.
// Empty ParentID represents a root department.
type RBACOrgUnitInput struct {
	Name     string `json:"name"`
	ParentID string `json:"parent_id"`
}

type RBACOrgUnitUpdate struct {
	RBACOrgUnitInput
	ExpectedRevision int64 `json:"expected_revision,string"`
}

// RBACMembershipInput guards the old department explicitly because membership
// does not bump the runtime authorization version. Empty means unassigned.
type RBACMembershipInput struct {
	OrgUnitID         string `json:"org_unit_id"`
	ExpectedOrgUnitID string `json:"expected_org_unit_id"`
}

type rbacOrgUnit struct {
	ParentID string
	Revision int64
	Retired  bool
}

func validRBACName(name string) bool {
	return utf8.ValidString(name) && name != "" && len(name) <= 128*utf8.UTFMax &&
		utf8.RuneCountInString(name) <= 128 && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, unicode.IsControl)
}

func validOptionalRBACUUID(id string) bool { return id == "" || canonicalAccountUUID(id) }

const rbacMemberIDMaxRunes = 50 // users.id is varchar(50).

func validRBACUserID(id string) bool {
	return id != "" && len(id) <= rbacMemberIDMaxRunes*utf8.UTFMax && utf8.ValidString(id) &&
		utf8.RuneCountInString(id) <= rbacMemberIDMaxRunes && !strings.ContainsFunc(id, unicode.IsControl)
}

func plainRBACMemberRouteID(id string) bool {
	if id == "." || id == ".." {
		return false
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

// RBACMemberRouteID returns the single canonical member path segment. Ordinary
// ASCII IDs retain their existing paths. Older IDs with Unicode or reserved
// path characters are represented without percent-escaping the HTTP path; raw identity
// is retained for authorization, receipts and database access.
func RBACMemberRouteID(userID string) (string, bool) {
	if !validRBACUserID(userID) {
		return "", false
	}
	if plainRBACMemberRouteID(userID) {
		return userID, true
	}
	return "~" + base64.RawURLEncoding.EncodeToString([]byte(userID)), true
}

// ParseRBACMemberRouteID rejects noncanonical representations, including
// aliases for plain IDs, padding and nonzero trailing base64 bits.
func ParseRBACMemberRouteID(segment string) (string, bool) {
	if len(segment) == 0 || len(segment) > 1+base64.RawURLEncoding.EncodedLen(rbacMemberIDMaxRunes*utf8.UTFMax) {
		return "", false
	}
	userID := segment
	if alias, ok := strings.CutPrefix(segment, "~"); ok {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(alias)
		if err != nil {
			return "", false
		}
		userID = string(decoded)
	}
	if canonical, ok := RBACMemberRouteID(userID); !ok || segment != canonical {
		return "", false
	}
	return userID, true
}

func rbacNotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRBACMutationNotFound
	}
	return err
}

func readRBACOrgUnit(ctx context.Context, tx *sql.Tx, id string, lock bool) (rbacOrgUnit, error) {
	query := `SELECT COALESCE(parent_id::text,''),revision,retired_at IS NOT NULL FROM iam.org_units WHERE id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	var unit rbacOrgUnit
	err := tx.QueryRowContext(ctx, query, id).Scan(&unit.ParentID, &unit.Revision, &unit.Retired)
	return unit, rbacNotFound(err)
}

func rbacCheckOrgParent(ctx context.Context, tx *sql.Tx, id, parentID string) error {
	if parentID == "" {
		return nil
	}
	var found, invalid bool
	// All department writers are serialized by the same RBAC authority row.
	// CYCLE terminates safely and rejects even a pre-existing inconsistent chain.
	err := tx.QueryRowContext(ctx, `WITH RECURSIVE ancestry(id,parent_id,retired_at) AS (
		SELECT id,parent_id,retired_at FROM iam.org_units WHERE id=$1
		UNION ALL
		SELECT p.id,p.parent_id,p.retired_at FROM iam.org_units p JOIN ancestry a ON a.parent_id=p.id
	) CYCLE id SET cycle_found USING ancestry_path
	SELECT count(*)>0,COALESCE(bool_or(id=NULLIF($2,'')::uuid OR retired_at IS NOT NULL OR cycle_found),false)
	FROM ancestry`, parentID, id).Scan(&found, &invalid)
	if err != nil {
		return err
	}
	if !found {
		return ErrRBACMutationNotFound
	}
	if invalid {
		return ErrRBACMutationConflict
	}
	return nil
}

func orgMutationRoute(method, operation, suffix string, status int) rbacMutationRoute {
	return rbacMutationRoute{method: method, path: rbacMutationPath + suffix,
		operation: operation, action: "membership.manage", status: status}
}

func (s *PGStore) CreateRBACOrgUnit(ctx context.Context, req RBACMutationRequest, in RBACOrgUnitInput) (RBACMutationReceipt, error) {
	if !validRBACName(in.Name) || !validOptionalRBACUUID(in.ParentID) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	visible := func(tx *sql.Tx) error {
		if in.ParentID != "" {
			_, err := readRBACOrgUnit(ctx, tx, in.ParentID, false)
			return err
		}
		return nil
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("POST", "rbac.org_unit.create", "/org-units", 201), in, visible,
		func(tx *sql.Tx) (rbacMutationChange, error) {
			if err := rbacCheckOrgParent(ctx, tx, "", in.ParentID); err != nil {
				return rbacMutationChange{}, err
			}
			id := uuid.NewString()
			_, err := tx.ExecContext(ctx, `INSERT INTO iam.org_units(id,parent_id,name) VALUES ($1,NULLIF($2,'')::uuid,$3)`, id, in.ParentID, in.Name)
			return rbacMutationChange{subjectRef: id, after: &rbacAuditState{ParentID: in.ParentID, Revision: 1}}, err
		})
}

func (s *PGStore) UpdateRBACOrgUnit(ctx context.Context, req RBACMutationRequest, id string, in RBACOrgUnitUpdate) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(id) || !validRBACName(in.Name) || !validOptionalRBACUUID(in.ParentID) || in.ExpectedRevision <= 0 {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("PATCH", "rbac.org_unit.patch", "/org-units/"+id, 200), in,
		func(tx *sql.Tx) error {
			_, err := readRBACOrgUnit(ctx, tx, id, false)
			return err
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			old, err := readRBACOrgUnit(ctx, tx, id, true)
			if err != nil {
				return rbacMutationChange{}, err
			}
			if old.Retired || old.Revision != in.ExpectedRevision {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			if err := rbacCheckOrgParent(ctx, tx, id, in.ParentID); err != nil {
				return rbacMutationChange{}, err
			}
			var next int64
			err = tx.QueryRowContext(ctx, `UPDATE iam.org_units SET parent_id=NULLIF($2,'')::uuid,name=$3,revision=revision+1
				WHERE id=$1 RETURNING revision`, id, in.ParentID, in.Name).Scan(&next)
			return rbacMutationChange{subjectRef: id, before: &rbacAuditState{ParentID: old.ParentID, Revision: old.Revision},
				after: &rbacAuditState{ParentID: in.ParentID, Revision: next}}, err
		})
}

func (s *PGStore) RetireRBACOrgUnit(ctx context.Context, req RBACMutationRequest, id string, expectedRevision int64) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(id) || expectedRevision <= 0 {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	in := struct {
		ExpectedRevision int64 `json:"expected_revision,string"`
	}{expectedRevision}
	return s.mutateRBAC(ctx, req, orgMutationRoute("DELETE", "rbac.org_unit.delete", "/org-units/"+id, 200), in,
		func(tx *sql.Tx) error {
			_, err := readRBACOrgUnit(ctx, tx, id, false) // The tombstone authorizes safe replay.
			return err
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			old, err := readRBACOrgUnit(ctx, tx, id, true)
			if err != nil {
				return rbacMutationChange{}, err
			}
			if old.Retired || old.Revision != expectedRevision {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			var blocked bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM iam.org_units WHERE parent_id=$1 AND retired_at IS NULL)
				OR EXISTS(SELECT 1 FROM iam.org_unit_members WHERE org_unit_id=$1)`, id).Scan(&blocked); err != nil {
				return rbacMutationChange{}, err
			}
			if blocked {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			var next int64
			err = tx.QueryRowContext(ctx, `UPDATE iam.org_units SET retired_at=clock_timestamp(),revision=revision+1
				WHERE id=$1 RETURNING revision`, id).Scan(&next)
			return rbacMutationChange{subjectRef: id, before: &rbacAuditState{Revision: old.Revision},
				after: &rbacAuditState{Revision: next, Retired: true}}, err
		})
}

// RBAC's membership and delegation targets are human accounts. Disabled users
// may have stale membership or bindings removed but cannot receive either.
func readRBACHumanTarget(ctx context.Context, tx *sql.Tx, id string, lock, allowDisabled bool) error {
	query := `SELECT rbac_disabled_at IS NULL FROM iam.users WHERE id=$1 AND principal_kind='human'`
	if lock {
		query += ` FOR UPDATE`
	}
	var active bool
	if err := tx.QueryRowContext(ctx, query, id).Scan(&active); err != nil {
		return rbacNotFound(err)
	}
	if !active && !allowDisabled {
		return ErrRBACMutationConflict
	}
	return nil
}

func rbacMembershipAuditRef(userID string) string {
	// Legacy user IDs may embed login names. Keep the audit subject pseudonymous.
	return fmt.Sprintf("member:%x", sha256.Sum256([]byte("rbac.member/v1\x00"+userID)))
}

func (s *PGStore) PutRBACMembership(ctx context.Context, req RBACMutationRequest, userID string, in RBACMembershipInput) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(in.OrgUnitID) || !validOptionalRBACUUID(in.ExpectedOrgUnitID) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBACMembership(ctx, req, userID, "PUT", "rbac.membership.put", in)
}

func (s *PGStore) DeleteRBACMembership(ctx context.Context, req RBACMutationRequest, userID, expectedOrgUnitID string) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(expectedOrgUnitID) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBACMembership(ctx, req, userID, "DELETE", "rbac.membership.delete", RBACMembershipInput{ExpectedOrgUnitID: expectedOrgUnitID})
}

func (s *PGStore) mutateRBACMembership(ctx context.Context, req RBACMutationRequest, userID, method, op string, in RBACMembershipInput) (RBACMutationReceipt, error) {
	segment, valid := RBACMemberRouteID(userID)
	if !valid {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	removal := in.OrgUnitID == ""
	return s.mutateRBAC(ctx, req, orgMutationRoute(method, op, "/members/"+segment, 200), in,
		func(tx *sql.Tx) error {
			return readRBACHumanTarget(ctx, tx, userID, false, true)
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			if err := readRBACHumanTarget(ctx, tx, userID, true, removal); err != nil {
				return rbacMutationChange{}, err
			}
			var old string
			err := tx.QueryRowContext(ctx, `SELECT org_unit_id::text FROM iam.org_unit_members WHERE user_id=$1 FOR UPDATE`, userID).Scan(&old)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return rbacMutationChange{}, err
			}
			if old != in.ExpectedOrgUnitID {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			if removal {
				_, err = tx.ExecContext(ctx, `DELETE FROM iam.org_unit_members WHERE user_id=$1`, userID)
			} else {
				dest, destErr := readRBACOrgUnit(ctx, tx, in.OrgUnitID, true)
				if destErr != nil {
					return rbacMutationChange{}, destErr
				}
				if dest.Retired {
					return rbacMutationChange{}, ErrRBACMutationConflict
				}
				if err = rbacCheckOrgParent(ctx, tx, "", dest.ParentID); err != nil {
					return rbacMutationChange{}, err
				}
				_, err = tx.ExecContext(ctx, `INSERT INTO iam.org_unit_members(user_id,org_unit_id) VALUES ($1,$2)
					ON CONFLICT (user_id) DO UPDATE SET org_unit_id=EXCLUDED.org_unit_id`, userID, in.OrgUnitID)
				if err != nil {
					return rbacMutationChange{}, err
				}
			}
			return rbacMutationChange{subjectRef: userID, auditRef: rbacMembershipAuditRef(userID),
				before: &rbacAuditState{OrgUnitID: old}, after: &rbacAuditState{OrgUnitID: in.OrgUnitID}}, err
		})
}
