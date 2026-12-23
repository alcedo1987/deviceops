package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/lib/pq"
)

var (
	ErrRBACMutationInvalid   = errors.New("invalid RBAC mutation")
	ErrRBACMutationForbidden = errors.New("RBAC mutation forbidden")
	ErrRBACMutationNotFound  = errors.New("RBAC mutation target not found")
	ErrRBACMutationConflict  = errors.New("RBAC mutation conflict")
	ErrRBACRoleSoDConflict   = fmt.Errorf("%w: role contains request and approve for the same stage", ErrRBACMutationConflict)
	ErrRBACEmergencyReadOnly = errors.New("RBAC authority is in emergency read-only mode")
)

// RBACMutationRequest carries the already classified dashboard browser session.
// The store revalidates it in the mutation transaction, including on replay.
// The session digest is never a request-body field or audit value.
type RBACMutationRequest struct {
	ActorUserID          string
	SessionDigest        [sha256.Size]byte
	RequestID            string
	ExpectedAuthzVersion int64
}

// RBACMutationReceipt is the business response before HTTP rendering. Status is
// kept separately from the stored JSON body so retry returns the original pair.
type RBACMutationReceipt struct {
	Status       int    `json:"-"`
	SubjectRef   string `json:"subject_ref"`
	AuthzVersion int64  `json:"authz_version,string"`
	Result       string `json:"result"`
}

type rbacMutationRoute struct {
	method, path, operation, action string
	status                          int
}

const rbacMutationPath = "/api/v1/ops/rbac"

const rbacEmergencyReadOnlyOperation = "rbac.emergency_read_only.set"

// Method and path come from the typed store entry, not arbitrary request text.
// All body types are fixed structs without maps supplied by the caller.
func rbacCanonicalMutation(route rbacMutationRoute, expected int64, body any) ([sha256.Size]byte, error) {
	if expected <= 0 || !strings.HasPrefix(route.path, rbacMutationPath+"/") || len(route.path) > 512 ||
		strings.ContainsAny(route.path, "?#%\\") || strings.ContainsFunc(route.path, unicode.IsControl) {
		return [sha256.Size]byte{}, ErrRBACMutationInvalid
	}
	switch route.method {
	case "POST", "PATCH", "PUT", "DELETE":
	default:
		return [sha256.Size]byte{}, ErrRBACMutationInvalid
	}
	// Include the submitted version in the same object as the fixed DTO fields,
	// including for DELETE. No arbitrary map or raw JSON reaches this helper.
	encodedBody, err := json.Marshal(body)
	if err != nil || len(encodedBody) < 2 || encodedBody[0] != '{' || encodedBody[len(encodedBody)-1] != '}' {
		return [sha256.Size]byte{}, ErrRBACMutationInvalid
	}
	bodyWithVersion := append([]byte(`{"expected_authz_version":"`), strconv.FormatInt(expected, 10)...)
	bodyWithVersion = append(bodyWithVersion, '"')
	if len(encodedBody) > 2 {
		bodyWithVersion = append(bodyWithVersion, ',')
	}
	bodyWithVersion = append(bodyWithVersion, encodedBody[1:]...)
	canonical := struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Body   json.RawMessage `json:"body"`
	}{route.method, route.path, bodyWithVersion}
	data, err := json.Marshal(canonical)
	if err != nil || len(data) > 32<<10 {
		return [sha256.Size]byte{}, ErrRBACMutationInvalid
	}
	return sha256.Sum256(data), nil
}

func rbacAuthorizeMutation(ctx context.Context, tx *sql.Tx, req RBACMutationRequest, action string) error {
	return rbacAuthorizeManagement(ctx, tx, RBACManagementActor{ActorUserID: req.ActorUserID, SessionDigest: req.SessionDigest}, action, true)
}

func rbacAuthorizeManagement(ctx context.Context, tx *sql.Tx, actor RBACManagementActor, action string, lockToken bool) error {
	var allowed int
	query := `SELECT 1 FROM iam.auth_tokens t
		WHERE t.token_hash=$1 AND t.user_id=$2 AND t.credential_version=1
		  AND t.session_kind='browser' AND t.share_scope IS NULL AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
		  AND EXISTS (SELECT 1 FROM iam.users u
			    JOIN iam.rbac_bindings b ON b.user_id=u.id AND b.selector='global'
			    JOIN iam.rbac_roles r ON r.id=b.role_id AND r.builtin_key=$4 AND r.retired_at IS NULL
		    JOIN iam.rbac_role_actions a ON a.role_id=r.id AND a.action=$3
			    WHERE u.id=t.user_id AND u.id=$5 AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL)`
	if lockToken {
		query += ` FOR SHARE OF t`
	}
	err := tx.QueryRowContext(ctx, query, hex.EncodeToString(actor.SessionDigest[:]), actor.ActorUserID, action,
		RBACProtectedRoleKey, RBACProtectedUserID).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRBACMutationForbidden
	}
	return err
}

func readRBACMutationReceipt(ctx context.Context, tx *sql.Tx, req RBACMutationRequest, operation string, digest [sha256.Size]byte) (RBACMutationReceipt, bool, error) {
	var receipt RBACMutationReceipt
	var oldDigest, body []byte
	err := tx.QueryRowContext(ctx, `SELECT request_sha256,response_status,response_body
		FROM iam.rbac_idempotency WHERE actor_user_id=$1 AND operation=$2 AND request_id=$3`,
		req.ActorUserID, operation, req.RequestID).Scan(&oldDigest, &receipt.Status, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return RBACMutationReceipt{}, false, nil
	}
	if err != nil {
		return RBACMutationReceipt{}, false, err
	}
	if !bytes.Equal(oldDigest, digest[:]) {
		return RBACMutationReceipt{}, false, ErrRBACMutationConflict
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.SubjectRef == "" || receipt.AuthzVersion <= 0 ||
		receipt.Result != "ok" || (receipt.Status != 200 && receipt.Status != 201) {
		return RBACMutationReceipt{}, false, fmt.Errorf("malformed stored RBAC mutation receipt")
	}
	return receipt, true, nil
}

// Audit state holds only fields read or validated by the authorization store.
// It excludes user profiles, token material and raw request bodies.
type rbacAuditState struct {
	ParentID          string              `json:"parent_id,omitempty"`
	OrgUnitID         string              `json:"org_unit_id,omitempty"`
	RoleID            string              `json:"role_id,omitempty"`
	Selector          string              `json:"selector,omitempty"`
	ProjectID         string              `json:"project_id,omitempty"`
	NodeID            string              `json:"node_id,omitempty"`
	Descendants       bool                `json:"descendants,omitempty"`
	Revision          int64               `json:"revision,omitempty"`
	Count             *int                `json:"count,omitempty"`
	Retired           bool                `json:"retired,omitempty"`
	Name              string              `json:"name,omitempty"`
	Description       *string             `json:"description,omitempty"`
	Actions           *[]string           `json:"actions,omitempty"`
	Bindings          *[]RBACBindingInput `json:"bindings,omitempty"`
	Disabled          *bool               `json:"disabled,omitempty"`
	EmergencyReadOnly *bool               `json:"emergency_read_only,omitempty"`
}

type rbacMutationChange struct {
	subjectRef, auditRef string
	before, after        *rbacAuditState
	changesAuthorization bool
	unchanged            bool
	auditedVersion       int64
}

func writeRBACMutationResult(ctx context.Context, tx *sql.Tx, req RBACMutationRequest, route rbacMutationRoute,
	digest [sha256.Size]byte, result RBACMutationReceipt, change rbacMutationChange) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if !change.unchanged && change.auditedVersion == 0 {
		before, err := json.Marshal(change.before)
		if err != nil {
			return err
		}
		after, err := json.Marshal(change.after)
		if err != nil {
			return err
		}
		if change.auditRef == "" {
			change.auditRef = change.subjectRef
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_audit
			(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version,before_state,after_state)
			VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'null')::jsonb,NULLIF($8,'null')::jsonb)`, req.ActorUserID,
			route.operation, change.auditRef, req.RequestID, digest[:], result.AuthzVersion, string(before), string(after)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO iam.rbac_idempotency
		(actor_user_id,operation,request_id,request_sha256,response_status,response_body) VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
		req.ActorUserID, route.operation, req.RequestID, digest[:], result.Status, string(body))
	return err
}

// mutateRBAC is private. The typed entry supplies a visibility check that can
// authorize a retained parent/tombstone even after the original write. This
// executes before reading any actor-scoped receipt or comparing versions.
func (s *PGStore) mutateRBAC(ctx context.Context, req RBACMutationRequest, route rbacMutationRoute, body any,
	visible func(*sql.Tx) error, mutate func(*sql.Tx) (rbacMutationChange, error)) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(req.RequestID) || !validRBACUserID(req.ActorUserID) ||
		req.SessionDigest == ([sha256.Size]byte{}) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	digest, err := rbacCanonicalMutation(route, req.ExpectedAuthzVersion, body)
	if err != nil {
		return RBACMutationReceipt{}, err
	}
	var result RBACMutationReceipt
	err = withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		if err := rbacAuthorizeMutation(ctx, tx, req, route.action); err != nil {
			return err
		}
		if visible != nil {
			if err := visible(tx); err != nil {
				return err
			}
		}
		previous, found, err := readRBACMutationReceipt(ctx, tx, req, route.operation, digest)
		if err != nil {
			return err
		}
		if found {
			result = previous
			return nil
		}
		var version int64
		var readOnly bool
		if err := tx.QueryRowContext(ctx, `SELECT authz_version,emergency_read_only FROM iam.rbac_authority WHERE id=1`).Scan(&version, &readOnly); err != nil {
			return err
		}
		if readOnly && route.operation != rbacEmergencyReadOnlyOperation {
			return ErrRBACEmergencyReadOnly
		}
		if req.ExpectedAuthzVersion != version {
			return ErrRBACMutationConflict
		}
		change, err := mutate(tx)
		if err != nil {
			return err
		}
		if change.changesAuthorization {
			if err := requireActiveGlobalAdmin(ctx, tx); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1 RETURNING authz_version`).Scan(&version); err != nil {
				return err
			}
		}
		if change.auditedVersion != 0 {
			if err := requireActiveGlobalAdmin(ctx, tx); err != nil {
				return err
			}
			version = change.auditedVersion
		}
		result = RBACMutationReceipt{Status: route.status, SubjectRef: change.subjectRef, AuthzVersion: version, Result: "ok"}
		return writeRBACMutationResult(ctx, tx, req, route, digest, result, change)
	})
	if err != nil {
		return RBACMutationReceipt{}, rbacMutationError(err)
	}
	return result, nil
}

func rbacMutationError(err error) error {
	var pg *pq.Error
	if errors.As(err, &pg) {
		switch pg.Constraint {
		case "rbac_role_actions_sod":
			return ErrRBACRoleSoDConflict
		case "rbac_protected_superadmin":
			return ErrRBACLastAdmin
		}
		switch pg.Code {
		case "23505", "23503", "40001":
			return ErrRBACMutationConflict
		case "42501":
			return ErrRBACMutationForbidden
		}
	}
	return err
}
