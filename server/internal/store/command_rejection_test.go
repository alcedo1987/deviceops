package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var commandRejectionDriverSeq int64

func TestPGRejectCommandIfDeliverableUsesConditionalCAS(t *testing.T) {
	cases := []struct {
		name        string
		id          string
		commandID   string
		affected    int64
		whereClause string
		want        bool
	}{
		{name: "by internal id", id: "cmd-1", commandID: "uuid-1", affected: 1, whereClause: "WHERE id = $4 AND status IN ($5, $6)", want: true},
		{name: "by proto uuid terminal no-op", commandID: "uuid-terminal", affected: 0, whereClause: "WHERE command_id = $4 AND status IN ($5, $6)", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture := &commandRejectionCapture{affected: tc.affected}
			driverName := fmt.Sprintf("command_rejection_%d", atomic.AddInt64(&commandRejectionDriverSeq, 1))
			sql.Register(driverName, commandRejectionDriver{capture: capture})
			db, err := sql.Open(driverName, "")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			transitioned, err := NewPGStore(db).RejectCommandIfDeliverable(tc.id, tc.commandID, "CAPABILITY_FEATURE_MISSING")
			if err != nil || transitioned != tc.want {
				t.Fatalf("transitioned=%v err=%v, want %v", transitioned, err, tc.want)
			}
			normalized := strings.Join(strings.Fields(capture.query), " ")
			if !strings.Contains(normalized, tc.whereClause) {
				t.Fatalf("query=%q, want conditional clause %q", normalized, tc.whereClause)
			}
			if len(capture.args) != 6 || capture.args[0].Value != device.CommandStatusRejected ||
				capture.args[4].Value != device.CommandStatusPending || capture.args[5].Value != device.CommandStatusSent {
				t.Fatalf("CAS args=%+v", capture.args)
			}
		})
	}
}

func TestMockCommandStorageIsPerInstance(t *testing.T) {
	first := NewMockStore()
	second := NewMockStore()
	cmd := device.Command{
		ID: "instance-command", CommandID: "instance-command-uuid",
		DeviceID: "instance-device", Status: device.CommandStatusPending,
	}
	if err := first.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	firstCommands, err := first.ListCommands(device.CommandFilters{DeviceID: cmd.DeviceID})
	if err != nil || len(firstCommands) != 1 {
		t.Fatalf("first commands=%+v err=%v", firstCommands, err)
	}
	secondCommands, err := second.ListCommands(device.CommandFilters{DeviceID: cmd.DeviceID})
	if err != nil || len(secondCommands) != 0 {
		t.Fatalf("second store leaked commands=%+v err=%v", secondCommands, err)
	}
}

type commandRejectionCapture struct {
	query    string
	args     []driver.NamedValue
	affected int64
}

type commandRejectionDriver struct{ capture *commandRejectionCapture }

func (d commandRejectionDriver) Open(string) (driver.Conn, error) {
	return &commandRejectionConn{capture: d.capture}, nil
}

type commandRejectionConn struct{ capture *commandRejectionCapture }

func (c *commandRejectionConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("prepare not supported")
}
func (c *commandRejectionConn) Close() error { return nil }
func (c *commandRejectionConn) Begin() (driver.Tx, error) {
	return nil, fmt.Errorf("transactions not supported")
}
func (c *commandRejectionConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.capture.query = query
	c.capture.args = append([]driver.NamedValue(nil), args...)
	return driver.RowsAffected(c.capture.affected), nil
}
