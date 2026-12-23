package store

import (
	"errors"
	"time"
)

var (
	ErrMoleInvalid         = errors.New("invalid Mole telemetry input")
	ErrMoleUnauthenticated = errors.New("Mole device authentication failed")
	ErrMoleConflict        = errors.New("Mole state conflict")
	ErrMoleRateLimited     = errors.New("Mole reporting interval not elapsed")
	ErrMoleNotFound        = errors.New("Mole device not found")
	ErrMoleForbidden       = errors.New("Mole action forbidden")
)

const (
	MoleAvailable uint8 = iota + 1
	MoleUnsupported
	MolePermissionDenied
	MoleTemporarilyUnavailable
)

const (
	MoleProcessOff        = "off"
	MoleProcessCountsOnly = "counts_only"
	MoleProcessAliases    = "aliases"
)

const (
	MoleSchemaVersion = 1
	MoleLeaseSeconds  = 90
	moleMaxRevision   = 2147483647
)

type MolePolicy struct {
	AliasCatalog          map[uint16]string
	ProcessEnabled        bool
	AllowedPeripheralMask uint8 // printer=1, scanner=2, card_reader=4
}

type MoleTelemetryInput struct {
	SchemaVersion    uint32
	Resources        *MoleResources
	PowerPeripherals *MolePowerPeripherals
	Desktop          *MoleDesktop
	Processes        *MoleProcesses
}

type MoleResources struct {
	SampledAt               time.Time
	Availability            uint8
	CPUBP, MemoryBP, DiskBP *uint16
}

type MolePowerPeripherals struct {
	SampledAt                                 time.Time
	PowerAvailability, PeripheralAvailability uint8
	PowerSource, BatteryBucket, BatteryHealth *uint8
	PeripheralChecks                          []MolePeripheralCheck
}

type MolePeripheralCheck struct {
	ClassCode uint8
	Count     *uint16
	Result    uint8
}

type MoleDesktop struct {
	SampledAt              time.Time
	Availability           uint8
	LockState, AssistState *uint8
}

type MoleProcesses struct {
	SampledAt       time.Time
	Availability    uint8
	ProfileRevision uint32
	ManagedCount    *uint16
	Rows            []MoleProcessRow
}

type MoleProcessRow struct {
	AppAliasID uint16
	State      uint8
	CPU, RSS   *uint8
}

type MoleTelemetryReceipt struct {
	Duplicate      bool
	ProcessProfile MoleProcessProfile
}

type MoleProcessProfile struct {
	Revision uint32   `json:"revision"`
	Mode     string   `json:"mode"`
	AliasIDs []uint16 `json:"alias_ids"`
}

type MoleProcessProfileUpdate struct {
	ExpectedRevision uint32   `json:"expected_revision"`
	Mode             string   `json:"mode"`
	AliasIDs         []uint16 `json:"alias_ids"`
}

type MoleGroupView[T any] struct {
	Availability string     `json:"availability"`
	SampledAt    *time.Time `json:"sampled_at"`
	ReceivedAt   *time.Time `json:"received_at"`
	Values       T          `json:"values"`
}

type MoleSnapshot struct {
	DeviceID         string                            `json:"device_id"`
	Resources        MoleGroupView[MoleResourceValues] `json:"resources"`
	PowerPeripherals MolePowerPeripheralsView          `json:"power_peripherals"`
	Desktop          MoleGroupView[MoleDesktopValues]  `json:"desktop"`
	Health           MoleHealth                        `json:"health"`
}

type MoleResourceValues struct {
	CPUBP    *uint16 `json:"cpu_bp,omitempty"`
	MemoryBP *uint16 `json:"memory_bp,omitempty"`
	DiskBP   *uint16 `json:"disk_bp,omitempty"`
}

type MolePowerPeripheralsView struct {
	Power       MoleGroupView[MolePowerValues]      `json:"power"`
	Peripherals MoleGroupView[MolePeripheralValues] `json:"peripherals"`
}

type MolePowerValues struct {
	PowerSource   string `json:"power_source,omitempty"`
	BatteryBucket string `json:"battery_bucket,omitempty"`
	BatteryHealth string `json:"battery_health,omitempty"`
}

type MolePeripheralValues struct {
	Checks *[]MolePeripheralView `json:"checks,omitempty"`
}

type MolePeripheralView struct {
	ClassCode string  `json:"class_code"`
	Count     *uint16 `json:"count,omitempty"`
	Result    string  `json:"result"`
}

type MoleDesktopValues struct {
	LockState   string `json:"lock_state,omitempty"`
	AssistState string `json:"assist_state,omitempty"`
}

type MoleProcessSnapshot struct {
	DeviceID     string               `json:"device_id"`
	Availability string               `json:"availability"`
	SampledAt    *time.Time           `json:"sampled_at"`
	ReceivedAt   *time.Time           `json:"received_at"`
	ManagedCount *uint16              `json:"managed_count"`
	Rows         []MoleProcessRowView `json:"rows"`
}

type MoleProcessRowView struct {
	AppAliasID uint16 `json:"app_alias_id"`
	Alias      string `json:"alias"`
	State      string `json:"state"`
	CPU        string `json:"cpu,omitempty"`
	RSS        string `json:"rss,omitempty"`
}

type MoleHealth struct {
	ScoreVersion    int        `json:"score_version"`
	Score           *int       `json:"score"`
	HealthGrade     string     `json:"health_grade"`
	Freshness       string     `json:"freshness"`
	CoveragePercent int        `json:"coverage_percent"`
	ReasonCodes     []string   `json:"reason_codes"`
	ObservedAt      *time.Time `json:"observed_at"`
}

type MoleSummary struct {
	HealthGrade string   `json:"health_grade"`
	Freshness   string   `json:"freshness"`
	ReasonCodes []string `json:"reason_codes"`
}
