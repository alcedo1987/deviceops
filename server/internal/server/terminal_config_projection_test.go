package server

import (
	"encoding/hex"
	"math"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

func TestTerminalConfigProjectionGolden(t *testing.T) {
	const want = "94e897ba1029dd4a9571fba27f90579c8b669bdcd3252445808467131bf3eaa3"
	zero := &v1.ParameterPatch_Number{Number: math.Copysign(0, -1)}
	values := []*v1.ParameterPatch{
		{Key: "écran", DefinitionRevision: 7, Value: &v1.ParameterPatch_Text{Text: "终端"}},
		{Key: "limit-low", DefinitionRevision: 1, Value: &v1.ParameterPatch_Integer{Integer: math.MinInt64}},
		{Key: "limit-high", DefinitionRevision: math.MaxUint64, Value: &v1.ParameterPatch_Integer{Integer: math.MaxInt64}},
		{Key: "absent", DefinitionRevision: 3},
		{Key: "零", DefinitionRevision: 4, Value: zero},
		{Key: "flag", DefinitionRevision: 2, Value: &v1.ParameterPatch_Flag{Flag: true}},
		{Key: "max-double", DefinitionRevision: 5, Value: &v1.ParameterPatch_Number{Number: math.MaxFloat64}},
	}
	check := func() {
		t.Helper()
		got, err := terminalConfigProjectionSHA256(values)
		if err != nil || hex.EncodeToString(got) != want {
			t.Fatalf("projection = %x, %v", got, err)
		}
	}
	check()
	zero.Number = 0
	values[0], values[6] = values[6], values[0]
	check()
	if values[0].Key != "max-double" {
		t.Fatal("the caller's slice must be preserved")
	}
	invalidUTF8 := &v1.ParameterPatch{Key: "\xff", DefinitionRevision: 1}
	nonfinite := &v1.ParameterPatch{Key: "value", DefinitionRevision: 1,
		Value: &v1.ParameterPatch_Number{Number: math.Inf(1)}}
	for _, invalid := range [][]*v1.ParameterPatch{{values[0], values[0]}, {nil}, {invalidUTF8}, {nonfinite}} {
		if _, err := terminalConfigProjectionSHA256(invalid); err == nil {
			t.Fatal("accepted an invalid projection")
		}
	}
}
