package store

import (
	"encoding/json"
	"testing"
)

func TestOperationReviewOTAUIVersion(t *testing.T) {
	spec := operationSpec{Verb: OperationOTAApply, ObjectID: "e55e0915-9332-4cf5-a022-77f738779180"}
	for _, tc := range []struct {
		name, wire string
		valid      bool
	}{
		{"safe-decimal-string", `"9223372036854775807"`, true},
		{"legacy-exact-number", `9223372036854775807`, true},
		{"overflow", `"9223372036854775808"`, false},
		{"zero", `"0"`, false},
		{"noncanonical", `"09223372036854775807"`, false},
		{"noninteger", `1.01`, false},
		{"injected-shape", `{"version":"1"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec.Input = json.RawMessage(`{"attempt_id":"9323f5b5-4115-4a34-99b9-96f82a7aee02","reason":"MAINTENANCE_CHANGE","expected_job_version":` + tc.wire + `}`)
			value, err := decodeOTAOperationInput(spec)
			if tc.valid {
				if err != nil || value.ExpectedVersion != 9223372036854775807 {
					t.Fatalf("version did not survive exact decode: %d, %v", value.ExpectedVersion, err)
				}
			} else if err == nil {
				t.Fatal("noncanonical version accepted")
			}
		})
	}
}

func TestOperationReviewAgentTranscriptRedactsCandidate(t *testing.T) {
	for _, tc := range []struct{ payload, expected string }{
		{`{"operation_candidate":{"verb":"release.start","device_ids":["secret-synthetic-id"],"input":{"confirm_task_name":"secret-synthetic-name"}}}`,
			`{"operation_candidate_kind":"software_release"}`},
		{`{"operation_candidate":{"device_ids":["secret-synthetic-id"]}}`, ""},
		{`{"operation_candidate":{"verb":"reboot.controlled","device_ids":["secret-synthetic-id"]}}`, ""},
		{`{"operation_candidate":{"verb":"config.confirm","input":{"reason":"secret-synthetic-value"}}}`,
			`{"operation_candidate_kind":"config_file_deploy"}`},
	} {
		row := storedJarvisConsoleTurn{turn: JarvisConsoleTurn{
			Kind: "ops_run", Status: "completed", Result: json.RawMessage(tc.payload),
		}}
		if out := row.visible(jarvisConsoleAuthorization{}); string(out.Result) != tc.expected {
			t.Fatalf("unexpected transcript projection: %s", out.Result)
		}
	}
}
