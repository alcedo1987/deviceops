package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTerminalPolicyPathValidation(t *testing.T) {
	cases := []struct {
		platform, input, want, comparable string
	}{
		{"linux", "/var/local/Acme/logs", "/var/local/Acme/logs", "/var/local/Acme/logs"},
		{"linux", "/var/lib/dpkg-extra", "/var/lib/dpkg-extra", "/var/lib/dpkg-extra"},
		{"android", "/data/user/0/com.fixture/files", "/data/user/0/com.fixture/files", "/data/user/0/com.fixture/files"},
		{"macos", "/Users/操作员/Business", "/Users/操作员/Business", "/Users/操作员/Business"},
		{"windows", `d:/Business/Desk App/logs`, `D:\Business\Desk App\logs`, `d:\business\desk app\logs`},
	}
	for _, c := range cases {
		path, cmp, err := policyPath(c.input, c.platform, true)
		if err != nil || path != c.want || cmp != c.comparable {
			t.Errorf("policy path %q = %q %q %v", c.input, path, cmp, err)
		}
	}
	invalid := map[string][]string{
		"linux": {"", "/", "/var", "/proc/42", "/etc/init.d/fixture", "/var/lib/dpkg/fixture", "/work/.ssh", "/work/PASSWD",
			"/work/../fixture", "/work/./fixture", "/work//fixture", "/work/fixture/", "/work/~fixture", "/work/\x01fixture",
			" /work/fixture", "/work /fixture", `/work\fixture`, "work/fixture"},
		"android": {"/data", "/data/system/fixture"},
		"macos":   {"/Library/Keychains/fixture"},
		"windows": {`C:\`, `C:workspace`, `\\host\share\logs`, `\\?\C:\business\logs`, `C:\Windows\Business`,
			`C:\ProgramData`, `C:\business\logs:stream`, `C:\business\DOSNAM~1`, `C:\business\COM¹.log`,
			`C:\business\CON .txt`, `C:\business\LPT0`, `C:\business\aux.txt`, `C:\business\logs.\nested`},
	}
	for platform, inputs := range invalid {
		for _, path := range inputs {
			if _, _, err := policyPath(path, platform, true); !errors.Is(err, ErrInvalidTerminalPolicy) {
				t.Errorf("accepted policy path %q on %s", path, platform)
			}
		}
	}
}

func TestTerminalPolicyInputValidation(t *testing.T) {
	nodeJSON, _ := json.Marshal(OrganizationNodeID("fixture", nil))
	t.Run("pull-extents-and-explicit-all", func(t *testing.T) {
		input := &PullPolicyInput{Name: " rule ", Platform: "LINUX", OrgNodeID: json.RawMessage("null"),
			Path: "/opt/fixture/logs", Extensions: []string{"*.TXT", "*.log", "*.log"}, MaxMB: 100, Enabled: true}
		item, err := validateTerminalPolicyItem(TerminalPolicyPull, input, "")
		if err != nil {
			t.Fatal(err)
		}
		p := item.(*TerminalFilePullPolicy)
		if p.OrgNodeID != nil || p.RetentionHours != 24 || p.Name != "rule" || strings.Join(p.Extensions, ",") != "*.log,*.txt" {
			t.Fatalf("unexpected policy %#v", p)
		}
		input.OrgNodeID = nil
		if _, err := validateTerminalPolicyItem(TerminalPolicyPull, input, ""); !errors.Is(err, ErrInvalidTerminalPolicy) {
			t.Fatal("implicit all org was accepted")
		}
		input.OrgNodeID = nodeJSON
		input.MaxMB = 101
		if _, err := validateTerminalPolicyItem(TerminalPolicyPull, input, ""); !errors.Is(err, ErrInvalidTerminalPolicy) {
			t.Fatal("over-limit max_mb accepted")
		}
		input.MaxMB = 1
		tooLong := 169
		input.RetentionHours = &tooLong
		if _, err := validateTerminalPolicyItem(TerminalPolicyPull, input, ""); !errors.Is(err, ErrInvalidTerminalPolicy) {
			t.Fatal("over-limit retention accepted")
		}
	})
	t.Run("app-services-and-relative-extensions", func(t *testing.T) {
		in := &AppConfigProfileInput{Name: "app", Platform: "windows", OrgNodeID: nodeJSON, Root: `c:/Business/Fixture`,
			Paths: []string{"state/test.yaml"}, Services: []string{"Fixture.Worker", "进程服务"}}
		if _, err := validateTerminalPolicyItem(TerminalPolicyApps, in, ""); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"LSASS.EXE", "sshd@fixture.service", "Device_Agent.exe", "device agent", "foo;bar", "foo /bar", "foo --flag", "foo*"} {
			in.Services = []string{bad}
			if _, err := validateTerminalPolicyItem(TerminalPolicyApps, in, ""); !errors.Is(err, ErrInvalidTerminalPolicy) {
				t.Errorf("accepted service %q", bad)
			}
		}
		in.Services = nil
		for _, bad := range []string{"../../escape.json", "C:/escape.conf", "config.txt", "config//app.ini", "config/credentials/app.ini"} {
			in.Paths = []string{bad}
			if _, err := validateTerminalPolicyItem(TerminalPolicyApps, in, ""); !errors.Is(err, ErrInvalidTerminalPolicy) {
				t.Errorf("accepted relative path %q", bad)
			}
		}
	})
	t.Run("reason-unicode", func(t *testing.T) {
		text := strings.Repeat("修", 280)
		if got, err := ValidateTerminalPolicyReason(" " + text + " "); err != nil || got != text {
			t.Fatalf("valid reason rejected %v", err)
		}
		for _, reason := range []string{"  ", "a\nb", "a\u202eb", text + "订"} {
			if _, err := ValidateTerminalPolicyReason(reason); !errors.Is(err, ErrTerminalPolicyReasonRequired) {
				t.Errorf("invalid reason %q accepted", reason)
			}
		}
	})
}

func TestTerminalPolicyParameterValidation(t *testing.T) {
	for _, key := range []string{"__proto__", "prototype", "constructor", "Uppercase", "a", "x-y"} {
		if ValidTerminalParameterKey(key) {
			t.Errorf("invalid dictionary key %q", key)
		}
	}
	number := func(v float64) *float64 { return &v }
	cases := []struct {
		d    TerminalParameterDefinition
		good string
		bad  []string
	}{
		{TerminalParameterDefinition{ControlType: "number", MinValue: number(0), MaxValue: number(20)}, "1e1", []string{`"10"`, "21", "-1", "1e5000", "null", "true"}},
		{TerminalParameterDefinition{ControlType: "boolean"}, "true", []string{`"true"`, "1", "null"}},
		{TerminalParameterDefinition{ControlType: "select", Options: []string{"one", "two"}}, `"one"`, []string{`"ONE"`, "1", "null"}},
		{TerminalParameterDefinition{ControlType: "time"}, `"06:08"`, []string{`"6:08"`, `"24:00"`, `"10:60"`, "10"}},
		{TerminalParameterDefinition{ControlType: "text"}, `"正常"`, []string{`"bad\u0000"`, "true", "[]", "null"}},
	}
	for _, c := range cases {
		if _, err := normalizedParameterValue(&c.d, json.RawMessage(c.good)); err != nil {
			t.Errorf("reject %s %s: %v", c.d.ControlType, c.good, err)
		}
		for _, bad := range c.bad {
			if _, err := normalizedParameterValue(&c.d, json.RawMessage(bad)); !errors.Is(err, ErrInvalidTerminalPolicy) {
				t.Errorf("accepted %s %s", c.d.ControlType, bad)
			}
		}
	}
	if _, ok := terminalVersion("1.100000.3"); ok {
		t.Fatal("oversize version segment accepted")
	}
}
