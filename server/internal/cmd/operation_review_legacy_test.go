package cmd

import "testing"

func TestOperationReviewLegacyCLIDisabled(t *testing.T) {
	for _, args := range [][]string{
		{"release", "upload"}, {"release", "start"}, {"release", "resume"}, {"release", "push"},
		{"upgrade_app"}, {"batch", "upgrade_app"},
	} {
		command, remaining, err := rootCmd.Find(args)
		if err == nil && len(remaining) == 0 && command != nil && command.Name() == args[len(args)-1] {
			t.Errorf("legacy forward command is still reachable: %v", args)
		}
	}
	for _, args := range [][]string{{"release", "list"}, {"release", "status"}, {"release", "pause"}, {"release", "devices"}, {"release", "batches"}, {"reboot"}, {"batch", "reboot"}} {
		command, remaining, err := rootCmd.Find(args)
		if err != nil || len(remaining) != 0 || command == nil || command.Name() != args[len(args)-1] {
			t.Fatalf("preserved CLI %v missing: %v", args, err)
		}
		if args[len(args)-1] == "reboot" && command.PreRunE == nil {
			t.Fatalf("maintenance guard missing on %v", args)
		}
	}
}
