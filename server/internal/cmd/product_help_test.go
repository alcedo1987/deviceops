package cmd

import (
	"strings"
	"testing"
)

func TestProductHelp(t *testing.T) {
	for _, description := range []string{rootCmd.Short, rootCmd.Long} {
		if !strings.Contains(description, "alcedo DeviceOps") || !strings.Contains(description, "智能终端运维与设备管理平台") {
			t.Fatalf("missing platform description: %s", description)
		}
	}
	for _, description := range []string{rootCmd.Long, listCmd.Long} {
		if strings.Contains(description, "购药机") || strings.Contains(description, "售药机") {
			t.Fatalf("industry-specific default: %s", description)
		}
	}
}
