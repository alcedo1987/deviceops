package cmd

import "github.com/spf13/cobra"

func newReportCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report",
		Short: "查看报表与 KPI",
	}
	cmd.AddCommand(newP2PReportCommand("p2p"))
	return cmd
}

func init() {
	rootCmd.AddCommand(newReportCommand())
}
