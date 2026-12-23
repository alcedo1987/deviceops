package cmd

import (
	"fmt"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var rebootForce bool

var rebootCmd = &cobra.Command{
	Use:     "reboot <device-id>",
	Short:   "经本地维护身份安排重启设备",
	Args:    cobra.ExactArgs(1),
	PreRunE: checkCommandMaintenanceLogin,
	RunE: func(cmd *cobra.Command, args []string) error {
		dev, err := Store.GetDevice(args[0])
		if err != nil {
			return err
		}
		if dev.Status == device.StatusOffline {
			return fmt.Errorf("设备 %s 不在线", dev.ID)
		}
		if !rebootForce {
			fmt.Fprintf(cmd.OutOrStdout(), "确定要重启设备 %s (%s) 吗？[y/N]: ", dev.Name, dev.ID)
			var answer string
			fmt.Fscanln(cmd.InOrStdin(), &answer)
			if answer != "y" && answer != "Y" {
				fmt.Fprintln(cmd.OutOrStdout(), "已取消")
				return nil
			}
		}
		cid := uuid.NewString()
		if err := createOrdinaryCommand(cmd.Context(), device.Command{
			ID: "CMD-" + cid, CommandID: cid, DeviceID: dev.ID, CommandType: device.CommandTypeReboot,
			PayloadJSON: fmt.Sprintf(`{"force":%v}`, rebootForce), Status: device.CommandStatusPending,
			TimeoutSeconds: 60,
		}); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "设备 %s 重启指令已入队，指令 ID %s\n", dev.ID, cid)
		return nil
	},
}

func init() {
	rebootCmd.Flags().BoolVarP(&rebootForce, "force", "f", false, "强制重启，跳过确认")
	rootCmd.AddCommand(rebootCmd)
}
