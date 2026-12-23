// ============================================================
// release.go - 升级任务 CLI 命令
// ============================================================

package cmd

import (
	"bufio"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var (
	releaseName        string
	releaseFileType    string
	releaseStrategy    string
	releaseBatchSize   int
	releaseTargetType  string
	releaseTargetValue string
	releaseBatchNumber int
	releaseConfirm     string
	releasePushAll     bool
	releaseSkipCanary  bool

	// 安装型 release(如 Windows windows_app):静默安装参数 + 成功退出码
	releaseInstallArgs  string
	releaseSuccessCodes string

	// 装前官方卸载(E4b,复装→fresh):卸载命令 + 卸载完成判据注册表键 + 轮询上限
	releasePreUninstallCommand string
	releasePreUninstallWaitKey string
	releasePreUninstallTimeout int

	// HTTP 服务器地址
	apiServerURL string
)

// releaseCmd - 升级任务父命令
var releaseCmd = &cobra.Command{
	Use:   "release",
	Short: "升级任务管理",
	Long:  "查询升级任务、批次和设备，或暂停已运行任务。新建及前向发布请使用控制台复核。",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
}

func init() {
	// Only reads and stop-loss actions remain on the legacy CLI.
	releaseCmd.AddCommand(releaseListCmd)
	releaseCmd.AddCommand(releaseStatusCmd)

	releaseCmd.AddCommand(releasePauseCmd)

	releaseCmd.AddCommand(releaseDevicesCmd)
	releaseCmd.AddCommand(releaseBatchesCmd)
	rootCmd.AddCommand(releaseCmd)

	// release upload - 上传文件并创建任务
	releaseUploadCmd.Flags().StringVarP(&releaseName, "name", "", "", "任务名称")
	releaseUploadCmd.Flags().StringVarP(&releaseFileType, "type", "t", "apk", "文件类型 (apk/system/windows_app)")
	releaseUploadCmd.Flags().StringVarP(&releaseInstallArgs, "install-args", "", "", "静默安装参数(非空=设备下载后静默安装;如 Windows Inno: /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-)")
	releaseUploadCmd.Flags().StringVarP(&releaseSuccessCodes, "success-exit-codes", "", "", "安装成功退出码,逗号分隔(默认 0;Windows 需重启用 0,3010)")
	releaseUploadCmd.Flags().StringVarP(&releasePreUninstallCommand, "pre-uninstall-command", "", "", "装前官方卸载命令行(复装→fresh;如 \"C:\\App\\unins000.exe\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART)")
	releaseUploadCmd.Flags().StringVarP(&releasePreUninstallWaitKey, "pre-uninstall-wait-key", "", "", "卸载完成判据:该注册表键消失(Inno 卸载键全路径,如 HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{AppId}_is1)")
	releaseUploadCmd.Flags().IntVarP(&releasePreUninstallTimeout, "pre-uninstall-timeout", "", 0, "卸载注册表键消失轮询上限(秒);0=设备端缺省 60")
	releaseUploadCmd.Flags().StringVarP(&releaseStrategy, "strategy", "", "manual", "升级策略 (manual)")
	releaseUploadCmd.Flags().IntVarP(&releaseBatchSize, "batch-size", "", 100, "每批设备数量")
	releaseUploadCmd.Flags().StringVarP(&releaseTargetType, "target-type", "", "all", "目标类型 (all/region/ids/label/tags)")
	releaseUploadCmd.Flags().StringVarP(&releaseTargetValue, "target-value", "", "", "目标值 (区域名称、逗号分隔设备ID、key=value[,key=value...] 或 tags 逗号分隔)")
	releaseUploadCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release list - 列出任务
	releaseListCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release status - 查看任务详情
	releaseStatusCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release start - 启动任务
	releaseStartCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release pause - 暂停任务
	releasePauseCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release resume - 恢复任务
	releaseResumeCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release push - 推送批次
	releasePushCmd.Flags().IntVarP(&releaseBatchNumber, "batch", "b", 1, "批次号")
	releasePushCmd.Flags().StringVarP(&releaseConfirm, "confirm", "", "", "安装型 release 二次确认任务名(非交互)")
	releasePushCmd.Flags().BoolVarP(&releasePushAll, "all", "", false, "按序推送该任务所有批次")
	releasePushCmd.Flags().BoolVarP(&releaseSkipCanary, "skip-canary", "", false, "跳过安装型 release 灰度软校验")
	releasePushCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release devices - 查看批次设备
	releaseDevicesCmd.Flags().IntVarP(&releaseBatchNumber, "batch", "b", 1, "批次号")
	releaseDevicesCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")

	// release batches - 查看任务批次
	releaseBatchesCmd.Flags().StringVarP(&apiServerURL, "server", "", "http://localhost:8080", "API 服务器地址")
}

// ─── release upload ────────────────────────────────────────

var releaseUploadCmd = &cobra.Command{
	Use:   "upload <file-path>",
	Short: "上传文件并创建升级任务",
	Long: `上传文件并创建升级任务

示例：
  device-ctl release upload ./app-v2.1.5.apk --name "v2.1.5升级" --type apk --batch-size 300
  device-ctl release upload ./firmware.bin --name "固件升级" --type system --target-type region --target-value 华东`,
	Run: func(cmd *cobra.Command, args []string) {
		filePath := ""
		if len(args) > 0 {
			filePath = args[0]
		}
		if filePath == "" {
			fmt.Fprintf(os.Stderr, "错误: 必须指定文件路径\n用法: device-ctl release upload <file-path>\n")
			os.Exit(1)
		}
		Logger.Printf("[RELEASE-UPLOAD] ▶ 上传文件并创建任务 | path=%s", filePath)

		if releaseName == "" {
			releaseName = fmt.Sprintf("升级任务-%s", time.Now().Format("2006-01-02 15:04"))
		}

		// 打开文件
		file, err := os.Open(filePath)
		if err != nil {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 文件不存在: %s", filePath)
			fmt.Fprintf(os.Stderr, "错误: 文件不存在: %s\n", filePath)
			os.Exit(1)
		}
		defer file.Close()

		// 读取内容计算 SHA256
		content, err := io.ReadAll(file)
		if err != nil {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 读取文件失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 读取文件失败: %v\n", err)
			os.Exit(1)
		}

		sha256Hash := sha256.Sum256(content)
		sha256Hex := hex.EncodeToString(sha256Hash[:])

		md5Hash := md5.Sum(content)
		md5Hex := hex.EncodeToString(md5Hash[:])

		fmt.Printf("📦 文件: %s\n", filePath)
		fmt.Printf("   大小: %d bytes\n", len(content))
		fmt.Printf("   SHA256: %s\n", sha256Hex)
		fmt.Printf("   MD5: %s\n", md5Hex)
		fmt.Printf("   类型: %s\n", releaseFileType)

		// 上传文件
		fmt.Printf("\n🚀 正在上传文件到服务器...\n")
		uploadResult, err := uploadFile(apiServerURL+"/api/v1/files/upload", filePath, releaseFileType)
		if err != nil {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 上传失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 上传失败: %v\n", err)
			os.Exit(1)
		}

		fileID, ok := uploadResult["file_id"].(string)
		if !ok {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 上传响应缺少 file_id")
			fmt.Fprintf(os.Stderr, "错误: 上传响应缺少 file_id\n")
			os.Exit(1)
		}

		fmt.Printf("✅ 文件已上传: %s\n", fileID)

		// 创建升级任务
		fmt.Printf("\n🚀 正在创建升级任务...\n")

		createReq := map[string]interface{}{
			"name":                                 releaseName,
			"file_id":                              fileID,
			"file_type":                            releaseFileType,
			"strategy":                             releaseStrategy,
			"batch_size":                           releaseBatchSize,
			"batch_interval_minutes":               0,
			"install_args":                         releaseInstallArgs,
			"install_success_codes":                releaseSuccessCodes,
			"pre_uninstall_command":                releasePreUninstallCommand,
			"pre_uninstall_wait_registry_key_gone": releasePreUninstallWaitKey,
			"pre_uninstall_timeout_seconds":        releasePreUninstallTimeout,
			"target": map[string]string{
				"type":  releaseTargetType,
				"value": releaseTargetValue,
			},
		}

		createBody, err := json.Marshal(createReq)
		if err != nil {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 序列化请求失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 序列化请求失败: %v\n", err)
			os.Exit(1)
		}

		createResp, err := httpPost(apiServerURL+"/api/v1/releases", createBody)
		if err != nil {
			Logger.Printf("[RELEASE-UPLOAD] ✗ 创建任务失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 创建任务失败: %v\n", err)
			os.Exit(1)
		}

		taskID, _ := createResp["task_id"].(string)
		totalDevices, _ := createResp["total_devices"].(float64)
		totalBatches, _ := createResp["total_batches"].(float64)

		Logger.Printf("[RELEASE-UPLOAD] ✓ 任务已创建: task_id=%s", taskID)
		fmt.Printf("\n✅ 升级任务已创建！\n\n")
		fmt.Printf("   任务 ID: %s\n", taskID)
		fmt.Printf("   任务名称: %s\n", releaseName)
		fmt.Printf("   设备数量: %.0f\n", totalDevices)
		fmt.Printf("   批次数量: %.0f\n", totalBatches)
		fmt.Printf("   状态: draft\n\n")
		fmt.Printf("📋 下一步操作：\n")
		fmt.Printf("   启动任务: device-ctl release start %s\n", taskID)
		fmt.Printf("   查看状态: device-ctl release status %s\n", taskID)
	},
}

// ─── release list ──────────────────────────────────────────

var releaseListCmd = &cobra.Command{
	Use:   "list",
	Short: "列出所有升级任务",
	Run: func(cmd *cobra.Command, args []string) {
		Logger.Printf("[RELEASE-LIST] ▶ 列出升级任务")

		resp, err := httpGet(apiServerURL + "/api/v1/releases")
		if err != nil {
			Logger.Printf("[RELEASE-LIST] ✗ 查询失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询失败: %v\n", err)
			os.Exit(1)
		}

		tasks, _ := resp["tasks"].([]interface{})

		if len(tasks) == 0 {
			fmt.Println("暂无升级任务")
			return
		}

		fmt.Printf("%-38s %-20s %-8s %-8s/%-8s %s\n",
			"任务ID", "名称", "状态", "成功", "失败", "进度")
		fmt.Println(strings.Repeat("-", 100))

		for _, t := range tasks {
			task := t.(map[string]interface{})
			taskID := task["task_id"].(string)
			name := task["name"].(string)
			status := task["status"].(string)
			succeeded := int(task["succeeded_devices"].(float64))
			failed := int(task["failed_devices"].(float64))
			progress := task["progress"].(string)

			if len(name) > 18 {
				name = name[:15] + "..."
			}
			fmt.Printf("%-38s %-20s %-8s %-8d %-8d %s\n",
				taskID, name, status, succeeded, failed, progress)
		}
	},
}

// ─── release status ────────────────────────────────────────

var releaseStatusCmd = &cobra.Command{
	Use:   "status <task-id>",
	Short: "查看升级任务详情",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-STATUS] ▶ 查看任务状态: %s", taskID)

		resp, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID)
		if err != nil {
			Logger.Printf("[RELEASE-STATUS] ✗ 查询失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询失败: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("\n📋 升级任务详情\n")
		fmt.Printf("   任务 ID: %s\n", taskID)
		fmt.Printf("   名称: %s\n", resp["name"])
		fmt.Printf("   状态: %s\n", resp["status"])
		fmt.Printf("   文件类型: %s\n", resp["file_type"])
		fmt.Printf("   策略: %s\n", resp["strategy"])
		fmt.Printf("   批次大小: %.0f\n", resp["batch_size"].(float64))
		fmt.Printf("\n📊 进度\n")
		fmt.Printf("   总设备数: %.0f\n", resp["total_devices"].(float64))
		fmt.Printf("   待推送: %.0f\n", resp["pending_devices"].(float64))
		fmt.Printf("   下载中: %.0f\n", resp["downloading_devices"].(float64))
		fmt.Printf("   安装中: %.0f\n", resp["installing_devices"].(float64))
		fmt.Printf("   成功: %d\n", int(resp["succeeded_devices"].(float64)))
		fmt.Printf("   失败: %d\n", int(resp["failed_devices"].(float64)))
		fmt.Printf("   进度: %s\n", resp["progress"])
	},
}

// ─── release start ─────────────────────────────────────────

var releaseStartCmd = &cobra.Command{
	Use:   "start <task-id>",
	Short: "启动升级任务",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-START] ▶ 启动任务: %s", taskID)

		body, _ := json.Marshal(map[string]interface{}{})
		resp, err := httpPost(apiServerURL+"/api/v1/releases/"+taskID+"/start", body)
		if err != nil {
			Logger.Printf("[RELEASE-START] ✗ 启动失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 启动失败: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✅ 任务已启动: %s (status=%s)\n", taskID, resp["status"])
		fmt.Printf("   下一步: device-ctl release push %s --batch 1\n", taskID)
	},
}

// ─── release pause ─────────────────────────────────────────

var releasePauseCmd = &cobra.Command{
	Use:   "pause <task-id>",
	Short: "暂停升级任务",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-PAUSE] ▶ 暂停任务: %s", taskID)

		body, _ := json.Marshal(map[string]interface{}{})
		resp, err := httpPost(apiServerURL+"/api/v1/releases/"+taskID+"/pause", body)
		if err != nil {
			Logger.Printf("[RELEASE-PAUSE] ✗ 暂停失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 暂停失败: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✅ 任务已暂停: %s (status=%s)\n", taskID, resp["status"])
		fmt.Printf("   恢复: device-ctl release resume %s\n", taskID)
	},
}

// ─── release resume ────────────────────────────────────────

var releaseResumeCmd = &cobra.Command{
	Use:   "resume <task-id>",
	Short: "恢复升级任务",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-RESUME] ▶ 恢复任务: %s", taskID)

		body, _ := json.Marshal(map[string]interface{}{})
		resp, err := httpPost(apiServerURL+"/api/v1/releases/"+taskID+"/resume", body)
		if err != nil {
			Logger.Printf("[RELEASE-RESUME] ✗ 恢复失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 恢复失败: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✅ 任务已恢复: %s (status=%s)\n", taskID, resp["status"])
	},
}

// ─── release push ──────────────────────────────────────────

var releasePushCmd = &cobra.Command{
	Use:   "push <task-id>",
	Short: "向批次推送下载命令",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-PUSH] ▶ 推送批次: task=%s batch=%d", taskID, releaseBatchNumber)

		detail, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID)
		if err != nil {
			Logger.Printf("[RELEASE-PUSH] ✗ 查询任务失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询任务失败: %v\n", err)
			os.Exit(1)
		}

		// 先获取批次ID
		batchesResp, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID + "/batches")
		if err != nil {
			Logger.Printf("[RELEASE-PUSH] ✗ 查询批次失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询批次失败: %v\n", err)
			os.Exit(1)
		}

		batches, _ := batchesResp["batches"].([]interface{})
		if len(batches) == 0 {
			fmt.Fprintf(os.Stderr, "错误: 任务没有可推送批次\n")
			os.Exit(1)
		}

		targetIndexes := []int{releaseBatchNumber - 1}
		if releasePushAll {
			targetIndexes = make([]int, 0, len(batches))
			for i := range batches {
				targetIndexes = append(targetIndexes, i)
			}
		} else if releaseBatchNumber < 1 || releaseBatchNumber > len(batches) {
			fmt.Fprintf(os.Stderr, "错误: 批次号无效 (1-%d)\n", len(batches))
			os.Exit(1)
		}

		installArgs := releaseString(detail, "install_args")
		taskName := releaseString(detail, "name")
		confirmName := ""
		if strings.TrimSpace(installArgs) != "" {
			printInstallPushWarning(taskName, installArgs, batches, targetIndexes)
			confirmName = strings.TrimSpace(releaseConfirm)
			if confirmName == "" {
				fmt.Print("输入任务名以确认 > ")
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				confirmName = strings.TrimSpace(line)
			}
			if confirmName != taskName {
				fmt.Fprintf(os.Stderr, "错误: 确认任务名不匹配,已取消推送\n")
				os.Exit(1)
			}
		}

		for _, idx := range targetIndexes {
			batch := batches[idx].(map[string]interface{})
			batchID := batch["batch_id"].(string)
			batchNumber := releaseInt(batch, "batch_number")

			bodyMap := map[string]interface{}{}
			if strings.TrimSpace(installArgs) != "" {
				bodyMap["confirm_task_name"] = confirmName
				bodyMap["skip_canary"] = releaseSkipCanary
			}
			body, _ := json.Marshal(bodyMap)
			resp, err := httpPost(apiServerURL+"/api/v1/releases/"+taskID+"/batches/"+batchID+"/push", body)
			if err != nil {
				Logger.Printf("[RELEASE-PUSH] ✗ 推送失败: %v", err)
				fmt.Fprintf(os.Stderr, "错误: 推送失败: %v\n", err)
				os.Exit(1)
			}

			successCount, _ := resp["success_count"].(float64)
			failCount, _ := resp["fail_count"].(float64)

			fmt.Printf("✅ 批次推送完成\n")
			fmt.Printf("   批次号: %d\n", batchNumber)
			fmt.Printf("   成功推送: %.0f\n", successCount)
			fmt.Printf("   推送失败: %.0f (设备不在线)\n", failCount)
		}
	},
}

func releaseString(m map[string]interface{}, key string) string {
	v, _ := m[key].(string)
	return v
}

func releaseInt(m map[string]interface{}, key string) int {
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return 0
	}
}

func printInstallPushWarning(taskName, installArgs string, batches []interface{}, targetIndexes []int) {
	totalDevices := 0
	var batchNumbers []string
	for _, idx := range targetIndexes {
		if idx < 0 || idx >= len(batches) {
			continue
		}
		batch, _ := batches[idx].(map[string]interface{})
		totalDevices += releaseInt(batch, "total_devices")
		batchNumbers = append(batchNumbers, fmt.Sprintf("%d", releaseInt(batch, "batch_number")))
	}
	fmt.Printf("\n⚠️  安装型 release 推送确认\n")
	fmt.Printf("   任务名称: %s\n", taskName)
	fmt.Printf("   目标批次: %s\n", strings.Join(batchNumbers, ","))
	fmt.Printf("   目标设备数: %d\n", totalDevices)
	fmt.Printf("   静默安装参数: %s\n", installArgs)
	fmt.Printf("   风险提示: 安装不可逆(当前无卸载命令)\n\n")
}

// ─── release devices ──────────────────────────────────────

var releaseDevicesCmd = &cobra.Command{
	Use:   "devices <task-id>",
	Short: "查看批次内设备状态",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-DEVICES] ▶ 查看批次设备: task=%s batch=%d", taskID, releaseBatchNumber)

		// 先获取批次ID
		batchesResp, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID + "/batches")
		if err != nil {
			Logger.Printf("[RELEASE-DEVICES] ✗ 查询批次失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询批次失败: %v\n", err)
			os.Exit(1)
		}

		batches, _ := batchesResp["batches"].([]interface{})
		if releaseBatchNumber < 1 || releaseBatchNumber > len(batches) {
			fmt.Fprintf(os.Stderr, "错误: 批次号无效 (1-%d)\n", len(batches))
			os.Exit(1)
		}

		batch := batches[releaseBatchNumber-1].(map[string]interface{})
		batchID := batch["batch_id"].(string)

		// 获取设备列表
		devicesResp, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID + "/batches/" + batchID + "/devices")
		if err != nil {
			Logger.Printf("[RELEASE-DEVICES] ✗ 查询设备失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询设备失败: %v\n", err)
			os.Exit(1)
		}

		devices, _ := devicesResp["devices"].([]interface{})
		total, _ := devicesResp["total"].(float64)

		fmt.Printf("批次 %d - 设备列表 (共 %.0f 台)\n\n", releaseBatchNumber, total)
		fmt.Printf("%-12s %-12s %-15s %s\n", "设备ID", "状态", "下载进度", "最后更新")
		fmt.Println(strings.Repeat("-", 70))

		for _, d := range devices {
			dev := d.(map[string]interface{})
			deviceID := dev["device_id"].(string)
			status := dev["status"].(string)
			downloadedBytes := int64(dev["downloaded_bytes"].(float64))
			var progress string
			if status == "installed" || status == "downloaded" {
				progress = "100%"
			} else if downloadedBytes > 0 {
				progress = fmt.Sprintf("%d bytes", downloadedBytes)
			} else {
				progress = "-"
			}
			fmt.Printf("%-12s %-12s %-15s\n", deviceID, status, progress)
		}
	},
}

// ─── release batches ───────────────────────────────────────

var releaseBatchesCmd = &cobra.Command{
	Use:   "batches <task-id>",
	Short: "查看任务的所有批次",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		taskID := args[0]
		Logger.Printf("[RELEASE-BATCHES] ▶ 查看批次: task=%s", taskID)

		batchesResp, err := httpGet(apiServerURL + "/api/v1/releases/" + taskID + "/batches")
		if err != nil {
			Logger.Printf("[RELEASE-BATCHES] ✗ 查询批次失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 查询批次失败: %v\n", err)
			os.Exit(1)
		}

		batches, _ := batchesResp["batches"].([]interface{})

		fmt.Printf("任务 %s - 批次列表\n\n", taskID)
		fmt.Printf("%-6s %-10s %-8s %-8s %-8s %s\n", "批次", "状态", "成功", "失败", "总数", "进度")
		fmt.Println(strings.Repeat("-", 60))

		for _, b := range batches {
			batch := b.(map[string]interface{})
			batchNumber := int(batch["batch_number"].(float64))
			status := batch["status"].(string)
			succeeded := int(batch["succeeded_devices"].(float64))
			failed := int(batch["failed_devices"].(float64))
			total := int(batch["total_devices"].(float64))
			progress := batch["progress"].(string)
			fmt.Printf("%-6d %-10s %-8d %-8d %-8d %s\n",
				batchNumber, status, succeeded, failed, total, progress)
		}
	},
}

// ─── HTTP 辅助函数 ─────────────────────────────────────────

func httpGet(url string) (map[string]interface{}, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		errMsg, _ := result["message"].(string)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errMsg)
	}

	return result, nil
}

func httpPost(url string, body []byte) (map[string]interface{}, error) {
	resp, err := http.Post(url, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		errMsg, _ := result["message"].(string)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errMsg)
	}

	return result, nil
}

func uploadFile(url, filePath, fileType string) (map[string]interface{}, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// 使用 multipart form 上传
	pipeReader, pipeWriter := io.Pipe()
	writer := bufio.NewWriter(pipeWriter)

	go func() {
		defer pipeWriter.Close()
		writer.WriteString("--boundary\r\n")
		writer.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n", filePath))
		writer.WriteString("Content-Type: application/octet-stream\r\n\r\n")
		io.Copy(writer, file)
		writer.WriteString("\r\n--boundary\r\n")
		writer.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=\"file_type\"\r\n\r\n%s\r\n--boundary--\r\n", fileType))
		writer.Flush()
	}()

	req, err := http.NewRequest("POST", url, pipeReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		errMsg, _ := result["message"].(string)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errMsg)
	}

	return result, nil
}
