// ============================================================
// upgrade_app.go - 升级 APK 应用命令（单设备）
// ============================================================
// 实现 "device-ctl upgrade_app <device-id>" 子命令
// 远程升级指定设备的 APK 应用（通过 gRPC CommandStream 发送 upgrade_app 指令）
//
// 真执行流程：
//   1. 校验设备存在且在线
//   2. 校验 APK 文件存在且 MD5 匹配
//   3. 创建指令，写入 commands 表（status=pending）
//   4. 通过 ConnectionManager.Send() 推送到 device-agent
//   5. device-agent 收到后下载 APK 并安装
//   6. 执行完后 device-agent 调用 ReportCommandResult 回报结果
// ============================================================

package cmd

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var (
	upgradeAppApkPath   string // --apk：APK 文件路径
	upgradeAppMD5       string // --md5：APK MD5 校验值（可选，不传则自动计算）
	upgradeAppServerURL string // --server-url：backend HTTP URL
	upgradeAppFileType  string // --file-type：上传文件类型
)

var upgradeAppCmd = &cobra.Command{
	Use:   "upgrade_app <device-id>",
	Short: "升级设备 APK 应用",
	Long: `远程升级指定设备的 APK 应用（通过 gRPC CommandStream 发送 upgrade_app 指令）

必需参数：
  device-id  目标设备 ID
  --apk      APK 文件路径（必填）
  --md5      APK MD5 校验值（可选，不填则自动计算）
  --server-url backend HTTP URL（默认 http://localhost:8080）
  --file-type 文件类型（默认 apk，当前 backend 支持 apk/system）

使用示例：
  device-ctl upgrade_app ANDROID-001 --apk ./app.apk
  device-ctl upgrade_app ANDROID-001 --apk ./app.apk --md5 abc123def456`,
	Args:    cobra.ExactArgs(1),
	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		deviceID := args[0]
		Logger.Printf("[UPGRADE-APP] ▶ 升级 APK | id=%s apk=%s md5=%s", deviceID, upgradeAppApkPath, upgradeAppMD5)

		// ============================================================
		// 第 1 步：检查设备是否存在
		// ============================================================
		dev, err := Store.GetDevice(deviceID)
		if err != nil {
			Logger.Printf("[UPGRADE-APP] ✗ 设备不存在: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		// ============================================================
		// 第 2 步：检查设备是否在线
		// ============================================================
		if dev.Status == device.StatusOffline {
			Logger.Printf("[UPGRADE-APP] ✗ 设备不在线: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: 设备 %s 不在线，无法发送升级指令\n", deviceID)
			os.Exit(1)
		}

		// ============================================================
		// 第 3 步：检查 APK 文件
		// ============================================================
		if upgradeAppApkPath == "" {
			fmt.Fprintf(os.Stderr, "错误: 必须指定 --apk 参数（APK 文件路径）\n")
			os.Exit(1)
		}

		apkFile, err := os.Open(upgradeAppApkPath)
		if err != nil {
			Logger.Printf("[UPGRADE-APP] ✗ APK 文件不存在: %s", upgradeAppApkPath)
			fmt.Fprintf(os.Stderr, "错误: APK 文件不存在: %s\n", upgradeAppApkPath)
			os.Exit(1)
		}
		apkFile.Close()

		// ============================================================
		// 第 4 步：计算或校验 MD5
		// ============================================================
		var md5Value string
		if upgradeAppMD5 != "" {
			md5Value = upgradeAppMD5
		} else {
			// 未指定 MD5，自动计算
			md5Value, err = calcMD5(upgradeAppApkPath)
			if err != nil {
				Logger.Printf("[UPGRADE-APP] ✗ 计算 MD5 失败: %v", err)
				fmt.Fprintf(os.Stderr, "错误: 计算 MD5 失败: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("📋 APK MD5（自动计算）: %s\n", md5Value)
		}

		// ============================================================
		// 第 5 步：确认提示
		// ============================================================
		fmt.Printf("📦 准备升级设备 %s (%s) 的 APK:\n", dev.Name, deviceID)
		fmt.Printf("   APK 路径: %s\n", upgradeAppApkPath)
		fmt.Printf("   MD5:      %s\n\n", md5Value)
		fmt.Print("⚠️  升级过程中设备会暂时不可用，确定继续？[y/N]: ")

		var answer string
		fmt.Scanln(&answer)
		if answer != "y" && answer != "Y" {
			fmt.Println("已取消")
			return
		}

		// ============================================================
		// 第 6 步：上传 APK，拿到 backend 可下载 HTTP URL
		// ============================================================
		Logger.Printf("[UPGRADE-APP] → 上传 APK 到 %s", upgradeAppServerURL)
		httpURL, err := uploadFileHTTPURL(upgradeAppServerURL, upgradeAppApkPath, upgradeAppFileType)
		if err != nil {
			Logger.Printf("[UPGRADE-APP] ✗ 上传失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 上传 APK 失败: %v\n", err)
			os.Exit(1)
		}
		Logger.Printf("[UPGRADE-APP] ✓ APK 已上传: url=%s", httpURL)

		// ============================================================
		// 第 7 步：创建并发送 upgrade_app 指令
		// ============================================================
		cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
		payload := fmt.Sprintf(`{"apk_path":%q,"md5":%q}`, httpURL, md5Value)

		upCmd := device.Command{
			ID:             cmdID,
			CommandID:      uuid.New().String(),
			DeviceID:       deviceID,
			CommandType:    device.CommandTypeUpgradeApp,
			PayloadJSON:    payload,
			Status:         device.CommandStatusPending,
			TimeoutSeconds: 120,
			IssuedAt:       time.Now().UnixMilli(),
			CreatedBy:      "cli-upgrade-app",
		}

		if err := createOrdinaryCommand(cmd.Context(), upCmd); err != nil {
			Logger.Printf("[UPGRADE-APP] ✗ 创建指令失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 创建指令失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("设备 %s 指令已入队，指令 ID %s\n", deviceID, upCmd.CommandID)
	},
}

func init() {
	upgradeAppCmd.Flags().StringVarP(&upgradeAppApkPath, "apk", "", "", "APK 文件路径")
	upgradeAppCmd.Flags().StringVarP(&upgradeAppMD5, "md5", "", "", "APK MD5 校验值（不填则自动计算）")
	upgradeAppCmd.Flags().StringVar(&upgradeAppServerURL, "server-url", "http://localhost:8080", "backend HTTP URL")
	upgradeAppCmd.Flags().StringVar(&upgradeAppFileType, "file-type", "apk", "文件类型，当前 backend 支持 apk/system；其他值如 archive/image/video/config 等待 backend 扩展")

}

// calcMD5：计算文件的 MD5 校验值
func calcMD5(filepath string) (string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := md5.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

func uploadFileHTTPURL(serverURL, apkPath, fileType string) (httpURL string, err error) {
	file, err := os.Open(apkPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	filePart, err := writer.CreateFormFile("file", filepath.Base(apkPath))
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(filePart, file); err != nil {
		return "", err
	}
	if err := writer.WriteField("file_type", fileType); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}

	uploadURL := strings.TrimRight(serverURL, "/") + "/api/v1/files/upload"
	req, err := http.NewRequest(http.MethodPost, uploadURL, &body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("X-Upload-By", "cli-upgrade-app")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upload network error: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated {
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(string(respBody), "INVALID_FILE_TYPE") {
			return "", fmt.Errorf("backend 不支持 file_type=%s, 当前支持 apk/system", fileType)
		}
		return "", fmt.Errorf("upload failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var payload struct {
		HTTPURL string `json:"http_url"`
	}
	if err := json.Unmarshal(respBody, &payload); err != nil {
		return "", fmt.Errorf("upload response parse error: %w", err)
	}
	if payload.HTTPURL == "" {
		return "", fmt.Errorf("upload response parse error: missing http_url")
	}

	return payload.HTTPURL, nil
}
