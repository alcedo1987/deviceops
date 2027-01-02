# alcedo DeviceOps

**English** · [简体中文](README.zh-CN.md)

**v0.1.0 Developer Preview** · Full · Endpoint management and operations

Manage Windows, Linux, macOS, and Android devices from a single console. Inspect device health and configuration, schedule rollouts for selected devices, track progress, and review audit logs. Agents report status and run tasks on each device. For every request, the server validates the session and checks the user's role and access to the devices in scope.

Get the source from [alcedo1987/deviceops](https://github.com/alcedo1987/deviceops). The Go server image (`ghcr.io/alcedo1987/deviceops`) supports Linux amd64 and arm64 and ships without the C++ agent or `libtorrent`.

Download prebuilt components from [GitHub Releases](https://github.com/alcedo1987/deviceops/releases). The preview includes a Guacamole remote desktop extension JAR, two Ubuntu 24.04 `.deb` packages with `libtorrent` P2P support, a Windows x64 P2P `.zip` kit, and a signed dual-ABI Android P2P APK with a separate archive of third-party licenses. For macOS, build `Device Agent.app` from source. A prebuilt installer is planned for a future release.

[Demo Video](#80-second-launch-demo) · [Live Demo](#live-demo) · [Quick Start](#15-minute-quick-start) · [Prebuilt Artifacts](#prebuilt-release-artifacts) · [Platform Support Matrix](#platform-support-matrix) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## 80-Second Launch Demo

https://github.com/user-attachments/assets/1c847ba8-6c9b-466e-b9c1-87fd9f228005

This 80-second recording shows the preview running in isolated containers, a Windows 11 VM, and an Android 34 debug AVD. Production field acceptance testing is outside the scope of this demo.

[Bilibili mirror](https://www.bilibili.com/video/BV1TumTzTEDv/) · Original 1080p60 video for mainland China viewers

![Operations dashboard showing device health, pending tasks, and alerts for 39 demo devices](docs/assets/overview.png)

<details>
<summary>View the device list and device details</summary>

These screenshots show a local preview. All device names, IDs, statuses, and alerts are sample data.

![Device list with filters for name, platform, and status](docs/assets/devices.png)

![Device details showing runtime status, data collection, and rollout controls for one sample device](docs/assets/device-detail.png)

</details>

[Features](docs/features.md) · [Architecture](docs/architecture.md) · [Development Guide](docs/development.md) · [Deployment and Upgrades](docs/deployment.md) · [Building Extensions](docs/extensions.md)

*The guides in `docs/`, the changelog, the contribution guidelines, and the security policy are currently in Chinese.*

## Live Demo

Try the public console without running a local instance. The demo runs `ghcr.io/alcedo1987/deviceops:v0.1.0-preview`.

| Read-only access | Details |
|---|---|
| Sign in | https://deviceops.alcedo1987.com/login |
| Username | `demo` |
| Password | `DeviceOps@Demo2027` |

Explore **39 simulated pharmacy devices** across Windows, Linux, macOS, and Android. No physical devices are connected. Browse the dashboard, device list and details, alert logs, software rollouts, and governance views. **Jarvis Buddy** in the lower-right corner answers quick queries using local rules.

The demo account is **strictly read-only**. You can't change passwords, manage sessions, dispatch tasks, control remote desktops, configure AI models, or send messages in multi-turn LLM chats.

For full administrative access, follow the [15-Minute Quick Start](#15-minute-quick-start) to run your own instance. You can then connect real devices or configure your own model provider, including DeepSeek, OpenAI, or a local Ollama instance.

This lightweight trial has no SLA or data retention guarantee. **Do not enter sensitive information anywhere in the demo.**

## 15-Minute Quick Start

Run these commands from the repository root at a revision that matches the image. You'll need Docker with Linux container support and a recent Compose plugin. Check that `docker compose up --help` lists both `--wait` and `--wait-timeout`. You can start without installing Go, Node.js, or PostgreSQL on the host, connecting devices, or providing an AI API key.

By default, Compose pulls `ghcr.io/alcedo1987/deviceops:main` from GHCR (Linux amd64 / arm64) and the official `postgres:18.3` image. For an offline setup or an isolated build from source, expand **Build from Source / Offline Startup** below.

```sh
docker compose pull
docker compose up -d --wait --wait-timeout 900
docker compose ps -a
docker compose exec -T db cat /bootstrap/admin-password
```

1. Check that `db` and `app` are `healthy` and that `stage` and `init` show `Exited (0)`. The last command prints the initial password only in your local terminal. Keep it private and out of logs.
2. Open the [local console](http://127.0.0.1:18080/login) and sign in as `admin` with that password. Change it after signing in. The initial password file keeps its original value.
3. Open **Device Management** or go straight to the [device list](http://127.0.0.1:18080/dashboard/devices) after signing in. A fresh database contains 39 sample pharmacy devices. Select one to inspect its details. These records let you explore the interface without any connected devices.
4. In the sidebar, open **Jarvis Operations → Agent Console**, or open Jarvis Buddy on any page. Choose a sample question to query the 39 devices using the built-in rules. To use a remote or local model, go to **Jarvis Operations → AI Model Configuration**, select a provider preset, paste your API key, click **Test Connection**, and save. Changes take effect immediately, **without restarting the containers**.

With networking disabled, `stage` copies `device-ctl` from the image to a dedicated volume. The `init` service runs it inside the PostgreSQL image to apply migrations, run validation checks, and load sample data. The `app` service runs as a non-root user with a dedicated database role. It doesn't mount the admin password volume.

The startup target is 15 minutes. Download time on the first run depends on your network and local cache.

The `main` tag tracks the main branch. To pin a version, set `DEVICEOPS_IMAGE` before pulling. Use `ghcr.io/alcedo1987/deviceops:v0.1.0-preview` or a full digest reference such as `ghcr.io/alcedo1987/deviceops@sha256:<digest>`.

### Stop, Restart & Troubleshooting

```sh
docker compose logs --tail=50 stage db init app
docker compose down
docker compose up -d --wait --wait-timeout 900
```

- Running `down` preserves the project's volumes. Restart from the same directory with the same project name to reuse the database, files, and passwords. Run `docker compose down -v` only if you intend to delete all data for this preview.
- If the port is in use, run `export DEVICEOPS_PORT=18081` in the same terminal before starting, then visit `http://127.0.0.1:18081/login`. By default, Compose publishes only HTTP on the host's loopback interface. The database, device gRPC, and metrics ports stay private to the container network.
- If the image pull fails, check GHCR permissions, the image tag, and network access. For initialization errors, check database health and volume integrity. Keep existing business databases and production volumes separate from this Compose project.
- This single-host preview uses HTTP. Docker volumes store the randomly generated passwords for the database administrator, the application, and the initial console login. Anyone with administrative access to Docker on the host can read them. Review the [deployment guide](docs/deployment.md) and configure TLS, access policies, backups, and separate credentials before making the service externally accessible.

<details>
<summary>Build from Source / Offline Startup</summary>

On macOS or Linux, set `COMPOSE_FILE` in a dedicated terminal. Use that same terminal to retrieve the password, troubleshoot, and stop the services. BuildKit uses `golang:1.26.2-bookworm` to fetch pinned modules from `proxy.golang.org` and embed the web assets included in the repository. It builds `deviceops-preview:local` without accessing GHCR.

```sh
export COMPOSE_FILE=compose.yaml:compose.build.yaml
docker compose build stage
docker compose up -d --wait --wait-timeout 900
docker compose exec -T db cat /bootstrap/admin-password
```

If the server and PostgreSQL images are already cached, use the default Compose configuration and run `docker compose up -d --pull never --wait --wait-timeout 900`.

To **build offline**, use Docker BuildKit with access to local images. Cache `golang:1.26.2-bookworm`, `debian:bookworm-slim`, and `postgres:18.3` in advance. Prepare a local Go file proxy directory that matches `server/go.sum` and substitute its absolute path below.

```sh
export DEVICEOPS_GO_PROXY_DIR=/absolute/path/to/cache/download
export COMPOSE_FILE=compose.yaml:compose.build.yaml:docker/preview/offline.yaml
docker compose build stage
docker compose up -d --pull never --wait --wait-timeout 900
docker compose exec -T db cat /bootstrap/admin-password
```

The offline configuration disables network access during build steps and mounts the local Go proxy read-only. Go still prints `downloading` in the logs. The build fails if any dependency is missing.

</details>

## Prebuilt Release Artifacts

The `v0.1.0-preview` GitHub release includes these six artifacts and a shared checksum manifest, `SHA256SUMS.txt`.

| File | Platform and contents |
|---|---|
| `deviceops-android-nav-0.1.0-preview.jar` | Guacamole remote desktop navigation extension, entirely under Apache-2.0. Mount it directly in the official `guacamole/guacamole:1.5.5` container. |
| `deviceops-agent_0.1.0-preview_ubuntu24.04_amd64.deb` | Headless agent for Ubuntu 24.04 x86_64 with `libtorrent` P2P support. |
| `deviceops-agent-desktop_0.1.0-preview_ubuntu24.04_amd64.deb` | Desktop agent for Ubuntu 24.04 x86_64 with `libtorrent` P2P support and integration with GNOME Wayland, X11, NetworkManager, and systemd-logind. |
| `deviceops-agent-windows-x64-p2p-0.1.0-preview.zip` | Windows x64 P2P installation kit with `install-device-agent.ps1/.cmd`, `DEVICE_AGENT_MANIFEST.txt`, `SHA256SUMS.txt`, and the full license texts for all third-party vcpkg dependencies. The Microsoft VC++ runtime is **not included**. |
| `deviceops-agent-android-0.1.0-preview.apk` | Release-signed Android P2P APK for both `arm64-v8a` and `armeabi-v7a`. |
| `deviceops-agent-android-0.1.0-preview-notices.tar.gz` | Complete list of the APK's 62 runtime Maven dependencies, plus the original upstream licenses and NOTICE files for native libraries. |

Verify the checksums after downloading the files.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

- Run the **Guacamole remote desktop extension** with the official image. No custom image is required. Replace `<32-hex-digit-key>` with your 32-character hexadecimal key.
  ```sh
  export GUAC_JSON_SECRET=<32-hex-digit-key>
  export DEVICEOPS_GUAC_EXTENSION_JAR=/path/to/deviceops-android-nav-0.1.0-preview.jar
  docker compose -f server/deploy/remote-desktop/docker-compose.prebuilt.yml up -d
  ```
- On **Ubuntu 24.04 x86_64**, run `sudo apt-get install ./deviceops-agent_0.1.0-preview_ubuntu24.04_amd64.deb`. For desktop systems, use the `-desktop` package instead. Edit `/etc/device-agent/config.json` as needed, then start the service.
- Before using the **Windows x64 P2P kit**, install the **Microsoft Visual C++ Redistributable (x64)** on the target machine. Licensing restrictions prevent bundling `vc_redist.x64.exe`. Extract the kit, verify `SHA256SUMS.txt`, and follow the configuration and installation instructions in `install-device-agent.ps1`.
- Before installing the **dual-ABI Android APK**, use `apksigner verify --print-certs` to check the release signing certificate. The subject is `CN=alcedo DeviceOps, O=alcedo1987` and the SHA-256 fingerprint is
  `22:A5:AA:1A:8C:BA:7A:BB:B9:3F:9B:09:B5:E9:A0:F9:28:B3:9C:69:8E:75:44:29:9F:5A:2D:25:21:2A:51:FA`.

## Platform Support Matrix

Testing for this preview took place in isolated containers, a Windows 11 VM, an Android 34 AVD, and a local macOS build environment. **Production field acceptance on physical devices is still pending.**

| Component or platform | What's available and what was tested |
|---|---|
| Server and web console · Docker Compose | The `ghcr.io/alcedo1987/deviceops` image supports Linux amd64 and arm64. Local Linux arm64 container tests covered cold startup, sign-in, queries across 39 demo devices, and container recreation with volumes preserved. Chromium tests covered sign-in, the dashboard, the device list, and device details. |
| Guacamole remote desktop extension | A standalone JAR (`deviceops-android-nav-0.1.0-preview.jar`) and a Compose configuration for the prebuilt extension are available. Tests with the official `guacamole/guacamole:1.5.5` and `guacamole/guacd` containers confirmed that the extension loaded and `/guacamole/` returned HTTP 200. |
| Linux agent (Ubuntu 24.04 x86_64) | Both headless and desktop `.deb` packages include `libtorrent` P2P support. Installation smoke tests ran in a clean Ubuntu 24.04 container. Isolated tests against this repository's `device-ctl` verified heartbeats over gRPC with TLS, status and capability reporting, and a stable `CommandStream` connection. |
| Windows agent (x64) | The P2P `.zip` kit contains no `vc_redist` or LGPL DLLs. A Windows 11 VM ran the full native and P2P unit test suites, packaging script unit tests, and Gate 0 dependency checks. Isolated tests against this repository's `device-ctl` verified gRPC connectivity over TLS, delivery of `p2p_config`, and `CommandStream`. |
| Android agent (`arm64-v8a` / `armeabi-v7a`) | The signed dual-ABI P2P APK comes with a separate third-party license archive. Checks covered the APK signature and a seccomp audit with the NDK's `llvm-objdump`, which found no `openat2` calls. Tests on an Android 34 arm64 AVD verified installation, JNI and `libtorrent` initialization, and gRPC heartbeats. |
| macOS arm64 agent | The Full build succeeded locally, and all 9 tests passed under CTest. The agent is currently available as source only. A prebuilt installer is planned for a future release. |

## AI Console & LLM Configuration

The web console includes the **Agent Console**, **Jarvis Buddy** for quick queries, and built-in **BM25 search**. All three are enabled by default in both the preview and the standard Full build.

**No API key required**

Without an LLM, Jarvis automatically uses built-in rules. You can query structured device status, look up anomalies, get counts by platform, navigate to console pages, and select a device for remote control.

**Configure a model in the console (recommended)**

As a global administrator, open **Jarvis Operations → AI Model Configuration**. Choose a preset for DeepSeek, OpenRouter, OpenAI, Qwen (DashScope), Zhipu GLM, Moonshot (Kimi), local Ollama, or a custom OpenAI-compatible endpoint. Click **Test Connection**, then save. Settings take effect immediately.

The server encrypts API keys with **AES-256-GCM** before storing them in the database. The preview Compose setup generates the 32-byte master key automatically (`DEVICEOPS_CONFIG_ENCRYPTION_KEY` / `DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE`). Neither the UI nor the logs display plaintext keys.

**Endpoint restrictions and production settings**

Remote endpoints must use `https://`. To prevent server-side request forgery (SSRF), the server blocks requests to private networks and cloud metadata services. Local models can use `127.0.0.1`, `localhost`, or the Docker host at `host.docker.internal` without an API key.

To make model settings read-only in the console, set `DEVICEOPS_LLM_CONFIG_LOCKED=1` and manage them through the `DEVICEOPS_JARVIS_PLANNER_*` and `DEVICEOPS_JARVIS_EMBEDDING_*` environment variables.

### Optional Standalone AI CLI

To ask questions in natural language from your terminal, follow the [CLI guide](cli/README.md) to install dependencies and build the CLI in `cli/`. Copy [`cli/.env.example`](cli/.env.example) to a private `cli/.env` file. Set `LLM_PROVIDER`, `LLM_MODEL`, and `LLM_API_KEY`. For self-hosted or compatible endpoints, set `LLM_BASE_URL` as needed.

In the same terminal, run `DEVICEOPS_API_BASE_URL=http://127.0.0.1:18080 npm start` from `cli/` and follow the prompts to sign in to the local preview. The server never sends the administrator's API key to the standalone CLI. Manage model credentials separately from your platform login. Before using an external model, check what data you can share. Keep sensitive information out of conversations.

## Development & Scope

| Directory | Contents |
|---|---|
| [server](server/) | Go server, PostgreSQL migrations, management API, and embedded console |
| [web](web/README.md) | React console, read-only dashboards, installation page, and browser tests |
| [device-agent](device-agent/README.md) | Desktop and Android agents, platform integrations, and optional executables |
| [cli](cli/README.md) | Standalone AI CLI, tools, and report readers |
| [proto](proto/) and [protectedproto](protectedproto/) | Shared protocol definitions, generated files, and separate Go modules |

Full is the baseline for the source and builds in this preview. The quick start runs only the server, web console, and database. The device agents, standalone CLI, remote desktop, and experimental features each have their own prerequisites. For compatibility, the repository retains the original Go module names and protocol import paths. Modules within the repository resolve through relative paths.

The [full offline build](release/README.md) currently pins tools and caches for macOS arm64. For a source archive without Git history, follow the [source fingerprint verification procedure](docs/build.md#从无-git-历史的源码包构建). The Android source includes the official Gradle 8.5 Wrapper JAR, verified with SHA-256, and pins the Gradle distribution checksum. Use `scripts/release/build-android-apk.sh` to build the APK. See the [third-party notices](THIRD_PARTY_NOTICES.md) for details.

## License & Feedback

The original source code by alcedo1987 is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for retained copyright notices. Third-party components remain under [their respective licenses](THIRD_PARTY_NOTICES.md). The server image includes licenses and notices under `/licenses/`.

Report security issues privately by following the [security policy](SECURITY.md). For other problems, open an issue and include the preview version, operating system and architecture, Compose version, minimal steps to reproduce the problem, and redacted error messages. Omit passwords, session information, device identifiers, and real business data.
