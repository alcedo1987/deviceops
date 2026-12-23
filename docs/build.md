# 双模式构建和验证

使用已准备好的[本机锁定依赖](../release/README.md)。默认 Full。两个入口共用 [pair-ci.py](../scripts/pair-ci.py)，不执行签名、上传和发布。

```sh
python3 -B scripts/build.py --profile core --run core-check
python3 -B scripts/build.py --profile full --run full-check
```

默认要求工作区和索引干净。每次使用未占用的运行名，也可省略运行名自动生成。在开发期间加 `--preview`。构建保留在 `.private-migrations/pair-ci/<run>/` 下，包含 `manifest.json` 和 `artifacts/`。预览记录基准提交和实际源码指纹，干净构建另含提交与各组件树。独立保存构建打印的 SHA-256。

```sh
python3 -B scripts/pair-ci.py verify --profile core --run core-check --sha256 "$CORE_SHA256"
python3 -B scripts/pair-ci.py verify --profile full --run full-check --sha256 "$FULL_SHA256"
```

复核时使用相同模式、预览标志和扩展源码。清单 v2 记录模式、版本、工具与依赖锁、产品范围、实际排除路径、CLI 预期文件、可选目标和产物字节数、执行位及摘要。版本 `0.0.0-local.1` 对应 Full，Core 追加 `-core`。CLI 保持 npm 版本。比较两次构建时分别核对来源字段和产物集合。

## 从无 Git 历史的源码包构建

先通过可信渠道核实源码包和其中的脚本，再从同一版本的可信干净提交构建清单中单独取得 `source.sha256`，设为 `SOURCE_SHA256`。这个值覆盖相对路径、Git 执行位和文件内容，与压缩包摘要、产物清单摘要分别核对。解包时保留执行位，仅根目录下的 `.private-migrations/` 用于存放离线依赖和构建输出。源码目录不得携带 `.git`、链接或额外文件。工具链仍需安装 Git，供版本检查和临时测试使用。

```sh
python3 -B scripts/pair-ci.py check --profile full --source-sha256 "$SOURCE_SHA256"
python3 -B scripts/build.py --profile full --run source-full --source-sha256 "$SOURCE_SHA256"
python3 -B scripts/pair-ci.py verify --profile full --run source-full --source-sha256 "$SOURCE_SHA256" --sha256 "$FULL_SHA256"
```

这里的 `FULL_SHA256` 取自本次构建输出。Core 使用相同参数并切换到 `--profile core`。`check`、`build`、`test`、`verify` 都需显式指定 `--source-sha256` 才会使用源码包模式，与 `--preview` 互斥。清单仅记录 `archive` 和实际文件指纹，不声明 Git 提交或树。省略该参数时仍走原来的 Git 检查。

## 验证过程

- 先核对完整源快照、协议、依赖锁和审定资产。缺件、漂移或平台不匹配将停止。Core 在临时副本中删除可选实现，重新编译 Web 并同步副本中的嵌入文件，再编译后端、CLI 和 Agent。副本内的 Web 变化不会回写工作目录。Core 使用 `deviceops_core` 构建标签并检查 Go 依赖图。
- Core 跑保留模块的 Web、CLI、存储、能力、契约、嵌入和设备端测试。标准 Core 流程会先裁剪可选实现和依赖，不运行整个 `internal/server` 测试包。在完整源码中直接指定 `deviceops_core` 标签时，部分测试仍依赖 Full 的路由或夹具，应单独记录结果。Full 覆盖完整 Web、CLI、服务端路由、受保护程序、嵌入一致性和历史基线检查。两者均运行设备端九项 CTest（含纯下载文件校验）、版本及清单验证。另行使用浏览器测试验证交互。
- Full 默认构建 C++ 发布 Broker，另有 Host 和 Native Worker。程序未配置时应拒绝启动。可选 Go Broker 需要额外的已锁定模块缓存，显式传入 `--with-go-broker` 后缺件即失败。Core 不接受该参数。
- `--extension` 只接受已审阅的本地报表源码，详见[扩展说明](extensions.md)。默认构建不选示例。测试 JS 随本地对照产物保存，清单不能直接作为发布包。
