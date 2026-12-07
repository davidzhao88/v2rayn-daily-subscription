# v2rayN 全球公开节点订阅自动更新

每天北京时间 **00:00**（GitHub Actions cron：`0 16 * * *`，UTC）采集配置、去重并生成 v2rayN 可用的 Base64 订阅。

> 这是“公开分享节点聚合器”，不是 VPN 服务商。节点由第三方运营，可能失效、记录流量或篡改未加密流量。请勿用于网银、工作账号或其他敏感通信。

## 一、部署（约 5 分钟）

1. 登录 GitHub，新建一个 **Public** 或 **Private** repository，例如 `v2rayn-daily-subscription`。
2. 将本项目所有文件上传到仓库根目录（保持 `.github/workflows/daily.yml` 路径不变）。
3. 打开仓库 **Settings → Actions → General → Workflow permissions**，选择 **Read and write permissions** 并保存。
4. 打开 **Actions** 标签页，首次如出现提示，点击启用 Actions。
5. 进入 **Actions → 每日采集并发布 v2rayN 订阅 → Run workflow**，手动运行一次。
6. 运行成功后，仓库 `output/v2rayn.txt` 会生成或更新。

## 二、v2rayN 订阅链接

将下面地址中的 `你的用户名` 和 `仓库名` 换成实际值：

```text
https://raw.githubusercontent.com/你的用户名/仓库名/main/output/v2rayn.txt
```

在 v2rayN 中：
- 进入 **订阅分组设置**（通常在订阅菜单中）。
- 新建订阅，备注随意，URL 粘贴上面的地址。
- 保存后点击 **更新订阅**，再在服务器列表中选择节点并测试延迟。

`output/v2rayn.txt` 是标准 Base64 编码的 URI 列表，包含 VLESS、VMess、Trojan、Shadowsocks。仓库 URL 必须替换为你自己的，不能直接使用模板地址。

## 三、更新计划与时区

GitHub Actions cron 使用 UTC。北京时间为 UTC+8，因此：

- `0 16 * * *` = 每天北京时间 00:00。
- GitHub Actions 的定时任务可能有数分钟延迟；GitHub 忙时也可能延后，不保证精确到秒。
- 可以在 Actions 页面手动运行，不必等待定时任务。

## 四、采集与筛选策略（最多 500 个快速节点）

从 `sources.txt` 读取公开订阅，接受明文 URI 列表或 Base64 订阅，限制单源大小、候选总数并按 URI 去重。通过结构校验后，对候选节点进行并发 TCP 端口连通性探测，按 TCP 建连耗时排序，先按 TCP 连通性筛选并排序，再最多对 900 个候选启动 Xray 实例，通过 SOCKS5 代理请求 `https://www.gstatic.com/generate_204`；仅 HTTP 204 请求成功的节点进入订阅，最多输出 300 个；少于 3 个时本次运行失败并保留上一版订阅。不会扫描 IP 段或爆破端口。

来源在 `sources.txt` 中维护。每次报告会按来源记录结构有效节点数、TCP 探测通过数和最终发布数，可据此识别长期低产出或质量较差的来源。上游项目可能改名、删文件或调整格式；某个源失效时会在 Actions 日志中显示警告，其余来源仍会继续处理。

### 测试能力边界

当前流程会对最多 900 个 TCP 可达候选使用 Xray-core 启动实际代理，并经本机 SOCKS5 入站请求 `https://www.gstatic.com/generate_204`。只有成功返回 HTTP 204 的节点才计入通过数并进入订阅；按 HTTPS 请求耗时排序，最多发布 300 个。报告中的 `validation` 为 `xray_proxy_https_204_end_to_end`，`xray_proxy_https_passed_candidates` 和每个来源的 `proxy_https_passed` 表示端到端测试通过数。测试发生在 GitHub Actions 云端，用户所在地网络、运营商线路、节点负载和节点后续存活情况可能不同，因此不能保证每个节点在用户网络始终稳定；每天合格节点不足 300 个时会发布实际合格数量，不用未验证节点凑数。

## 五、常见问题

- **订阅为空**：检查 Actions 日志中的来源错误；上游可能暂时不可用或格式变化。
- **导入成功但节点连不上**：免费节点随时可能过期；在 v2rayN 中测试延迟，或等待下一次更新。
- **想增加来源**：在 `sources.txt` 每行添加一个公开订阅 URL。只添加你信任且允许自动读取的公开来源。
- **想立即更新**：Actions → Run workflow。
- **仓库私有**：raw 文件可能无法被 v2rayN 匿名读取。建议使用公开仓库，或另行配置可公开访问的发布地址。

## 六、在 Windows 本地网络实测（重要）

云端 Actions 的测试不能代表你的电脑和运营商线路。要判断节点能否在你当前网络实际使用，请在 Windows 10/11 的 64 位电脑上运行本地检测：

1. 安装 Python 3.10 或更新版本（安装时勾选 **Add Python to PATH**）。
2. 下载本仓库的 `windows_local_test.py`，并将它与 `xray_probe.py` 放在同一个文件夹。
3. 在该文件夹地址栏输入 `powershell` 并回车，然后运行：

   ```powershell
   py -3 windows_local_test.py
   ```

4. 脚本会下载 Xray-core Windows 版、读取当前订阅，并在本机逐个启动代理测试 HTTPS。首次运行需要联网，测试期间请勿关闭窗口。
5. 测试结束后，把生成的 `local_test_report.json` 内容发回，以便按你当前网络的实测结果调整筛选。

`local_verified.txt` 是本机检测通过的节点列表；`local_test_report.json` 记录通过数量、失败原因和延迟。检测只证明测试时能够访问指定 HTTPS 测试地址，不保证所有网站或未来持续可用。该脚本不会修改 Karing 配置或自动导入节点。

## 安全说明

本项目只做格式筛选和去重，不代表节点经过安全审计，也不保证可用性。节点运营者可能看到连接元数据；普通 HTTP 流量尤其不安全。不要把免费节点当作可信 VPN。遵守所在地法律、网络服务条款及节点来源许可。
