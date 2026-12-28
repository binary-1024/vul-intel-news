# 紧急漏洞情报：HaloPSA「Halo2Shell」未认证远程代码执行，公开可用利用链且已出现有限在野利用（暂无 CVE）

- 发布时间：2026-12-29 06:20（UTC+8）（日报轮补发：小时轮因该漏洞暂无 CVE 编号未自动告警）
- CVE：暂无（截至 Huntress 博客发布时尚未分配）
- 影响产品与版本：HaloPSA（MSP/IT 团队使用的工单与专业服务自动化平台）。研究者在 HaloPSA 2.250.112 上评估；完整受影响版本范围：未知。托管版已于 2026-12-28 14:25（UTC+8）全部修补。自托管修复版本为 Stable 2.250.115 和 Beta 2.264.9（Huntress 转述 Halo 的说明）。
- 严重性：研究者自评 CVSS 9.8（严重）。利用链从对 `/api/tickets` 的一次未认证 POST 请求出发，最终以 NT AUTHORITY\SYSTEM 权限在服务器上执行代码。
- 利用与 PoC 状态：
  - 公开 PoC：有。独立研究者于 2026-12-28 04:35（UTC+8）在 GitHub 公开可用的利用链（MSPNightmare/CVEs 仓库）。
  - 在野利用：Huntress 称自 12-28 起观察到针对 1 家机构的有限利用，并已识别约 56 台装有其代理的疑似 HaloPSA 服务器并通知合作伙伴。
  - 厂商确认：Halo 确认 `/api/tickets` 端点存在零日漏洞，随后将整个托管平台下线修补。BleepingComputer 报道，Halo 之后确认黑客正在利用尚未修补的自托管实例。
  - CISA KEV：未收录（无 CVE）。
- 缓解或补丁：自托管客户立即安装 Halo 提供的修复文件；修复前按 Halo 的建议将本地实例下线，或至少部署 Halo 提供的 WAF 规则 / 阻断对 `POST /api/tickets` 的访问。HaloPSA 保存大量集成凭据，曾暴露在互联网的实例应排查异常工单、可疑进程与新建账号，并轮换集成凭据。
- 来源链接：
  - https://www.huntress.com/blog/halo2shell-halopsa
  - https://github.com/MSPNightmare/CVEs/tree/main/0-Days/Halo/Halo2Shell
  - https://x.com/DFIR_Radar/status/2137459264579105122
  - https://x.com/Dinosn/status/2137449866313744603
  - https://www.bleepingcomputer.com/news/security/halopsa-urges-self-hosted-users-to-go-offline-amid-zero-day-attacks/
