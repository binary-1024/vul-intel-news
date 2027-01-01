# 漏洞情报自进化 Playbook

这份文件记录「怎么收集、怎么判断、怎么变得更好」。每小时和每天的运行会读取它、按它执行，再根据效果改写它（Mission、用户钉住的来源和规则除外）。

## Mission
（Kevin 指定，未经他同意不改）
为 Kevin 持续追踪 X 与网络上的安全研究员和漏洞情报，每小时收集、每天北京时间 06:00 出日报、超危漏洞即时发紧急情报。全文简体中文。发布目标：公开仓库 [binary-1024/vul-intel-news](https://github.com/binary-1024/vul-intel-news)。

## Quality rubric
1. 每一条具体说法都附来源 URL；没有来源的不写进日报或紧急情报。
2. 不编造 CVE 编号、CVSS 分数、受影响版本、账号或引文；未知就写「未知」。
3. 紧急情报必须有至少一个权威或独立的第二来源，同一 CVE 只告警一次。小时轮对「国家级 CERT 声明」或「≥2 家权威来源明确提到公开 PoC / 在野利用」的证据视为已核实（详见 Severity rules），不得再标「待核实」。
4. 日报突出在野利用、KEV 新增和公开 PoC，而不是重复罗列所有 CVE 播报。
5. 新候选账号必须先核实确实存在、并且反复发布漏洞相关内容，才能从 trial 升到 watch 或写入 `accounts.json`。
6. 用户钉住的来源、规则和 Mission 不得自动删除；结构性大改只作为建议提出。
7. 文件保持精简：优先替换过时内容，而不是一味加长。Run log 保留约 24 条近期记录。
8. 日报轮必须逐条核对：近 14 天 KEV 新增，以及过去 24 小时「CVSS≥9 且已有在野利用或 KEV」的条目，凡满足 Severity rules 而未打 alerted 标记的，都要补发紧急情报（11-29 漏发 Drupal，11-30 又漏发 WP Rocket 和 Juniper，12-01 再补 3 条，问题反复出现，故写入本条；现由 `kev_check.py` 自动比对 KEV、`itw_check.py` 比对 KEV 之外「厂商/CERT 确认在野 + CVSS≥9」的条目，两者都为 OK 才算通过；12-02 又漏发未入 KEV 的 Movable Type，故加 itw_check；12-03 又漏发 MONAI Label CVE-2026-133968，因 7 天窗口在 12-01 已把 11-23 入库的条目漏掉，故将 kev_check 窗口改为与小时轮一致的 14 天）。
9. 告警以告警文件为准：只有 reports/alerts 下的告警文件写入并发出后，才能给 intel 打 alerted；日报轮核对 KEV 与在野条目时，比对告警文件而不只看 alerted 标记（12-10 Fortinet、12-12 Vite 两次出现「已打 alerted、但告警晚发数小时」，故写入本条）。
10. 日报轮抓时间线必须按 README 窗口（高频账号 7 天，其余 30 天，未取满 25 条按 30 天补抓），评分前比较空时间线账号数与上一轮，若多出 10 个以上视为抓取失败、先补抓再评分（12-29、12-31 两次只按 7 天抓取导致榜单失真，故写入本条）。

11. 判断 CVSS 时，不得把「CVSS 3.1」「CVSS 4.0」中的版本号当作分数；遇到单个来源声称在野利用、或 intel 中 CVSS 缺失/异常的条目，日报轮以 CVE.org、NVD 或厂商公告复核（2027-01-02 Meteor CVE-2026-162163 因入库 CVSS 被记为 4 而漏发，同窗口另有多条同类解析错误）。

## Sources

级别说明：`core` 每小时必查；`watch` 每小时或按额度轮询；`trial` 为关键词搜索新发现、尚未入榜的候选；连续约 2 周无产出可降级，非钉住的 trial 约 4 周无产出可剔除。`pinned` 仅在用户明确要求后使用。

| 来源 | 类型 | 级别 | 上次有用日期 | 备注 |
|---|---|---|---|---|
| @CISACyber | X 账号 | core | 2027-01-01 | 威胁情报/在野利用，评分 95.5（第 1），种子账号；本窗口无漏洞相关内容 |
| @CVEnew | X 账号 | core | 2027-01-02 | CVE/漏洞情报机器人，评分 61.2（第 12），种子账号；本窗口有漏洞相关内容 |
| @ProjectZeroBugs | X 账号 | watch | 2026-12-11 | CVE/漏洞情报机器人，评分 34.2（第 38），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @thezdi | X 账号 | watch | 2026-12-11 | CVE/漏洞情报机器人，评分 45.1（第 26），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @GreyNoiseIO | X 账号 | watch | 2026-12-18 | 威胁情报/在野利用，评分 44.2（第 28），种子账号；本窗口无漏洞相关内容；2027-01-02 因连续 15 天无有用产出降为 watch |
| @cyb3rops | X 账号 | core | 2026-12-30 | 威胁情报/在野利用，评分 57.0（第 16），种子账号；本窗口无漏洞相关内容 |
| @rapid7 | X 账号 | watch | 2026-12-17 | 厂商安全团队/红队，评分 42.5（第 32），种子账号；本窗口无漏洞相关内容；2027-01-02 因连续 16 天无有用产出降为 watch |
| @msftsecresponse | X 账号 | watch | 2026-12-13 | 厂商安全团队/红队，评分 74.1（第 4），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @TheHackersNews | X 账号 | core | 2027-01-01 | 安全媒体，评分 72.5（第 5），种子账号；本窗口有漏洞相关内容 |
| @BleepinComputer | X 账号 | core | 2027-01-01 | 安全媒体，评分 54.8（第 19），种子账号；本窗口有漏洞相关内容 |
| @SecurityWeek | X 账号 | core | 2027-01-01 | 安全媒体，评分 65.8（第 8），种子账号；本窗口有漏洞相关内容 |
| @assetnote | X 账号 | watch | 2026-11-24 | 厂商安全团队/红队，评分 15.6（第 62），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @0xor0ne | X 账号 | core | 2027-01-02 | 漏洞研究员，评分 83.4（第 2），种子账号；本窗口有漏洞相关内容 |
| @Unit42_Intel | X 账号 | core | 2027-01-02 | 威胁情报/在野利用，评分 51.9（第 21），种子账号；本窗口有漏洞相关内容 |
| @TalosSecurity | X 账号 | watch | 2026-11-19 | 威胁情报/在野利用，评分 18.1（第 48），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @HuntressLabs | X 账号 | core | 2026-12-29 | 威胁情报/在野利用，评分 57.1（第 15），种子账号；本窗口无漏洞相关内容 |
| @Shadowserver | X 账号 | core | 2026-12-23 | 威胁情报/在野利用，评分 63.9（第 10），种子账号；本窗口无漏洞相关内容 |
| @Mandiant | X 账号 | watch | 2026-12-11 | 威胁情报/在野利用，评分 43.4（第 31），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @ExploitDB | X 账号 | watch | 2026-11-11 | CVE/漏洞情报机器人，评分 20.6（第 40），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @metasploit | X 账号 | watch | 2026-12-03 | 厂商安全团队/红队，评分 36.6（第 36），种子账号；本窗口无漏洞相关内容；12-30 因连续约 2 周无产出降为 watch |
| @alisaesage | X 账号 | watch | 2026-12-31 | 漏洞研究员，评分 38.8（第 35），种子账号；本窗口无漏洞相关内容 |
| @albinowax | X 账号 | watch | 2026-11-02 | 漏洞研究员，评分 19.1（第 45），种子账号；本窗口无漏洞相关内容 |
| @zeroSteiner | X 账号 | watch | 2026-12-29 | 漏洞研究员，评分 44.4（第 27），种子账号；本窗口无漏洞相关内容 |
| @Synacktiv | X 账号 | watch | 2026-12-17 | 厂商安全团队/红队，评分 44.2（第 29），种子账号；本窗口无漏洞相关内容 |
| @stephenfewer | X 账号 | watch | 2026-11-18 | 漏洞研究员，评分 15.5（第 64），种子账号；本窗口无漏洞相关内容 |
| @Dinosn | X 账号 | watch | 2027-01-01 | CVE/漏洞情报机器人，评分 63.7（第 11），种子账号；本窗口有漏洞相关内容 |
| @ptswarm | X 账号 | watch | 2026-11-30 | 厂商安全团队/红队，评分 16.5（第 55），种子账号；本窗口无漏洞相关内容 |
| @0patch | X 账号 | watch | 2026-12-13 | 厂商安全团队/红队，评分 47.9（第 23），种子账号；本窗口无漏洞相关内容 |
| @pdiscoveryio | X 账号 | watch | 2027-01-01 | 厂商安全团队/红队，评分 40.4（第 34），种子账号；本窗口无漏洞相关内容 |
| @SinSinology | X 账号 | watch | 2026-11-18 | 漏洞研究员，评分 15.9（第 60），种子账号；本窗口无漏洞相关内容 |
| @vxunderground | X 账号 | watch | 2027-01-01 | CVE/漏洞情报机器人，评分 57.4（第 14），种子账号；本窗口有漏洞相关内容 |
| @msftsecurity | X 账号 | watch | 2027-01-01 | 厂商安全团队/红队，评分 51.8（第 22），种子账号 |
| @briankrebs | X 账号 | watch | — | 安全媒体，评分 21.3（第 39），种子账号 |
| @NahamSec | X 账号 | watch | 2026-12-22 | 漏洞赏金/Web安全，评分 59.7（第 13），种子账号 |
| @binitamshah | X 账号 | watch | — | CVE/漏洞情报机器人，评分 19.9（第 41），种子账号 |
| @taviso | X 账号 | watch | — | 漏洞研究员，评分 19.7（第 42），种子账号 |
| @hackerfantastic | X 账号 | watch | 2026-12-29 | 漏洞研究员，评分 19.5（第 43），种子账号 |
| @chompie1337 | X 账号 | watch | 2026-12-05 | 漏洞研究员，评分 19.2（第 44），种子账号 |
| @orange_8361 | X 账号 | watch | — | 漏洞研究员，评分 18.6（第 46），种子账号 |
| @bad_packets | X 账号 | watch | — | 威胁情报/在野利用，评分 18.2（第 47），种子账号 |
| @tiraniddo | X 账号 | watch | — | 漏洞研究员，评分 18.1（第 49），种子账号 |
| @Rhynorater | X 账号 | watch | 2026-12-17 | 漏洞赏金/Web安全，评分 41.6（第 33），种子账号 |
| @j00ru | X 账号 | watch | — | 漏洞研究员，评分 17.6（第 50），种子账号 |
| @ESETresearch | X 账号 | watch | 2026-12-17 | 威胁情报/在野利用，评分 56.6（第 17），种子账号 |
| @yarden_shafir | X 账号 | watch | 2026-12-04 | 漏洞研究员，评分 17.1（第 52），种子账号 |
| @GHSecurityLab | X 账号 | watch | — | 厂商安全团队/红队，评分 17.1（第 51），种子账号 |
| @x86matthew | X 账号 | watch | — | 漏洞研究员，评分 16.8（第 54），种子账号 |
| @gamozolabs | X 账号 | watch | — | 漏洞研究员，评分 16.8（第 53），种子账号 |
| @h0mbre_ | X 账号 | watch | — | 漏洞研究员，评分 16.3（第 56），种子账号 |
| @RedDrip7 | X 账号 | watch | — | 威胁情报/在野利用，评分 16.3（第 57），种子账号 |
| @alexjplaskett | X 账号 | watch | 2026-12-07 | 漏洞研究员，评分 46.3（第 25），种子账号 |
| @pwntester | X 账号 | watch | — | 漏洞研究员，评分 15.9（第 59），种子账号 |
| @Horizon3Attack | X 账号 | watch | — | 厂商安全团队/红队，评分 15.9（第 58），种子账号 |
| @zhero___ | X 账号 | watch | — | 漏洞研究员，评分 15.6（第 63），种子账号 |
| @ryotkak | X 账号 | watch | — | 漏洞研究员，评分 15.7（第 61），种子账号 |
| @Volexity | X 账号 | watch | — | 威胁情报/在野利用，评分 15.2（第 65），种子账号 |
| @CVEtrends | X 账号 | watch | — | CVE/漏洞情报机器人，评分 15.1（第 66），种子账号 |
| @_clem1 | X 账号 | watch | — | 漏洞研究员，评分 14.8（第 67），种子账号 |
| @frycos | X 账号 | watch | — | 漏洞研究员，评分 13.8（第 68），种子账号 |
| @certcc | X 账号 | watch | — | 威胁情报/在野利用，评分 13.7（第 69），种子账号 |
| @inthewildio | X 账号 | watch | — | CVE/漏洞情报机器人，评分 11.2（第 70），种子账号 |
| @DarkWebInformer | X 账号 | watch | 2027-01-02 | 暗网与威胁行为者动态、突发漏洞快讯；2026-11-30 日报轮自动入榜（两天累计 6 条保留，粉丝 27.7 万），评分 35.7（第 37）；本窗口有漏洞相关内容 |
| @GCSA_COM | X 账号 | trial | 2026-12-26 | GCSA（全球网络安全联盟）洞察，高互动的漏洞解读；搜索命中 2 帖、互动 438；尚未入榜 |
| @ThreatWire_ | X 账号 | trial | 2026-12-28 | 突发安全新闻：CVE、0day、PoC 与 Web3 安全；搜索命中 2 帖、互动 74；尚未入榜 |
| @Netlas_io | X 账号 | trial | 2026-12-29 | Netlas 互联网扫描平台，跟进高危漏洞与 0day；搜索命中 2 帖、互动 46；尚未入榜 |
| @_aircorridor | X 账号 | trial | 2026-12-20 | 技术作者与网络安全研究者，常整理公开 PoC；搜索命中 1 帖、互动 43；尚未入榜 |
| @ToolsWatch | X 账号 | watch | 2026-12-30 | 漏洞决策情报（vFeed/ScoRISK 创办人 NJ），播报新晋高危 CVE 与公开 PoC 数量；12-01 至 12-03 连续 3 天共 26 条保留；12-03 日报轮核实存在后自动入榜（source=auto），评分 65.3（第 9） |
| @_CoreImpact | X 账号 | trial | 2026-12-01 | Core Impact 渗透测试软件，发布漏洞利用技术分析；搜索命中 1 帖、互动 14；尚未入榜 |
| @CCBalert | X 账号 | watch | 2027-01-01 | 比利时网络安全中心（CCB）预警账号，播报严重漏洞、在野利用与 KEV 更新；12-01 至 12-04 连续 4 天有保留；12-04 日报轮核实存在后自动入榜（source=auto），评分 74.3（第 3） |
| @ido_cohen2 | X 账号 | trial | 2027-01-01 | DarkFeed 威胁情报平台，在野利用 CVE 通报；搜索命中 1 帖、互动 11；尚未入榜 |
| @UpwindMDR | X 账号 | core | 2027-01-02 | Upwind MDR 团队，在野利用/严重 CVE 通报（VirtueMart、Cacti 4HTTP2ROOT）；2026-11-30 日报轮自动入榜，评分 68.9（第 6）；本窗口有漏洞相关内容；2027-01-02 因近 6 天持续产出升为 core |
| @praetorianlabs | X 账号 | trial | 2026-12-31 | Praetorian 研究团队，漏洞根因分析；搜索命中 1 帖、互动 8；尚未入榜 |
| @Sujeet | X 账号 | trial | 2026-12-30 | 前 CISO，解读 CISA KEV 更新；搜索命中 3 帖、互动 3；尚未入榜 |
| @cvedotnow | X 账号 | watch | 2027-01-02 | 面向智能体的实时 CVE/公告推送；2026-12-01 日报轮自动入榜（近 3 天 7 条保留，粉丝 3.6 万），评分 67.7（第 7）；本窗口有漏洞相关内容 |
| @ptdbugs | X 账号 | watch | 2027-01-01 | 漏洞库账号，播报新出现 PoC/exploit 的 CVE；2026-12-01 日报轮自动入榜（24h 内 10 条保留），评分 56.6（第 18）；本窗口有漏洞相关内容 |
| @ndayland | X 账号 | watch | 2027-01-01 | 漏洞时间线追踪（披露→PoC→在野→KEV），12-01 至 12-03 共 26 条保留，粉丝仅 46；12-03 日报轮核实存在后自动入榜（source=auto），评分 53.2（第 20）；本窗口有漏洞相关内容 |
| @EnclaveRadar | X 账号 | watch | 2027-01-02 | Enclave 自动化高危 CVE/exploit 核实（常指出 PoC 与描述不符），12-01 至 12-03 共 117 条保留；12-03 日报轮核实存在后自动入榜（source=auto），评分 46.5（第 24）；本窗口有漏洞相关内容 |
| @DFIR_Radar | X 账号 | trial | 2026-12-30 | DFIR/蜜罐视角的漏洞利用追踪（N-central 4EverAble2Shell 后续利用等）；12-02 至 12-04 连续 3 天共 9 条保留；尚未入榜 |
| @exploitgrid | X 账号 | trial | 2027-01-02 | 高危 CVE 播报（CODESYS、Xen Orchestra 等），12-02 至 12-04 连续 3 天共 10 条保留；疑似自动化，尚未入榜 |
| @JeffLiford | X 账号 | trial | 2026-12-31 | 「CVE Watch Report」高危 CVE 播报（MCPJungle、FireBox 等），12-03 至 12-06 连续 4 天共 20 条保留；疑似自动化，尚未入榜 |
| @Nileshblog | X 账号 | trial | 2026-12-31 | 漏洞新闻转述（TeamCity、vBulletin 等），12-03 至 12-06 连续 4 天共 14 条保留；尚未核实是否一手，尚未入榜 |
| VulnCheck 博客 / VulnCheck KEV（https://www.vulncheck.com/blog） | 网站 | watch | 2027-01-02 | 2027-01-02 用于核实 Meteor CVE-2026-162163 的受影响版本与评分；日报轮核查未入 CISA KEV 的在野漏洞时必查 |
| @infrastack_ai | X 账号 | trial | 2027-01-01 | InfraStack 高危 CVE 解读（LiteLLM 等），12-05 至 12-07 连续 3 天共 17 条保留；疑似自动化，尚未入榜 |
| @TheHackerWire | X 账号 | watch | 2027-01-02 | 高危漏洞速报（Azure Center for SAP 等），12-04 至 12-07 连续 4 天共 8 条保留；尚未入榜；2027-01-02 经 X 用户接口核实存在，近 6 天持续产出漏洞帖，升为 watch，暂不加入榜单 |
| @ll685998568638 | X 账号 | trial | 2027-01-02 | 中文漏洞解读（undici、Xen XSA-543、VulnCheck 披露的 MagnusBilling/Celery/AzuraCast、ExifTool 等），12-12 至 12-15 连续 4 天共 19 条保留（未入榜账号中第 2）；多为转述 VulnCheck/GitHub 公告，尚未核实是否一手，暂不入榜，再观察一周 |
| @Rachidmarcil | X 账号 | trial | 2027-01-01 | 高危 CVE 与 PoC 解读（ZKTeco BioTime、php2shell、dirtyfrag 等），12-05 至 12-08 连续 4 天共 10 条保留；尚未核实是否一手，尚未入榜 |
| @BreachBeacon | X 账号 | trial | 2027-01-01 | KEV/在野利用播报（PingIDM、Azure APIM 等），12-05 至 12-08 共 11 条保留；疑似自动化，尚未入榜 |
| @Npj8448 | X 账号 | trial | 2026-12-31 | 漏洞新闻与 KEV 转述，12-05 至 12-08 连续 4 天共 11 条保留；曾写「KEV 新增十个 CVE」与 KEV JSON 不符，转述须对照原始来源，尚未入榜 |
| @Daily_CyberSec | X 账号 | watch | 2027-01-01 | 安全媒体；12-30 核实账号存在（2011 年创建），近 30 天最新 25 条原创帖中 15 条涉及漏洞，已加入 accounts.json；本窗口有漏洞相关内容 |
| @agentprime_io | X 账号 | trial | 2026-12-22 | KEV/在野利用与高危 CVE 播报（F5、Cisco、Linux 内核 BPF、WhatsApp 等），12-07 至 12-10 连续 4 天共 19 条保留；疑似自动化，尚未入榜 |
| CISA KEV JSON（https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json） | 权威数据源 | core | 2027-01-02 | 日报轮先跑 kev_check.py（KEV 近 14 天 × NVD CVSS × 已发告警），人工判定不发的记入 kev_reviewed.json；2026-12-01 据此补发 Drupal CVE-2026-132165、Xen Orchestra CVE-2026-133469、AntiCsrf CVE-2026-131914 |
| ENISA 欧盟 KEV / EUVD（https://euvd.enisa.europa.eu/search?exploited=true） | 权威数据源 | core | 2026-12-30 | 欧盟 KEV（EU CSIRTs Network），收录供应商/CERT 报告的被利用漏洞，部分条目不在 CISA KEV；12-13 据此补发 Magnolia CVE-2026-141170；日报轮网页核实必查 |
| 关键词检索（见 Queries） | 查询 | core | 2027-01-02 | 8 组语句；2027-01-02 日报轮每组按相关度检索过去 24 小时，全部有返回 |
| @FrankAKXSEC | X 账号 | trial | 2026-12-28 | 高危 CVE/KEV/PoC 播报，2026-12-13 注册，粉丝 488，简介为 Telegram 链接；12-19 至 12-21 近 4 天 46 条保留，疑似自动化，尚未入榜 |
| @SecAlertsCo | X 账号 | trial | 2027-01-02 | 实时漏洞告警播报，粉丝 920；近 4 天 21 条保留，尚未入榜 |
| @DefusedCyber | X 账号 | trial | 2026-12-15 | Defused Cyber 蜜罐观测，12-15 首报 NetScaler SVM CVE-2026-141110 被 AI 智能体在野利用（THN 引用）；待核实其持续产出后再考虑入榜 |
| Huntress 博客（https://www.huntress.com/blog） | 网站 | trial | 2026-12-29 | 12-29 首次用于核实 HaloPSA Halo2Shell 的有限在野利用与厂商时间线；MSP 相关零日优先查看 |
| PaperCut 安全公告（https://www.papercut.com/kb/Main/） | 网站 | trial | 2026-12-30 | 12-30 用于核实 PaperCut NG/MF 在野利用链的 CVE、受影响版本与修复版本 |
| Linux 内核 CVE 公告（https://lore.kernel.org/linux-cve-announce/）与 oss-security（https://www.openwall.com/lists/oss-security/） | 网站 | trial | 2026-12-31 | 12-31 用于核实 ConfusedTCP CVE-2026-157840 的修复版本与影响范围 |
| Rocket.Chat GitHub 安全公告（https://github.com/RocketChat/Rocket.Chat/security/advisories） | 网站 | trial | 2027-01-02 | 2027-01-01 厂商公告确认 Meteor CVE-2026-162163 在野利用；2027-01-02 据此补发紧急情报 |
| @aviatrixtrc | X 账号 | trial | 2027-01-01 | 云环境入侵与攻击利用情报；2027-01-02 搜索中有 2 条漏洞相关帖，先列入候选观察，尚未入榜 |

## Queries

| 查询 | 上次收获（保留/扫描） |
|---|---|
| `("exploited in the wild" OR "actively exploited") -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：81/133（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |
| `(0day OR "zero-day" OR "zero day") (CVE-2026 OR CVE-2027 OR exploit OR vulnerability) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：23/46（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |
| `(RCE OR "remote code execution") (CVE-2026 OR CVE-2027) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：27/49（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |
| `(PoC OR "proof of concept" OR "proof-of-concept") (CVE-2026 OR CVE-2027 OR exploit) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：17/30（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |
| `(KEV OR "known exploited vulnerabilities") (CVE-2026 OR CVE-2027) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：81/101（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 23 条 |
| `("privilege escalation" OR LPE OR "sandbox escape" OR "kernel exploit") (CVE-2026 OR CVE-2027) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：5/12（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 12 条 |
| `(漏洞 OR 零日 OR 0day OR 在野利用 OR 提权 OR 远程代码执行 OR 复现) (CVE-2026 OR CVE-2027) -is:retweet -from:grok lang:zh` | 现存 Run log 中 23 轮小时轮合计：31/39（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |
| `(writeup OR "root cause" OR "deep dive" OR "exploit chain" OR "patch diff") (CVE-2026 OR CVE-2027 OR 0day OR exploit) -is:retweet -from:grok lang:en` | 现存 Run log 中 23 轮小时轮合计：24/30（截至 2027-01-02 05:20，旧查询）；本轮日报搜索返回 25 条 |


## Severity rules

发布紧急情报须同时满足严重性与利用状态，并用至少一个权威或独立的第二来源核实（例如厂商公告、CISA/NVD、另一家研究团队的独立复现）。同一 CVE 只告警一次：须核对近 7 天 intel 里的 `alerted` 标记，以及已写入 `reports/alerts/`（含已发布到仓库）的文件；命中后在相关 intel 记录上打上 `alerted`，不得因换日或新帖再发一次。

- **严重性**：CVSS ≥ 9.0，或主流、广泛部署的软件中的未认证远程代码执行（RCE）或认证绕过。
- **利用状态**：已确认在野利用，或已列入 CISA 已知被利用漏洞目录（KEV），或已有公开、可用的 PoC。
- 大规模在野利用活动也可触发。
- 紧急情报须包含：标题、CVE、受影响产品/版本、严重性、利用与 PoC 状态、缓解/补丁、来源链接。缺失项写「未知」，不编造。
- X 帖或自动生成的新闻摘要不能单独作为紧急情报依据，必须有第二来源。
- **小时轮自动核实（2026-12-04 Kevin 批准）**：在硬性自检 ①–⑥ 全部通过、且满足上述严重性条件的前提下，PoC 或在野利用证据按下列规则视为已核实，不再标「待核实」：（a）至少 1 家国家级 CERT（如 CISA、加拿大 Cyber Centre、CCB、NCSC、JPCERT、CERT-FR 等）明确声明该 CVE 已有公开 PoC 或已在野利用；或（b）至少 2 家不同的权威机构（国家级 CERT、厂商公告、或名单内安全媒体/研究机构：The Hacker News、BleepingComputer、VulnCheck、Rapid7、Huntress、watchTowr、GreyNoise 等）明确声明上述事实。权威来源按机构去重（同一家的账号与官网链接只算 1 家）。任一方写「无 PoC / 尚未利用」则以否定为准（PoC 与在野分开判断，「无在野」不否定「PoC 已公开」）。@cveprofessor 的「AI Analysis, PoC & Fix」固定话术不算公开 PoC。KEV 状态只以 CISA KEV JSON 为准，不以 X 转述为准。实现见 `evidence.py`；小时轮入库后应运行它，日报轮的 `itw_check.py` 使用同一套规则。

## Scoring

账号排行榜由 `score.py` 按下面公式打分（0–100；取样窗口见 README）：

```
评分 = 100 × (0.25·F + 0.35·V + 0.30·E + 0.10·R)
F 影响力     = min(1, log10(粉丝数+1) / log10(3,000,000))
V 漏洞发帖量 = min(1, 近期漏洞相关帖数 / 15)
E 互动       = min(1, log10(1 + 漏洞相关帖互动总和) / log10(1 + 5000))
R 专注度     = 漏洞相关帖数 / 近期原创帖数
```

2026-12-04 Kevin 批准：分类为「CVE/漏洞情报机器人」的账号，V 分项封顶为 0.60（最多贡献 21 分，而不是 35 分），避免纯播报型账号靠发帖量占据前列；F、E、R 不变。

## Lessons
- 2027-01-02 日报轮：补发 Rocket.Chat/Meteor CVE-2026-162163（Rocket.Chat 评 9.8、PR:N，厂商 01-01 确认在野利用，未入 CISA KEV）。唯一一条在野利用帖写作「CVSS 4.0 9.3」，入库 cvss 被解析成 4，itw_check.py 和 evidence.py 均为 OK 而未报出；同窗口 Craft CMS CVE-2026-163604 等也有同样解析错误。日报轮人工复核不能只筛 intel 中 cvss≥9 的记录，还要看所有正向在野利用信号并以官方记录复核。已写入 Quality rubric 第 11 条；小时脚本的 CVSS 解析待修复（日报轮不改小时脚本）。X 当前接口会自动附加 note_tweet 返回长帖全文；评分仍沿用原 text 字段，与前几轮保持可比。
- 2027-01-02 日报轮（查询）：保留的小时轮日志中 8 组查询合计都有产出，不按零产出改写；因已进入 2027 年且已出现 CVE-2027 编号，所有限定 CVE-2026 的查询扩展为同时匹配 CVE-2027（中文查询原本仍要求带 CVE 编号）。
- 2026-12-28 日报轮：日报轮批量拉时间线时，05:47（UTC+8）这一分钟内其他运行也在调用 X，当分钟只剩 2 次额度，25 个账号的时间线请求失败或被跳过；等下一整分后补拉，69 个账号全部成功。每批开始前先看返回的「本分钟剩余」额度，不要假设整分开始就有 30 次；一批最多发「剩余额度 − 2」次。
- 2026-12-28 日报轮：无 CVE 编号、由厂商确认在野利用的事件（PaperCut NG/MF，12-24 预先通知）不会被 kev_check / itw_check 检出，且 12-25 日报未收录。日报轮人工复核时，要额外扫过去几天 intel 中「厂商确认 exploited / actively exploited」且无 CVE 的条目；是否补发紧急情报，取决于严重性是否能确认达到门槛（PaperCut 未披露技术细节与 CVSS，厂商称 targeted exploitation，本轮只列入日报重点）。
- 2026-12-28 日报轮：「提权/沙箱逃逸」查询被标为「连续≥3轮零收获，待改写」，但回看 Run log，过去 24 轮中有 8 轮有保留，本轮日报小时轮也保留 1 条，属于低频而非零产出，不改写。Queries 表只显示最近一轮，判断零产出要看 Run log 的多轮记录。
- 2026-12-27 日报轮：X 读取额度按自然分钟窗口重置（:00），按 17 秒滑动节奏批量拉时间线仍会在同一自然分钟内超 30 次，首轮 15 次调用被限流；日报轮拉取须按自然分钟分批（每分钟 ≤28 次，等下一分钟 :00 后再发下一批）。get_users_posts 长帖全文字段为 note_tweet（不是 note_post）。另：CVE-2026-122717（Windows 提权，7.0）24 小时内 44 帖，多为中文推广号集中宣传“GCSA 获微软致谢”，属协同推广噪声；日报挑重点按独立可信来源数而非帖量排序，推广型爆量不入重点（再出现则升为 Quality rubric）。12-26 日报文件缺失，原因未知。
- 2026-12-20 日报轮：过去 24 小时共运行 24 轮小时脚本，0 次限流失败，累计保留 578 条（较 12-18/19 限流期明显回稳）；但周末/非高峰时段「中文漏洞」「研究/根因」「提权/沙箱逃逸」单小时零收获分别达 10、10、9 轮，日累计仍各有 22–24 条产出，暂不改写，继续观察。另确认日报轮重算评分须严格保持 6 个高频号 7 天 / 其余 63 个账号 30 天取样窗口，避免因全量改 7 天导致低频高质账号排名骤降。
- 2026-12-04 06:21（UTC+8）：例行任务提示词更新后旧的小时轮 saved script 失效，已重建：TS 脚本调 X（账号组 + 关键词查询，start_time=上轮时间，失败不前移窗口）→ .apply_hourly.py 入库 → python3 evidence.py --days 2 自动核实 → .kev_lookup.py 查 CISA KEV JSON（httpFetch 拉 KEV 会被截断，改在 box 上用 python 拉）→ NVD API 取 CVSS 向量 → .hourly_eval.py 用 evidence.evaluate_cve 带官方数据复核 ①–⑥（PR:H 一律不发）。覆盖检查已改为扫描已发告警正文。
- 2026-12-04（Kevin 决定，05:56 UTC+8）：批准两项改动。（1）小时轮自动核实：见上方 Severity rules。用来避免再把 The Hacker News / VulnCheck 已确认的 vBulletin CVE-2026-137330 公开 PoC、以及加拿大 Cyber Centre 已确认的 Veeam VSPC CVE-2026-58073 在野利用标成「待核实」而拖到日报才补发。硬性自检 ①–⑥ 与严重性门槛不变。实现为 `evidence.py`（离线，不调用 X）；小时轮的 saved script 不在本仓库，入库后应调用 `python3 evidence.py --days 2`。（2）评分：对「CVE/漏洞情报机器人」账号的 V 分项封顶 0.60，见 Scoring 与 `score.py`。两项均已写入本地代码与本 playbook，待下一日报轮随 playbook 发布（本次不改 publish-queue/）。
- 2026-12-03：小时轮迟至 23:19 才交出 MONAI Label CVE-2026-133968（厂商公告 11-18、NVD 11-20 公布、11-23 入 KEV；NVD 写明自 9 月起已在野利用）。该 CVE 自 11-30 起就出现在 intel 中，但 12-01 至 12-03 日报都未收录：当时 `kev_check.py` 只看近 7 天 KEV，到 12-01 早报时 dateAdded（11-23）已满 8 天，被窗口漏掉。补发时仍在「NVD published 未满 14 天、且未在近 3 天日报或已发告警中出现」的规则内。另外，脚本生成的告警把利用状态写成「在野利用报道：无」，与 NVD 描述原文（exploited in the wild starting in September 2026）矛盾，版本字段也被截成「before 0.」。核对时必须以 NVD/KEV/厂商公告原文为准，版本须写完整（0.8.6 之前），不能沿用脚本对 X 帖或截断字段的摘录。已将 `kev_check.py` 默认窗口改为 14 天，与小时轮规则对齐。
- 2026-12-03：小时轮把 CVE-2026-60051、CVE-2026-88253 当成「公开 PoC」告警，依据是 @cveprofessor 每条都带的「AI Analysis, PoC & Fix」链接，已撤回。判定公开 PoC 时，这类固定话术和指向 cveprofessor.com 的链接一律不算。同一 CVE 若另有来源写 no PoC yet / 暂无 PoC，以否定为准。
- 2026-12-03：小时轮把 VMware vCenter CVE-2026-123903（11-24 公告、同日已有公开 PoC）拖到 9 天后才报。公开 PoC 仓库一旦核实存在，即使讨论帖来得晚，只要未满 14 天且未在近 3 天日报或已发告警中出现，应补发紧急情报。
- 2026-12-03：小时轮把 Mitel MiCollab CVE-2026-133303 当新告警，但它在 11-29 Mitel CVE-2026-133323 告警正文里已作为同批（MISA-2026-0012）提及，属重复，已撤回。脚本去重须同时扫描 published/reports/alerts/*.md 全文中出现的 CVE，任一已发告警正文提到的 CVE 视为已覆盖。

- 2026-11-29：X 用户名最长 15 个字符，超长句柄会直接被接口拒绝；不存在或已封禁的账号（如 watchtowrcom、cvenotify、SSD_Disclosure、CVE_Program、GoogleTAG，以及被封的 tenable）必须剔除，不得编造替代账号。
- 2026-11-29：`get_users_posts` 单次最多 25 条，且需使用数字 id；每分钟 30 次、每天 1000 次，小时轮次要预留全天 24 轮的额度。
- 2026-11-29：不少知名研究员已较少在 X 上发原创帖（取样窗口内 taviso、j00ru、tiraniddo、orange_8361、chompie1337 等为 0 条），分数会主要来自粉丝数；不要把「近期无帖」误判为账号失效。
- 2026-11-29：每小时只更新本地状态；日报和紧急情报再发布到 GitHub。没有新的紧急情报时不要打扰用户。
- 2026-11-29：X 新闻摘要可能是自动生成的，引用时要注明，且不能单独作为紧急情报依据。

- 2026-11-29：小时轮漏发了 Drupal CVE-2026-136716（11-27 入 KEV、CVSS 9.8）的紧急情报，因为 X 帖只当作普通条目入库。日报轮要拉 CISA KEV JSON，对照近 7 天新增条目和当日 intel 的 alerted 标记补查；若再次漏发，把这一条升为 Quality rubric。
- 2026-11-29：「Finished all of today’s support! 0-day streak」之类打卡帖会命中 0day 查询，需在查询里排除。

- 2026-11-30：@grok 的自动回复在过去 24 小时占了 23 条保留条目，是最大的噪声来源，所有查询已追加 -from:grok。
- 2026-11-30：小时轮自动生成的紧急情报里「影响产品与版本」常写成「未知（自动摘录）」，而来源帖其实带有版本号（如 Mitel 10.3.0.18）。小时脚本应从来源原文里抽取版本号和补丁号；日报轮人工补全。
- 2026-11-30：「在野利用」判定只靠关键词，漏掉了「attacks are underway / under attack」这类说法（WP Rocket 因此没触发告警）。小时脚本的在野利用正则应加入 under (active )?attack、attacks? (are )?underway、exploited at scale。
- 2026-11-30：小时轮对已于 11-29 发布的 Drupal CVE-2026-136716 再次生成紧急情报，因为去重只看当日 intel 的 `alerted` 标记。跨日讨论同一 CVE 时必须先查近 7 天记录和已发布告警。

- 2026-12-01：RealVNC CVE-2026-137738（CVSS 9.8 预认证 RCE）被误判为紧急情报：「在野利用/PoC」信号来自一条同时列举 GeoServer、Drupal 的综述帖，而 @QuietTiers 明说 No known exploitation，KEV 也未收录。利用状态必须按 CVE 逐条归属，综述帖里的利用信号不能套到同帖其他 CVE 上；「no known exploitation」须作为否定信号。此类未利用的超高分漏洞写进日报即可。

- 2026-12-01：日报轮人工核对 KEV 连续 3 天仍有漏发（12-01 补发 Drupal CVE-2026-132165、Xen Orchestra CVE-2026-133469、AntiCsrf CVE-2026-131914，均为 11-24/25 入 KEV、NVD 9.8）。原因是只核对「过去 24 小时」而非「近 7 天 KEV 新增」。已改为脚本 kev_check.py 自动比对，在任一告警正文中出现的 CVE 视为同批已覆盖（如 Mitel CVE-2026-133303）。
- 2026-12-01：只针对单一托管服务的在野攻击（如 Hex.pm CVE-2026-129514）不属于「广泛部署软件」，用户侧只需改密码，写入日报不发紧急情报。
- 2026-12-01：KEV 里需认证、小众 ICS 设备的旧 CVE（Danfoss CVE-2023-25915，CNA 9.9 / NVD 8.8）按 NVD 主评分和「未认证/广泛部署」判断，不发紧急情报，并记入 kev_reviewed.json。

- 2026-12-01：小时轮把 TYPO3 CMS Form Framework CVE-2026-125160 误判为紧急情报。该 CVE 于 11-30 入 KEV（修复期限 12-14），但厂商公告 [TYPO3-CORE-SA-2026-029](https://news.typo3.com/security/advisory/typo3-core-sa-2026-029) 定为 Medium（建议 CVSS 4.0，CWE-209 信息泄露：未认证攻击者可通过错误信息获知上传存储路径，部分配置下可能导致 XSS），不满足「CVSS≥9 或未认证 RCE/认证绕过」。日报轮已将其记入 `kev_reviewed.json` 并写入日报、明确不发紧急情报。小时轮在写告警前必须查阅 `kev_reviewed.json` 以及已发布/已排队告警；不得把同一条 KEV 综述帖里其他 CVE（如同帖的 Rejetto HFS 未认证 RCE）的严重性信号套到本 CVE 上。已撤回，未发布到仓库。

- 2026-12-01：Red Hat OpenShift CVE-2026-140094（CVSS 9.9，需认证的提权）被小时轮误判为紧急情报：「PoC」信号来自 @EnclaveRadar 的「No PoC yet」，是否定句。PoC/在野判定必须识别否定（no PoC yet、no public exploit、not yet exploited 等）；无 PoC、无在野、未入 KEV 的高分漏洞只写日报。已撤回、未发布；相关 intel 记录打上 `alerted` 和 `alert_withdrawn` 防止重复触发。若之后出现真实 PoC 或入 KEV，再按规则告警。

- 2026-12-02：Movable Type CVE-2026-125615（CVSS 9.8 未认证 RCE，Six Apart/JPCERT 确认已被利用、未入 KEV）在 12-01 有 10 多条在野信号，却一直没有告警：小时轮对它的判定不稳定，而日报的 kev_check.py 只比对 KEV。已新增 `itw_check.py`（只统计单 CVE 帖、识别否定句，要求 ≥2 条在野信号 + CVSS≥9），日报轮必跑。12-02 日报轮已补发告警。
- 2026-12-02：日报轮重新拉时间线必须沿用 README 的窗口：6 个高频账号取 7 天，其余取 30 天。全部按 7 天取会让 @CISACyber 从 20/24 掉到 5/6、排到第 7，名次严重失真。
- 2026-12-02 03:20 Joomla CVE-2026-133347 误报（第三次同类）：CVSS 9.4 但 NVD 向量 PR:H（需高权限后台账号），@everycve 原文 "It isn't in CISA KEV" 被误判为 KEV 信号，无 PoC、无在野。教训：发告警前**硬性自检**——① 把 KEV/PoC/在野 信号所在原句再读一遍，出现 isn't / not / no / yet 等否定即视为否；② 用 NVD 向量核对 PR，PR:H 不算"未认证"；③ 三项利用状态全部为"否/未知"则只进日报。已撤回，不发布。
- 2026-12-02 18:13 Metabase CVE-2026-72898 误报：2026-08-11 就已入 KEV 的旧漏洞，因为出现新的勒索利用报道（Rhysida/CloudSEK）被当成新告警。教训：KEV dateAdded 早于 14 天的旧漏洞不发紧急情报，新的利用报道写进日报即可；hourly 脚本应在判定前检查 KEV dateAdded，以及近 3 天日报是否已收录。已加入 kev_reviewed.json。
- 2026-12-02 19:16（UTC+8）：重写小时轮脚本，五条硬性自检写进代码：跳过 kev_reviewed/已告警/近 3 天日报的 CVE；信号原句含否定算否；NVD 向量 PR:L/H 不算未认证且须 ≥9.0；KEV 以 CISA JSON 为准；KEV dateAdded 或 NVD published 超过 14 天的不发；中文查询额外要求强安全词，过滤『逻辑漏洞』类噪声；X 调用失败时不前移时间窗口。首轮即按 14 天规则拦下 CVE-2026-97631（2026-10-22 公开）。

- 2026-12-03 日报轮：@ToolsWatch、@ndayland、@EnclaveRadar 连续 3 天（12-01 至 12-03）高产（分别保留 26、26、117 条），核实存在后自动入榜（watch）。@ToolsWatch 首日即排第 3，主要靠 V/R 分项（23/25 漏洞帖），属自动化播报型账号；若之后机器人类账号长期占据前列，再向 Kevin 提议给此类账号的 V 分项设上限（评分公式属结构性改动，不自动执行）。
- 2026-12-03 日报轮：「中文漏洞」查询自 12-02 19:16 加入强安全词过滤后，保留从约 20/25 降到 1–4/25，噪声明显减少，属预期；若连续 3 天仍 ≤2/25 且每次都被截断，考虑改写为更窄的语句（如要求 CVE 编号）以节省额度。
- 2026-12-03 日报轮：Django4Shell CVE-2026-124827 在 X 上普遍被报为 CVSS 9.0（THN），但 CNA 评 8.8、需能提交 RasterField 数据（默认经 admin/ModelForm），无在野、无公开 PoC，只写日报不告警；媒体给出的 CVSS 不能替代 CNA/NVD 评分。

- 2026-12-04 日报轮：小时轮漏发 vBulletin2Shell CVE-2026-137330（9.8，PoC 12-01 公开，THN/VulnCheck 均确认）和 Veeam VSPC CVE-2026-58072/58073（加拿大 Cyber Centre 12-02 确认在野），因为脚本把媒体/CERT 的转述一律标「待核实」。教训：国家级 CERT（Cyber Centre、CCB、JPCERT 等）的在野声明与 CNA 公告引用的公开 PoC，均视为权威来源；日报轮须对过去 24 小时「CVSS≥9 且 ≥5 个来源提到 PoC/在野」的 CVE 逐个人工核实。
- 2026-12-04 日报轮：kev_check 扩到 14 天后扫出 3 个 11-20 入 KEV、CVSS 9.8 的未认证漏洞（vCenter CVE-2026-123890、Apache Roller CVE-2026-129448、Cisco Expressway CVE-2026-76466），合并为一份「KEV 补漏汇总」告警补发，避免逐条刷屏；同一批多条旧补漏用汇总格式。需认证的（MailAssure CVE-2026-134624）记入 kev_reviewed。
- 2026-12-04 日报轮：多 CVE 汇总帖会让 intel 里无关 CVE 被连带打上 alerted（如 123890/129448 曾因一条 18-CVE 汇总帖被标记），不能用 intel 的 alerted 标记代替告警文件判断「已告警」，以 reports/alerts 与 published/reports/alerts 为准。

- 2026-12-05：小时脚本把 PR:L 的 PingIDM CVE-2026-80325/80326（KEV 新收录）也排进了紧急队列，违反硬规则③，已由父会话拦下，改为写进日报的 KEV 段落；同一批里 Azure APIM CVE-2026-139934 的告警把「在野利用」写成未核实，但它已被收录 KEV。规则：被 KEV 收录就等于在野利用已确认，生成告警时必须写「已确认（CISA KEV）」；入队前要先检查 PR:N。被拒的文件放到 /workspace/vuln-intel/rejected/，不要留在 publish-queue 里（133324 曾经滞留在队列中）。

- 2026-12-05 日报轮：漏发 JetBrains TeamCity CVE-2026-136858（9.1 未认证认证绕过；watchTowr 12-03 在 Mastodon/官网称观测到在野利用，BleepingComputer、SecurityWeek 跟进）。原因：evidence.py/itw_check.py 只看 X 帖，watchTowr 原始声明不在 X 上，X 上只有个人账号转述。教训：日报轮对过去 24 小时「CVSS≥9、未认证、有任何在野/PoC 信号」的 CVE 必须网页搜索核实（媒体/研究机构官网算权威来源），不能只信 itw_check 的 OK。已补发告警。
- 2026-12-05 日报轮：CODESYS CVE-2026-127148（PLC2Shell，9.8 未认证 RCE）GitHub 已有第三方 PoC 仓库（0 星，自称含网络 RCE 链），发现者 Limes Security 刻意不公开细节；仅凭第三方仓库与自动账号不算「≥2 家权威来源确认 PoC」，只写日报、持续跟踪；若 CERT@VDE/CISA ICS 或主流媒体确认 PoC 可用或出现在野，立即告警。
- 2026-12-05 日报轮：CVE 机器人 V 封顶首次生效，@cvedotnow 2→6、@ToolsWatch 4→8、@CVEnew 6→11、@ndayland 11→24，前 5 改由 CISA/研究员/CERT/厂商团队占据，符合预期。

- 2026-12-05 10:05：Kevin 同意把「中文漏洞」查询改窄：必须带 CVE-2026 编号（另加「复现」一词），改在 keywords.json，小时轮读取该文件，无需改脚本。12-02 至 12-05 每轮仅保留 0–2/25 且被截断。观察 3 天：若保留率仍低于 30%，或扫描数降到每轮 0–1 条，再调整（例如加入 CVE-2025）。

- 2026-12-06 日报轮：VulnCheck 12-04 博客称 OpenEMR 8 个 CVE（以 CVE-2026-124469 SQL 注入、124450/124490/124446 FaxSMS 任意文件读写为主）自 11-09 起被蜜罐捕获在野利用，攻击者偷数据库凭证、植入 webshell，但没有一个进 CISA KEV；X 上只有 THN 的转述，evidence.py/itw_check.py 都没命中。核实：主要利用的是需登录的漏洞，NVD 本轮查不到 CVSS 数据，又是少数行为者的定向利用，不满足「CVSS≥9 或未认证 RCE/认证绕过」，只写日报。教训：「不在 CISA KEV」不等于未被利用；日报轮网页核实时加查 VulnCheck KEV/博客，若其中有 CVSS≥9 且未认证的条目，按 Severity rules 的（b）条处理（VulnCheck 本就在权威名单内）。
- 2026-12-06 日报轮：MCPJungle CVE-2026-145359（9.2，未初始化实例的 /init 未认证即可拿管理员 token 并执行命令）GitHub 有第三方 PoC（Teycir/mcpjungle-init-rce），暂无修复版本；属小众 MCP 网关、只有第三方 PoC，按 CODESYS 先例只写日报、持续跟踪。

- 2026-12-07 日报轮：小时脚本按「连续 3 轮零收获」把「提权/沙箱逃逸」「研究/根因」标成待改写，但 24 小时合计分别保留 5 条、约 11 条。连续第二天出现这种夜间误判：改写判断一律按 24 小时合计（≥3 天合计为 0 才改写），日报轮负责更正标注。
- 2026-12-07 日报轮：X 帖（@chenYijl）称 SonicWall CVE-2026-19868 于 12-05 入 KEV，CISA KEV JSON 显示 dateAdded 为 2026-11-06，是旧条目；中文转述帖的 KEV 日期必须对照 JSON。
- 2026-12-07 日报轮：Shibboleth SP/OpenSAML CVE-2026-145755（9.1、未认证、ECP 默认开启）、LiteLLM CVE-2026-145672（10.0 未认证文件读取）均经网页核实无 PoC、无在野（Ostorlab 明确写 no public PoC），只写日报；若出现公开 PoC 或在野报道，立即按 Severity rules 告警。@cvedotnow 在 V 封顶后仍升到第 3（主要靠 E），若连续 3 天进前 3，再向 Kevin 提议是否调整机器人账号 E 分项（结构性改动，不自动执行）。

- 2026-12-08 日报轮：Exchange OWA CVE-2026-145693 在 24 小时内占 232 条保留（215 个来源），多为转述，挤占日报素材且没有新信息。某 CVE 已告警后，小时轮对它只保留权威来源（厂商、CERT、名单内媒体）或带新事实（补丁、PoC、新利用）的帖子；本条是做法建议，待在小时脚本中实现。
- 2026-12-08 日报轮：Queries 表的「上次收获」停在 12-07 21:18，小时脚本没有回写该表；已由日报轮按 Run log 改为 24 小时合计。今后每个日报轮都按同样方式刷新。
- 2026-12-08 日报轮：TeamViewer CVE-2026-125690（CVSS 10.0、未认证 RCE 链）经厂商公告 TV-2026-1017 核实，无在野、无公开 PoC，不达告警标准，只写日报；若出现 PoC 或在野报道，立即按 Severity rules 告警。AD CVE-2026-118148 已有公开 PoC（GitHub Dannners/CVE-2026-118148_POC），但需要已有的委派写权限、非未认证，也不达告警标准。@cvedotnow 由第 3 回落到第 7，12-07 提出的「连续 3 天进前 3 再提议调整 E 分项」条件不成立，暂不提议。

- 2026-12-08 日报轮：Apache Submarine CVE-2026-129817（9.8、未认证 RCE）自 10-05 起就有 ZSL-2026-6007 公开利用步骤，但 12-06 日报只写了「认证绕过、无补丁」，漏写了 PoC；按「近 3 天日报已出现不补发」规则没有发紧急情报。日报收录 CVSS≥9 的未认证漏洞时，必须查一次公开 PoC（Packet Storm、ZSL、GitHub、exploit-intel）。已向 Kevin 提议：之后才核实到的 PoC 或在野证据可以补发告警，待批准。

- 2026-12-09 日报轮：NemesIIS CVE-2026-142748（.NET Framework/IIS，CVSS 9.8，默认配置下未认证单请求 RCE）是本轮最接近告警线的漏洞，但 Searchlight Cyber 暂不公开技术细节，GitHub 上唯一的仓库 corelight/cve-2026-142748 只是检测规则，watchTowr FAQ 称暂无在野利用，所以只写日报。它已满足「CVSS≥9、未认证 RCE、广泛部署」，一旦出现公开 PoC、在野利用或入 KEV，应立即告警，不受「近 3 天日报已出现」限制（12-08 提议仍待 Kevin 批准，本条先按此建议跟踪）。
- 2026-12-09 日报轮：Patch Tuesday 当天 BleepingComputer 称 Exchange CVE-2026-145693 已在本月更新中修复，而微软 Exchange 团队博客、CERT-EU、SecurityWeek 都写明仍无正式补丁。补丁状态以厂商原文为准，媒体说法相互矛盾时写明分歧。
- 2026-12-09 日报轮：Jira Data Center CVE-2026-21606/21607（8.7，未认证任意文件读取）有公开 PoC（dinosn/CVE-2026-21606），12-02 起有探测，但 CVSS<9 且非 RCE/认证绕过，只写日报。
- 2026-12-09 日报轮：12-09 00:17 小时脚本又把 PR:L 的 Gogs CVE-2026-82401 排进告警队列（第三次同类，已拦下）。小时脚本属于另一个例行任务，日报轮不能改；已作为待办提给 Kevin：在小时脚本生成告警文件前强制执行 PR:N 检查。

- 2026-12-10 日报轮：NemesIIS CVE-2026-142748 于 12-09 入 KEV（forensicTriage=Yes），Huntress 观测到 1,579 台以上服务器被利用，VulnCheck 已公开 PoC，但小时轮 02:21 只告警了同批 KEV 的 F5、Cisco，漏掉了 NemesIIS；itw_check 也是 OK。原因很可能是「近 3 天日报已收录则跳过」：12-09 日报写过它（当时未达告警线）。日报轮已补发紧急情报。教训：日报收录时未达告警线、之后利用状态升级（新入 KEV、在野或公开 PoC）的 CVE，不受「近 3 天日报已出现」限制，必须告警；这正是 12-08 提议的规则，再次请 Kevin 批准并在小时脚本与 evidence.py 中实现。
- 2026-12-10 日报轮：kev_check.py 在 shell 中因 NVD 逐条请求（每条 sleep 6 秒）超时、没有输出，本轮改为在 box 上直接拉 CISA KEV JSON 人工比对（目录 2026.12.09，12-09 新增 6 条：.NET CVE-2026-142748、F5 145717/144435、Cisco 131530、Linux 内核 52910、WhatsApp 23871）。日报轮跑 kev_check 时应放到后台（block_until_ms 0）或加大超时。
- 2026-12-10 日报轮：iis2bleed CVE-2026-145705（http.sys HTTP/2 越界读，未认证，微软评 7.5）已有公开 PoC（GitHub caveeroo/IIS2BLEED、Ibonok/CVE-2026-145705-Poc），可泄露 web.config 中的 machineKey 并进一步执行命令；按 CVSS<9、微软定性为信息泄露，只写日报重点跟踪；若出现在野利用或入 KEV，按「未认证 RCE、广泛部署」立即告警。

- 2026-12-11 日报轮：Apache httpd h2oodwink CVE-2026-137827（Apache 评严重，X 上多处称 9.8，未认证 RCE）striga 12-10 公开完整分析，GitHub striga-ai/CVE-2026-137827 只是崩溃复现器；触发需要 HostnameLookups、Require host 等反查客户端主机名的配置（非默认），所以只写日报。若出现可用 RCE 利用或在野报道，按 Severity rules 立即告警。
- 2026-12-11 日报轮：Ivanti ITSM CVE-2026-126124（CVSS 10，未认证反序列化 RCE）：Previdian 蜜罐捕获 1 次利用尝试，但无法确定针对的是它还是 9 月的 CVE-2026-12744/12745，SecurityWeek 也称未见其他利用报告。归因未确定的蜜罐尝试不算「已确认在野」，只写日报；若 Ivanti、CISA 或第二家权威机构确认，立即告警。
- 2026-12-11 日报轮：kev_check.py 用 nohup 放后台跑，几分钟内输出 OK（目录 2026.12.10），12-10 日报的超时问题按此解决。X 的 get_users_by_usernames 现在要求 usernames 为数组，返回键是 data 而不是 users；日报脚本已按此改（.d1211_score.py）。
- 2026-12-11 日报轮补记：Fortinet CVE-2026-147577 的紧急情报晚了约 16 小时（12-10 07:21 X 上已出现，23:22 才发出）。小时轮从 07:21 起就给相关 intel 记录打上 alerted=true，但没有写出告警文件，之后每轮都把它当成已告警跳过。12-04 已定「以 reports/alerts 与 published/reports/alerts 的告警文件为准」，但小时脚本仍在依赖 alerted 标记。提议（待 Kevin 确认，未改小时脚本）：只有告警文件实际写入后才打 alerted；日报轮的 KEV 交叉核对也要比对告警文件，而不只看 alerted。另：12-11 05:20 小时轮生成的微软 IIS CVE-2026-105519 告警草稿仍带「提交前请复核」，利用状态写未知，缓解只是 CISA 通用文字，父轮按微软 CVRF 与 CISA 原文重写后发布。

- 2026-12-12 日报轮：Vite CVE-2026-140097 的紧急情报又晚了约 21 小时。Unit 42 官方账号 12-11 08:15 就发帖确认在野利用，但按规则只算 1 家权威机构；CISA 12-11 将其列入 KEV（小时轮没有对照 KEV JSON）；12-12 01:21 The Hacker News 报道后，小时轮给 intel 打上 alerted=true，但告警文件到 05:23 才写出、05:25 才发。这是继 12-10 Fortinet 之后第二次出现「先打 alerted、后写文件」，已写入 Quality rubric 第 9 条。仍请 Kevin 确认两项小时脚本改动：只有告警文件写入后才打 alerted；小时轮接入 CISA KEV JSON 比对。
- 2026-12-12 日报轮：IIS2Bleed CVE-2026-145705（7.5）：Previdian 蜜罐记录到 7 个 IP 的 61 次尝试，自称「与扫描一致，未确认成功利用」（The Hacker News 12-11 报道）。扫描或探测不算「已确认在野」，只写日报；若微软、CISA 或第二家权威机构确认成功利用，或列入 KEV，按「未认证、可导致 RCE、广泛部署」立即告警。Citrix NetScaler CTX697390（CVE-2026-141111/141112/141113 等，9.3，未认证，可能 RCE）厂商与 The Hacker News 都称暂无利用，同样只写日报并重点跟踪。

- 2026-12-13 日报轮：Magnolia CMS CVE-2026-141170（9.8，PR:N，未认证模板注入 RCE）12-11 被 ENISA 欧盟 KEV 列为已被利用（报告方为供应商），CISA KEV 未收录；小时轮、kev_check、itw_check 都只看 CISA KEV 和 X 帖，没有发现，晚了约 1 天，日报轮按 Severity rules（a）补发告警。教训：「不在 CISA KEV」不等于未被利用（同 12-06 VulnCheck/OpenEMR）；日报轮网页核实时对过去 24 小时 CVSS≥9、未认证的 CVE 加查 EUVD（euvd.enisa.europa.eu，Exploitation Status 中的 EU KEV 行）。HestiaCP CVE-2026-84976（9.8）、JetAppointment CVE-2026-144346（9.8，仅第三方 PoC、需 gadget 链）只写日报。

- 2026-12-14 日报轮：Citrix NetScaler SVM CVE-2026-141110（CVSS v4 9.4，AV:A，PR:N，认证绕过）12-13 由 @Dinosn 在 GitHub 公开「未认证命令执行」PoC，自称在 14.1-72.57 和 14.1-73.66 上验证，但写明「厂商未确认对应该 CVE」，而 73.66 高于官方修复版 14.1-73.64；evidence.py 因无权威机构确认判为未核实。按 Severity rules 严格看满足「CVSS≥9 + 公开 PoC」，但 PoC 归属未确认、需相邻网络访问管理口，本轮只写日报重点跟踪，作为判断请 Kevin 复核；若 Citrix、CISA 或第二家权威机构确认该 PoC 可用，或出现在野利用，立即告警。另：X 上多帖称 LiteLLM CVE-2026-40217 已入 CISA KEV，但 CISA KEV JSON（2026.12.11）未收录（GCVE 的 KEV 库有条目），KEV 状态继续只以 CISA JSON 为准。

- 2026-12-15 日报轮：IIS2Bleed CVE-2026-145705（7.5，信息泄露）：Etherscan 12-14 官方状态页称「排查 NemesIIS 与 IIS2Bleed 时发现部分服务器被利用」，但未说明利用的是哪一个；微软 MSRC 仍为 E:U（未证实利用）、影响为信息泄露。按 12-12 的规则，「受害方笼统表述 + 媒体转述」不算第二家权威机构确认 IIS2Bleed 被成功利用，本轮不告警，作为判断请 Kevin 复核；NemesIIS 已于 12-10 告警。另：FortiWeb CVE-2026-142383（9.8，未认证认证绕过）只有 PT dbugs 与自称「作者未核实」的帖子提到 PoC，Fortinet 标「Known Exploited: No」；FusionPBX CVE-2026-151154（9.8）只有 Ostorlab 的「差分 PoC 实验环境」，不是公开可用利用代码。两条都只写日报重点跟踪；若厂商、CISA 或第二家权威机构确认可用 PoC 或在野利用，立即告警。

- 2026-12-16 日报轮：两条应告警条目都被小时轮漏掉，由日报轮补发。① Citrix NetScaler SVM CVE-2026-141110：12-14 判断时只有归属未确认的公开 PoC；12-15 Defused Cyber 报告在野利用（运行公开 PoC），THN 跟进报道，此时满足「CVSS≥9 + 公开 PoC + 研究机构报告在野」，但 evidence.py 名单里没有 Defused Cyber，THN 帖又不含「exploited」类关键词，所以没触发。处理：把 DefusedCyber 列为 trial 来源，建议 Kevin 确认是否把 Defused Cyber 加入 evidence.py 的权威研究机构名单。② XTENTO PDF Customizer XT-SA-2026-01 没有 CVE 编号，kev_check/itw_check 都按 CVE 比对，结构上覆盖不到；CCB（国家级 CERT）标了 #ActivelyExploited。教训：日报轮核对时要再扫一遍过去 24 小时国家级 CERT 账号（CCBalert、CISACyber 等）里「ActivelyExploited / actively exploited」且无 CVE 的帖子。

- 2026-12-17 日报轮：Fortinet FortiWeb CVE-2026-142383（NVD 12-09 公开、CVSS 9.8、PR:N）12-16 同时满足「KEV 收录 + LAVA 报告在野 + 公开 PoC」，小时轮却没生成告警，反而为同批 KEV 里公开超过 14 天的旧漏洞（CVE-2024-38474、CVE-2022-0342 等 8 条）生成草稿、全部被拦下；FortiWeb 由日报轮 kev_check.py 发现后补发。原因推测：12-16 一次新增 22 个 KEV，小时轮「CISA KEV」查询连续截断（25/25），候选按帖子顺序而非「公开 ≤14 天 + PR:N」优先排序。教训：KEV 大批量更新时，小时轮应直接用 CISA KEV JSON 对照（即 Open questions 里「小时轮接入 kev_check.py」一项，建议 Kevin 批准），并先按公开日期过滤再生成草稿。另把 LAVA（lava.security 博客）列为网页 trial 来源。

- 2026-12-18 日报轮：小时轮 Run log 的「紧急情报」字段记的是脚本生成的告警草稿，而不是已发出的告警。02:14 那行写了「紧急情报：CVE-2026-154269、CVE-2026-151754」，但 Drupal CVE-2026-154269 被父会话拦下（未认证信息泄露、无 NVD CVSS，不达严重性门槛，已记入 kev_reviewed 与 rejected/），实际只发了 Barracuda。教训：日报统计「过去 24 小时发出的紧急情报」必须以 reports/alerts 下的文件和对话中实际发出的消息为准，再扣掉 rejected/ 与 kev_reviewed 中当天判定不发的条目；建议（待 Kevin 批准）小时轮脚本把该字段改名为「告警草稿」。
- 2026-12-19 06:00（UTC+8）：12-18 21:15 与 22:18 连续两轮小时收集因 X 速率限制返回 0/0，导致 23:15 恢复后 5 组查询触及单次 25 条上限被截断，05:17「在野利用」也再次触顶（23/25）。后续日报与小时轮需留意限流恢复后的突发截断，避免高噪声转述占满配额；本轮已按 69 个账号最新时间线重算评分并更新 8 类查询 24 小时收获。
- 2026-12-21 日报轮：过去 24 小时 24 轮小时脚本累计保留 394 条，日志无限流失败；「提权/沙箱逃逸」14 轮、「研究/根因」11 轮、「0day/零日」9 轮单小时零收获，日累计仍有 14/15/23 条，暂不改写。日报轮一次并发拉取 24 个账号时间线时，因同一分钟已有 11 次搜索调用而触发每分钟 30 次上限，后续 50 个账号被跳过；改为每分钟不超过约 25 次、失败账号下一分钟补拉后全部完成。日报轮批量拉时间线应先确认当分钟剩余额度。
- 2026-12-22 日报轮：补发 2 条紧急情报。① Quantum CatDV CVE-2026-156441（9.1，PR:N，厂商确认事件中被利用）：@CCBalert 帖写的是话题标签「#ActivelyExploited」，evidence.py 的在野关键词要求「actively exploited」中间有空格，未识别，itw_check 因此为 OK；日报轮人工对照厂商公告、CVE 记录与 CCB 预警后补发。建议（待 Kevin 确认）evidence.py 匹配前把话题标签中的驼峰拆开。② Mitel CVE-2026-155111（12-18 入 KEV，NVD 9.8 / Mitel 8.1，PR:N）：今日 kev_check 列出，因为 NVD 在 12-21 22:52（北京时间）才补充 9.8，此前最高分是厂商 8.1，低于 kev_check 的 9.0 门槛。该 CVE 已在 12-19 日报的 KEV 新增中列出，利用状态没有升级，发布前复核撤回单独告警，并记入 kev_reviewed.json。另：否定识别把「No password or MFA, public PoC out」「A public PoC is out and attacks are suspected, not confirmed」误判为「无 PoC」（Keycloak CVE-2026-127227，PR:L，本就不告警），后续核对 PoC 否定时应看否定词是否修饰 PoC 本身。
- 2026-12-23 日报轮：补发 1 条无 CVE 的紧急情报——Nu HTML Checker（W3C HTML 验证器）`GHSA-h42g-x9f9-rgvr`（CVSS 9.8，未认证 RCE，W3C 官方博客与 The Hacker News 双重确认 12-19 已在野利用攻破 W3C 内网）。`itw_check.py` / `evidence.py` 仅按 `CVE-*` 聚合，未能自动检出 `GHSA-*` 条目；建议（待 Kevin 确认）扩展 `evidence.py` 支持按 `GHSA-*` 聚合核查。另：过去 24 小时 24 轮小时脚本保留 808 条，22:22（UTC+8）出现 1 轮 X 限流（0/0）、14:12 出现 1 次 NVD 查询失败；日报轮分 3 批按分钟边界拉取 69 个账号时间线，0 错误无限流。
- **2026-12-24 日报轮（厂商公告二次核查补发 Trellix HX CVE-2026-13403）**：`kev_check.py`（KEV 2026.12.23）与 `itw_check.py` 均返回 OK，但人工复核过去 24 小时高危 CVE 时发现 Trellix HX Console 未认证 RCE 零日 CVE-2026-13403（CVSS 4.0 10.0）已由 Trellix 官方安全公告确认在野利用（同批修复 CVE-2026-107105、CVE-2026-107101）。漏报原因：尚未入 CISA KEV，且 X 上多条权威报道帖仅提产品名+零日而未写 CVE 编号，导致脚本按 CVE 聚合时权威计数不足。日报轮补发 `reports/alerts/2026-12-24-CVE-2026-13403.md`，后续日报轮应对所有 CVSS≥9.5 且出现「zero-day / 在野」字样的未入 KEV 条目直接核查厂商官方公告。同时确认刷新账号时间线时须采用「合并最新 25 条原创帖」口径，避免 7 天硬截断造成低频权威账号失真。
- 2026-12-29：日报轮补发 1 条小时轮漏掉的紧急情报（HaloPSA Halo2Shell）；Systancia CVE-2026-145722 草稿复核后撤回。HaloPSA Halo2Shell 无 CVE 编号，不进 CVE 维度判断；Systancia CyberElements CVE-2026-145722 的在野利用只写在 NVD 的 CNA 描述和 CVSS 4.0 E:A 中，itw_check 未识别。日报轮须单独扫描「无 CVE 但有公开利用链 + 厂商确认」的条目（按产品/代号聚合）；itw_check 应把 NVD 描述中的 exploited in the wild 与 CVSS 4.0 E:A 视为在野信号（待改脚本）。
- 2026-12-29：日报轮时间线抓取必须沿用 README 的窗口（高频账号 7 天，其余 30 天，未取满 25 条的账号按 30 天补抓）；只用 7 天会让低频账号评分大幅失真（如 msftsecresponse 4→27）。

- 2026-12-30 日报轮：12-30 03:20 小时轮 Run log 记了 3 条「紧急情报」（CVE-2026-149358、CVE-2020-15175、CVE-2026-161211），实际 3 份都在 rejected/，并非已发出；再次确认日报只按 reports/alerts 文件统计，并同时检查 rejected/ 与 kev_reviewed.json。建议小时轮写入告警文件后再记录已发出，未改小时脚本。
- 2026-12-30 日报轮：PaperCut NG/MF 12-29 分配 CVE 并确认在野 RCE 链后，CCB 使用 #ActivelyExploited 标签，itw_check 仍返回 OK；厂商预先通知的漏洞，在公布 CVE 当天必须按产品名重扫并复判。GLPI GenericObject CVE-2026-52728 自身 CVSS 8.9、PR:H，但 CISA KEV 描述写明已串联成未认证 RCE；kev_check.py 只按 CVSS≥9 筛选，日报轮需人工读近 14 天所有新 KEV 的 shortDescription。UI-TARS CVE-2026-81735 虽是新披露在野利用，但 CVE 于 2026-08 公开；GLPI 厂商公告于 2026-07 公开且单个漏洞为 PR:H。按小时轮规则，这两条草稿复核后撤回，只写日报。小时轮与日报轮均以硬性自检为准：漏洞公开超过 14 天的，即使出现新的利用报道也只写日报。
- 2026-12-30 日报轮：X 实际返回的限额是每分钟 15 次（低于 README 的 30 次），且其他任务会同时使用；额度只出现在调用结果旁的提示中，代码内读不到。因此每分钟先发 1 次探测，再按「剩余 − 2」发下一批。非高频账号已直接按 30 天拉取时，不必再重复补抓；只有从 7 天扩大到 30 天的高频账号需要补抓（本次仅 ProjectZeroBugs）。
- 2026-12-31 日报轮：KEV 新增的 VMware vCenter CVE-2026-149566 需管理员权限、CVSS 7.2，只写日报；Trellix HX Console 三个 KEV 条目已被 12-24 的 CVE-2026-13403 告警文件覆盖，kev_check 正确返回 OK。ConfusedTCP 的「PoC 已公开」只来自自动播报账号，按规则不计入证据。时间线首次只按 7 天抓取导致 40 个账号空时间线，已补抓并写入 Rubric 第 10 条。
- 2027-01-01：HaloPSA Halo2Shell 在 12-29 以「暂无 CVE」告警，12-31 获 CVE-2026-160777 并入 KEV，kev_check 因告警文件里没有该编号而再次提示。凡是无 CVE 告警的漏洞，之后拿到 CVE 时，日报轮把 CVE 记入 kev_reviewed.json 并注明对应告警文件，不重复告警。另外，日报轮时间线按 Rubric 第 10 条执行：高频账号先取 7 天，取不满 25 条再扩到 30 天；其余账号直接取 30 天，不必重复补抓。

## Open questions

- 建议小时轮脚本修正 CVSS 解析（跳过 CVSS 3.1/4.0 版本号），并对所有正向在野利用信号回查官方 CVE 评分（2027-01-02 Meteor 漏发）：待 Kevin 确认。
- Kevin 自己的补充账号名单尚未提供。
- Trend/watchTowr 官方 X 账号在本次核验中未找到（`watchtowrcom` 不存在，`watchTowr` 指向无关账号）。
- 小时轮脚本是否接入 ENISA 欧盟 KEV（EUVD exploited）比对，避免再漏掉只在欧盟 KEV 中列为被利用的条目（12-13 Magnolia）：待 Kevin 确认。
- 小时轮脚本是否接入 kev_check.py（每轮多约 0–10 次 NVD 请求）：待 Kevin 确认。
- @DarkWebInformer：12-03 回升到第 15，降级提议关闭。
- 是否给自动化播报型账号（CVE 机器人）的 V 分项设上限，避免其挤占前列：2026-12-04 Kevin 批准，V 封顶 0.60。见 Scoring 与 `score.py`。
- 小时轮脚本是否把「≥2 家权威来源明确提到 PoC 已公开/在野利用」自动视为已核实：2026-12-04 Kevin 批准，并纳入「国家级 CERT 声明（1 家即可）」；见 Severity rules 与 `evidence.py`。
- @everycve：12-01 至 12-04 连续 4 天产出，但账号很新（4 粉丝），暂留候选，再观察一周。
## Run log

- 2027-01-01 09:17（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 11：x.searchPostsAll() input doesn't fit SearchPostsAllInput: - input["post.fields"][2] must be one of "article", "article_title", "attachments", "card_uri", "commu），新增保留 0 条；收获：账号组1 0/0，账号组2 0/0，账号组3 0/0，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 09:19（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 11：Skipped "search_posts_all" on "x". This connector already returned a rate-limit error earlier in this cell, so calls to "x" are skipped for the rest of this cel），新增保留 0 条；收获：账号组1 0/0，账号组2 0/0，账号组3 0/0，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 09:21（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 47 条；收获：账号组1 4/6，账号组2 0/4，账号组3 6/7，在野利用 7/11，0day/零日 3/3，RCE 2/5，PoC 1/2，CISA KEV 16/20，提权/沙箱逃逸 1/2，中文漏洞 6/6，研究/根因 1/2；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 10:17（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 15 条；收获：账号组1 0/1，账号组2 0/0，账号组3 3/5，在野利用 5/5，0day/零日 3/4，RCE 1/1，PoC 1/1，CISA KEV 1/1，提权/沙箱逃逸 0/1，中文漏洞 1/3，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 11:12（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 9 条；收获：账号组1 0/0，账号组2 0/2，账号组3 1/2，在野利用 2/2，0day/零日 1/1，RCE 0/0，PoC 1/1，CISA KEV 2/2，提权/沙箱逃逸 1/1，中文漏洞 1/1，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 12:15（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 17 条；收获：账号组1 0/1，账号组2 0/2，账号组3 5/5，在野利用 1/1，0day/零日 1/1，RCE 1/1，PoC 0/1，CISA KEV 6/6，提权/沙箱逃逸 0/0，中文漏洞 2/2，研究/根因 1/1；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 13:14（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 13 条；收获：账号组1 0/0，账号组2 0/2，账号组3 0/1，在野利用 4/4，0day/零日 1/2，RCE 0/0，PoC 0/0，CISA KEV 4/4，提权/沙箱逃逸 0/0，中文漏洞 3/3，研究/根因 1/1；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 14:17（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 26 条；收获：账号组1 1/1，账号组2 0/3，账号组3 2/2，在野利用 8/8，0day/零日 2/3，RCE 1/1，PoC 2/2，CISA KEV 8/9，提权/沙箱逃逸 0/1，中文漏洞 0/0，研究/根因 2/3；evidence.py/KEV 候选 1；紧急情报：无。
- 2027-01-01 15:16（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 9：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 4 条；收获：账号组1 3/4，账号组2 1/4，账号组3 0/0，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 16:16（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 8：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 9 条；收获：账号组1 3/9，账号组2 1/9，账号组3 5/7，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 17:13（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 43 条；收获：账号组1 0/9，账号组2 0/15，账号组3 3/10，在野利用 9/9，0day/零日 3/4，RCE 4/7，PoC 1/2，CISA KEV 13/16，提权/沙箱逃逸 2/2，中文漏洞 5/6，研究/根因 3/4；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 18:12（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 16 条；收获：账号组1 0/0，账号组2 1/1，账号组3 0/0，在野利用 2/4，0day/零日 0/1，RCE 1/1，PoC 1/2，CISA KEV 9/10，提权/沙箱逃逸 0/2，中文漏洞 0/1，研究/根因 2/3；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 19:18（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 10 条；收获：账号组1 0/1，账号组2 0/2，账号组3 2/2，在野利用 4/4，0day/零日 1/1，RCE 1/2，PoC 0/1，CISA KEV 1/2，提权/沙箱逃逸 0/0，中文漏洞 0/1，研究/根因 1/2；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 20:17（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 6：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 7 条；收获：账号组1 1/2，账号组2 0/0，账号组3 2/2，在野利用 4/5，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 21:23（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 10：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 0 条；收获：账号组1 0/3，账号组2 0/0，账号组3 0/0，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 22:19（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 11：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 0 条；收获：账号组1 0/0，账号组2 0/0，账号组3 0/0，在野利用 0/0，0day/零日 0/0，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-01 23:24（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 6：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 29 条；收获：账号组1 1/10，账号组2 1/5，账号组3 8/13，在野利用 16/21，0day/零日 3/5，RCE 0/0，PoC 0/0，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 00:22（UTC+8）：小时轮（脚本）。11 次 X 调用（失败 4：Grok Bot's shared X access is temporarily rate-limited by outbound pacing, so this call returned no data and used no X read. This is not the user's X read limit），新增保留 21 条；收获：账号组1 1/12，账号组2 0/6，账号组3 3/18，在野利用 5/25，0day/零日 0/5，RCE 6/9，PoC 6/7，CISA KEV 0/0，提权/沙箱逃逸 0/0，中文漏洞 0/0，研究/根因 0/0；截断：在野利用；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 01:15（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 47 条；收获：账号组1 0/15，账号组2 0/8，账号组3 2/22，在野利用 3/18，0day/零日 0/7，RCE 4/13，PoC 0/7，CISA KEV 17/20，提权/沙箱逃逸 0/1，中文漏洞 10/12，研究/根因 11/12；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 02:17（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 26 条；收获：账号组1 7/8，账号组2 0/0，账号组3 5/6，在野利用 2/4，0day/零日 2/4，RCE 3/3，PoC 2/2，CISA KEV 3/7，提权/沙箱逃逸 0/0，中文漏洞 1/2，研究/根因 1/1；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 03:16（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 14 条；收获：账号组1 3/3，账号组2 0/0，账号组3 3/4，在野利用 4/4，0day/零日 2/3，RCE 1/1，PoC 0/0，CISA KEV 0/1，提权/沙箱逃逸 0/1，中文漏洞 0/0，研究/根因 1/1；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 04:14（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 17 条；收获：账号组1 0/0，账号组2 0/0，账号组3 11/12，在野利用 3/6，0day/零日 0/1，RCE 1/4，PoC 0/0，CISA KEV 0/2，提权/沙箱逃逸 1/1，中文漏洞 1/1，研究/根因 0/0；evidence.py/KEV 候选 0；紧急情报：无。
- 2027-01-02 05:20（UTC+8）：小时轮（脚本）。11 次 X 调用，新增保留 11 条；收获：账号组1 1/1，账号组2 0/1，账号组3 2/3，在野利用 2/2，0day/零日 1/1，RCE 1/1，PoC 2/2，CISA KEV 1/1，提权/沙箱逃逸 0/0，中文漏洞 1/1，研究/根因 0/0；evidence.py/KEV 候选 1；紧急情报：无。
- 2027-01-02 06:00（UTC+8）：日报轮。81 次 X 调用（资料 1 + 时间线 70 + ProjectZeroBugs 30 天补抓 1 + 搜索 8 + 候选核实 1），无失败；空时间线 20（上轮 20）；重新评分，前 5 为 CISACyber、0xor0ne、CCBalert、msftsecresponse、TheHackersNews，无新账号；kev_check、itw_check、evidence 均 OK；人工复核补发 CVE-2026-162163；日报 reports/daily/2027-01-02.md。
