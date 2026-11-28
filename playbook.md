# 漏洞情报自进化 Playbook

这份文件记录「怎么收集、怎么判断、怎么变得更好」。每小时和每天的运行会读取它、按它执行，再根据效果改写它（Mission、用户钉住的来源和规则除外）。

## Mission
（Kevin 指定，未经他同意不改）
为 Kevin 持续追踪 X 与网络上的安全研究员和漏洞情报，每小时收集、每天北京时间 06:00 出日报、超危漏洞即时发紧急情报。全文简体中文。发布目标：公开仓库 [binary-1024/vul-intel-news](https://github.com/binary-1024/vul-intel-news)。

## Quality rubric
1. 每一条具体说法都附来源 URL；没有来源的不写进日报或紧急情报。
2. 不编造 CVE 编号、CVSS 分数、受影响版本、账号或引文；未知就写「未知」。
3. 紧急情报必须有至少一个权威或独立的第二来源，同一 CVE 只告警一次。
4. 日报突出在野利用、KEV 新增和公开 PoC，而不是重复罗列所有 CVE 播报。
5. 新候选账号必须先核实确实存在、并且反复发布漏洞相关内容，才能从 trial 升到 watch 或写入 `accounts.json`。
6. 用户钉住的来源、规则和 Mission 不得自动删除；结构性大改只作为建议提出。
7. 文件保持精简：优先替换过时内容，而不是一味加长。Run log 保留约 24 条近期记录。

## Sources

级别说明：`core` 每小时必查；`watch` 每小时或按额度轮询；`trial` 为关键词搜索新发现、尚未入榜的候选；连续约 2 周无产出可降级，非钉住的 trial 约 4 周无产出可剔除。`pinned` 仅在用户明确要求后使用。

| 来源 | 类型 | 级别 | 上次有用日期 | 备注 |
|---|---|---|---|---|
| @CISACyber | X 账号 | core | 2026-11-28 | 威胁情报/在野利用，评分 94.8，种子账号；本窗口有漏洞相关原创帖 |
| @CVEnew | X 账号 | core | 2026-11-28 | CVE/漏洞情报机器人，评分 71.9，种子账号；本窗口有漏洞相关原创帖 |
| @ProjectZeroBugs | X 账号 | core | 2026-11-26 | CVE/漏洞情报机器人，评分 66.7，种子账号；本窗口有漏洞相关原创帖 |
| @thezdi | X 账号 | core | 2026-11-19 | CVE/漏洞情报机器人，评分 44.5，种子账号；本窗口有漏洞相关原创帖 |
| @GreyNoiseIO | X 账号 | core | 2026-11-18 | 威胁情报/在野利用，评分 56.0，种子账号；本窗口有漏洞相关原创帖 |
| @cyb3rops | X 账号 | core | 2026-11-20 | 威胁情报/在野利用，评分 60.5，种子账号；本窗口有漏洞相关原创帖 |
| @rapid7 | X 账号 | core | 2026-11-25 | 厂商安全团队/红队，评分 63.2，种子账号；本窗口有漏洞相关原创帖 |
| @msftsecresponse | X 账号 | core | 2026-11-11 | 厂商安全团队/红队，评分 53.6，种子账号；本窗口有漏洞相关原创帖 |
| @TheHackersNews | X 账号 | core | 2026-11-27 | 安全媒体，评分 75.1，种子账号；本窗口有漏洞相关原创帖 |
| @BleepinComputer | X 账号 | core | 2026-11-29 | 安全媒体，评分 49.6，种子账号；本窗口有漏洞相关原创帖 |
| @SecurityWeek | X 账号 | core | 2026-11-27 | 安全媒体，评分 57.6，种子账号；本窗口有漏洞相关原创帖 |
| @assetnote | X 账号 | core | 2026-11-24 | 厂商安全团队/红队，评分 47.9，种子账号；本窗口有漏洞相关原创帖 |
| @0xor0ne | X 账号 | core | 2026-11-29 | 漏洞研究员，评分 84.8，种子账号；本窗口有漏洞相关原创帖 |
| @Unit42_Intel | X 账号 | core | 2026-11-26 | 威胁情报/在野利用，评分 47.1，种子账号；本窗口有漏洞相关原创帖 |
| @TalosSecurity | X 账号 | core | 2026-11-19 | 威胁情报/在野利用，评分 35.1，种子账号；本窗口有漏洞相关原创帖 |
| @HuntressLabs | X 账号 | core | 2026-11-17 | 威胁情报/在野利用，评分 53.6，种子账号；本窗口有漏洞相关原创帖 |
| @Shadowserver | X 账号 | core | 2026-11-10 | 威胁情报/在野利用，评分 44.9，种子账号；本窗口有漏洞相关原创帖 |
| @Mandiant | X 账号 | core | 2026-11-18 | 威胁情报/在野利用，评分 42.0，种子账号；本窗口有漏洞相关原创帖 |
| @ExploitDB | X 账号 | core | 2026-11-11 | CVE/漏洞情报机器人，评分 40.2，种子账号；本窗口有漏洞相关原创帖 |
| @metasploit | X 账号 | core | 2026-11-19 | 厂商安全团队/红队，评分 35.5，种子账号；本窗口有漏洞相关原创帖 |
| @alisaesage | X 账号 | watch | 2026-11-12 | 漏洞研究员，评分 54.3，种子账号；本窗口有漏洞相关原创帖 |
| @albinowax | X 账号 | watch | 2026-11-02 | 漏洞研究员，评分 52.7，种子账号；本窗口有漏洞相关原创帖 |
| @zeroSteiner | X 账号 | watch | 2026-11-24 | 漏洞研究员，评分 50.4，种子账号；本窗口有漏洞相关原创帖 |
| @Synacktiv | X 账号 | watch | 2026-11-10 | 厂商安全团队/红队，评分 46.5，种子账号；本窗口有漏洞相关原创帖 |
| @stephenfewer | X 账号 | watch | 2026-11-18 | 漏洞研究员，评分 45.6，种子账号；本窗口有漏洞相关原创帖 |
| @Dinosn | X 账号 | watch | 2026-11-27 | CVE/漏洞情报机器人，评分 44.2，种子账号；本窗口有漏洞相关原创帖 |
| @ptswarm | X 账号 | watch | 2026-11-02 | 厂商安全团队/红队，评分 43.7，种子账号；本窗口有漏洞相关原创帖 |
| @0patch | X 账号 | watch | 2026-11-26 | 厂商安全团队/红队，评分 41.9，种子账号；本窗口有漏洞相关原创帖 |
| @pdiscoveryio | X 账号 | watch | 2026-11-24 | 厂商安全团队/红队，评分 39.4，种子账号；本窗口有漏洞相关原创帖 |
| @SinSinology | X 账号 | watch | 2026-11-18 | 漏洞研究员，评分 38.7，种子账号；本窗口有漏洞相关原创帖 |
| @vxunderground | X 账号 | watch | — | CVE/漏洞情报机器人，评分 21.9，种子账号；最近原创帖 2026-11-28，未命中漏洞关键词 |
| @msftsecurity | X 账号 | watch | — | 厂商安全团队/红队，评分 21.4，种子账号；最近原创帖 2026-11-24，未命中漏洞关键词 |
| @briankrebs | X 账号 | watch | — | 安全媒体，评分 21.3，种子账号；取样窗口内无原创帖 |
| @NahamSec | X 账号 | watch | — | 漏洞赏金/Web安全，评分 20.9，种子账号；最近原创帖 2026-11-25，未命中漏洞关键词 |
| @binitamshah | X 账号 | watch | — | CVE/漏洞情报机器人，评分 19.9，种子账号；取样窗口内无原创帖 |
| @taviso | X 账号 | watch | — | 漏洞研究员，评分 19.7，种子账号；取样窗口内无原创帖 |
| @hackerfantastic | X 账号 | watch | — | 漏洞研究员，评分 19.4，种子账号；最近原创帖 2026-11-28，未命中漏洞关键词 |
| @chompie1337 | X 账号 | watch | — | 漏洞研究员，评分 19.2，种子账号；取样窗口内无原创帖 |
| @orange_8361 | X 账号 | watch | — | 漏洞研究员，评分 18.6，种子账号；取样窗口内无原创帖 |
| @bad_packets | X 账号 | watch | — | 威胁情报/在野利用，评分 18.2，种子账号；取样窗口内无原创帖 |
| @tiraniddo | X 账号 | watch | — | 漏洞研究员，评分 18.1，种子账号；取样窗口内无原创帖 |
| @Rhynorater | X 账号 | watch | — | 漏洞赏金/Web安全，评分 17.7，种子账号；最近原创帖 2026-11-23，未命中漏洞关键词 |
| @j00ru | X 账号 | watch | — | 漏洞研究员，评分 17.6，种子账号；取样窗口内无原创帖 |
| @ESETresearch | X 账号 | watch | — | 威胁情报/在野利用，评分 17.6，种子账号；最近原创帖 2026-11-24，未命中漏洞关键词 |
| @yarden_shafir | X 账号 | watch | — | 漏洞研究员，评分 17.1，种子账号；最近原创帖 2026-11-21，未命中漏洞关键词 |
| @GHSecurityLab | X 账号 | watch | — | 厂商安全团队/红队，评分 17.1，种子账号；取样窗口内无原创帖 |
| @x86matthew | X 账号 | watch | — | 漏洞研究员，评分 16.8，种子账号；取样窗口内无原创帖 |
| @gamozolabs | X 账号 | watch | — | 漏洞研究员，评分 16.8，种子账号；取样窗口内无原创帖 |
| @h0mbre_ | X 账号 | watch | — | 漏洞研究员，评分 16.3，种子账号；最近原创帖 2026-11-25，未命中漏洞关键词 |
| @RedDrip7 | X 账号 | watch | — | 威胁情报/在野利用，评分 16.3，种子账号；最近原创帖 2026-10-30，未命中漏洞关键词 |
| @alexjplaskett | X 账号 | watch | — | 漏洞研究员，评分 16.0，种子账号；取样窗口内无原创帖 |
| @pwntester | X 账号 | watch | — | 漏洞研究员，评分 15.9，种子账号；取样窗口内无原创帖 |
| @Horizon3Attack | X 账号 | watch | — | 厂商安全团队/红队，评分 15.9，种子账号；取样窗口内无原创帖 |
| @zhero___ | X 账号 | watch | — | 漏洞研究员，评分 15.7，种子账号；最近原创帖 2026-11-15，未命中漏洞关键词 |
| @ryotkak | X 账号 | watch | — | 漏洞研究员，评分 15.7，种子账号；取样窗口内无原创帖 |
| @Volexity | X 账号 | watch | — | 威胁情报/在野利用，评分 15.2，种子账号；最近原创帖 2026-11-18，未命中漏洞关键词 |
| @CVEtrends | X 账号 | watch | — | CVE/漏洞情报机器人，评分 15.1，种子账号；取样窗口内无原创帖 |
| @_clem1 | X 账号 | watch | — | 漏洞研究员，评分 14.8，种子账号；取样窗口内无原创帖 |
| @frycos | X 账号 | watch | — | 漏洞研究员，评分 13.8，种子账号；最近原创帖 2026-11-22，未命中漏洞关键词 |
| @certcc | X 账号 | watch | — | 威胁情报/在野利用，评分 13.7，种子账号；取样窗口内无原创帖 |
| @inthewildio | X 账号 | watch | — | CVE/漏洞情报机器人，评分 11.2，种子账号；取样窗口内无原创帖 |
| @DarkWebInformer | X 账号 | trial | 2026-11-29 | 暗网与威胁行为者动态、突发漏洞快讯；搜索命中 2 帖、互动 514；尚未入榜 |
| @GCSA_COM | X 账号 | trial | 2026-11-29 | GCSA（全球网络安全联盟）洞察，高互动的漏洞解读；搜索命中 2 帖、互动 438；尚未入榜 |
| @ThreatWire_ | X 账号 | trial | 2026-11-29 | 突发安全新闻：CVE、0day、PoC 与 Web3 安全；搜索命中 2 帖、互动 74；尚未入榜 |
| @Netlas_io | X 账号 | trial | 2026-11-29 | Netlas 互联网扫描平台，跟进高危漏洞与 0day；搜索命中 2 帖、互动 46；尚未入榜 |
| @_aircorridor | X 账号 | trial | 2026-11-29 | 技术作者与网络安全研究者，常整理公开 PoC；搜索命中 1 帖、互动 43；尚未入榜 |
| @ToolsWatch | X 账号 | trial | 2026-11-29 | 漏洞决策情报，发布带公开 PoC 数量的 CVE 预警；搜索命中 4 帖、互动 37；尚未入榜 |
| @abraxas_null | X 账号 | trial | 2026-11-29 | 前 Mandiant 研究员，Chrome 沙箱逃逸等漏洞解读；搜索命中 1 帖、互动 31；尚未入榜 |
| @_CoreImpact | X 账号 | trial | 2026-11-29 | Core Impact 渗透测试软件，发布漏洞利用技术分析；搜索命中 1 帖、互动 14；尚未入榜 |
| @CCBalert | X 账号 | trial | 2026-11-29 | 比利时网络安全中心（CCB）咨询页，播报严重漏洞与 KEV 更新；搜索命中 6 帖、互动 11；尚未入榜 |
| @ido_cohen2 | X 账号 | trial | 2026-11-29 | DarkFeed 威胁情报平台，在野利用 CVE 通报；搜索命中 1 帖、互动 11；尚未入榜 |
| @UpwindMDR | X 账号 | trial | 2026-11-29 | Upwind MDR 团队，发布严重 CVE 通报；搜索命中 4 帖、互动 9；尚未入榜 |
| @praetorianlabs | X 账号 | trial | 2026-11-29 | Praetorian 研究团队，漏洞根因分析；搜索命中 1 帖、互动 8；尚未入榜 |
| @CyberSparta | X 账号 | trial | 2026-11-29 | 网络安全新闻（AI/人工结合）；搜索命中 2 帖、互动 6；尚未入榜 |
| @Sujeet | X 账号 | trial | 2026-11-29 | 前 CISO，解读 CISA KEV 更新；搜索命中 3 帖、互动 3；尚未入榜 |
| CISA KEV JSON（https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json） | 权威数据源 | core | 2026-11-29 | 日报轮用 curl 拉取，核实 KEV 状态、补查漏发的紧急情报；2026-11-29 据此补发 Drupal CVE-2026-136716 |
| 关键词检索（见 Queries） | 查询 | core | 2026-11-29 | 8 组语句，首轮合并 196 条去重帖 |

## Queries

| 查询 | 上次收获（保留/扫描） |
|---|---|
| `("exploited in the wild" OR "actively exploited") -is:retweet lang:en` | 2026-11-29 05:21：1/1 |
| `(0day OR "zero-day" OR "zero day") (CVE-2026 OR exploit OR vulnerability) -is:retweet lang:en` | 2026-11-29 05:21：0/0 |
| `(RCE OR "remote code execution") CVE-2026 -is:retweet lang:en` | 2026-11-29 05:21：2/3 |
| `(PoC OR "proof of concept" OR "proof-of-concept") (CVE-2026 OR exploit) -is:retweet lang:en` | 2026-11-29 05:21：1/2 |
| `(KEV OR "known exploited vulnerabilities") CVE-2026 -is:retweet lang:en` | 2026-11-29 05:21：2/3 |
| `(0day OR 0-day OR n-day OR "privilege escalation" OR LPE) -"0-day streak" -is:retweet lang:en has:links` | 2026-11-29 05:21：1/48；05:50 加排除词，过滤「0-day streak」打卡垃圾帖 |
| `(漏洞 OR 零日 OR 0day OR 在野利用 OR 提权 OR 远程代码执行) -is:retweet lang:zh` | 2026-11-29 05:50 改写（原版连续 4 轮零收获，去掉 CVE/PoC/RCE 限定以放宽） |
| `(writeup OR "root cause" OR "exploit chain" OR "patch diff" OR "technical analysis") (CVE OR exploit OR RCE OR 0day) -is:retweet lang:en has:links` | 2026-11-29 05:50 改写（原版连续 4 轮零收获；去掉 CVE-2026 限定，要求带链接） |

## Severity rules

发布紧急情报须同时满足严重性与利用状态，并用至少一个权威或独立的第二来源核实（例如厂商公告、CISA/NVD、另一家研究团队的独立复现）。同一 CVE 只告警一次（在当日 intel 记录里打上 `alerted`）。

- **严重性**：CVSS ≥ 9.0，或主流、广泛部署的软件中的未认证远程代码执行（RCE）或认证绕过。
- **利用状态**：已确认在野利用，或已列入 CISA 已知被利用漏洞目录（KEV），或已有公开、可用的 PoC。
- 大规模在野利用活动也可触发。
- 紧急情报须包含：标题、CVE、受影响产品/版本、严重性、利用与 PoC 状态、缓解/补丁、来源链接。缺失项写「未知」，不编造。
- X 帖或自动生成的新闻摘要不能单独作为紧急情报依据，必须有第二来源。

## Lessons

- 2026-11-29：X 用户名最长 15 个字符，超长句柄会直接被接口拒绝；不存在或已封禁的账号（如 watchtowrcom、cvenotify、SSD_Disclosure、CVE_Program、GoogleTAG，以及被封的 tenable）必须剔除，不得编造替代账号。
- 2026-11-29：`get_users_posts` 单次最多 25 条，且需使用数字 id；每分钟 30 次、每天 1000 次，小时轮次要预留全天 24 轮的额度。
- 2026-11-29：不少知名研究员已较少在 X 上发原创帖（取样窗口内 taviso、j00ru、tiraniddo、orange_8361、chompie1337 等为 0 条），分数会主要来自粉丝数；不要把「近期无帖」误判为账号失效。
- 2026-11-29：每小时只更新本地状态；日报和紧急情报再发布到 GitHub。没有新的紧急情报时不要打扰用户。
- 2026-11-29：X 新闻摘要可能是自动生成的，引用时要注明，且不能单独作为紧急情报依据。

- 2026-11-29：小时轮漏发了 Drupal CVE-2026-136716（11-27 入 KEV、CVSS 9.8）的紧急情报，因为 X 帖只当作普通条目入库。日报轮要拉 CISA KEV JSON，对照近 7 天新增条目和当日 intel 的 alerted 标记补查；若再次漏发，把这一条升为 Quality rubric。
- 2026-11-29：「Finished all of today’s support! 0-day streak」之类打卡帖会命中 0day 查询，需在查询里排除。

## Open questions

- Kevin 自己的补充账号名单尚未提供。
- Trend/watchTowr 官方 X 账号在本次核验中未找到（`watchtowrcom` 不存在，`watchTowr` 指向无关账号）。
- 部分候选账号（如 @DarkWebInformer）互动高，是否升入 watch/core 待连续观察后再决定。

## Run log

- 2026-11-29 01:20（UTC+8）：初始化。核实 61 个种子账号并完成首轮评分；8 组关键词搜索合并 196 条去重帖；写出首份日报 `reports/daily/2026-11-29.md`、排行榜 `rankings/latest.md` 与本 playbook。未发布紧急情报文件。前三名为 @CISACyber（94.8）、@0xor0ne（84.8）、@TheHackersNews（75.1）。
- 2026-11-29 02:16（UTC+8）：小时轮（脚本）。14 次 X 调用，新增保留 23 条；收获：账号组1 1/2，账号组3 1/5，在野利用 4/5，0day/零日 4/5，RCE 5/5，PoC 1/1，CISA KEV 3/6，0day/LPE/n-day 3/38，中文漏洞 1/1；紧急情报：无。
- 2026-11-29 03:12（UTC+8）：小时轮（脚本）。14 次 X 调用，新增保留 10 条；收获：账号组3 1/4，0day/零日 3/4，PoC 2/2，CISA KEV 3/4，0day/LPE/n-day 1/32；紧急情报：无。
- 2026-11-29 04:19（UTC+8）：小时轮（脚本）。13 次 X 调用，新增保留 3 条；收获：账号组3 1/2，CISA KEV 1/1，0day/LPE/n-day 1/18；紧急情报：无。
- 2026-11-29 05:21（UTC+8）：小时轮（脚本）。14 次 X 调用，新增保留 9 条；收获：账号组1 1/1，账号组3 1/1，在野利用 1/1，RCE 2/3，PoC 1/2，CISA KEV 2/3，0day/LPE/n-day 1/48；紧急情报：无。
- 2026-11-29 05:50（UTC+8）：日报轮。62 次 X 调用（1 次资料 + 61 条时间线）重新评分，前 5 不变，@HuntressLabs 11→7、@chompie1337 38→15；补发紧急情报 Drupal CVE-2026-136716（KEV 已核实）；新增 CISA KEV JSON 为 core 来源；改写 2 组零收获查询、给 1 组查询加排除词；无新账号入榜。
