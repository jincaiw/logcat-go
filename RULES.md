# 统一规则引擎与 WAF 接入（v1.10.0）

## 样本接入与匹配顺序

通过向导复用已有解析器会在设备的 `parser_ids` 中追加已有 ID，保留原有告警绑定。复制步骤到新 ID 时，原 ID 专属的告警不会随之复制。

自定义解析器可设 `"fallback_only": true`。现有配置省略此项时保持原优先级逻辑。编辑页新建和复制默认使用补充模式。引擎先按既有策略在常规解析器和内置解析器之间选择。无候选命中时才尝试补充解析器，在该组内按优先级选择。既有匹配冲突、部分解析和已命中规则的必填失败均不会触发替换。通用补充步骤还会跳过已知厂商报文，防止误收天眼非 alarm 日志或 WAF 片段。

详见 [样本接入与验证](PARSER-PLAN.md)。

## 组合解析

在解析管理中编辑内置或自定义解析器。每个流程支持 1 至 24 步。旧的单格式规则在加载时按单步执行，编辑保存后使用 `type: pipeline` 和 `steps`。内置规则存放在对应的 `builtin_adapters[].rule`，标识、来源和开关由外层管理。

1. 报文头先自动解封。输入留空时读取正文，填写字段名则读取前一步提取的值。Syslog 步骤放在首位时提供 message。报文头字段使用 @syslog. 前缀。
2. 分隔符切分按输出字段数量限制段数，最后一段保留剩余正文。例如天眼按 `|!` 切分为 received,sender,category,payload，过滤 category 等于 alarm 后对 payload 做 JSON 解析。嵌套字段使用点号。允许截断的 JSON 步骤仅在接近设备截断长度时提取完整字段。
3. 后一步可覆盖同名字段。正则使用命名捕获组，可选正则未命中时继续。字段回退按逗号分隔的顺序取首个非空值。标准化步骤最多一个，用于处理设备特有的字段语义。
4. 步骤完成后检查匹配条件，按优先级选出解析器，再执行字段映射、枚举转换和必填校验。标准化结果默认保留，显式映射覆盖同名字段。没有标准化步骤时必须配置映射。只有明确映射或标准化后的结果进入事件。
5. 复制内置规则会生成停用的自定义副本，启用前请检查来源和优先级。恢复默认步骤会重载预置解析配置，保留当前已保存的来源和开关，点击校验并保存后生效。内置解析器不能删除。


## 1. 规则文件与工作流

 `/var/lib/logcat/rules.json` 独立原子保存规则，包含 legacy_alerts、parsers、alerts、templates、devices，以及 v1.7.0 新增的 builtin_adapters、model_templates。旧字段保持兼容；旧版内置来源限制和关键字在缺少 builtin_adapters 时读入，保存后使用适配器独立配置。通过解析管理表单编辑内置和自定义解析器；通过告警管理设置规则；通知管理创建模板并绑定设备型号。规则保存后校验完整快照、立即生效。样本测试选择设备、解析器和原始日志，预览字段、告警、通知，不再提供整份规则 JSON 编辑界面；离线编辑仍兼容（告警页面旧规则 JSON POST 已停用），旧文件手工修改需重启。基础设置仍需重启。

## 2. 解析规则

- `id`: 唯一标识，1–64 个 ASCII 字母数字、下划线、连字符；`skyeye`、`ips`、`system` 保留。
- `enabled`, `priority`（0–10000，越大越先）、`device_type`、`source_ips`：启用的自定义解析器至少关联一台已登记设备或配置一个旧版发送方 IP。该 IP 来自 UDP 对端而非日志正文，不支持 CIDR；转发器场景使用实际对端 IP。UDP 来源限制不等于身份认证，须配合防火墙和隔离网络。
- 对未登记但旧来源 IP 已绑定的来源，只有其启用的自定义解析器参与匹配，不回退到内置解析器。已登记设备仅尝试明确关联的解析器，匹配失败可尝试其明确关联的内置解析器。这可避免 WAF 请求载荷中的 IPS/监控关键词误分流；同一中继发送不同类型日志时，应为这些类型分别配置规则后再绑定，避免旧日志失去告警。
- `type`: `json`（对象及点路径，非数组）；`kv`（旧式字面 delimiter/assignment，不理解引用值）；`kv_quoted`（相同 separator/assignment，单引号或双引号包围值，允许分隔符位于引号内，支持转义引号/反斜线；其他反斜线保留）；`regex`（Go RE2 命名捕获组）；`cef`（CEF 0/1）；`leef`（LEEF 1.0/2.0）；`syslog`（有 Syslog 封装的报文头、SD 与 message 正文）。RFC 3164 / RFC 5424 v1 封装自动识别，另支持 PRI-only 和 raw；不要求用户手工重复去头。正文类型用于提取字段，仍需匹配和映射。JSON/CEF/LEEF/KV 和新增 Syslog 元数据共享最多512字段的边界；重复键/元数据冲突拒绝；@syslog. 前缀仅用于真实识别的报文头。
- `match`: 对提取的源字段匹配，所有条件必须满足。`mapping`: 标准字段名到源字段名，例如 `"src_ip":"client_ip"`。`enums`: 对映射后的值按明确映射表转换，未映射值视为缺失；`required_fields`: 必须存在且有效的标准字段。
- 最高优先级并列命中时不告警（ambiguous）；缺失必填字段或可信来源全部无法解码为 failed；无匹配为 unmatched。原始日志已先保存（队列过载/磁盘错误除外）；总览统计三种情况，服务日志限速记录失败或冲突的来源及状态。原始日志并不是持久化消息队列，不支持自动重放。

支持的标准字段：event_name, event_kind, event_time, device_type, vendor, severity, severity_rank, src_ip, dst_ip, src_port, dst_port, protocol, attack_type, rule_id, host, uri, method, action, count, vuln_type, host_state, cpu_percent, memory_percent, device_ip, parser_id, device_id, device_name, device_group, device_model。解析时提供 received_at 元数据。IP/端口/等级排名/百分比校验；缺失字段不填 0。自定义事件的时间字段保留源值，未自动推断时区；内置时间兼容旧版。

## 3. 告警规则与模板

`legacy_alerts` 可独立关闭三类内置默认告警，例如 `"ips":false`；默认保留原告警。为内置解析器新增自定义规则时，应先决定是否关闭默认规则，否则可能发送两种告警。内置默认告警阈值仍使用 config.json 中的旧字段，通知格式兼容原版；系统监控异常值校验更严格。

`alerts` 支持按可选的 `parser_id` 绑定解析器（空为不限）、`enabled`、`conditions`（AND）、`template_id`、`dedup_seconds`（0–86400，0 为不抑制）、`dedup_fields`。操作符为 `eq`, `ne`, `contains`, `exists`, `gte`, `lte`（后两项数值比较）；缺失或空字段条件不成立，包括 ne。绑定 WAF 解析器的告警必须明确限定 `event_kind eq attack`、`event_kind eq monitor` 或 `event_kind eq fault`；跨解析器规则只有明确限定相应 monitor/fault 类型时才匹配 WAF 运维事件，攻击行为维持旧版兼容。WAF 的正常访问及未知事件不触发自定义告警。建议默认 severity_rank >= 3，rank 1–4，对已阻断/未阻断/未知分别映射。规则可叠加，命中不同告警规则会分别通知。

`templates` 支持 `id`, `title`, `content`；仅允许 `{{.event_name}}` 等标准字段占位符，无循环、任意代码、外部调用。默认 WAF 模板不含请求正文、攻击载荷、Cookie、Authorization；URI 去除查询串和片段，字段去控制字符并限制长度。管理员必须避免将敏感数据映射到允许的字段，原始日志仍可能包含敏感数据，不能把上述措施理解为完整 DLP。

自定义去重键包含告警规则、解析器、发送方地址和指定字段的 SHA-256；默认 WAF 按网站、路径、规则、等级、动作、源目的地址隔离。最多8192个键，容量满时清理过期键，仍满则放行告警并计数；发送过程中保留去重预留，全部失败释放，全部或部分成功后开始计时。部分成功单独统计，但不会持久化补发未成功接收人。缓存重启清零。内置规则使用结构化 SHA-256 键并按来源和解析器隔离，保留最近 N 条至少一个接收人成功的不同告警（配置字段仍为 md5_limit）。全局推送开关、现有 HTTP 协议和重试机制继续适用。排除关键字由各规则独立维护。

## 4. WAF 示例及上线

examples/ 中 default 为禁用的初始规则；json/kv/regex 三个 demo 为可预览的合成示例，来源 IP 192.0.2.20 属于文档示例地址。通过解析管理表单根据示例配置规则，再在样本测试选择解析器并将 .log 内容粘贴到样本框，输入 192.0.2.20。示例 JSON 可在隔离测试环境离线载入，不要直接覆盖生产规则文件。实际接入：

1. 让设备将攻击/访问/运行 Syslog 发送到服务器 UDP 9999（以实际配置为准），在原始日志查看样本。
2. 根据真实样本设置 source_ips、type、match、mapping、enums、required_fields；区分攻击与访问，确认等级与处置动作；先只启用解析规则。
3. 测试高危、低危、未知等级、已阻断、未阻断、访问日志及畸形日志，确认解析和拟告警内容。
4. 启用告警规则并保存；确认全局 push_enabled 的设置及真实接收人。生产变更前做好备份，限制 UDP 入口来源。

## 5. 升级与回滚

在新安装包解压目录执行 sudo ./install.sh。脚本在停服务前校验配置，备份旧二进制、unit 及配置凭据到仅 root 可读的 `/var/lib/logcat-upgrade-backup.*`，输出实际路径。日志留在原目录。若启动失败，安装脚本尝试自动回滚旧程序及 unit，恢复旧服务状态；若自动回滚失败，可先检查 journalctl -u logcat；需回退时停止服务、用备份目录中的 logcat 与 logcat.service 恢复到 `/usr/local/bin/logcat` 与 `/etc/systemd/system/logcat.service`，必要时恢复 config.json、admin.json，保持 logcat:logcat 所有权及0600权限。执行 daemon-reload 再启动。v1.0.0 忽略 rules.json；不要无必要覆盖升级后产生的日志。升级不是无中断热升级；升级期间请暂停 Web 配置变更；systemd 真机安装仍需验证。

## 6. 边界

无额外运行时或数据库；不提供全量结构化历史检索、告警持久化队列、脚本规则、任意厂商格式自动兼容、图形化逐字段配置向导。Web 提供普通表单与逐行文本条件、独立表单、校验、样本预览和原子热更新。雷池样本已验证；其他厂商真实 WAF 格式、实际微聊接口、ARM64 真机及生产高负载仍需验证。测试证据见 TEST-RESULTS.txt。


v1.4.0：解析器与告警规则可以在列表启停；启停校验完整规则集并热更新，其他规则不变，已入队告警不撤销。样本测试增加状态、解析器及规则命中数，仍不发送通知。

## 7. 多设备接入与通用告警（v1.5.0）

`devices` 记录 id、name、ip、type、vendor、model、group、parser_ids。来源 IP 唯一且为直接连接 IPv4；一台设备一个可选分组；parser_ids 可多选。已登记设备名称、类型、厂商（非空时）、型号、分组作为可信配置元数据填入标准事件，不能由日志映射覆盖登记身份字段。启用共享解析器前可先以停用状态创建解析器、登记设备，再启用；其 `source_ips` 可为空。旧来源 IP 规则不自动删除；只对未登记来源生效。注意：删除设备后可能重新进入旧版来源匹配，需核对。当前不支持中继背后原始设备身份认证及识别，不能将多个设备登记为相同 IP。

操作：设备接入 → 新增设备 → 关联解析器（多选）→ 保存。解析管理中新增或复制解析器，填原始字段匹配条件、字段映射和枚举，测试真实样本后启用。表单中匹配和告警条件每行 `字段 | 操作符 | 值`；映射每行 `标准字段 = 原始字段`；枚举每行 `标准字段 | 原始值 | 标准值`。所有条件为 AND。复杂、含特殊空白的值可使用高级 JSON。表单支持 JSON/KV/Regex 现有引擎，不自动生成任意厂商适配。

告警字段：`parser_id`、`device_type`（不区分大小写）、`device_group`、`device_id` 均可选；范围条件组合为 AND，group/id 互斥。`policy_id` 为空时规则独立；同名策略组内 parser_id、device_type 必须一致，每个范围最多一个规则。选择启用且适用的最高范围规则，再判断其条件；若不满足不回退，停用例外则恢复较低级启用策略。独立规则及旧内置规则可叠加，迁移前用样本对比并停用重叠旧规则。新规则按事件名称和通知正文匹配排除关键字。旧规则缺少 local_filter 或值为 false 时，加载时合并旧全局和本规则关键字并去重，保留仅匹配正文的行为。下次保存规则后固化，清空后不再继承。`standard_event` 为可直接使用的通用模板；自定义同名模板可覆盖它。预览显示条件命中、拟消息、排除关键词过滤、推送开关及符合发送条件数量；不执行实时去重、队列检查或真实发送。

例：全局 WAF 高危规则 `policy_id=high`、`device_type=WAF`、条件 `event_kind eq attack` 且 `severity_rank gte 3`；核心分组例外同 policy_id，device_group=core，最低4；指定设备例外同 policy_id，device_id=waf_a，最低2。各条使用不同规则 ID；设备级优先于分组，分组优先于通用。`examples/rules-multidevice-demo.json` 为合成示例，在独立测试环境通过高级草稿预览，不要直接覆盖生产规则。

完整规则配置版本2保存后，旧版程序不认识新增字段；降级须恢复升级前 rules.json。安装本身不改写旧规则。

## 8. v1.5.1 配置校验及样本验证

- 指定设备的类型、解析器范围必须与设备登记一致；分组存在但无符合范围的设备时显示警告。设备编辑后会重验所有规则。已有矛盾规则请在旧版先修正，再升级。
- 内置 skyeye/ips/system 缺少开关值时保持旧版默认启用。页面始终提供三项状态及开关；显式 false 不会变回 true。
- 普通条件编辑仍支持 `字段 | 操作符 | 值`。对于包含首尾空格、换行或特殊字段分隔符的高级条件，编辑器自动使用单行 JSON 对象（例如 `{"field":"key","operator":"eq","value":" value "}`），不改变匹配语义。复杂字段映射建议在高级 JSON 编辑。
- WAF 运维例：解析器映射 `event_kind=kind`、`cpu_percent=cpu`，告警条件 `event_kind | eq | monitor`、`cpu_percent | gte | 80`。输入 `{"kind":"monitor","cpu":95}`（需符合该解析器匹配条件）可预览告警；访问日志即便带 CPU 字段也不匹配。
- 预览只使用已生效的服务配置和当前规则草稿，不改动运行规则、计数或去重缓存。通知管理中的“发送测试通知”则是真实发送操作，需选定已生效接收人并显式确认，且全局推送必须开启。

## v1.6.0 可视化编辑

常用条件、字段映射及枚举支持逐行可视化编辑；点击“应用到草稿”后仍需提交“校验并保存”。原始文本和高级 JSON 继续可用。例子使用文档地址，按实际设备来源及规则限制调整。配置和规则合同与 v1.5.1 相同。


## v1.7.0 型号模板与内置适配器

- builtin_adapters: 三个固定内置 ID，enabled、keyword（仅 SkyEye/IPS）、source_ips。已登记设备仍以设备关联优先；未登记设备以适配器自己的来源范围为准。内置算法及内置告警开关不混用。
- model_templates: type/vendor/model/template_id，型号身份取登记设备，不信任日志正文；键大小写和首尾空白归一。绑定覆盖告警规则模板和默认内置告警通知格式，只影响通知内容；未绑定恢复原格式。同型号多台设备共享同一绑定，发送与预览使用同一引擎。分组和设备范围仍由告警规则判断。默认通用模板可始终使用；自定义模板引用校验后才能删除。


## v1.7.1 日志格式与统计补充

- 解析管理的格式指南列出可选择的七种正文模式及原始字段；样本测试显示报文封装识别及封装错误提示。启用来源限制规则后，先测试实际设备原文再投入生产。
- CEF 头部字段：cef.format_version、cef.vendor、cef.product、cef.product_version、cef.event_id、cef.name、cef.severity。扩展原始字段如 src、dst、spt、dpt、msg 正常映射；头/扩展同名则拒绝。
- LEEF 头部字段：leef.format_version、leef.vendor、leef.product、leef.product_version、leef.event_id。扩展字段如 src、dst、sev、cat、srcPort、dstPort 正常映射；1.0 使用 tab，2.0 通过头部指定单字符或 x/0x 十六进制编码。
- RFC 封装及元数据：@syslog.format、@syslog.pri、@syslog.facility、@syslog.severity、@syslog.timestamp、@syslog.hostname、@syslog.app_name、@syslog.proc_id、@syslog.msg_id、@syslog.version、@syslog.sd.<SD-ID>/<PARAM-NAME>。字段可用于匹配和标准字段映射，缺失不伪造、不信任报文中来源身份；头部严重级别与业务风险级别不同。详细边界参见 REVIEW-v1.7.1.md。
- 新规则类型向前升级兼容旧规则，降级时恢复旧规则备份。现有内置三适配器仍保持专用解析和旧告警算法。
- 首页统计采用四张核心卡及三类明细，告警命中为全部设备规则匹配数（处理前）；推送成功为一条告警的所有接收人成功。累计与队列即时水位分别标明。样本和测试通知不纳入生产统计。


## v1.7.2 原始设备日志适配与告警策略

| 解析器 | 识别内容 | 默认告警 |
|---|---|---|
| ips | 分号 KV 攻击事件、运行日志、设备审计 | 攻击且危险等级达到配置阈值；默认 3 |
| skyeye | SyslogClient 的 `时间|!IP|!类别|!JSON`；攻击、行为、观测、运行、审计 | 完整攻击事件满足等级；部分解析默认停用 |
| system | 原有 CPU / 内存指标 | 任一指标达到阈值 |
| WAF | 保留 JSON/KV/Regex 等自定义解析和示例；1.7.3 新增雷池专用适配 | 雷池新策略默认停用 |

字段：`event_subtype` 为厂商类别；`event_kind` 为 attack/behavior/observation/monitor/audit；`data_quality` 为 complete/partial。天眼 WebIDS 的设备数字等级 2/4/6/8 映射标准等级 1/2/3/4；报警 severity 优先设备风险名称（严重/危急视为同等级）；IPS 等级保留原值并增 severity_label。IPS breaking_sighn 仅保留数字原值 break_flag，未确认设备字段语义前不宣称阻断。SkyEye result 仅保留实际支持的结果字段；不提取用户名、口令、完整请求、Cookie、包内容。设备名称、型号、分组以登记信息为准，不能从 payload 强行猜测型号。

截断：对已知天眼攻击类别、约 2048 字节的报文，流式读取已完成 JSON 字段，拒绝重复字段或其他非法格式；不拼接、不补齐。允许部分解析告警必须由管理员显式打开内置策略选项，或自定义规则明确加入 `data_quality | eq | partial` 条件，并且事件名、等级、源和目的 IP 均有效。所有此类通知均标注部分解析。确认原设备或转发链路截断限制，优先从源头调整。

内置策略写入 `builtin_alert_policies`，状态保留在 `legacy_alerts`；旧值迁移不改写 config.json。旧 JSON 文件可离线备份/编辑，校验后重启。新版表单支持内置策略编辑；内置策略可停用不可删除，和自定义策略相互独立，避免范围重叠。型号绑定通知模板优先于内置或自定义策略选定模板。新模板 `logcat_ips_event`、`logcat_skyeye_event`、`logcat_security_behavior` 可编辑与复制，引用时不可删除。


## v1.7.3 SafeLine WAF

专用适配器 ID：logcat_safeline；精确识别 Syslog APP-NAME 或 MSGID safeline_event（可编辑关键字）。版本 42 固定字段报文仅处理样本验证过的信息泄露类型与风险字段。不是对其他厂商/版本的位置猜测。新解析器和旧自定义解析器并存；自定义优先，登记设备须明确关联适配器。实际来源设备以 UDP 对端 IP 识别，不信任报文中 src_ip 为设备身份。

标准字段新增：
- event_id：32 位十六进制事件 ID 或规范 UUID；缺失不满足雷池默认告警条件。
- http_status：100–599，来自明确完成的 JSON 状态码；不根据状态码判断 WAF 阻断。
- event_direction：request / response / unknown。
- request_action：独立的请求处置；action 则对应实际安全事件方向，缺失即未知。
- method、host、uri：允许映射，其中 URI 去查询串与片段。预置雷池通知模板不包含 URI，避免路径中的潜在敏感值。
- data_quality：complete / partial；unknown 事件表示风险未确认，不自动告警。完整访问观测亦不等于确认无攻击。
- severity_rank：low=1、medium=2、high=3、critical=4，仅明确设备字段可映射。攻击类型不用于推测风险级别。

告警规则 logcat_safeline_high 默认停用，启用后 event_kind=attack AND rank>=3 AND rank<=4 AND event_id/src_ip/dst_ip/event_name 均存在；同一规则 + 解析器 + 实际 UDP 来源 + event_id 在成功通知后 300 秒内去重。部分解析默认禁止，管理员可在同一规则启用允许部分报文（allow_partial=true），且必须具备有效等级、双端 IP 及事件名；默认策略另要求 event_id。该方式使完整与部分报文共享一份去重键。缓存重启后清零，超时或全部通知失败后可能重新通知，非持久化无限期去重。

默认雷池消息不包括请求/响应头、正文、原始请求内容、Cookie、Authorization、攻击载荷、查询串和会话。原始日志由原有存储功能保存，仍有敏感数据风险，请限制权限和留存范围。请在真实设备上配置精简 JSON，避免过长 UDP 数据报截断；不要通过拼接截断字符串“恢复”缺失字段。
