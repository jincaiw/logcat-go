# 解析器样本（合成测试，不自动启用）

在解析管理新增解析器，设置实际设备类型、来源 IP 或设备关联、正文方式、匹配条件、字段映射。启用并保存后，在样本测试选择规则，粘贴本目录对应的 .log 文件。以下是最小的示例字段，告警还需单独定义规则，不自动发送。

| 日志文件 | 解析方式 | 匹配条件 | 字段映射（最小） |
|---|---|---|---|
| rfc3164-regex-demo.log | Regex | event exists | event_name=event; host=@syslog.hostname; event_time=@syslog.timestamp |
| rfc5424-sd-demo.log | Syslog 报文头/正文 | @syslog.sd.meta@32473/event exists | event_name=@syslog.sd.meta@32473/event; host=@syslog.hostname |
| cef-demo.log | CEF | cef.event_id eq LINK | event_name=cef.name; src_ip=src; host=@syslog.hostname |
| leef-demo.log | LEEF | leef.event_id eq LINK | event_name=msg; src_ip=src |
| kv-quoted-demo.log | KV 带引号，字段分隔符为空格，键值分隔符 = | kind eq link | event_name=event; src_ip=src |

Regex 表达式：`^(?P<event>Interface .+)$`。界面条件每行输入  字段 | 操作符 | 值，例如 `event | exists |`；映射每行输入 `event_name = event`。必填可设置 event_name。使用文档保留 IP，生产应换成实际 UDP 来源。

CEF 扩展字段及 LEEF 属性值不是自动业务级别，请按设备实际定义配置枚举转换。
