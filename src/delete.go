package main

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type DeleteReference struct {
	Kind, Name, Detail, Link string
}

type DeletePlan struct {
	ID, Name, Kind, Operation, Protected string
	Blockers                             []DeleteReference
	Warnings                             []string
}

func editLink(path, id string) string {
	q := url.Values{"edit": {"edit"}, "id": {id}}
	return path + "?" + q.Encode()
}

func unbindLink(key string) string {
	return "/notifications?" + url.Values{"unbind": {key}}.Encode()
}

func (p *DeletePlan) block(kind, name, detail, link string) {
	p.Blockers = append(p.Blockers, DeleteReference{kind, name, detail, link})
}

func (p DeletePlan) Allowed() bool { return p.Protected == "" && len(p.Blockers) == 0 }

func alertRef(a AlertRule, scope string) DeleteReference {
	return DeleteReference{"告警规则", a.ID, scope, editLink("/alerts", a.ID)}
}

func conditionEq(a AlertRule, field, value string) bool {
	if value == "" {
		return false
	}
	for _, c := range a.Conditions {
		if c.Field == field && c.Operator == "eq" && c.Value == value {
			return true
		}
	}
	return false
}

// Only exact structured scope and equality references are hard blockers.
// Free-text/contains/ne filter intent cannot be inferred safely. Warn about
// those conditions rather than attempting to automatically rewrite them.
func indirectCondition(a AlertRule, field, value string) bool {
	if value == "" {
		return false
	}
	for _, c := range a.Conditions {
		if c.Field == field && c.Operator != "eq" {
			if c.Value == value || (c.Operator == "contains" && c.Value != "" && strings.Contains(value, c.Value)) {
				return true
			}
		}
	}
	return false
}

func planDelete(r RuleSet, path, id string) (*DeletePlan, error) {
	p := &DeletePlan{ID: id, Name: id, Operation: "delete_entity"}
	switch path {
	case "/input":
		p.Kind = "设备"
		var target Device
		for _, d := range r.Devices {
			if d.ID == id {
				target = d
				break
			}
		}
		if target.ID == "" {
			return nil, fmt.Errorf("设备不存在")
		}
		p.Name = target.Name + " (" + target.IP + ")"
		lastGroup := target.Group != ""
		for _, d := range r.Devices {
			if d.ID != id && d.Group == target.Group {
				lastGroup = false
			}
		}
		for _, a := range r.Alerts {
			switch {
			case a.DeviceID == id || conditionEq(a, "device_id", id):
				p.Blockers = append(p.Blockers, alertRef(a, "指定设备或条件仍引用此设备"))
			case lastGroup && (a.DeviceGroup == target.Group || conditionEq(a, "device_group", target.Group)):
				p.Blockers = append(p.Blockers, alertRef(a, "该设备是分组 "+target.Group+" 的最后一台设备"))
			case indirectCondition(a, "device_id", id) || lastGroup && indirectCondition(a, "device_group", target.Group):
				p.Warnings = append(p.Warnings, "告警规则 "+a.ID+" 的其他条件可能受影响，请核对。")
			}
		}
		for _, parser := range r.Parsers {
			if !has(target.ParserIDs, parser.ID) || !parser.Enabled || len(parser.SourceIPs) > 0 {
				continue
			}
			other := false
			for _, d := range r.Devices {
				if d.ID != id && has(d.ParserIDs, parser.ID) {
					other = true
					break
				}
			}
			if !other {
				p.block("解析器", parser.ID, "删除后此启用解析器将没有来源。请先停用、关联其他设备或显式配置来源 IP。", editLink("/parsers", parser.ID))
			}
		}
		p.Warnings = append(p.Warnings, "仅删除设备登记，不停止 UDP 接收，不删除历史日志。未登记来源仍可能匹配兼容解析规则并触发告警。", "其他设备、共享解析器及型号通知模板绑定保持不变；停用设备发送或调整来源规则需单独操作。")
	case "/parsers":
		p.Kind = "解析器"
		for _, a := range r.BuiltinAdapters {
			if a.ID == id {
				p.Name = a.Name()
				p.Protected = "系统内置解析器不可删除，可在编辑中停用。"
				return p, nil
			}
		}
		found := false
		for _, a := range r.Parsers {
			if a.ID == id {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("解析器不存在")
		}
		for _, d := range r.Devices {
			if has(d.ParserIDs, id) {
				p.block("设备", d.Name+" ("+d.ID+")", "仍关联此解析器", editLink("/input", d.ID))
			}
		}
		for _, a := range r.Alerts {
			if a.ParserID == id || conditionEq(a, "parser_id", id) {
				p.Blockers = append(p.Blockers, alertRef(a, "仍引用此解析器"))
			} else if indirectCondition(a, "parser_id", id) {
				p.Warnings = append(p.Warnings, "告警规则 "+a.ID+" 的其他条件可能受影响，请核对。")
			}
		}
		p.Warnings = append(p.Warnings, "删除后此解析器不再参与新日志的匹配，其他兼容解析器仍可能匹配。历史原始日志保留。")
	case "/alerts":
		p.Kind = "告警规则"
		for _, a := range r.BuiltinPolicies {
			if "legacy:"+a.ID == id {
				p.Name = a.Name()
				p.Protected = "系统核心告警策略不可删除，可停用。"
				return p, nil
			}
		}
		found := false
		for _, a := range r.Alerts {
			if a.ID != id {
				continue
			}
			found = true
			if n := a.DisplayName(); n != "" {
				p.Name = n + " (" + id + ")"
			}
			if a.PolicyID != "" {
				p.Warnings = append(p.Warnings, "规则属于覆盖策略组 "+a.PolicyID+"；删除后，该范围可能由同组其他设备、分组或通用规则接管。请核对告警范围。")
			}
			break
		}
		if !found {
			return nil, fmt.Errorf("告警规则不存在")
		}
		p.Warnings = append(p.Warnings, "删除后，新处理的日志不再使用此规则生成告警；已开始处理或进入通知队列的任务可能继续发送。历史日志保留。")
	case "/notifications":
		p.Kind = "通知模板"
		if id == "standard_event" || id == "logcat_original" {
			p.Protected = "系统通用模板不可删除，始终保留默认通知能力。"
			return p, nil
		}
		found := false
		for _, t := range r.Templates {
			if t.ID == id {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("通知模板不存在")
		}
		for _, a := range r.Alerts {
			if a.TemplateID == id || usesTemplate(a.Routes, id) {
				p.Blockers = append(p.Blockers, alertRef(a, "仍使用此通知模板"))
			}
		}
		for _, a := range r.BuiltinPolicies {
			if a.TemplateID == id || usesTemplate(a.Routes, id) {
				p.block("内置告警", a.Name(), "仍使用此通知模板", editLink("/alerts", "legacy:"+a.ID))
			}
		}
		for _, row := range modelRows(r) {
			if row.TemplateID == id {
				p.block("型号绑定", row.Type+" / "+row.Vendor+" / "+row.Model, fmt.Sprintf("此型号仍绑定模板（%d 台设备）", row.Count), unbindLink(row.Key))
			}
		}
		p.Warnings = append(p.Warnings, "删除后不能再选择此模板；历史日志及已生成的通知内容不受影响。")
	default:
		return nil, fmt.Errorf("不支持删除此对象")
	}
	return p, nil
}

func planUnbind(r RuleSet, key string) (*DeletePlan, error) {
	for _, row := range modelRows(r) {
		if row.Key == key && row.TemplateID != "" {
			return &DeletePlan{ID: key, Name: row.Type + " / " + row.Vendor + " / " + row.Model, Kind: "型号通知模板绑定", Operation: "unbind_model", Warnings: []string{
				fmt.Sprintf("解除模板 %s 的绑定（影响同型号 %d 台当前登记设备）。以后恢复使用各告警规则原有的通知模板。", row.TemplateID, row.Count),
				"不会删除设备、模板本身或告警规则；已进入通知队列的消息仍可能使用旧模板。",
			}}, nil
		}
	}
	return nil, fmt.Errorf("该型号未绑定通知模板或绑定已不存在")
}

func clearModelTemplate(r RuleSet, key string) (RuleSet, error) {
	if _, err := planUnbind(r, key); err != nil {
		return r, err
	}
	next := r
	next.ModelTemplates = make([]ModelTemplate, 0, len(r.ModelTemplates))
	for _, t := range r.ModelTemplates {
		if modelKey(t.Type, t.Vendor, t.Model) != key {
			next.ModelTemplates = append(next.ModelTemplates, t)
		}
	}
	return next, nil
}

// Save the effective rules before a destructive update. Only three generations,
// using the existing permission-restricted atomic JSON writer. Abort the write
// to the active rules if backup cannot be made.
func backupBeforeDelete(path string, current RuleSet) error {
	base := path + ".delete-backup."
	slot := func(n int) string { return base + strconv.Itoa(n) }
	for i := 1; i <= 3; i++ {
		st, err := os.Lstat(slot(i))
		if err == nil && !st.Mode().IsRegular() {
			return fmt.Errorf("删除备份目标不是普通文件")
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for i := 2; i >= 1; i-- {
		if err := os.Rename(slot(i), slot(i+1)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return saveRules(slot(1), current)
}

// Historical JSON save endpoints remain usable for additions/edits, but
// must not bypass per-object deletion/confirmation/backup.
func rejectImplicitDelete(current, next RuleSet) error {
	present := map[string]bool{}
	add := func(kind, id string) { present[kind+"\x00"+id] = true }
	for _, ch := range next.Channels {
		add("推送渠道", ch.ID)
	}
	for _, d := range next.Devices {
		add("设备", d.ID)
	}
	for _, p := range next.Parsers {
		add("解析器", p.ID)
	}
	for _, a := range next.Alerts {
		add("告警规则", a.ID)
	}
	for _, t := range next.Templates {
		add("通知模板", t.ID)
	}
	for _, t := range next.ModelTemplates {
		add("型号绑定", modelKey(t.Type, t.Vendor, t.Model))
	}
	check := func(kind, id string) error {
		if !present[kind+"\x00"+id] {
			return fmt.Errorf("JSON 保存不可隐式删除%s %s，请在对应列表确认删除或解除绑定", kind, id)
		}
		return nil
	}
	for _, ch := range current.Channels {
		if err := check("推送渠道", ch.ID); err != nil {
			return err
		}
	}
	for _, d := range current.Devices {
		if err := check("设备", d.ID); err != nil {
			return err
		}
	}
	for _, p := range current.Parsers {
		if err := check("解析器", p.ID); err != nil {
			return err
		}
	}
	for _, a := range current.Alerts {
		if err := check("告警规则", a.ID); err != nil {
			return err
		}
	}
	for _, t := range current.Templates {
		if err := check("通知模板", t.ID); err != nil {
			return err
		}
	}
	for _, t := range current.ModelTemplates {
		if err := check("型号绑定", modelKey(t.Type, t.Vendor, t.Model)); err != nil {
			return err
		}
	}
	return nil
}
