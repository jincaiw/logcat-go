package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func parserID(rs RuleSet, f url.Values) string {
	if id := strings.TrimSpace(f.Get("id")); id != "" {
		return id
	}
	return nextEntityID(rs, "/parsers")
}

func attachParser(next *RuleSet, id, device string) error {
	if device == "" {
		return nil
	}
	for i := range next.Devices {
		d := &next.Devices[i]
		if d.ID != device {
			continue
		}
		if !has(d.ParserIDs, id) {
			d.ParserIDs = append(d.ParserIDs, id)
		}
		return nil
	}
	return fmt.Errorf("要关联的设备不存在")
}

func testUpdate(active, draft *Engine, id string) error {
	if old := active.lookupParser(id); old != nil {
		if err := draft.checkCases(id, old.Info); err != nil {
			return fmt.Errorf("原模板%w", err)
		}
	}
	cp := draft.lookupParser(id)
	if cp == nil {
		return fmt.Errorf("无效解析器")
	}
	return draft.checkCases(id, cp.Info)
}

func (w *Web) parserAPI(rw http.ResponseWriter, r *http.Request) {
	active := w.s.engine.Load()
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	send := func(data any, err error) {
		if err != nil {
			rw.WriteHeader(400)
			data = map[string]string{"error": err.Error()}
		}
		_ = json.NewEncoder(rw).Encode(data)
	}
	if r.Method == "GET" {
		id := r.URL.Query().Get("export")
		if id != "" {
			cp := active.lookupParser(id)
			if cp == nil {
				http.NotFound(rw, r)
				return
			}
			pack := packFor(cp.ParserRule)
			if _, err := unpack(pretty(pack)); err != nil {
				send(nil, err)
				return
			}
			rw.Header().Set("Content-Disposition", `attachment; filename="`+id+`.json"`)
			_, _ = rw.Write([]byte(pretty(pack)))
			return
		}
		var fields []string
		for _, k := range sortedKeys(allowedFields) {
			if mappable(k) {
				fields = append(fields, k)
			}
		}
		extensions := map[string]string{}
		for k, ext := range stepExtensions {
			extensions[k] = ext.Label
		}
		previous := w.previousPack(active.lookupParser(r.URL.Query().Get("editing")))
		send(map[string]any{"previous": previous, "fields": fields, "extensions": extensions, "patterns": sortedKeys(grokTypes), "library": parserLibrary(), "model": modelName()}, nil)
		return
	}
	f := r.PostForm
	if f.Get("edit_revision") != revision(active.Rules) {
		send(nil, fmt.Errorf("配置已变化，请刷新后重试"))
		return
	}
	switch f.Get("task") {
	case "import", "model":
		raw := f.Get("pack")
		if f.Get("task") == "model" {
			var err error
			raw, err = askLocalModel(r.Context(), f.Get("sample"), f.Get("consent"))
			if err != nil {
				send(nil, err)
				return
			}
		}
		pack, err := unpack(raw)
		send(pack.form(), err)
	case "detect", "trial":
		samples, err := sampleLines(f.Get("sample"))
		if err != nil {
			send(nil, err)
			return
		}
		if f.Get("task") == "detect" {
			send(active.suggest(samples), nil)
			return
		}
		if !f.Has("steps") {
			send(nil, fmt.Errorf("缺少解析流程"))
			return
		}
		f.Set("op", "save_entity")
		id := parserID(active.Rules, f)
		var next RuleSet
		if f.Get("reuse_id") != "" {
			id = f.Get("reuse_id")
			next, err = reuseRules(active, f, false)
		} else {
			next, err = updateEntity(active.Rules, "/parsers", f)
		}
		if err != nil {
			send(nil, err)
			return
		}
		draft, err := compileRules(next, active.c)
		if err != nil {
			send(nil, err)
			return
		}
		ip := previewIP(draft, f)
		rows, impact, err := trialBatch(active, draft, id, ip, samples)
		if err != nil {
			send(nil, err)
			return
		}
		cp := draft.lookupParser(id)
		summary := map[string]any{"rows": rows, "id": id, "impact": impact, "steps": cp.Steps, "ip": ip}
		if cp.profile != "" && draft.builtinRules[id] == nil {
			summary["warning"] = "复制内置步骤不会继承原 ID 绑定的告警。需要保留原告警时，请选择复用。"
		}
		if e := testUpdate(active, draft, id); e != nil {
			summary["regression"] = e.Error()
		}
		if _, e := draft.forSample(ip, id); e != nil {
			summary["scope"] = e.Error()
		}
		send(summary, err)
	default:
		send(nil, fmt.Errorf("未知操作"))
	}
}
