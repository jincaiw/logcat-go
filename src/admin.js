(()=>{
'use strict';
const accountMenu = document.querySelector('.account-menu');
if (accountMenu) {
  const trigger = accountMenu.querySelector('summary');
  const mobile = matchMedia('(max-width:760px)');
  const syncAccount = () => {
    accountMenu.open = mobile.matches;
    trigger.tabIndex = mobile.matches ? -1 : 0;
  };
  syncAccount();
  mobile.addEventListener('change', syncAccount);
  document.addEventListener('click', e => {
    if (!mobile.matches && !accountMenu.contains(e.target)) accountMenu.open = false;
  });
  accountMenu.addEventListener('focusout', e => {
    if (!mobile.matches && e.relatedTarget && !accountMenu.contains(e.relatedTarget)) accountMenu.open = false;
  });
  document.addEventListener('keydown', e => {
    if (!mobile.matches && accountMenu.open && e.key === 'Escape') {
      accountMenu.open = false;
      trigger.focus();
    }
  });
}
// Progressive enhancement only. The Go handler remains the source of validation and persistence.
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>Array.from(r.querySelectorAll(s));
function make(tag,text,cls){const el=document.createElement(tag);if(text!=null)el.textContent=text;if(cls)el.className=cls;return el;}
for(const b of $$('[data-confirm]')) b.addEventListener('click',e=>{if(!confirm(b.dataset.confirm))e.preventDefault()});
const logFilter=$('#log-filter');
if(logFilter){
 const date=$('[name=date]',logFilter), loaded=$('[name=loaded_date]',logFilter), file=$('[name=file]',logFilter);
 if(date&&loaded&&file){
  const original=Array.from(file.options).map(o=>o.cloneNode(true)), selected=file.value;
  const sync=()=>{const changed=date.value!==loaded.value;if(changed&&!file.disabled){const o=make('option','查看后加载文件');o.value='';file.replaceChildren(o);file.disabled=true}else if(!changed&&file.disabled){file.replaceChildren(...original.map(o=>o.cloneNode(true)));file.value=selected;file.disabled=false}};
  date.addEventListener('input',sync);date.addEventListener('change',sync);sync();
 }
}
const sampleForm=$('#sample-test form');
if(sampleForm){
 const example=$('#sample-example',sampleForm);
 const invalidate=()=>{
   $('#sample-results').hidden=true;
   const notice=$('main > .message');if(notice)notice.hidden=true;
 };
 sampleForm.addEventListener('input',invalidate);
 sampleForm.addEventListener('change',invalidate);
 const device=$('[name=device]',sampleForm),source=$('[name=source]',sampleForm),parser=$('[name=parser]',sampleForm);
 if(device&&source&&parser){
  let manualIP=device.value?'':source.value;
  source.addEventListener('input',()=>{manualIP=source.value});
  const sync=()=>{
   const opt=device.selectedOptions[0],ids=(opt.dataset.parsers||'').split(' ');
   source.readOnly=!!device.value;
   source.value=device.value?opt.dataset.ip:manualIP;
   for(const item of parser.options){
    item.hidden=!!device.value&&!!item.value&&!ids.includes(item.value);
    item.disabled=item.hidden;
   }
   if(parser.selectedOptions[0]?.disabled)parser.value='';
  };
  device.addEventListener('change',sync);
  sync();
 }
 // Redacted vendor captures. The SkyEye datagram retains its original cutoff.
 const samples = {
   "skyeye": "<158>Jan  5 09:20:01 skyeye SyslogClient[1]: 2026-01-05 09:20:01|!192.0.2.21|!alarm|!{\"_origin\": {\"sport\": 63372, \"dport\": 22, \"rule_name\": \"疑似SSH账号暴力猜解\", \"proto\": \"ssh\", \"hit_end\": 19, \"hit_start\": 0, \"sip\": \"192.0.2.11\", \"dip\": \"198.51.100.22\"}, \"attack_type\": \"暴力猜解\", \"hazard_rating\": \"中危\", \"host_state\": \"企图\", \"first_access_time\": \"2026-01-05 09:20:00\", \"masked\": \"" + "*".repeat(1647),
   "ips": "<5> time=2026-01-05 09:21:00;device_type=IPS;manufacturers=;product=;log_type=ips;danger_degree=3;pkt_len=;pkt_data=;breaking_sighn=0;event=[10139]Linux Kernel SNMP NAT Helper远程拒绝服务攻击漏洞(CVE-2006-2444);last_count=4;src_mac=02:00:00:00:00:01;src_addr=192.0.2.15;src_port=53120;dst_mac=02:00:00:00:00:02;dst_addr=198.51.100.16;dst_port=162;user=;smt_user=;proto=SNMP;attack=16;os=;service=;pop=;",
   "access": "<30>Jan  5 09:22:00 demo-waf safeline_event[1]: {\"scheme\": \"http\", \"src_ip\": \"192.0.2.12\", \"src_port\": 51234, \"dst_ip\": \"198.51.100.24\", \"dst_port\": 8080, \"req_start_time\": 1767576120000, \"host\": \"app.example.org\", \"method\": \"GET\", \"url_path\": \"/index.html\", \"event_id\": \"22222222222222222222222222222222\", \"timestamp\": 1767576120}",
   "attack": "<30>Jan  5 09:22:00 demo-waf safeline_event[1]: {\"scheme\": \"http\", \"src_ip\": \"192.0.2.12\", \"src_port\": 51234, \"dst_ip\": \"198.51.100.24\", \"dst_port\": 8080, \"req_start_time\": 1767576120000, \"host\": \"app.example.org\", \"method\": \"GET\", \"url_path\": \"/api/report\", \"status_code\": 500, \"event_id\": \"11111111111111111111111111111111\", \"rsp_rule_id\": \"m_response\", \"timestamp\": 1767576120, \"req_action\": \"allow\", \"rsp_attack_type\": \"info_leak\", \"rsp_risk_level\": \"high\"}"
 };
 example.hidden=false;
 example.addEventListener('change',()=>{
  const kind=example.value;
  if(!kind)return;
  example.value='';
  if(!source.readOnly){
   // An example address may already belong to an unrelated registered device.
   const preferred=({skyeye:'192.0.2.21',ips:'192.0.2.41'})[kind]||'192.0.2.31';
   const parser=({skyeye:'skyeye',ips:'ips'})[kind]||'logcat_safeline';
   const registered=$$('[name=device] option[data-ip]',sampleForm);
   const collision=registered.find(o=>o.dataset.ip===preferred);
   let ip=preferred;
   if(collision&&!collision.dataset.parsers.split(' ').includes(parser)){
    const used=new Set(registered.map(o=>o.dataset.ip));
    const free=Array.from({length:254},(_,i)=>'192.0.2.'+(i+1)).find(v=>!used.has(v));
    ip=free||'';
   }
   source.value=ip;
   source.dispatchEvent(new Event('input'));
  }
  parser.value='';
  const area=$('[name=sample]',sampleForm);
  area.value=samples[kind];area.dispatchEvent(new Event('input',{bubbles:true}));
 });
}
const editor=$('#entity-editor');
if(editor){
 const form=$('form',editor); form.addEventListener('submit',e=>{if($$('.rule-visual',form).some(h=>h.previousElementSibling?.readOnly)){e.preventDefault();alert('请先应用或取消可视化编辑。')}}); const multiple=$('select[multiple]',form);
 if(multiple){
  const host=multiple.closest('label'),grid=host.parentElement;
  const extra=make('details',null,'notify-group'),fields=make('div',null,'fields');
  extra.append(make('summary','更多设备信息 · 编号、厂商、型号与分组'),fields);
  for(const key of ['id','vendor','model','group']){
   const label=$('[data-key="'+key+'"]',grid);
   if(label){fields.append(label);$('input',label).oninvalid=()=>extra.open=true}
  }
  const picker=make('div',null,'parser-picker'),tools=make('div',null,'parser-tools'),checks=make('div',null,'parser-checks');
  const search=make('input'),count=make('small'),only=make('button','仅看已选','secondary compact'),empty=make('small','没有符合条件的解析器');
  search.type='search';search.placeholder='搜索解析器名称、ID 或设备类型';search.setAttribute('aria-label','搜索解析器');
  search.onkeydown=e=>{if(e.key==='Enter')e.preventDefault()};
  only.type='button';count.setAttribute('aria-live','polite');
  tools.append(search,count,only);
  picker.append(make('strong','关联解析器（必选，可多选）'),tools,checks,empty,multiple,make('small','只使用已关联的解析器处理该设备日志。'));
  host.replaceWith(picker);grid.append(extra);
  multiple.hidden=true;multiple.required=false;
  let selectedOnly=false;
  const rows=Array.from(multiple.options,o=>{
   const label=make('label'),box=make('input');box.type='checkbox';box.checked=o.selected;
   box.onchange=()=>{o.selected=box.checked;refresh()};
   label.append(box,document.createTextNode(o.text));checks.append(label);
   return {label,o,text:(o.text+' '+o.value).toLowerCase()}
  });
  function refresh(){
   let visible=0;
   for(const r of rows){r.label.hidden=selectedOnly&&!r.o.selected||!r.text.includes(search.value.trim().toLowerCase());if(!r.label.hidden)visible++}
   count.textContent='已选 '+multiple.selectedOptions.length+' / '+rows.length;
   empty.hidden=visible>0;only.textContent=selectedOnly?'显示全部':'仅看已选';
   only.setAttribute('aria-pressed',String(selectedOnly))
  }
  search.oninput=refresh;only.onclick=()=>{selectedOnly=!selectedOnly;search.value='';refresh()};refresh();
  form.addEventListener('submit',e=>{if(!multiple.selectedOptions.length){e.preventDefault();selectedOnly=false;search.value='';refresh();count.textContent='请至少关联一个解析器';search.focus()}});
 }

 const rawSteps=$('textarea[name=steps]',form);
 if(rawSteps){
   const input=['input','输入字段','留空使用正文'];
   const output=['output','输出字段','字段名'];
   const kv=[input,['arg','字段分隔符',';'],['extra','键值分隔符','=']];
   const kinds={
     grok:['Grok 模式',input,['arg','模式','%{IP:src_ip}']],syslog:['Syslog 报文头'], header:['关键字识别',['arg','关键字','skyeye']],
     tag:['Syslog 应用名或消息 ID',['arg','标识','safeline_event']],
     split:['分隔符切分',input,['arg','分隔符','|!'],['output','字段名（逗号分隔）','time,ip,kind,payload']],
     filter:['条件过滤',['input','字段','category'],['arg','操作符'],['extra','比较值','alarm']],
     json:['JSON',input],json_prefix:['JSON · 允许截断',input],
     kv:['KV 键值对',...kv],kv_quoted:['KV 带引号',...kv],
     regex_optional:['正则提取（可选）',input,['arg','命名捕获表达式','(?P<name>.+)']],
     regex:['正则提取',input,['arg','命名捕获表达式','(?P<name>.+)']],
     cef:['CEF',input],leef:['LEEF',input],
     fallback:['字段回退',['input','依次取值（逗号分隔）','name,title'],output,['arg','默认值','未知']],
     enum:['枚举替换',input,output,['arg','原值'],['extra','替换值']],
     upper:['转大写',input,output],lower:['转小写',input,output],trim:['去除首尾空白',input,output],
     number:['转数值',input,output],time:['时间格式化',input,output],
     skyeye:['天眼字段标准化'],ips:['IPS 字段标准化'],system:['系统指标标准化'],safeline:['雷池 WAF 字段标准化']
   };
   const steps=JSON.parse(rawSteps.value||'[]');
   const panel=make('div',null,'pipeline');
   rawSteps.closest('label').before(panel);
   rawSteps.closest('label').hidden=true;
   rawSteps.required=false;
   const save=()=>{rawSteps.value=JSON.stringify(steps);rawSteps.dispatchEvent(new Event('input',{bubbles:true}))};
   rawSteps.addEventListener('reload',e=>{
     for(const [op,label] of Object.entries(e.detail||{}))kinds[op]=[label,input,['arg','参数']];
     steps.splice(0,steps.length,...JSON.parse(rawSteps.value));draw()
   });
   function button(label,action,disabled=false){
     const b=make('button',label,'secondary compact');b.type='button';b.disabled=disabled;b.addEventListener('click',action);return b;
   }
   function draw(focus){
     panel.replaceChildren();
     steps.forEach((step,i)=>{
       const row=make('div',null,'pipeline-step'), head=make('div',null,'pipeline-head');
       const select=make('select');select.setAttribute('aria-label','步骤 '+(i+1)+' 类型');
       if(!Object.hasOwn(kinds,step.op))kinds[step.op]=[step.op,input,['arg','参数']];
       for(const [id,[label]] of Object.entries(kinds))select.add(new Option(label,id,false,id===step.op));
       select.addEventListener('change',()=>{
         const op=select.value;
         steps[i]={op,...(op.startsWith('kv')?{arg:';',extra:'='}:op==='filter'?{arg:'eq'}:{})};
         for(const [key] of kinds[op].slice(1)){
           if((key==='input'||key==='output') && step[key] && !step[key].includes(','))steps[i][key]=step[key];
         }
         draw(i);
       });
       function move(index){steps.splice(index,0,steps.splice(i,1)[0]);draw(index)}
       head.append(make('span',String(i+1),'step-num'),select,
         button('上移',()=>move(i-1),!i),button('下移',()=>move(i+1),i===steps.length-1),
         button('移除',()=>{steps.splice(i,1);draw(Math.min(i,steps.length-1))},steps.length===1));
       row.append(head);
       const fields=make('div',null,'pipeline-args');
       for(const [key,title,placeholder] of kinds[step.op].slice(1)){
         const label=make('label',title),op=step.op==='filter'&&key==='arg';
         const control=make(op?'select':'input');
         if(op){for(const id of ['eq','ne','contains','exists','gte','lte'])control.add(new Option(id,id))}
         control.dataset.param=key;control.value=step[key]||'';control.placeholder=placeholder||'';
         control.addEventListener('input',()=>{step[key]=control.value;save()});
         label.append(control);fields.append(label);
       }
       if(fields.childElementCount)row.append(fields);
       panel.append(row);
       if(i===focus)select.focus();
     });
     panel.append(button('＋ 添加步骤',()=>{steps.push({op:'json'});draw(steps.length-1)},steps.length>=24),
       make('small','输入留空时读取报文正文。后续步骤可以引用前面提取的字段，嵌套字段用点号连接。'));
     save();
   }
   draw();
 }
 const group=$('[name=device_group]',form), device=$('[name=device_id]',form);if(group&&device){group.addEventListener('change',()=>{if(group.value)device.value=''});device.addEventListener('change',()=>{if(device.value)group.value=''})}
 // Editable condition rows. Raw text remains the source; untouched complex values are preserved.
 for(const name of ['match','conditions','mapping','enums']){
  const raw=$(`textarea[name=${name}]`,form);if(!raw)continue;
  const host=make('div',null,'rule-visual');const launch=make('button','打开可视化编辑','secondary compact');launch.type='button';raw.after(host);host.append(launch);
  launch.addEventListener('click',()=>{
   const mode=name==='mapping'?'mapping':name==='enums'?'enums':'condition';let rows=[];
   try{for(const line of raw.value.split(/\r?\n/).filter(x=>x.trim())){if(mode==='condition'&&line.trim().startsWith('{')){let c=JSON.parse(line);if(!['field','operator','value'].every(k=>typeof c[k]==='string'))throw Error();rows.push([c.field,c.operator,c.value]);}else if(mode==='mapping'){const i=line.indexOf('=');if(i<1)throw Error();rows.push([line.slice(0,i).trim(),line.slice(i+1).trim()]);}else{const a=line.split('|');if(a.length<3)throw Error();rows.push([a[0].trim(),a[1].trim(),a.slice(2).join('|').trim()])}}}catch(e){alert('当前内容无法无损转换，请继续使用文本编辑。');return}
   if(rows.some(r=>r.some(x=>/[\r\n]/.test(x)))){alert('包含换行的条件值请使用原始文本，避免转换丢失。');return}
   if(mode==='enums'&&rows.some(r=>r.some(x=>x.includes('|')))){alert('复杂枚举请保留原始文本编辑。');return}
   const original=raw.value;host.replaceChildren();const list=make('div');const actions=make('div',null,'line');const add=make('button','新增一行','secondary compact'),apply=make('button','应用到草稿','compact'),cancel=make('button','取消','secondary compact');for(const x of [add,apply,cancel])x.type='button';actions.append(add,apply,cancel);host.append(list,actions);raw.readOnly=true;
   function addRow(r){const row=make('div',null,'rule-row');let labels=mode==='mapping'?['标准字段','原始字段']:mode==='enums'?['标准字段','原始值','标准值']:['字段','操作符','值'];labels.forEach((label,i)=>{let x;if(i===0 && ['mapping','enums'].includes(mode) && form.labFields){
     x=make('select');x.add(new Option('选择标准字段',''));
     for(const key of form.labFields)x.add(new Option(key,key));
     if(r[0]&&!form.labFields.includes(r[0]))x.add(new Option(r[0],r[0]))
    }else if(mode==='condition'&&i===1){x=make('select');for(const op of ['eq','ne','contains','exists','gte','lte']){let o=make('option',op);o.value=op;x.append(o)}if(r[i]&&!Array.from(x.options).some(o=>o.value===r[i])){let o=make('option',r[i]);o.value=r[i];x.append(o)}}else{x=make('input');x.type='text';x.placeholder=label;if(mode==='mapping'&&i===1)x.setAttribute('list','lab-keys');}x.setAttribute('aria-label',label);x.value=r[i]??(i===1&&mode==='condition'?'eq':'');row.append(x)});const del=make('button','移除','secondary compact');del.type='button';del.addEventListener('click',()=>row.remove());row.append(del);list.append(row)}
   const initial=JSON.stringify(rows);rows.forEach(addRow);add.addEventListener('click',()=>addRow([]));
   const close=()=>{raw.readOnly=false;host.replaceChildren(launch)};cancel.addEventListener('click',()=>{raw.value=original;close()});apply.addEventListener('click',()=>{const out=$$('.rule-row',list).map(row=>$$('input,select',row).map(x=>x.value));if(JSON.stringify(out)===initial){raw.value=original;close();return}if(out.some(r=>!r[0]||((mode==='mapping'||mode==='enums')&&r.some(x=>!x)))){alert('请完整填写字段和值。');return}if(mode==='mapping'&&out.some(r=>r.some(x=>x.trim()!==x||x.includes('\n'))||r[0].includes('='))||mode==='enums'&&out.some(r=>r.some(x=>x.trim()!==x||x.includes('|')||x.includes('\n')))){alert('该值无法通过此表单无损转换，请保留原值。');return}raw.value=out.map(r=>mode==='condition'?JSON.stringify({field:r[0],operator:r[1],value:r[2]}):mode==='mapping'?r.join(' = '):r.join(' | ')).join('\n');close();raw.dispatchEvent(new Event('input',{bubbles:true}))});
  });
 }
}

})();

(()=>{
 const one=(s,p=document)=>p.querySelector(s), all=(s,p=document)=>Array.from(p.querySelectorAll(s));
 function el(tag,text='',cls=''){const n=document.createElement(tag);n.textContent=text;n.className=cls;return n}
 const people=one('#channels [name=recipients]');
 if(people)people.addEventListener('paste',e=>{
   const text=e.clipboardData.getData('text');if(!text)return;
   e.preventDefault();people.setRangeText(text,people.selectionStart,people.selectionEnd,'end');
   people.value=Array.from(new Set(people.value.split(/[，,;；\s]+/).filter(Boolean))).join('\n')
 });
 const filter=one('#rule-search');
 if(filter){
  const [q,type,state]=filter.children;
  const rows=all('#alerts tbody tr');
  const empty=el('p','未找到符合条件的规则','muted');empty.hidden=true;filter.after(empty);
  filter.oninput=()=>{
   for(const row of rows){
    const builtin=!!one('a[href*="id=legacy:"]',row);
    row.hidden=!row.textContent.toLowerCase().includes(q.value.trim().toLowerCase())||(type.value&&builtin!==(type.value==='内置'))||!!(state.value&&!one('.tag.'+state.value,row))
   }
   empty.hidden=rows.some(r=>!r.hidden)
  }
 }
 const grid=one('#entity-editor .fields');if(!grid)return;
 const field=k=>one('[data-key="'+k+'"]',grid);
 const sample={event_name:'异常访问',device_name:'边界防护设备',device_ip:'192.0.2.10',src_ip:'192.0.2.25',dst_ip:'198.51.100.8',src_port:'54321',dst_port:'443',protocol:'TCP',event_time:'2026-12-17 10:20:00',severity:'高危',severity_label:'高危',severity_rank:'3',action:'阻断',original_title:'设备原始告警',original_content:'事件名称：异常访问\n危险等级：高危',host:'demo.example',uri:'/login',method:'POST',device_type:'WAF'};
 const render=text=>text.replace(/\{\{\.([a-z_]+)\}\}/g,(_,key)=>sample[key]||'—');
 if(field('content')){
  const box=el('div','','notify-group template-grid'),left=el('div'),right=el('div');
  const title=one('[name=title]',grid),body=one('[name=content]',grid),output=el('pre');
  const insert=el('select');insert.setAttribute('aria-label','插入字段');insert.add(new Option('插入字段…',''));
  for(const k of Object.keys(sample))insert.add(new Option(k+' · '+sample[k],k));
  const update=()=>output.textContent=render(title.value+'\n\n'+body.value);
  let target=body;
  for(const f of [title,body]){f.onfocus=()=>target=f;f.oninput=update}
  insert.onchange=()=>{if(insert.value){target.setRangeText('{{.'+insert.value+'}}',target.selectionStart,target.selectionEnd,'end');insert.value='';target.focus();update()}};
  const examples=el('select');examples.setAttribute('aria-label','切换模板示例');
  const variants=[['WAF','异常访问','阻断'],['IPS','异常流量','告警'],['天眼','暴力破解','检测']];
  variants.forEach(([name],i)=>examples.add(new Option(name+' 示例',i)));
  examples.onchange=()=>{[sample.device_type,sample.event_name,sample.action]=variants[+examples.value];sample.original_content='事件名称：'+sample.event_name+'\n危险等级：高危';update()};
  left.append(field('title'),field('content'),insert);right.append(el('h4','实时预览 · 示例数据'),examples,output,el('small','未提供的示例字段显示为 —。实际内容以样本测试为准。'));box.append(left,right);grid.append(box);update();return
 }
 if(!field('route_default'))return;
 const labels=all('[data-key^="route_"]',grid),base=field('template_id'),baseSelect=one('select',base);
 const hasModels=Number(one('#alerts').dataset.models)>0;
 base.hidden=true;
 const isNew=!one('#entity-editor [name=original]').value;
 const more=el('details','','notify-group'),advanced=el('div','','fields');
 more.append(el('summary','高级设置 · 去重、过滤与覆盖策略'),advanced);
 for(const k of ['policy_id','dedup_limit','dedup_seconds','dedup_fields','exclude_keywords','allow_partial']){const n=field(k);if(n)advanced.append(n)}
 
 const condition=field('conditions')||field('ips_min')||field('sky_levels')||field('cpu');
 grid.prepend(el('h4','基本信息','parser-section'));
 if(condition)condition.before(el('h4','触发条件','parser-section'));
 const area=el('div','','notify-group'),lines=el('div'),add=el('select'),hint=el('small');
 add.setAttribute('aria-label','添加通知渠道');
 area.append(lines,add,hint);grid.append(base,area,more);
 const test=el('a','使用日志样本测试 ↗');test.href='/rules';test.target='_blank';test.rel='noopener';more.after(test);
 const names=new Map();
 function refresh(){
  add.replaceChildren(new Option('＋ 添加通知渠道',''));
  let count=0;
  labels.forEach((label,i)=>{
   const s=one('select',label);
   label.parentElement.hidden=!s.value;
   if(!s.value)add.add(new Option(names.get(label),String(i)));
   else count++
  });
  add.hidden=add.options.length===1;
  hint.textContent=count?'':'请至少添加一个渠道';

 }
 for(const label of labels){
  const s=one('select',label);names.set(label,label.firstChild.textContent);
  const channel=el('div');channel.append(el('small','推送渠道'),el('strong',names.get(label)));
  label.firstChild.textContent='通知模板';
  // Keep routing controls separate from the template catalog.
  const initial=s.value, inherited=!isNew&&initial==='@inherit';
  const fallback=baseSelect.value||'logcat_original';
  for(const o of Array.from(s.options))if(!o.value||o.value==='@inherit')o.remove();
  s.value=initial==='@inherit'?fallback:initial;
  const keep=el('input');keep.type='checkbox';keep.checked=inherited;keep.style.width='auto';
  const policy=el('label');policy.append(keep,' 沿用型号绑定');policy.hidden=!inherited||!hasModels;
  channel.append(policy);
  s.form.addEventListener('formdata',e=>{
   if(!s.value)e.formData.set(s.name,'');
   else if(keep.checked&&s.value===fallback)e.formData.set(s.name,'@inherit');
  });
  const line=el('div','','delivery-line'),remove=el('button','移除','secondary compact'),preview=el('details'),out=el('pre');
  const dest=all('template[data-target]').find(t=>t.dataset.target===s.name);
  preview.append(el('summary','接收人与预览'),el('small',dest?.content.textContent||''),out);
  function update(){
   const id=s.value;
   const t=all('template[data-message]').find(t=>t.dataset.message===id);
   out.textContent='示例数据 · '+id+'\n'+(t?render(t.content.textContent):'')+(keep.checked&&hasModels?'\n型号绑定可能覆盖此模板，请用样本测试核实。':'')
  }
  keep.onchange=()=>{if(keep.checked)s.value=fallback;update()};s.onchange=()=>{keep.checked=false;update();refresh()};update();
  remove.type='button';remove.onclick=()=>{s.value='';preview.open=false;refresh()};
  line.append(channel,label,preview,remove);lines.append(line)
 }
 add.onchange=()=>{if(add.value==='')return;const s=one('select',labels[+add.value]);s.value='standard_event';s.onchange();s.focus()};
 grid.closest('form').addEventListener('submit',e=>{if(!labels.some(l=>one('select',l).value)){e.preventDefault();hint.textContent='请至少添加一个渠道';add.focus()}});
 refresh()
})();

document.getElementById('copy-storage')?.addEventListener('click', async () => {
  const command = document.getElementById('storage-command');
  const status = document.getElementById('storage-status');
  try {
    await navigator.clipboard.writeText(command.textContent);
    status.textContent = '命令已复制';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(command);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    status.textContent = '已选中命令，请手动复制';
  }
});

document.getElementById('restart-button')?.addEventListener('click', async event => {
  const button = event.currentTarget;
  const status = document.getElementById('restart-status');
  const settings = document.querySelector('#settings form');
  if (Array.from(settings.elements).some(el => el.tagName === 'SELECT'
    ? el.selectedIndex !== Math.max(0, Array.from(el.options).findIndex(o => o.defaultSelected))
    : el.defaultValue !== undefined && el.value !== el.defaultValue)) {
    status.textContent = '有未保存的修改，请先保存或刷新页面放弃修改。';
    return;
  }
  if (!confirm('确认重启 LogCat？日志接收会短暂中断，运行统计将清零，所有管理员需重新登录。')) return;
  button.disabled = true;
  status.textContent = '正在检查已保存的配置…';
  let boot;
  try {
    const response = await fetch('/restart', {method:'POST', body:new URLSearchParams({csrf:button.dataset.csrf,confirm:'restart'})});
    if (response.redirected) {location.replace('/login');return;}
    const note = await response.text();
    if (response.status !== 202) {
      status.textContent = note || '重启请求失败，请刷新后重试。';
      button.disabled = false;
      return;
    }
    boot = response.headers.get('X-Logcat-Boot');
    if (note) {status.textContent = '已请求重启。'+note;return;}
  } catch {
    status.textContent = '未收到确认，请刷新页面检查服务状态。';
    return;
  }
  status.textContent = '正在重启，完成后将返回登录页…';
  const deadline = Date.now()+45000;
  while (Date.now()<deadline) {
    await new Promise(resolve => setTimeout(resolve,1000));
    const controller = new AbortController();
    const timer = setTimeout(()=>controller.abort(),2500);
    try {
      const r = await fetch('/login',{cache:'no-store',signal:controller.signal});
      const next = r.headers.get('X-Logcat-Boot');
      if (r.ok && next && next!==boot) {location.replace('/login');return;}
    } catch {} finally {clearTimeout(timer);}
  }
  status.textContent = '暂未确认重启完成，请检查服务状态和管理地址。';
});

// Keep navigation and native tables usable without JavaScript.
(() => {
  const nav = document.querySelector('aside nav');
  if (!nav) return;
  nav.id = 'main-navigation';
  const toggle = document.createElement('button');
  toggle.type = 'button';
  toggle.className = 'menu-switch secondary';
  toggle.setAttribute('aria-controls',nav.id);
  const expand = open => {
    toggle.setAttribute('aria-expanded',String(open));
    toggle.textContent = open ? '收起菜单' : '☰  菜单';
  };
  expand(false);
  toggle.onclick = () => expand(toggle.getAttribute('aria-expanded') !== 'true');
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && toggle.offsetWidth && toggle.getAttribute('aria-expanded') === 'true') {
      expand(false);
      toggle.focus();
    }
  });
  document.querySelector('aside .brand').append(toggle);
  for (const table of document.querySelectorAll('.tablewrap > table:not(.log-table)')) {
    if (!table.tHead || table.closest('.stats-content')) continue;
    const headings = Array.from(table.tHead.rows[0].cells, cell => cell.textContent.trim());
    if (headings.length < 3) continue;
    for (const row of table.tBodies[0].rows) {
      for (const cell of row.cells) cell.dataset.label = headings[cell.cellIndex];
    }
    table.parentElement.classList.add('responsive-list');
  }
})();

(() => {
  const button = document.getElementById('enable-push');
  const dialog = document.getElementById('push-confirm');
  if (!button || !dialog) return;
  button.hidden = false;
  button.onclick = () => dialog.showModal();
  dialog.querySelector('button[type=button]').onclick = () => dialog.close();
})();

(() => {
  const list = document.querySelector('.archive-list');
  if (!list) return;
  list.addEventListener('click', async event => {
    const button = event.target.closest('[data-copy-body]');
    if (!button) return;
    const form = button.form;
    const status = form.querySelector('[role=status]');
    try {
      const bytes = Uint8Array.from(atob(button.dataset.copyBody), c => c.charCodeAt(0));
      const text = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes);
      await navigator.clipboard.writeText(text);
      status.textContent = '原文已复制';
    } catch {
      const detail = form.closest('article').querySelector('.archive-payload');
      detail.open = true;
      const range = document.createRange();
      range.selectNodeContents(detail.querySelector('pre'));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      status.textContent = '原文已选中，请手动复制';
    }
  });
})();
