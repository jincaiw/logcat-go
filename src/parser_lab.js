(async()=>{
'use strict';
const $=id=>document.getElementById('lab-'+id);
const lab=document.getElementById('parser-lab');
if(!lab)return;
const form=lab.closest('form'), field=k=>form.elements.namedItem(k);
const create=(tag,text='',cls='')=>{
 const el=document.createElement(tag);el.textContent=text;el.className=cls;return el;
};
const notify=(text,warn=false)=>{
 $('notice').textContent=text;$('notice').className=warn?'lab-warn':'';
};
const samples=$('samples'), results=$('results'), suggestion=$('suggestion');
let generation=0, timer, live=false, verified=false;
const reuse=field('reuse_id'), grid=form.querySelector(':scope > .fields'), save=form.querySelector('[value="save_entity"]');
function stage(n){
 Array.from($('progress').children).forEach((li,i)=>{
  li.classList.toggle('done',i+1<n);
  if(i+1===n)li.setAttribute('aria-current','step');else li.removeAttribute('aria-current');
 });
}
function choose(id=''){
 reuse.value=id;
 grid.hidden=save.hidden=$('review').hidden=$('meta').hidden=!!id;
 $('back').hidden=$('reuse').hidden=!id;
 $('reuse').disabled=true;
 $('trial').textContent=id?'验证 '+id:'试跑草稿';
}
stage(1);choose();
const refresh=()=>field('steps').dispatchEvent(new CustomEvent('reload',{detail:catalog.extensions}));
function invalidate(){
 generation++;clearTimeout(timer);results.replaceChildren();verified=false;$('final').hidden=true;$('reuse').disabled=true;
}
function ready(){
 if(['mapping','match','enums'].some(k=>field(k).readOnly))throw Error('请先应用或取消正在编辑的可视化表格。');
}
async function request(task,extra={}){
 ready();
 const data=new URLSearchParams();
 if(task==='trial'){
  const ip=$('ip').value.trim();
  const ipv4=ip.split('.');
  if(!ip.includes(':')&&(ipv4.length!==4||ipv4.some(n=>!/^(0|[1-9][0-9]{0,2})$/.test(n)||Number(n)>255))){
   throw Error('请输入有效测试来源 IP，或选择已登记设备。');
  }
  for(const [k,v] of new FormData(form))data.append(k,v);
  data.set('test_ip',ip);
 }else for(const k of ['csrf','edit_revision'])data.set(k,field(k).value);
 if(task!=='import')data.set('sample',samples.value);
 data.set('task',task);
 for(const [k,v] of Object.entries(extra))data.set(k,v);
 const res=await fetch('/parser-lab',{method:'POST',body:data});
 if(res.redirected)throw Error('登录已过期，请重新登录。');
 if(!res.headers.get('content-type')?.includes('application/json'))throw Error('请求失败，请刷新或检查样本大小。');
 const out=await res.json();
 if(!res.ok)throw Error(out.error);
 return out;
}
async function run(label,fn){
 invalidate();
 const token=generation;
 notify(label);
 try{await fn(()=>token===generation)}
 catch(e){if(token===generation)notify(e.message,true)}
}
const status={parsed:'完整',partial:'部分解析',failed:'失败',unmatched:'未匹配',ambiguous:'匹配冲突',ok:'通过'};
const infoField=field('parser_info');
const metaFields={version:$('version'),vendor:$('vendor'),model:$('device-model'),description:$('description')};
function readInfo(){
 const source=infoField.value.trim();
 const info=source?JSON.parse(source):{version:'1'};
 if(!info||typeof info!=='object'||Array.isArray(info)||info.cases&&!Array.isArray(info.cases))throw Error('模板信息格式不正确。');
 return info;
}
function storeInfo(info){
 infoField.value=JSON.stringify(info,null,2);
 infoField.dispatchEvent(new Event('input',{bubbles:true}));
}
function syncInfo(){
 const container=$('cases');
 container.replaceChildren();
 try{
  const info=readInfo(),cases=info.cases||[];
  $('count').textContent=' · '+(info.version||'未填写')+' · '+cases.length+' 条';
  for(const [key,input] of Object.entries(metaFields)){
   input.disabled=false;
   if(document.activeElement!==input)input.value=info[key]||'';
  }
  cases.forEach((item,i)=>{
   const row=create('div','','line');
   const remove=create('button','移除','secondary compact');remove.type='button';
   remove.onclick=()=>{cases.splice(i,1);storeInfo(info)};
   row.append(create('code',(i+1)+'. '+String(item.sample).slice(0,75)),remove);
   container.append(row);
  });
  if(cases.length){
   const load=create('button','载入用例并试跑','secondary compact');load.type='button';
   load.onclick=()=>{
    if(samples.value&&!confirm('用回归用例替换当前试跑样本？'))return;
    samples.value=cases.map(c=>c.sample).join('\n');samples.dispatchEvent(new Event('input',{bubbles:true}));trial()
   };
   container.append(load);
  }
 }catch{
  $('count').textContent=' · 请检查下方模板信息';
  for(const input of Object.values(metaFields))input.disabled=true;
 }
}
infoField.addEventListener('input',syncInfo);
for(const [key,input] of Object.entries(metaFields)){
 input.oninput=()=>{const info=readInfo();info[key]=input.value;storeInfo(info)}
}
function addCase(row,index){
 let info;
 try{info=readInfo()}catch{return notify('请先修正模板信息。',true)}
 const cases=info.cases||[];
 const sample=samples.value.split('\n').filter(s=>s.trim())[index];
 const expect=Object.fromEntries(Object.entries(row.Fields||{}).filter(([key])=>catalog.fields.includes(key)&&!(key==="vendor"&&row.Fields.device_id)));
 if(cases.length>=16||cases.some(c=>c.sample===sample))return notify('用例已存在或达到 16 条上限。',true);
 if(row.Fields&&!Object.keys(expect).length)return notify('请先映射至少一个标准字段。',true);
 if(!confirm('请确认第 '+(index+1)+' 条原文和输出均已脱敏。原文及预期字段会保存到规则中，随模板导出。'))return;
 info.cases=[...cases,{sample,status:row.Status,expect}];
 storeInfo(info);$('meta').open=true;
}
function showRows(data){
 const {rows,impact,id}=data;
 const n=rows.filter(r=>r.Status==='parsed'&&!r.Quality).length;
 const partial=rows.filter(r=>r.Status==='partial').length;
 const filtered=rows.filter(r=>r.Filtered).length;
 const incomplete=rows.filter(r=>r.Quality).length;
 const hit=rows.filter(r=>r.Winner===id).length;
 const list=items=>items?.join('、')||'无';
 results.replaceChildren(create('strong','完整解析 '+n+' / '+rows.length+' · 部分解析 '+partial+' · 字段待核对 '+incomplete+' · 策略过滤 '+filtered+' · 其他未通过 '+(rows.length-n-partial-filtered-incomplete)));
 results.append(create('div',id+' · '+(data.steps||[]).map(s=>s.op+(s.input?'('+s.input+')':'')).join(' → ')+' · 来源 '+data.ip+' · 实际命中 '+hit+' 条','lab-tip'));
 const events=rows.filter(r=>r.Status==='parsed'||r.Status==='partial');
 if(events.length){
  const stats=['event_name','event_kind','src_ip','dst_ip','severity_rank','action','event_time'].map(k=>{
   const valid=events.filter(r=>r.Fields?.[k]&&!r.Invalid?.includes(k)&&r.Fields[k]!=='未知').length;
   return labels[k]+' '+valid+'/'+events.length;
  });
  results.append(create('small','事件有效字段 · '+stats.join(' · '),'lab-tip'));
 }
 if(data.warning)results.append(create('div',data.warning,'lab-warn'));
 if(data.regression)results.append(create('div',data.regression,'lab-warn'));
 else if(!reuse.value&&readInfo().cases?.length)results.append(create('small','已通过回归用例','lab-tip'));
 if(rows.some(r=>r.Winner&&r.Winner!==id))results.append(create('div','部分样本由其他解析器处理，请检查优先级和关联范围。','lab-warn'));
 if(data.scope)results.append(create('small','自动匹配 · '+data.scope+'。单独试跑仍会执行。','lab-tip'));
 for(const [i,r] of rows.entries()){
  const d=create('details'), a=impact.Rows[i];
  const direct=r.Filtered?'策略过滤':r.Quality?'字段待核对':status[r.Status];
  d.open=i===0;
  d.append(create('summary','第 '+(i+1)+' 条 · 单独 '+direct+' / 自动 '+status[r.Auto]+(r.Winner?' · '+r.Winner:'')+(a.Risk?' · '+a.Risk:'')));
  d.append(create('div','生效前 '+(a.OldID||'—')+' · '+status[a.Before]+' → 生效后 '+(a.NewID||'—')+' · '+status[a.After]));
  d.append(create('div','告警规则 '+list(a.Previous)+' → '+list(a.Next)));
  if(a.Changed?.length)d.append(create('div','关键字段变化 · '+list(a.Changed),'lab-warn'));
  if(a.Lost?.length)d.append(create('div','不再命中 · '+list(a.Lost),'lab-warn'));
  if(a.Added?.length)d.append(create('div','新增命中 · '+list(a.Added)));
  if(r.Quality)d.append(create('div',r.Quality,'lab-warn'));
  if(r.Filtered){results.append(d);continue}
  if(r.Reason)d.append(create('div',r.Reason,'lab-warn'));
  if(r.Missing)d.append(create('div','缺失字段 · '+r.Missing.join('、')));
  if(r.Invalid)d.append(create('div','字段格式或枚举无效 · '+r.Invalid.join('、'),'lab-warn'));
  for(const [j,t] of (r.Trace||[]).entries()){
   d.append(create('small',(j+1)+'. '+t.Op+' · '+status[t.Status]+'  '+(t.Fields||[]).join('、'),'lab-tip'));
  }
  if(r.Fields)d.append(create('pre',Object.entries(r.Fields).map(([k,v])=>k+'  '+v).join('\n')));
  const add=create('button','添加为脱敏回归用例','secondary compact');add.type='button';
  add.onclick=()=>addCase(r,i);
  if(!reuse.value)d.append(add);
  results.append(d);
 }
 $('final').hidden=false;
 $('impact').className=impact.Regressions?'lab-warn':'';
 $('impact').textContent='告警影响 · 新增 '+impact.Added+' 次 · 减少 '+impact.Lost+' 次 · 解析器切换 '+impact.Switched+' 条 · 匹配冲突 '+impact.Conflicts+' 条 · 退化 '+impact.Regressions+' 条';
 const already=reuse.value&&device.selectedOptions[0]?.dataset.parsers?.split(' ').includes(id);
 const risk=data.regression||impact.Regressions;
 verified=!risk&&(!reuse.value||!!device.value&&hit>0);
 $('reuse').disabled=!verified||!!already;
 $('reuse').textContent=already?'设备已关联':'保存设备关联';
 $('review').disabled=!!risk;
 $('register').hidden=!reuse.value||!!device.value;
 const params=new URLSearchParams({edit:'new',parser:id});
 if(source.dataset.source||source.value!==source.defaultValue)params.set('source',data.ip);
 $('register').href='/input?'+params;
 $('hint').textContent=risk?'存在退化或回归失败，请调整后重试。':reuse.value?
  !device.value?'请选择上方已登记设备，或先登记新设备。':!hit?'未实际命中，不能保存关联。请核对设备、范围和样本。':
  already?'当前设备已关联 '+id+'，无需重复保存。':
  '仅追加 '+id+' 到 '+device.selectedOptions[0].textContent+'，保留原解析器和告警规则。':
  '仅比较样本的告警规则命中，不模拟去重和发送。保存前请核对开关、范围和必填字段。';
 stage(6);
}
function trial(){
 live=true;stage(5);
 return run('正在试跑…',async current=>{
  const data=await request('trial');
  if(!current())return;
  showRows(data);notify('已按当前配置试跑，请核对逐条结果及告警影响。');
 });
}
function apply(values){
 choose();
 ready();
 for(const [k,v] of Object.entries(values))field(k).value=v;
 refresh();syncInfo();
 suggestion.replaceChildren();
 if(samples.value.trim())trial();else notify('已载入草稿，请粘贴样本试跑。');
}
const labels={event_name:'事件名称',src_ip:'源 IP',dst_ip:'目的 IP',src_port:'源端口',dst_port:'目的端口',severity:'风险等级',severity_rank:'风险数值',action:'处置结果',event_kind:'事件类型',event_time:'事件时间',protocol:'协议',rule_id:'规则编号'};
function targets(select){
 for(const k of [...new Set([...Object.keys(labels),...catalog.fields])]){
  select.add(new Option(labels[k]?labels[k]+' · '+k:k,k));
 }
}
function useExtraction(steps,pairs,device,conversions=[],match=[]){
 if(new Set(pairs.map(p=>p[0])).size!==pairs.length)return notify('标准字段重复，请检查选择。',true);
 const business=pairs.filter(([k,v])=>!v.startsWith('@')&&!['event_time','data_quality','vendor','severity_label'].includes(k));
 if(!business.length)return notify('请映射业务字段，不能只用时间或报文头。',true);
 if(['match','mapping','enums'].some(k=>field(k).readOnly))return notify('请先应用或取消正在编辑的表格。',true);
 const enums=[];
 for(const [box,key,source,dict] of conversions){
  if(!box.checked)continue;
  if(key==='severity_rank'&&!pairs.some(([k])=>k===key)&&pairs.some(([k,v])=>k==='severity'&&v===source))pairs.push([key,source]);
  if(!pairs.some(([k,v])=>k===key&&v===source))return notify('已修改映射，请取消不适用的转换。',true);
  for(const [from,to] of Object.entries(dict))enums.push([key,from,to].join(' | '));
 }
 if(!confirmReplace())return;
 const [target,key]=['event_name','event_id','src_ip','dst_ip'].map(t=>business.find(([k])=>k===t)).find(Boolean)||business[0];
 const conditions=[...match,{field:key,operator:'exists',value:''}];
 apply({steps:JSON.stringify(Array.isArray(steps)?steps:[steps]),mapping:pairs.map(p=>p.join(' = ')).join('\n'),
  match:conditions.map(c=>JSON.stringify(c)).join('\n'),required_fields:target,enums:enums.join('\n'),
  device_type:field('device_type').value||device||'通用'});
}
function confirmReplace(){
 return !(field('mapping').value||field('original').value||field('match').value||field('enums').value||field('steps').value!=='[{"op":"json"}]')||
  confirm('将替换草稿的解析步骤、条件、映射、枚举和必填项。保存前不会发布，继续吗？');
}
let marks=[];
function resetMarks(){marks=[];$('pattern').textContent=''}
function pattern(){
 const body=$('body').value, literal=s=>s.replaceAll('%','%%');
 let end=0,out='';
 for(const m of marks){
  out+=literal(body.slice(end,m.from))+'%{'+m.kind+':'+m.key+'}';end=m.to;
 }
 return out+literal(body.slice(end));
}
function showSuggestion(data){
 resetMarks();choose();$('body').value=data.Body;
 suggestion.replaceChildren();$('groups').replaceChildren();
 stage(3);
 const groups=data.Groups||[];
 const manual=!groups.some(g=>g.Parser||g.Proposal);
 $('grok').open=manual;
 notify((data.Format||'报文头无效')+' · '+data.Total+' 条样本 · '+groups.length+' 组。'+(manual?'请检查原文或标记字段。':'优先复用已有解析器，选择后用全部样本验证。'),manual);
 for(const g of groups){
  const card=create('div','','lab-group'),info=create('div');
  const sep=g.Proposal?.Step?.arg;

  info.append(create('strong',[g.Name,g.Category,g.Rows.length+' 条'].filter(Boolean).join(' · ')),
   create('small','第 '+g.Rows.join('、')+' 条 '+g.Note+(sep?' 分隔符 '+JSON.stringify(sep):'')));
  card.append(info);
  if(g.Parser){
   const use=create('button',(g.Enabled?'复用并验证 · ':'已停用 · ')+g.Parser,'compact');
   use.type='button';use.disabled=!g.Enabled;use.dataset.parser=g.Parser;
   use.onclick=()=>{suggestion.replaceChildren();choose(g.Parser);trial()};
   card.append(use);
  }
  if(g.Proposal){
   const edit=create('button','确认字段与转换','secondary compact');
   edit.type='button';edit.onclick=()=>{live=false;invalidate();choose();showMapping(g.Proposal)};
   card.append(edit);
  }
  $('groups').append(card);
 }
 if(groups.length===1&&groups[0].Proposal&&!groups[0].Parser)showMapping(groups[0].Proposal);
}
function showMapping(data){
 stage(4);suggestion.replaceChildren();
 const conversions=[];
 const grid=create('div','','lab-maps'),rows=[], list=$('keys');
 list.replaceChildren();
 const head=create('div','','lab-map');
 for(const text of ['原始字段','样本值（节选）','标准字段'])head.append(create('strong',text));
 grid.append(head);
 for(const k of data.Keys){
  list.append(new Option(k,k));
  const select=create('select'),row=create('div','','lab-map');
  select.setAttribute('aria-label','映射 '+k);
  select.add(new Option('忽略',''));targets(select);
  select.value=Object.keys(data.Mapping).find(t=>data.Mapping[t]===k)||'';
  row.append(create('code',k),create('code',data.Values[k]),select);grid.append(row);
  rows.push([select,k]);
 }
 const use=create('button','应用映射并试跑','compact');use.type='button';
 suggestion.append(grid);
 if(data.Match?.length)suggestion.append(create('small','分组条件 · '+data.Match.map(c=>c.field+' = '+c.value).join('、'),'lab-tip'));
 for(const [key,dict] of Object.entries(data.Enums||{})){
  const source=data.Mapping[key]||data.Mapping.severity;
  const box=create('input'),label=create('label','','lab-convert');
  box.type='checkbox';
  label.append(box,create('span','转换为'+labels[key]+' · '+source+' · '+data.Values[source]+' → '+dict[data.Values[source]]));
  conversions.push([box,key,source,dict]);suggestion.append(label);
 }
 use.onclick=()=>useExtraction(data.Steps,rows.filter(([el])=>el.value).map(([el,k])=>[el.value,k]),data.Device,conversions,data.Match||[]);
 suggestion.append(use,create('small','请确认映射及可选转换。优先用事件名称、编号或地址作为必填项，可在下方调整。','lab-tip'));
}
function detect(){
 live=false;stage(2);
 run('识别中…',async current=>{
  const data=await request('detect');if(current())showSuggestion(data);
 });
}
function importPack(text,model=false){
 live=false;
 run(model?'等待本机模型…':'校验模板…',async current=>{
  const data=await request(model?'model':'import',model?{consent:'redacted'}:{pack:text});
  if(!current())return;
  if(!confirmReplace()){notify('已取消，草稿保持不变。');return}
  const info=JSON.parse(data.parser_info);
  if(model&&!confirm('请检查模型建议，确认后仅填入草稿。\n'+data.steps.slice(0,1500)+'\n'+data.mapping.slice(0,1000))){notify('已取消。');return}
  if(!samples.value.trim()&&info.cases)samples.value=info.cases.map(c=>c.sample).join('\n');
  $('body').value='';resetMarks();
  apply(data);
 });
}
let catalog;
const device=field('attach_device'),source=$('ip');
let manualIP=source.value;
source.addEventListener('input',()=>{manualIP=source.value});
if(source.dataset.source){
 const found=Array.from(device.options).find(o=>o.dataset.ip===$('ip').value);
 if(found){device.value=found.value;$('ip').readOnly=true}
}
try{
 const response=await fetch('/parser-lab?editing='+encodeURIComponent(field('original').value));
 catalog=await response.json();
 if(!response.ok)throw Error();
}catch{lab.hidden=false;notify('无法加载模板库，请刷新。仍可使用下方编辑器。',true);return}
if(catalog.previous&&$('previous')){
 const prev=catalog.previous;
 $('previous').hidden=false;
 $('previous').textContent='载入上一版 · '+prev.pack.info.version;
 $('previous').title=new Date(prev.saved).toLocaleString();
 $('previous').onclick=()=>importPack(JSON.stringify(prev.pack));
}
lab.hidden=false;
syncInfo();
form.labFields=catalog.fields;
const keys=create('datalist');keys.id='lab-keys';lab.append(keys);
refresh();
for(const name of Object.keys(catalog.library))$('template').add(new Option(name,name));
$('template').onchange=()=>{
 const name=$('template').value;if(name)importPack(JSON.stringify(catalog.library[name]));
 $('template').value='';
};
$('import').onclick=()=>$('file').click();
$('file').onchange=async()=>{
 const file=$('file').files[0];$('file').value='';
 if(!file)return;
 if(file.size>131072)return notify('模板包超过 128 KiB。',true);
 try{importPack(await file.text())}catch{notify('无法读取模板。',true)}
};
if(catalog.model){
 $('model').hidden=false;
 $('model').onclick=()=>{
  if(confirm('仅提交已脱敏的样本给服务器本机模型 '+catalog.model+'。请确认不含口令、令牌或个人信息。'))importPack('',true);
 };
}
for(const kind of catalog.patterns)$('kind').add(new Option(kind,kind));
$('kind').value='WORD';targets($('target'));
$('add').onclick=()=>{
 const {selectionStart:from,selectionEnd:to}=$('body'),key=$('target').value;
 if(from===to||marks.some(m=>m.key===key||from<m.to&&to>m.from))return notify('请选择不重叠的正文片段，每个标准字段只能标记一次。',true);
 marks.push({from,to,key,kind:$('kind').value});marks.sort((a,b)=>a.from-b.from);
 $('pattern').textContent=pattern();notify('已标记 '+marks.length+' 个字段。');
};
$('clear').onclick=resetMarks;
$('use').onclick=()=>useExtraction({op:'grok',arg:pattern()},marks.map(m=>[m.key,m.key]));
$('detect').onclick=detect;$('trial').onclick=trial;
device.addEventListener('change',()=>{
 const ip=device.selectedOptions[0].dataset.ip;
 source.value=ip||manualIP;
 source.readOnly=!!ip;
});
form.addEventListener('input',e=>{
 if(e.target.closest('.rule-visual')||lab.contains(e.target)&&![samples,source,device].includes(e.target))return;
 invalidate();
 if(e.target===samples){stage(1);if(reuse.value)live=false;choose();$('groups').replaceChildren();suggestion.replaceChildren();resetMarks();$('body').value=''}
 notify('');
 if(live&&samples.value.trim())timer=setTimeout(trial,550);
});
$('review').onclick=()=>{stage(7);grid.scrollIntoView();field('id')?.focus({preventScroll:true})};
$('back').onclick=()=>{choose();invalidate();live=false;stage(3);$('groups').scrollIntoView()};
form.addEventListener('submit',e=>{
 if(e.defaultPrevented)return;
 if(!!reuse.value!==(e.submitter===$('reuse'))||samples.value.trim()&&!verified){
  e.preventDefault();trial();lab.scrollIntoView();return;
 }
 stage(7);
});
if(samples.value.endsWith('…'))notify('诊断样本已截断，请从原始日志复制完整报文后再识别。',true);
else if(samples.value)detect();
// A slow catalog request must not steal focus from a field already being edited.
if(document.activeElement===document.body){
 if(location.hash==='#lab-template')$('template').focus();
 if(location.hash==='#parser-lab')samples.focus();
}
})();
