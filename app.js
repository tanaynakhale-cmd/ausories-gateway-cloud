'use strict';
const $=id=>document.getElementById(id);
const make=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
let session=null,page='overview',devices=[],clients=[],selected='',generation=0,refreshSequence=0,timer=null,edit=null,privateProfile=null,loading=false;
let settingsReport=null,settingsDirty=false,settingsSaving=false,settingsRows=[],mapEnabled=false,mapEvent=65536;
const names={overview:'Overview',gateways:'Gateways',users:'Client access',settings:'SMS & settings',audit:'Activity log'};
async function api(path,data){
 const r=await fetch('/api/'+path,data===undefined?{cache:'no-store'}:{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':session?.csrf||''},body:JSON.stringify(data)});
 const j=await r.json();if(!r.ok){const e=Error(j.error||'Request failed');e.status=r.status;throw e}return j;
}
function notice(text='',err=false){$('notice').hidden=!text;$('notice').textContent=text;$('notice').classList.toggle('error',err)}
function failure(e){if(e.status===401&&session){signout();notice('Your session ended. Sign in again.',true)}else notice(e.message,true)}
function metric(k,v){const n=make('div',undefined,'metric');n.append(make('span',k),make('strong',String(v)));return n}
function pill(status,kind){return make('span',status,'pill '+kind)}
function formatDate(t){return t?new Date(t*1000).toLocaleString():'Never'}
function action(label,fn,style='secondary'){const b=make('button',label,style);b.type='button';b.addEventListener('click',fn);return b}
function tr(...cells){const row=make('tr');for(const v of cells){const td=make('td');if(v instanceof Node)td.append(v);else td.textContent=v;row.append(td)}return row}
function emptyRow(text,count){const r=tr(text);r.firstChild.colSpan=count;return r}
function deviceCell(d){const n=make('div');n.append(make('strong',d.label),make('small',d.id));return n}
function statusPill(d){return !d.active?pill('Disabled','warn'):d.online?pill('Recent','good'):pill('Offline / waiting','neutral')}
function showPage(next){if(!session||(!names[next])||(!['overview','settings'].includes(next)&&session.role!=='owner'))return;if(settingsSaving)return;if(page==='settings'&&settingsDirty&&!confirm('Discard unsaved settings?'))return;settingsDirty=false;page=next;generation++;notice();for(const name of Object.keys(names))$(name).hidden=name!==page;document.querySelectorAll('[data-page]').forEach(b=>b.classList.toggle('selected',b.dataset.page===page));$('title').textContent=names[page];refresh()}
function signout(){settingsDirty=false;settingsReport=null;settingsRows=[];settingsSaving=false;$('settings-form').reset();$('phone-fields').replaceChildren();$('map-fields').replaceChildren();$('tokens').replaceChildren();generation++;clearInterval(timer);session=null;devices=[];clients=[];selected='';privateProfile=null;edit=null;for(const d of [$('editor'),$('profile-dialog')])if(d.open)d.close();$('signin').hidden=false;$('workspace').hidden=true;$('nav').hidden=true;$('logout').hidden=true;$('refresh').hidden=true;$('identity').textContent='Secure sign-in';$('role').textContent='';$('context').textContent='AUSORIES CLOUD';$('title').textContent='Sign in';$('login-pw').value='';$('readings').replaceChildren();$('metrics').replaceChildren();$('device-rows').replaceChildren();$('user-rows').replaceChildren();$('audit-rows').replaceChildren();$('edit-fields').replaceChildren()}
async function enter(){session=await api('session');$('signin').hidden=true;$('workspace').hidden=false;$('nav').hidden=false;$('logout').hidden=false;$('refresh').hidden=false;$('identity').textContent=session.user;$('role').textContent=session.role==='owner'?'Owner · administrator':'Client';$('context').textContent='GATEWAY CLOUD · V042';document.querySelectorAll('.owner').forEach(n=>n.hidden=session.role!=='owner');$('staging').textContent='Staging · '+(session.storage==='temporary staging'?'Temporary storage: accounts and telemetry may reset on redeploy. ':'Storage path configured; verify persistence before onboarding. ')+'PLC-triggered SMS remains on the gateway.';showPage('overview');clearInterval(timer);timer=setInterval(()=>{if(session&&(page==='overview'||(page==='settings'&&!settingsDirty&&!settingsSaving))&&!loading)refresh()},5000)}
function overviewStart(){
 const current=devices.find(d=>d.id===selected);
 $('summary').replaceChildren(metric('Assigned gateways',devices.length),metric('Recent messages',devices.filter(d=>d.online).length),metric('Offline / disabled',devices.filter(d=>!d.online).length));
 $('device-select').replaceChildren(...devices.map(d=>{const o=make('option',d.label===d.id?d.id:d.label+' · '+d.id);o.value=d.id;return o}));
 $('device-select').disabled=!devices.length;if(current)$('device-select').value=current.id;
 $('device-name').textContent=current?current.label:'No gateway assigned';$('seen').textContent=current?'Last message: '+formatDate(current.last_seen):'Ask the owner to assign a gateway.';
 $('online').className='pill '+(current?.online?'good':current&&!current.active?'warn':'neutral');$('online').textContent=current?(current.active?(current.online?'Recent gateway message':'Offline / waiting'):'Disabled'):'No access';
 $('readings').replaceChildren();$('metrics').replaceChildren();$('quality').textContent='No current valid HMI data.';$('quality-pill').textContent='No current data';$('quality-pill').className='pill neutral';
}
function overviewReading(j){const p=j.reading;const usable=j.online&&p?.valid;const friendly={vehicle:'Vehicle number',gross:'Gross weight',tare:'Tare weight',net:'Net weight',party:'Party name'};$('quality').textContent=usable?'Latest accepted Modbus snapshot':'No current valid HMI data.';$('quality-pill').textContent=usable?'Live snapshot':'No current data';$('quality-pill').className='pill '+(usable?'good':'neutral');$('readings').replaceChildren(...(usable?Object.entries(p.values).map(([k,v])=>metric(friendly[k]||k,v)):[]));$('metrics').replaceChildren(metric('HTTPS telemetry',j.online?'Recent':j.active?'Waiting':'Disabled'),metric('Signal CSQ',j.online?(p?.csq??'—'):'—'),metric('SMS submitted since boot',j.online?(p?.sms_submitted??'—'):'—'));if(j.last_seen)$('seen').textContent='Last message '+formatDate(j.last_seen)+' · '+j.age_seconds+'s ago'}
async function refresh(){if(!session)return;const g=generation,q=++refreshSequence;loading=true;const current=()=>session&&g===generation&&q===refreshSequence;try{
 const d=await api('devices');if(!current())return;devices=d.devices;
 if(page==='overview'){
  if(!devices.some(d=>d.id===selected))selected=devices[0]?.id||'';
  overviewStart();if(selected){const choice=selected;const j=await api('latest/'+encodeURIComponent(choice));if(current()&&choice===selected)overviewReading(j)}
 }else if(page==='settings'){if(!devices.some(d=>d.id===selected))selected=devices[0]?.id||'';await loadSettingsPage(current)}else if(page==='gateways')renderDevices();else if(page==='users'){const j=await api('users');if(current()){clients=j.users;renderUsers()}}else if(page==='audit'){const j=await api('audit');if(current())$('audit-rows').replaceChildren(...(j.events.length?j.events.map(e=>tr(formatDate(e.ts),e.actor,e.action,e.target)):[emptyRow('No activity logged.',4)]))}
 }catch(e){if(current())failure(e)}finally{if(q===refreshSequence)loading=false}}
function renderDevices(){const rows=devices.map(d=>{const a=make('div',undefined,'actions');a.append(action('Rename',()=>openDevice('rename',d)),action('Rotate token',()=>openDevice('rotate',d)),action(d.active?'Disable':'Enable',()=>openDevice('active',d),d.active?'danger':'secondary'));return tr(deviceCell(d),statusPill(d),formatDate(d.last_seen),a)});$('device-rows').replaceChildren(...(rows.length?rows:[emptyRow('No gateways registered.',4)]))}
function renderUsers(){const rows=[tr(session.user,'Owner','All gateways','Protected')];for(const u of clients){const a=make('div',undefined,'actions');a.append(action('Assign',()=>openUser('assign',u)),action('Reset password',()=>openUser('reset',u)),action('Remove',()=>openUser('remove',u),'danger'));rows.push(tr(u.user,'Client',u.devices.length?u.devices.join(', '):'None',a))}$('user-rows').replaceChildren(...rows)}
function inputField(label,name,value='',type='text',max=100){const l=make('label',label),i=make('input');i.name=name;i.type=type;i.value=value;i.required=true;i.maxLength=max;if(type==='password'){i.minLength=12;i.autocomplete='new-password'}l.append(i);return l}
function choices(ids=[]){const root=make('div');root.append(make('label','Gateway access'));const list=make('div',undefined,'check-list');for(const d of devices){const l=make('label'),i=make('input');i.type='checkbox';i.name='devices';i.value=d.id;i.checked=ids.includes(d.id);l.append(i,document.createTextNode(d.label+' ('+d.id+')'));list.append(l)}if(!devices.length)list.append(make('p','No gateways registered.'));root.append(list);return root}
function editor(title,description,fields,onSave,button='Save'){if(!session||session.role!=='owner')return;edit=onSave;$('edit-title').textContent=title;$('edit-description').textContent=description;$('edit-fields').replaceChildren(...fields);$('edit-error').hidden=true;$('save-edit').textContent=button;$('save-edit').disabled=false;$('cancel-edit').disabled=false;$('close-edit').disabled=false;$('editor').showModal()}
function openDevice(mode,d){if(mode==='add')editor('Register gateway','Use a unique device ID. A private token will be generated.',[inputField('Gateway ID','device','','text',16),inputField('Display name / site','label','','text',80)],f=>api('devices/add',{device:f.get('device').trim(),label:f.get('label').trim()}),'Register');else if(mode==='rename')editor('Rename '+d.id,'This changes only the display name.',[inputField('Display name / site','label',d.label,'text',80)],f=>api('devices/rename',{device:d.id,label:f.get('label')}));else if(mode==='rotate')editor('Rotate token for '+d.id,'The previous token stops working immediately. You must download and provision the new token before this gateway can upload again.',[],()=>api('devices/rotate',{device:d.id}),'Rotate token');else editor((d.active?'Disable ':'Enable ')+d.id,d.active?'Stop accepting cloud telemetry. Local SMS and PLC operation are unaffected.':'Accept telemetry again using the current device token.',[],()=>api('devices/active',{device:d.id,active:!d.active}),d.active?'Disable':'Enable')}
function openUser(mode,u){if(mode==='add')editor('Add client user','Create a client login with access to assigned gateway settings. Share its initial password securely; no email is sent.',[inputField('Email or username','user'),inputField('Initial password (12+ characters)','password','','password',256),choices()],f=>api('users/add',{user:f.get('user'),password:f.get('password'),devices:f.getAll('devices')}),'Create user');else if(mode==='assign')editor('Assign gateways','Change access for '+u.user+'. Existing sessions will be revoked; the client signs in again.',[choices(u.devices)],f=>api('users/assign',{user:u.user,devices:f.getAll('devices')}));else if(mode==='reset')editor('Reset client password','Set a new password for '+u.user+'. Existing sessions will be revoked.',[inputField('New password (12+ characters)','password','','password',256)],f=>api('users/reset',{user:u.user,password:f.get('password')}),'Reset password');else editor('Remove client','Remove '+u.user+' and revoke all sessions. Gateway registrations are not deleted.',[],()=>api('users/remove',{user:u.user}),'Remove user')}
function showProfile(p){privateProfile=p;$('profile-id').textContent='Gateway: '+p.device;$('profile-dialog').showModal()}
$('download-profile').onclick=()=>{if(!privateProfile)return;const url=URL.createObjectURL(new Blob([JSON.stringify(privateProfile,null,2)+'\n'],{type:'application/json'}));const a=make('a');a.href=url;a.download=privateProfile.device+'_device.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
$('close-profile').onclick=()=>{if(confirm('Have you saved the private profile? The token cannot be shown again.'))$('profile-dialog').close()};$('profile-dialog').addEventListener('cancel',e=>e.preventDefault());$('profile-dialog').addEventListener('close',()=>{privateProfile=null;$('profile-id').textContent=''});
$('edit-form').onsubmit=async e=>{e.preventDefault();if(!edit)return;const run=edit;const f=new FormData(e.target);$('save-edit').disabled=true;$('cancel-edit').disabled=true;$('close-edit').disabled=true;$('edit-error').hidden=true;try{const j=await run(f);if(!session)return;$('editor').close();edit=null;if(j.profile)showProfile(j.profile);notice('Saved successfully.');await refresh()}catch(err){if(err.status===401){failure(err)}else{$('edit-error').textContent=err.message;$('edit-error').hidden=false}}finally{$('save-edit').disabled=false;$('cancel-edit').disabled=false;$('close-edit').disabled=false}};
$('editor').addEventListener('cancel',e=>{if($('save-edit').disabled)e.preventDefault()});$('editor').addEventListener('close',()=>{edit=null;$('edit-fields').replaceChildren()});for(const id of ['close-edit','cancel-edit'])$(id).onclick=()=>$('editor').close();
$('new-device').onclick=()=>openDevice('add');$('new-user').onclick=()=>openUser('add');$('device-select').onchange=()=>{selected=$('device-select').value;generation++;refresh()};$('refresh').onclick=()=>{if(page==='settings'&&settingsDirty&&!confirm('Discard unsaved settings and refresh?'))return;settingsDirty=false;refresh()};document.querySelectorAll('[data-page]').forEach(b=>b.onclick=()=>showPage(b.dataset.page));
$('login').onsubmit=async e=>{e.preventDefault();notice();const b=e.target.querySelector('button');b.disabled=true;try{await api('login',{user:$('login-user').value,password:$('login-pw').value});$('login-pw').value='';await enter()}catch(err){notice(err.message,true)}finally{b.disabled=false}};$('logout').onclick=async()=>{try{await api('logout',{});signout();notice()}catch(e){failure(e)}};
enter().catch(()=>signout());
function decodeMap(c,m){
 const p=c.split('|'),a=m.split('|'),enabled=a[1]==='1',event=enabled?Number(a[2]):Number(p[7])+12+Number(p[12]);
 const rows=enabled?a.slice(4).map(f=>f.split(',')):[
 ['vehicle','Vehicle number',p[7],0,6,p[10],0,'',1],
 ['gross','Gross weight',Number(p[7])+6,5,2,p[11],1,'kg',1],
 ['tare','Tare weight',Number(p[7])+8,5,2,p[11],1,'kg',1],
 ['net','Net weight',Number(p[7])+10,5,2,p[11],1,'kg',1],
 ['party','Party name',Number(p[7])+12,0,p[12],p[10],0,'',1]
 ];
 return {enabled,event,rows:rows.map(f=>f.map(String))};
}
function dirty(){settingsDirty=true}
function fieldControl(label,value,opts,change){const l=make('label',label);const i=make(opts?'select':'input');if(opts){for(const [value,name] of opts){const o=make('option',name);o.value=String(value);i.append(o)}}else{i.type='text';i.required=true}i.value=value;i.oninput=()=>{change(i.value);dirty()};l.append(i);return l}
function updateTokens(){const keys=['product','device',...settingsRows.map(f=>f[0])];$('tokens').replaceChildren(...keys.map(k=>action('{'+k+'}',()=>{const a=$('sms-template');a.setRangeText('{'+k+'}',a.selectionStart,a.selectionEnd,'end');a.focus();dirty();countTemplate()})));countTemplate()}
function countTemplate(){$('template-count').textContent=$('sms-template').value.length+' / 220 source characters'}
function renderMap(){
 $('map-info').textContent=(mapEnabled?'Custom mapping':'Built-in weighing layout')+' · PLC handshake starts at PDU '+mapEvent;
 $('map-controls').replaceChildren();
 if(!mapEnabled)$('map-controls').append(action('Customize mapping',()=>{mapEnabled=true;dirty();renderMap()}));
 else {const cfg=settingsReport.cfg.split('|');if(cfg[9]==='WEIGH'&&cfg[12]==='16'&&Number(cfg[7])+28===mapEvent)$('map-controls').append(action('Use built-in weighing layout',()=>{const d=decodeMap(settingsReport.cfg,'1|0|65536|0');settingsRows=d.rows;mapEnabled=false;dirty();renderMap()}));if(settingsRows.length<8)$('map-controls').append(action('Add field',()=>{settingsRows.push(['field'+(settingsRows.length+1),'New field','0','1','1','HI','0','','1']);dirty();renderMap()}))}
 $('map-fields').replaceChildren();for(let j=0;j<settingsRows.length;j++){
 const f=settingsRows[j],card=make('div',undefined,'map-card');card.append(make('h3',f[1]||'Field '+(j+1)));
 if(!mapEnabled){card.append(make('p',f[0]+' · PDU '+f[2]+' · '+f[4]+' register(s) · '+f[5]));$('map-fields').append(card);continue}
 const grid=make('div',undefined,'map-grid');const ctl=(idx,label,opts=null)=>fieldControl(label,f[idx],opts,v=>{f[idx]=v;if(idx===0)updateTokens()});
 grid.append(ctl(0,'Field key'),ctl(1,'Label'),ctl(2,'PDU address'),ctl(3,'Type',[[0,'ASCII text'],[1,'UINT16'],[2,'INT16'],[3,'UINT32'],[4,'INT32'],[5,'FLOAT32']]),ctl(4,'Registers'),ctl(5,'Byte order',['HI','LO','ABCD','BADC','CDAB','DCBA'].map(v=>[v,v])),ctl(6,'Decimals'),ctl(7,'Unit'),ctl(8,'Required',[[1,'Yes'],[0,'No']]));
 grid.children[7].querySelector('input').required=false;card.append(grid);if(settingsRows.length>1)card.append(action('Remove field',()=>{settingsRows.splice(j,1);dirty();renderMap()},'danger'));$('map-fields').append(card);
 }updateTokens();
}
async function loadSettingsPage(current){
 const el=$('settings-device');el.replaceChildren(...devices.map(d=>{const o=make('option',d.label+' · '+d.id);o.value=d.id;return o}));el.value=selected;el.disabled=!selected;
 if(!selected){$('settings-status').textContent='No assigned gateway.';$('settings-time').textContent='';$('settings-form').hidden=true;return}
 const id=selected, j=await api('settings/'+encodeURIComponent(id));if(!current()||id!==selected||settingsDirty||settingsSaving)return;
 settingsReport=j.reported;const d=devices.find(x=>x.id===id),pending=['queued','deferred'].includes(j.desired?.state),recent=Boolean(d?.online&&j.received&&Date.now()/1000-j.received<135);
 $('settings-status').textContent=!settingsReport?'Waiting for V042 Full firmware settings report.':!recent?'Gateway offline or settings report stale.':!settingsReport.ready?'Gateway not ready; installer must inspect local configuration or event journal.':j.desired?'Last revision: '+j.desired.state+(pending?' — awaiting gateway acknowledgement':''):'Gateway configuration received.';
 $('settings-time').textContent=j.received?'Reported '+formatDate(j.received):'';
 $('settings-form').hidden=!settingsReport;
 if(!settingsReport)return;
 const r=settingsReport,c=r.cfg.split('|'), map=decodeMap(r.cfg,r.map);settingsRows=map.rows;mapEnabled=map.enabled;mapEvent=map.event;
 $('phone-fields').replaceChildren(...c.slice(13).map((v,i)=>{const l=inputField('Recipient '+(i+1),'phone'+i,v,'tel',16);l.querySelector('input').required=false;l.querySelector('input').oninput=dirty;return l}));
 $('sms-template').value=r.template;renderMap();
 $('save-settings').disabled=!recent||!r.ready||pending||!d.active;
 for(const n of $('settings-form').querySelectorAll('input,textarea,select,button:not(#save-settings)'))n.disabled=$('save-settings').disabled;
}
$('settings-device').onchange=()=>{if(settingsSaving){$('settings-device').value=selected;return}if(settingsDirty&&!confirm('Discard unsaved settings?')){$('settings-device').value=selected;return}settingsDirty=false;selected=$('settings-device').value;generation++;refresh()};
$('sms-template').oninput=()=>{dirty();countTemplate()};
$('settings-form').onsubmit=async e=>{
 e.preventDefault();if(!settingsReport||settingsSaving||$('save-settings').disabled)return;
 const r=settingsReport,phones=[...$('phone-fields').querySelectorAll('input')].map(x=>x.value.trim());let m=r.map;
 if(session.role==='owner')m=mapEnabled?['1','1',String(mapEvent),String(settingsRows.length),...settingsRows.map(f=>f.join(','))].join('|'):'1|0|65536|0';
 if(!confirm('Queue settings for '+selected+'? The gateway applies them only after a verified idle event journal.'))return;
 settingsSaving=true;$('save-settings').disabled=true;try{const j=await api('settings/'+encodeURIComponent(selected),{base:r.base,revision:r.revision,phones,map:m,template:$('sms-template').value});settingsDirty=false;notice('Queued revision '+j.revision+'. Awaiting gateway acknowledgement.')}catch(e){failure(e)}finally{settingsSaving=false;$('save-settings').disabled=false;if(!settingsDirty)refresh()}
};
