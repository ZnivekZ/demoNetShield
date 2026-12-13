const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const designs = {
  jellykit: {number:'01',name:'Jellykit',description:'Audaz · claro · táctil'},
  calm: {number:'02',name:'Jellykit sobrio',description:'Preciso · sereno · táctil'},
  bitacora: {number:'03',name:'Bitácora',description:'Instrumental · editorial · preciso'},
  bitacora_intensa: {number:'04',name:'Bitácora intensa',description:'Instrumental · color · energía'}
};
const headings = {
  overview: {
    standard: ['Todo bajo ', 'control.', 'Un vistazo claro a la seguridad de tu red, sin perder el detalle.'],
    bitacora: ['Estado de ', 'la red.', 'Situación actual, actividad y prioridades de revisión.']
  },
  alerts: {
    standard: ['Alertas ', 'en foco.', 'Un tablero legible incluso cuando cada segundo importa.'],
    bitacora: ['Registro de ', 'alertas.', 'Eventos recientes, ordenados para investigar con contexto.']
  },
  agents: {
    standard: ['Tu red, ', 'de cerca.', 'Agentes y tráfico presentados con la misma claridad.'],
    bitacora: ['Agentes y ', 'red.', 'Equipos, conexiones y consumo en una sola lectura.']
  },
  fibot: {
    standard: ['Preguntale a ', 'Fibot.', 'Una vista de cómo se leen sus respuestas, datos y fuentes.'],
    bitacora: ['Análisis con ', 'Fibot.', 'Respuestas, evidencia y resultados en contexto.']
  }
};
function setDesign(design) {
  const selected = designs[design] ? design : 'jellykit';
  const info = designs[selected];
  document.body.dataset.design = selected.startsWith('bitacora') ? 'bitacora' : selected;
  document.body.dataset.variant = selected === 'bitacora_intensa' ? 'intensa' : 'normal';
  $('#designNumber').textContent = info.number;
  $('#designName').textContent = info.name;
  $('#designDescription').textContent = info.description;
  $('#designCounter').textContent = `${info.number} / 04`;
  Object.entries(headings).forEach(([page, copy]) => {
    const [prefix, highlight, description] = selected.startsWith('bitacora') ? copy.bitacora : copy.standard;
    const heading = $(`#page-${page} .page-heading`);
    $('.heading-prefix', heading).textContent = prefix;
    $('.highlight', heading).textContent = highlight;
    $('p', heading).textContent = description;
  });
  $$('[data-design-choice]').forEach(button => {
    const active = button.dataset.designChoice === selected;
    button.classList.toggle('active',active);
    button.setAttribute('aria-pressed',String(active));
  });
  $('#designMenu').hidden = true;
  $('#designPicker').setAttribute('aria-expanded','false');
  localStorage.setItem('netshield-design-preview-design',selected);
}
$('#designPicker').addEventListener('click', () => {
  const menu = $('#designMenu');
  menu.hidden = !menu.hidden;
  $('#designPicker').setAttribute('aria-expanded', String(!menu.hidden));
});
$$('[data-design-choice]').forEach(button => button.addEventListener('click', () => setDesign(button.dataset.designChoice)));
setDesign(localStorage.getItem('netshield-design-preview-design') || 'jellykit');

const alerts = [
  {level:'critical',label:'CRÍTICA',title:'Intentos de acceso anómalos',rule:'T1078 · Valid Accounts',agent:'srv-finanzas',ip:'185.220.101.45',time:'14:28',source:'Wazuh',description:'Se observaron múltiples intentos de autenticación desde una dirección externa.'},
  {level:'high',label:'ALTA',title:'Escaneo de puertos detectado',rule:'T1046 · Network Service Scanning',agent:'fw-perimetral',ip:'91.240.118.79',time:'14:16',source:'Suricata',description:'El sensor detectó una secuencia de conexiones a puertos no habituales.'},
  {level:'medium',label:'MEDIA',title:'Agente sin conexión',rule:'Estado de agente',agent:'ws-martina',ip:'10.20.4.51',time:'14:10',source:'Wazuh',description:'El equipo dejó de enviar telemetría hace 18 minutos.'},
  {level:'critical',label:'CRÍTICA',title:'Ejecución de PowerShell',rule:'T1059.001 · PowerShell',agent:'srv-archivos',ip:'10.20.1.17',time:'13:52',source:'Wazuh',description:'Se registró un comando de PowerShell fuera del patrón habitual.'},
  {level:'high',label:'ALTA',title:'IP maliciosa bloqueada',rule:'Decisión de bloqueo',agent:'router-core',ip:'45.155.205.233',time:'13:31',source:'CrowdSec',description:'La dirección fue incorporada a una decisión de bloqueo de ejemplo.'},
  {level:'medium',label:'MEDIA',title:'Tráfico saliente inusual',rule:'Anomalía de tráfico',agent:'db-produccion',ip:'10.20.1.21',time:'12:48',source:'MikroTik',description:'El volumen de datos salientes superó el promedio de la franja horaria.'}
];

const pageNames = {overview:'RESUMEN',alerts:'ALERTAS',agents:'AGENTES Y RED',fibot:'FIBOT'};
function showPage(page) {
  $$('.page').forEach(el => el.classList.toggle('active',el.id === `page-${page}`));
  $$('.nav-item').forEach(el => el.classList.toggle('active',el.dataset.page === page));
  $('#currentCrumb').textContent = pageNames[page];
  $('#sidebar').classList.remove('open');
  window.scrollTo({top:0,behavior:'instant'});
}
$$('.nav-item').forEach(button => button.addEventListener('click',()=>showPage(button.dataset.page)));
$$('[data-go]').forEach(button => button.addEventListener('click',()=>showPage(button.dataset.go)));
$('#menuToggle').addEventListener('click',()=>$('#sidebar').classList.toggle('open'));

function setMode(mode) {
  document.body.dataset.mode = mode;
  $('#lightMode').classList.toggle('selected',mode === 'light');
  $('#darkMode').classList.toggle('selected',mode === 'dark');
  $('#lightMode').setAttribute('aria-pressed',mode === 'light');
  $('#darkMode').setAttribute('aria-pressed',mode === 'dark');
  localStorage.setItem('netshield-design-preview-mode',mode);
}
$('#lightMode').addEventListener('click',()=>setMode('light'));
$('#darkMode').addEventListener('click',()=>setMode('dark'));
setMode(localStorage.getItem('netshield-design-preview-mode') === 'dark' ? 'dark' : 'light');

function selectSegment(button) {
  const group = button.closest('[data-group]');
  $$('button',group).forEach(el=>el.classList.toggle('active',el === button));
  return group.dataset.group;
}
$$('[data-group] button').forEach(button=>button.addEventListener('click',()=>{
  const group = selectSegment(button);
  const value = button.dataset.value;
  if(group === 'traffic-period') drawTraffic(value);
  if(group === 'alert-severity') renderAlerts();
  if(group === 'agents-view') { $('#agentsContent').hidden = value !== 'agents'; $('#networkContent').hidden = value !== 'network'; if(value === 'network') drawNetwork(); }
  if(group === 'fibot-section') { $('#fibotChat').hidden = value !== 'chat'; $('#fibotDocuments').hidden = value !== 'documents'; $('#fibotHistory').hidden = value !== 'history'; }
}));

function chartMarkup(values, second, labels) {
  const W=620,H=200,L=30,R=12,T=12,B=26;
  const max=Math.max(...values,...second)*1.18;
  const point=(v,i)=>`${L+i*(W-L-R)/(values.length-1)},${T+(H-T-B)*(1-v/max)}`;
  const line=series=>series.map(point).join(' ');
  const area=`${L},${H-B} ${line(values)} ${W-R},${H-B}`;
  const grid=[0,.25,.5,.75,1].map(f=>`<line class="gridline" x1="${L}" y1="${T+(H-T-B)*f}" x2="${W-R}" y2="${T+(H-T-B)*f}"/>`).join('');
  const ticks=labels.map((label,i)=>`<text class="chart-label" x="${L+i*(W-L-R)/(labels.length-1)}" y="${H-3}" text-anchor="middle">${label}</text>`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Gráfico de líneas con datos de ejemplo">${grid}<polygon class="area" points="${area}"/><polyline class="primary-line" points="${line(values)}"/><polyline class="secondary-line" points="${line(second)}"/>${ticks}</svg>`;
}
function drawTraffic(period='24h') {
  const weekly=period==='7d';
  const primary=weekly?[18,23,20,27,24,36,32,41,35,43,38,48,44,50]:[22,29,26,34,31,46,41,52,47,56,49,63,59,71];
  const secondary=weekly?[8,10,6,13,9,17,12,15,11,18,16,14,19,15]:[9,11,8,14,10,17,13,16,12,20,15,18,21,17];
  const labels=weekly?['LUN','MAR','MIÉ','JUE','VIE','SÁB','DOM']:['00:00','04:00','08:00','12:00','16:00','20:00','23:59'];
  $('#trafficChart').innerHTML=chartMarkup(primary,secondary,labels);
}
function drawNetwork(){
  $('#networkChart').innerHTML=chartMarkup([19,26,24,35,29,33,45,39,51,49,57,52,62,58],[10,13,9,18,15,20,19,22,24,20,27,24,23,27],['00:00','04:00','08:00','12:00','16:00','20:00','23:59']);
}
drawTraffic();

function renderAlerts() {
  const filter=$('[data-group="alert-severity"] button.active').dataset.value;
  const query=$('#alertSearch').value.trim().toLowerCase();
  const filtered=alerts.map((item,index)=>({...item,index})).filter(item=>(filter==='all'||item.level===filter) && `${item.title} ${item.rule} ${item.agent} ${item.ip}`.toLowerCase().includes(query));
  $('#alertRows').innerHTML=filtered.map(item=>`<tr><td><span class="severity ${item.level}">${item.label}</span></td><td><strong>${item.title}</strong><small>${item.rule}</small></td><td>${item.agent}</td><td class="mono">${item.ip}</td><td class="mono">${item.time}</td><td><button class="row-detail" data-alert="${item.index}">Ver</button></td></tr>`).join('') || '<tr><td colspan="6">No hay eventos para esta búsqueda.</td></tr>';
  $('#alertCount').textContent=`Mostrando ${filtered.length} eventos de ejemplo`;
  $$('[data-alert]').forEach(button=>button.addEventListener('click',()=>openAlert(Number(button.dataset.alert))));
}
$('#alertSearch').addEventListener('input',renderAlerts);
renderAlerts();
function openAlert(index){
  const item=alerts[index];
  $('#modalBody').innerHTML=`<h2 id="modalTitle">${item.title}</h2><p>${item.description}</p><div class="detail-list"><span>Severidad</span><strong><span class="severity ${item.level}">${item.label}</span></strong><span>Regla</span><strong>${item.rule}</strong><span>Agente</span><strong>${item.agent}</strong><span>Origen</span><strong>${item.source}</strong><span>Dirección IP</span><strong class="mono">${item.ip}</strong><span>Hora</span><strong>${item.time}</strong></div><div class="modal-note">Contenido ficticio para evaluar el aspecto del panel de detalle.</div>`;
  $('#detailModal').hidden=false;
  $('#closeModal').focus();
}
function closeModal(){ $('#detailModal').hidden=true; }
$('#closeModal').addEventListener('click',closeModal);
$('#detailModal').addEventListener('click',e=>{if(e.target.id==='detailModal')closeModal()});
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeModal()});

const fibotData={
  alerts:{title:'Alertas MITRE · últimas 24 horas',prompt:'Mostrame las alertas MITRE más frecuentes de las últimas 24 horas',time:'HOY · 14:21',answer:`<p>Encontré <strong>142 alertas</strong> en los agentes seleccionados. La técnica <strong>PowerShell (T1059.001)</strong> concentra la mayor cantidad de eventos, seguida por el uso de cuentas válidas y las tareas programadas.</p><p>Revisaría primero <strong>srv-finanzas</strong>, que acumuló 12 eventos de prioridad alta. Esta es una lectura inicial de los datos; cada fila se puede abrir para inspeccionar los eventos de respaldo.</p>`,results:[{id:'rules',title:'Alertas por regla',subtitle:'142 documentos · Wazuh Indexer',type:'bars',rows:[['PowerShell',42],['Valid Accounts',31],['Scheduled Task',22],['Network Scanning',18]]},{id:'hours',title:'Actividad por hora',subtitle:'Últimas 24 horas · Wazuh Indexer',type:'line',rows:[['08:00',7],['10:00',12],['12:00',18],['14:00',26],['16:00',22],['18:00',32],['20:00',39]]}]},
  docs:{title:'Consulta técnica · Wazuh',prompt:'¿Cómo configuro la recolección de logs de Windows?',time:'AYER · 16:08',answer:`<p>Según la <strong>Guía de recolección de logs</strong> <span class="cite">[D1234]</span>, primero verificá que el agente esté activo y que el canal de eventos de Windows esté disponible. La versión instalada todavía no está confirmada.</p><h3>Pasos recomendados</h3><ul><li>Comprobá que el servicio del agente esté ejecutándose.</li><li>Revisá el bloque de configuración para el canal <strong>Security</strong>.</li><li>Aplicá el cambio y verificá que aparezcan eventos recientes.</li></ul><p>Este fragmento muestra el formato de código dentro de una respuesta:</p><pre class="code-block">&lt;localfile&gt;\n  &lt;location&gt;Security&lt;/location&gt;\n  &lt;log_format&gt;eventchannel&lt;/log_format&gt;\n&lt;/localfile&gt;</pre><p>Confirmá el procedimiento con la versión del agente antes de aplicarlo. <span class="cite">[D1234]</span></p>`,results:[]}
};

function resultCard(result){
  return `<div class="result-card" data-result="${result.id}"><div class="result-header"><div><strong>${result.title}</strong><small>${result.subtitle}</small></div><div class="segmented" role="tablist" aria-label="Formato del resultado"><button class="active" data-result-tab="chart">Gráfico</button><button data-result-tab="table">Tabla</button><button data-result-tab="json">JSON</button></div></div><div class="result-content"></div></div>`;
}
function renderResult(card,tab){
  const data=fibotData.alerts.results.find(result=>result.id===card.dataset.result);
  $$('[data-result-tab]',card).forEach(button=>button.classList.toggle('active',button.dataset.resultTab===tab));
  const content=$('.result-content',card);
  if(tab==='table') content.innerHTML=`<table class="result-table"><thead><tr><th>${data.type==='line'?'HORA':'TÉCNICA'}</th><th>ALERTAS</th></tr></thead><tbody>${data.rows.map(row=>`<tr><td>${row[0]}</td><td><strong>${row[1]}</strong></td></tr>`).join('')}</tbody></table>`;
  else if(tab==='json') content.innerHTML=`<pre class="result-code">${JSON.stringify(data.rows.map(row=>({[data.type==='line'?'hora':'tecnica']:row[0],cantidad:row[1]})),null,2)}</pre>`;
  else if(data.type==='bars') content.innerHTML=`<div class="fibot-bar-chart">${data.rows.map(row=>`<div><span>${row[0]}</span><i><b style="width:${row[1]/42*100}%"></b></i><strong>${row[1]}</strong></div>`).join('')}</div>`;
  else content.innerHTML=`<div class="line-chart" style="height:165px;margin:0">${chartMarkup(data.rows.map(row=>row[1]),data.rows.map(row=>row[1]*.28),data.rows.map(row=>row[0]))}</div>`;
}
function renderConversation(key){
  const data=fibotData[key];
  $('#conversationTitle').textContent=data.title;
  $$('.chat-thread').forEach(button=>button.classList.toggle('active',button.dataset.conversation===key));
  const sources=key==='docs'?`<button class="source-toggle" id="sourceToggle">▤ Ver fuente citada [D1234]</button><div id="sourceCard" hidden class="source-card"><strong>Guía de recolección de logs · Configuración</strong><small>Wazuh · v4.9 · Fuente documental de ejemplo</small><p>Extracto: el canal Security se configura como eventchannel en el agente de Windows.</p></div>`:'';
  const results=data.results.map(resultCard).join('');
  $('#conversationBody').innerHTML=`<div class="question-bubble"><small>VOS · ${data.time}</small><strong>${data.prompt}</strong></div><div class="answer-head"><span class="fibot-mini">✳</span><div><strong>Fibot</strong> <small>· respuesta de ejemplo</small></div></div><div class="answer-copy">${data.answer}</div>${results}${sources}<div class="answer-actions"><button id="activityToggle">◷ Ver actividad</button><button id="copyAnswer">▢ Copiar respuesta</button><button aria-label="Respuesta útil">♡ Útil</button></div><div id="activityPanel" class="activity-panel" hidden><div class="segmented" role="tablist" aria-label="Detalle de la actividad"><button class="active" data-activity="request">Consulta</button><button data-activity="response">Respuesta</button><button data-activity="activity">Actividad</button></div><div id="activityContent"></div></div>`;
  $$('[data-result]').forEach(card=>{
    renderResult(card,'chart');
    $$('[data-result-tab]',card).forEach(button=>button.addEventListener('click',()=>renderResult(card,button.dataset.resultTab)));
  });
  $('#activityToggle').addEventListener('click',()=>{const panel=$('#activityPanel');panel.hidden=!panel.hidden;if(!panel.hidden)renderActivity('request')});
  $$('[data-activity]').forEach(button=>button.addEventListener('click',()=>renderActivity(button.dataset.activity)));
  $('#copyAnswer').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('.answer-copy').innerText);$('#copyAnswer').textContent='✓ Copiado'}catch{$('#copyAnswer').textContent='No disponible'}});
  if($('#sourceToggle')) $('#sourceToggle').addEventListener('click',()=>$('#sourceCard').hidden=!$('#sourceCard').hidden);
}
function renderActivity(tab){
  $$('[data-activity]').forEach(button=>button.classList.toggle('active',button.dataset.activity===tab));
  $('#activityContent').innerHTML=tab==='request'?'<p><strong>Fuente consultada:</strong> Wazuh Indexer</p><p>Período: últimas 24 horas · 2 agentes seleccionados</p>':tab==='response'?'<p><strong>Respuesta recibida:</strong> 142 coincidencias</p><p>Resultados agrupados por técnica y por hora.</p>':'<p>14:21 · Se preparó la consulta</p><p>14:21 · Se recibieron resultados</p><p>14:22 · Se generó la respuesta</p>';
}
$$('.chat-thread').forEach(button=>button.addEventListener('click',()=>renderConversation(button.dataset.conversation)));
$$('[data-open-conversation]').forEach(button=>button.addEventListener('click',()=>{selectSegment($('[data-group="fibot-section"] [data-value="chat"]'));$('#fibotChat').hidden=false;$('#fibotHistory').hidden=true;$('#fibotDocuments').hidden=true;renderConversation(button.dataset.openConversation)}));
renderConversation('alerts');
