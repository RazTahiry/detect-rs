//! Embedded dashboard page served at `/` by the API.

pub(crate) const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>detect-rs — Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--accent:#58a6ff}
*{box-sizing:border-box}
body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--text);margin:0;padding:16px}
h1{color:var(--accent);margin:0 0 12px 0;font-size:1.4rem}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px}
.card .label{color:var(--muted);font-size:0.75rem;text-transform:uppercase}
.card .value{font-size:1.8rem;font-weight:bold;margin-top:4px}
.charts{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px}
.chart-card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;height:260px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.filters select,.filters input{background:var(--panel);color:var(--text);border:1px solid var(--border);padding:6px 8px;border-radius:4px}
.filters button{background:var(--accent);color:#0d1117;border:none;padding:6px 12px;border-radius:4px;cursor:pointer;font-weight:bold}
#status{color:var(--muted);font-size:0.85rem;margin-bottom:8px}
#alerts{border:1px solid var(--border);border-radius:8px;max-height:420px;overflow:auto;background:var(--panel)}
.alert{padding:10px 12px;border-left:4px solid var(--border);border-bottom:1px solid var(--border)}
.alert:last-child{border-bottom:none}
.severity-Critical{border-left-color:#f85149}.severity-High{border-left-color:#db6d28}.severity-Medium{border-left-color:#d29922}.severity-Low{border-left-color:#8b949e}.severity-Info{border-left-color:#58a6ff}
.alert .title{font-weight:bold}.alert .meta{color:var(--muted);font-size:0.8rem;margin-top:4px}
.alert .details{display:none;margin-top:8px;font-size:0.8rem;color:var(--muted);white-space:pre-wrap;word-break:break-all}
.alert.expanded .details{display:block}
@media(max-width:900px){.grid{grid-template-columns:repeat(2,1fr)}.charts{grid-template-columns:1fr}}
</style>
</head>
<body>
<h1>detect-rs — Security Dashboard</h1>
<div id="status">WebSocket connection...</div>
<div class="grid">
  <div class="card"><div class="label">Total alerts</div><div class="value" id="stat-alerts">-</div></div>
  <div class="card"><div class="label">Events</div><div class="value" id="stat-events">-</div></div>
  <div class="card"><div class="label">Critical</div><div class="value" id="stat-crit" style="color:#f85149">-</div></div>
  <div class="card"><div class="label">High</div><div class="value" id="stat-high" style="color:#db6d28">-</div></div>
</div>
<div class="charts">
  <div class="chart-card"><canvas id="chartTimeline"></canvas></div>
  <div class="chart-card"><canvas id="chartSev"></canvas></div>
</div>
<div class="filters" style="margin-top:16px">
  <select id="f-sev"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
  <select id="f-src"><option value="">All sources</option><option>Process</option><option>Network</option><option>WebRequest</option></select>
  <input id="f-rule" placeholder="filter rule_id..." style="flex:1;min-width:120px">
  <button onclick="loadAlerts()">Filter</button>
  <button onclick="clearFilters()" style="background:#21262d;color:var(--text)">Reset</button>
</div>
<div id="alerts"></div>
<script>
const alertsBox = document.getElementById('alerts');
let timelineChart, sevChart;
const TOKEN = new URLSearchParams(location.search).get('token') || sessionStorage.getItem('detect_token') || '';
if(TOKEN){ sessionStorage.setItem('detect_token', TOKEN); }
function api(path){
  const u = new URL(path, location.origin);
  if(TOKEN){ u.searchParams.set('token', TOKEN); }
  return u.toString();
}
const sevColors = {Critical:'#f85149',High:'#db6d28',Medium:'#d29922',Low:'#8b949e',Info:'#58a6ff'};
function initCharts(){
  timelineChart = new Chart(document.getElementById('chartTimeline'), {
    type:'line',
    data:{labels:[],datasets:[{label:'Alerts',data:[],borderColor:'#58a6ff',backgroundColor:'rgba(88,166,255,0.15)',fill:true,tension:0.3}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#8b949e'}},y:{ticks:{color:'#8b949e'},beginAtZero:true}}}
  });
  sevChart = new Chart(document.getElementById('chartSev'), {
    type:'doughnut',
    data:{labels:[],datasets:[{data:[],backgroundColor:[]}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:'right',labels:{color:'#c9d1d9'}}}}
  });
}
async function loadStats(){
  const r = await fetch(api('/stats')); const d = await r.json();
  document.getElementById('stat-alerts').textContent = d.alerts;
  document.getElementById('stat-events').textContent = d.events;
}
async function loadAlerts(){
  const sev = document.getElementById('f-sev').value;
  const src = document.getElementById('f-src').value;
  const rule = document.getElementById('f-rule').value;
  const params = new URLSearchParams();
  if(sev) params.set('severity', sev);
  if(src) params.set('source', src);
  if(rule) params.set('rule', rule);
  params.set('limit','200');
  const r = await fetch(api('/alerts?' + params.toString()));
  const data = await r.json();
  alertsBox.innerHTML='';
  const crit = data.filter(a=>a.severity==='Critical').length;
  const high = data.filter(a=>a.severity==='High').length;
  document.getElementById('stat-crit').textContent = crit;
  document.getElementById('stat-high').textContent = high;
  data.slice().reverse().forEach(a => prependAlert(a));
  updateCharts(data);
}
function clearFilters(){
  document.getElementById('f-sev').value='';
  document.getElementById('f-src').value='';
  document.getElementById('f-rule').value='';
  loadAlerts();
}
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEVERITIES = ['Critical','High','Medium','Low','Info'];
function prependAlert(a){
  const div = document.createElement('div');
  const sev = SEVERITIES.includes(a.severity) ? a.severity : 'Info';
  div.className = 'alert severity-' + sev;
  div.innerHTML = '<div class="title">[' + sev + '] ' + esc(a.rule_id) + '</div>' +
    '<div>' + esc(a.summary) + '</div>' +
    '<div class="meta">' + esc(a.created_at) + ' · score ' + Number(a.score||0).toFixed(2) + ' · ' + esc(a.host) + ' · ' + esc(a.source) + '</div>' +
    '<div class="details">' + esc(JSON.stringify(a.details||{}, null, 2)) + '</div>';
  div.onclick = () => div.classList.toggle('expanded');
  alertsBox.prepend(div);
  if(alertsBox.children.length > 300){ alertsBox.removeChild(alertsBox.lastChild); }
}
function updateCharts(list){
  const counts = {};
  list.forEach(a => { counts[a.severity] = (counts[a.severity]||0)+1; });
  sevChart.data.labels = Object.keys(counts);
  sevChart.data.datasets[0].data = Object.values(counts);
  sevChart.data.datasets[0].backgroundColor = Object.keys(counts).map(k=>sevColors[k]||'#888');
  sevChart.update();
  const buckets = {};
  list.forEach(a => {
    const t = (a.created_at||'').slice(0,16);
    buckets[t] = (buckets[t]||0)+1;
  });
  const keys = Object.keys(buckets).sort();
  timelineChart.data.labels = keys.map(k=>k.slice(11));
  timelineChart.data.datasets[0].data = keys.map(k=>buckets[k]);
  timelineChart.update();
}
const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws' + (TOKEN ? '?token=' + encodeURIComponent(TOKEN) : ''));
const status = document.getElementById('status');
ws.onopen = () => { status.textContent = '● Connected (real time)'; status.style.color='#3fb950'; };
ws.onmessage = (e) => {
  try {
    const a = JSON.parse(e.data);
    prependAlert(a);
    loadStats();
  } catch(err){}
};
ws.onclose = () => { status.textContent = '● Disconnected'; status.style.color='#f85149'; };
initCharts();
loadStats();
loadAlerts();
setInterval(loadStats, 5000);
</script>
</body>
</html>"#;
