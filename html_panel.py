HTML_PANEL_TEMPLATE = r"""
<!doctype html>
<html>
<head>
    <meta charset="utf-8"/>
    <meta name="viewport" content="width=device-width,initial-scale=1"/>
    <title>Seal-x — Agent Monitor</title>
    <style>
        :root{
            --bg:#061025; --card:#07122a; --muted:#94a3b8; --text:#e6eef8;
            --accent:#38bdf8; --good:#10b981; --bad:#ef4444; --glass: rgba(255,255,255,0.03)
        }
        html,body{height:100%;margin:0;background:linear-gradient(180deg,var(--bg),#031022);color:var(--text);font-family:Inter,Segoe UI,Arial}
        .wrap{padding:16px;display:flex;gap:16px;align-items:flex-start}
        .panel{background:var(--card);border-radius:8px;padding:14px;box-shadow:0 6px 18px rgba(2,6,23,0.6);flex:1}
        .header{display:flex;align-items:center;gap:12px}
        h1{font-size:16px;margin:0}
        .muted{color:var(--muted);font-size:13px}
        .status{display:inline-flex;align-items:center;gap:8px}
        .pill{padding:6px 10px;border-radius:999px;background:var(--glass);color:var(--text);font-weight:600}
        .hb{width:12px;height:12px;border-radius:12px;background:var(--bad);box-shadow:0 0 8px rgba(239,68,68,0.18)}
        .row{margin-top:12px}
        .metrics{display:flex;gap:12px;margin-top:12px}
        .metric{flex:1;padding:10px;background:linear-gradient(180deg,rgba(255,255,255,0.02),transparent);border-radius:6px}
        .metric .val{font-size:18px;font-weight:700}
        .log{height:120px;overflow:auto;font-family:monospace;background:rgba(0,0,0,0.12);padding:8px;border-radius:6px;margin-top:12px;color:var(--text)}
        .chart-card{margin-top:12px;background:linear-gradient(180deg,rgba(255,255,255,0.01),transparent);padding:8px;border-radius:6px}
        svg.spark{width:100%;height:80px;display:block}
    </style>
</head>
<body>
    <div class="wrap">
        <div class="panel" style="max-width:720px">
            <div class="header"><h1>Seal-x Agent Monitor</h1><div style="flex:1"></div><div class="pill">Agent</div></div>
            <div class="muted">Live status, heartbeat and basic metrics</div>
            <div class="row status">
                <div id="hb" class="hb" aria-hidden="true"></div>
                <div id="hb_text" class="muted">No heartbeat yet</div>
            </div>

            <div class="metrics">
                <div class="metric"><div class="muted">CPU</div><div id="cpu" class="val">-- %</div></div>
                <div class="metric"><div class="muted">Memory</div><div id="mem" class="val">-- %</div></div>
                <div class="metric"><div class="muted">Events</div><div id="evt" class="val">0</div></div>
            </div>

            <div class="row">
                <div class="muted">Recent log</div>
                <div id="log" class="log"></div>
            </div>
        </div>
        <div style="width:340px">
            <div class="panel">
                <div class="muted">Agent Info</div>
                <div class="row" style="margin-top:8px">
                    <div class="muted">Hostname</div>
                    <div id="host" style="font-weight:700">--</div>
                </div>
                <div class="row">
                    <div class="muted">Local IP</div>
                    <div id="ip" style="font-weight:700">--</div>
                </div>
                <div class="row">
                    <div class="muted">Auth Key</div>
                    <div id="key" style="font-weight:700">(hidden)</div>
                </div>

                <div class="chart-card">
                    <div class="muted">Heartbeat (CPU)</div>
                    <svg id="hb_chart" class="spark" viewBox="0 0 300 80" preserveAspectRatio="none"></svg>
                </div>
            </div>
        </div>
    </div>

    <script>
        // Heartbeat + simple metrics. This runs locally and provides a visible
        // indicator for the user. The Qt host can push real data using
        // `web.page().runJavaScript(...)` to call `window.pushData(...)`.
        let events = 0;
        const hbHistory = [];
        const HB_MAX = 60;

        function drawSparkline(){
            try{
                const svg = document.getElementById('hb_chart');
                if(!svg) return;
                const w = 300; const h = 80; const pad = 6;
                const len = hbHistory.length;
                if(len === 0){ svg.innerHTML = ''; return }
                const maxVal = Math.max(...hbHistory, 100);
                const minVal = Math.min(...hbHistory, 0);
                const scale = (v) => {
                    if(maxVal === minVal) return h/2;
                    return h - pad - ((v - minVal) / (maxVal - minVal)) * (h - pad*2);
                }
                const step = w / Math.max(HB_MAX-1, 1);
                let d = '';
                for(let i=0;i<len;i++){
                    const x = Math.round(i*step)+pad;
                    const y = Math.round(scale(hbHistory[i]));
                    d += (i===0?('M '+x+' '+y):(' L '+x+' '+y));
                }
                const path = `<path d="${d}" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"></path>`;
                // area (subtle)
                let areaD = d + ' L '+(Math.round((len-1)*step)+pad)+' '+(h-pad)+' L '+(pad)+' '+(h-pad)+' Z';
                const area = `<path d="${areaD}" fill="rgba(56,189,248,0.06)" stroke="none"></path>`;
                svg.innerHTML = area + path;
            }catch(e){console.warn(e)}
        }

        function updateHistory(val){
            try{
                const v = Number(val) || 0;
                hbHistory.push(v);
                while(hbHistory.length>HB_MAX) hbHistory.shift();
                drawSparkline();
            }catch(e){console.warn(e)}
        }

        function heartbeat(){
            const now = new Date();
            const hb = document.getElementById('hb');
            const text = document.getElementById('hb_text');
            const cpu = document.getElementById('cpu');
            const mem = document.getElementById('mem');
            const evt = document.getElementById('evt');
            const log = document.getElementById('log');

            // simulate metrics (host may push real values)
            const cpuVal = Math.round(10 + Math.random()*45);
            const memVal = Math.round(20 + Math.random()*60);
            cpu.textContent = cpuVal + ' %';
            mem.textContent = memVal + ' %';

            events += Math.round(Math.random()*2);
            evt.textContent = events;

            hb.style.background = 'var(--good)';
            hb.style.boxShadow = '0 0 8px rgba(16,185,129,0.2)';
            text.textContent = 'Heartbeat @ ' + now.toLocaleTimeString();

            const entry = '['+ now.toLocaleTimeString() +'] Heartbeat — cpu:'+cpuVal+'% mem:'+memVal+'%';
            const el = document.createElement('div'); el.textContent = entry; log.prepend(el);
            while(log.children.length>8) log.removeChild(log.lastChild);

            updateHistory(cpuVal);
        }

        window.pushData = function(obj){
            try{
                if(obj.hostname) document.getElementById('host').textContent = obj.hostname;
                if(obj.local_ip) document.getElementById('ip').textContent = obj.local_ip;
                if(obj.auth_key) document.getElementById('key').textContent = obj.auth_key;
                if(obj.metrics){
                    if(obj.metrics.cpu) document.getElementById('cpu').textContent = obj.metrics.cpu + ' %';
                    if(obj.metrics.mem) document.getElementById('mem').textContent = obj.metrics.mem + ' %';
                    if(obj.metrics.events) document.getElementById('evt').textContent = obj.metrics.events;
                    if(obj.metrics.cpu) updateHistory(obj.metrics.cpu);
                }
                if(obj.log) { const log = document.getElementById('log'); const d = document.createElement('div'); d.textContent = obj.log; log.prepend(d); while(log.children.length>8) log.removeChild(log.lastChild); }
            }catch(e){console.warn(e)}
        }

        setInterval(heartbeat, 2500);
    </script>
</body>
</html>
"""