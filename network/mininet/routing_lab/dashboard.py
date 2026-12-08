"""Read-only localhost dashboard for isolated routing lab telemetry."""
import argparse
import json
import subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HTML = """<!doctype html><html><head><meta charset="utf-8"><title>Adaptive DDoS Lab</title>
<style>
body{background:#0c1424;color:#e2e8f0;font:16px system-ui;margin:40px}h1{font-size:32px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.card{background:#18263b;padding:24px;border-radius:12px}
strong{display:block;font-size:30px;margin-top:12px}small{color:#a5b4cc}canvas{width:100%;height:220px;background:#18263b;border-radius:12px}pre{white-space:pre-wrap}
</style></head><body><h1>Adaptive DDoS Detection &amp; Mitigation</h1>
<p>Isolated routing lab · Protected endpoint 10.20.1.10 · Server-side observation</p>
<div class="grid"><div class="card">Detector<strong id="mode">Waiting</strong></div><div class="card">Latest verdict<strong id="verdict">—</strong></div><div class="card">ML score<strong id="score">—</strong></div>
<div class="card">Incoming bin rate<strong id="pps">—</strong><small>Packets/s equivalent over 50 ms</small></div><div class="card">Outgoing bin rate<strong id="out">—</strong></div><div class="card">Telemetry freshness<strong id="fresh">—</strong></div></div>
<div class="card" style="margin-top:16px">Last observed attack verdict<strong id="alert">None recorded</strong><small id="alerttime"></small></div><div class="card" style="margin-top:16px">ISP RTBH status<strong id="rtbh">Checking</strong><small id="route"></small></div><h2>Recent incoming feature bins</h2><canvas id="chart" width="1000" height="220"></canvas>
<h2>Latest extracted features</h2><pre id="features"></pre>
<script>
const el=id=>document.getElementById(id);
async function refresh(){
try{
const rows=await (await fetch('/events',{cache:'no-store'})).json();
const bins=rows.filter(x=>x.features), b=bins.at(-1), v=rows.filter(x=>x.label).at(-1);
if(!b){el('fresh').textContent='No data';return;}
const attack=rows.filter(x=>x.label==='ATTACK').at(-1);
if(attack){el('alert').textContent='ATTACK — historical alert';el('alerttime').textContent=attack.timestamp_utc??new Date(attack.timestamp*1000).toLocaleString();}
el('mode').textContent=b.mode==='ml'?'LSTM':'Rules (not ML)';
el('verdict').textContent=Date.now()/1000-b.timestamp>3?'Stale / idle':(v?.label??'Waiting');
el('score').textContent=v?.score==null?'N/A':v.score.toFixed(4);
el('pps').textContent=b.incoming_pps;el('out').textContent=b.outgoing_pps;
const age=Date.now()/1000-b.timestamp;el('fresh').textContent=age>3?'Stale / idle':age.toFixed(1)+' s';
el('features').textContent=JSON.stringify(b.features,null,2);
const c=el('chart'),g=c.getContext('2d'), vals=bins.slice(-120).map(x=>x.incoming_pps);
g.clearRect(0,0,c.width,c.height);const max=Math.max(20,...vals);
g.fillStyle='#a5b4cc';g.fillText(max+' pps',8,15);g.strokeStyle='#38bdf8';g.lineWidth=2;g.beginPath();
vals.forEach((v,i)=>{const x=45+i*940/Math.max(1,vals.length-1),y=205-v/max*180;i?g.lineTo(x,y):g.moveTo(x,y)});g.stroke();
}catch(e){el('fresh').textContent='Unavailable';}}
async function routing(){
try{const r=await (await fetch('/routing',{cache:'no-store'})).json();el('rtbh').textContent=r.status;el('route').textContent=r.detail;}catch(e){el('rtbh').textContent='Unavailable';}}
refresh();setInterval(refresh,1000);routing();setInterval(routing,2000);
</script></body></html>"""

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--log",type=Path,default=Path("/tmp/ddos-live.jsonl"))
    p.add_argument("--port",type=int,default=8080)
    a=p.parse_args()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if urlsplit(self.path).path=="/":
                data=HTML.encode(); kind="text/html; charset=utf-8"
            elif urlsplit(self.path).path=="/events":
                rows=[]
                try:
                    with a.log.open("rb") as f:
                        f.seek(0,2); size=f.tell(); f.seek(max(0,size-512000))
                        if size>512000: f.readline()
                        for line in f:
                            try: rows.append(json.loads(line))
                            except ValueError: pass
                except OSError: pass
                recent=rows[-250:]
                last_attack=next((x for x in reversed(rows) if x.get('label')=='ATTACK'),None)
                if last_attack and last_attack not in recent: recent.insert(0,last_attack)
                data=json.dumps(recent).encode();kind="application/json"
            elif urlsplit(self.path).path=="/routing":
                try:
                    r=subprocess.run(["vtysh","--vty_socket","/run/frr/ddos-isp","-d","bgpd","-c","show bgp ipv4 unicast 10.20.1.10/32"],capture_output=True,text=True,timeout=2)
                    output=r.stdout.strip()
                    if r.returncode:
                        status="Unavailable"
                    elif "Network not in table" in output:
                        status="No RTBH host announcement"
                    elif "192.0.2.1" in output and "blackhole" in output.lower():
                        status="RTBH route observed"
                    else:
                        status="Route state unconfirmed"
                    detail=(output or r.stderr)[:1500]
                except (OSError,subprocess.TimeoutExpired) as exc:
                    status="Unavailable";detail=str(exc)
                data=json.dumps({"status":status,"detail":detail}).encode();kind="application/json"
            else:
                self.send_error(404);return
            self.send_response(200);self.send_header("Content-Type",kind)
            self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(data)
        def log_message(self,*args): pass
    print(f"Dashboard: http://127.0.0.1:{a.port}",flush=True)
    ThreadingHTTPServer(("127.0.0.1",a.port),Handler).serve_forever()

if __name__=="__main__":
    main()
