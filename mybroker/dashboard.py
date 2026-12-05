"""Read-only local SOC dashboard for a verified broker audit log."""
import argparse
from collections import Counter
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from mybroker.audit import LOG, read_state

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel Broker | Security activity</title>
<style>
:root{font-family:Inter,system-ui,sans-serif;color:#183047;background:#f2f5f8}
*{box-sizing:border-box} body{margin:0} header{background:#102b41;color:#fff;padding:24px 6%}
header p{margin:6px 0 0;color:#bbcedb;font-size:14px} h1{font-size:23px;margin:0}
main{max-width:1260px;margin:auto;padding:30px 24px} .top{display:flex;justify-content:space-between;align-items:center;gap:12px}
.status{font-size:13px;color:#486378} .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:24px 0}
.card,.panel{background:#fff;border:1px solid #dde6ed;border-radius:10px;padding:18px}
.card span{font-size:12px;color:#597186;text-transform:uppercase;letter-spacing:.04em}.card strong{display:block;font-size:28px;margin-top:8px}
.panel{padding:0;overflow:hidden}.panel-header{display:flex;justify-content:space-between;align-items:center;padding:18px;gap:12px}
h2{font-size:17px;margin:0} select{border:1px solid #ccd9e2;background:white;padding:8px;border-radius:6px;color:#183047}
.table-wrap{overflow:auto} table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}
th{background:#f7f9fb;color:#597186;font-size:11px;text-transform:uppercase;letter-spacing:.04em}
td,th{padding:12px 16px;border-top:1px solid #edf1f4;vertical-align:top}
td.reason{min-width:280px;line-height:1.45} .pill{display:inline-block;border-radius:20px;padding:4px 8px;background:#e6f1f5;color:#205369;font-weight:600}
.pill.BLOCK{background:#fbeaea;color:#9d3636}.pill.STEP_UP{background:#fff1d8;color:#8b5917}.pill.MONITOR{background:#e9edff;color:#4858a0}
.empty{text-align:center;color:#597186;padding:28px} @media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:22px 14px}.top{align-items:flex-start;flex-direction:column}}
</style>
</head>
<body>
<header><h1>Sentinel Broker</h1><p>Security operations · Audit activity</p></header>
<main>
<div class="top"><div><h2>Security activity</h2><p class="status">Decisions and policy updates from the broker</p></div><div id="status" class="status" role="status">Connecting…</div></div>
<div class="cards">
<div class="card"><span>Tool calls</span><strong id="total">—</strong></div>
<div class="card"><span>Blocked</span><strong id="blocked">—</strong></div>
<div class="card"><span>Step-up</span><strong id="stepup">—</strong></div>
<div class="card"><span>Monitored</span><strong id="monitored">—</strong></div>
</div>
<section class="panel"><div class="panel-header"><h2>Recent activity</h2><label>Decision <select id="filter"><option value="">All decisions</option><option>ALLOW</option><option>MONITOR</option><option>STEP_UP</option><option>BLOCK</option></select></label></div>
<div class="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Agent</th><th>Activity</th><th>Decision</th><th>Reason</th></tr></thead><tbody id="events"></tbody></table></div>
<div class="empty" id="empty" hidden>No matching activity.</div></section>
</main>
<script>
let latest=[];
const el=id=>document.getElementById(id);
function cell(row,value,klass){const td=document.createElement('td');td.textContent=value??'';if(klass)td.className=klass;row.appendChild(td);return td}
function render(){const body=el('events');body.replaceChildren();const chosen=el('filter').value;let shown=0;
for(const event of latest){if(chosen && event.decision!==chosen)continue;const row=document.createElement('tr');
cell(row,event.ts);cell(row,event.agent);cell(row,event.tool);const decision=cell(row,'');const pill=document.createElement('span');pill.className='pill '+event.decision;pill.textContent=event.decision;decision.appendChild(pill);cell(row,event.reason,'reason');body.appendChild(row);shown++}
el('empty').hidden=shown>0}
el('filter').addEventListener('change',render);
async function refresh(){try{const response=await fetch('/api/activity',{cache:'no-store'});const data=await response.json();if(!response.ok)throw new Error(data.error||'Audit unavailable');
latest=data.recent;el('total').textContent=data.counts.total;el('blocked').textContent=data.counts.BLOCK;el('stepup').textContent=data.counts.STEP_UP;el('monitored').textContent=data.counts.MONITOR;
el('status').textContent=(data.trusted_key_pinned?'Integrity verified against trusted key':'Signatures valid · public key not pinned')+' · '+new Date().toLocaleTimeString();render()}
catch(error){latest=[];render();for(const id of ['total','blocked','stepup','monitored'])el(id).textContent='—';el('status').textContent='Audit unavailable: '+error.message}}
refresh();setInterval(refresh,3000);
</script>
</body></html>"""


def create_app(log_path: Path, trusted_key: Path | None = None) -> Starlette:
    async def index(_request):
        return HTMLResponse(PAGE, headers={"Cache-Control": "no-store"})

    async def activity(_request):
        try:
            records, public = read_state(log_path)
            if trusted_key is not None and trusted_key.read_bytes() != public:
                raise ValueError("audit public key does not match the trusted key")
        except (OSError, ValueError, TypeError):
            return JSONResponse({"error": "log or integrity verification failed"}, status_code=503)
        tool_calls = [record for record in records if record.get("event_type", "tool_call") == "tool_call"]
        counts = Counter(record["decision"] for record in tool_calls)
        recent = [
            {key: record.get(key, "") for key in ("ts", "agent", "tool", "decision", "reason")}
            for record in reversed(records[-200:])
            if record.get("event_type") != "preflight"
        ]
        return JSONResponse({
            "trusted_key_pinned": trusted_key is not None,
            "counts": {"total": len(tool_calls), **{name: counts[name] for name in ("BLOCK", "STEP_UP", "MONITOR")}},
            "recent": recent,
        }, headers={"Cache-Control": "no-store"})

    return Starlette(routes=[Route("/", index), Route("/api/activity", activity)])


def main():
    parser = argparse.ArgumentParser(description="Serve a local read-only security dashboard")
    parser.add_argument("--log", type=Path, default=LOG)
    parser.add_argument("--public-key", type=Path, help="Independently trusted audit public key")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8300)
    args = parser.parse_args()
    uvicorn.run(create_app(args.log, args.public_key), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
