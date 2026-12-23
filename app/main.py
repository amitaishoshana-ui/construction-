from __future__ import annotations
import json, logging, os, time
from datetime import datetime, timezone
from typing import Any
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

logging.basicConfig(level=os.getenv("LOG_LEVEL","INFO"))
log=logging.getLogger("construction-platform")
APP_ENV=os.getenv("APP_ENV","development")
COMPOSIO_API_KEY=os.getenv("COMPOSIO_API_KEY","")
COMPOSIO_USER_ID=os.getenv("COMPOSIO_USER_ID","construction-platform-owner")
PLATFORM_API_TOKEN=os.getenv("PLATFORM_API_TOKEN","")
DATABASE_URL=os.getenv("DATABASE_URL","")
REDIS_URL=os.getenv("REDIS_URL","")

# Initial policy deliberately permits only read operations.
READ_ONLY_TOOLS={
 "GMAIL_FETCH_EMAILS":"gmail",
 "GOOGLECALENDAR_EVENTS_LIST":"googlecalendar",
 "GITHUB_SEARCH_REPOSITORIES":"github",
}
LAYERS=[
 {"id":"experience","name":"Platform Simulator","kind":"control_plane","purpose":"Visualize topology and run dry-run checks."},
 {"id":"gateway","name":"API Gateway","kind":"web_service","purpose":"Authenticated API entry point for platform agents."},
 {"id":"policy","name":"Tool Policy","kind":"security","purpose":"Allowlist, request validation and deny-by-default execution."},
 {"id":"composio","name":"Composio Connector Plane","kind":"integration","purpose":"Execute tools through connected Composio accounts."},
 {"id":"audit","name":"Audit Ledger","kind":"data","purpose":"Store execution metadata, not provider secrets or message bodies."},
 {"id":"postgres","name":"PostgreSQL","kind":"database","purpose":"Durable audit and platform metadata."},
 {"id":"cache","name":"Key Value","kind":"cache_queue","purpose":"Cache and future worker queue."},
 {"id":"worker","name":"Background Worker","kind":"worker","purpose":"Planned asynchronous jobs and webhook processing."},
 {"id":"scheduler","name":"Scheduler","kind":"scheduler","purpose":"Planned periodic sync and reconciliation jobs."},
]
engine=None
if DATABASE_URL:
 try:
  db_url=DATABASE_URL.replace("postgres://","postgresql+psycopg://",1).replace("postgresql://","postgresql+psycopg://",1)
  engine=create_engine(db_url,pool_pre_ping=True,pool_size=3,max_overflow=2)
  with engine.begin() as c:
   c.execute(text("""CREATE TABLE IF NOT EXISTS platform_audit (
    id BIGSERIAL PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL, actor TEXT NOT NULL,
    tool_slug TEXT NOT NULL, toolkit TEXT NOT NULL, outcome TEXT NOT NULL,
    latency_ms INTEGER NOT NULL, detail JSONB NOT NULL DEFAULT '{}'::jsonb)"""))
 except SQLAlchemyError:
  log.exception("Database initialization failed"); engine=None

app=FastAPI(title="Construction Integration Platform",version="0.1.0")
class ToolExecution(BaseModel):
 tool_slug:str=Field(min_length=3,max_length=100)
 arguments:dict[str,Any]=Field(default_factory=dict)
class SimulationRequest(BaseModel):
 include_external_checks:bool=False

def require_token(authorization:str|None=Header(default=None)):
 if not PLATFORM_API_TOKEN: raise HTTPException(503,"PLATFORM_API_TOKEN is not configured")
 if authorization!=f"Bearer {PLATFORM_API_TOKEN}": raise HTTPException(401,"Unauthorized")

def audit(slug,toolkit,outcome,latency,detail=None):
 if not engine:return
 try:
  with engine.begin() as c:
   c.execute(text("""INSERT INTO platform_audit
   (occurred_at,actor,tool_slug,toolkit,outcome,latency_ms,detail)
   VALUES (:at,'platform-agent',:slug,:toolkit,:outcome,:latency,CAST(:detail AS jsonb))"""),
   {"at":datetime.now(timezone.utc),"slug":slug,"toolkit":toolkit,"outcome":outcome,
    "latency":latency,"detail":json.dumps(detail or {})})
 except SQLAlchemyError: log.exception("Audit write failed")

@app.get("/healthz")
def healthz(): return {"status":"ok","service":"construction-integration-gateway"}

@app.get("/api/v1/layers")
def layers():
 configured={"experience":True,"gateway":True,"policy":True,"composio":bool(COMPOSIO_API_KEY),
             "audit":bool(engine),"postgres":bool(engine),"cache":bool(REDIS_URL),"worker":False,"scheduler":False}
 return {"environment":APP_ENV,"layers":[{**x,"configured":configured[x["id"]]} for x in LAYERS],
         "deployment_scope":"gateway + PostgreSQL + Key Value; worker and scheduler are simulator layers only"}

@app.get("/api/v1/integrations")
def integrations():
 return {"provider":"Composio","configured":bool(COMPOSIO_API_KEY),
  "toolkits":[
   {"slug":"gmail","label":"Gmail","access":"read-only","tools":["GMAIL_FETCH_EMAILS"]},
   {"slug":"googlecalendar","label":"Google Calendar","access":"read-only","tools":["GOOGLECALENDAR_EVENTS_LIST"]},
   {"slug":"github","label":"GitHub","access":"read-only","tools":["GITHUB_SEARCH_REPOSITORIES"]},
   {"slug":"clickup","label":"ClickUp","access":"not yet enabled in gateway policy","tools":[]},
   {"slug":"instagram","label":"Instagram","access":"not yet enabled in gateway policy","tools":[]},
  ],
  "note":"OAuth credentials stay with Composio. Confirm each connection is ACTIVE in Composio before live execution."}

@app.get("/api/v1/tools/allowlist")
def allowlist(): return {"read_only_tools":READ_ONLY_TOOLS,"write_tools_enabled":False}

@app.post("/api/v1/simulator/run")
def simulate(req:SimulationRequest):
 checks=[
  {"name":"API gateway","status":"pass"},
  {"name":"Deny-by-default policy","status":"pass"},
  {"name":"Composio API key","status":"pass" if COMPOSIO_API_KEY else "needs_configuration"},
  {"name":"PostgreSQL audit store","status":"pass" if engine else "needs_configuration"},
  {"name":"Key Value","status":"pass" if REDIS_URL else "needs_configuration"},
  {"name":"Worker service","status":"simulated_only"},
  {"name":"Scheduler service","status":"simulated_only"},
 ]
 if req.include_external_checks: checks.append({"name":"Live provider execution","status":"skipped","reason":"Dry-run never performs external actions."})
 return {"run_id":f"sim-{int(time.time())}","mode":"dry_run","created_at":datetime.now(timezone.utc).isoformat(),
  "summary":{"checks":len(checks),"passed":sum(x["status"]=="pass" for x in checks),
  "requires_configuration":sum(x["status"]=="needs_configuration" for x in checks)},
  "checks":checks,"message":"No emails, calendar events, repository changes or external actions were performed."}

@app.post("/api/v1/tools/execute",dependencies=[Depends(require_token)])
async def execute(req:ToolExecution):
 slug=req.tool_slug.upper()
 toolkit=READ_ONLY_TOOLS.get(slug)
 if not toolkit: raise HTTPException(403,"Tool is not allowlisted. Write-capable tools are disabled.")
 if not COMPOSIO_API_KEY: raise HTTPException(503,"COMPOSIO_API_KEY is not configured in Render")
 started=time.perf_counter()
 try:
  async with httpx.AsyncClient(timeout=45) as client:
   response=await client.post(f"https://backend.composio.dev/api/v3/tools/execute/{slug}",
    headers={"x-api-key":COMPOSIO_API_KEY,"content-type":"application/json"},
    json={"user_id":COMPOSIO_USER_ID,"version":"latest","arguments":req.arguments})
  ms=int((time.perf_counter()-started)*1000)
  if response.status_code>=400:
   audit(slug,toolkit,"provider_error",ms,{"status_code":response.status_code})
   raise HTTPException(502,"Composio execution failed; verify connection status and tool schema.")
  audit(slug,toolkit,"success",ms)
  return {"tool_slug":slug,"toolkit":toolkit,"latency_ms":ms,"result":response.json()}
 except httpx.TimeoutException:
  ms=int((time.perf_counter()-started)*1000);audit(slug,toolkit,"timeout",ms)
  raise HTTPException(504,"Composio request timed out")
 except httpx.RequestError:
  ms=int((time.perf_counter()-started)*1000);audit(slug,toolkit,"network_error",ms)
  raise HTTPException(502,"Could not reach Composio")

@app.get("/",response_class=HTMLResponse)
def dashboard():
 return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Construction Platform Simulator</title>
<style>
:root{font-family:Inter,system-ui,Arial;color:#e9eef5;background:#0b1220}*{box-sizing:border-box}body{margin:0;background:linear-gradient(140deg,#0b1220,#111c30);min-height:100vh}main{max-width:1180px;margin:auto;padding:38px 24px 60px}header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.eyebrow{color:#8da6c5;text-transform:uppercase;letter-spacing:.14em;font-size:11px;font-weight:700}h1{font-size:clamp(28px,4vw,42px);margin:8px 0}.sub{color:#a8b7ca;max-width:720px;line-height:1.6}.pill{border:1px solid #2a3b55;border-radius:999px;padding:8px 12px;color:#a9c5e9;font-size:12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:14px;margin-top:28px}.card{background:#111d30;border:1px solid #263951;border-radius:14px;padding:18px;min-height:138px}.card h3{font-size:15px;margin:0 0 8px}.card p{font-size:13px;color:#9fb0c5;line-height:1.5;margin:0}.status{display:inline-flex;align-items:center;gap:7px;margin-top:15px;font-size:11px;color:#a7bbd4}.dot{width:7px;height:7px;border-radius:50%;background:#e0a44e}.dot.ok{background:#55c89b}.actions{display:flex;gap:12px;align-items:center;margin:26px 0 14px;flex-wrap:wrap}button{background:#b8d7ff;color:#0b1728;border:0;border-radius:9px;padding:11px 16px;font-weight:700;cursor:pointer}pre{white-space:pre-wrap;word-break:break-word;background:#09101c;border:1px solid #24344b;border-radius:12px;padding:16px;color:#b8cbe0;min-height:100px;font-size:12px;line-height:1.6}footer{color:#71849c;font-size:12px;margin-top:28px}
</style></head><body><main><header><div><div class="eyebrow">Construction systems · control plane</div><h1>Infrastructure simulator</h1></div><div class="pill" id="env">Loading…</div></header>
<p class="sub">One governed integration layer for construction agents. Render hosts the gateway and data services; Composio brokers connected business tools. Worker and scheduler layers are modeled for staged activation.</p>
<section class="grid" id="layers"></section><div class="actions"><button id="run">Run dry-run simulation</button><span class="pill">No external actions executed</span></div><pre id="output">Loading topology…</pre><footer>Read-only allowlist · credentials remain in Composio · write operations disabled by default.</footer></main>
<script>
async function load(){const r=await fetch('/api/v1/layers'),d=await r.json();document.getElementById('env').textContent='Environment: '+d.environment;document.getElementById('layers').innerHTML=d.layers.map(x=>'<article class="card"><h3>'+x.name+'</h3><p>'+x.purpose+'</p><div class="status"><i class="dot '+(x.configured?'ok':'')+'"></i>'+(x.configured?'Configured':'Planned / needs configuration')+'</div></article>').join('');document.getElementById('output').textContent=JSON.stringify(d,null,2)}
document.getElementById('run').onclick=async()=>{const b=document.getElementById('run');b.disabled=true;b.textContent='Running…';try{const r=await fetch('/api/v1/simulator/run',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({include_external_checks:true})});document.getElementById('output').textContent=JSON.stringify(await r.json(),null,2)}catch(e){document.getElementById('output').textContent=String(e)}finally{b.disabled=false;b.textContent='Run dry-run simulation'}};
load().catch(e=>document.getElementById('output').textContent=String(e));
</script></body></html>"""
