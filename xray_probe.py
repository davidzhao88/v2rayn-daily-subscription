#!/usr/bin/env python3
"""Run real Xray proxy + HTTPS probes on TCP-reachable candidates."""
import asyncio,base64,json,os,shutil,socket,tempfile,time
from pathlib import Path
from urllib.parse import urlsplit,parse_qs,unquote
XRAY=os.getenv("XRAY_BIN","./xray"); CURL=shutil.which("curl") or "curl"
LIMIT=900; CONCURRENCY=10
def dec(s):
 s=s.strip(); return base64.urlsafe_b64decode(s+"="*((-len(s))%4)).decode()
def q1(q,k,d=""): return (q.get(k) or [d])[0]
def stream(net,sec,q,host="",path=""):
 s={"network":net if net not in ("raw","") else "tcp","security":sec}
 if sec=="tls": s["tlsSettings"]={"serverName":q1(q,"sni",host),"allowInsecure":q1(q,"allowInsecure") in ("1","true")}
 if sec=="reality": s["realitySettings"]={"serverName":q1(q,"sni"),"fingerprint":q1(q,"fp","chrome"),"publicKey":q1(q,"pbk",q1(q,"publicKey")),"shortId":q1(q,"sid"),"spiderX":q1(q,"spx","/")}
 if net=="ws": s["wsSettings"]={"path":q1(q,"path",path or "/"),"headers":{"Host":q1(q,"host",host)}}
 if net=="grpc": s["grpcSettings"]={"serviceName":q1(q,"serviceName",path),"authority":q1(q,"authority")}
 if net in ("http","h2"): s["httpSettings"]={"path":q1(q,"path",path or "/"),"host":[q1(q,"host",host)]}
 if net=="httpupgrade": s["httpupgradeSettings"]={"path":q1(q,"path",path or "/"),"host":q1(q,"host",host)}
 if net=="splithttp": s["splithttpSettings"]={"path":q1(q,"path",path or "/"),"host":q1(q,"host",host)}
 return s
def config(line,port):
 scheme=line.split(":",1)[0]
 if scheme=="vmess":
  o=json.loads(dec(line[8:].split("#")[0])); net=o.get("net","tcp"); sec="tls" if o.get("tls")=="tls" else "none"
  out={"protocol":"vmess","settings":{"vnext":[{"address":o["add"],"port":int(o["port"]),"users":[{"id":o["id"],"alterId":int(o.get("aid",0)),"security":o.get("scy","auto")}]}]},
       "streamSettings":stream(net,sec,{"sni":[o.get("sni","")],"host":[o.get("host","")],"path":[o.get("path","")]},o.get("host",""),o.get("path",""))}
 elif scheme=="vless":
  u=urlsplit(line); q=parse_qs(u.query,keep_blank_values=True); user={"id":unquote(u.username or ""),"encryption":q1(q,"encryption","none")}
  if q1(q,"flow"): user["flow"]=q1(q,"flow")
  out={"protocol":"vless","settings":{"vnext":[{"address":u.hostname,"port":u.port,"users":[user]}]},"streamSettings":stream(q1(q,"type","tcp"),q1(q,"security","none"),q)}
 elif scheme=="trojan":
  u=urlsplit(line); q=parse_qs(u.query,keep_blank_values=True)
  out={"protocol":"trojan","settings":{"servers":[{"address":u.hostname,"port":u.port,"password":unquote(u.username or "")}]},"streamSettings":stream(q1(q,"type","tcp"),q1(q,"security","tls"),q)}
 elif scheme=="ss":
  p=line[5:].split("#")[0]
  if "@" not in p: p=dec(p)
  u=urlsplit("ss://"+p); cred=u.netloc.rsplit("@",1)[0]
  if ":" not in cred: cred=dec(cred)
  method,pwd=cred.split(":",1)
  out={"protocol":"shadowsocks","settings":{"servers":[{"address":u.hostname,"port":u.port,"method":unquote(method),"password":unquote(pwd)}]}}
 else: raise ValueError("unsupported")
 return {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[out]}
def freeport():
 s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
async def tcp(line):
 try:
  started=time.monotonic()
  if line.startswith("vmess://"):
   o=json.loads(dec(line[8:].split("#")[0])); h,p=o["add"],int(o["port"])
  elif line.startswith("ss://"):
   x=line[5:].split("#")[0]; x=dec(x) if "@" not in x else x; u=urlsplit("ss://"+x); h,p=u.hostname,u.port
  else: u=urlsplit(line); h,p=u.hostname,u.port
  _,w=await asyncio.wait_for(asyncio.open_connection(h,p),3); w.close()
  try: await w.wait_closed()
  except: pass
  return (True,round((time.monotonic()-started)*1000,1))
 except: return (False,None)
async def one(line,sem):
 async with sem:
  port=freeport()
  with tempfile.TemporaryDirectory() as td:
   cfg=Path(td)/"c.json"
   try: cfg.write_text(json.dumps(config(line,port)))
   except: return None,"config_error"
   try:
    proc=await asyncio.create_subprocess_exec(XRAY,"run","-c",str(cfg),stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
    try:
     ready=False
     for _ in range(30):
      if proc.returncode is not None: break
      try:
       _,w=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",port),.2); w.close(); ready=True; break
      except: await asyncio.sleep(.1)
     if not ready: return None,"xray_start_failed"
     t=time.monotonic()
     p=await asyncio.create_subprocess_exec(CURL,"-sS","-o","/dev/null","-w","%{http_code}","--proxy",f"socks5h://127.0.0.1:{port}","--connect-timeout","5","--max-time","9","https://www.gstatic.com/generate_204",stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
     try: out,_=await asyncio.wait_for(p.communicate(),11)
     except: p.kill(); await p.wait(); return None,"proxy_timeout"
     if p.returncode==0 and out.decode().strip()=="204": return round((time.monotonic()-t)*1000,1),"proxy_https_204"
     return None,"proxy_request_failed"
    finally:
     if proc.returncode is None:
      proc.terminate()
      try: await asyncio.wait_for(proc.wait(),2)
      except: proc.kill(); await proc.wait()
   except: return None,"xray_launch_error"
async def test(nodes):
 sem=asyncio.Semaphore(200)
 tcpres=await asyncio.gather(*(tcp(n) for n in nodes))
 reachable=[(n,lat) for n,(ok,lat) in zip(nodes,tcpres) if ok]
 reachable.sort(key=lambda item:item[1])
 candidates=[n for n,_ in reachable[:LIMIT]]
 sem=asyncio.Semaphore(CONCURRENCY)
 res=await asyncio.gather(*(one(n,sem) for n in candidates))
 good=[]; reasons={"tcp_unreachable":len(nodes)-len(reachable),"tcp_shortlist":len(candidates)}
 for n,(lat,reason) in zip(candidates,res):
  reasons[reason]=reasons.get(reason,0)+1
  if lat is not None: good.append((n,lat))
 good.sort(key=lambda x:x[1])
 return good,reasons
