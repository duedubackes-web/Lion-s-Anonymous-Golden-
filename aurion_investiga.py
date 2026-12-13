#!/usr/bin/env python3
"""AURION INVESTIGA: offline extraction of network indicators from authorized evidence."""
from __future__ import annotations
import argparse, hashlib, ipaddress, json, re
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit
MAX_BYTES = 10 * 1024 * 1024
IP_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.])|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]{0,}(?![0-9A-Fa-f:])")
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+(?![\w.-])", re.I)
URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.I)
DOMAIN_RE = re.compile(r"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.I)
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
def _add(store,value,source,start=None,end=None,**meta):
    key=value.lower(); item=store.setdefault(key,{"value":value,"sources":[]})
    occurrence={"source":source}
    if start is not None: occurrence.update({"start":start,"end":end})
    if meta: occurrence.update(meta)
    if occurrence not in item["sources"]: item["sources"].append(occurrence)
def analyze_text(text,source="input"):
    out={"ips":{},"emails":{},"domains":{},"urls":{},"auth_results":[]}
    for m in IP_RE.finditer(text):
        try: ip=ipaddress.ip_address(m.group())
        except ValueError: continue
        scope="private" if ip.is_private else "global" if ip.is_global else "reserved_or_special"
        _add(out["ips"],str(ip),source,m.start(),m.end(),scope=scope,version=ip.version)
    for m in EMAIL_RE.finditer(text):
        value=m.group().rstrip(".,;:")
        _add(out["emails"],value,source,m.start(),m.start()+len(value),domain=value.rsplit("@",1)[1].lower())
    for m in URL_RE.finditer(text):
        value=m.group().rstrip(".,);]"); host=(urlsplit(value).hostname or "").lower()
        if host: _add(out["domains"],host,source,m.start(),m.start()+len(value),via="url")
        _add(out["urls"],value,source,m.start(),m.start()+len(value))
    for m in DOMAIN_RE.finditer(text):
        _add(out["domains"],m.group().lower(),source,m.start(),m.end(),via="text")
    for m in AUTH_RE.finditer(text):
        out["auth_results"].append({"mechanism":m.group(1).lower(),"result":m.group(2).lower(),"source":source,"start":m.start(),"end":m.end()})
    return out
def merge(target,incoming):
    for kind in ("ips","emails","domains","urls"):
        for item in incoming[kind].values():
            for occ in item["sources"]:
                _add(target[kind],item["value"],occ["source"],occ.get("start"),occ.get("end"),**{k:v for k,v in occ.items() if k not in ("source","start","end")})
    target["auth_results"].extend(incoming["auth_results"])
def analyze_file(path):
    raw=path.read_bytes()
    if len(raw)>MAX_BYTES: raise ValueError(f"{path}: excede o limite de {MAX_BYTES} bytes")
    result={"ips":{},"emails":{},"domains":{},"urls":{},"auth_results":[]}
    if path.suffix.lower()==".eml":
        msg=BytesParser(policy=policy.default).parsebytes(raw)
        merge(result,analyze_text("\n".join(f"{k}: {v}" for k,v in msg.items()),str(path)))
        for value in msg.get_all("Authentication-Results",[]):
            for m in AUTH_RE.finditer(str(value)):
                result["auth_results"].append({"mechanism":m.group(1).lower(),"result":m.group(2).lower(),"source":str(path),"header":"Authentication-Results"})
        merge(result,analyze_text("\n".join(str(v) for v in msg.get_all("Received",[])),str(path)+":Received"))
    else: merge(result,analyze_text(raw.decode("utf-8",errors="replace"),str(path)))
    return {"path":str(path),"size_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"indicators":result}
def main():
    p=argparse.ArgumentParser(description="Extração offline de indicadores de evidências autorizadas.")
    p.add_argument("files",nargs="+"); p.add_argument("--case-id",default="UNASSIGNED"); p.add_argument("--operator",default="not-recorded"); p.add_argument("--output",default="-")
    a=p.parse_args()
    report={"schema":"aurion-investiga/v1","case_id":a.case_id,"operator":a.operator,"mode":"offline","files":[],"limitations":["Não acessa contas, não coleta dados da internet e não revela senhas.","IP global não identifica sozinho uma pessoa ou endereço físico.","Cabeçalhos podem ser falsificados; Received e Authentication-Results exigem validação no servidor receptor.","Indicadores são pistas para revisão humana, não prova de autoria ou atividade maliciosa."]}
    for name in a.files: report["files"].append(analyze_file(Path(name)))
    data=json.dumps(report,ensure_ascii=False,indent=2)
    if a.output=="-": print(data)
    else: Path(a.output).write_text(data+"\n",encoding="utf-8")
if __name__=="__main__": main()
