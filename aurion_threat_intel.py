#!/usr/bin/env python3
"""Offline correlation of authorized logs against analyst-supplied IOC JSON."""
from __future__ import annotations
import argparse, hashlib, ipaddress, json, re
from pathlib import Path
IP_RE=re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SHA_RE=re.compile(r"(?i)\b[a-f0-9]{64}\b")
DOMAIN_RE=re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})\b")
def normalize(kind,value):
    value=value.strip()
    if kind=="ipv4":
        ip=ipaddress.ip_address(value)
        if ip.version!=4: raise ValueError("not IPv4")
        return str(ip)
    if kind=="sha256":
        if not re.fullmatch(r"(?i)[a-f0-9]{64}",value): raise ValueError("invalid SHA-256")
        return value.lower()
    if kind=="domain":
        value=value.rstrip(".").lower()
        if len(value)>253 or not DOMAIN_RE.fullmatch(value): raise ValueError("invalid domain")
        return value
    raise ValueError("unsupported indicator type")
def extract(text):
    found={"ipv4":set(),"domain":set(),"sha256":set()}
    for value in IP_RE.findall(text):
        try: found["ipv4"].add(normalize("ipv4",value))
        except ValueError: pass
    found["sha256"].update(x.lower() for x in SHA_RE.findall(text))
    found["domain"].update(x.lower() for x in DOMAIN_RE.findall(text))
    return found
def correlate(log_text,intel):
    indicators=intel.get("indicators",[])
    if not isinstance(indicators,list): raise ValueError("IOC JSON precisa conter uma lista indicators.")
    index={}
    for item in indicators:
        if not isinstance(item,dict): continue
        kind=item.get("type","")
        try: value=normalize(kind,str(item.get("value","")))
        except (ValueError,TypeError): continue
        index[(kind,value)]=str(item.get("label","IOC fornecido"))
    observed=extract(log_text); matches=[]
    for kind,values in observed.items():
        for value in sorted(values):
            if (kind,value) in index: matches.append({"type":kind,"value":value,"label":index[(kind,value)]})
    return {"tool":"Aurion Threat Intel Correlator","mode":"offline_user_supplied_iocs",
            "authorized_input_required":True,"external_lookup_performed":False,
            "observed_counts":{k:len(v) for k,v in observed.items()},"matches":matches,"match_count":len(matches),
            "limitations":["Correspondência exata; não determina malícia.","Valide contexto e falsos positivos.","Nenhum dado é enviado a serviços externos."]}
def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("log",type=Path); p.add_argument("--iocs",required=True,type=Path)
    a=p.parse_args(); raw=a.log.read_bytes(); intel=json.loads(a.iocs.read_text(encoding="utf-8"))
    report=correlate(raw.decode("utf-8",errors="replace"),intel)
    report["input_sha256"]=hashlib.sha256(raw).hexdigest()
    print(json.dumps(report,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
