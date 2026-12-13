#!/usr/bin/env python3
"""Offline, read-only WireGuard configuration auditor. Never prints key material."""
from __future__ import annotations
import argparse, hashlib, ipaddress, json
from pathlib import Path

def parse_config(text):
    sections=[]; current=None
    for number, raw in enumerate(text.splitlines(),1):
        line=raw.split("#",1)[0].strip()
        if not line: continue
        if line.startswith("[") and line.endswith("]"):
            current={"section":line[1:-1].strip(),"line":number,"values":{}}
            sections.append(current); continue
        if current is None or "=" not in line: raise ValueError(f"Linha {number}: diretiva inválida")
        key,value=(part.strip() for part in line.split("=",1))
        current["values"][key.lower()]=value
    return sections

def audit(text):
    sections=parse_config(text)
    interfaces=[s for s in sections if s["section"].lower()=="interface"]
    peers=[s for s in sections if s["section"].lower()=="peer"]
    errors=[]; warnings=[]; routes=[]
    if len(interfaces)!=1: errors.append("Deve existir exatamente uma seção [Interface].")
    if not peers: warnings.append("Nenhuma seção [Peer] encontrada.")
    for section in interfaces:
        values=section["values"]
        if "privatekey" not in values: errors.append("Interface sem PrivateKey.")
        elif values["privatekey"].startswith("<") or values["privatekey"].lower() in {"replace-me","changeme","placeholder"}:
            warnings.append("PrivateKey é marcador; gere a chave localmente.")
        if "address" not in values: warnings.append("Interface sem Address.")
        else:
            for item in values["address"].split(","):
                try: ipaddress.ip_interface(item.strip())
                except ValueError: errors.append("Endereço de interface inválido.")
        if "dns" in values:
            for item in values["dns"].split(","):
                try: ipaddress.ip_address(item.strip())
                except ValueError: warnings.append("DNS não reconhecido como endereço IP.")
    for idx,section in enumerate(peers,1):
        values=section["values"]
        if "publickey" not in values: errors.append(f"Peer {idx} sem PublicKey.")
        if "allowedips" not in values:
            warnings.append(f"Peer {idx} sem AllowedIPs."); continue
        for item in values["allowedips"].split(","):
            try:
                net=ipaddress.ip_network(item.strip(),strict=False)
                if net.prefixlen==0: warnings.append(f"Peer {idx} roteia todo o tráfego ({net}); confirme full-tunnel.")
                routes.append({"peer":idx,"allowed_ip":str(net)})
            except ValueError: errors.append(f"Peer {idx} contém AllowedIPs inválido.")
    return {"tool":"Aurion VPN Config Audit","format":"WireGuard","read_only":True,
            "secrets_disclosed":False,"sections":{"interface":len(interfaces),"peers":len(peers)},
            "allowed_ip_routes":routes,"errors":errors,"warnings":warnings,
            "status":"review_required" if errors or warnings else "structure_valid"}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("config",type=Path)
    args=p.parse_args(); raw=args.config.read_bytes()
    try: report=audit(raw.decode("utf-8"))
    except (UnicodeDecodeError,ValueError) as exc: report={"tool":"Aurion VPN Config Audit","status":"invalid","errors":[str(exc)]}
    report["input_sha256"]=hashlib.sha256(raw).hexdigest()
    print(json.dumps(report,ensure_ascii=False,indent=2))
    raise SystemExit(0 if report["status"]=="structure_valid" else 2)
if __name__=="__main__": main()
