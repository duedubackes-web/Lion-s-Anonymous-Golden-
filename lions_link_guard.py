"""Offline, read-only URL triage for links copied from messaging apps."""
from __future__ import annotations
import argparse, ipaddress, json, re, sys
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit
from typing import Any
from lions_link_inspector import inspect_public_url, InspectionBlocked

SCHEMA="lions.link_guard.report.v1"
URL_RE=re.compile(r"(?i)(?:https?://|www\.)[^\s<>\"']+")
SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rebrand.ly","rb.gy"}
RISKY_TLDS={"zip","mov","click","top","work","country","gq","tk","ml","cf"}
WORDS={"login","signin","verify","verification","secure","update","wallet","payment","pix","boleto","senha","password","premio","prize","bonus","gift","free","account","recover","urgente","confirmar"}
BRANDS={"whatsapp","bancodobrasil","itau","bradesco","caixa","nubank","santander","paypal","mercadopago","govbr","correios","amazon","microsoft","google","apple","netflix"}

def extract_urls(message: str) -> list[str]:
    if not isinstance(message,str): raise TypeError("message must be text")
    if len(message)>100_000: raise ValueError("message exceeds 100000 characters")
    found=[]; seen=set()
    for match in URL_RE.finditer(message):
        candidate=match.group(0).rstrip(".,;:!?)]}»")
        if candidate.lower().startswith("www."): candidate="https://"+candidate
        if candidate.casefold() not in seen:
            seen.add(candidate.casefold()); found.append(candidate)
        if len(found)>=100: break
    return found

def analyze_url(raw_url: str) -> dict[str,Any]:
    if not isinstance(raw_url,str) or not raw_url.strip(): raise ValueError("URL must be non-empty")
    candidate=raw_url.strip()
    if len(candidate)>8192: raise ValueError("URL is too long")
    if candidate.lower().startswith("www."): candidate="https://"+candidate
    try:
        parsed=urlsplit(candidate); host=parsed.hostname; scheme=parsed.scheme.lower(); port=parsed.port
    except ValueError: parsed,host,scheme,port=None,None,"",None
    if parsed is None or not host:
        return {"url":candidate,"host":None,"risk_score":45,"risk_level":"review","verdict":"invalid_or_unrecognized_url","signals":["Endereço inválido ou host não reconhecido."],"opened_url":False}
    score=0; reasons=[]
    def flag(points:int,reason:str)->None:
        nonlocal score
        score+=points; reasons.append(reason)
    if scheme not in {"http","https"}: flag(45,"Esquema diferente de HTTP/HTTPS.")
    if parsed.username is not None or parsed.password is not None: flag(35,"URL contém credenciais antes do domínio.")
    if port not in (None,80,443): flag(15,"Porta não usual no endereço.")
    normalized=host.rstrip(".").lower()
    try: ipaddress.ip_address(normalized); flag(30,"O destino usa endereço IP em vez de nome de domínio.")
    except ValueError: pass
    if normalized.startswith("xn--") or ".xn--" in normalized: flag(25,"Domínio contém rótulo Punycode; pode ocultar caracteres semelhantes.")
    if any(ord(ch)>127 for ch in normalized): flag(20,"Domínio contém caracteres Unicode; confira possíveis homógrafos.")
    labels=normalized.split(".")
    if len(labels)>=2 and labels[-1] in RISKY_TLDS: flag(10,"Extensão de domínio que pode ser abusada; não é prova de golpe.")
    if normalized in SHORTENERS or any(normalized.endswith("."+s) for s in SHORTENERS): flag(20,"Link encurtado oculta o destino final.")
    if len(normalized)>55: flag(10,"Nome de domínio excepcionalmente longo.")
    if normalized.count("-")>=3: flag(10,"Domínio contém muitos hífens.")
    decoded=unquote((parsed.path or "")+"?"+(parsed.query or "")).lower()
    matches=sorted(w for w in WORDS if w in decoded)
    if matches: flag(min(20,5+3*len(matches)),"Caminho/parâmetros contêm termos comuns em páginas de captura: "+", ".join(matches[:8])+".")
    compact=re.sub(r"[^a-z0-9]","",normalized); hits=[b for b in BRANDS if b in compact]
    if hits and normalized not in {b+".com" for b in hits}: flag(8,"Domínio menciona marca conhecida; confirme o endereço oficial: "+", ".join(hits[:4])+".")
    if re.search(r"(?i)\.(?:apk|exe|msi|dmg|scr|bat|cmd)(?:$|[/?#])",decoded): flag(25,"URL aponta para possível download executável.")
    score=min(100,score); level="high" if score>=60 else "review" if score>=25 else "low"
    if not reasons: reasons.append("Nenhum sinal forte identificado pela análise estática.")
    verdict={"high":"high_risk_signals","review":"suspicious_signals","low":"no_strong_signal_detected"}[level]
    return {"url":candidate,"host":normalized,"scheme":scheme,"risk_score":score,"risk_level":level,"verdict":verdict,"signals":reasons,"checked_network":False,"opened_url":False}

def scan_message(message:str)->dict[str,Any]:
    results=[analyze_url(u) for u in extract_urls(message)]
    return {"schema":SCHEMA,"generated_at_utc":datetime.now(timezone.utc).isoformat(),"mode":"offline_static_read_only","summary":{"urls_found":len(results),"high_risk":sum(x["risk_level"]=="high" for x in results),"needs_review":sum(x["risk_level"]=="review" for x in results),"highest_risk_score":max((x["risk_score"] for x in results),default=0)},"results":results,"limitations":["Análise estática não confirma se um site é malicioso.","Não abre URLs, consulta DNS, segue redirecionamentos ou envia dados à internet.","Resultado baixo não garante segurança; confirme remetente e domínio por canal oficial.","Não intercepta mensagens do WhatsApp automaticamente; é preciso copiar/compartilhar o texto para análise."],"recommended_action":"Não abra links suspeitos; confirme solicitações financeiras ou de senha por canal oficial independente."}

def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description="LIONS LINK GUARD — triagem offline de links.")
    p.add_argument("message",nargs="?"); p.add_argument("--file"); p.add_argument("--output"); p.add_argument("--inspect",action="store_true",help="inspeciona conteúdo HTTP(S) público com limites de segurança"); a=p.parse_args(argv)
    if bool(a.message)==bool(a.file): p.error("informe uma mensagem ou --file, mas não ambos")
    try:
        if a.file:
            with open(a.file,encoding="utf-8") as f: message=f.read()
        else: message=a.message
        report=scan_message(message)
        if a.inspect:
            for item in report["results"]:
                try:
                    item["deep_inspection"]=inspect_public_url(item["url"])
                except InspectionBlocked as exc:
                    item["deep_inspection"]={"inspection":"blocked","reason":str(exc),"executed_scripts":False,"downloaded_file":False}
            report["mode"]="offline_plus_bounded_static_http_inspection"
        payload=json.dumps(report,ensure_ascii=False,indent=2)+"\n"
        if a.output:
            with open(a.output,"x",encoding="utf-8") as f: f.write(payload)
        else: sys.stdout.write(payload)
    except (OSError,UnicodeError,ValueError) as e: p.exit(2,f"Erro: {e}\n")
    return 0
if __name__=="__main__": raise SystemExit(main())
