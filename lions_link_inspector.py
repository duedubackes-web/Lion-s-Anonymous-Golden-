"""Bounded static HTTP inspection for public URLs. Never executes downloaded content."""
from __future__ import annotations
import http.client, ipaddress, socket, ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
MAX_BYTES=1_000_000
MAX_REDIRECTS=3
TIMEOUT_SECONDS=6
USER_AGENT="LionsLinkGuard/1.0 (static-security-inspection)"
class InspectionBlocked(ValueError): pass
def _resolve_public(host:str,port:int)->list[str]:
    try: records=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    except OSError as exc: raise InspectionBlocked("Não foi possível resolver o domínio.") from exc
    addresses=sorted({row[4][0] for row in records})
    if not addresses: raise InspectionBlocked("Domínio sem endereço IP válido.")
    result=[]
    for value in addresses:
        try: ip=ipaddress.ip_address(value.split("%",1)[0])
        except ValueError as exc: raise InspectionBlocked("Resposta DNS inválida.") from exc
        if not ip.is_global: raise InspectionBlocked("Destino bloqueado: IP privado, local, reservado ou não público.")
        result.append(str(ip))
    return result
class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self,host,port,ip,timeout): super().__init__(host,port,timeout=timeout); self.ip=ip
    def connect(self): self.sock=socket.create_connection((self.ip,self.port),self.timeout)
class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,port,ip,timeout): super().__init__(host,port,timeout=timeout,context=ssl.create_default_context()); self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,self.port),self.timeout)
        self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
class _PageSignals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.forms_password=0; self.external_scripts=0; self.iframes=0; self.forms=0; self.meta_refresh=0
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="form": self.forms+=1
        if tag=="input" and (a.get("type") or "").lower()=="password": self.forms_password+=1
        if tag=="script" and a.get("src"): self.external_scripts+=1
        if tag=="iframe": self.iframes+=1
        if tag=="meta" and "refresh" in (a.get("http-equiv") or "").lower(): self.meta_refresh+=1
def _fetch_once(url:str):
    parsed=urlsplit(url)
    if parsed.scheme not in {"http","https"} or not parsed.hostname: raise InspectionBlocked("Somente URLs HTTP/HTTPS são permitidas.")
    if parsed.username is not None or parsed.password is not None: raise InspectionBlocked("URLs com credenciais embutidas são bloqueadas.")
    try: port=parsed.port or (443 if parsed.scheme=="https" else 80)
    except ValueError as exc: raise InspectionBlocked("Porta inválida.") from exc
    if port not in {80,443}: raise InspectionBlocked("Somente portas públicas 80 e 443 são permitidas.")
    host=parsed.hostname.encode("idna").decode("ascii").lower(); ip=_resolve_public(host,port)[0]
    cls=_PinnedHTTPS if parsed.scheme=="https" else _PinnedHTTP
    conn=cls(host,port,ip,TIMEOUT_SECONDS); path=parsed.path or "/"
    if parsed.query: path+="?"+parsed.query
    try:
        conn.request("GET",path,headers={"Host":host,"User-Agent":USER_AGENT,"Accept":"text/html,text/plain,application/xhtml+xml","Accept-Encoding":"identity","Connection":"close"})
        response=conn.getresponse(); headers={k.lower():v for k,v in response.getheaders()}
        length=headers.get("content-length")
        if length and int(length)>MAX_BYTES: raise InspectionBlocked("Página excede o limite de inspeção de 1 MB.")
        body=response.read(MAX_BYTES+1)
        if len(body)>MAX_BYTES: raise InspectionBlocked("Resposta excede o limite de inspeção de 1 MB.")
        return response.status,headers,body
    except (OSError,http.client.HTTPException,ssl.SSLError) as exc: raise InspectionBlocked("Falha de conexão durante a inspeção isolada.") from exc
    finally: conn.close()
def inspect_public_url(raw_url:str)->dict:
    candidate=raw_url.strip()
    if len(candidate)>8192: raise InspectionBlocked("URL muito longa.")
    if candidate.startswith("www."): candidate="https://"+candidate
    current=candidate; redirects=[]
    for hop in range(MAX_REDIRECTS+1):
        status,headers,body=_fetch_once(current)
        if status in {301,302,303,307,308}:
            location=headers.get("location")
            if not location: raise InspectionBlocked("Redirecionamento sem destino informado.")
            if hop>=MAX_REDIRECTS: raise InspectionBlocked("Limite de redirecionamentos excedido.")
            nxt=urljoin(current,location); p=urlsplit(nxt)
            if p.scheme not in {"http","https"} or not p.hostname: raise InspectionBlocked("Redirecionamento para esquema ou destino inválido.")
            redirects.append(nxt); current=nxt; continue
        ctype=headers.get("content-type","").lower()
        if not any(t in ctype for t in ("text/html","text/plain","application/xhtml+xml")):
            return {"final_url":current,"http_status":status,"content_type":ctype or "unknown","bytes_read":len(body),"signals":["Conteúdo não textual não foi aberto nem executado."],"inspection":"metadata_only","redirects":redirects,"executed_scripts":False,"downloaded_file":False}
        text=body.decode("utf-8",errors="replace"); parser=_PageSignals()
        if "html" in ctype or "xhtml" in ctype:
            try: parser.feed(text)
            except Exception: pass
        signals=[]
        if parser.forms_password: signals.append("Página contém campo de senha; verifique cuidadosamente a legitimidade antes de inserir credenciais.")
        if parser.iframes: signals.append(f"Página contém {parser.iframes} iframe(s), elemento que pode ser legítimo ou ocultar conteúdo.")
        if parser.external_scripts: signals.append(f"Página referencia {parser.external_scripts} script(s) externo(s); scripts não foram executados.")
        if parser.meta_refresh: signals.append("Página contém meta-refresh; redirecionamentos automáticos no HTML não foram executados.")
        lower=text.lower()
        for phrase,label in (("your account has been suspended","texto típico de alerta de conta suspensa"),("verify your account","pedido de verificação de conta"),("enter your password","pedido para digitar senha"),("confirm your identity","pedido de confirmação de identidade"),("urgent action required","linguagem de urgência")):
            if phrase in lower: signals.append("Conteúdo contém "+label+".")
        if not signals: signals.append("Nenhum indicador estático óbvio foi encontrado no conteúdo limitado.")
        return {"final_url":current,"http_status":status,"content_type":ctype,"bytes_read":len(body),"signals":signals,"inspection":"static_html_no_execution","redirects":redirects,"html_forms":parser.forms,"password_fields":parser.forms_password,"external_scripts":parser.external_scripts,"iframes":parser.iframes,"executed_scripts":False,"downloaded_file":False}
    raise InspectionBlocked("Inspeção interrompida.")
