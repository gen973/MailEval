#!/usr/bin/env python3
"""Mail Eval v1.9 - Un solo fichero. Uso: python maileval.py [puerto]"""
import sys, os, json, re, traceback, base64, tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

def _install_deps():
    pkgs = [("extract-msg","extract_msg"),("dnspython","dns"),("cryptography","cryptography"),("pytesseract","pytesseract"),("Pillow","PIL")]
    for pkg, mod in pkgs:
        try: __import__(mod)
        except ImportError:
            print(f"[maileval] Instalando {pkg}...")
            import subprocess as _sp
            _sp.run([sys.executable,"-m","pip","install",
                pkg,"--break-system-packages","-q"],check=False)
    try:
        import importlib; importlib.invalidate_caches()
    except: pass
_install_deps()

# ---- MOTOR -------------------------------------------------------
"""
Mail Eval v1.9 — Motor de análisis de cabeceras
Usa exclusivamente email.message_from_bytes (stdlib) para parsear.
Sin parser manual — elimina todos los bugs de continuación de líneas.
"""

import email
import email.policy
import email.utils
import re
import ipaddress
from email import message_from_bytes
from email.utils import parseaddr
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime, timezone

try:
    import extract_msg
    HAS_EXTRACT_MSG = True
except ImportError:
    HAS_EXTRACT_MSG = False


# ─────────────────────────────────────────────────
# Extensiones
# ─────────────────────────────────────────────────

DANGEROUS_EXT = {
    'exe','scr','bat','cmd','com','pif','vbs','vbe','js','jse',
    'wsf','wsh','ps1','ps2','hta','cpl','inf','reg','lnk','url',
    'jar','war','msi','msp','iso','img','dmg','apk',
}
SUSPICIOUS_EXT = {
    'docm','xlsm','pptm','dotm','xltm','potm','ppam',
    'zip','rar','7z','gz','tar','bz2','cab',
    'pdf','html','htm','svg',
}
URL_SHORTENERS = {
    'bit.ly','t.co','tinyurl.com','ow.ly','goo.gl','short.io',
    'rb.gy','is.gd','tiny.cc','cutt.ly','rebrand.ly','shorturl.at',
    'buff.ly','clck.ru','x.co','qr.ae','adf.ly',
}

# Cabeceras relevantes para seguridad que mostrar si existen
SECURITY_HEADERS = [
    'authentication-results',
    'arc-authentication-results',
    'arc-seal',
    'arc-message-signature',
    'dkim-signature',
    'domainkey-signature',
    'received-spf',
    'x-spam-score',
    'x-spam-status',
    'x-spam-flag',
    'x-spam-level',
    'x-spam-report',
    'x-spam-checker-version',
    'x-spam-bar',
    'x-originating-ip',
    'x-source-ip',
    'x-sender-ip',
    'x-original-sender',
    'x-forwarded-to',
    'x-forwarded-for',
    'x-original-to',
    'x-original-from',
    'x-mailer',
    'user-agent',
    'x-mailer-version',
    'x-php-originating-script',
    'x-ms-exchange-organization-scl',
    'x-ms-has-attach',
    'x-ms-tnef-correlator',
    'x-forefront-antispam-report',
    'x-microsoft-antispam',
    'x-microsoft-antispam-message-info',
    'x-google-smtp-source',
    'x-google-dkim-signature',
    'x-gm-message-state',
    'precedence',
    'list-unsubscribe',
    'list-id',
    'list-owner',
    'list-post',
    'x-campaign-id',
    'x-priority',
    'importance',
    'x-abuse-contact',
    'x-complaints-to',
    'x-virus-scanned',
    'x-virus-status',
    'errors-to',
    'return-path',
    'envelope-to',
    'delivered-to',
]


# ─────────────────────────────────────────────────
# Dataclasses
# ─────────────────────────────────────────────────

@dataclass
class AuthDetail:
    result: str = "none"
    raw_value: str = ""

@dataclass
class AuthResults:
    spf:   AuthDetail = field(default_factory=AuthDetail)
    dkim:  AuthDetail = field(default_factory=AuthDetail)
    dmarc: AuthDetail = field(default_factory=AuthDetail)
    arc:   AuthDetail = field(default_factory=AuthDetail)
    raw_header:     str = ""
    arc_header:     str = ""
    received_spf:   str = ""
    dkim_signature: str = ""

@dataclass
class Hop:
    index: int
    from_host: str = ""
    by_host: str = ""
    with_protocol: str = ""
    ip: str = ""
    ip_type: str = ""
    timestamp: str = ""
    delay_seconds: Optional[int] = None
    raw: str = ""
    # Bloque B — nuevos campos de routing forense
    helo_name: str = ""          # nombre HELO/EHLO declarado
    tls_used: bool = False        # si el tramo usó TLS/ESMTPS
    tls_version: str = ""         # TLSv1.2, TLSv1.3...
    country: str = ""             # país de la IP (de IPInfo en enriquecimiento)
    country_code: str = ""
    rdns_mismatch: bool = False   # PTR no coincide con HELO

@dataclass
class Attachment:
    filename: str
    content_type: str = ""
    extension: str = ""
    category: str = ""

@dataclass
class URLEntry:
    url: str
    domain: str = ""
    is_shortener: bool = False

@dataclass
class AnalysisResult:
    filename: str = ""
    file_type: str = ""
    total_headers: int = 0
    analysis_ts: str = ""
    from_raw:        str = ""
    from_name:       str = ""
    from_addr:       str = ""
    from_domain:     str = ""
    reply_to:        str = ""
    reply_to_addr:   str = ""
    reply_to_domain: str = ""
    return_path:     str = ""
    envelope_to:     str = ""
    delivered_to:    str = ""
    to:              str = ""
    cc:              str = ""
    bcc:             str = ""
    subject:         str = ""
    date:            str = ""
    message_id:      str = ""
    mailer:          str = ""
    content_type:    str = ""
    mime_version:    str = ""
    encoding:        str = ""
    priority:        str = ""
    is_bulk:         bool = False
    auth: AuthResults = field(default_factory=AuthResults)
    hops: list = field(default_factory=list)
    total_hops: int = 0
    first_public_ip: str = ""
    spam_score:  Optional[float] = None
    spam_flag:   Optional[bool]  = None
    spam_status: str = ""
    attachments: list = field(default_factory=list)
    urls:        list = field(default_factory=list)
    has_html:    bool = False
    has_text:    bool = False
    security_headers:  dict = field(default_factory=dict)
    all_headers_raw:   str  = ""
    all_headers_list:  list = field(default_factory=list)
    parse_warning:     str  = ""
    body_analysis:     object = None
    risk:              object = None
    dns_check:         object = None
    routing_anomalies: object = None
    spf_alignment:     object = None
    dkim_alignment:    object = None
    freemail_check:    object = None
    subdomain_check:   object = None
    double_extensions: object = None
    ip_urls:           object = None


# ─────────────────────────────────────────────────
# Autenticación
# ─────────────────────────────────────────────────

def _extract_proto(text: str, proto: str) -> AuthDetail:
    detail = AuthDetail()
    if not text:
        return detail
    normalized = re.sub(r'\s+', ' ', text)
    m = re.search(
        r'(?:^|;|\s)' + re.escape(proto) + r'\s*=\s*([\w]+)',
        normalized, re.IGNORECASE
    )
    if m:
        detail.result = m.group(1).lower()
    seg = re.search(
        r'(?:^|;)\s*' + re.escape(proto) + r'\s*=.*?(?=\s*;[a-z]|\s*$)',
        normalized, re.IGNORECASE | re.DOTALL
    )
    if seg:
        detail.raw_value = seg.group(0).strip().lstrip(';').strip()
    return detail


def parse_auth_results(msg) -> AuthResults:
    ar = AuthResults()
    auth_vals = msg.get_all('Authentication-Results') or []
    arc_vals  = msg.get_all('ARC-Authentication-Results') or []
    ar.raw_header     = '\n'.join(auth_vals)
    ar.arc_header     = '\n'.join(arc_vals)
    ar.received_spf   = '\n'.join(msg.get_all('Received-SPF') or [])
    ar.dkim_signature = '\n'.join(msg.get_all('DKIM-Signature') or [])

    combined = '\n'.join(auth_vals + arc_vals)
    ar.spf   = _extract_proto(combined, 'spf')
    ar.dkim  = _extract_proto(combined, 'dkim')
    ar.dmarc = _extract_proto(combined, 'dmarc')
    ar.arc   = _extract_proto(combined, 'arc')

    # Fallback SPF desde Received-SPF
    if ar.spf.result == 'none' and ar.received_spf:
        m = re.match(r'\s*(pass|fail|softfail|neutral|none|temperror|permerror)',
                     ar.received_spf, re.IGNORECASE)
        if m:
            ar.spf.result    = m.group(1).lower()
            ar.spf.raw_value = ar.received_spf[:300]

    # DKIM presente pero sin resultado de verificación
    if ar.dkim.result == 'none' and ar.dkim_signature:
        ar.dkim.result    = 'present_unverified'
        ar.dkim.raw_value = 'DKIM-Signature presente pero sin resultado de verificación'

    return ar


# ─────────────────────────────────────────────────
# Hops
# ─────────────────────────────────────────────────

def parse_hops(msg) -> list:
    received_list = list(reversed(msg.get_all('Received') or []))
    hops = []
    prev_ts = None

    for i, rcv in enumerate(received_list):
        hop = Hop(index=i + 1, raw=rcv)
        rcv_n = re.sub(r'\s+', ' ', rcv)

        m = re.search(r'\bfrom\s+(\S+)', rcv_n, re.I)
        if m: hop.from_host = m.group(1).rstrip(';,')

        m = re.search(r'\bby\s+(\S+)', rcv_n, re.I)
        if m: hop.by_host = m.group(1).rstrip(';,')

        m = re.search(r'\bwith\s+(\S+)', rcv_n, re.I)
        if m: hop.with_protocol = m.group(1).rstrip(';,').upper()

        ips = re.findall(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]', rcv_n)
        if ips:
            hop.ip = ips[0]
            try:
                obj = ipaddress.ip_address(hop.ip)
                if obj.is_loopback:  hop.ip_type = 'loopback'
                elif obj.is_private: hop.ip_type = 'private'
                else:                hop.ip_type = 'public'
            except ValueError:
                hop.ip_type = 'unknown'

        ts_m = re.search(r';\s*([A-Za-z0-9,: +\-()\w]+(?:\+\d{4}|-\d{4}|[A-Z]{2,4}))', rcv_n)
        if ts_m:
            hop.timestamp = ts_m.group(1).strip()
            try:
                from email.utils import parsedate_to_datetime
                ts = parsedate_to_datetime(hop.timestamp)
                if prev_ts:
                    hop.delay_seconds = int((ts - prev_ts).total_seconds())
                prev_ts = ts
            except Exception:
                pass


        # HELO/EHLO: hostname real entre paréntesis (formato: from HELO (PTR [IP]))
        helo_m = re.search(r'\(([^)\[]+?)(?:\s*\[|\))', rcv_n)
        if helo_m:
            hop.helo_name = helo_m.group(1).strip()

        # TLS: ESMTPS, ESMTPSA o TLS explícito en el with_protocol
        proto_upper = hop.with_protocol.upper()
        if 'TLS' in proto_upper or proto_upper in ('ESMTPS', 'ESMTPSA'):
            hop.tls_used = True
        tls_ver = re.search(r'TLSv?(\d+\.\d+)', rcv_n, re.I)
        if tls_ver:
            hop.tls_version = 'TLSv' + tls_ver.group(1)

        # rDNS mismatch: from_host (HELO declarado) vs helo_name (PTR real)
        if hop.helo_name and hop.from_host:
            hd = hop.helo_name.lower().rstrip('.')
            fd = hop.from_host.lower().rstrip('.')
            if hd != fd and not hd.endswith('.' + fd) and not fd.endswith('.' + hd):
                hop.rdns_mismatch = True

        hops.append(hop)
    return hops


# ─────────────────────────────────────────────────
# Adjuntos
# ─────────────────────────────────────────────────

def extract_attachments(msg) -> list:
    attachments = []
    seen = set()

    # Para .msg: usar adjuntos nativos de extract_msg (más fiable que MIME walk)
    msg_obj = getattr(msg, '_msg_obj', None)
    if msg_obj is not None:
        for a in getattr(msg_obj, 'attachments', []):
            fn = (getattr(a, 'longFilename', None) or getattr(a, 'shortFilename', None) or '').replace(chr(0), '').strip()
            if not fn:
                continue
            if fn in seen:
                continue
            seen.add(fn)
            ct = getattr(a, 'mimetype', '') or ''
            ext = fn.rsplit('.', 1)[-1].lower() if '.' in fn else ''
            # Ignorar imágenes inline (logos, firmas)
            is_inline = getattr(a, 'contentId', None) is not None
            cat = 'dangerous' if ext in DANGEROUS_EXT else 'suspicious' if ext in SUSPICIOUS_EXT else 'normal'
            attachments.append(Attachment(
                filename=fn, content_type=ct, extension=ext, category=cat
            ))
        return attachments

    # Para .eml: walk MIME estándar
    for part in msg.walk():
        ct = part.get_content_type()
        cd = part.get('Content-Disposition', '') or ''
        fn = part.get_filename()
        if not fn and 'attachment' not in cd.lower():
            continue
        if not fn:
            fn = f'(sin nombre — {ct})'
        if fn in seen:
            continue
        seen.add(fn)
        ext = fn.rsplit('.', 1)[-1].lower() if '.' in fn else ''
        cat = 'dangerous' if ext in DANGEROUS_EXT else 'suspicious' if ext in SUSPICIOUS_EXT else 'normal'
        attachments.append(Attachment(filename=fn, content_type=ct, extension=ext, category=cat))
    return attachments


# ─────────────────────────────────────────────────
# URLs
# ─────────────────────────────────────────────────

def extract_urls(msg) -> list:
    texts = []

    # Caso especial: .msg procesado con extract_msg — usar htmlBody nativo
    msg_obj = getattr(msg, '_msg_obj', None)
    if msg_obj is not None:
        if getattr(msg_obj, 'htmlBody', None):
            html = msg_obj.htmlBody.decode('utf-8', errors='replace') if isinstance(msg_obj.htmlBody, bytes) else msg_obj.htmlBody
            texts.append(html)
        if getattr(msg_obj, 'body', None):
            body = msg_obj.body
            texts.append(body if isinstance(body, str) else body.decode('utf-8', errors='replace'))

    # Caso general: partes MIME
    if not texts:
        for part in msg.walk():
            ct = part.get_content_type()
            if ct in ('text/html', 'text/plain'):
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        texts.append(payload.decode('utf-8', errors='replace'))
                except Exception:
                    pass

    if not texts:
        texts.append(msg.as_string())

    for hdr in ['List-Unsubscribe', 'List-Post', 'List-Archive']:
        v = msg.get(hdr, '')
        if v: texts.append(v)

    combined = '\n'.join(texts)
    raw_urls = re.findall(r'https?://[^\s<>"\'\)\]\\,]+', combined)
    cleaned = [re.sub(r'[.,:;!?]+$', '', u) for u in raw_urls if u]
    unique = list(dict.fromkeys(cleaned))[:120]

    result = []
    for u in unique:
        m = re.match(r'https?://([^/?#]+)', u)
        domain = m.group(1).lower() if m else ''
        domain_stripped = re.sub(r'^www\.', '', domain)
        is_short = any(s in domain_stripped for s in URL_SHORTENERS)
        result.append(URLEntry(url=u, domain=domain, is_shortener=is_short))
    return result

def extract_security_headers(msg) -> dict:
    result = {}
    for key in SECURITY_HEADERS:
        vals = msg.get_all(key)
        if vals:
            combined = ' | '.join(re.sub(r'\s+', ' ', v).strip() for v in vals)
            result[key] = combined
    return result


def build_headers_raw(msg) -> str:
    lines = []
    for k, v in msg.items():
        v_display = re.sub(r'\r?\n[ \t]+', ' ', v)
        lines.append(f'{k}: {v_display}')
    return '\n'.join(lines)


def build_headers_list(msg) -> list:
    result = []
    for k, v in msg.items():
        v_clean = re.sub(r'\r?\n[ \t]+', ' ', v).strip()
        result.append({'key': k, 'value': v_clean})
    return result


# ─────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────

def analyze(content: bytes, filename: str) -> dict:
    r = AnalysisResult()
    r.filename    = filename
    r.analysis_ts = datetime.now(timezone.utc).isoformat()
    r.file_type   = 'msg' if filename.lower().endswith('.msg') else 'eml'

    msg = _parse_msg_to_email(content) if (r.file_type == 'msg' and HAS_EXTRACT_MSG) else _parse_eml(content)

    r.total_headers   = len(list(msg.keys()))
    r.all_headers_raw = build_headers_raw(msg)
    r.all_headers_list = build_headers_list(msg)

    # Detectar .msg sin cabeceras de transporte
    if r.file_type == 'msg' and getattr(msg, '_no_transport', False):
        r.parse_warning = (
            "Este fichero .msg no contiene cabeceras de transporte (Received, "
            "Authentication-Results, etc.). Fue creado directamente en Outlook "
            "en lugar de ser un email recibido y guardado. "
            "SPF/DKIM/DMARC y la ruta de entrega no estarán disponibles."
        )
    else:
        r.parse_warning = ""

    r.from_raw   = msg.get('From', '')
    r.reply_to   = msg.get('Reply-To', '')
    r.to         = msg.get('To', '')
    r.cc         = msg.get('CC', '')
    r.bcc        = msg.get('BCC', '')
    r.subject    = msg.get('Subject', '')
    r.date       = msg.get('Date', '')
    r.message_id = msg.get('Message-ID', '')
    r.return_path  = msg.get('Return-Path', '')
    r.envelope_to  = msg.get('Envelope-To', '')
    r.delivered_to = msg.get('Delivered-To', '')

    name, addr = parseaddr(r.from_raw)
    r.from_name = name
    r.from_addr = addr
    m = re.search(r'@([\w.\-]+)', addr or r.from_raw)
    if m: r.from_domain = m.group(1).lower()

    _, rp_addr = parseaddr(r.reply_to)
    r.reply_to_addr = rp_addr
    m = re.search(r'@([\w.\-]+)', rp_addr or r.reply_to)
    if m: r.reply_to_domain = m.group(1).lower()

    r.mailer      = msg.get('X-Mailer', '') or msg.get('User-Agent', '')
    ct = msg.get('Content-Type', '')
    r.content_type = ct.split(';')[0].strip() if ct else ''
    r.mime_version = msg.get('MIME-Version', '')
    r.encoding     = msg.get('Content-Transfer-Encoding', '')
    r.priority     = msg.get('X-Priority', '') or msg.get('Importance', '') or msg.get('Priority', '')
    prec = (msg.get('Precedence', '') or '').lower()
    r.is_bulk = prec in ('bulk', 'list', 'junk') or bool(msg.get('List-Id'))

    r.auth = parse_auth_results(msg)

    r.hops       = parse_hops(msg)
    r.total_hops = len(r.hops)

    xip = msg.get('X-Originating-IP', '') or msg.get('X-Source-IP', '') or msg.get('X-Sender-IP', '')
    if xip:
        r.first_public_ip = xip.strip().strip('[]')
    else:
        for hop in r.hops:
            if hop.ip_type == 'public':
                r.first_public_ip = hop.ip
                break

    ss = msg.get('X-Spam-Score', '')
    if ss:
        m2 = re.search(r'[\d.]+', ss)
        if m2:
            try: r.spam_score = float(m2.group())
            except: pass
    sf = (msg.get('X-Spam-Flag', '') or '').strip().upper()
    if sf == 'YES':  r.spam_flag = True
    elif sf == 'NO': r.spam_flag = False
    r.spam_status = msg.get('X-Spam-Status', '')

    r.attachments = extract_attachments(msg)
    r.urls        = extract_urls(msg)

    for part in msg.walk():
        ct2 = part.get_content_type()
        if ct2 == 'text/html':  r.has_html = True
        if ct2 == 'text/plain': r.has_text = True

    r.security_headers = extract_security_headers(msg)

    # Análisis del cuerpo y scoring de riesgo
    r.body_analysis = analyze_body(msg, r.from_domain)
    r.body_analysis.subject_line = r.subject

    # ── Bloque A: checks avanzados ──────────────────────────
    # SPF alignment
    r.spf_alignment  = check_spf_alignment(
        r.from_domain,
        r.auth.raw_header + '\n' + r.auth.received_spf
    )
    # DKIM alignment
    r.dkim_alignment = check_dkim_alignment(
        r.from_domain,
        r.auth.raw_header,
        r.auth.dkim_signature
    )
    # Freemail / BEC detection
    r.freemail_check = check_freemail(r.from_domain, r.from_name)
    # Subdomain abuse
    r.subdomain_check = check_subdomain_abuse(r.from_domain)  # pasar subject decodificado
    r.dns_check      = check_dns_live(r.from_domain)
    r.routing_anomalies = analyze_routing_anomalies(r.hops)
    r.risk          = calculate_risk(r, r.body_analysis)

    return _serialize(r)


def _serialize(r: AnalysisResult) -> dict:
    d = asdict(r)
    d['hops'] = []
    for h in r.hops:
        hd = asdict(h)
        d['hops'].append(hd)
    d['attachments'] = [asdict(a) for a in r.attachments]
    d['urls']        = [asdict(u) for u in r.urls]
    d['auth'] = {
        'spf':            asdict(r.auth.spf),
        'dkim':           asdict(r.auth.dkim),
        'dmarc':          asdict(r.auth.dmarc),
        'arc':            asdict(r.auth.arc),
        'raw_header':     r.auth.raw_header,
        'arc_header':     r.auth.arc_header,
        'received_spf':   r.auth.received_spf,
        'dkim_signature': r.auth.dkim_signature,
    }
    # Body analysis
    if r.body_analysis:
        ba = r.body_analysis
        d['body_analysis'] = {
            'has_html':         ba.has_html,
            'has_text':         ba.has_text,
            'tracking_pixels':  ba.tracking_pixels,
            'forms':            ba.forms,
            'mismatched_links': ba.mismatched_links,
            'obfuscated_urls':  ba.obfuscated_urls,
            'encoded_content':  ba.encoded_content,
            'external_domains': ba.external_domains,
            'word_count':       ba.word_count,
            'link_count':       ba.link_count,
            'image_count':      ba.image_count,
            'text_preview':     ba.text_preview,
            'subject_line':    ba.subject_line,
            'keyword_intent':  ba.keyword_intent,
            'is_image_only':   ba.is_image_only,
            'ocr_text':        ba.ocr_text,
        }
    else:
        d['body_analysis'] = {}
    # Risk score
    if r.risk:
        rs = r.risk
        d['risk'] = {
            'score':     rs.score,
            'level':     rs.level,
            'label':     rs.label,
            'breakdown': rs.breakdown,
            'findings':  [asdict(f) for f in rs.findings],
        }
    else:
        d['risk'] = {}
    # Routing anomalies
    d['routing_anomalies'] = r.routing_anomalies or {}
    # Bloque A checks
    # Bloque C
    d['double_extensions'] = getattr(r, 'double_extensions', []) or []
    d['ip_urls']           = getattr(r, 'ip_urls', []) or []
    d['spf_alignment']  = r.spf_alignment  or {}
    d['dkim_alignment'] = r.dkim_alignment or {}
    d['freemail_check'] = r.freemail_check or {}
    d['subdomain_check']= r.subdomain_check or {}
    # DNS check
    if r.dns_check:
        dc = r.dns_check
        d['dns_check'] = {
            'domain':       dc.domain,
            'spf_record':   dc.spf_record,
            'spf_policy':   dc.spf_policy,
            'spf_ok':       dc.spf_ok,
            'dmarc_record': dc.dmarc_record,
            'dmarc_policy': dc.dmarc_policy,
            'dmarc_pct':    dc.dmarc_pct,
            'dmarc_ok':     dc.dmarc_ok,
            'mx_records':   dc.mx_records,
            'checked':      dc.checked,
            'error':        dc.error,
        }
    else:
        d['dns_check'] = {}
    return d


def _parse_eml(content: bytes):
    try:
        return message_from_bytes(content, policy=email.policy.compat32)
    except Exception:
        try:
            return email.message_from_string(
                content.decode('utf-8', errors='replace'),
                policy=email.policy.compat32
            )
        except Exception:
            return email.message_from_string('', policy=email.policy.compat32)


def _parse_msg_to_email(content: bytes):
    """
    Convierte .msg de Outlook a objeto email stdlib.
    Usa mkstemp (compatible Windows): cierra el fd ANTES de pasar el path
    a extract_msg, evitando el bloqueo de ficheros en Win32.
    """
    import tempfile, os
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix='.msg')
        try:
            os.write(fd, content)
        finally:
            os.close(fd)

        m = extract_msg.Message(tmp)

        if m.headerText:
            hdr_bytes = m.headerText.encode('utf-8') if isinstance(m.headerText, str) else m.headerText
            em = email.message_from_bytes(hdr_bytes, policy=email.policy.compat32)
            em._msg_obj = m
            em._no_transport = False
        else:
            lines = []
            for k, v in [('From', m.sender), ('To', m.to), ('CC', m.cc),
                         ('Subject', m.subject),
                         ('Date', str(m.date) if m.date else ''),
                         ('Message-ID', m.messageId)]:
                if v:
                    lines.append(f'{k}: {v}')
            em = email.message_from_bytes(
                ('\n'.join(lines) + '\n\n').encode('utf-8'),
                policy=email.policy.compat32
            )
            em._msg_obj = m
            em._no_transport = True

        return em

    except Exception as e:
        print(f'  [warn] _parse_msg_to_email: {e}', flush=True)
        return _parse_eml(content)
    finally:
        if tmp:
            try: os.unlink(tmp)
            except: pass


# ═══════════════════════════════════════════════════════════════
# MÓDULO 1 — ANÁLISIS DEL CUERPO
# ═══════════════════════════════════════════════════════════════

@dataclass
class BodyAnalysis:
    has_html:            bool = False
    has_text:            bool = False
    # Tracking
    tracking_pixels:     list = field(default_factory=list)
    # Formularios
    forms:               list = field(default_factory=list)
    # Obfuscación
    encoded_content:     bool = False
    obfuscated_urls:     list = field(default_factory=list)
    # Dominios en cuerpo vs From
    external_domains:    list = field(default_factory=list)
    mismatched_links:    list = field(default_factory=list)
    redirect_chains:     list = field(default_factory=list)
    # Estadísticas
    word_count:          int  = 0
    link_count:          int  = 0
    image_count:         int  = 0
    # Preview separado en asunto y cuerpo
    subject_line:        str  = ""   # asunto ya decodificado
    text_preview:        str  = ""   # primeros 500 chars del cuerpo
    keyword_intent:      dict = field(default_factory=dict)  # intent analysis
    is_image_only:       bool = False  # email cuyo cuerpo es solo imágenes
    ocr_text:            str  = ""     # texto extraído por OCR de imágenes



def _ocr_images_from_html(html_body: str, msg_obj=None) -> str:
    """
    Extrae texto de imágenes en el email mediante OCR.
    Soporta:
    - Imágenes base64 embebidas en HTML: data:image/...;base64,...
    - Imágenes CID referenciadas en HTML: src="cid:xxx" (partes MIME adjuntas)
    - Partes MIME de tipo image/* directamente
    Requiere pytesseract + Pillow (opcionales).
    """
    if not html_body and not msg_obj:
        return ''
    try:
        import pytesseract
        from PIL import Image
        import io, base64 as _b64, re as _re
    except ImportError:
        return ''

    texts = []

    # 1. Imágenes base64 embebidas directamente en el HTML
    if html_body:
        for m in _re.finditer(
            r'data:image/([a-zA-Z]+);base64,([A-Za-z0-9+/=]+)',
            html_body
        ):
            try:
                img_data = _b64.b64decode(m.group(2))
                img  = Image.open(io.BytesIO(img_data))
                text = pytesseract.image_to_string(img, lang='spa+eng', timeout=10)
                if text.strip():
                    texts.append(text.strip())
            except Exception:
                continue

    # 2. Imágenes CID y partes MIME de imagen en el mensaje email stdlib
    if msg_obj and hasattr(msg_obj, 'walk'):
        for part in msg_obj.walk():
            if part.get_content_maintype() != 'image':
                continue
            try:
                data = part.get_payload(decode=True)
                if not data:
                    continue
                img  = Image.open(io.BytesIO(data))
                text = pytesseract.image_to_string(img, lang='spa+eng', timeout=10)
                if text.strip():
                    texts.append(text.strip())
            except Exception:
                continue

    # 3. Imagenes externas por URL
    if html_body and not texts:
        try:
            import urllib.request as _ul
            seen = set()
            pos = 0
            while True:
                s = html_body.find('src=', pos)
                if s < 0: break
                pos = s + 4
                q = html_body[pos:pos+1]
                if q not in ('"', "''"[0:1]): continue
                e = html_body.find(q, pos+1)
                url = html_body[pos+1:e]
                if not url.startswith('http'): continue
                if url in seen: continue
                seen.add(url)
                try:
                    req = _ul.Request(url, headers={'User-Agent':'Mozilla/5.0'})
                    with _ul.urlopen(req, timeout=5) as resp:
                        img_data = resp.read()
                    if len(img_data) < 500: continue
                    img = Image.open(io.BytesIO(img_data))
                    if img.width < 50 or img.height < 50: continue
                    t = pytesseract.image_to_string(img, lang='spa+eng', timeout=10)
                    if t.strip(): texts.append(t.strip())
                    if len(seen) >= 10: break
                except Exception:
                    continue
        except Exception:
            pass
    return ' '.join(texts)


def _ocr_images_from_msg(msg_obj) -> str:
    """
    Extrae texto de adjuntos de imagen en un .msg de Outlook via OCR.
    """
    try:
        import pytesseract
        from PIL import Image
        import io
    except ImportError:
        return ''

    texts = []
    IMAGE_MIMES = {'image/png','image/jpeg','image/jpg','image/gif','image/bmp','image/webp'}

    try:
        for att in (msg_obj.attachments or []):
            ct = (getattr(att, 'mimetype', '') or '').lower()
            if ct not in IMAGE_MIMES:
                # Intentar por extensión
                name = (getattr(att, 'longFilename', '') or getattr(att, 'shortFilename', '') or '').lower()
                if not any(name.endswith(ext) for ext in ['.png','.jpg','.jpeg','.gif','.bmp']):
                    continue
            try:
                data = att.data
                img  = Image.open(io.BytesIO(data))
                text = pytesseract.image_to_string(img, lang='spa+eng', timeout=10)
                if text.strip():
                    texts.append(text.strip())
            except Exception:
                continue
    except Exception:
        pass

    return ' '.join(texts)

def analyze_body(msg, from_domain: str) -> BodyAnalysis:
    """Analiza el cuerpo del mensaje buscando indicadores de phishing."""
    ba = BodyAnalysis()

    html_body = ""
    text_body = ""

    # Extraer partes del cuerpo
    msg_obj = getattr(msg, '_msg_obj', None)
    if msg_obj is not None:
        if getattr(msg_obj, 'htmlBody', None):
            raw = msg_obj.htmlBody
            html_body = raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else raw
        if getattr(msg_obj, 'body', None):
            raw = msg_obj.body
            text_body = raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else raw
    else:
        for part in msg.walk():
            ct = part.get_content_type()
            try:
                payload = part.get_payload(decode=True)
                if not payload: continue
                text = payload.decode('utf-8', errors='replace')
                if ct == 'text/html':  html_body += text
                if ct == 'text/plain': text_body += text
            except Exception:
                pass

    ba.has_html = bool(html_body)
    ba.has_text = bool(text_body)

    # Preview de texto
    # Algunos ESPs (Constant Contact, Mailchimp...) generan text/plain
    # automáticamente como lista de URLs entre corchetes sin texto legible.
    # Solución: limpiar URLs del text/plain antes de usarlo.
    # Si después de limpiar queda menos del 15% de contenido, usar el HTML.

    def _clean_plain(txt):
        """Elimina URLs (sueltas y entre corchetes) del text/plain."""
        t = re.sub(r'\[https?://[^\]]+\]', '', txt)  # [URL]
        t = re.sub(r'https?://\S+', '', t)              # URL suelta
        t = re.sub(r'\s+', ' ', t).strip()
        return t

    def _html_to_text(h):
        """Extrae texto legible de HTML."""
        h = re.sub(r'<(script|style)[^>]*>.*?</(script|style)>', ' ', h, flags=re.DOTALL|re.I)
        h = re.sub(r'<br\s*/?>', ' ', h, flags=re.I)
        h = re.sub(r'<[^>]+>', ' ', h)
        for ent, char in [('&nbsp;',' '),('&amp;','&'),('&lt;','<'),('&gt;','>'),('&quot;','"')]:
            h = h.replace(ent, char)
        return re.sub(r'\s+', ' ', h).strip()

    plain = ''
    if text_body:
        cleaned = _clean_plain(text_body)
        # Usar text/plain solo si tras limpiar queda contenido suficiente
        if len(cleaned) > 30:
            plain = cleaned
    if not plain and html_body:
        plain = _html_to_text(html_body)

    ba.text_preview = plain[:500]
    ba.word_count   = len(plain.split()) if plain else 0
    # Keyword intent sobre el texto limpio
    ba.keyword_intent = analyze_keyword_intent(plain)

    # Detectar email de solo imagen (cuerpo HTML con imágenes pero sin texto)
    ba.is_image_only = (
        ba.has_html and
        ba.word_count < 20 and
        not ba.forms and
        (ba.image_count > 0 or bool(re.search(r'<img[^>]+src=', html_body or '', re.I)))
    )

    # OCR: si el cuerpo está en base64 o es solo imagen, intentar extraer texto
    ocr_text = ''
    if ba.encoded_content or ba.is_image_only:
        ocr_text = _ocr_images_from_html(html_body or '', msg_obj=msg)
        # Para .msg, también probar con los adjuntos de imagen
        if not ocr_text:
            msg_obj = getattr(msg, '_msg_obj', None)
            if msg_obj:
                ocr_text = _ocr_images_from_msg(msg_obj)
        if ocr_text:
            # Combinar texto OCR con el texto ya extraído
            combined = (plain + ' ' + ocr_text).strip() if plain else ocr_text
            ba.text_preview  = combined[:500]
            ba.word_count    = len(combined.split())
            ba.keyword_intent = analyze_keyword_intent(combined)
            ba.ocr_text      = ocr_text[:500]

    # subject_line se rellena en analyze() donde esta r.subject


    if not html_body:
        return ba

    # ── Tracking pixels ──────────────────────────────────
    # <img src="..." width="1" height="1"> o dimensiones 0
    for m in re.finditer(
        r'<img[^>]+src=["\']([^"\']+)["\'][^>]*>',
        html_body, re.IGNORECASE
    ):
        tag = m.group(0)
        src = m.group(1)
        w = re.search(r'width=["\']?(\d+)', tag, re.I)
        h = re.search(r'height=["\']?(\d+)', tag, re.I)
        wv = int(w.group(1)) if w else 99
        hv = int(h.group(1)) if h else 99
        if wv <= 2 or hv <= 2:
            ba.tracking_pixels.append(src)
        ba.image_count += 1

    # ── Formularios ──────────────────────────────────────
    for m in re.finditer(r'<form[^>]+action=["\']([^"\']+)["\']', html_body, re.I):
        ba.forms.append(m.group(1))

    # ── Links: texto vs href (mismatched) ────────────────
    ba.link_count = 0
    for m in re.finditer(
        r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
        html_body, re.IGNORECASE | re.DOTALL
    ):
        href = m.group(1).strip()
        text = re.sub(r'<[^>]+>', '', m.group(2)).strip()
        ba.link_count += 1

        if not href.startswith('http'): continue

        # Dominio del href
        dm = re.match(r'https?://([^/?#]+)', href)
        if not dm: continue
        href_domain = dm.group(1).lower().lstrip('www.')

        # ¿El texto visible parece una URL de dominio diferente?
        text_clean = re.sub(r'\s+', '', text.lower())
        if (re.match(r'https?://', text_clean) or
            (re.search(r'\.[a-z]{2,}', text_clean) and len(text_clean) < 80)):
            text_dm = re.search(r'(?:https?://)?([^/\s]+)', text_clean)
            if text_dm:
                text_domain = text_dm.group(1).lstrip('www.')
                if text_domain and href_domain and text_domain != href_domain:
                    ba.mismatched_links.append({
                        'visible': text[:80],
                        'href': href[:120],
                        'href_domain': href_domain,
                    })

        # Dominio externo al remitente
        if from_domain and href_domain and from_domain not in href_domain:
            if href_domain not in ba.external_domains:
                ba.external_domains.append(href_domain)

    # ── URLs obfuscadas ──────────────────────────────────
    for url in re.findall(r'https?://[^\s"\'<>]+', html_body):
        if re.search(r'%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}', url):  # doble hex
            ba.obfuscated_urls.append(url[:120])
        elif re.search(r'@.*https?://', url):  # user@domain trick
            ba.obfuscated_urls.append(url[:120])

    # ── Contenido codificado sospechoso ──────────────────
    for part in msg.walk() if not msg_obj else []:
        enc = (part.get('Content-Transfer-Encoding', '') or '').lower()
        if enc == 'base64':
            ct = part.get_content_type()
            if ct in ('text/html', 'text/plain'):
                ba.encoded_content = True

    return ba


# ═══════════════════════════════════════════════════════════════
# MÓDULO 2 — SCORING DE RIESGO
# ═══════════════════════════════════════════════════════════════

@dataclass
class RiskFinding:
    category:  str   # auth | routing | structure | content | body | reputation
    level:     str   # critical | high | medium | low | info | ok
    title:     str
    detail:    str
    impact:    int   # puntos de penalización (negativo) o bonus (positivo)


@dataclass
class RiskScore:
    score:       int   = 100   # 0-100
    level:       str   = ""    # safe | low | medium | high | critical
    label:       str   = ""    # descripción del nivel
    findings:    list  = field(default_factory=list)
    breakdown:   dict  = field(default_factory=dict)  # por categoría




# ═══════════════════════════════════════════════════════════════
# BLOQUE A — ANÁLISIS AVANZADO: ALIGNMENT, FREEMAIL, SUBDOMAIN
# ═══════════════════════════════════════════════════════════════

# Dominios de correo gratuito / personal (no corporativos)
_FREEMAIL_DOMAINS = {
    'gmail.com','googlemail.com','yahoo.com','yahoo.es','yahoo.co.uk','yahoo.fr',
    'hotmail.com','hotmail.es','outlook.com','outlook.es','live.com','live.es',
    'msn.com','icloud.com','me.com','mac.com','aol.com','protonmail.com',
    'proton.me','tutanota.com','tutamail.com','zoho.com','yandex.com','yandex.ru',
    'mail.ru','gmx.com','gmx.es','gmx.net','web.de','orange.es','terra.es',
    'telefonica.net','ya.com','jazztel.es','vodafone.es','ono.com',
}

def check_spf_alignment(from_domain: str, auth_results_raw: str) -> dict:
    """
    Verifica el alignment SPF según DMARC:
    El dominio MAIL FROM (envelope) debe alinearse con el From: header.
    Strict: coincidencia exacta. Relaxed: mismo dominio organizacional.
    """
    if not from_domain or not auth_results_raw:
        return {'aligned': None, 'mode': 'unknown', 'envelope_domain': ''}

    # Extraer el dominio del smtp.mailfrom o envelope-from
    m = re.search(r'smtp\.mailfrom=([\w.\-@]+)', auth_results_raw, re.I)
    if not m:
        m = re.search(r'envelope-from=<?([\w.\-@]+)>?', auth_results_raw, re.I)
    if not m:
        return {'aligned': None, 'mode': 'unknown', 'envelope_domain': ''}

    envelope = m.group(1).lower()
    if '@' in envelope:
        envelope_domain = envelope.split('@')[1]
    else:
        envelope_domain = envelope

    from_d = from_domain.lower()

    # Strict alignment: mismo dominio exacto
    if envelope_domain == from_d:
        return {'aligned': True, 'mode': 'strict', 'envelope_domain': envelope_domain}

    # Relaxed alignment: mismo dominio organizacional (eTLD+1)
    def org_domain(d):
        parts = d.split('.')
        return '.'.join(parts[-2:]) if len(parts) >= 2 else d

    if org_domain(envelope_domain) == org_domain(from_d):
        return {'aligned': True, 'mode': 'relaxed', 'envelope_domain': envelope_domain}

    return {'aligned': False, 'mode': 'misaligned', 'envelope_domain': envelope_domain}


def check_dkim_alignment(from_domain: str, auth_results_raw: str,
                          dkim_signature: str) -> dict:
    """
    Verifica el alignment DKIM:
    El dominio d= de la firma DKIM debe alinearse con el From: header.
    """
    if not from_domain:
        return {'aligned': None, 'signing_domain': ''}

    from_d = from_domain.lower()

    # Extraer d= del Authentication-Results
    m = re.search(r'dkim=(?:pass|fail)[^;]*header\.d=([\w.\-]+)', auth_results_raw, re.I)
    if not m:
        # Intentar desde DKIM-Signature directamente
        m = re.search(r'd=([\w.\-]+)', dkim_signature or '', re.I)
    if not m:
        return {'aligned': None, 'signing_domain': ''}

    signing_domain = m.group(1).lower()

    def org_domain(d):
        parts = d.split('.')
        return '.'.join(parts[-2:]) if len(parts) >= 2 else d

    aligned_strict  = signing_domain == from_d
    aligned_relaxed = org_domain(signing_domain) == org_domain(from_d)

    if aligned_strict:
        mode = 'strict'
    elif aligned_relaxed:
        mode = 'relaxed'
    else:
        mode = 'misaligned'

    return {
        'aligned': aligned_strict or aligned_relaxed,
        'mode': mode,
        'signing_domain': signing_domain,
    }


def check_freemail(from_domain: str, from_name: str) -> dict:
    """
    Detecta si el remitente usa correo gratuito, especialmente
    cuando el nombre visible sugiere ser una empresa o persona importante.
    """
    if not from_domain:
        return {'is_freemail': False, 'domain': from_domain}

    is_freemail = from_domain.lower() in _FREEMAIL_DOMAINS

    # Indicadores de BEC (Business Email Compromise) en el nombre visible
    BEC_KEYWORDS = [
        'ceo','cfo','coo','cto','director','presidente','gerente','manager',
        'administrador','admin','soporte','support','security','seguridad',
        'compliance','legal','finance','treasury','accounts','payable',
    ]
    name_lower = (from_name or '').lower()
    is_bec_pattern = any(kw in name_lower for kw in BEC_KEYWORDS)

    return {
        'is_freemail':    is_freemail,
        'domain':         from_domain,
        'is_bec_pattern': is_bec_pattern and is_freemail,
    }


def check_subdomain_abuse(from_domain: str) -> dict:
    """
    Detecta abuso de subdominios:
    - paypal.com.attacker.com (dominio legítimo como subdominio)
    - Subdominios con alta entropía (random)
    - Número excesivo de niveles
    """
    if not from_domain:
        return {}

    domain = from_domain.lower()
    parts  = domain.split('.')
    result = {
        'domain':           domain,
        'levels':           len(parts),
        'brand_in_subdomain': '',
        'high_entropy_subdomain': False,
        'suspicious':       False,
    }

    # Marcas conocidas que no deberían aparecer como subdominios de otro dominio
    BRANDS = [
        'paypal','amazon','microsoft','apple','google','netflix','santander',
        'outlook','gmail','yahoo','hotmail','live','icloud',
        'bbva','caixabank','unicaja','sabadell','bankinter','correos',
        'hacienda','dgt','dhl','fedex','ups','ebay','instagram',
        'facebook','linkedin','twitter','whatsapp','dropbox','adobe',
    ]

    # Si hay más de 3 partes, mirar si algún subdominio es una marca conocida
    if len(parts) > 3:
        # Los subdominios son todo excepto las 2 últimas partes (eTLD+1)
        subdomains = parts[:-2]
        for brand in BRANDS:
            if brand in '.'.join(subdomains):
                result['brand_in_subdomain'] = brand
                result['suspicious'] = True
                break

    # Detectar subdominios sospechosos (alta entropía, numéricos, random)
    import math as _math
    if len(parts) > 2:
        # Analizar todos los subdominios (todo excepto eTLD+1)
        subdomains_list = parts[:-2]
        for subdomain in subdomains_list:
            # Subdominio totalmente numérico (4876972)
            if subdomain.isdigit() and len(subdomain) > 4:
                result['high_entropy_subdomain'] = True
                result['suspicious'] = True
                break
            # Alta entropía: umbral reducido a 3.0, longitud mínima 6
            if len(subdomain) >= 6:
                freq = {}
                for c in subdomain:
                    freq[c] = freq.get(c, 0) + 1
                entropy = -sum((v/len(subdomain)) * _math.log2(v/len(subdomain))
                              for v in freq.values())
                # Umbral 3.0 y longitud ≥ 8 para evitar falsos positivos
                if entropy > 3.0 and len(subdomain) >= 8:
                    result['high_entropy_subdomain'] = True
                    result['suspicious'] = True
                    break
            # Mezcla de letras+números aleatoria (bdzyybmc7uqaz22zc)
            has_letters = any(c.isalpha() for c in subdomain)
            has_digits  = any(c.isdigit() for c in subdomain)
            if has_letters and has_digits and len(subdomain) > 8:
                # Alta proporción de consonantes (típico en strings random)
                vowels = sum(1 for c in subdomain.lower() if c in 'aeiou')
                ratio  = vowels / len(subdomain)
                if ratio < 0.15 and len(subdomain) > 10:  # pocas vocales → random
                    result['high_entropy_subdomain'] = True
                    result['suspicious'] = True
                    break


    # Detectar marca conocida de email como dominio BASE con subdominio sospechoso
    # Ej: 4876972.bdzyybmc7uqaz22zc.outlook.com → eTLD+1=outlook.com (marca conocida)
    EMAIL_BRAND_BASES = {
        'outlook.com','microsoft.com','gmail.com','googlemail.com',
        'yahoo.com','hotmail.com','live.com','icloud.com','apple.com',
        'amazon.com','paypal.com','ebay.com',
    }
    if len(parts) > 2:
        etld1 = '.'.join(parts[-2:])
        if etld1 in EMAIL_BRAND_BASES:
            result['brand_base_domain']   = etld1
            result['has_suspicious_base'] = True
            result['suspicious']          = True

    return result


def analyze_routing_anomalies(hops: list, enrich_data: dict = None) -> dict:
    """
    Detecta anomalías en la ruta de entrega:
    - Geo-IP hopping: saltos entre países improbables en poco tiempo
    - HELO/EHLO mismatch: nombre declarado ≠ hostname real
    - Tramos sin TLS
    - rDNS inconsistente
    """
    result = {
        'geo_hopping':    [],   # lista de pares (hop_i, hop_j) con salto geográfico
        'no_tls_hops':    [],   # índices de saltos sin TLS
        'helo_mismatches':[],   # saltos con HELO ≠ from_host
        'rdns_issues':    [],   # saltos con rDNS inconsistente
        'countries_seen': [],
    }

    if not hops:
        return result

    # Enriquecer con países si tenemos datos de IPInfo
    country_by_ip = {}
    if enrich_data:
        for ip_data in enrich_data.get('ips', []):
            if ip_data.get('ip') and ip_data.get('country_code'):
                country_by_ip[ip_data['ip']] = ip_data.get('country_code', '')

    # Asignar países a hops
    hop_countries = []
    for h in hops:
        cc = country_by_ip.get(h.get('ip') if isinstance(h, dict) else h.ip, '')
        hop_countries.append(cc)
        if cc and cc not in result['countries_seen']:
            result['countries_seen'].append(cc)

    # Geo-IP hopping: países muy distintos entre saltos consecutivos públicos
    # (no penalizamos saltos a IPs privadas/loopback que son infraestructura interna)
    SUSPICIOUS_PAIRS = {
        # Pares origen→destino que son geográficamente improbables en tráfico legítimo
        # Si un email pasa por RU→ES→CN en segundos es muy sospechoso
    }
    prev_public = None
    for i, h in enumerate(hops):
        hop = h if isinstance(h, dict) else None
        ip_type = (h.get('ip_type') if isinstance(h, dict) else getattr(h,'ip_type',''))
        if ip_type != 'public':
            continue
        cc = hop_countries[i]
        if prev_public and cc and prev_public[1] and cc != prev_public[1]:
            # Salto entre países distintos — registrar
            delay = (h.get('delay_seconds') if isinstance(h, dict) else getattr(h,'delay_seconds',None))
            result['geo_hopping'].append({
                'from_hop':    prev_public[0] + 1,
                'to_hop':      i + 1,
                'from_country':prev_public[1],
                'to_country':  cc,
                'delay_s':     delay,
                'suspicious':  delay is not None and abs(delay) < 30,
            })
        if cc:
            prev_public = (i, cc)

    # Tramos sin TLS (entre servidores externos)
    for i, h in enumerate(hops):
        tls = (h.get('tls_used') if isinstance(h, dict) else getattr(h,'tls_used',False))
        ip_type = (h.get('ip_type') if isinstance(h, dict) else getattr(h,'ip_type',''))
        proto = (h.get('with_protocol','') if isinstance(h, dict) else getattr(h,'with_protocol',''))
        # Solo contar saltos entre servidores externos reales
        if ip_type == 'public' and not tls and proto and proto not in ('LOCAL','LMTP',''):
            result['no_tls_hops'].append({
                'hop':      i + 1,
                'protocol': proto,
                'ip':       h.get('ip','') if isinstance(h,dict) else getattr(h,'ip',''),
            })

    # HELO/rDNS mismatches
    for i, h in enumerate(hops):
        helo   = (h.get('helo_name','') if isinstance(h,dict) else getattr(h,'helo_name',''))
        mismatch = (h.get('rdns_mismatch',False) if isinstance(h,dict) else getattr(h,'rdns_mismatch',False))
        from_h = (h.get('from_host','') if isinstance(h,dict) else getattr(h,'from_host',''))
        ip_type = (h.get('ip_type','') if isinstance(h,dict) else getattr(h,'ip_type',''))
        if mismatch and ip_type == 'public':
            result['helo_mismatches'].append({
                'hop':       i + 1,
                'helo':      helo,
                'from_host': from_h,
            })
        if mismatch:
            result['rdns_issues'].append(i + 1)

    return result



# ═══════════════════════════════════════════════════════════════
# BLOQUE C — CONTENIDO AVANZADO
# ═══════════════════════════════════════════════════════════════

# ── C1: Keyword intent analysis ──────────────────────────────

_INTENT_KEYWORDS = {
    'urgencia': [
        'urgente', 'urgent', 'inmediatamente', 'immediately', 'ahora mismo',
        'actúa ahora', 'act now', 'plazo', 'deadline', 'expira', 'expires',
        'vence', 'última oportunidad', 'last chance', 'hoy', 'today',
        'en las próximas horas', 'within hours', 'tiempo limitado', 'limited time',
        'antes de que', 'before it', 'caduca', 'vencimiento',
    ],
    'miedo': [
        'cuenta suspendida', 'account suspended', 'cuenta bloqueada', 'account blocked',
        'acceso restringido', 'access restricted', 'actividad sospechosa',
        'suspicious activity', 'intento de acceso', 'login attempt',
        'verificación requerida', 'verification required', 'confirmar identidad',
        'confirm identity', 'será eliminada', 'will be deleted', 'acción requerida',
        'action required', 'problema con su cuenta', 'problem with your account',
        'su cuenta será', 'your account will', 'acceso no autorizado',
        'unauthorized access', 'detectamos', 'we detected', 'alerta de seguridad',
        'security alert', 'riesgo', 'risk', 'peligro',
    ],
    'recompensa': [
        'has ganado', 'you have won', 'felicidades', 'congratulations',
        'premio', 'prize', 'recompensa', 'reward', 'gratis', 'free',
        'regalo', 'gift', 'descuento', 'discount', 'oferta especial',
        'special offer', 'seleccionado', 'selected', 'elegido', 'chosen',
        'ganador', 'winner', 'dinero', 'money', 'transferencia', 'transfer',
        'herencia', 'inheritance', 'inversión', 'investment',
    ],
    'impersonacion': [
        'banco', 'bank', 'seguridad social', 'hacienda', 'agencia tributaria',
        'ministerio', 'gobierno', 'policia', 'policía', 'guardia civil',
        'correos', 'aeat', 'dgt', 'servicio técnico', 'soporte técnico',
        'technical support', 'microsoft support', 'apple support', 'google',
        'paypal', 'amazon', 'netflix', 'su entidad bancaria',
    ],
}

def analyze_keyword_intent(text: str) -> dict:
    """
    Detecta patrones de intención en el cuerpo del email:
    urgencia, miedo, recompensa e impersonación mediante keywords.
    """
    if not text:
        return {'intents': {}, 'dominant': None, 'matches': {}}

    text_low = text.lower()
    intents  = {}
    matches  = {}

    for intent, keywords in _INTENT_KEYWORDS.items():
        found = [kw for kw in keywords if kw in text_low]
        if found:
            intents[intent] = len(found)
            matches[intent] = found[:5]  # máx 5 ejemplos

    dominant = max(intents, key=intents.get) if intents else None

    return {
        'intents':  intents,
        'dominant': dominant,
        'matches':  matches,
        'risk':     'high' if dominant in ('miedo', 'urgencia') else
                    'medium' if dominant == 'impersonacion' else
                    'low' if dominant == 'recompensa' else 'none',
    }


# ── C2: IP-based URLs ─────────────────────────────────────────

def detect_ip_urls(urls: list) -> list:
    """Detecta URLs que usan dirección IP en lugar de nombre de dominio."""
    import re as _re
    ip_pattern = _re.compile(
        r'https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:[:/]|$)'
    )
    result = []
    for u in urls:
        url_str = u.url if hasattr(u, 'url') else u.get('url', '') if isinstance(u, dict) else str(u)
        m = ip_pattern.match(url_str)
        if m:
            result.append({
                'url': url_str,
                'ip':  m.group(1),
            })
    return result


# ── C3: Double extension en adjuntos ─────────────────────────

_DANGEROUS_EXT = {
    'exe','bat','cmd','com','pif','scr','vbs','vbe','js','jse',
    'wsf','wsh','msi','msp','ps1','ps2','jar','reg','dll','sys',
    'hta','cpl','msc','inf','lnk',
}

def detect_double_extensions(attachments: list) -> list:
    """
    Detecta adjuntos con doble extensión: invoice.pdf.exe
    La extensión real (ejecutable) se oculta tras una extensión inocua.
    """
    result = []
    for a in attachments:
        fn = a.filename if hasattr(a, 'filename') else a.get('filename', '')
        parts = fn.lower().split('.')
        if len(parts) >= 3:
            real_ext  = parts[-1]
            decoy_ext = parts[-2]
            if real_ext in _DANGEROUS_EXT:
                result.append({
                    'filename':  fn,
                    'real_ext':  real_ext,
                    'decoy_ext': decoy_ext,
                    'risk':      'critical',
                })
    return result


# ── C4: Typosquatting avanzado ────────────────────────────────

_BRAND_DOMAINS = [
    'paypal.com', 'amazon.com', 'microsoft.com', 'apple.com', 'google.com',
    'netflix.com', 'santander.com', 'santander.es', 'bbva.com', 'bbva.es',
    'caixabank.com', 'caixabank.es', 'unicaja.es', 'sabadell.com',
    'bankinter.com', 'correos.es', 'hacienda.gob.es', 'dgt.es',
    'dhl.com', 'fedex.com', 'ups.com', 'ebay.com', 'instagram.com',
    'facebook.com', 'linkedin.com', 'twitter.com', 'dropbox.com',
    'outlook.com', 'gmail.com',
]

# Sustituciones visuales comunes (o→0, l→1, rn→m, etc.)
_VISUAL_SUBS = {
    '0': 'o', 'o': '0',
    '1': 'l', 'l': '1', 'i': '1',
    'rn': 'm', 'vv': 'w',
    'cl': 'd', 'ri': 'n',
}

def _levenshtein(a: str, b: str) -> int:
    """Distancia de edición Levenshtein simple."""
    if len(a) < len(b): a, b = b, a
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j+1]+1, curr[j]+1, prev[j]+(ca != cb)))
        prev = curr
    return prev[-1]

def detect_typosquatting(domain: str) -> dict:
    """
    Detecta si un dominio es un typosquatting de una marca conocida.
    Técnicas: omisión, duplicación, sustitución visual, inserción.
    """
    if not domain:
        return {}

    domain_low = domain.lower()
    # Quitar www. y subdominio si es simple
    base = domain_low
    if base.startswith('www.'):
        base = base[4:]

    best_match = None
    best_score = 999
    best_technique = ''

    for brand in _BRAND_DOMAINS:
        brand_base = brand.split('.')[0]
        # Comparar solo la parte principal (antes del primer guión)
        # sant4nder-seguridad → sant4nder para comparar con santander
        test_base  = base.split('.')[0].split('-')[0]

        # Ignorar si es exactamente el dominio de la marca
        if base == brand:
            return {}

        # 1. Distancia de Levenshtein ≤ 2 (omisión, inserción, sustitución)
        dist = _levenshtein(test_base, brand_base)
        if 0 < dist <= 2 and len(test_base) > 3:
            if dist < best_score:
                best_score   = dist
                best_match   = brand
                best_technique = (
                    'omisión'      if len(test_base) < len(brand_base) else
                    'inserción'    if len(test_base) > len(brand_base) else
                    'sustitución'
                )

        # 2. Sustitución visual (paypa1.com, micr0soft.com)
        normalized = test_base
        for fake, real in _VISUAL_SUBS.items():
            normalized = normalized.replace(fake, real)
        if normalized == brand_base and normalized != test_base:
            best_match     = brand
            best_technique = 'sustitución visual'
            best_score     = 0
            break

        # 3. Duplicación de letra (paypaal.com, amazoon.com)
        dedup = ''.join(c for i, c in enumerate(test_base)
                        if i == 0 or c != test_base[i-1])
        if dedup == brand_base and dedup != test_base:
            best_match     = brand
            best_technique = 'duplicación de letra'
            best_score     = 0
            break

        # 4. Marca embebida + sufijo (paypal-secure.com, amazon-support.com)
        if (brand_base in test_base and test_base != brand_base
                and len(test_base) > len(brand_base)):
            if best_score > 1:
                best_match     = brand
                best_score     = 1
                best_technique = 'marca + sufijo engañoso'

    if best_match:
        return {
            'is_typosquatting': True,
            'target_brand':     best_match,
            'technique':        best_technique,
            'edit_distance':    best_score,
            'risk':             'critical' if best_score <= 1 else 'high',
        }
    return {'is_typosquatting': False}

def calculate_risk(r: 'AnalysisResult', ba: BodyAnalysis) -> RiskScore:
    """
    Puntuación de riesgo 0-100.

    Principios de diseño:
    - No hay bonus por pasar autenticación de forma individual — se espera que pase.
      El bonus solo se aplica si los TRES (SPF+DKIM+DMARC) pasan juntos.
    - Los fallos se penalizan de forma acumulativa (el combo es peor que la suma).
    - La ausencia de datos (routing/content desconocidos) NO es neutral —
      se añade una pequeña penalización por "no verificable".
    - El display-name spoofing (From muestra banco/empresa pero dominio no corresponde)
      se trata como indicador crítico independiente de la autenticación.
    """
    findings = []
    score = 100
    breakdown = {'auth': 0, 'routing': 0, 'structure': 0,
                 'content': 0, 'body': 0, 'reputation': 0}

    def add(category, level, title, detail, impact):
        findings.append(RiskFinding(category, level, title, detail, impact))
        breakdown[category] = breakdown.get(category, 0) + impact

    auth = r.auth
    FAILS = {'fail', 'hardfail', 'permerror', 'temperror'}
    WARNS = {'softfail', 'neutral'}

    # ── Autenticación ─────────────────────────────────────────

    spf   = auth.spf.result
    dkim  = auth.dkim.result
    dmarc = auth.dmarc.result

    # SPF
    if spf in FAILS:
        add('auth','critical','SPF FAIL',
            f'El servidor remitente NO está autorizado. {auth.spf.raw_value[:100]}', -30)
    elif spf in WARNS:
        add('auth','high',f'SPF {spf.upper()}',
            'Servidor no explícitamente autorizado (política permisiva).', -15)
    elif spf == 'none':
        add('auth','medium','SPF sin resultado',
            'No se encontró evaluación SPF en las cabeceras.', -8)
    # SPF pass solo: no penaliza ni bonifica — es lo esperado

    # DKIM
    if dkim in FAILS:
        add('auth','critical','DKIM FAIL / PERMERROR',
            f'Firma criptográfica inválida o error permanente — el mensaje pudo ser alterado o la firma es fraudulenta. {auth.dkim.raw_value[:80]}', -35)
    elif dkim == 'present_unverified':
        add('auth','high','DKIM sin verificar',
            'Hay cabecera DKIM-Signature pero no fue verificada por el servidor receptor.', -15)
    elif dkim == 'none':
        add('auth','medium','DKIM ausente',
            'El mensaje no lleva firma DKIM. No es posible verificar integridad.', -10)

    # DMARC
    if dmarc in FAILS:
        add('auth','critical','DMARC FAIL',
            f'No supera la política DMARC del dominio. {auth.dmarc.raw_value[:80]}', -25)
    elif dmarc == 'none':
        if spf in FAILS or dkim in FAILS or dkim in WARNS or spf in WARNS:
            add('auth','high','Sin política DMARC con fallos de autenticación',
                'SPF o DKIM presentan problemas y no existe política DMARC que los bloquee. El receptor no puede rechazar automáticamente mensajes fraudulentos.', -20)
        else:
            add('auth','medium','Sin política DMARC',
                'El dominio no tiene política DMARC. No hay protección activa contra spoofing.', -8)

    # Penalización por combinación de fallos
    auth_fails_count = sum(1 for v in [spf, dkim, dmarc] if v in FAILS)
    if auth_fails_count >= 2:
        add('auth','critical',f'{auth_fails_count} fallos de autenticación simultáneos',
            'Múltiples mecanismos de autenticación fallan a la vez. Indicador muy fuerte de suplantación de identidad.', -20)

    # Bonus SOLO si los tres pasan — se espera que funcionen
    if spf == 'pass' and dkim == 'pass' and dmarc == 'pass':
        add('auth','ok','Autenticación completa',
            'SPF, DKIM y DMARC pasan correctamente.', +10)

    # ── SPF Alignment ────────────────────────────────────────────
    spf_al = getattr(r, 'spf_alignment', None) or {}
    if spf_al.get('aligned') is False:
        add('auth','high','SPF alignment FAIL — dominio envelope ≠ From',
            f'El dominio del sobre ({spf_al.get("envelope_domain","?")}) no se alinea '
            f'con el From (@{r.from_domain}). DMARC puede considerarlo suplantación aunque SPF pase.',
            -18)
    elif spf_al.get('aligned') and spf_al.get('mode') == 'relaxed':
        add('auth','low','SPF alignment: relaxed (no estricto)',
            f'El dominio envelope se alinea en modo relaxed con @{r.from_domain}.', 0)

    # ── DKIM Alignment ────────────────────────────────────────────
    dkim_al = getattr(r, 'dkim_alignment', None) or {}
    if dkim_al.get('aligned') is False:
        add('auth','high','DKIM alignment FAIL — firma de dominio externo',
            f'La firma DKIM es de @{dkim_al.get("signing_domain","?")} '
            f'pero el From es @{r.from_domain}. '
            f'Un atacante puede firmar con su propio dominio para evadir filtros.',
            -20)

    # ── Freemail / BEC ───────────────────────────────────────────
    fm = getattr(r, 'freemail_check', None) or {}
    if fm.get('is_bec_pattern'):
        add('structure','critical','Posible BEC — cargo ejecutivo desde correo gratuito',
            f'El nombre visible "{r.from_name}" sugiere un cargo directivo '
            f'pero el email es una cuenta personal ({r.from_domain}). '
            f'Técnica habitual de Business Email Compromise (BEC).',
            -30)
    elif fm.get('is_freemail') and r.from_name:
        add('structure','low','Remitente usa correo gratuito',
            f'Dominio: {r.from_domain}. '
            f'No es indicador de amenaza por sí solo, pero reduce la verificabilidad.',
            -3)

    # ── Subdomain abuse ───────────────────────────────────────────
    sd = getattr(r, 'subdomain_check', None) or {}
    if sd.get('brand_in_subdomain'):
        add('structure','critical',
            f'Subdomain abuse: marca "{sd["brand_in_subdomain"]}" como subdominio',
            f'El dominio {sd.get("domain","?")} usa una marca conocida como subdominio '
            f'para aparentar legitimidad (ej: paypal.com.attacker.com).',
            -35)
    elif sd.get('high_entropy_subdomain') and not sd.get('has_suspicious_base'):
        add('structure','medium','Subdominio con alta entropía (generado aleatoriamente)',
            f'El subdominio de {sd.get("domain","?")} parece generado automáticamente. '
            f'Indicador de infraestructura de phishing automatizada.',
            -12)

    if sd.get('has_suspicious_base'):
        brand = sd.get('brand_base_domain','?')
        add('structure','critical',
            f'Dominio generado usando {brand} como base',
            f'El remitente usa {sd.get("domain","?")} — un subdominio de {brand}. '
            f'Esta técnica explota que {brand} tiene buena reputación SPF/DKIM '
            f'mientras el subdominio es generado automáticamente por infraestructura de phishing. '
            f'El subdominio cambia en cada campaña para evadir listas negras.',
            -35)

    # ── Display-name spoofing ─────────────────────────────────────
    # Detectar: From muestra nombre de entidad conocida pero dominio no corresponde
    KNOWN_BRANDS = [
        'banco', 'bank', 'bbva', 'santander', 'caixabank', 'sabadell',
        'unicaja', 'ibercaja', 'bankinter', 'abanca', 'kutxabank',
        'paypal', 'amazon', 'microsoft', 'apple', 'google', 'netflix',
        'correos', 'hacienda', 'seguridad social', 'dgt', 'dhl', 'fedex',
        'ups', 'seur', 'mrw', 'caixa', 'la caixa',
    ]
    from_name_low = (r.from_name or '').lower()
    from_dom_low  = (r.from_domain or '').lower()
    for brand in KNOWN_BRANDS:
        if brand in from_name_low:
            # Comprobar si el dominio no corresponde al brand
            brand_clean = brand.replace(' ', '')
            if brand_clean not in from_dom_low and brand not in from_dom_low:
                add('structure','critical',
                    f'Display-name spoofing: "{r.from_name}" con dominio @{r.from_domain}',
                    f'El nombre visible "{r.from_name}" simula ser una entidad conocida pero el dominio remitente @{r.from_domain} no tiene relación. Técnica muy habitual en phishing bancario y de marca.', -30)
                break

    # ── Estructura ────────────────────────────────────────────

    # Reply-To hijacking
    if (r.reply_to_domain and r.from_domain and
            r.reply_to_domain.lower() != r.from_domain.lower()):
        add('structure','critical','Reply-To apunta a dominio diferente',
            f'From: @{r.from_domain} → Reply-To: @{r.reply_to_domain}. Técnica clásica de phishing para desviar respuestas al atacante.', -25)

    # Message-ID ausente
    if not r.message_id:
        add('structure','medium','Message-ID ausente',
            'Los MTA legítimos siempre generan un Message-ID único.', -5)
    else:
        mid_dm = re.search(r'@([\w.\-]+)>', r.message_id or '')
        if mid_dm and r.from_domain:
            mid_d = mid_dm.group(1).lower()
            if mid_d not in r.from_domain and r.from_domain not in mid_d:
                add('structure','medium','Message-ID de dominio diferente al From',
                    f'Message-ID generado en @{mid_d} pero From es @{r.from_domain}.', -8)

    # Return-Path ≠ From
    if r.return_path and r.from_domain:
        rp_dm = re.search(r'@([\w.\-]+)', r.return_path)
        if rp_dm and rp_dm.group(1).lower() not in r.from_domain:
            add('structure','medium','Return-Path difiere del dominio From',
                f'Return-Path: {r.return_path[:60]} — puede indicar email spoofing.', -8)

    # Mailer sospechoso
    if r.mailer and re.search(r'phpmailer|mass.?mailer|bulk', r.mailer, re.I):
        add('structure','medium',f'Mailer asociado a envíos masivos: {r.mailer[:50]}',
            'PHPMailer es frecuentemente usado en campañas de spam y phishing.', -8)

    # ── Routing ──────────────────────────────────────────────

    ra = r.routing_anomalies or {}

    # Geo-IP hopping
    for gh in ra.get('geo_hopping', []):
        if gh.get('suspicious'):
            add('routing','high',
                f'Geo-IP hopping: {gh["from_country"]} → {gh["to_country"]} en {gh.get("delay_s","?")}s',
                f'Salto entre países en el hop {gh["from_hop"]}→{gh["to_hop"]} '
                f'en menos de 30 segundos. Improbable en tráfico legítimo.',
                -15)
        else:
            add('routing','low',
                f'Salto geográfico: {gh["from_country"]} → {gh["to_country"]}',
                f'El email pasó por servidores en países diferentes (hop {gh["from_hop"]}→{gh["to_hop"]}).',
                -3)

    # Tramos sin TLS
    no_tls = ra.get('no_tls_hops', [])
    if no_tls:
        add('routing','medium',
            f'{len(no_tls)} tramo(s) sin cifrado TLS',
            f'Protocolo: {", ".join(h["protocol"] for h in no_tls[:3])}. '
            f'El correo viajó en claro entre servidores — posible interceptación.',
            -10 * min(len(no_tls), 2))

    # HELO mismatches
    for hm in ra.get('helo_mismatches', []):
        add('routing','medium',
            f'HELO/EHLO mismatch en salto {hm["hop"]}',
            f'El servidor se identificó como "{hm["helo"]}" '
            f'pero el hostname real es "{hm["from_host"]}". '
            f'Indicador de configuración incorrecta o servidor comprometido.',
            -8)

    for hop in r.hops:
        if hop.delay_seconds is not None and hop.delay_seconds < 0:
            add('routing','high',f'Timestamp regresivo en salto {hop.index}',
                f'El salto {hop.index} tiene timestamp anterior al anterior ({hop.delay_seconds}s). Indica posible manipulación de cabeceras.', -15)

    # Sin saltos Received
    if r.total_hops == 0 and not r.parse_warning:
        add('routing','medium','Sin cabeceras Received',
            'No se encontraron saltos de entrega.', -5)

    # ── Reputación ────────────────────────────────────────────

    if r.spam_flag is True:
        add('reputation','high','Marcado como SPAM por servidor receptor',
            f'X-Spam-Flag: YES · Score: {r.spam_score if r.spam_score else "N/A"}', -20)
    elif r.spam_score is not None:
        if r.spam_score >= 10:
            add('reputation','high',f'Puntuación spam muy alta: {r.spam_score}',
                'Supera ampliamente el umbral de alerta.', -15)
        elif r.spam_score >= 5:
            add('reputation','medium',f'Puntuación spam moderada: {r.spam_score}',
                'Supera el umbral típico de alerta (5.0).', -8)
        else:
            add('reputation','ok',f'Puntuación spam baja: {r.spam_score}',
                'El filtro receptor no detectó anomalías de spam.', 0)
    else:
        # Sin datos de spam — pequeña penalización por "no verificable"
        add('reputation','low','Sin datos de spam del servidor receptor',
            'No hay cabeceras X-Spam-* — no es posible verificar la evaluación del servidor receptor.', -3)

    # ── Contenido ────────────────────────────────────────────

    # Double extension
    for de in (getattr(r, 'double_extensions', []) or []):
        add('content','critical',
            f'Doble extensión detectada: {de["filename"]}',
            f'La extensión real es .{de["real_ext"]} (ejecutable) '
            f'oculta tras .{de["decoy_ext"]}. '
            f'Técnica clásica para disfrazar malware de documento legítimo.',
            -35)

    # IP-based URLs
    for iu in (getattr(r, 'ip_urls', []) or []):
        add('content','high',
            f'URL con IP directa: {iu["ip"]}',
            f'URL: {iu["url"][:80]}. '
            f'Los dominios legítimos no usan IPs directas. '
            f'Técnica para evadir filtros basados en reputación de dominio.',
            -18)

    # Keyword intent
    ki = (r.body_analysis.keyword_intent if r.body_analysis else {}) or {}
    dominant = ki.get('dominant')
    if dominant == 'miedo':
        matches = ', '.join(f'"{m}"' for m in ki.get('matches',{}).get('miedo',[])[:3])
        add('body','high','Lenguaje de miedo/amenaza detectado',
            f'El cuerpo usa técnicas de ingeniería social basadas en miedo: {matches}.',
            -15)
    elif dominant == 'urgencia':
        matches = ', '.join(f'"{m}"' for m in ki.get('matches',{}).get('urgencia',[])[:3])
        add('body','medium','Lenguaje de urgencia detectado',
            f'El cuerpo presiona al usuario con urgencia artificial: {matches}.',
            -10)
    elif dominant == 'recompensa':
        matches = ', '.join(f'"{m}"' for m in ki.get('matches',{}).get('recompensa',[])[:3])
        add('body','medium','Lenguaje de recompensa/ganancia detectado',
            f'El cuerpo usa promesas de recompensa: {matches}.',
            -10)
    if 'impersonacion' in ki.get('intents', {}):
        matches = ', '.join(f'"{m}"' for m in ki.get('matches',{}).get('impersonacion',[])[:3])
        add('body','high','Keywords de impersonación de entidad oficial',
            f'El cuerpo menciona entidades que suelen ser suplantadas: {matches}.',
            -12)

    # Typosquatting en dominio From
    dsc = getattr(r, 'domain_spoof_check', {}) or r.__dict__.get('domain_spoof_check', {}) or {}
    typo = dsc.get('typosquatting', {}) if isinstance(dsc, dict) else {}
    if typo and typo.get('is_typosquatting'):
        add('structure','critical',
            f'Typosquatting: {r.from_domain} imita a {typo["target_brand"]}',
            f'Técnica: {typo["technique"]} · '
            f'Distancia de edición: {typo["edit_distance"]}. '
            f'El dominio está diseñado para confundirse con una marca conocida.',
            -30)

    dangerous  = [a for a in r.attachments if a.category == 'dangerous']
    suspicious = [a for a in r.attachments if a.category == 'suspicious']
    if dangerous:
        names = ', '.join(a.filename for a in dangerous)
        add('content','critical','Adjunto con extensión ejecutable/peligrosa',
            f'Ficheros: {names}. Pueden ejecutar código directamente.', -30)
    if suspicious:
        names = ', '.join(a.filename for a in suspicious)
        add('content','high','Adjunto con extensión sospechosa',
            f'Ficheros: {names}. Pueden contener macros o código embebido.', -15)

    shorts = [u for u in r.urls if u.is_shortener]
    if shorts:
        add('content','high',f'{len(shorts)} URL(s) acortada(s)',
            f'Dominios: {", ".join(u.domain for u in shorts[:5])}. Ocultan el destino real.', -15)

    # ── Cuerpo ────────────────────────────────────────────────

    # Email de solo imagen (evasión de filtros de contenido)
    if getattr(ba, 'is_image_only', False):
        add('body','high','Email de solo imagen — posible evasión de filtros',
            'El cuerpo del email consiste principalmente en imágenes sin texto legible. '
            'Técnica habitual en phishing para evitar el análisis de keywords. '
            'El contenido real (urgencia, amenazas, instrucciones) está oculto en la imagen.',
            -20)

    if (ba.tracking_pixels or []):
        add('body','low',f'{len(ba.tracking_pixels)} tracking pixel(s)',
            f'Imágenes 1x1 para confirmar apertura: {", ".join(ba.tracking_pixels[:3])}', -5)

    if (ba.forms or []):
        add('body','high',f'{len(ba.forms)} formulario(s) en el cuerpo',
            f'URLs de acción: {", ".join(ba.forms[:3])}. Técnica habitual de robo de credenciales.', -20)

    if (ba.mismatched_links or []):
        add('body','critical',f'{len(ba.mismatched_links)} enlace(s) con texto ≠ destino real',
            'El texto visible del enlace no corresponde al dominio destino. Técnica clásica de phishing.', -25)

    if (ba.obfuscated_urls or []):
        add('body','high',f'{len(ba.obfuscated_urls)} URL(s) obfuscada(s)',
            f'URLs con encoding doble o trucos de usuario@dominio.', -15)

    if ba.encoded_content:
        add('body','medium','Contenido HTML en base64',
            'El cuerpo HTML va codificado en base64. Técnica usada para evadir filtros.', -8)

    suspicious_ext_domains = [d for d in (ba.external_domains or [])
        if not any(safe in d for safe in
                   ['google.com','microsoft.com','googleapis.com','gstatic.com',
                    'cloudfront.net','amazonaws.com','akamai','cdn',
                    'outlook.com','office.com','windows.net'])]
    if suspicious_ext_domains:
        add('body','low',f'{len(suspicious_ext_domains)} dominio(s) externo(s) en enlaces',
            f'Dominios distintos al remitente: {", ".join(suspicious_ext_domains[:5])}', -3)

    # ── Cálculo final ─────────────────────────────────────────

    for f in findings:
        score += f.impact
    score = max(0, min(100, score))

    if score >= 80:
        level, label = 'safe',     'Sin indicadores de amenaza significativos'
    elif score >= 65:
        level, label = 'low',      'Riesgo bajo — revisar puntos menores'
    elif score >= 45:
        level, label = 'medium',   'Riesgo medio — análisis manual recomendado'
    elif score >= 25:
        level, label = 'high',     'Riesgo alto — posible phishing o malware'
    else:
        level, label = 'critical', 'Riesgo crítico — múltiples indicadores de amenaza'

    return RiskScore(
        score=score,
        level=level,
        label=label,
        findings=findings,
        breakdown={k: max(-100, min(0, v)) for k, v in breakdown.items()},
    )

def dns_lookup_txt(domain: str) -> list:
    """Consulta registros TXT de un dominio usando dnspython o socket fallback."""
    try:
        import dns.resolver
        answers = dns.resolver.resolve(domain, 'TXT', lifetime=5)
        return [''.join(r.strings[i].decode('utf-8', errors='replace')
                        for i in range(len(r.strings)))
                for r in answers]
    except ImportError:
        pass
    except Exception:
        return []

    # Fallback: usar dig/nslookup si está disponible
    try:
        import subprocess
        r = subprocess.run(
            ['dig', '+short', 'TXT', domain],
            capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0:
            records = []
            for line in r.stdout.splitlines():
                line = line.strip().strip('"')
                if line:
                    records.append(line)
            return records
    except Exception:
        pass

    return []



@dataclass
class DnsCheck:
    domain:        str  = ""
    spf_record:    str  = ""
    spf_policy:    str  = ""
    spf_ok:        bool = False
    dmarc_record:  str  = ""
    dmarc_policy:  str  = ""
    dmarc_pct:     int  = 100
    dmarc_ok:      bool = False
    mx_records:    list = field(default_factory=list)
    checked:       bool = False
    error:         str  = ""


def check_dns_live(from_domain: str) -> DnsCheck:
    """Verifica SPF y DMARC del dominio remitente en tiempo real."""
    dc = DnsCheck(domain=from_domain)
    if not from_domain:
        dc.error = "Sin dominio remitente"
        return dc

    try:
        # ── SPF ──────────────────────────────────────────────
        spf_txts = dns_lookup_txt(from_domain)
        for txt in spf_txts:
            if txt.lower().startswith('v=spf1'):
                dc.spf_record = txt
                dc.spf_ok = True
                # Extraer política
                m = re.search(r'([~\-+?])all', txt, re.I)
                if m:
                    policy_map = {'-': 'hard fail', '~': 'soft fail',
                                  '+': 'pass all', '?': 'neutral'}
                    dc.spf_policy = policy_map.get(m.group(1), m.group(1) + 'all')
                break

        # ── DMARC ────────────────────────────────────────────
        dmarc_domain = f'_dmarc.{from_domain}'
        dmarc_txts = dns_lookup_txt(dmarc_domain)
        for txt in dmarc_txts:
            if 'v=dmarc1' in txt.lower():
                dc.dmarc_record = txt
                dc.dmarc_ok = True
                p = re.search(r'p=(none|quarantine|reject)', txt, re.I)
                if p: dc.dmarc_policy = p.group(1).lower()
                pct = re.search(r'pct=(\d+)', txt, re.I)
                if pct: dc.dmarc_pct = int(pct.group(1))
                break

        # ── MX ───────────────────────────────────────────────
        try:
            import dns.resolver
            mx_ans = dns.resolver.resolve(from_domain, 'MX', lifetime=5)
            dc.mx_records = sorted(
                [f'{r.preference} {r.exchange.to_text().rstrip(".")}' for r in mx_ans]
            )
        except Exception:
            pass

        dc.checked = True

    except Exception as e:
        dc.error = str(e)
        dc.checked = False

    return dc


# ═══════════════════════════════════════════════════════════════
# MÓDULO 4 — EXPORTACIÓN DE INFORME HTML
# ═══════════════════════════════════════════════════════════════

def generate_report(result: dict) -> str:
    """Genera un informe HTML autocontenido del análisis."""

    def esc(s):
        return str(s or '').replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')

    def badge(text, color):
        colors = {
            'pass':   ('#052e16','#22c55e','#22c55e'),
            'fail':   ('#2d0b0b','#ef4444','#ef4444'),
            'warn':   ('#2d1a00','#f59e0b','#f59e0b'),
            'none':   ('#1a1a2e','#7a90b0','#7a90b0'),
            'info':   ('#042630','#06b6d4','#06b6d4'),
        }
        bg, fg, bd = colors.get(color, colors['none'])
        return (f'<span style="background:{bg};color:{fg};border:1px solid {bd};'
                f'padding:2px 8px;border-radius:4px;font-family:monospace;font-size:11px">'
                f'{esc(text)}</span>')

    def auth_color(result_str):
        r = (result_str or 'none').lower()
        if r in ('pass','bestguesspass'): return 'pass'
        if r in ('softfail','neutral','present_unverified'): return 'warn'
        if r == 'none': return 'none'
        return 'fail'

    def level_color(level):
        return {'critical':'#ef4444','high':'#f97316','medium':'#f59e0b',
                'low':'#7a90b0','ok':'#22c55e','info':'#06b6d4'}.get(level,'#7a90b0')

    risk    = result.get('risk', {})
    auth    = result.get('auth', {})
    dns     = result.get('dns_check', {})
    hops    = result.get('hops', [])
    body    = result.get('body_analysis', {})
    attach  = result.get('attachments', [])
    urls    = result.get('urls', [])
    xhdrs   = result.get('security_headers', {})
    raw_hdrs= result.get('all_headers_raw', '')

    score   = risk.get('score', 100)
    s_color = ('#22c55e' if score>=80 else '#84cc16' if score>=60 else
               '#f59e0b' if score>=40 else '#f97316' if score>=20 else '#ef4444')

    from datetime import datetime, timezone
    ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

    html = f'''<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Mail Eval — Informe de análisis</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#0a0e14;color:#c8d8f0;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;padding:32px}}
h1{{font-size:22px;font-weight:500;color:#fff;margin-bottom:4px}}
h2{{font-size:13px;font-weight:500;color:#7a90b0;text-transform:uppercase;letter-spacing:.1em;
    margin:24px 0 10px;padding-bottom:6px;border-bottom:1px solid #263045}}
.meta{{font-size:12px;color:#4a5d78;margin-bottom:24px}}
.banner{{background:#111720;border:1px solid #263045;border-radius:10px;padding:18px 22px;
         display:flex;gap:20px;align-items:center;margin-bottom:24px;flex-wrap:wrap}}
.score-circle{{width:72px;height:72px;border-radius:50%;border:3px solid {s_color};
               display:flex;flex-direction:column;align-items:center;justify-content:center;
               flex-shrink:0;font-family:monospace}}
.score-val{{font-size:22px;font-weight:500;color:{s_color}}}
.score-lbl{{font-size:9px;color:#4a5d78;text-transform:uppercase;letter-spacing:.05em;margin-top:2px}}
.score-info{{flex:1}}
.score-title{{font-size:15px;font-weight:500;color:#fff;margin-bottom:4px}}
.score-sub{{font-size:12px;color:#7a90b0;margin-bottom:10px}}
.auth-chips{{display:flex;gap:8px;flex-wrap:wrap}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:16px}}
td{{padding:8px 12px;border-bottom:1px solid #263045;vertical-align:top;word-break:break-all}}
tr:last-child td{{border-bottom:none}}
.td-k{{color:#7a90b0;font-family:monospace;font-size:11px;width:180px;white-space:nowrap}}
.finding{{display:flex;gap:10px;padding:9px 13px;border-radius:7px;margin-bottom:5px;
          border:1px solid;align-items:flex-start}}
.fi-title{{font-weight:500;font-size:13px;margin-bottom:2px}}
.fi-detail{{font-size:12px;color:#7a90b0;line-height:1.5}}
.fi-cat{{font-family:monospace;font-size:10px;margin-left:auto;flex-shrink:0;
         padding:1px 6px;border-radius:3px;background:rgba(255,255,255,.05);color:#4a5d78}}
.raw{{background:#111720;border:1px solid #263045;border-radius:8px;padding:14px;
      font-family:monospace;font-size:11px;color:#7a90b0;white-space:pre-wrap;
      word-break:break-all;line-height:1.7;max-height:400px;overflow:auto}}
.footer{{margin-top:32px;padding-top:16px;border-top:1px solid #263045;
         font-size:11px;color:#4a5d78;text-align:center}}
</style>
</head>
<body>
<h1>Mail Eval — Informe de análisis de email</h1>
<div class="meta">Generado: {ts} · Fichero: {esc(result.get("filename",""))} · {result.get("total_headers",0)} cabeceras · {result.get("total_hops",0)} salto(s)</div>

<div class="banner">
  <div class="score-circle">
    <div class="score-val">{score}</div>
    <div class="score-lbl">/ 100</div>
  </div>
  <div class="score-info">
    <div class="score-title" style="color:{s_color}">{esc(risk.get("label",""))}</div>
    <div class="score-sub">{esc(result.get("from_raw",""))} → {esc(result.get("to",""))}</div>
    <div class="auth-chips">
'''
    for proto in ['spf','dkim','dmarc','arc']:
        res = (auth.get(proto,{}) or {}).get('result','none')
        html += f'      {badge(proto.upper()+" "+res.upper(), auth_color(res))}\n'
    html += '    </div>\n  </div>\n</div>\n\n'

    # Identificación
    html += '<h2>Identificación del mensaje</h2>\n<table>\n'
    id_fields = [
        ('From',         result.get('from_raw','')),
        ('Reply-To',     result.get('reply_to','')),
        ('Return-Path',  result.get('return_path','')),
        ('To',           result.get('to','')),
        ('Subject',      result.get('subject','')),
        ('Date',         result.get('date','')),
        ('Message-ID',   result.get('message_id','')),
        ('X-Mailer',     result.get('mailer','')),
        ('IP Origen',    result.get('first_public_ip','')),
    ]
    for k, v in id_fields:
        if v:
            html += f'<tr><td class="td-k">{esc(k)}</td><td>{esc(v)}</td></tr>\n'
    html += '</table>\n\n'

    # Autenticación
    html += '<h2>Autenticación</h2>\n<table>\n'
    for proto in ['spf','dkim','dmarc','arc']:
        a = auth.get(proto, {}) or {}
        res = a.get('result','none')
        raw = a.get('raw_value','')
        html += (f'<tr><td class="td-k">{proto.upper()}</td>'
                 f'<td>{badge(res.upper(), auth_color(res))}'
                 f'{"&nbsp;&nbsp;<small style=\"color:#4a5d78\">"+esc(raw[:100])+"</small>" if raw else ""}'
                 f'</td></tr>\n')
    if auth.get('received_spf'):
        html += f'<tr><td class="td-k">Received-SPF</td><td style="font-family:monospace;font-size:11px">{esc(auth["received_spf"][:200])}</td></tr>\n'
    html += '</table>\n\n'

    # DNS en vivo
    if dns.get('checked'):
        html += '<h2>Verificación DNS en vivo</h2>\n<table>\n'
        html += (f'<tr><td class="td-k">Dominio</td><td>{esc(dns.get("domain",""))}</td></tr>\n'
                 f'<tr><td class="td-k">SPF (DNS)</td>'
                 f'<td>{badge("ENCONTRADO" if dns.get("spf_ok") else "NO ENCONTRADO", "pass" if dns.get("spf_ok") else "fail")}'
                 f'{"&nbsp; política: <b>"+esc(dns.get("spf_policy",""))+"</b>" if dns.get("spf_policy") else ""}'
                 f'<br><small style=\"font-family:monospace;color:#4a5d78\">{esc(dns.get("spf_record","")[:120])}</small></td></tr>\n'
                 f'<tr><td class="td-k">DMARC (DNS)</td>'
                 f'<td>{badge("ENCONTRADO" if dns.get("dmarc_ok") else "NO ENCONTRADO", "pass" if dns.get("dmarc_ok") else "fail")}'
                 f'{"&nbsp; p=<b>"+esc(dns.get("dmarc_policy",""))+"</b>" if dns.get("dmarc_policy") else ""}'
                 f'{"&nbsp; pct="+str(dns.get("dmarc_pct",100)) if dns.get("dmarc_pct",100)!=100 else ""}'
                 f'<br><small style=\"font-family:monospace;color:#4a5d78\">{esc(dns.get("dmarc_record","")[:120])}</small></td></tr>\n')
        if dns.get('mx_records'):
            mx_str = ' · '.join(dns['mx_records'][:5])
            html += f'<tr><td class="td-k">MX</td><td style="font-family:monospace;font-size:11px">{esc(mx_str)}</td></tr>\n'
        html += '</table>\n\n'

    # Hallazgos de riesgo
    findings = risk.get('findings', [])
    if findings:
        html += f'<h2>Hallazgos de seguridad ({len(findings)})</h2>\n'
        level_styles = {
            'critical': ('1a0505','rgba(239,68,68,.4)'),
            'high':     ('2d0b0b','rgba(239,68,68,.25)'),
            'medium':   ('2d1a00','rgba(245,158,11,.25)'),
            'low':      ('111720','#263045'),
            'ok':       ('052e16','rgba(34,197,94,.2)'),
            'info':     ('042630','rgba(6,182,212,.2)'),
        }
        icons = {'critical':'✕','high':'⚠','medium':'⚠','low':'·','ok':'✓','info':'i'}
        for f in findings:
            lvl = f.get('level','info')
            bg, bd = level_styles.get(lvl, ('111720','#263045'))
            ic = icons.get(lvl,'·')
            c  = level_color(lvl)
            imp = f.get('impact', 0)
            imp_str = f' <span style="font-family:monospace;font-size:10px;color:{"#ef4444" if imp<0 else "#22c55e"}">{imp:+d}</span>' if imp else ''
            html += (f'<div class="finding" style="background:#{bg};border-color:{bd}">'
                     f'<div style="width:18px;height:18px;border-radius:50%;background:rgba(128,128,128,.15);'
                     f'color:{c};display:flex;align-items:center;justify-content:center;'
                     f'font-size:10px;font-weight:600;flex-shrink:0;margin-top:1px">{ic}</div>'
                     f'<div style="flex:1">'
                     f'<div class="fi-title" style="color:{c}">{esc(f.get("title",""))}{imp_str}</div>'
                     f'<div class="fi-detail">{esc(f.get("detail",""))}</div>'
                     f'</div>'
                     f'<div class="fi-cat">{esc(f.get("category",""))}</div>'
                     f'</div>\n')
        html += '\n'

    # Ruta de entrega
    if hops:
        html += f'<h2>Ruta de entrega ({len(hops)} saltos)</h2>\n<table>\n'
        html += '<tr><td class="td-k" style="color:#4a5d78">Salto</td><td class="td-k" style="color:#4a5d78">De</td><td class="td-k" style="color:#4a5d78">Por</td><td class="td-k" style="color:#4a5d78">IP</td><td class="td-k" style="color:#4a5d78">Timestamp</td></tr>\n'
        for h in hops:
            ip_str = f'{h.get("ip","")} ({h.get("ip_type","")})' if h.get('ip') else ''
            html += (f'<tr><td class="td-k">#{h.get("index","")}</td>'
                     f'<td style="font-family:monospace;font-size:11px">{esc(h.get("from_host",""))}</td>'
                     f'<td style="font-family:monospace;font-size:11px">{esc(h.get("by_host",""))}</td>'
                     f'<td style="font-family:monospace;font-size:11px">{esc(ip_str)}</td>'
                     f'<td style="font-family:monospace;font-size:11px;color:#4a5d78">{esc(h.get("timestamp",""))}</td></tr>\n')
        html += '</table>\n\n'

    # Adjuntos y URLs
    if attach:
        html += f'<h2>Adjuntos ({len(attach)})</h2>\n<table>\n'
        for a in attach:
            cat = a.get('category','')
            col = '#ef4444' if cat=='dangerous' else '#f59e0b' if cat=='suspicious' else '#7a90b0'
            html += (f'<tr><td class="td-k">{badge(cat.upper(), "fail" if cat=="dangerous" else "warn" if cat=="suspicious" else "none")}</td>'
                     f'<td>{esc(a.get("filename",""))} <small style="color:#4a5d78">{esc(a.get("content_type",""))}</small></td></tr>\n')
        html += '</table>\n\n'

    if urls:
        html += f'<h2>URLs detectadas ({len(urls)})</h2>\n<table>\n'
        for u in urls:
            short = u.get('is_shortener', False)
            html += (f'<tr><td class="td-k">{"⚠ ACORTADA" if short else "URL"}</td>'
                     f'<td style="font-family:monospace;font-size:11px">'
                     f'{"<span style=\"color:#f59e0b\">" if short else ""}{esc(u.get("url",""))}'
                     f'{"</span>" if short else ""}</td></tr>\n')
        html += '</table>\n\n'

    # Análisis del cuerpo
    if body:
        html += '<h2>Análisis del cuerpo</h2>\n<table>\n'
        body_fields = [
            ('Palabras', body.get('word_count', 0)),
            ('Enlaces',  body.get('link_count', 0)),
            ('Imágenes', body.get('image_count', 0)),
            ('Tracking pixels', len(body.get('tracking_pixels', []))),
            ('Formularios',     len(body.get('forms', []))),
            ('Links engañosos', len(body.get('mismatched_links', []))),
        ]
        for k, v in body_fields:
            html += f'<tr><td class="td-k">{esc(k)}</td><td>{v}</td></tr>\n'
        if body.get('text_preview'):
            html += f'<tr><td class="td-k">Preview</td><td style="font-style:italic;color:#7a90b0">{esc(body["text_preview"][:300])}</td></tr>\n'
        html += '</table>\n\n'

    # X-Headers
    if xhdrs:
        html += f'<h2>Cabeceras de seguridad ({len(xhdrs)})</h2>\n<table>\n'
        for k, v in xhdrs.items():
            html += f'<tr><td class="td-k" style="font-family:monospace">{esc(k)}</td><td style="font-family:monospace;font-size:11px">{esc(v[:200])}</td></tr>\n'
        html += '</table>\n\n'

    # Raw
    html += '<h2>Cabeceras completas (raw)</h2>\n'
    html += f'<div class="raw">{esc(raw_hdrs[:8000])}</div>\n\n'

    html += f'<div class="footer">Generado por Mail Eval v1.9 · {ts}</div>\n'
    html += '</body>\n</html>'

    return html


# ═══════════════════════════════════════════════════════════════
# MÓDULO 5 — CONFIGURACIÓN DE KEYS API (con cifrado)
# ═══════════════════════════════════════════════════════════════

import configparser
import os as _os
import hashlib as _hashlib
import base64 as _base64

DEFAULT_CFG_PATH = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', 'maileval.cfg')


def _machine_key() -> bytes:
    """
    Deriva una clave AES-256 única para esta máquina combinando:
    - UUID del hardware (Windows) o machine-id (Linux)
    - Nombre del equipo
    - Nombre del usuario actual
    Así las keys cifradas no sirven si se copia maileval.cfg a otra máquina.
    """
    parts = []

    # UUID hardware (Windows)
    try:
        import subprocess as _sp
        r = _sp.run(
            ['wmic', 'csproduct', 'get', 'UUID'],
            capture_output=True, text=True, timeout=3
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                if line and line != 'UUID':
                    parts.append(line)
                    break
    except Exception:
        pass

    # machine-id Linux/macOS
    if not parts:
        for mid_path in ['/etc/machine-id', '/var/lib/dbus/machine-id']:
            try:
                with open(mid_path) as f:
                    parts.append(f.read().strip())
                break
            except Exception:
                pass

    # Hostname + usuario como fallback o refuerzo
    try:
        import socket as _socket
        parts.append(_socket.gethostname())
    except Exception:
        pass
    try:
        import getpass as _getpass
        parts.append(_getpass.getuser())
    except Exception:
        pass

    material = '|'.join(parts) or 'maileval-default-key'
    return _hashlib.sha256(material.encode('utf-8')).digest()  # 32 bytes → AES-256


def _encrypt(plaintext: str, key: bytes) -> str:
    """Cifra con AES-256-GCM. Devuelve base64url con nonce prepended."""
    if not plaintext:
        return ''
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os as _os2
        nonce = _os2.urandom(12)  # 96-bit nonce estándar GCM
        ct    = AESGCM(key).encrypt(nonce, plaintext.encode('utf-8'), None)
        return _base64.urlsafe_b64encode(nonce + ct).decode('ascii')
    except ImportError:
        # cryptography no disponible — guardar en claro con aviso
        return 'plain:' + plaintext


def _decrypt(token: str, key: bytes) -> str:
    """Descifra un token generado por _encrypt."""
    if not token:
        return ''
    if token.startswith('plain:'):
        return token[6:]
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw   = _base64.urlsafe_b64decode(token + '==')
        nonce = raw[:12]
        ct    = raw[12:]
        return AESGCM(key).decrypt(nonce, ct, None).decode('utf-8')
    except Exception:
        return ''  # token inválido o clave diferente


def load_config(path: str = None) -> dict:
    path = path or DEFAULT_CFG_PATH
    cfg  = configparser.ConfigParser()
    cfg.read(path, encoding='utf-8')
    key  = _machine_key()
    return {
        'virustotal_key': _decrypt(cfg.get('apis', 'virustotal_key', fallback=''), key),
        'abuseipdb_key':  _decrypt(cfg.get('apis', 'abuseipdb_key',  fallback=''), key),
        'ipinfo_token':   _decrypt(cfg.get('apis', 'ipinfo_token',   fallback=''), key),
        'cfg_path':       path,
    }


def save_config(data: dict, path: str = None) -> bool:
    path = path or DEFAULT_CFG_PATH
    key  = _machine_key()
    cfg  = configparser.ConfigParser()
    cfg['apis'] = {
        'virustotal_key': _encrypt(data.get('virustotal_key', ''), key),
        'abuseipdb_key':  _encrypt(data.get('abuseipdb_key',  ''), key),
        'ipinfo_token':   _encrypt(data.get('ipinfo_token',   ''), key),
    }
    cfg['meta'] = {
        'version': '1.0',
        'note': 'Keys cifradas con AES-256-GCM. No editar manualmente.',
    }
    try:
        with open(path, 'w', encoding='utf-8') as f:
            cfg.write(f)
        return True
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════
# MÓDULO 6 — INTELIGENCIA DE AMENAZAS (THREAT INTEL)
# ═══════════════════════════════════════════════════════════════

import urllib.request
import urllib.parse
import hashlib
import time

@dataclass
class IPIntelligence:
    ip:             str  = ""
    # IPInfo (sin key)
    country:        str  = ""
    country_code:   str  = ""
    city:           str  = ""
    org:            str  = ""
    asn:            str  = ""
    # AbuseIPDB
    abuse_score:    int  = -1     # -1 = no consultado
    abuse_reports:  int  = 0
    abuse_last:     str  = ""
    is_tor:         bool = False
    is_vpn:         bool = False
    # VirusTotal
    vt_malicious:   int  = -1
    vt_suspicious:  int  = -1
    vt_harmless:    int  = -1
    vt_link:        str  = ""
    # Estado
    sources:        list = field(default_factory=list)
    error:          str  = ""


@dataclass
class URLIntelligence:
    url:            str  = ""
    domain:         str  = ""
    # VirusTotal
    vt_malicious:   int  = -1
    vt_suspicious:  int  = -1
    vt_harmless:    int  = -1
    vt_undetected:  int  = -1
    vt_link:        str  = ""
    # PhishTank (sin key)
    phishtank_hit:  bool = False
    # WHOIS
    whois_created:  str  = ""
    whois_registrar:str  = ""
    domain_age_days:int  = -1
    domain_fresh:   bool = False   # < 30 días
    # Estado
    sources:        list = field(default_factory=list)
    error:          str  = ""


@dataclass
class ThreatIntelResult:
    ips:        list = field(default_factory=list)   # lista de IPIntelligence
    urls:       list = field(default_factory=list)   # lista de URLIntelligence
    enriched:   bool = False
    duration_s: float = 0.0
    errors:     list = field(default_factory=list)


def _http_get(url: str, headers: dict = None, timeout: int = 8) -> dict:
    """GET JSON con manejo de errores."""
    req = urllib.request.Request(url, headers=headers or {})
    req.add_header('User-Agent', 'MailEval/1.1')
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8'))


def _http_post(url: str, data: bytes, headers: dict = None, timeout: int = 8) -> dict:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method='POST')
    req.add_header('User-Agent', 'MailEval/1.1')
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8'))


# ── IPInfo (sin key, 50k req/mes) ──────────────────────────────

def enrich_ip_ipinfo(ip_intel: IPIntelligence, token: str = '') -> None:
    try:
        url = f'https://ipinfo.io/{ip_intel.ip}/json'
        if token:
            url += f'?token={token}'
        data = _http_get(url)
        ip_intel.country_code = data.get('country', '')
        ip_intel.city         = data.get('city', '')
        ip_intel.org          = data.get('org', '')  # "AS12345 Provider Name"
        # Separar ASN de nombre
        org = ip_intel.org
        if org.startswith('AS'):
            parts = org.split(' ', 1)
            ip_intel.asn = parts[0]
            ip_intel.org = parts[1] if len(parts) > 1 else org
        # Nombre completo del país
        country_names = {
            'ES':'España','US':'Estados Unidos','GB':'Reino Unido','DE':'Alemania',
            'FR':'Francia','RU':'Rusia','CN':'China','NL':'Países Bajos',
            'UA':'Ucrania','BR':'Brasil','IN':'India','ZA':'Sudáfrica',
            'PL':'Polonia','RO':'Rumanía','IT':'Italia','CA':'Canadá',
            'AU':'Australia','JP':'Japón','KR':'Corea del Sur','MX':'México',
        }
        ip_intel.country = country_names.get(ip_intel.country_code, ip_intel.country_code)
        ip_intel.sources.append('ipinfo')
    except Exception as e:
        ip_intel.error += f'ipinfo:{e} '


# ── AbuseIPDB ─────────────────────────────────────────────────

def enrich_ip_abuseipdb(ip_intel: IPIntelligence, api_key: str) -> None:
    if not api_key:
        return
    try:
        url = (f'https://api.abuseipdb.com/api/v2/check'
               f'?ipAddress={urllib.parse.quote(ip_intel.ip)}&maxAgeInDays=90&verbose')
        data = _http_get(url, headers={
            'Key':    api_key,
            'Accept': 'application/json',
        })
        d = data.get('data', {})
        ip_intel.abuse_score   = d.get('abuseConfidenceScore', 0)
        ip_intel.abuse_reports = d.get('totalReports', 0)
        ip_intel.is_tor        = bool(d.get('isTor', False))
        last = d.get('lastReportedAt', '')
        ip_intel.abuse_last = last[:10] if last else ''
        ip_intel.sources.append('abuseipdb')
    except Exception as e:
        ip_intel.error += f'abuseipdb:{e} '


# ── VirusTotal — IP ───────────────────────────────────────────

def enrich_ip_virustotal(ip_intel: IPIntelligence, api_key: str) -> None:
    if not api_key:
        return
    try:
        url  = f'https://www.virustotal.com/api/v3/ip_addresses/{ip_intel.ip}'
        data = _http_get(url, headers={'x-apikey': api_key})
        stats = data.get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        ip_intel.vt_malicious  = stats.get('malicious', 0)
        ip_intel.vt_suspicious = stats.get('suspicious', 0)
        ip_intel.vt_harmless   = stats.get('harmless', 0)
        ip_intel.vt_link = f'https://www.virustotal.com/gui/ip-address/{ip_intel.ip}'
        ip_intel.sources.append('virustotal')
    except Exception as e:
        ip_intel.error += f'vt_ip:{e} '


# ── VirusTotal — URL ──────────────────────────────────────────

def enrich_url_virustotal(url_intel: URLIntelligence, api_key: str) -> None:
    if not api_key:
        return
    try:
        # Encode URL en base64url sin padding (formato VT)
        import base64
        url_id = base64.urlsafe_b64encode(url_intel.url.encode()).decode().rstrip('=')
        data = _http_get(
            f'https://www.virustotal.com/api/v3/urls/{url_id}',
            headers={'x-apikey': api_key}
        )
        stats = data.get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        url_intel.vt_malicious  = stats.get('malicious', 0)
        url_intel.vt_suspicious = stats.get('suspicious', 0)
        url_intel.vt_harmless   = stats.get('harmless', 0)
        url_intel.vt_undetected = stats.get('undetected', 0)
        url_intel.vt_link = f'https://www.virustotal.com/gui/url/{url_id}'
        url_intel.sources.append('virustotal')
    except Exception as e:
        # Si la URL no está en VT, intentar enviarla para análisis
        try:
            post_data = urllib.parse.urlencode({'url': url_intel.url}).encode()
            resp = _http_post(
                'https://www.virustotal.com/api/v3/urls',
                data=post_data,
                headers={
                    'x-apikey': api_key,
                    'Content-Type': 'application/x-www-form-urlencoded',
                }
            )
            analysis_id = resp.get('data', {}).get('id', '')
            if analysis_id:
                url_intel.vt_link = f'https://www.virustotal.com/gui/url/{analysis_id.split("-")[1] if "-" in analysis_id else analysis_id}'
                url_intel.sources.append('virustotal_submitted')
        except Exception:
            pass
        url_intel.error += f'vt_url:{e} '


# ── WHOIS / RDAP ──────────────────────────────────────────────

def enrich_url_whois(url_intel: URLIntelligence) -> None:
    domain = url_intel.domain
    if not domain:
        return
    # Intentar primero RDAP (más moderno y sin dependencias)
    try:
        tld = domain.rsplit('.', 1)[-1].lower()
        rdap_servers = {
            'com': 'https://rdap.verisign.com/com/v1/',
            'net': 'https://rdap.verisign.com/net/v1/',
            'org': 'https://rdap.publicinterestregistry.org/rdap/',
            'io':  'https://rdap.nic.io/',
            'es':  'https://rdap.nic.es/',
            'eu':  'https://rdap.eu/',
            'co':  'https://rdap.nic.co/',
            'za':  'https://rdap.registry.net.za/',
            'ru':  'https://rdap.nic.ru/',
            'fr':  'https://rdap.nic.fr/',
            'de':  'https://rdap.denic.de/',
            'uk':  'https://rdap.nominet.uk/',
        }
        server = rdap_servers.get(tld)
        if not server:
            # Intentar con rdap.org como fallback genérico
            server = 'https://rdap.org/'
        rdap_url = f'{server}domain/{domain}'
        data = _http_get(rdap_url, timeout=6)

        # Buscar fecha de creación en events
        for event in data.get('events', []):
            if event.get('eventAction') == 'registration':
                created = event.get('eventDate', '')[:10]
                url_intel.whois_created = created
                if created:
                    try:
                        from datetime import datetime, timezone
                        created_dt = datetime.strptime(created, '%Y-%m-%d').replace(tzinfo=timezone.utc)
                        age = (datetime.now(timezone.utc) - created_dt).days
                        url_intel.domain_age_days = age
                        url_intel.domain_fresh    = age < 30
                    except Exception:
                        pass
                break

        # Registrar
        for entity in data.get('entities', []):
            roles = entity.get('roles', [])
            if 'registrar' in roles:
                vcard = entity.get('vcardArray', [[]])[1] if entity.get('vcardArray') else []
                for field in vcard:
                    if field[0] == 'fn':
                        url_intel.whois_registrar = field[3][:60]
                        break
                if url_intel.whois_registrar:
                    break

        url_intel.sources.append('rdap')

    except Exception as e:
        # Fallback con python-whois si está disponible
        try:
            import whois as _whois
            w = _whois.whois(domain)
            created = w.creation_date
            if isinstance(created, list):
                created = created[0]
            if created:
                url_intel.whois_created  = str(created)[:10]
                url_intel.whois_registrar= str(w.registrar or '')[:60]
                from datetime import datetime, timezone
                if hasattr(created, 'date'):
                    age = (datetime.now(timezone.utc) - created.replace(tzinfo=timezone.utc)).days
                    url_intel.domain_age_days = age
                    url_intel.domain_fresh    = age < 30
                url_intel.sources.append('whois')
        except Exception:
            pass


# ── Función principal de enriquecimiento ─────────────────────

def enrich(ips: list, urls: list, config: dict) -> dict:
    """
    Consulta APIs externas para IPs y URLs detectadas en el email.
    Diseñada para ejecutarse en segundo plano tras el análisis principal.
    """
    t0 = time.time()
    result = ThreatIntelResult()
    vt_key    = config.get('virustotal_key', '')
    abuse_key = config.get('abuseipdb_key',  '')
    ipinfo_tk = config.get('ipinfo_token',   '')

    # ── IPs ──────────────────────────────────────────────────
    for ip_str in ips:
        if not ip_str: continue
        intel = IPIntelligence(ip=ip_str)
        enrich_ip_ipinfo(intel, ipinfo_tk)
        if abuse_key: enrich_ip_abuseipdb(intel, abuse_key)
        if vt_key:    enrich_ip_virustotal(intel, vt_key)
        result.ips.append(intel)

    # ── URLs ─────────────────────────────────────────────────
    VT_DELAY = 15  # segundos entre llamadas VT en free tier (4 req/min)
    last_vt_call = 0

    for url_str in urls[:10]:  # máx 10 URLs por análisis
        if not url_str: continue
        intel = URLIntelligence(url=url_str)
        m = re.match(r'https?://([^/?#]+)', url_str)
        if m:
            intel.domain = re.sub(r'^www\.', '', m.group(1).lower())

        enrich_url_whois(intel)

        if vt_key:
            # Respetar rate limit de VirusTotal free (4 req/min)
            elapsed = time.time() - last_vt_call
            if elapsed < VT_DELAY and last_vt_call > 0:
                time.sleep(VT_DELAY - elapsed)
            enrich_url_virustotal(intel, vt_key)
            last_vt_call = time.time()

        result.urls.append(intel)

    result.enriched   = True
    result.duration_s = round(time.time() - t0, 1)

    return {
        'enriched':   result.enriched,
        'duration_s': result.duration_s,
        'ips': [{
            'ip':            i.ip,
            'country':       i.country,
            'country_code':  i.country_code,
            'city':          i.city,
            'org':           i.org,
            'asn':           i.asn,
            'abuse_score':   i.abuse_score,
            'abuse_reports': i.abuse_reports,
            'abuse_last':    i.abuse_last,
            'is_tor':        i.is_tor,
            'is_vpn':        i.is_vpn,
            'vt_malicious':  i.vt_malicious,
            'vt_suspicious': i.vt_suspicious,
            'vt_harmless':   i.vt_harmless,
            'vt_link':       i.vt_link,
            'sources':       i.sources,
            'error':         i.error.strip(),
        } for i in result.ips],
        'urls': [{
            'url':             u.url,
            'domain':          u.domain,
            'vt_malicious':    u.vt_malicious,
            'vt_suspicious':   u.vt_suspicious,
            'vt_harmless':     u.vt_harmless,
            'vt_undetected':   u.vt_undetected,
            'vt_link':         u.vt_link,
            'phishtank_hit':   u.phishtank_hit,
            'whois_created':   u.whois_created,
            'whois_registrar': u.whois_registrar,
            'domain_age_days': u.domain_age_days,
            'domain_fresh':    u.domain_fresh,
            'sources':         u.sources,
            'error':           u.error.strip(),
        } for u in result.urls],
        'errors': result.errors,
    }




# ═══════════════════════════════════════════════════════════════
# MÓDULO 7 — RE-SCORING CON INTELIGENCIA DE AMENAZAS
# ═══════════════════════════════════════════════════════════════

def rescore_with_intel(risk: dict, enrich_data: dict) -> dict:
    """Recalcula el score incorporando resultados de threat intel."""
    if not enrich_data or not risk:
        return risk

    findings  = list(risk.get('findings', []))
    score     = risk.get('score', 100)
    breakdown = dict(risk.get('breakdown', {}))

    def add(category, level, title, detail, impact):
        findings.append({'category':category,'level':level,'title':title,'detail':detail,'impact':impact})
        breakdown[category] = breakdown.get(category, 0) + impact

    # ── IPs ──────────────────────────────────────────────────────
    for ip in enrich_data.get('ips', []):
        ip_str = ip.get('ip', '?')
        abuse  = ip.get('abuse_score', -1)
        if abuse >= 80:
            add('reputation','critical',
                f'IP {ip_str} — AbuseIPDB: {abuse}% confianza de abuso',
                f'Org: {ip.get("org","?")} · País: {ip.get("country","?")} · {ip.get("abuse_reports",0)} reporte(s).', -30)
        elif abuse >= 50:
            add('reputation','high',
                f'IP {ip_str} — AbuseIPDB: {abuse}% confianza de abuso',
                f'Org: {ip.get("org","?")} · {ip.get("abuse_reports",0)} reporte(s).', -20)
        elif abuse >= 20:
            add('reputation','medium',
                f'IP {ip_str} — AbuseIPDB: {abuse}% confianza de abuso',
                f'{ip.get("abuse_reports",0)} reporte(s).', -10)
        elif abuse >= 0:
            add('reputation','ok',
                f'IP {ip_str} — AbuseIPDB: sin reportes de abuso',
                f'Score: {abuse}% · Org: {ip.get("org","?")} · País: {ip.get("country","?")}.',0)

        vt_mal = ip.get('vt_malicious', -1)
        vt_sus = ip.get('vt_suspicious', -1)
        if vt_mal > 0:
            add('reputation','critical',
                f'IP {ip_str} — VirusTotal: {vt_mal} motor(es) maliciosos',
                f'{vt_mal} maliciosos · {vt_sus} sospechosos. Ver: {ip.get("vt_link","")}', -25)
        elif vt_sus > 0:
            add('reputation','high',
                f'IP {ip_str} — VirusTotal: {vt_sus} motor(es) sospechosos',
                f'Ver: {ip.get("vt_link","")}', -10)
        elif vt_mal == 0:
            add('reputation','ok',
                f'IP {ip_str} — VirusTotal: limpia',
                f'0 detecciones · {ip.get("vt_harmless",0)} motores la marcan segura.', 0)

        if ip.get('is_tor'):
            add('reputation','high',
                f'IP {ip_str} — Nodo de salida TOR',
                'Mensaje enviado a través de TOR, usado habitualmente para anonimizar actividad maliciosa.', -20)

        if abuse < 0 and ip.get('country') and ip.get('org'):
            add('reputation','info',
                f'IP {ip_str} — {ip.get("country","?")}',
                f'Org: {ip.get("org","?")} · ASN: {ip.get("asn","?")}', 0)

    # ── URLs ─────────────────────────────────────────────────────
    url_penalty_total = 0
    MAX_URL_PENALTY   = 50

    for u in enrich_data.get('urls', []):
        domain   = u.get('domain', '?')
        url_str  = u.get('url', '?')[:80]
        vt_mal   = u.get('vt_malicious', -1)
        vt_sus   = u.get('vt_suspicious', -1)
        age_days = u.get('domain_age_days', -1)
        fresh    = u.get('domain_fresh', False)

        if vt_mal > 0 and url_penalty_total < MAX_URL_PENALTY:
            penalty = min(30, MAX_URL_PENALTY - url_penalty_total)
            add('content','critical',
                f'URL maliciosa — VirusTotal: {domain}',
                f'{vt_mal} motor(es) maliciosos · {url_str} · Ver: {u.get("vt_link","")}', -penalty)
            url_penalty_total += penalty
        elif vt_sus > 0 and url_penalty_total < MAX_URL_PENALTY:
            add('content','high',
                f'URL sospechosa — VirusTotal: {domain}',
                f'{vt_sus} motor(es) sospechosos · {url_str}', -10)
            url_penalty_total += 10
        elif vt_mal == 0:
            add('content','ok',
                f'URL limpia — VirusTotal: {domain}',
                f'0 detecciones · {url_str}', 0)

        if fresh and age_days >= 0:
            impact = -25 if age_days < 7 else -15
            level  = 'critical' if age_days < 7 else 'high'
            add('reputation', level,
                f'Dominio reciente: {domain} ({age_days} días)',
                f'Registrado hace {age_days} días. Principal indicador de infraestructura phishing. '
                f'Registrar: {u.get("whois_registrar","desconocido")}', impact)
        elif age_days > 0:
            add('reputation','ok' if age_days > 180 else 'low',
                f'Antigüedad de {domain}: {age_days} días'
                + (f' ({age_days//365} año(s))' if age_days >= 365 else ''),
                f'Registrar: {u.get("whois_registrar","?")} · Fecha: {u.get("whois_created","?")}', 0)

    # ── Aplicar solo los nuevos impactos ──────────────────────────
    n_orig = len(risk.get('findings', []))
    for f in findings[n_orig:]:
        score += f['impact']
    score = max(0, min(100, score))

    if score >= 80:   level, label = 'safe',     'Sin indicadores de amenaza significativos'
    elif score >= 65: level, label = 'low',      'Riesgo bajo — revisar puntos menores'
    elif score >= 45: level, label = 'medium',   'Riesgo medio — análisis manual recomendado'
    elif score >= 25: level, label = 'high',     'Riesgo alto — posible phishing o malware'
    else:             level, label = 'critical', 'Riesgo crítico — múltiples indicadores de amenaza'

    return {
        'score':    score, 'level': level, 'label': label,
        'breakdown':{k: max(-100,min(0,v)) for k,v in breakdown.items()},
        'findings': findings, 'enriched': True,
    }



# ═══════════════════════════════════════════════════════════════
# MÓDULO 8 — ANÁLISIS DE ADJUNTOS (HASH + CATEGORIZACIÓN)
# ═══════════════════════════════════════════════════════════════

def analyze_attachment_hashes(attachments: list) -> list:
    """Añade hashes MD5 y SHA256 a cada adjunto."""
    import hashlib
    result = []
    for a in attachments:
        entry = dict(a) if isinstance(a, dict) else {
            'filename': getattr(a,'filename',''),
            'content_type': getattr(a,'content_type',''),
            'size': getattr(a,'size',0),
            'category': getattr(a,'category',''),
            'data': getattr(a,'data', b''),
        }
        data = entry.pop('data', b'') or b''
        if data:
            entry['md5']    = hashlib.md5(data).hexdigest()
            entry['sha256'] = hashlib.sha256(data).hexdigest()
            entry['size']   = len(data)
        else:
            entry['md5']    = ''
            entry['sha256'] = ''
        result.append(entry)
    return result


def enrich_attachment_virustotal(sha256: str, api_key: str) -> dict:
    """Consulta VirusTotal por hash SHA256 de un adjunto."""
    if not sha256 or not api_key:
        return {}
    try:
        url  = f'https://www.virustotal.com/api/v3/files/{sha256}'
        data = _http_get(url, headers={'x-apikey': api_key})
        stats = data.get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        return {
            'vt_malicious':  stats.get('malicious', 0),
            'vt_suspicious': stats.get('suspicious', 0),
            'vt_harmless':   stats.get('harmless', 0),
            'vt_link': f'https://www.virustotal.com/gui/file/{sha256}',
        }
    except Exception as e:
        return {'vt_error': str(e)}


# ═══════════════════════════════════════════════════════════════
# MÓDULO 9 — DETECCIÓN DE HOMOGLYPHS Y PUNYCODE
# ═══════════════════════════════════════════════════════════════

# Caracteres unicode que visualmente imitan letras latinas
_HOMOGLYPHS = {
    'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x',  # cirílico
    'а':'a','і':'i','ї':'i','ℓ':'l','ο':'o','ρ':'p',           # griego/otros
    '0':'o','1':'l','|':'l','ｃ':'c','ｏ':'o',                   # fullwidth
}

def detect_domain_spoofing(domain: str) -> dict:
    """
    Detecta técnicas de engaño en un dominio:
    - Homoglyph attack: caracteres unicode que parecen latinos
    - Punycode: dominios xn-- que ocultan unicode
    - Lookalike de marcas conocidas
    """
    if not domain:
        return {}

    result = {
        'domain':       domain,
        'is_punycode':  False,
        'punycode_decoded': '',
        'has_homoglyphs': False,
        'homoglyph_chars': [],
        'lookalike_brand': '',
        'risk': 'none',
    }

    # 1. Punycode
    if 'xn--' in domain.lower():
        result['is_punycode'] = True
        try:
            decoded = domain.encode('ascii').decode('idna')
            result['punycode_decoded'] = decoded
            result['risk'] = 'high'
        except Exception:
            pass

    # 2. Homoglyphs
    suspicious = []
    for ch in domain:
        if ch in _HOMOGLYPHS:
            suspicious.append(f'{ch}→{_HOMOGLYPHS[ch]}')
    if suspicious:
        result['has_homoglyphs'] = True
        result['homoglyph_chars'] = suspicious
        result['risk'] = 'critical'

    # 3. Lookalike de marcas (dominio normalizado parece una marca conocida)
    BRANDS = [
        'paypal','amazon','microsoft','apple','google','netflix','santander',
        'bbva','caixabank','unicaja','sabadell','bankinter','correos',
        'hacienda','dgt','dhl','fedex','ups','seur','ebay','instagram',
        'facebook','whatsapp','linkedin','twitter','tiktok',
    ]
    # Normalizar el dominio sustituyendo homoglyphs conocidos
    normalized = domain.lower()
    for ch, replacement in _HOMOGLYPHS.items():
        normalized = normalized.replace(ch, replacement)
    # Quitar TLD para comparar solo el nombre
    base = normalized.split('.')[0] if '.' in normalized else normalized

    for brand in BRANDS:
        if brand in base and base != brand:
            result['lookalike_brand'] = brand
            result['risk'] = 'critical' if result['risk'] != 'critical' else 'critical'
            break
        # Distancia de edición simple (diferencia de 1-2 chars)
        if len(base) == len(brand) and sum(a!=b for a,b in zip(base,brand)) <= 2 and len(base) > 4:
            result['lookalike_brand'] = brand
            if result['risk'] == 'none':
                result['risk'] = 'high'
            break

    return result


# ═══════════════════════════════════════════════════════════════
# MÓDULO 10 — HISTORIAL DE ANÁLISIS (JSON LOCAL)
# ═══════════════════════════════════════════════════════════════




def _multipart(body, ctype):
    m = re.search(r"boundary=([^;\s]+)", ctype)
    if not m: return None, None
    bnd = m.group(1).strip('"').encode()
    for part in body.split(b"--" + bnd):
        if b"filename=" not in part: continue
        fname = "email"
        for pat in [b'filename="([^"]+)"',b"filename='([^']+)'",b'filename=([^\r\n;]+)']:
            fm = re.search(pat, part)
            if fm: fname = fm.group(1).decode("utf-8","replace").strip(); break
        sep = part.find(b"\r\n\r\n"); skip = 4
        if sep == -1: sep = part.find(b"\n\n"); skip = 2
        if sep == -1: continue
        content = part[sep+skip:].rstrip(b"\r\n-")
        if content: return fname, content
    return None, None

# ---- SERVIDOR ----------------------------------------------------
# ---- HTML --------------------------------------------------------
_B64 = (
    "PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImVzIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9IlVU"
    "Ri04Ij4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwg"
    "aW5pdGlhbC1zY2FsZT0xLjAiPgo8dGl0bGU+TWFpbCBFdmFsIOKAlCBBbmFsaXphZG9yIGRlIEVt"
    "YWlsPC90aXRsZT4KPGxpbmsgaHJlZj0iaHR0cHM6Ly9mb250cy5nb29nbGVhcGlzLmNvbS9jc3My"
    "P2ZhbWlseT1JQk0rUGxleCtNb25vOndnaHRANDAwOzUwMCZmYW1pbHk9SUJNK1BsZXgrU2Fuczp3"
    "Z2h0QDMwMDs0MDA7NTAwOzYwMCZkaXNwbGF5PXN3YXAiIHJlbD0ic3R5bGVzaGVldCI+CjxzdHls"
    "ZT4KOnJvb3QgewogIC0tYmc6IzBhMGUxNDsgLS1iZzI6IzExMTcyMDsgLS1iZzM6IzE4MWYyYTsg"
    "LS1iZzQ6IzFlMjczOTsKICAtLWJvcmRlcjojMjYzMDQ1OyAtLWJvcmRlcjI6IzJmM2Q1NzsKICAt"
    "LXRleHQ6I2M4ZDhmMDsgLS10ZXh0MjojN2E5MGIwOyAtLXRleHQzOiM0YTVkNzg7CiAgLS1hY2Nl"
    "bnQ6IzNiODJmNjsgLS1hY2NlbnQyOiMxZDRlZDg7CiAgLS1ncmVlbjojMjJjNTVlOyAtLWdyZWVu"
    "LWJnOiMwNTJlMTY7CiAgLS1yZWQ6I2VmNDQ0NDsgICAtLXJlZC1iZzojMmQwYjBiOwogIC0tYW1i"
    "ZXI6I2Y1OWUwYjsgLS1hbWJlci1iZzojMmQxYTAwOwogIC0tY3lhbjojMDZiNmQ0OyAgLS1jeWFu"
    "LWJnOiMwNDI2MzA7CiAgLS1tb25vOidJQk0gUGxleCBNb25vJyxtb25vc3BhY2U7CiAgLS1zYW5z"
    "OidJQk0gUGxleCBTYW5zJyxzYW5zLXNlcmlmOwp9Cip7Ym94LXNpemluZzpib3JkZXItYm94O21h"
    "cmdpbjowO3BhZGRpbmc6MH0KYm9keXtiYWNrZ3JvdW5kOnZhcigtLWJnKTtjb2xvcjp2YXIoLS10"
    "ZXh0KTtmb250LWZhbWlseTp2YXIoLS1zYW5zKTtmb250LXNpemU6MTRweDttaW4taGVpZ2h0OjEw"
    "MHZofQpib2R5OjpiZWZvcmV7Y29udGVudDonJztwb3NpdGlvbjpmaXhlZDtpbnNldDowO2JhY2tn"
    "cm91bmQ6cmVwZWF0aW5nLWxpbmVhci1ncmFkaWVudCgwZGVnLHRyYW5zcGFyZW50LHRyYW5zcGFy"
    "ZW50IDJweCxyZ2JhKDAsMCwwLC4wMjUpIDJweCxyZ2JhKDAsMCwwLC4wMjUpIDRweCk7cG9pbnRl"
    "ci1ldmVudHM6bm9uZTt6LWluZGV4Ojk5OTl9Ci5ncmlkLWJne3Bvc2l0aW9uOmZpeGVkO2luc2V0"
    "OjA7YmFja2dyb3VuZC1pbWFnZTpsaW5lYXItZ3JhZGllbnQocmdiYSg1OSwxMzAsMjQ2LC4wMykg"
    "MXB4LHRyYW5zcGFyZW50IDFweCksbGluZWFyLWdyYWRpZW50KDkwZGVnLHJnYmEoNTksMTMwLDI0"
    "NiwuMDMpIDFweCx0cmFuc3BhcmVudCAxcHgpO2JhY2tncm91bmQtc2l6ZTo0OHB4IDQ4cHg7cG9p"
    "bnRlci1ldmVudHM6bm9uZTt6LWluZGV4OjB9CgovKiDilIDilIAgSGVhZGVyIOKUgOKUgCAqLwpo"
    "ZWFkZXJ7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3Bh"
    "Y2UtYmV0d2VlbjtwYWRkaW5nOjE2cHggMjhweDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIo"
    "LS1ib3JkZXIpO2JhY2tncm91bmQ6cmdiYSgxMCwxNCwyMCwuOSk7YmFja2Ryb3AtZmlsdGVyOmJs"
    "dXIoMTJweCk7cG9zaXRpb246c3RpY2t5O3RvcDowO3otaW5kZXg6MTAwfQoubG9nb3tkaXNwbGF5"
    "OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxMHB4O2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8p"
    "O2ZvbnQtc2l6ZToxNXB4O2ZvbnQtd2VpZ2h0OjUwMDtjb2xvcjojZmZmfQoubG9nby1pY29ue3dp"
    "ZHRoOjQ4cHg7aGVpZ2h0OjQ4cHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0"
    "aWZ5LWNvbnRlbnQ6Y2VudGVyfQoubG9nbyBzcGFue2NvbG9yOnZhcigtLWFjY2VudCl9Ci5oZHIt"
    "cmlnaHR7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6MTRweDtmb250LWZhbWls"
    "eTp2YXIoLS1tb25vKTtmb250LXNpemU6MTFweDtjb2xvcjp2YXIoLS10ZXh0Myl9Ci5hcGktZG90"
    "e3dpZHRoOjdweDtoZWlnaHQ6N3B4O2JvcmRlci1yYWRpdXM6NTAlO2JhY2tncm91bmQ6dmFyKC0t"
    "YW1iZXIpO3RyYW5zaXRpb246YmFja2dyb3VuZCAuM3N9Ci5hcGktZG90Lm9re2JhY2tncm91bmQ6"
    "dmFyKC0tZ3JlZW4pfSAuYXBpLWRvdC5lcnJ7YmFja2dyb3VuZDp2YXIoLS1yZWQpfQoKLyog4pSA"
    "4pSAIExheW91dCDilIDilIAgKi8KLndyYXB7cG9zaXRpb246cmVsYXRpdmU7ei1pbmRleDoxO21h"
    "eC13aWR0aDoxMTIwcHg7bWFyZ2luOjAgYXV0bztwYWRkaW5nOjAgMjRweCA2MHB4fQoKLyog4pSA"
    "4pSAIFVwbG9hZCDilIDilIAgKi8KI3VwbG9hZC1zZWN0aW9ue3BhZGRpbmc6MzZweCAwIDIwcHh9"
    "Ci5oZXJve3RleHQtYWxpZ246Y2VudGVyO21hcmdpbi1ib3R0b206MjhweH0KLmhlcm8gaDF7Zm9u"
    "dC1zaXplOjI4cHg7Zm9udC13ZWlnaHQ6MzAwO2NvbG9yOiNmZmY7bGV0dGVyLXNwYWNpbmc6LS41"
    "cHg7bWFyZ2luLWJvdHRvbTo2cHh9Ci5oZXJvIHB7Y29sb3I6dmFyKC0tdGV4dDIpO2ZvbnQtc2l6"
    "ZToxM3B4fQouaGVyby1waWxsc3tkaXNwbGF5OmZsZXg7Z2FwOjhweDtqdXN0aWZ5LWNvbnRlbnQ6"
    "Y2VudGVyO21hcmdpbi10b3A6MTBweDtmbGV4LXdyYXA6d3JhcH0KLnBpbGx7YmFja2dyb3VuZDp2"
    "YXIoLS1iZzMpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtjb2xvcjp2YXIoLS10ZXh0"
    "Mik7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjExcHg7cGFkZGluZzozcHggMTBw"
    "eDtib3JkZXItcmFkaXVzOjIwcHh9CgouZHJvcHpvbmV7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1i"
    "b3JkZXIyKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzo0OHB4IDMycHg7dGV4dC1hbGlnbjpj"
    "ZW50ZXI7Y3Vyc29yOnBvaW50ZXI7YmFja2dyb3VuZDp2YXIoLS1iZzIpO3RyYW5zaXRpb246YWxs"
    "IC4ycztwb3NpdGlvbjpyZWxhdGl2ZTtvdmVyZmxvdzpoaWRkZW59Ci5kcm9wem9uZTo6YmVmb3Jl"
    "e2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtiYWNrZ3JvdW5kOnJhZGlhbC1n"
    "cmFkaWVudChlbGxpcHNlIGF0IDUwJSAwJSxyZ2JhKDU5LDEzMCwyNDYsLjA3KSAwJSx0cmFuc3Bh"
    "cmVudCA2MCUpO3BvaW50ZXItZXZlbnRzOm5vbmV9Ci5kcm9wem9uZTpob3ZlciwuZHJvcHpvbmUu"
    "ZHJhZ3tib3JkZXItY29sb3I6dmFyKC0tYWNjZW50KTtiYWNrZ3JvdW5kOnZhcigtLWJnMyk7Ym94"
    "LXNoYWRvdzowIDAgNDBweCByZ2JhKDU5LDEzMCwyNDYsLjA4KX0KLmRyb3AtaWNvbnt3aWR0aDo1"
    "NnB4O2hlaWdodDo1NnB4O2JhY2tncm91bmQ6dmFyKC0tYmczKTtib3JkZXI6MXB4IHNvbGlkIHZh"
    "cigtLWJvcmRlcjIpO2JvcmRlci1yYWRpdXM6MTJweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6"
    "Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7bWFyZ2luOjAgYXV0byAxNnB4O3RyYW5zaXRp"
    "b246YWxsIC4yc30KLmRyb3B6b25lOmhvdmVyIC5kcm9wLWljb257Ym9yZGVyLWNvbG9yOnZhcigt"
    "LWFjY2VudCl9Ci5kcm9wLXRpdGxle2ZvbnQtc2l6ZToxN3B4O2ZvbnQtd2VpZ2h0OjUwMDtjb2xv"
    "cjojZmZmO21hcmdpbi1ib3R0b206NnB4fQouZHJvcC1zdWJ7Y29sb3I6dmFyKC0tdGV4dDIpO2Zv"
    "bnQtc2l6ZToxM3B4O21hcmdpbi1ib3R0b206MThweH0KLmV4dC10YWdzIHNwYW57ZGlzcGxheTpp"
    "bmxpbmUtYmxvY2s7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2JvcmRlcjoxcHggc29saWQgdmFyKC0t"
    "Ym9yZGVyKTtjb2xvcjp2YXIoLS10ZXh0Mik7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1z"
    "aXplOjExcHg7cGFkZGluZzozcHggOHB4O2JvcmRlci1yYWRpdXM6NHB4O21hcmdpbjowIDNweH0K"
    "LmJ0bnJvd3tkaXNwbGF5OmZsZXg7Z2FwOjEwcHg7anVzdGlmeS1jb250ZW50OmNlbnRlcjttYXJn"
    "aW4tdG9wOjE4cHh9Ci5idG57cGFkZGluZzo4cHggMThweDtib3JkZXItcmFkaXVzOjZweDtmb250"
    "LXNpemU6MTNweDtmb250LXdlaWdodDo1MDA7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyOjFweCBzb2xp"
    "ZCB2YXIoLS1ib3JkZXIyKTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2NvbG9yOnZhcigtLXRleHQy"
    "KTtmb250LWZhbWlseTp2YXIoLS1zYW5zKTt0cmFuc2l0aW9uOmFsbCAuMTVzfQouYnRuLXByaW1h"
    "cnl7YmFja2dyb3VuZDp2YXIoLS1hY2NlbnQpO2NvbG9yOiNmZmY7Ym9yZGVyLWNvbG9yOnZhcigt"
    "LWFjY2VudCl9Ci5idG4tcHJpbWFyeTpob3ZlcntiYWNrZ3JvdW5kOnZhcigtLWFjY2VudDIpfQou"
    "YnRuOmhvdmVye2JhY2tncm91bmQ6dmFyKC0tYmczKTtjb2xvcjp2YXIoLS10ZXh0KX0KLmJ0bi1z"
    "bXtwYWRkaW5nOjVweCAxMnB4O2ZvbnQtc2l6ZToxMnB4fQoKLyog4pSA4pSAIExvYWRpbmcg4pSA"
    "4pSAICovCiNsb2FkaW5ne2Rpc3BsYXk6bm9uZTt0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjgw"
    "cHggMH0KLmxvYWRlci1yaW5ne3dpZHRoOjQycHg7aGVpZ2h0OjQycHg7Ym9yZGVyOjJweCBzb2xp"
    "ZCB2YXIoLS1ib3JkZXIpO2JvcmRlci10b3AtY29sb3I6dmFyKC0tYWNjZW50KTtib3JkZXItcmFk"
    "aXVzOjUwJTthbmltYXRpb246c3BpbiAxcyBsaW5lYXIgaW5maW5pdGU7bWFyZ2luOjAgYXV0byAx"
    "MnB4fQoucGhhc2UtaXRlbXtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7"
    "Zm9udC1zaXplOjEycHg7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Y29sb3I6dmFyKC0tdGV4dDMp"
    "O3RyYW5zaXRpb246Y29sb3IgLjNzfQoucGhhc2UtaXRlbS5hY3RpdmV7Y29sb3I6dmFyKC0tYWNj"
    "ZW50KX0KLnBoYXNlLWl0ZW0uZG9uZXtjb2xvcjp2YXIoLS1ncmVlbil9Ci5waGFzZS1kb3R7d2lk"
    "dGg6N3B4O2hlaWdodDo3cHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDp2YXIoLS1ib3Jk"
    "ZXIpO3RyYW5zaXRpb246YmFja2dyb3VuZCAuM3M7ZmxleC1zaHJpbms6MH0KLnBoYXNlLWl0ZW0u"
    "YWN0aXZlIC5waGFzZS1kb3R7YmFja2dyb3VuZDp2YXIoLS1hY2NlbnQpO2FuaW1hdGlvbjpwdWxz"
    "ZSAxcyBpbmZpbml0ZX0KLnBoYXNlLWl0ZW0uZG9uZSAucGhhc2UtZG90e2JhY2tncm91bmQ6dmFy"
    "KC0tZ3JlZW4pfQpAa2V5ZnJhbWVzIHB1bHNlezAlLDEwMCV7b3BhY2l0eToxfTUwJXtvcGFjaXR5"
    "Oi40fX0KQGtleWZyYW1lcyBzcGlue3Rve3RyYW5zZm9ybTpyb3RhdGUoMzYwZGVnKX19CgovKiDi"
    "lIDilIAgUmVzdWx0cyDilIDilIAgKi8KI3Jlc3VsdHN7ZGlzcGxheTpub25lO3BhZGRpbmctdG9w"
    "OjE4cHh9CgouZmlsZS1iYXJ7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29saWQg"
    "dmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjExcHggMTZweDtkaXNwbGF5"
    "OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO21h"
    "cmdpbi1ib3R0b206MTRweH0KLmZpbGUtbmFtZXtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250"
    "LXNpemU6MTNweDtjb2xvcjojZmZmfQouZmlsZS1tZXRhe2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZh"
    "cigtLXRleHQzKTttYXJnaW4tdG9wOjJweH0KCi8qIOKUgOKUgCBBdXRoIGJhbm5lciDilIDilIAg"
    "Ki8KLmF1dGgtYmFubmVye2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNvbGlkIHZh"
    "cigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTZweCAyMHB4O21hcmdpbi1i"
    "b3R0b206MTZweDtkaXNwbGF5OmZsZXg7Z2FwOjEycHg7YWxpZ24taXRlbXM6Y2VudGVyO2ZsZXgt"
    "d3JhcDp3cmFwfQouYmFubmVyLWZyb217ZmxleDoxO21pbi13aWR0aDoyMDBweH0KLmJhbm5lci1m"
    "cm9tLW1haW57Zm9udC1zaXplOjEzcHg7Y29sb3I6I2ZmZjtmb250LXdlaWdodDo1MDA7bWFyZ2lu"
    "LWJvdHRvbToycHg7d29yZC1icmVhazpicmVhay1hbGx9Ci5iYW5uZXItZnJvbS1zdWJ7Zm9udC1z"
    "aXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDIpfQouYmFubmVyLWF1dGhze2Rpc3BsYXk6ZmxleDtn"
    "YXA6MTBweDtmbGV4LXdyYXA6d3JhcDthbGlnbi1pdGVtczpmbGV4LXN0YXJ0fQouYXV0aC1jaGlw"
    "e3RleHQtYWxpZ246Y2VudGVyfQouYXV0aC1jaGlwLWxibHtmb250LXNpemU6MTBweDtjb2xvcjp2"
    "YXIoLS10ZXh0Myk7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7bWFyZ2luLWJvdHRvbTozcHg7dGV4"
    "dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOi4wNWVtfQoKLyog4pSA4pSAIFdh"
    "cm5pbmcg4pSA4pSAICovCi53YXJuLWJveHtiYWNrZ3JvdW5kOnZhcigtLWFtYmVyLWJnKTtib3Jk"
    "ZXI6MXB4IHNvbGlkIHJnYmEoMjQ1LDE1OCwxMSwuMyk7Ym9yZGVyLXJhZGl1czo4cHg7cGFkZGlu"
    "ZzoxMnB4IDE2cHg7bWFyZ2luLWJvdHRvbToxNHB4O2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGln"
    "bi1pdGVtczpmbGV4LXN0YXJ0O2ZvbnQtc2l6ZToxM3B4fQoud2Fybi1pY29ue2NvbG9yOnZhcigt"
    "LWFtYmVyKTtmb250LXNpemU6MTVweDtmbGV4LXNocmluazowO21hcmdpbi10b3A6MXB4fQoud2Fy"
    "bi10aXRsZXtjb2xvcjp2YXIoLS1hbWJlcik7Zm9udC13ZWlnaHQ6NTAwO21hcmdpbi1ib3R0b206"
    "MnB4fQoud2Fybi1ib2R5e2NvbG9yOnZhcigtLXRleHQyKTtsaW5lLWhlaWdodDoxLjU7Zm9udC1z"
    "aXplOjEycHh9CgovKiDilIDilIAgVGFicyDilIDilIAgKi8KLnRhYnN7ZGlzcGxheTpmbGV4O2Jv"
    "cmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7bWFyZ2luLWJvdHRvbToxOHB4O292"
    "ZXJmbG93LXg6YXV0bztzY3JvbGxiYXItd2lkdGg6bm9uZTstbXMtb3ZlcmZsb3ctc3R5bGU6bm9u"
    "ZX0KLnRhYnM6Oi13ZWJraXQtc2Nyb2xsYmFye2Rpc3BsYXk6bm9uZX0KLnRhYntwYWRkaW5nOjlw"
    "eCAxNnB4O2ZvbnQtc2l6ZToxM3B4O2NvbG9yOnZhcigtLXRleHQyKTtjdXJzb3I6cG9pbnRlcjti"
    "b3JkZXItYm90dG9tOjJweCBzb2xpZCB0cmFuc3BhcmVudDttYXJnaW4tYm90dG9tOi0xcHg7d2hp"
    "dGUtc3BhY2U6bm93cmFwO3RyYW5zaXRpb246YWxsIC4xNXM7Zm9udC13ZWlnaHQ6NTAwO2Rpc3Bs"
    "YXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjZweDt1c2VyLXNlbGVjdDpub25lfQoudGFi"
    "OmhvdmVye2NvbG9yOnZhcigtLXRleHQpfQoudGFiLmFjdGl2ZXtjb2xvcjp2YXIoLS1hY2NlbnQp"
    "O2JvcmRlci1ib3R0b20tY29sb3I6dmFyKC0tYWNjZW50KX0KLnRje2JhY2tncm91bmQ6dmFyKC0t"
    "YmczKTtjb2xvcjp2YXIoLS10ZXh0Myk7Zm9udC1zaXplOjEwcHg7Zm9udC1mYW1pbHk6dmFyKC0t"
    "bW9ubyk7cGFkZGluZzoxcHggNXB4O2JvcmRlci1yYWRpdXM6M3B4O21pbi13aWR0aDoxOHB4O3Rl"
    "eHQtYWxpZ246Y2VudGVyfQoudGFiLmFjdGl2ZSAudGN7YmFja2dyb3VuZDpyZ2JhKDU5LDEzMCwy"
    "NDYsLjE1KTtjb2xvcjp2YXIoLS1hY2NlbnQpfQoKLyog4pSA4pSAIFNlY3Rpb25zIOKUgOKUgCAq"
    "Lwouc2VjdGlvbnttYXJnaW4tYm90dG9tOjE4cHh9Ci5zZWMtdGl0bGV7Zm9udC1mYW1pbHk6dmFy"
    "KC0tbW9ubyk7Zm9udC1zaXplOjExcHg7Zm9udC13ZWlnaHQ6NTAwO2NvbG9yOnZhcigtLXRleHQz"
    "KTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6LjFlbTttYXJnaW4tYm90"
    "dG9tOjEwcHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6OHB4fQouc2VjLXRp"
    "dGxlOjphZnRlcntjb250ZW50OicnO2ZsZXg6MTtoZWlnaHQ6MXB4O2JhY2tncm91bmQ6dmFyKC0t"
    "Ym9yZGVyKX0KCi8qIOKUgOKUgCBDYXJkcyDilIDilIAgKi8KLmNhcmRzLWdyaWR7ZGlzcGxheTpn"
    "cmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maWxsLG1pbm1heCgxOTBweCwx"
    "ZnIpKTtnYXA6OHB4fQouaWNhcmR7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29s"
    "aWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjExcHggMTNweH0KLmlj"
    "YXJkLWt7Zm9udC1zaXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDMpO2ZvbnQtZmFtaWx5OnZhcigt"
    "LW1vbm8pO21hcmdpbi1ib3R0b206M3B4fQouaWNhcmQtdntmb250LXNpemU6MTJweDtjb2xvcjp2"
    "YXIoLS10ZXh0KTt3b3JkLWJyZWFrOmJyZWFrLWFsbDtsaW5lLWhlaWdodDoxLjR9CgovKiDilIDi"
    "lIAgQXV0aCBncmlkIOKUgOKUgCAqLwouYXV0aC1ncmlke2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBs"
    "YXRlLWNvbHVtbnM6cmVwZWF0KDQsMWZyKTtnYXA6OHB4O21hcmdpbi1ib3R0b206MTRweH0KQG1l"
    "ZGlhKG1heC13aWR0aDo1NDBweCl7LmF1dGgtZ3JpZHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVw"
    "ZWF0KDIsMWZyKX19Ci5hdXRoLWNhcmR7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHgg"
    "c29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjE0cHggMTBweDt0"
    "ZXh0LWFsaWduOmNlbnRlcjt0cmFuc2l0aW9uOmJvcmRlci1jb2xvciAuMnN9Ci5hdXRoLWNhcmQt"
    "bmFtZXtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTBweDtjb2xvcjp2YXIoLS10"
    "ZXh0Myk7bWFyZ2luLWJvdHRvbTo4cHg7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1z"
    "cGFjaW5nOi4xZW19Ci5hdXRoLWNhcmQtdmFse2ZvbnQtc2l6ZToxNHB4O2ZvbnQtd2VpZ2h0OjUw"
    "MDtmb250LWZhbWlseTp2YXIoLS1tb25vKX0KCi8qIOKUgOKUgCBUYWJsZSDilIDilIAgKi8KLmR0"
    "YWJsZXt3aWR0aDoxMDAlO2JvcmRlci1jb2xsYXBzZTpjb2xsYXBzZTtmb250LXNpemU6MTNweH0K"
    "LmR0YWJsZSB0ZHtwYWRkaW5nOjhweCAxMnB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigt"
    "LWJvcmRlcik7dmVydGljYWwtYWxpZ246dG9wO2xpbmUtaGVpZ2h0OjEuNTt3b3JkLWJyZWFrOmJy"
    "ZWFrLWFsbH0KLmR0YWJsZSB0cjpsYXN0LWNoaWxkIHRke2JvcmRlci1ib3R0b206bm9uZX0KLmR0"
    "YWJsZSB0cjpob3ZlciB0ZHtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsLjAxNSl9Ci50ZC1r"
    "e2NvbG9yOnZhcigtLXRleHQyKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTFw"
    "eDt3aWR0aDoxOTBweDt3aGl0ZS1zcGFjZTpub3dyYXA7d29yZC1icmVhazpub3JtYWx9Ci50ZC12"
    "e2NvbG9yOnZhcigtLXRleHQpfQoKLyog4pSA4pSAIEhvcCDilIDilIAgKi8KLmhvcHtiYWNrZ3Jv"
    "dW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRp"
    "dXM6OHB4O21hcmdpbi1ib3R0b206OHB4O292ZXJmbG93OmhpZGRlbn0KLmhvcC1oZWFke3BhZGRp"
    "bmc6OXB4IDE0cHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6OHB4O2JvcmRl"
    "ci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2Zs"
    "ZXgtd3JhcDp3cmFwfQouaG9wLW51bXt3aWR0aDoyMnB4O2hlaWdodDoyMnB4O2JvcmRlci1yYWRp"
    "dXM6NTAlO2JhY2tncm91bmQ6dmFyKC0tYWNjZW50Mik7Y29sb3I6I2ZmZjtmb250LWZhbWlseTp2"
    "YXIoLS1tb25vKTtmb250LXNpemU6MTBweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVy"
    "O2p1c3RpZnktY29udGVudDpjZW50ZXI7ZmxleC1zaHJpbms6MH0KLmhvcC1ib2R5e3BhZGRpbmc6"
    "MTBweCAxNHB4O2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIDFmcjtnYXA6"
    "NnB4IDE2cHh9CkBtZWRpYShtYXgtd2lkdGg6NDgwcHgpey5ob3AtYm9keXtncmlkLXRlbXBsYXRl"
    "LWNvbHVtbnM6MWZyfX0KLmhvcC1maWVsZHtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0"
    "KX0KLmhvcC1maWVsZCBzcGFue2NvbG9yOnZhcigtLXRleHQzKTtmb250LWZhbWlseTp2YXIoLS1t"
    "b25vKTtmb250LXNpemU6MTBweDtkaXNwbGF5OmJsb2NrO21hcmdpbi1ib3R0b206MnB4O3RleHQt"
    "dHJhbnNmb3JtOnVwcGVyY2FzZX0KCi8qIOKUgOKUgCBGaW5kaW5nIOKUgOKUgCAqLwouZmluZGlu"
    "Z3tkaXNwbGF5OmZsZXg7Z2FwOjExcHg7YWxpZ24taXRlbXM6ZmxleC1zdGFydDtwYWRkaW5nOjEw"
    "cHggMTNweDtib3JkZXItcmFkaXVzOjhweDttYXJnaW4tYm90dG9tOjZweDtib3JkZXI6MXB4IHNv"
    "bGlkfQouZi1jcml0e2JhY2tncm91bmQ6IzFhMDUwNTtib3JkZXItY29sb3I6cmdiYSgyMzksNjgs"
    "NjgsLjQpfQouZi1oaWdoe2JhY2tncm91bmQ6dmFyKC0tcmVkLWJnKTtib3JkZXItY29sb3I6cmdi"
    "YSgyMzksNjgsNjgsLjI1KX0KLmYtbWVkIHtiYWNrZ3JvdW5kOnZhcigtLWFtYmVyLWJnKTtib3Jk"
    "ZXItY29sb3I6cmdiYSgyNDUsMTU4LDExLC4yNSl9Ci5mLWxvdyB7YmFja2dyb3VuZDp2YXIoLS1i"
    "ZzIpO2JvcmRlci1jb2xvcjp2YXIoLS1ib3JkZXIpfQouZi1vayAge2JhY2tncm91bmQ6dmFyKC0t"
    "Z3JlZW4tYmcpO2JvcmRlci1jb2xvcjpyZ2JhKDM0LDE5Nyw5NCwuMil9Ci5mLWluZm97YmFja2dy"
    "b3VuZDp2YXIoLS1jeWFuLWJnKTtib3JkZXItY29sb3I6cmdiYSg2LDE4MiwyMTIsLjIpfQouZmkt"
    "aWNvbnt3aWR0aDoyMHB4O2hlaWdodDoyMHB4O2JvcmRlci1yYWRpdXM6NTAlO2Rpc3BsYXk6Zmxl"
    "eDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LXNpemU6MTBw"
    "eDtmbGV4LXNocmluazowO21hcmdpbi10b3A6MXB4O2ZvbnQtd2VpZ2h0OjYwMH0KLmZpLXRpdGxl"
    "e2ZvbnQtd2VpZ2h0OjUwMDtmb250LXNpemU6MTNweDttYXJnaW4tYm90dG9tOjJweH0KLmZpLWRl"
    "dGFpbHtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bGluZS1oZWlnaHQ6MS41fQoK"
    "Lyog4pSA4pSAIEJhZGdlIOKUgOKUgCAqLwouYmFkZ2V7ZGlzcGxheTppbmxpbmUtZmxleDthbGln"
    "bi1pdGVtczpjZW50ZXI7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEwcHg7Zm9u"
    "dC13ZWlnaHQ6NTAwO3BhZGRpbmc6MnB4IDdweDtib3JkZXItcmFkaXVzOjRweH0KLmItcGFzc3ti"
    "YWNrZ3JvdW5kOnJnYmEoMzQsMTk3LDk0LC4xMik7Y29sb3I6dmFyKC0tZ3JlZW4pO2JvcmRlcjox"
    "cHggc29saWQgcmdiYSgzNCwxOTcsOTQsLjMpfQouYi1mYWlse2JhY2tncm91bmQ6cmdiYSgyMzks"
    "NjgsNjgsLjEyKTtjb2xvcjp2YXIoLS1yZWQpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyMzksNjgs"
    "NjgsLjMpfQouYi13YXJue2JhY2tncm91bmQ6cmdiYSgyNDUsMTU4LDExLC4xMik7Y29sb3I6dmFy"
    "KC0tYW1iZXIpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNDUsMTU4LDExLC4zKX0KLmItbm9uZXti"
    "YWNrZ3JvdW5kOnJnYmEoMTIyLDE0NCwxNzYsLjA4KTtjb2xvcjp2YXIoLS10ZXh0Mik7Ym9yZGVy"
    "OjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpfQouYi1pbmZve2JhY2tncm91bmQ6cmdiYSg1OSwxMzAs"
    "MjQ2LC4xMik7Y29sb3I6dmFyKC0tYWNjZW50KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoNTksMTMw"
    "LDI0NiwuMjUpfQouYi1jeWFue2JhY2tncm91bmQ6dmFyKC0tY3lhbi1iZyk7Y29sb3I6dmFyKC0t"
    "Y3lhbik7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDYsMTgyLDIxMiwuMil9CgovKiDilIDilIAgVVJM"
    "cyDilIDilIAgKi8KLnVybC13cmFwe2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNv"
    "bGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1czo4cHg7b3ZlcmZsb3c6aGlkZGVufQoudXJs"
    "LWhlYWR7cGFkZGluZzo3cHggMTJweDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1ib3Jk"
    "ZXIpO2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLXRleHQzKTtmb250LWZhbWlseTp2YXIoLS1t"
    "b25vKX0KLnVybC1pdGVte3BhZGRpbmc6N3B4IDEycHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQg"
    "dmFyKC0tYm9yZGVyKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTFweDtjb2xv"
    "cjp2YXIoLS10ZXh0Mik7d29yZC1icmVhazpicmVhay1hbGw7bGluZS1oZWlnaHQ6MS41O2Rpc3Bs"
    "YXk6ZmxleDtnYXA6OHB4O2FsaWduLWl0ZW1zOmZsZXgtc3RhcnR9Ci51cmwtaXRlbTpsYXN0LWNo"
    "aWxke2JvcmRlci1ib3R0b206bm9uZX0KCi8qIOKUgOKUgCBSYXcg4pSA4pSAICovCi5yYXctYm94"
    "e2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9y"
    "ZGVyLXJhZGl1czo4cHg7cGFkZGluZzoxNHB4O2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQt"
    "c2l6ZToxMXB4O2NvbG9yOnZhcigtLXRleHQyKTttYXgtaGVpZ2h0OjQyMHB4O292ZXJmbG93LXk6"
    "YXV0bzt3aGl0ZS1zcGFjZTpwcmUtd3JhcDt3b3JkLWJyZWFrOmJyZWFrLWFsbDtsaW5lLWhlaWdo"
    "dDoxLjd9Ci5yYXctYm94Ojotd2Via2l0LXNjcm9sbGJhcnt3aWR0aDo1cHh9Ci5yYXctYm94Ojot"
    "d2Via2l0LXNjcm9sbGJhci10cmFja3tiYWNrZ3JvdW5kOnZhcigtLWJnMyl9Ci5yYXctYm94Ojot"
    "d2Via2l0LXNjcm9sbGJhci10aHVtYntiYWNrZ3JvdW5kOnZhcigtLWJvcmRlcjIpO2JvcmRlci1y"
    "YWRpdXM6M3B4fQoKLmVtcHR5e3RleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6MjhweDtjb2xvcjp2"
    "YXIoLS10ZXh0Myk7Zm9udC1zaXplOjEzcHh9Ci5mYWRlLWlue2FuaW1hdGlvbjpmYWRlSW4gLjNz"
    "IGVhc2V9CgovKiDilIDilIAgUmlzayBzY29yZSDilIDilIAgKi8KLnJpc2stYmFubmVye2Rpc3Bs"
    "YXk6ZmxleDtnYXA6MjBweDthbGlnbi1pdGVtczpjZW50ZXI7YmFja2dyb3VuZDp2YXIoLS1iZzIp"
    "O2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGlu"
    "ZzoxOHB4IDIycHg7ZmxleC13cmFwOndyYXB9Ci5yaXNrLWdhdWdle3Bvc2l0aW9uOnJlbGF0aXZl"
    "O3dpZHRoOjgwcHg7aGVpZ2h0OjgwcHg7ZmxleC1zaHJpbms6MH0KLnJpc2stZ2F1Z2Ugc3Zne3Ry"
    "YW5zZm9ybTpyb3RhdGUoLTkwZGVnKX0KLnJpc2stZ2F1Z2UtbnVte3Bvc2l0aW9uOmFic29sdXRl"
    "O2luc2V0OjA7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjthbGlnbi1pdGVtczpj"
    "ZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LWZhbWlseTp2YXIoLS1tb25vKX0KLnJp"
    "c2stZ2F1Z2UtdmFse2ZvbnQtc2l6ZToyMnB4O2ZvbnQtd2VpZ2h0OjUwMDtsaW5lLWhlaWdodDox"
    "fQoucmlzay1nYXVnZS1sYmx7Zm9udC1zaXplOjlweDtjb2xvcjp2YXIoLS10ZXh0Myk7dGV4dC10"
    "cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOi4wNWVtO21hcmdpbi10b3A6MnB4fQou"
    "cmlzay1pbmZve2ZsZXg6MTttaW4td2lkdGg6MTYwcHh9Ci5yaXNrLWxldmVse2ZvbnQtc2l6ZTox"
    "NXB4O2ZvbnQtd2VpZ2h0OjUwMDtjb2xvcjojZmZmO21hcmdpbi1ib3R0b206NHB4fQoucmlzay1s"
    "YWJlbHtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bWFyZ2luLWJvdHRvbToxMnB4"
    "fQoucmlzay1icmVha2Rvd257ZGlzcGxheTpmbGV4O2dhcDo2cHg7ZmxleC13cmFwOndyYXB9Ci5y"
    "Yi1jaGlwe2JhY2tncm91bmQ6dmFyKC0tYmczKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRl"
    "cik7Ym9yZGVyLXJhZGl1czo2cHg7cGFkZGluZzo0cHggMTBweDtmb250LXNpemU6MTFweDtmb250"
    "LWZhbWlseTp2YXIoLS1tb25vKTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2Fs"
    "aWduLWl0ZW1zOmNlbnRlcjtnYXA6MXB4fQoucmItY2hpcC1sYmx7Y29sb3I6dmFyKC0tdGV4dDMp"
    "O2ZvbnQtc2l6ZTo5cHg7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOi4w"
    "NWVtfQoucmItY2hpcC12YWx7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NTAwfQoKLyog4pSA"
    "4pSAIEZpbmRpbmdzIOKUgOKUgCAqLwouZmluZGluZ3tkaXNwbGF5OmZsZXg7Z2FwOjExcHg7YWxp"
    "Z24taXRlbXM6ZmxleC1zdGFydDtwYWRkaW5nOjEwcHggMTNweDtib3JkZXItcmFkaXVzOjhweDtt"
    "YXJnaW4tYm90dG9tOjVweDtib3JkZXI6MXB4IHNvbGlkfQouZi1jcml0e2JhY2tncm91bmQ6IzFh"
    "MDUwNTtib3JkZXItY29sb3I6cmdiYSgyMzksNjgsNjgsLjQpfQouZi1oaWdoe2JhY2tncm91bmQ6"
    "dmFyKC0tcmVkLWJnKTtib3JkZXItY29sb3I6cmdiYSgyMzksNjgsNjgsLjI1KX0KLmYtbWVke2Jh"
    "Y2tncm91bmQ6dmFyKC0tYW1iZXItYmcpO2JvcmRlci1jb2xvcjpyZ2JhKDI0NSwxNTgsMTEsLjI1"
    "KX0KLmYtbG93e2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXItY29sb3I6dmFyKC0tYm9yZGVy"
    "KX0KLmYtb2t7YmFja2dyb3VuZDp2YXIoLS1ncmVlbi1iZyk7Ym9yZGVyLWNvbG9yOnJnYmEoMzQs"
    "MTk3LDk0LC4yKX0KLmYtaW5mb3tiYWNrZ3JvdW5kOnZhcigtLWN5YW4tYmcpO2JvcmRlci1jb2xv"
    "cjpyZ2JhKDYsMTgyLDIxMiwuMil9Ci5maS1pY29ue3dpZHRoOjIwcHg7aGVpZ2h0OjIwcHg7Ym9y"
    "ZGVyLXJhZGl1czo1MCU7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNv"
    "bnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZToxMHB4O2ZsZXgtc2hyaW5rOjA7bWFyZ2luLXRvcDoxcHg7"
    "Zm9udC13ZWlnaHQ6NjAwfQouZmktdGl0bGV7Zm9udC13ZWlnaHQ6NTAwO2ZvbnQtc2l6ZToxM3B4"
    "O21hcmdpbi1ib3R0b206MnB4fQouZmktZGV0YWlse2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigt"
    "LXRleHQyKTtsaW5lLWhlaWdodDoxLjV9Ci5maS1jYXR7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7"
    "Zm9udC1zaXplOjEwcHg7bWFyZ2luLWxlZnQ6YXV0bztmbGV4LXNocmluazowO3BhZGRpbmc6MXB4"
    "IDZweDtib3JkZXItcmFkaXVzOjNweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsLjA1KTtj"
    "b2xvcjp2YXIoLS10ZXh0Myl9CgovKiDilIDilIAgQm9keSBhbmFseXNpcyDilIDilIAgKi8KLmJv"
    "ZHktZ3JpZHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZp"
    "bGwsbWlubWF4KDE4MHB4LDFmcikpO2dhcDo4cHg7bWFyZ2luLWJvdHRvbToxNHB4fQouYm9keS1z"
    "dGF0e2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7"
    "Ym9yZGVyLXJhZGl1czo4cHg7cGFkZGluZzoxMXB4IDEzcHh9Ci5ib2R5LXN0YXQta3tmb250LXNp"
    "emU6MTFweDtjb2xvcjp2YXIoLS10ZXh0Myk7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7bWFyZ2lu"
    "LWJvdHRvbTozcHh9Ci5ib2R5LXN0YXQtdntmb250LXNpemU6MTNweDtjb2xvcjojZmZmO2ZvbnQt"
    "d2VpZ2h0OjUwMH0KLnRleHQtcHJldmlld3tiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFw"
    "eCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6OHB4O3BhZGRpbmc6MTJweCAxNHB4"
    "O2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTtsaW5lLWhlaWdodDoxLjZ9CkBrZXlm"
    "cmFtZXMgZmFkZUlue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDRweCl9dG97"
    "b3BhY2l0eToxO3RyYW5zZm9ybTpub25lfX0KLmVycm9yLWJveHtiYWNrZ3JvdW5kOnZhcigtLXJl"
    "ZC1iZyk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSw2OCw2OCwuMyk7Ym9yZGVyLXJhZGl1czo4"
    "cHg7cGFkZGluZzoxNHB4O2NvbG9yOnZhcigtLXJlZCk7Zm9udC1zaXplOjEzcHg7bWFyZ2luLXRv"
    "cDoxMnB4fQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5Pgo8ZGl2IGNsYXNzPSJncmlkLWJnIj48L2Rp"
    "dj4KCjxoZWFkZXI+CiAgPGRpdiBjbGFzcz0ibG9nbyI+CiAgICA8ZGl2IGNsYXNzPSJsb2dvLWlj"
    "b24iIHN0eWxlPSJiYWNrZ3JvdW5kOm5vbmU7d2lkdGg6NDhweDtoZWlnaHQ6NDhweCI+CiAgICAg"
    "IDxpbWcgc3JjPSJkYXRhOmltYWdlL3BuZztiYXNlNjQsLzlqLzRBQVFTa1pKUmdBQkFRQUFBUUFC"
    "QUFELzRnSFlTVU5EWDFCU1QwWkpURVVBQVFFQUFBSElBQUFBQUFRd0FBQnRiblJ5VWtkQ0lGaFpX"
    "aUFINEFBQkFBRUFBQUFBQUFCaFkzTndBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
    "QUFBUUFBOXRZQUFRQUFBQURUTFFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
    "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQWxrWlhOakFBQUE4QUFBQUNSeVdGbGFBQUFC"
    "RkFBQUFCUm5XRmxhQUFBQktBQUFBQlJpV0ZsYUFBQUJQQUFBQUJSM2RIQjBBQUFCVUFBQUFCUnlW"
    "RkpEQUFBQlpBQUFBQ2huVkZKREFBQUJaQUFBQUNoaVZGSkRBQUFCWkFBQUFDaGpjSEowQUFBQmpB"
    "QUFBRHh0YkhWakFBQUFBQUFBQUFFQUFBQU1aVzVWVXdBQUFBZ0FBQUFjQUhNQVVnQkhBRUpZV1Zv"
    "Z0FBQUFBQUFBYjZJQUFEajFBQUFEa0ZoWldpQUFBQUFBQUFCaW1RQUF0NFVBQUJqYVdGbGFJQUFB"
    "QUFBQUFDU2dBQUFQaEFBQXRzOVlXVm9nQUFBQUFBQUE5dFlBQVFBQUFBRFRMWEJoY21FQUFBQUFB"
    "QVFBQUFBQ1ptWUFBUEtuQUFBTldRQUFFOUFBQUFwYkFBQUFBQUFBQUFCdGJIVmpBQUFBQUFBQUFB"
    "RUFBQUFNWlc1VlV3QUFBQ0FBQUFBY0FFY0Fid0J2QUdjQWJBQmxBQ0FBU1FCdUFHTUFMZ0FnQURJ"
    "QU1BQXhBRGIvMndCREFBVURCQVFFQXdVRUJBUUZCUVVHQnd3SUJ3Y0hCdzhMQ3drTUVROFNFaEVQ"
    "RVJFVEZod1hFeFFhRlJFUkdDRVlHaDBkSHg4ZkV4Y2lKQ0llSkJ3ZUh4Ny8yd0JEQVFVRkJRY0dC"
    "dzRJQ0E0ZUZCRVVIaDRlSGg0ZUhoNGVIaDRlSGg0ZUhoNGVIaDRlSGg0ZUhoNGVIaDRlSGg0ZUho"
    "NGVIaDRlSGg0ZUhoNGVIaDRlSGg3L3dBQVJDQUdUQW1RREFTSUFBaEVCQXhFQi84UUFIQUFCQUFN"
    "QUF3RUJBQUFBQUFBQUFBQUFBQUVIQ0FJRkJnUUQvOFFBVmhBQUFRTUNBZ1FGRGdvSEJRY0VBd0FB"
    "QUFFQ0F3UUZCaEVIRWlFeFFWRmhjZEVJRXhRVklqSkNVbFJpZ1pHU2t4Y2pWWE9Vb2JHeXdkSVdO"
    "MFZ5ZElMQ016VmpaTU1ZSkRSRFJHV2lKWU9FOEZOMTRmL0VBQnNCQVFBREFRRUJBUUFBQUFBQUFB"
    "QUFBQUFFQlFZREFnRUgvOFFBT3hFQUFRTUJBZ2tLQmdNQkFRQURBQUFBQUFFQ0F3UUZFUklWSVRG"
    "QlVYR2g0UVlUSWpSU1U1R3h3ZEVXTTJGaWdmQVVNa0lqOFNRbE5mL2FBQXdEQVFBQ0VRTVJBRDhB"
    "eGtBQUFBQUFBQUFBQUFBQUFBQUFBQUFBU0FRQUFBQUFBU1FBQUNTQUFBQUFBQUFBQUFBQUFBQUFT"
    "UUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFDU0FBQUFBQUFBQUFBQUFBQVN1"
    "OGdBQUFBQWtnQUFBQUFBQUFFZ0FnQUFBQUFFa0FrQWdFa0FBQUFBQUFBQUFBSWZSYjZXb3JhdUtr"
    "cFlKSjU1bkl5T09OdWJucXZBaUY2WUowR1JRd3gxMkw1bk9sVkVWS0dCMlNONUh2NFY1RTlaTm9y"
    "UG5yWDRNU2ZuUVI2aXFqcDI0VDFLR2F4WExrM05WWGdUYWZ1MmdyVjNVbFFxZk5PNkRadGhzRmd0"
    "TUtRMjJ5MEZLMVBGZ2FxcnpxdTA3Q29acTdXdFlpY2pVTkZIeVVjdjk1TXV6aVZMcmJUL0xONWlQ"
    "dGJYK1JWUHVYZEE3VzEva1ZUN2wzUWJjaGtYTExKdnFRL1J6MXkzTjlTSHRlU2lkNXU0bm5IbjJi"
    "K0JoN3RkWGVSMVB1bmRBN1hWM2tkVDdwM1FiZVIzSTMyVUN1NUdlcEI4SnAzbTdpTWVmWnY0R0ll"
    "MTFkNUhVZTZkMEU5cnEveUtwOXk3b051b3V6dldleWcxdVJucVFmQ2FkNXU0akhuMmIrQmlMdGRY"
    "K1JWUHVYZEE3VzEva1ZUN2wzUWJlMXN1QnZxUUk5ZUp2cVFmQ2lkNXU0akhuMmIrQmlGYmRYSi93"
    "QkhVKzVkMER0ZFhlUjFQdVhkQnQvVzVHK3BCckx4TjlsQjhLSjNtN2lNZWZadjRHSU8xMWQ1SFUr"
    "NWQwRHRkWCtSVlB1WGRCdC9XNUcreWcxdVJ2c29QaFJPODNjUmp6N04vQXhCMnVyL0FDS3A5eTdv"
    "SGE2dThqcWZjdTZEYnlPVk9CdnFRYTNtdDlTRDRVVHZOM0VZOCt6ZndNUTlycTd5T3A5eTdvSGEy"
    "djhBSXFuM0x1ZzI5bXZFejFJY2tjdkUzMUlQaFJPODNjUmp6N04vQXcvMnRyL0lxbjNMdWdkcnEv"
    "eU9wOXk3b053SzllSnZxUWpXWGliNmtId29uZWJ1SXg1OW0vZ1lmN1hWM2tkVDdwM1FUMnVydkk2"
    "bjNMdWcyK3J1Um5xUWpXejRHK3lnK0ZFN3pkeEdQUHMzOERFSGE2dThqcWZkTzZDZTExZDVIVSs1"
    "ZDBHMzliTGdiN0tEVzVHK3lnK0ZFN3pkeEdQUHMzOERFSGE2dThqcWZjdTZDTzExZDVIVSs1ZDBH"
    "MzlaZUp2c29Rcmw0bStwQjhLSjNtN2lNZWZadjRHSWUxMWQ1SFUrNmQwRHRkWGVSMVB1WGRCdDVI"
    "ZWF6MUlja2R5TTlsQjhLSjNtN2lNZWZadjRHSU8xMWQ1SFUrNWQwRHRkWCtSMVB1WGRCdC9XNUdl"
    "cENkYlp1YjZrUG53b25lYnVJeDU5bS9nWWY3WFYza2RUN2wzUU8xMWQ1SFUrNWQwRzN0YnpXK3ln"
    "ejI5NjMxSWZmaFJPODNjUmp6N04vQXhEMnVydkk2bjNMdWdqdGRYZVIxUHVuZEJ0N1BidWI3S0Vv"
    "N2tiN0tENFVUdk4zRVk4K3pmd01ROXJxN3lPcDl5N29IYTZ1OGpxZmN1NkRiMnRud005bEJtdkUz"
    "MUlQaFJPODNjUmp6N04vQXhEMnVyL0FDS3A5eTdvSGE2dThqcWZjdTZEYjJ2bHdOOVNEUGh5WjZr"
    "SHdvbmVidUl4NTltL2dZaDdYVi9rVlQ3bDNRUjJ1cnZJNm4zTHVnMi9yY0dUZlVoeDFzbDcxdnFR"
    "ZkNhZDV1NGpIbjJiK0JpTkxiWCtSVlh1WGRBVzNWM2tWVDdsM1FiZFY2cW01dnFRL056M0t1NXZx"
    "UStweVRUdk4zRVk4K3pmd01TOXI2N3lPcDkwN29EcUN0WTFYdnBLaHJVM3FzVGtUN0RiVUxzMzdX"
    "dDlsRDlwM0krTld1ampWRlRjclVQaThrOUhPYnVKOXgzOW0vZ1lXVk51UkJzQys0TXd6Zkd1YmNy"
    "TFNTT1ZNdXVNWWpIcHpPYmtwVU9ralF4VjJtbWx1dUdIeTNDallpdWxwbnBuTkVuR21YZnA5Wlcx"
    "M0oycHBtNFRla24weitCTHByV2htWEJYSXBUb0pjaW9xb3FaWkVHZkxRQUFBQUFBa2dBQUFBQUFu"
    "WUFDQUFBQUFBQUFBQUFBQVNRQUNTQUFBQUFBQUFDV3BtUWV2MFFXTnVJTWZXeWhtWnIwekpPdnpw"
    "eHNaM1NwNlZSRU9zRVRwcEd4dHpxdHg0bGtTTml2WE1oZEdnakFrZUhMWERmN2xBaTNlc1pyUm85"
    "TnRQRXU1RTRuS20xZlVXclBQQkhTeVZGVE5IREJFMVhTU1NPMVd0Uk9GVlUvR2J1bHpSTXVSRE92"
    "VkJZMnFiaGU1TUxVVXpvN2RST1JLaEdyL2JTOE9mR2pkMlhIbWZvazhrRmowYVlLZlJQcXBrb215"
    "MTlRdDY4RVBYNHEwNDJTMjFUNmV3ME10MWMxY3V2eU82M0V2TjRTcDZqenIrcUJ2anRpV0MxWmZ2"
    "djZTbVhxaW5BeDB0dlZzanNMRHUySWhvSTdNcG1KZGczbHpmRDdlMDI5b0xWN2Ira2o0ZnI0cS8z"
    "RmF2YmYwbE5BNTQ2cnU4WGQ3SHZGMU4yQzV2aCt2aWZzRzFlMi9wSStIMitLdjl3MnIycE9rcG9E"
    "SFZkM2k3dllZdXB1d1hQOFA5OFQ5ZzJyMnBPa2o0ZnIzbi9jTnE5dC9TVXlCanF1N3hkM3NNWFUz"
    "WUxuK0g2K2ZJRnE5dC9TUjhQMTh6MldHMWUwL3BLWkF4MVhkNHU3MkdMcWJzRnpmRDlmZmtHMWUy"
    "L3BDNmZyNnY3Q3RYdFA2U21RTWRWM2VMdTloaTZtN0JjcTZmYjZ2N0N0WHRQNlFtbjYrcCt3clY3"
    "VCtrcG9ESFZkM2k3dllZdXB1d1hNdW42K3Ird3JWN1Qra2ZEOWZVL1lWcTlwL1NVeUJqcXU3eGQz"
    "c01YVTNZTG0rSCsrL0lWcTlwL1NQaC92dnlEYXZhZjBsTWtqSFZkM2k3dllZdXB1d1hOL3RBWDM1"
    "QnRYdFA2U1BoL3Z2eURhdmFmMGxNZ1k2cnU4WGQ3REYxTjJDNXZoK3Z2eURhdmFmMGo0Zjc1OGcy"
    "cjJuOUpUSUdPcTd2RjNld3hkVGRndWI0Zjc3OGhXcjJuOUpQdy8zejVBdFh0UDZTbUFNZFYzZUx1"
    "OWhpNm03QmNxNmZyNzhoV3IybjlJWFQ5ZlYvWVZxOXAvU1UwQmpxdTd4ZDNzTVhVM1lMbFRUN2Zm"
    "a0sxZTAvcENhZnI5OGhXcjJuOUpUUUdPcTd2RjNld3hkVGRndWY0Zjc3OGcycjJuOUpIdy93Qjkr"
    "UWJWN1Qra3BrREhWZDNpN3ZZWXVwdXdYUDhBN1FGOCtRTFY3Y25TRjAvM3hmMkRhdmJrNlNtQU1k"
    "VjNlTHU5aGk2bTdCY3lhZnI3OGcycjJuOUkrSDYrZklOcTlwL1NVeUJqcXU3eGQzc01YVTNZTG0r"
    "SDYrL0lOcTlwL1NQaC92dnlEYXZhZjBsTWdZNnJ1OFhkN0RGMU4yQzV2aDl2bnlEYXZiZjBrcHAv"
    "dmFiN0JhdmJmMGxNQVk2cnU4WGQ3REYxTjJDNW5hZnI0dTZ3MnBQNXBPa2o0ZmI3OGhXcjJuOUpU"
    "UUdPcTd2RjNld3hkVGRndVZkUHQ5WDloV3IybjlKQ2FlNzRuN0N0WHRQNlNtd01kVjNlTHVHTHFi"
    "c0Z5eDZmTDQxMmZhRzFML00vcFAwLzJnTHlyazY1aCsySzNoUnNqMFVwZENCanF1N3p5OWhpNm03"
    "SnB6QTJsL0RsL3FXVWR3WSt6MWIxeVoxMTJ0RTllSkg4SHBMTldSWTFSV3J1Mm9ZWmE3SnVSb0xx"
    "ZGNZVk4zcEpzTlhHZDAwOUhIMXlsa2V1YmxpM0sxZVBMWmx5S2FPeHJlZlV5SkJVWjF6TDdsVGFG"
    "bU5oWnprV2JVZEYxUWVCb3FhUjJMTFJUcEhCSy9LdWlZbVRXUFhkSWljQ0x1WGw1eWx6YmwwdDFO"
    "Y3JiVjIycllqNGF1RjBMMFhpVk1zL1F1MHhoZTZHUzIzYXJ0OHlaUHBwbnhPNTJya1Z2S1NnYlR6"
    "SkxHbHlPOCtKTXNpcVdXTlkzWjA4ajRnQVpvdHdBQUFBQUFBQUFDZGdBSUFBQkpBQUFBQUFBQUFB"
    "QUFBQUFBQUFBQUFMYzZseGpGeHBjSkhKbTVsQTdWOUwyb3BVbVdhbHZkUzh4ZjB1dW5KUWY2alN6"
    "c1pMNjZQYjZFSzBlclBORk5WRmNuT1pXMHJZQ3hKWWJyVjNXc2k3TW9xaWQ4dlpjQ0tyVTFsenll"
    "bTlxOCt3MU0zUE0vZlZZK0owY2tiWkkzcGs1cmt6UnljU29ieTFMTlpYUm8xeTNLbVl6TkZXT3Bu"
    "NFNKZWk1ekNtU2tHamRKdWh5MlhOWkxoaFpJN2RXTG1ycVZka0VpOG5pTDlYTVovdlZwdU5tcjMw"
    "TnpvNWFXcFl1MWtqY3ZTbkduS2hnSzZ6SjZKMy9STW1oZEJxS2FzaXFVNkM1ZFI4SUp5NHhzSzhs"
    "a0FBQUFBQUFFZ0VBQUFBQUFBQUFrZ0FBQUFBQUFBQUVnRUFBQUFFZ0VBQUFBQUFBQUFFa0FBQUFB"
    "QUFBQUFBQWxFVlR2TUlZVXZtS2E5S096MFQ1bFJmakpWMlJ4Snh1ZHVUN1QzSEc2UnlOWWw2cWVY"
    "UGF4TUp5M0lkSWpWWDBsMmRUN2duRU5CZjRNVVYxT3REUk5pZTFqSlVWSkowY21XeHZBbkRtcDdu"
    "UnZvc3NPRjBqcks1akxyZFUyOWVsYjhWRXZtTlg3VkxGZW11dWVlYW14c25rKzZKN1pxaGNxWlVS"
    "UFV6OWRhcVNOV09MTXVuMlB6UlVjOUZVeVRwcWdaVDZUcjdHelkxYW5YOUtvaXFhemZtMWN6Sitt"
    "OVZYU2hlMS94bS9kUWtjcVUvK00xZnI2S2M3RlgvQUxLbjA5VVBGQUF3WnBnQUFBQVNBUUFTQVFB"
    "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUNVWEl1UHFWbFJjWFhYUDVQLzFHbE9ieTMrcFpWVzR0"
    "dXEvNUQvVWFXZGpkZWoyK2hDdERxenpSMGJHcTdieGxINFcwM3JCY1pyWGl1bTFvbzUzeHNyb0c3"
    "VVJIS2lhN09IblQxRjBkY2Nqa3k0ekV0M3pXN1ZpLzVpVDd5bXJ0K3Rtb2xpZkd1dll1WXBMTHBv"
    "NmpEYTlOWHFiUnRsWlNYZWlaWFcrcGlxcWFSTTJTeE8xbXIvOEFlSStYRW1HckhpT2dkUlh1Z2px"
    "V1pkdy9kSkd2RzEyOUZNbzRJeG5mc0gxM1pObnJGWXh5L0cwOG5kUlNweXQvRk5wb1BBZWxXeFly"
    "V09sbFZMWmMzYkZwNVg5eEl2bU80ZVpkdk9kYUcycWV2YnpVdHlLdWhjeS91bzhWTm5TMHE0Yk1x"
    "SnBUT1ZMcEgwU1huRHJwSzIwNjkxdGFkMXJNYjhkRW5uTlRmem9WbGtwdVZJM1o1NUtpbmdOSXVp"
    "YXc0bWhrcnJmcVdxN0x0NjR4dnhVeStlMU9IbFQ2eXV0TGsybnpLWHc5bDl5WFIyeC9tYnhNc0E3"
    "dkZ1RjcxaGk0TFIzaWlmQTVlOGtUYkhJbkcxMjVUcERJU1J2amNyWHBjcUY4eDdYcGhOVzlBQUR3"
    "ZWdBU0FRQUFBQ1NBQUFTQVFTQ0FBQ1NBQUFBQUFBQUFBQUFTQVFBQUFDU0FBQUFDU0FBQUFBQUFU"
    "a29CQnppaWtsa2JIR3h6M3VYSnJXcG1xcnhJaDZiQWVCNzlpK3M2MWJLYlZwMnJsTFZ5N0lvL1R3"
    "cnlJYVQwZmFOc080T2haUEN4SzY2WmQzV3pOVE5xK1luZ3A5WmJXZlk4OVlxS2lYTjErMnNnMWRv"
    "UlU2WFoxMUZWYU50Q3RiWHBGY2NXT2tvS1Jjbk5vMnJsTklubmVJbjFsKzJpMjIyMDI2TzNXdWpo"
    "bzZXUFkyS0p1U2M2OGE4cW4yUnhab3E1OEdhcXFsVTZTZE1Ob3c4K1czMkhyZDF1VGU1ZElpNXdR"
    "cnlxbmZLbkVtemxOakZCUldUSGhLdHk2MXpxWjU4dFRYUHV1L0doQ3dNVVhtMFljdGpyaGVLNktq"
    "Z1JPNTFsN3A2OFRXNzFYbUtvc3VsMnR4SHBEdE5udGRNbEhhWmFoV3lMSms2V2RNbHl6NEdweUo2"
    "eWtzUjRodTJJN2srNFhtdWxxNTNibGN1eGljVFUzSW5NZDdvWVpyYVRyQ21leGFuK2xTaWt0K1dx"
    "cUdSeDlGdDZiVnlsbTJ5NDRZWFBmbGRjdXhNaHJSY243akoybkZNdEtON1QvR2I5eERXTVNhcjhq"
    "S0duVEw0VTc1ODgzN2lGbHlwNnMzYjZLUkxGK2N1ejJQRGtrQXdacHdBQUFBQUFBQUFDY3dBUUFT"
    "QVFBQUFTUUFBU1FBQUFBQVNRQUFBQUFBQUNVTGY2bDFjOFczWCtBLzFHbFBsd2RTeW1lTHJwL0Fm"
    "NmpTMHNYcjBlMzBJVm85V2VhSFl4VmMxZVV4SmQ5bDByRS94My9lVTNCRXFJOU9jdy9ldjczclA0"
    "aVQ3eWw5eXNXOXNYNTlDcnNOTXIvd0FlcDhpaHJsYXFLaXFtUzU3Q0FZMDBKYk9qYlRMZExHeU8y"
    "MzlKTHBibTVJMlJWK1BoVGtWZStUa1gxbCtZZXYxb3hIUUpYV1d1aXE0RlR1dFZjbk1YaWMzZWlt"
    "S3pzc09YNjdZZXVMYmhhSzJXbHFHNzFZdXh5Y1RrM0tuSXBvYk41UVRVMXpKZWszZWhVMWxsUnpk"
    "S1BJdTQyUmRMVGJidlF2b2JwUncxbEsvdm81VzVvbktuRXZLaFJXa2pRdlUwU3lWK0VuU1ZsTW1i"
    "blViMXptWW5tcjRhY20vblBZYU45TVZtdmFSMEdJdXQycTRPMk5seitJbFhuOEJlUmRoWnlxMVhJ"
    "clhJcUx0UlVYUFBsUTFMNGFLMkk4Sk12MTBvVXJKS21nZmRtK21oVEQ4OFVrTWpvNUdQWTlpNU9h"
    "NU1sYXZFcWNCK1pyblNCbzd3N2k2QjB0VEQySGNjc21Wc0xjbmZ6cHVjbjFtY01kWUR2K0VhaGUy"
    "Rk4xMmtjN0tPcmhUT0ovT3ZncnlLWTIwYkZub3VsL1p1djMxR2hwTFFpcU1tWjJvOHFDU0NuSjRB"
    "QUFBQUFBQUFBQUJQQVFBQUFDUUNDZUFFQUFFa0FBQUFBQUFBQUFBQUFBQUFBbkplSWc5eG80MGNY"
    "L0dNeVNVOFNVZHVhN0tTdG1SVVp6TlR3bDVqckRCSk05R1JwZXA0a2taRzNDZXR5SGpxS2xxS3lx"
    "anBxV0dTYWVSMnF5T05xdWM1ZUpFUXZMUnRvU1J6WXJqakp6bXBzYzIzUk8yLys0NU4zTWhadUNj"
    "Qllld2ZTNnRzcHV1MWF0eWxyWmtSWlg4M2lweUllZ2RJeUNOOHNqMnh4c1RXZTk3c210VGpWVjNH"
    "eXMzazdIR25PVk9WZFdqajVHZXJMV2U5Y0dISW12U1JSVytsb3FhS2pvcWVLbnA0a3lqaWlicXRh"
    "bklpSFZZMHhSWk1KVzlLdTgxcllsVlBpb0dkMUxMKzYzOFYyRmNhUmROdEpidXUwR0VVWldWU1p0"
    "ZFd2VDRxTmZNVHdsNVYyYzVRbDR1dHd2RmZMWDNPc21xNnFWYzN5eXV6VmVoT1E2V2h5Z2pwL3dE"
    "blQ1VlR3UThVdGxQbTZjdVJONm51ZEl1bHEvNG9TU2hwSE90ZHFYWjFpSjNkeUo1N3VIbVRZVjBx"
    "NW5FR0xxS21XcGZoeU92VTBVVUxJVzRMRXVRSHN0REN1K0UydzViK3lmNlZQR25zdEN6a2JwUHNL"
    "cjVUL1NwN29lc3g3VTh6elZmSmZzWHlOWnRWVVhidk1vNmMvd0JhVjcrZWI5eERWcXJtN015bHB5"
    "L1dqZS9ubS9jUTJmS3JxemR2b3BuN0YrY3V6MlBFa0FHQ05PQUFBQUFBVHdFQUFBQUFBQUFFa0FB"
    "QWtFQUFBQUFBQUFBQUFrZ2tBZ0FBQXVIcVYxUk1YM1QrQS8xR2xQRnc5U3UzV3hiZGY0RC9BRkds"
    "blkzWG85dm9RclE2czgwTWpzNUU1ekVkNS92YXMvaUpQdktiZWlabktuT1lpdktaWGFzL2lKUHZL"
    "YURsWi9XTDgraFYySC9aL3dDUFUrTUFHTU5DU1FBQWNtcmtlODBkYVQ3NWhSN0tXVlZ1TnJSZHRO"
    "SzdheFBNZHdjMjQ4Q0VPMVBVUzA3OE9KMXluT1dGa3JjRjZYb2JNd2pqREQrTGJkMlJacXRIeU5U"
    "T1dtazdtV0xuYndweXBzTzJtcG9LcW1rcHFtR09lQ1Z1cStPUnFPYTVPVkZNVVc2NFZsdHJZcTJn"
    "cVphYXBpWE5ra1R0VnlGN2FOOU4xUE9rZHZ4ZzFzTXZldHI0Mjl5NzV4cWJ1ZERhV2R5aWltVG02"
    "akl1dlF2c1oycnNsOGE0Y1dWTjV3MGthRW9wa2t1V0R2aTVOcXZ0OGp1NVg1dHk3dVpTaTdqUVZs"
    "dXE1S091cHBhYW9qWEo4VXJWYTVQUWJZZ3FvYXFCbFJTenh6UXlKck1ramNqbXVUalJVUFA0MXdo"
    "Wk1XMGl3M2VrUjByVXlpcVk5a3NmTXZDbkl1dysyaHljam5UbktmSXVyUXZzS1MxbnhkQ1hLbTh4"
    "NkQzdWtIUmZmOExMSlZ4eHJjTFlpN0ttRmk1c1R6MjcyOCs0OElyVnl6TVhVVTB0Ty9BbGJjcG9v"
    "cFdTdHdtTGVoeEpJQndPZ0FBQUpCQUFBQUFBQUJKQUFBSklBQUFBQUFBQUFBQUFKYW1ZQkI5dG50"
    "ZHd1MWZGUTIya21xcW1SY214eE56VmVoT1U5cm80MFdYdkZhc3JLbk8yMnBWLzRpVnZkU0o1amVI"
    "bjNHaThKWVRzZUU2SHNXeTBqWWxjbVVzN3Rzc3ZLNTM0SnNMMnpiQ21xN25QNkxkNjdDc3JMVGpw"
    "K2kzSzc5emxkYU9kQ05MUXRpdVdMbFpWMUhmTm9ZM1p4cy9mWHdsNUUyRnZ3UnNwNDJReHNiSEd4"
    "TlZqR05SR3RUaVJFM0g2VDFOTFEwTWxiWFZNVk5UUXByU1N5dVJyV3B6cVVYcE0wMm81MGx1d2Fq"
    "bUp0YSs0U043cGZtMnJ1NTFOVmgwVmtSWFp2TmYzd0tQQnFhOTkrZnlUOThTMDhkNDh3OWc2aVY5"
    "MHFVbHJISm5GUlJLaXl2NS9GVGxVelRwRDBqWDdHRTdvNmlic1MzSXZ4ZEZDNVVaenVYd2w1enlW"
    "WlZWRlpVeVZOVlBKUE5JN1dmSkk1WE9jdktxbjRHUnRDMnA2dTlxZEZ1cjNMNmtzNk9DNVZ5dUpY"
    "YVFBVXhZZ0FBQTlub1ZicjZUN0NuK1ovcFU4WWV5MExPVnVrNndxbmxQOUtrcWg2ekh0VHpPRlQ4"
    "bCt4ZkkxbWplNnlNbzZjMHkwcFh2NTV2M0VOWE5WYzBNcGFkUDFwWHY1NXYzRU5seXE2czNiNktV"
    "RmkvT1haN0hod0FoZ3pUQUVnQWdBQUFBQUFBQUFBQUFBa0FnQUFBQUFBQUFBQUFBQUFBa2dBRWx2"
    "OVMwNVV4WGRjdklQOVJwVUJjWFVzYXJjVzNWWHVhMXZhL05WY3FJaWQyMHM3R1c2dWpYNitoRHRC"
    "TDZaNW9hT1RWVkZVeERlRnp1dFd2SE8vd0M4cHNXN1lrdzVibi83NWZyWkRsd0xVdFZmVWhqZTR2"
    "YkpYMUQyS2l0ZEs5VVZPRkZVdmVWVWpISkZncmV1WDBLeXhHdVJYM3BxOVQ1d1NESGwrUUNTQUFB"
    "QUFFQUFQVzRCeDdmc0lWS2RnVHBOUnVYT1dqbVhPTi9ONHE4cUdrZEgyUHNPWXlwMFpSejlpM0ZF"
    "emZSVHVSSDg3VjhOT2JhWkJQMGdtbGdtWk5ESStPVmk1c2V4eW81cThhS200dUxPdHFlanViZmUz"
    "VjdGZlYyZEZVZExNN1g3bTVGYzFGY3hVUlVWTWxhcWJGVGlWQ3FOSkdpQzAzcFpyaGgzcmRzcjNa"
    "dVdITEtDVmVid0Y1dGg1UFI1cG9xcVYwVkJpeEgxY0hldHJXSm5LeFBQVHdrNWQ1ZlZwcTZDN1cr"
    "S3Z0dFpEV1VzaVp0bGlkbW5NdkV2SXBzbzVxRzE0cmx5L1RTaG4zc3FhQjk2WlBKVEdXSUxIZGJE"
    "Y0hVRjJvWnFTZHU1cjAyT1RqYXU1VTVVT3ROdFlqc05teERiRnQxNm9JNnFEd1ZWTW5NWGphN2Vp"
    "bWZkSldoMjZXRmt0eHNLdnVsdFROem1Jbng4S2NxSjN5Y3FHV3RHd0pxYTk4WFNidlF1NlMxSTVy"
    "bXZ5THVLb0FjMVd1VkZUZHZJTThXcEpBQUFBQUFBQUFBQUFBQUFBQUFBQUFCeWFtZXd0RFJ0b2Z1"
    "K0lWaXVGNVdTMTJ0MjFOWnZ4MHllYTFkeWNxa2ltcFphbCtCRTI5VGxOUEhDM0NldHlIZ01QMks2"
    "Mys0c3Q5b29wYXVvZjRMRTcxT05WM0luS3BvUFJ0b2J0RmxTTzQ0aTYzZExnM0p6WVVUNGlKZWJ3"
    "MTU5aFlHSHNPMmJEZHVTZ3N0REhTdytHNU5yNUY0M08zcWRoY3EyZ3RWcWtyN2xWdzBkSkVtYjVa"
    "WFpKemNxOGlHMHMrd1lhVnFTejVYYmtNNVYycEpNdUJGa1RlcCtrVEVWeUlpSmtteEVSTmlKeUhq"
    "OUpHa1BEK0RZM1F6ekpXM0xMTmxGQzd1azVYcjRLZldWWnBHMDFWbFdzdHV3aXI2T2xYTnI2eHla"
    "VFNKNXFlQW4xbE9UelNUU3ZsbGtmSTk2NXVjNVZWWEx4cXE3emphWEtOc2Q4ZE5sWFhvL0d2eU9s"
    "SFpEbmRLYkltbzlOanZIZC94aFZhOXpxZFdtYXVjVkpGc2lqOUhDdktwNVpkdTNoSUJqWlpYek9W"
    "NzF2VlRReHh0amJndFM1QUFEbWV3QUFBQUFBZXowSzVmQ2ZZYy9LZjZWUEdIc2RDNkt1azZ3b25s"
    "UDlLa3FoNnpIdFR6T0ZUOGwreGZJMXMzTFdNbjZkUDFwWHY1NXYzRU5Yb21Xd3locHkvV2xlL25t"
    "L2NRMlhLbnF6ZHZvcFFXTDg1ZG5zZUlBQmd6VEFBQUFBQUFBQUVnZ0FFa0FBQUFBQUJRQUNjeUFB"
    "QUFBQUFBQVNRQUFTbVl5WExNQWcvZUdkOGJYSXg3MmF5WkxxdVZNMDVjanZNTjRKeFBpREpiVlph"
    "dWRpLzhBTlZtcEduOHk3RDNOdDBGWWlrUnI3bGNyZlJJdTlyVldWeWVyWVRhZXpxcWZMRXhWL2Ra"
    "SGxxNElzajNJVktxNnk3RVFoV3FuQWFDdGVnaXliT3o3OVhTdTRldFJOWW4xNW5ldDBJWUlaRms1"
    "OXprZHhyVUluMklXQ2NuSzVjNkluNUlpMnRUSm1WVi9CbURrQzh4cFNYUWhnMTZxakpibkZ5cE1p"
    "L2FoOFZ3MEEyWjBhclFZaXJZbmNVMExYcDlXUWZ5Y3JtNkVYOGh0clV6dEsrQm5oQ0MxcnZvUHhO"
    "VHE1YmRXVU53YWk3R281WTNLbk11ejZ6dytJY0pZanNIOTcyYXJwVzhFam1ac1grWk5oWFQyZlZV"
    "L3pHS243ckpjVlhETC9SeUtkRVFUa3ZFT0Voa2dna2dBQUFBRXRYSmN6MEdEc1gzekNkZjJYWnEx"
    "OE9hL0dRdTdxS1ZPSnpmeDNubmdlNDVIeHVSekZ1VTh2WTE2WUxrdlExTG8rMHMyTEU2c3BhOVdX"
    "cTV1MkpGSTc0cVJmTWN2MktlL2tjcmt5UlZRdzRpcWk3Q3p0R21seTY0YzYzUVhocjdwYTAySWpu"
    "ZkhRcDVybDNweUthK3plVXVabFY0KzZGQldXT3Y5NFBEMkxZeDVvcnNPS0k1S3FCcmJaZEZUTktp"
    "SnZjU0w1N2VIblRhWjZ4bmcyL1lUck9zWGFpY3lOeS9GMURPNmlrVGtkK0M3VFdtRjcvWjhVVzlL"
    "K3lWc2RWRjRiVTJQalhpYzNlaW4zWEtqbzYrZ2xvYmhTdzFkTkltVDRwV281cWxoWDJOVFY2YzdF"
    "dHpsMHBtVWpVMW9UVXE0RDhxYWx6b1ljVk1sQ2wxNlJOQzBrYXlWK0VIT21qMnVkUVNPN3RQM0hj"
    "UE11MHBtcnBhaWtxSDA5VkRKRE5HdXErTjdWYTVxOFNvcGlxeXo1Nk4yREszODZGTkZUMVVWUTI5"
    "aW40Z0FoRWdBQUFBQUFBQUFBSEtPTjhqMnNZMXpuT1hKcUltYXF2RWlBSEU3dkNlRjcxaWk0SlJX"
    "ZWlmTzdQdTNyc2pqVGpjN2NoWldqYlFuWDNKSXJqaXR6N2ZScms1dEszKzNsVGw4UlByTDJ0Tm90"
    "dG1vbzdkYXFTS2pwR2JvNDI1WnJ4cXU5VjVWTkhadkorV291Zk4wVzcxOWlvckxXamg2TWVWZHg0"
    "clJ6b21zV0dHUjExd1NPNjNWTnFTUGI4VkV2bU5YZXZLcFk5T2l2azI1dWNwOGQrdTFxc0ZwZmNi"
    "eld3MGRNMU8rZXUxeThUVTNxdk1aNDBqNlpicGQxbXQySE91V3kzdXphNlhQS2VaT1ZmQlRrVGFh"
    "U2Fxb3JKaXdHNUYxSm5YOTFsT3lHb3JuNFMrT2d0YlNacFF3L2hQcmxKVHZaZExxaVpKVHhPN2lO"
    "ZjhBRWNtN21UYVp4eG5qSy80dHJ1eWJ6V3VrYTFmaW9HZHpGRW5tdC9IZWRBOTZ2VlZjcXFxcm1x"
    "cnduQXh0b1d2UFdyY3EzTjFlK3MwTkpRUlUrVk1xNnlWMmtBRlVUZ0NTRUFBQUFBQUFBQUFCN0xR"
    "cnMwbjJGZjhBTS8wcWVOUFo2RmYxbjJIK0ovcFVsVVBXWTlxZVp3cXZrdjJMNUdzM0wzUmsvVGor"
    "dEs5L1BOKzZockJFemNaUTA1ZnJTdmZ6emZ1b2JQbFQxWnUzMFV6OWkvT1haN0hpQUFZSTA0QUFB"
    "QUFCSUcwQUFBQUVBQUFBQUFBQUFBQUFBQUFBRWdFRW9tWjJHSHJOY3I5ZFliWmFxU1NxcVpWN2xq"
    "VTNKd3FxOENKeG1rZEcraU96WWJqaXI3czJLNlhkTW5adVRPR0ZmTlJlK1hsVXNiUHN1ZXVkMEV1"
    "VFhvSWxWV3gweWRMUHFLbHdIb2p4SmlTS090cVdKYXJjN2FrMVExZGVSUE1adlhuWEpDNThJYUxz"
    "SlllVmtyYUR0alZOMjlrVmlJN0plUnZlcDlaNy91bkp0emN1N0k4emkvSGVGY0p4dWJkcmkxOVhs"
    "c3BLZjR5VmVkRTJOOUpzNmV5Nkd6MlljbHlxbWxUUFMxMVRWT3dXNXRTSG9FZWpHSkdtU05UWWlJ"
    "bVNKNkEyUFhUV1ZNazQxMklaNnhWcDF2RlU1OFdIN2ZCYll1Q1diNDJWZjZVK3NyaTlZdHhKZVhx"
    "NjUzdXZxTS9CZE1xTjlsTmh3cU9VMU5Ga2lSWGJrL2Z3ZEliSG1mbGV0eHJhNTM3RDF0VmV5Nzli"
    "WUhKdmE2b2Jtbm9RNmxOSXVDR3UxWDRvdDZjeXVYOERJeXZSZHFwbXZHcHhWVkt4M0t1ZGY2c1Q5"
    "OENhbGlSNlhLYkFacEF3TkozbUtiYm55dVZQdFE3TzNZZ3NkeFJFb3IxYnA4OWlJeW9ibjZzekZx"
    "T1hjbzFsUmMwWEplTkQ2M2xYTW45bUlIV0pHdVp5bTV1eDNJblhOWFp4OEJ4bDFaWVZoa2ExOGJ0"
    "aXNjbWFMNkZNZDJMR3VLTEdxZHJMN1hRTlJjOVRycXVZdk8xYzBMRXd2cDB1Y01ySXNSVzZHdGp6"
    "N3FhbStMa1QwZDZ2MUZuVDhwYVdWYnBVVnU5UDM4RUdheDVtWldaU3hzVmFJOElYOWo1WWFaYlJX"
    "THVtcFV5YXE4ck55K2pJb3pIK2pMRVdGSE9uZkYyZmIwM1ZWTzFWUkU4NXU5djJHbGNKNHh3eGlt"
    "blIxbXVrY2syV2JxYVR1Sm0veXJ2OUIyeXRhNVZSVVJVVk1sUlUyS25FZHFpeUtLdlpoeDVGWFNo"
    "NGl0Q29wWFlMOHYwVXc1a3UvSWcwcnBLME9XdTh4VFhMRFNSMjY1YlhMVDdvSjE1UEVYNmpPbDFv"
    "S3kyVjh0RFgwMGxOVXhPMVpJNUc1SzFURjE5bXpVVHJwRXlhRjBHaXBheU9wYmUzUHFQbEFCWGtv"
    "QUFBSEpEaVNBZGxZcjVkTERjV1hDMFZzMUhVczNQamRsbnlLbTVVNUZMMzBmYVo2Rzd1aW9NVDli"
    "dDlZdVRVcW1wbERJdm5lSXYxR2RWSlJTd29MVG5vblh4cmsxYUNKVlVjVlNuVFRMck56TlJqbU5r"
    "WTVyMnVUTnIycm1pcHhvdkNlY3h0Z1REMk1hZFV1dE1zZFcxTW82eUhKSlc4NitFbklwblhSenBL"
    "ditFWHNwMlNMWFd6UHU2T1oyeE9WaTcycjlSb3ZCbU84TjR0cFVXMTFmVzZ0RzV5VWMzY3l0NWs4"
    "Sk9WRGEwbHFVdHBzNXA2WlYwTDZHZG5vcDZKMkczTnJRempwRzBiWHpCOHpwcEdkbTIxVjdpcmhi"
    "c1RrZW5ncjlSNG5JM0JKRXlacm1TTWE5amsxWHRjbWFPVGlWQ3E5SWVoZTEzT09Tdnd1NWx2cmRy"
    "bHBYTDhSSXZKNGkvVVU5cGNtbk02ZE5sVFY3RmhSMnVqdWpOaytwbk1nN0MrMmE1Mk80UG9MclJU"
    "VWxRemV5UnVXZktpN2xUbFErQXlqbXVZdUM1TGxMeEZSeVhvUUFTaDVQcEJPV2U0L2FrcEtpcnFZ"
    "NmFsaGtubWtYVlpIRzFYT2N2RWlJWFhvMzBLdVZZN2hqSFdZM1k1dHZqZGs1Zm5ISnU1a0psSFFU"
    "MWo4R0pQem9RajFGVkhUdHdwRkszd0RnVy9ZeHJPdDJ5bTFLWnEvRzFjdmN4UituaFhrUTBSZ0xS"
    "bFljSWFsUkUzdGhjc3U2cTVtcDNLK1kzd2VmZWUxb0tPa3BLT0tqb2FhS2xwNGt5amhpYnF0YW5N"
    "ZFhqSEV0bHdwUWRsM3V0WkFpcDhYRW0yU1ZlSnJlSG4zRzJvYkhwYUJ2T3lxaXVUU3VaTmhuS20w"
    "SnFwY0JpWEpxVFNkNHhybGFybFhOZDZxcFZta2pTN1o4T09sb2JOMXE3WE52Y3FxTG5CQ3ZLcWQ4"
    "dkloVitrYlM3ZmNUTWt0OUFyclhhbDJMRkc3NHlWUFBkK0NiQ3RGWE1yTFI1UnJsanB2SDJKZEpZ"
    "NlpIVGVIdWR4aW5FdDV4TmNYVjE1cjVhcVh3VVZjbU1UaWEzY2lIVEFHU2U5MGpsYzViMVV2bXRh"
    "eE1GcVhJQUFlVDBBQUFBQUFBU1FBQVNRQUFBQUQyV2hiYnBPc1A4QUUvMHFlTlBaYUZWMWRKOWhW"
    "ZktmNlZKVkQxbVBhbm1jS3I1TDlpK1JyUnZjcVpRMDUvclN2Znp6ZnVJYXVjdWJ0aGxEVGordEc5"
    "L1BOKzZocytWWFZtN2ZSVFAyTDg1ZG5xaDRrQUdDTk9BQUFTUUFBQUFBQUFBQ1NBQUFBQUFBQUFB"
    "QUFBQUR1OEdZYXVlS3I1RGFyWEZyU3ZYTjhqdThpWnd1Y3ZBaUh4V0sxMXQ2dTFOYTdmQXMxVlV5"
    "SXlOaWNhOEs4U0p2VlRYV2p2Qk52d1hZR1VOSXJaYXVSRWRWMU9XMlYvRW5tcHdJVzlrV1c2dWt2"
    "ZGthbWYySUZmV3BUTXlaWExtOXpsZ1BBOW93YmFFcExhMUpLbDZKMlRWdVR1NWwvQnZFaDIxMHVs"
    "QlpiZkxjTHRWeFVsSkNtYnBKRnlUbVRqWGtRK2JGR0piWGhXelRYVzd6S3lGbXhqRzkvSy9nYTFP"
    "RmZzTXE2U2NjM2JHdDJXcHJYOVpwSTFYc2FrWXZjUkorTHVOVFcxMW93MlhFa1VhWmRDZXEvdVVv"
    "YVdrbHJYNGJseWFWUFo2U2ROVjB1cnBiZmhqcmxzdDY5eXMrNmVWT2Z3RTVFMmxSeVN2a2U1NzNP"
    "Yzl5NXVjNWMxVmVWVDh3WVdxckpxcCtGS3Q1cDRLZU9CdUN4Q2M4eUNTQ0tkZ0FBQUNTQUFTaTVi"
    "aUFBZnRUMUUxUE15ZUNWOFVyRnphOWpsYTVxOGFLaGN1akxUUFBTdmp0Mkw5ZXFwdTlaWE5UNDJQ"
    "OTlQQ1RsMzg1U2h5UnlvUzZTdW1wSDRVUzNmVFFwSG5wbzZodHowTncwMVZTVnRKRlYwTlRGVTAw"
    "emRhT1dOMmJYSnpubE5JbUFMWmpXM3F5ZEcwMXlqYXZZMVlpYlVYeFhjYmZzNERQZWpUU0JkTUcx"
    "Nk5hNTFUYTVIZjd4U09kc1hqY3p4WGZid21xTU5YZTMzNnpRWGExVkRhaWxtVE5yazN0WGhhNU9C"
    "VTRqZVVWb1U5cXdMRzlNdWxQVlAzSVptcHBacUtWSHRYSm9VeHhpZXhYTERsM250TjJwblU5VkN1"
    "MUYzT1RnYzFlRkY0enFqVytsM0JWTGpXeUpHaU1pdXRNaXJTVHJzei9BTU55K0t2MUtaUXVOSFUy"
    "K3Rtb3F5RjhOUkM5V1NSdlRKV3VUZWhqcldzdDlESjlxNWw5RFFVTmEycFo5VXpuemdBcVNjQUFB"
    "QUNRQ1VYSTUwMVJQVFRzbnA1WHd5c1hXWTlqbGE1cThhS2grUUNMY3Q2QmNwZVdqWFRXNkZzZHR4"
    "Z3gwMGV4cmJoRzN1Mi9PTjRlZE5wZDFGWFVOd3BJNnkzVmNOWFRTcG15V0oyczFmOEE3eEdJR3Fx"
    "YmowR0M4WDMzQ2RlbFZhS3h6R3F1Y2tEKzZpbFRpYzM4ZDVwck41UlNRWE1uNlRkZW5pVTFaWkxK"
    "T2xGa1hWbzRHc2NSNGJzMkpiZXRGZTZHT3BpOEZ5N0h4cnh0ZHZSVFAya25SRGRyQXNsZFpGa3V0"
    "dFROVlJyZmpvazg1cWQ4bktoYk9BZEsxZ3hVa2RIVUsyMTNSMnhZSlg5eEl2bU8vQmRwNzF6ZFJk"
    "dXhUUnpVZEZhMGVHaTVkYVovMzZLVk1WUlVVTDhGZkJmM3lNTlpLanNsVGFtL005bG8rMGRYL0dj"
    "NlBvNE94cmUxY3BLMlpGUmljamZHWGtRME5ldEhPRUx4ZFczU3RzMFRxaEYxbmFqbFkyUmZPYW14"
    "VDFOS3lPbGdqcDRJMlJReHQxV1J4dFJyV3B4SWliaW5wdVN5cElxek92YW1yVDdFK2EyK2hkRzNM"
    "OVR6MkFNRFdIQmxPaVcrbjY5V3VUS1d0bVJGa2R6ZUtuSWg2bVpHSkcrWnptc1l4Tlp6M0xralU0"
    "MVZkeDV6SE9OOE80Um9sa3V0VHJWVG01eFVjU29zc25vOEZPVlRPR2tMU1ppREY3blU4c3ZZVnN6"
    "N21qZ2NxTlhsZXU5eS9WeUZuVldsU1dZem0ySmxUUW5xUW9LT2VzZGhPWEpyVXRIU0hwcW83VTZX"
    "MzRVU091cTB6YTZzZW1jTWErYW5ocnk3dWNvUytYZTQzdTRTWEM2MWsxWFZTcm02U1IyYTh5Y1Nj"
    "aUh3dTJybVFZdXV0S2V0ZGZJdVRWb05IVFVjVk1sekV5NndBQ3ZKUUFBQUFKQUlBQUFBQUFBQUJL"
    "RUFBQUFBQTlob2FSVjBtV0hMeW4rbFR4NTdMUXIrcyt3NStVLzBxU3FIck1lMVBNNFZYeVg3Rjhq"
    "V0RkaTdUS21uTDlhTjcrZWI5eERWeXBtN1laUTA1ZnJTdmZ6emZ1SWJQbFYxWnUzMFV6OWkvT1ha"
    "N0hpU1NBWUkwNEFKQUlKQkFBSklBQUFBQkpCSUFJQUFBSklBQUFBQUpSTTFJUGJhR2NLSml6R2xQ"
    "VFZEVldncGs3SXExNDJJdXh2OHk1SjZ6ckJDNmVSc2JNNm5PV1JzVEZlN01oYi9BRlBtQlVzMWli"
    "aVM0UmYrcFY3UGlHdVRiREN2NHUzOHhadHh1TkxhYmZVWEM0ek5ncGFkaXlTdmR3SW40OEdSOVRV"
    "V05VUnFaTjNJaUpzUk9CRFBmVkpZMTdQdWFZVXQwbis2MGJrZFdPYXY5cE53TjVtL2J6SDZGTEpG"
    "WkZGY21qTjlWTW5HeDlmVTNyK2ZvaDRYU2pqV3N4cGlGOWJKclEwVVNxeWtwODlrYk9OZk9YZXFu"
    "a1F1MEg1N05NK1o2eVBXOVZOYkhHMk5xTmFtUkFBRGtld0FBQVNDQUFDU0FBQ1NBQ1NBQUNVM251"
    "OUVXUGFuQlY3K05jK1cwMVNvMnJnUmM4dUtScWVNbjFvZURKelhNN1FUdnA1RWtZdHlvYzVZbXlz"
    "VmpzeW0zWUtxbnI2YUtxcFpXelFTc1I4VWpWelJ6VjNLaFVmVkRZRzdNb1Z4ZmJvYzU2ZHFOcjJO"
    "VGErUGNrbk9tNWVRK0RxYXNXcTZkMkVLK1hOSFp5MERuTHVYZTZQOFU5SmVkU3lKOE1rRXpHeVF5"
    "dFZrakZUTkhOWFlxS2ZvaU9pdGlodTE3bC9keGs3cEtDcDJiMC9kNWhwMlNMc0lQVWFUc012d3Jq"
    "Q3N0YUl2WSt0MTJtY3ZoUk8ydDlXNzBIbHo4NW1pZERJc2I4NlpEV3h2U1JxT2JtVUFBNW5zQUFB"
    "QUFBa0VBQTVNZHE3YzlwWm1qelM5ZXJBa2RCZUZrdXR0YnNSSHUrT2lUelhMdlRrVXJFbENSVFZj"
    "MUsvRGlkY3B5bWdqbWJndlM4MXJRNlZNQVZORWs2NGdaVHVWTTFqbWhlajA1TWtRcjdTRHB1YXNi"
    "NkRCMFRtNnlaT3I1MlpPVDl4aTd1ZGZVVVlqbFRabVFxNTdTMm41UjFjck1CTGsrcVp5QkZaTURI"
    "WVMzcnRQM3JxdXByS3VTcXFwNVo1cEZ6ZkpJNVhPY3ZLcW40S1FDaVZWVmIxTFJFdXlJQUNUNENB"
    "QUFBQUFBQUFBQUFDU0NRQ0FBQUFBQUFBQUQyZWhWTmJTZFlrL3pDL2RVOFllejBLTHE2VDdDdjhB"
    "bUYrNnBLb2VzeDdVOHpoVmZKZnNYeU5aSjNMa1JUS09uTmM5S1Y3K2ViOXhEVnFkMHVabEhUaW1X"
    "bEc5L1BOKzRocytWUFZtN2ZSVFAyTDg1ZG5zZUpBQmdqVGdBa0FnQUFFa0FBQUFBRWtBQUFsQ0FB"
    "U1FBQUFTUUFjbUptdVNtbnVwNXcybG53SzI1eU0xYXE2djY4dWFiVWlUWXhQdFgwbWJyQmI1YnJl"
    "cUsyd29xeVZVN0lrUlBPWEkyelFRUTAxREJSd0lqWXFlTnNURVRnYTFNayt3MVBKaWx3cFhUci9u"
    "SjQvdThwTGFud1dKRW1uME9uMGhZa2l3dmd1NFhsVlRyOFROU25hdmhTdTJOOVcvMEdOS21XV2Vv"
    "a21tZXNrc2psYzk2cm1ybFZjMVZTNnVxbXZqblhLMjRiaWYzRUVmWlU2Snd2ZHNibnpKbjZ5a0ZJ"
    "dktLcjU2cDV0TXpmUFNkYklnNXVIRFhPNEFBb0MyQUFBQUFBQUpJQUFBQUFBQUpJQUFBQUFQdHRG"
    "ZlUyeTQwMXdvM3JIVTA4clpZM0p3S2k1bXhNSjN5REVtSGFHOVUrU01xb2tjNXFMM2o5em0raGN6"
    "RjZLWHQxTVY5YytudVdIWkhacEdxVlVDTHdJdXg2ZllwcGVUTllzVlJ6SzVuZVpUV3pCaHhjNG1k"
    "dmtkdDFTbGhTNDRZcDc1REhuUGJuNmtxb20xWVg5RHN2V1p6eU5zM2EyUTNhMFZ0c3FHb3JLdUI4"
    "SzU4R2FiRjllUmk2NDA4bEhWelVrcVpTUXlPamVuSzFjbCt3OWNxS1ZJNTJ5dC93QmVhY0Q1WXN5"
    "dWlWaTZQVStZQUdZTG9Fa0FBQUVnRUFBQUVxUUFBQUFBQUFBQUFBQVNBUUFBQUFBQUFBQUNTQUFB"
    "QUFBQUFBQUFlejBLN2RKOWlUL01yOTFUeGg3UFFxaS9DZFlzdktGKzZwS29lc3g3VTh6aFZmSmZz"
    "WHlOWTVaTzJHVXRPWDYwYjM4ODM3aUdyb2RxN1RLT25QOEFXbmZQbm0vY1EyZktycXpkdm9wbjdG"
    "K2N1ejJQRUVrQXdScHlRUUFBQVNBUUFBQUFBQUFBQUFTQVFBQUFBQUN5ZXAzdFBiRFNMRFVPYnJN"
    "b1lIMUg4MldxMzYxTlBVdWVzamVOU2pPcFNwMjlrWDJ0YzNhaklvVVhuVlZWUHFMcXVzeTBsdXJL"
    "dE5uV1lKSlBVMVZQMFBrOHhJNkRDWFRldnA2R1R0Wnl2cWxUVmNucjZtU2RLdDJkZXNmM212Vnlx"
    "eDFVNk9QYnVhenVVK3c4dWZwUEs2YVY4amx6Yzl5dVZlVlZ6UHpNQk5Jc3NqbnJwVzgxTWJFWXhH"
    "cG9CSkFPWjdKSUFBQUFBQUFBQUFBQkpBQUpJQUFBQUFCN2pRaGMrMVdrbTB5dWRxeDFFaTAwbktq"
    "MHkrM0k4T2ZaYWFsMUpjcVdwWXVUNFptU05YbFJ5S2Q2V1ZZcG12VFFxSEtabk9SdVpyUTIzSm0x"
    "MmFiMFV5ZnB3dDNhM1NYZDQydDFXVHlKVU0yY0QwUmZ0ek5YUnU2NUF5YmVqMm85UFNtZjRtZWVx"
    "aHBkVEZ0dXJFUmY5NG9VYXE4YXRjcWZpYm5sTEdqNkpIYWxUMk16WThpcFVYYTBVcUFFN2lEOC9O"
    "V0FBQUFBQUFBQUFBQUFTUUFBQUFDU0FBQ1NBQUFDUUNBQUFBQ1FDQUNlQUFnQUFBQUFBRWtBQTly"
    "b1IyNlViRi9FTDkxVHhSN0xRdkxGQnBOc2NrOGpJMkpVYlhQY2lJbWJWNFZKVkQxbVBhbm1jS3I1"
    "TDlpK1JyTi9jTHNNbjZiMTF0S0Y3WC9HVDdxR3NjdGQyUmxEVGUzTFNqZkU0cGsrNmhzdVZQVlc3"
    "ZlJTZ3NYNXk3UFk4UUNTREJtbUFKSUFBQUFBQUFBQUFKSUpBQkFCSUJBQklCQkpCS2J3RFFYVXRS"
    "cjJndlVpY05YR24vZ3BadU9KbGl3VmUzb3UxS0dYN3FsWjlTeE9uYUcrUTVwck5xbzNaY2l0VlB3"
    "TEx4eEFzK0M3M0dtOTFCTGw3S242UFpuL0FPVzI3VXZxWkNzNjY3YW5vWXhWTWlDVlVnL09EWGdB"
    "QUFBQUFFa0FBQUFFa0FBQUFBQW5ZUUFBQUFBU216YWhCTFVWeTVKd2dHMnNQU0xOWUxjOWQ3cVNK"
    "ZjhBd1FwcnFySVVZN0Q4dkRxek4rdHBkTmhpN0hzZEJFdTlsTEUzMU1RcGZxclptdW13OUQvaHpQ"
    "WDFvaCtpVzJ2L0FOYzc4ZWFHUnN6cmJmejVLVVN1MVNDWFpaN0NEODdOY0FBQUFBQUFTUUFBQUFT"
    "UUNRQ0FBQUNTQUFBQUFPQUFBQUFBQUFBQUFBQUFrQWdBQUFFb2lyd0hxOUcrQ0xyalc3OWlVVGVz"
    "MHNXUzFOVzlPNGliK0x1SkR3K1JzYlZjNWJrUThTU05pYXIzcmNpSGxXb3ZGc0M1bzQxZmF0RVdC"
    "YUNrYlR5V2pzOStXVDU2aVYyczVlUEpGUkVLNzB2NkhtV3Vra3ZtRW9wcGFXTk5hcG8xVlh2aVR4"
    "bUx2VnZHbTlDdmh0V0NSK0JsVGFWa05zMDhzbUJsVDZxZFZvaTByVmRncUlyWGlHV1dydExsUnJa"
    "WGQxSlRjcWNiZVRnNER6T21TcXA2elNSZWFtbG1aTkJMSzEwY2pGemE1dXFtU29wNDlkYmNRdWZD"
    "YUdTMEpaYWRJSkZ2UkZ2UmZRbXNwV1J6TEszSmVoQUFJSkpBQklBSUJJQkFBQUpCQUFBQUFBQUFB"
    "QUFKSUFBTHI2bGVyUnQwdmRDN2ZKVHh6Ti9sZGt2Mmw2MXNDMWRIUFNvbWFUUlBqOWJWUXk5b0N1"
    "U1cvU1hiMlBkcXgxalgwcnR1enVrMmZXaUdyRy9FcWlydlEvUXVUc3FTVU9CcVZVOWZVeWRyTVZs"
    "VGhhN2w5UFF3M1cwN3FhcG1nZW1Ub3BITVhuUlZUOEQ4RDJtbWkwOXFOSTEzZ1l6VWlsbDdJaVJF"
    "MmFzaWEzMjVuaXpCMUVTd3l1alhRcW9haUtSSkdJOU5LQUFrNG5RZ0FBRThoQUFBQUFBQUFBQVVB"
    "QUFBQUFBQSsrd1VqcTI4MFZJeE0zVDFFY2FKenVSRDRDd05BTnE3YTZTcmVybTV4VWFPcXBObXp1"
    "VTJmV3FFaWtpV2Fka2FhVlE1VHljM0c1K3BEVkxWUnVVZkExTlZQUnNNNTlWRlZwTGpXaW8ycnNw"
    "cUZxcnlLNXlyMEdpSkVYUFp3cVpKMHczUkx2cEZ2RlUxeU9qWlAxaGlwNHJFMWZ3VTIvS2FSR1Vh"
    "TTFxaG1yR1lycWpDMUllUUFCZ0RWQUFBQUFBQUFBQWtnQUFBQUFrZ2tBRUFBQUFBQUFBQUVnQWdB"
    "a0FnSHA5RytENjdHbUltMnVra1NDTmpldVZFN201cEV4T0hMaFZkeUlYWkwxUDJIWDB6V3dYKzVS"
    "ekltMTdvbU9hdm80Q0hQWFF3T3dIcmxJTlJhTlBUdndIcmxNMkVwdkx5citwNHVLT1ZhUEUxRkkz"
    "Z1NXQnpGK3JNNjl2VS93Q0pOZkoxNXRLTjQ4M3IrQjhTMGFaZjlubExWcEYvMzVsTzVLVHFxWDFa"
    "dXA4ZHJJdDJ4TkhxSXUxdExUcXFxbk83b0xJd3Jvd3dWaHg3WnFhMXBXVlRkcVQxaTljY2k4YUp1"
    "VDFIQ1cxb0dKMGNwd210cW1ZblE2U2xEYU1kRTk2eFBMSFczSmtscnRHZWF6U055a21UaVkxZnRY"
    "WWFXc05rdGxodE1OcnMxSXltcFlrMk5idmN2QzV5OEtyeG5hdWljN2FpS3ZBaUlWbnBPMHRXakNi"
    "SnJmYlZqdVY1UkZicU5YT0tCZU42cHZYelU5SlR5enoxejhGRXlhaWdtcUttMFpFYWlmaE14NnUv"
    "WXFzRmdyYVNpdkYwZ3BLaXJkcXdzZXUzblh4VTVWTzlpUlZWSEl2S2lwdVZERDk5dTFmZmJwUGM3"
    "cFZQcWF1ZDJzOTcvc1RpUk9Jcy9SRnBocWNPeHgyVEVTeVZscFR1WXBrN3FXbVQrcHZKdlRnSk0x"
    "a09iSGhNVzlkUEFtVDJHOWtTT1l0N3RLZXg3RFMxb2JwN3ErYTlZVFpGVFZ6czNUVVM5ekhNdkNy"
    "RjhGM0p1WGtNODNTM1Yxc3JYMGR3cEpxV29ZdVRvNVdLMXllczI3YTYraXZGREhYMjJxaXE2U1ZN"
    "MlN4T3phdlF2SXArZDl3M1k4UVVuWTE4dGROWE15eWFzamU3Yis2NU5xSE9sdFNTRG9TSmVtOURu"
    "UjJ2TFQvODVVdlJQRkREdXFwQzdEU3VJOUFXSGFsWFBzdDRyYmU1VTJSek5TWmlMejdGUElUOVQ1"
    "aUZIZkVYMjF5dDQzSTlxL1lXN0xUcG5mNnUybDVIYTlJOVA3WGJTbUNjaTU0ZXA2eEVxL0hYMjFS"
    "cDV1dTc4RHU3VjFQZE1tcXR6eE85M2pOcDZaRXo5TGxQVHJTcGsvMTVuMTFyVWpmOStabndGeGFX"
    "TkRTWVlzTWw4c3R5bXJxYUJVN0lobVlpUFkxZG1zaXBzVk05NVR5N0Z5SkVFN0oyNFRGSlZQVXgx"
    "RE1PTmIwQkFCMk80QklBSUFBQUJKQUFCSkFBQUFCOVZ0cTVhQ3ZwNnlCVmJMVHl0bFl2SzFjME5w"
    "Mlc1UlhxMFVkemdWRmpxb0dTcGw1eVpxbnJ6UXhHbTgwbjFNMkkyVitGcWpEMDcwN0p0ejllTE5k"
    "cXd1WDhIZmFhYmt6VjgzTzZKZjhBV2JhbkFwYlpndzQwa1RSNUhXZFUvaHpybHZ0MkpvR1pyQ3ZZ"
    "dFNxZUt1MWlyNmMwOUpuOTI4MnZpaTF3WDNEOWRaYXJMck5aQ3NlZml1OEYzb1hKVEd0NnRsWGFi"
    "clZXMnRqVmxUVFN1amthdkdpL1l1OCtjcGFKWXAwbVJNanZNOVdQVUkrTG0xenA1SHdna2d6UmNB"
    "QUFBQUFBQUFFa0FrQWdBQUFFa0FBQUFFb21lNDBQMU05aGRSWWZyTC9OSHF5WEI2UlE1cC95Mkx0"
    "WDB1K3dvL0I5anFzUjRpb3JOUnBuTFZTb3hWeTd4dmhPWGtSTTFOajJ1aHBiWGJhVzEwVEVaVFVz"
    "VFlva3k0RVRmNmQvcE5SeVpvdWNtV2R5Wkc1dHYvaFMyelVZTWFSSm5YeVBqeGZkNHJIaFc1WGVW"
    "VVRzYW5jNW1mQy9MSnFldFVNWVZEM3lUUGxrY3JudmNybkt2Q3E3Vkw0NnAzRVhXYVdod3hUeWQx"
    "S3FWVlVpTHVhbXhqVit0U2hITG1weTVTMWFTMUtSTnpOODEvVVBkandjM0VyMXp1OGdRQVp3dHdB"
    "QUFDU0FBQUFBQUFBQ1NBQUFBQUFBQUFTQUNBQUFFQUFCS2J5Q2N0Z0JlL1VsTWE2NFlpWGg3SGgr"
    "K3BmVTcyVThUNXBaR3h4UnRWNzN1WEpHdFJNMVZlUW9EcVNuSzI3WWg0bHBvZnZxWGxqQnlmb2Jl"
    "M2Y5dm4rNHBrN1RTK3JWTm5rWXExbTMxcmsyZVNDbXZ0aXEySXRMZkxaT2prelRVcW1MbjlaOVNU"
    "VXVXdDJaU1pjZlgyZEpoSlZYVzJmVWZvazcwVExYZjdTazViRGJvZnVMSmVUNmFIN3VKdHl2djln"
    "b0dxNnN2dHJnUkV6WFdxbVorcEZQRTRnMHo0SnRqWEpUVmM5MW1UY3lsanlhdjh6c2tNcXVjcXV6"
    "KzBoVlZUckhZc1RmN0txN2pySFlNVGY3dVZkeGFHT3ROT0o4UXhTVU51VkxMYjM3RlpUdVZaWHA1"
    "ejkvb1RJckNSeXVjcmxWVlZkcXF2Q2NRV2tVTElrdVlseGNRMDhjRGNHTkxpU0FTZFRzZWd3Ymkr"
    "LzRTck95ckpjWktkVlh1NGw3cUtUOTVxN0ZMb3cxMVFkRFVOWkZpU3pTVXo5enFpalhXWnpxeGRx"
    "ZWhUT3hLRVdlaWhueXZUTHJJZFJRUVZHVjdjdXZTYk5zV2tIQlY1UnZZbUphQnJsOENvZjFweWVo"
    "MlI2Q09zdDByZGFDNVVNcWNiS2xpL2lZVVJ5Y0tJY216T2FtVFhLbk11Uld2c1JpL3dCWEZXK3dH"
    "TC9WKzQzVXRkUU1UT1d2b28wNDNWREUvRTQwdGRiNng4cmFDdnBhdFlza2s2eE1qOVRQZG5sdU1L"
    "T2U1M2ZPY3ZPcG9QcVMxVHRkaUJObjlyRDlqaUxWV1dsUEVzbUZmY1E2eXlFcG9Wa3dyN3ZvV1hw"
    "UXlkbzR4RWkrUVA4QXdNWXYzbXpOS21md2M0aHk4aGYrQmpKM2ZFeXhmbHUya3prLzh0KzBnQUYw"
    "YUFBQUFrZ0FBQUFBQUFBQUFBazlCbyt4TFVZVnhWU1hlSE56R08xSjQwWHY0bDJPVDhlZER6eEti"
    "ejNGSTZKNlBhdHlvZVhzUjdWYTdNcHQ2M1ZNRmRSUVZsTElrdFBNeEpJM3B1YzFVelJTcHVxTXdW"
    "MmJSSmk2MlJaMU5PeEdWekdwdGZHbTZUblRjdkp6SFhkVGpqaHNjaVlPdWsyVEhxcnJmSTlkenQ2"
    "eGVuZW5xTHluaVkvV2plMXIyT1JXdmFxWm81RjNvcCtqTmREYkZGY3VuY3Y3dU1pcVNXZlVmdVZE"
    "REs3RklMTzAzYU9wTUtYRmJyYTRuUHNsVTd1TXR2WXoxOEJlVGlYMEZZbjU5VlUwbE5Lc2NpWlVO"
    "WERNMlppUGJtQUFJNTFBQklCQUFBSkFJQUFBQUFBQUJLYlNFMmxzNkROSFRyNVhSWWd2VUNwYVlI"
    "NjBNYmt5N0tlbjlDY1BIdUpOSlNTVlVxUlJwbFU0enpzZ1lyM251dXA0d1RKWTdXdUk3akRxVjll"
    "ektCamsyeFE4ZklydnNMS3hCWDB0bnRWVmRhMlJJNmFtaldTUjNHaWNDY3Fyc1BzMWwxc2tieUlp"
    "SVo3Nm9qSHJiclYvb3JhNWtkUlVyOWFya2F1YVN5cDRLY2pmdDVqZnpTUldQUm9qZEdiNnFaYU5y"
    "N1FxTXY4QTRoV0dMcjVWWWp4RFczaXNWZXUxTWl1Uk0rOGI0TFU1RVRKRHFTU0Q4NWU5ejNLNTJk"
    "VFd0YWpVUnFaa0FBUEo2QUFBQUFBQUFBQUFBQUo0U0FBQ1NBQUFBQ1NBQUFBQUFBQUFTbThnQUY3"
    "ZFNXeEZ1T0luSjVQRDk5UzU4YXVWTUczdFArM3pmY1VwYnFTbjZ0enhDaTdscDRmdnFYVmpWRVhC"
    "bDhYL0FMZlA5eFRLV2oxM3c5REdXcDE1Zng1SVlqZHU5QnhPVGppYXMyWUFBQUFBQUFBQVFrZzdQ"
    "RDFpdTkvcTFwYlBiYW11bGFtYm13c3oxVTVWM0lmSE9ScVhxZkhPUnFYdVc1RHJBZGpmYkxkTEpY"
    "T29yclFUMFZRaVo5Ym1aa3VYR25HaDF3UlVjbDZCcmtjbDZMZWh5YWhmL1VwWnBicitxZjhBNW9m"
    "c2NaLzRUUWZVbjdiWmYvbm9mc1VyN1U2cTc4ZVpXV3oxTjM0ODBMTDBtcm5vNHhGbjVBLzhER0x0"
    "NXM3U2VtV2pqRVA4QTh4aTdlUmJFK1c3YVErVC93QXQrMGdBRjJhQUFuWUFBUUNlQUFnQUFBQUFB"
    "QUFBbENEbkMxejNveHJWYzV5NUlpSm1xcnhJQWM2Ujg3YWlKYVpYcE1qMFdOV1o2eU96MlpaY09a"
    "c25CVHI3TGhlM3k0amhiRGMxaVRyN1VYMUt2RTVVM3B4bGRhR05HS1dOc09JY1FRSXR6Y2lPcHFa"
    "eVpwVEl2aE84L3dDem5MbGp5ZTFWWGR2VlZONXlmcytXbFlzc2kzWVdqMVg2bVl0V3JaTzdtMkpt"
    "MG5YM09tcDY2aG1vYXlDT29wcG1xeVdKNlp0Y2ltYjlLbWlxdncyK1c2MmlPV3Nzemx6WFZUV2tw"
    "dVJ5Y0xmTzlaZU5yeDdoYTdZa3FMRGI3a3lTcWhkcXRWVXlaTXZDa2J2Q3krdmdQVk56MUZSV3Bx"
    "cW1Tb3FiRlFzYXlqcHJUaXlLbDZabFRSKzZpTFQxRTFHL0ttVFVwaFp5WktRYU4wamFITGRlWlpi"
    "aGhwMGR1clhadWRUTy9zSkY1UEVYNmlpc1M0YXZlSEtwYVc4MjZla2Y0S3ZiM0wrVnJ0eW1FcnJL"
    "cUtKM1RUSnJUTWFhbXJZcWhPaXVYVWRPQnRCV2tzRWtBQUFBQUFrWktBUVNpSGM0Wnd6ZThTVlNV"
    "dG10MDFXL3duTlR1R2NybkxzUXZuUnRvZnR0amtpdUYvNjFjN2kzSnpZa1RPQ0ZlWmUvWG4yRmxR"
    "MlhVVnJ1Z2x5YTF6RVNwcllxZE9rdVhVZUswUWFKS3ErT2l2ZUk0WktXMG9xT2pnY21ySlZkRE9Y"
    "aDREUk5OVHd3UngwOVBFeUtHSnFNall4TW1zYW01RVRpUHBYWFZxSnc3aXB0TG1sU253MGt0b3NV"
    "c2RSZU10V1NSTzZaUzgvRy9rNE9FMjBFTkxaRUN1VmZ6cFg5MUdhbGxucjVVUkUvR2hEOWRPdWtH"
    "UERkQkpZTFJPanJ6VXN5bGthdi9DeHJ3L3ZxbTdpM21aWHFxdVZ5cXFxcTdWVS9lc3E1NnVwbHFx"
    "bWFTYWVWeXZra2V1Ym5LdTlWVStZdzlvMmhKWFM0YnN5WmtOTFIwamFabUNtZlNBQVY1TEFBQUFB"
    "QUFBQUFBQUFBQUFBQUFBQUo1QVFBQUFBQ1NBQUFBQUFBQUM4ZXBPVC9BTlR4Q3Y4QWxvZnZxWGRq"
    "RlVUQk45Ly9BRjAvM0ZLVDZrdE03bmlKUDh2RDk5UzZzYmJNRlgxRStUNXZ1S1pTMGV1K0hvWXUx"
    "T3ZMK1BKREVidDVCTHQ0NERWbTBJQU9mVzNhbXZrdXJ4NWJBRGdBQUFBZWh3SmhLNjR3dmpMWmJJ"
    "OGtUdXA1M0ozRUxPRnpsK3hPRTh2ZTFqVmM1YmtROFBlMk5xdWN0eUlmcG8vd2ZkTVpYMk8yVzFt"
    "cTFPNnFLaHlkeEF6aGM3OEU0VFdPRHNLMnJDVm5qdE5vanlZbVN5eXVUdTVuOExuTDlpY0J5d0ho"
    "bTFZUnNNZG90TVd6dnA1M0ozYzcvR2QrQ2NCOCtQOEFGMXJ3WFozWEs1UDE1SDV0cHFacTkzTTdp"
    "VGlUalV5OVhWdnJINEVlYlFtc3g5ZFhTVjBpTWpUbzZFMS9VOEoxVTBWRitoOXRsblNOSzVLelZn"
    "Y3E5MnJOVmRaT2JjWnJjcUt1dzc3SE9LTHRpNjl5WFc3VGF6M2R6RkUzdklXY0RXcHhmYWRBWDlG"
    "QTZDRkdPWEthV3o2WjFOQWpITGxDR2crcFBkbGJMLzhBUFEvWTR6NmFBNmxGRVcyMzVmOEFHaCt4"
    "eHh0WHFydng1bkcyZXFPL0htaForbEJ5ZkIxaUgrQWVZd2QzeHM3U2ExUGc0eEN2RlFTR01YZDhS"
    "YkUrVzdhUStUL3kzN1NBQVhab0FBQUFTb0lBQUFBQUFBQUJ5alk1NzJzWTFYT2N1U0lpWnFxOFFB"
    "WXh6M0kxcUtxcXVTSWliVlUwUG9TMFl0dERZY1E0Z2dSMXhjaU9wcVo2WnBUb3ZoT1R4K1RnNXo2"
    "TkMyaXBsbmhoeEZpU0Jycms1RWZUVXIwelNtVGdjNU9GL0p3RnNRTjFucm56cXFtMHNPeEVaZFVW"
    "Q1pkQ2F2cXBuYlN0SEMvNVJMazBxY1pVNFZYMHFVUHBvMHByVk1td3pocW9WS2JheXNxMkwvYThi"
    "R0w0dkd2Q1RweTBvcFVyUGhuRFZSL3V5S3JLeXNZdTJWZUZqRjhYalhoS1F6Mm5LM0xjdnZwNEYy"
    "cjZJZXJNczI2NldWTmlITmtra2NyWHh2Y3h6VnphclZ5VnE4YUx3RjJhTjlOazFMREZhOFh0ZlV3"
    "cGsyT3ZZbWNqVTg5UENUbFRiemxIbkxOY2pOMGRkTlNQdzRsOWxMbW9wbzZodUM5RGJOb3VWRGRh"
    "UmxkYmFxR3Jwbjk3TEU3V1QvOEFpOGluMDNTam83bFFQbzdqU1ExZE85TW5SVE1SeWZYdU1aNFl4"
    "TGU4TjFxVmRtdUUxSko0U05YTmorUnpWMktYUGhQVHhUVE5aVDRvdHF3djNMVlVpWnRYbFZpN1U5"
    "QnNxVGxEVFZDWU02WUs3djNhWjJleVpvVndvOHFienNjUzZFTU8zS1YwdG1xcDdUSXUzcmEvR3ha"
    "OHk3VTlaWGwrMEo0eXQ3bGRTUlV0emlUY3RQTGs3MlhaR2hjTjRqdzlmMkkrMFhxaXFsWHdFa1Jy"
    "MC9sWEpUdTVZWG9uZE5YMUhlYXhiUHF1a3pKZnFYOVE4UjJqVlE5RjJYYiszbU02L0JtS3FGVlNx"
    "dzdjNDh2OHU1VTlhSFZ6V3E1Uk95a3Q5V3hmT2hjbjRHMm1xclhiSEtucFAxY3FQVGFpTHpsZS9r"
    "b3kvb3lMNGY4QWhKWmJqOUxFOFREMGRzdU1pNVIwRlUvOTJGeS9nZHRiOEZZcnVDb2xKaDI1eW92"
    "RDJPNUU5YW14ZFhVZG1tem1QM1pJNVc1YXlyNlEza294UDdTTDRmOEFwOVcyMzZHYnpNTm4wSjR4"
    "cTlWMWRIU1d1TmQ2enlhenZaYVdGaExRamh1aG1iTmVhbW91MGliZXRwOFZGbnlvbTFmV1d4SWpu"
    "N0VhNWZRZFRlTVNZZHcvR3NsNXZOSFM1ZUFzaU9rWG1hbTBzWXJFb0tWdUc5TDlxL3FFVjlwVlV5"
    "NExWdTJmdDUybEhSMGR1b1dVZEJTUVVsT3hNbXhRc1JqVTlDSDVWdGZiN1ZSdnI3cFdRVVZMR21i"
    "cFpubzFQUnhyeUlVL2pQVDNTUnRmVDRWdHJwbnBzU3FyRXliem94TnEra3BmRW1KTDNpV3RXcnZW"
    "eG1xNU0rNVJ5NU1aeU5hbXhDTlY4b2FlbmJnUXBoTHUvZGgwZ3NtYVYyRkprVGVXdHBUMDF6WENP"
    "VzA0UTY3U1Vya1ZzbGM5TldXVlBNVHdFNWQvTVVpOXpudlZ6bFZ6bkxtcXF1YXFvWE5YWmJkcGJt"
    "aXJRNVczMVlycGlUcmx2dGk1T1pCdW5uVCtodkt1MHl5clYyck5yWGNoZG9sUFF4NnZOU3I2TzFY"
    "T3NnV2FqdDFYVVJvdXFyNG9YT1JGNHMwUS9adUhiODdkWmJrdi93QVovUWJPbzdiUTJtM3hXKzJV"
    "MGRKU1F0MVk0bzB5Uk9sZVZUOW9uT1RjNTNyTDluSlZxdFJYU1pkaFZ1dHQxK1JtVGFZc1hEbCtU"
    "ZlpMa24veG45QkM0ZXZ1WDl6WEg2TS9vTnJPYzlWNzUzck9QZCtNNzFucjRVWjNpK0hFK1k3ZjJF"
    "OGVCaXBNUDMxZjJMY1Yvd0RqUDZDZjBkdjN5SmN2b3orZzJvaXU4WjNyT1NPZDR6dldQaFJuZUw0"
    "Y1JqdC9ZVHg0R0t2MGR2OEE4aVhMNk0vb0g2TzMvd0NSTGw5RmYwRzFsYzdnY3ZyT09icysrZDZ4"
    "OEtNN3hmQVk3ZjJFOGVCaXI5SHI5OGlYTDZNL29INk8zLzVFdVgwWi9RYldSWCtNNzFrbzV5ZUU3"
    "MWo0VVozaStBeDIvc0o0OERGUDZPMy9BT1JMbDlHZjBFSmgyLzhBeUpjdm96K2cydm03eG5lc1p1"
    "OFozckh3cXp2RjhPSXgyL3NKNDhERlA2T1gvd0NRN2w5RmYwRWZvN2YvQUpGdVgwWi9RYldWenZH"
    "ZDZ6aXF1OFozckh3b3p2RjhPSXgyL3NKNDhERmY2UFg3NUZ1UDBaL1FUK2p0L3dEa1M1ZlJuOUJ0"
    "SFdkNHp2V2NrVjNqTzlaOStFMmQ0dmh4UG1QSDloUEhnWXIvQUVldnlmc1c0L1JuOUEvUjYvZkl0"
    "eCtqUDZEYXVidkdkNnljM2VNNzFuejRVWjNpK0hFWTdmMkU4ZUJpbjlIcjc4aTNINk0vb0g2UFgz"
    "NUZ1UDBaL1FiVXpkNHkrc1p1OFozclB2d3BIM2krSEUrNDdmMkU4ZUJpdE1QWDc1RnVQMFovUVNt"
    "SGIvOEFJbHkralA2RGFhSzd4bmVzbEZkNDd2V1BoU1B2RjhCanQvWVR4NEdLL3dCSGI5OGlYTDZN"
    "L29JWEQxK3ovdVc0L1JuOUJ0Zk4zak85WXpkbjN6dldmUGhTUHZGOE9JeDIvc0o0OERGS1ljeEF2"
    "N0V1WDBWL1FGdzVmMC9ZbHkralA2RGF6bk95NzUzclB5VlhaOSs3Mmo2bkpTUHZGOEQ1anQvWVR4"
    "NEdMMXc1ZjBibXRrdVgwWi9RZFU1cm11VnJrVkhJdVNvdkFibzFudVJHYTd0dXplWXN4YlN2b2NV"
    "WFNsZTNKWXF5VnVYOHlsUGE5anBaN1d1UjE5OTVZVUZldFVxb3FYWEZzOVNjN0s4WDl2Q3RMRXYv"
    "QUpsNFl1UlpNSVhwalV6YzYzem9pZnlLWjU2bUs1TXBkSVV0STlja3JhS1NOdjd6VlJ5ZllwcFdX"
    "SmxSRStCL2VTdFZqdVp5Wkw5cCtiMnIwS3ZDMkdmdGhNQ3NWMnhUQ1M3d2RoZnJkSmFyelhXNlpG"
    "U1NscUh4S2krYTVVT3ZVMVNLaXBlaHNtcWprUlVPNndOYktXOFl2dEZyclhxeW5xcXVPS1ZVWEpk"
    "VlYyOUJzN3RCWWFlenJab3JOUXR0Nk1XUHJDd05WRmJ1MjdNOCtYZVlaaWtmRkt5U043bVBZcU9h"
    "NXE1S2lwdVZPVTBob1kwdFIzcHNHSHNVVHNpdU94bE5XT1hKdFJ4TmZ4UDVlRXA3V2dsZTFIc3pK"
    "bzlTaXR1bW1rUkpHWlVUUjZuZ05NR2lxcnd6TExlYkpISlUyUlhadVR2bjB1ZkE3amJ4TzlaVnJt"
    "cWh2ZnJEZFZ6SldOYzF5SzE3SEptamtYZWlwd29VUnBMMEh2cWI1RFdZUWRGRFNWYzJWVFR5T3lT"
    "bHozdmJ4czVONkhPZ3RTOU1DWmZ6N25PenJZUlU1dW9YOCs1VDJBOEpYYkdOOGp0ZHJpelh2cHBu"
    "SjNFRE9GemwvRGhOWllJd3Rhc0lXTmxvdGNlelk2ZWR5ZDNPL3dBWjM0SndINllFd3JiTUgyRmxw"
    "dFVlL0owODdrN3VkL2pPL0JPQStQU0RpKzI0THM3cSs0dVNTWjZLbE5USXZkVFAvQnFjS2tPcnEz"
    "MWowamp6ZVpYMTliSlhTSkhHblIwSnIrcW43WTV4amFjRjJSOXh1VHRlVjJiYWFtYXZkenY0azRr"
    "NDFNbDQyeFJkY1dYMlc3WFdkWHlQMk1qYjNrVE9CclU0RU9HTXNUWFhGVjZsdXQxbldTVit4akUy"
    "TWlid05hbkFoMHBjME5DMm1iZXY5aS9zNnptMHJjSjJWeTdpUVFDd0xNa3YvcVZXU0phcjdKa3Vv"
    "czhUYytYVlVvSmlJcW1wdXBydGJhTFJveXJlM0o5d3E1SnRxZUMzdVUreFNzdFo2TnBsVFdxRlJi"
    "ajBiU0ttdFU5enZ0S2txeGFOOFFLNWNrV2ljbnJWREhMKytVMW4xUWRkSFFhTGJpelBKOVhKSEEx"
    "T1BOMmEvVWhreHk1cXFuS3htM1FxdjFPRmdNVklYTHJVZ0FGd1h3QUFBQUFBQUFBQU9VYkhTUGF4"
    "alZjNXk1SWlKbXFyeEFDTmpudlJqV3E1eXJraUltYXF2RWFHMEo2TWUwNndZaXhEVG90d1ZFZFMw"
    "ejB6N0hUeG5KNC9FbkJ6bjA2RTlGTGJOQkZpTEVVRFhYTnlhMU5UUFROS1pGOEp5ZVA5bk9XdEkz"
    "VVZWVmVWVlUybGgySWpMcDZoTXVoTlgxVXp0cFdrcnI0b3MybFQ2MktzcWJWNVZWVk0vYWI5S1NU"
    "T253MWhlcFZLZmF5c3JJM2JaZU5qRjhYalhoSTAyYVZ1eTJUWVp3elVLbEx0WldWa2E1TEx4c1l2"
    "aThhOEpTQ3JtY0xhdHJQQlRyazByNklkTE9zN05MS214Q1hPek9JQmtpK0FCSUJCT1pBQU9jVXI0"
    "bm8rTnl0ZWk1bzVGeVZQU2Vwc21rVEdkcGExbEZpT3ViRzFNa1pKSjF4dnFkbWVUQjBqbWtqVzlq"
    "bFRZZUh4c2Vsemt2TFJwTk9HTTRHNnRRbHRxMThhU255WC93QVZRN1NuMCszNWpVNjVZN1U5M0dp"
    "dlQ4U215Q2MyMksxcVhKSXBHV3o2WmY4QUNGenphZnI2OWlveXdXcHJ1TlhQWDhUcUs3VGpqU1pG"
    "U25TMjBlZkRGVDVyL3dDU3FWZ0E2MksxeVhMSW9TejZaUDhBQ0hwNzFqL0dGM1J6YTNFTmU1anQ3"
    "R1NkYmI2bTVIbkpKWFBjcjN1VnoxM3VWYzFYMG41cVFRWkpwSlZ2ZTVWMmtsa2JHSmMxTGdjbXJr"
    "Y1FjejJkN2hMRWNtSEsvczZtdGx1cTZoRlJZMzFrUFhPdDhyVXp5ejVUM2JOTytMMnJuMkhhRlhq"
    "Nnd2NWlwd1M0YStvZ2JneHZWRU9FbExES3VFOXQ2bHN5YWVjWVAzMGRvOXd2NWlHNmQ4WE4zVU5v"
    "OXd2NWlwd2RzYlZ2ZUtjLzRGTjJFTFpYVHppOWYraXRIdUYvTVI4UEdML0k3UjdoZWtxY0RHMWIz"
    "aWorQlRkaEMyUGg0eGY1RmFQY0wrWUxwNHhmNUZhUGNMK1lxY0RHMWIzaWorQlRkaEMyRTA4WXY4"
    "aXRIdUYvTVQ4UE9ML0liUDdoZnpGVEFZMnJlOFVmd0tic0lXejhQT0wvQUNLeis0WDh3K0hqRi9r"
    "Tm45dzc4eFV3R05xM3ZGSDhDbTdDRnRmRDFpN3lHeis0ZCtZaGRQT0x2SWJQN2gzNWlweUJqYXQ3"
    "eFIvQXB1d2hiUHc4WXV5LzRHeis0ZCtZTHA0eGN2OEEwTm45dzc4eFU1QXh2Vzk0by9nVTNZUXRm"
    "NGQ4VytRMmozRHZ6RS9EeGkveUswZTRYOHhVNEdONjN2Rkg4Q203Q0ZzZkR4aTd5R3orNGQrWWZE"
    "eGkvd0Fpcy91Ri9NVk9CamF0N3hSL0FwdXdoYkh3NzR1OGh0SHVGL01QaDN4ZDVEYVBjTCtZcWNE"
    "RzFiM2lqK0JUZGhDMlBoNHhkNUZhUGNMK1lsTlBHTHVHaHM2Lyt3Nzh4VXdHTjYzdkZIOENtN0NG"
    "dExwNXhmd1VObjl3Nzh4SHc4NHZ6LzRLeis0WDh4VXdHTnEzdkZIOENtN0NGc3JwNXhldStpcy91"
    "Ri9NUjhPK0xjdHRCYVBjTy9NVk9CamF0N3hSL0FwdXdoYXE2ZE1YbzdOdExhV3I4d3EvaWVBeE5l"
    "SjcvZUtxNzFqSVdWTlUvWGtTSnVxM1BqUkRxUWNLaXVxS2h1REs5VlE2UlUwVUszc2JjZHpnbThP"
    "c0dMTFplR3FxSlMxRFh1eTRXNTVPVDFLcHRpQnpKSVdUUnVSMGNqVWV4eWNMVlRORjlSaEZpSm50"
    "TlQ5VDdpOWwrd1V5MDFNdWR4dEtKRTVGWGErSHdIZWp2ZlFobXJaZ1Z6VWxUUm5LYTNxZFhNYktt"
    "aklwV1hWTTRiZGJNWU52a0VTOWkzVm1zNVVUWTJacVpPVDBwa3BVUnMzU0pobW54ZmhXcXM4MlRa"
    "WEoxeW1sWC9seXAzcTh5N2w1Rk1lWFNncTdiY1o3Zld3UGdxYWVSWTVZM0p0YTVEdlpWVWtzV0F1"
    "ZHZsb0pGalZhVFE4MnVkdmxvUG1RNXNma3FIQWd0QzRMNzBPYVpIeHRndzdpNm9WMFNaTXBiZzlk"
    "ck9Kc2k4S2NUdURoTDNSVWNpT1J5T2FxWm9xTG1pcHhvWVAxdG1SN2pDdWxiR1dITFkyMjBOd2ps"
    "cFdKbEV5cGlTVHJmSTFWMm9uSVV0WlpLU093NHNpNmlncjdHU1IySEJrWFNtZzB4ai9HdHB3Vlps"
    "cnJnNUphaDZLbE5TdGQzY3p2d2FuQ3Brckd1SnJyaXUrVFhhN1Q5Y21rMk1ZbmVSTjRHTlRnUkQ1"
    "c1Q0Z3UySkxySmM3eFdQcXFsK3pXZHNScWNDSWliRVRrT3Mza3Vpb1cwemIxeXVKbG4yYzJsYmU3"
    "SzdYN0VBQW5sbUFDY2xBUHRzTnRxcnZkNlcxMGJGZlVWVXJZbzJweHF1LzBiemJka3RjRm1zbERh"
    "YVhiRFJ3TWhhdkhxcHRYMHJtcFNYVTE0TWZBMWNZWENMVmRJMVlyZTF5YmRYYzZUOEU5SmVGVlhV"
    "OXZvcDYyc2tTT25wNDNTeXZYd1dvbWFtWnRXb1NhVkkyNWs4ekkyelZKTk1rVGN6Zk1venFyTHlu"
    "WkZwdzlHL05ZMnJWenBudVYyeGllck5TaGp2OEFIMklwOFU0cnI3M1BtaTFNcXF4cStBeE5qVyto"
    "TWpvQzlvNGVaaGF3MFZCVC93QWVuYXhjK2tBQWtrd0FBQWtnQUFBSEtOam51UnJVVlZWY2tSRXpW"
    "VkFKaWpmSzlzY2JYT2U1VVJyV3BtcXF1NUVRMFZvWTBYTnNUWWNRNGlwMnV1YmtSOU5UUFROS1pQ"
    "R2R4djhBczV4b1gwWkpZRWh4QmlDbmErNk9UV3A2ZHlacFRJdmhMNS8yYzViN2xTU05YS3FKbHRW"
    "VlhjYld4TEU1dTZvcUV5NkUxZlZmcVp5MGJTdzc0b1Z5YVZQMWpkcnBucmJONnFxbEFhZE5Lakt4"
    "SnNNNFluWHNaTTJWbFl4ZjdYall4ZkY0MTRUNTlOT2xSMVgxL0RXR3FoVW8wVldWVld4Y2xtNDJN"
    "WHhlTmVIbUtZYzdNajIzYlY2ckJUcmswcjZJZGJOczdOTEtteERpcTVxUUFaSXZnQUFBQUFBQUFB"
    "QUFDU0FBQUFBQUFBQUFBQUFBQUFBQVNoQUFBQUFBQUFBQUFBQktBRUFBQUFBQUFBQUFBQWtnQUFB"
    "QUFBQUFuZ0lBQUp6eVBRWUF4UFY0VHhOVFhpbXplMWk2czhTTHNsalh2bTlIS2VlSlRlZVhzUjdW"
    "YTdNcDVleHNqVmE3TXB1YXcxMUhlYlRTM1czekpOU1ZNYVNSdlRpNGw0bFRjcUhnZE9lalJ1S3FG"
    "YjVab1d0dmRPenU0MDJkbE1UZy9mVGc0OXhWV2c3U1d1RDYzdFZkWHZrc2RVL04yVzFhWjYrRzFP"
    "TGpUMG1uWUttS3FoanFLV1prME1yVWZISkc3TnJtcnVWRk1wTkRKUVRZVGZ4N0dNbmdsczJkSE4v"
    "QzYvb1lTcUk1SXBueFNNZEc5amxhNXJreVZGVGVpb2ZtYWswdmFKNmJGaVNYYXpKRlNYdEV6Y2k5"
    "ekhWY2p1SjNMdzhKbW04MnE0V2U0eTIrNTBrdEpWUXJrK0tSdVNwMHB5bWhvNjJPcGJlM0l1bERU"
    "MFZmSFZ0dmJrWFNoOEpPUXk0eHdFd25FQUFBQUhKRzVwbUFRM0pWTE4wSjZOcDhaWEpMaGNJM3hX"
    "S2xmOGJKdVdvY24vTGIrSzhCKzJpYlJMWDRqa2l1dDhqbG9yT2k2eUl2Y3lWUEkxT0J2bmVvMDNh"
    "NmFtdDlCQmI2Q25qcHFXQmlNaWlqVEpyVUthMExSUmljM0V1WFhxNGxEYWRxcEdpeFFyMHRLNnVK"
    "SFkwZFBFeUduaFpGRkcxR1J4c1RKcldwc1JFUW9ucWpjZHRWaTROdGt1ZVNvNjR5TlhoVGEyTDBi"
    "MTlDSHZOTk9rbWx3ZmJIMnkzUFpMZjZobmNOM3BUTlh3M2N2RW5wTW9WVXNrODc1cG51a2trY3Ju"
    "dmN1YXVWZHFxcWtleTZMQ1hubjV0SHVSTEhzNVhPNStSTWladnF1cy9OZHFrQUdoTlNBQUFUc0JB"
    "QUFBQUIyR0hLeUczMzZncmFoblhJYWVwamxrYmx2YWprVlRyd2VtT1Zya2NtZytPVENTNVRjZEhj"
    "N1ZkcmMyNlVOd3BwYU9WdXUyVkpVeVJPWGlWT0pTaE5OV2xGMWE2ZkRlR3FwVW9VelpWVlVhLzI2"
    "OExHcjRuTHc4eFRqSnBXUnJHMlI2TVhlMUhLaUw2RGc1Y3kvcmVVTTFSRHpURXdiODVWVTFreHhT"
    "WWJsdjFFS3Vha0FHZUxZQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBa2dBQUFBQUFBQUFFZ0Fn"
    "QUFBa2dBQUFBQUFBQUFBQUtBQUFBQUFBQUFBQ1NBQUFBQUNRUUFDZUVzM1EzcFNxOEh6dHR0emJK"
    "V1dPUjNkUm91YjZkVjN1WnljYlNzaHVYWWNwWVdUTndIcGVoeW5nWk94V1BTOURkVnF1dHV2RnRp"
    "dWRvcTRxdWptVE5rc2E1K2hVNEY1Rk9teDNnMnc0enQvWTkzcDFTZGpWU0dyaTJTeEx6OEtjaW1V"
    "c0NZenZ1RDdoMlZhS3JLTjYvSFU4bTJLVk9WT1BsVGFhWTBjYVNjUFl4alpBeVZ0QmRNdTZvNW5i"
    "WEx4c2Q0U2ZXWnVwb0phVjNPUnJrVFNaT3JzNmFqZHprYTVOZWxOcG5uU05vMXhCZzZkODAwWFps"
    "c3o3aXRoYXF0NUVlbmdyem5pY3Rwdk9waVk2SjhVc2JYc2NtVDJQYWlvNU9KVVhlVkpqelFuWkx4"
    "MXlzdzY5dG9yVnpWWVZSVnA1RjV0N1BSczVDWlMyd2k5R2ZKOVNmUjI0aTlDb1Q4KzVtZklLaW9l"
    "anhIZ2ZGR0g3azJodU5ucW15U08xWW5STVdSa3Y3cmszbGdZQzBIWGk3SkZXWWttN1UwaTdlc0pr"
    "Nm9lbk51YjZTMGtxNFkyWWF1eUZ4Sld3UnN3M09TNHF1dzJlNTN5NHgyNjFVVTFaVlNMazJPTnVm"
    "cFhpVGxVMExvdDBPME5pbGl1V0owaXVGd2JrNWxNbmRRd3J5K092MUZrWVR3eFk4TFVYWVZqb0k2"
    "V05lL2Z2a2tYamM3ZXYySDEzeXVvTFBRU1hHNVZjTkhTeHBtNldWMlNjeWNhOGlGRFZXbkpQMElr"
    "dVRlcG1xMjE1YWpvUkpjbTlUNjNOVitXcW5JaUloVnVsZlN4U1lWU2EwMlI4ZFhlc2xhNStldEhT"
    "OHE4YnVUZzRUeE9relRaVlhHT2EwNFU2NVJVanMyeVZydGswcWNUVThCT1hmekZMeXVWNzFjcXFx"
    "cXVhcXE1cXFraWlzdFY2YzNoN2tpejdHVmJwSjB5YXZjL2E0MTFWY0s2YXRyS2lTb3FKbnErU1dS"
    "MmJudVhoVlQ1bEFMNUVSTWlHbVJFUkxrQUFQcDlBSklBQUFBQkpBQUFBQUFBQUFBQUFBQUpJQUFB"
    "QUFBQUFBQUFBQUFBQUFBQUFBQklCQUpJQUFBQUFBQUFBQUo0Q0FBQUFBQUFBQUFBQUFBQUFBQUFT"
    "QVFBQUFBQUFBQUFBQUFTUUFBQUFDVU9VVXNrVWpaSTN1WTVxNXRjMWNsUmVORk9BQUxoMGZhYjd2"
    "YVdSVy9Fc2I3clF0Mk5uUmNxaU5PZGRqMDU5dktYM2hMRWRqeFRSOWwyTzR4VlRVVE44ZWVVa2ZJ"
    "NXE3VU1TSDEybTVWMXJyR1ZsdnE1cVdvWXViWllucTF5ZWxDcnFyTGlteXR5THVLZXJzZUdicE02"
    "SzdqYzAyYUpseExtbklSRStPT04wa3NqSTQycG05NzNJaldweHFxN2pNdHYwN1l6cHFGdFBVeDI2"
    "dmUxTWtubmhYWFhuMVZSRlBJWXZ4N2lmRk1pcGRiazlhZmdwb2ZpNGsvbFRmNmN5dFpZMHl1NlNv"
    "aUZWSFlVNnZ1Y3FJbXN2dlNIcHF3OVkrdVVkZ2FsNXIwMmRjYXVWUEd2SzdlNzBlc3o1akRHRi94"
    "Wlc5bFh1dmtxRlJmaTRrN21LTk9KcmR5ZmFkQzV5cWNTN3BxS0tuVG9wbDFsL1NXZERTcGUxTDEx"
    "Z2tnRXNuQWtnQUFBa0FnRWtBQUFBQUFBQUFrQWdBQUFBQUFrZ2tBZ0FBQUFBQUFBQUFBQUFBQUFB"
    "QUFrQWdBQUFBQUFBQUFBa0FnQUFBQUFFOHhBQUFBSkFJQUFBSkJBQUFKQUlCSkFBQUpBQkFBQUFK"
    "QUlKSUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUp6QUlBQUFKVUFBZ0FBQWxOd0FCQUFB"
    "QklBQkFBQUJLZ0FFQUFBS0FBQVNBQVFPQUFBbENBQUFUd0FBRUFBQUFBQUFBQUVydUFBSTRBQUFB"
    "QUFBQUFGQUFCS2tBQUFBQUFsZDRBQkJJQUJBVUFBSUFBQUFBQUFBQUFBQVR3QUFFQUFBbmhJQUFC"
    "UEFBQVFBQUFBQUFBQUFTZ0FCQUFBUC8vWiIgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiBzdHlsZT0i"
    "b2JqZWN0LWZpdDpjb250YWluIiBhbHQ9Ik1haWwgRXZhbCBsb2dvIi8+CiAgICA8L2Rpdj4KICAg"
    "IE1haWwgPHNwYW4+RXZhbDwvc3Bhbj4KICA8L2Rpdj4KICA8ZGl2IGNsYXNzPSJoZHItcmlnaHQi"
    "PgogICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NXB4"
    "Ij4KICAgICAgPGRpdiBjbGFzcz0iYXBpLWRvdCIgaWQ9ImFwaS1kb3QiPjwvZGl2PgogICAgICA8"
    "c3BhbiBpZD0iYXBpLWxibCI+Y29tcHJvYmFuZG8uLi48L3NwYW4+CiAgICA8L2Rpdj4KICAgIDxz"
    "cGFuPnYxLjk8L3NwYW4+CiAgPC9kaXY+CjwvaGVhZGVyPgoKPGRpdiBjbGFzcz0id3JhcCI+Cgo8"
    "IS0tIOKUgOKUgCBVcGxvYWQg4pSA4pSAIC0tPgo8ZGl2IGlkPSJ1cGxvYWQtc2VjdGlvbiI+CiAg"
    "PGRpdiBjbGFzcz0iaGVybyI+CiAgICA8aDE+SGVycmFtaWVudGEgZGUgYW7DoWxpc2lzIGZvcmVu"
    "c2UgZGUgZW1haWw8L2gxPgoKICA8L2Rpdj4KICA8ZGl2IGNsYXNzPSJkcm9wem9uZSIgaWQ9ImRy"
    "b3Bab25lIj4KICAgIDxkaXYgY2xhc3M9ImRyb3AtaWNvbiI+CiAgICAgIDxzdmcgd2lkdGg9IjI2"
    "IiBoZWlnaHQ9IjI2IiB2aWV3Qm94PSIwIDAgMjYgMjYiIGZpbGw9Im5vbmUiPgogICAgICAgIDxw"
    "YXRoIGQ9Ik0xMyAzdjEzTTcgOWw2LTYgNiA2IiBzdHJva2U9InZhcigtLWFjY2VudCkiIHN0cm9r"
    "ZS13aWR0aD0iMS41IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91"
    "bmQiLz4KICAgICAgICA8cGF0aCBkPSJNNCAxOWgxOHY0SDR6IiBzdHJva2U9InZhcigtLXRleHQy"
    "KSIgc3Ryb2tlLXdpZHRoPSIxLjEiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz4KICAgICAgPC9z"
    "dmc+CiAgICA8L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImRyb3AtdGl0bGUiPkFycmFzdHJhIHR1IGZp"
    "Y2hlcm8gYXF1w608L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImRyb3Atc3ViIj5Qcm9jZXNhZG8gZW4g"
    "YmFja2VuZCBsb2NhbCDCtyBTaW4gZW52w61vIGV4dGVybm88L2Rpdj4KICAgIDxkaXYgY2xhc3M9"
    "ImV4dC10YWdzIj48c3Bhbj4uZW1sPC9zcGFuPjxzcGFuPi5tc2c8L3NwYW4+PHNwYW4+LnR4dDwv"
    "c3Bhbj48L2Rpdj4KICAgIDxpbnB1dCB0eXBlPSJmaWxlIiBpZD0iZmlsZUlucHV0IiBhY2NlcHQ9"
    "Ii5lbWwsLm1zZywudHh0IiBzdHlsZT0iZGlzcGxheTpub25lIj4KICA8L2Rpdj4KICA8ZGl2IGNs"
    "YXNzPSJidG5yb3ciPgogICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IiBpZD0iYnRu"
    "U2VsZWN0Ij5TZWxlY2Npb25hciBmaWNoZXJvPC9idXR0b24+CiAgPC9kaXY+CiAgPGRpdiBpZD0i"
    "dXBsb2FkLWVycm9yIj48L2Rpdj4KPC9kaXY+Cgo8IS0tIOKUgOKUgCBMb2FkaW5nIOKUgOKUgCAt"
    "LT4KPGRpdiBpZD0ibG9hZGluZyI+CiAgPGRpdiBjbGFzcz0ibG9hZGVyLXJpbmciPjwvZGl2Pgog"
    "IDxkaXYgc3R5bGU9ImNvbG9yOnZhcigtLXRleHQyKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtm"
    "b250LXNpemU6MTNweDttYXJnaW4tYm90dG9tOjE2cHgiIGlkPSJsb2FkaW5nLW1zZyI+QW5hbGl6"
    "YW5kby4uLjwvZGl2PgogIDxkaXYgaWQ9ImxvYWRpbmctcGhhc2VzIiBzdHlsZT0iZGlzcGxheTpm"
    "bGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6NnB4O2FsaWduLWl0ZW1zOmZsZXgtc3RhcnQ7"
    "d2lkdGg6MjYwcHg7bWFyZ2luOjAgYXV0byI+CiAgICA8ZGl2IGNsYXNzPSJwaGFzZS1pdGVtIiBp"
    "ZD0icGhhc2UtMCI+PHNwYW4gY2xhc3M9InBoYXNlLWRvdCI+PC9zcGFuPjxzcGFuIGNsYXNzPSJw"
    "aGFzZS1sYmwiPkxleWVuZG8gY2FiZWNlcmFzPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0i"
    "cGhhc2UtaXRlbSIgaWQ9InBoYXNlLTEiPjxzcGFuIGNsYXNzPSJwaGFzZS1kb3QiPjwvc3Bhbj48"
    "c3BhbiBjbGFzcz0icGhhc2UtbGJsIj5BbmFsaXphbmRvIGF1dGVudGljYWNpw7NuPC9zcGFuPjwv"
    "ZGl2PgogICAgPGRpdiBjbGFzcz0icGhhc2UtaXRlbSIgaWQ9InBoYXNlLTIiPjxzcGFuIGNsYXNz"
    "PSJwaGFzZS1kb3QiPjwvc3Bhbj48c3BhbiBjbGFzcz0icGhhc2UtbGJsIj5WZXJpZmljYW5kbyBE"
    "TlMgZW4gdml2bzwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InBoYXNlLWl0ZW0iIGlkPSJw"
    "aGFzZS0zIj48c3BhbiBjbGFzcz0icGhhc2UtZG90Ij48L3NwYW4+PHNwYW4gY2xhc3M9InBoYXNl"
    "LWxibCI+SW5zcGVjY2lvbmFuZG8gY3VlcnBvPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0i"
    "cGhhc2UtaXRlbSIgaWQ9InBoYXNlLTQiPjxzcGFuIGNsYXNzPSJwaGFzZS1kb3QiPjwvc3Bhbj48"
    "c3BhbiBjbGFzcz0icGhhc2UtbGJsIj5DYWxjdWxhbmRvIHNjb3JlIGRlIHJpZXNnbzwvc3Bhbj48"
    "L2Rpdj4KICA8L2Rpdj4KPC9kaXY+Cgo8IS0tIOKUgOKUgCBSZXN1bHRzIOKUgOKUgCAtLT4KPGRp"
    "diBpZD0icmVzdWx0cyI+CgogIDxkaXYgY2xhc3M9ImZpbGUtYmFyIj4KICAgIDxkaXY+CiAgICAg"
    "IDxkaXYgY2xhc3M9ImZpbGUtbmFtZSIgaWQ9InJlcy1maWxlbmFtZSI+PC9kaXY+CiAgICAgIDxk"
    "aXYgY2xhc3M9ImZpbGUtbWV0YSIgaWQ9InJlcy1tZXRhIj48L2Rpdj4KICAgIDwvZGl2PgogICAg"
    "PGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDo4cHgiPgogICAgICA8YnV0dG9uIGNsYXNzPSJi"
    "dG4gYnRuLXNtIiBpZD0iYnRuRXhwb3J0Ij7irIcgRXhwb3J0YXIgaW5mb3JtZTwvYnV0dG9uPgog"
    "ICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNtIiBpZD0iYnRuUmVzZXQiPuKGkCBOdWV2byBh"
    "bsOhbGlzaXM8L2J1dHRvbj4KICAgIDwvZGl2PgogIDwvZGl2PgoKICA8ZGl2IGlkPSJ3YXJuLWJv"
    "eC13cmFwIj48L2Rpdj4KCiAgPGRpdiBjbGFzcz0iYXV0aC1iYW5uZXIiPgogICAgPGRpdiBjbGFz"
    "cz0iYmFubmVyLWZyb20iPgogICAgICA8ZGl2IGNsYXNzPSJiYW5uZXItZnJvbS1tYWluIiBpZD0i"
    "YmFubmVyLWZyb20iPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJiYW5uZXItZnJvbS1zdWIiICBp"
    "ZD0iYmFubmVyLXN1YiI+PC9kaXY+CiAgICA8L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImJhbm5lci1h"
    "dXRocyIgaWQ9ImJhbm5lci1hdXRocyI+PC9kaXY+CiAgPC9kaXY+CgogIDxkaXYgY2xhc3M9InRh"
    "YnMiIGlkPSJ0YWJzLXJvdyI+CiAgICA8ZGl2IGNsYXNzPSJ0YWIgYWN0aXZlIiBkYXRhLXRhYj0i"
    "cmllc2dvIj5SaWVzZ28gPHNwYW4gY2xhc3M9InRjIiBpZD0idGMtcmlzayI+4oCUPC9zcGFuPjwv"
    "ZGl2PgogICAgPGRpdiBjbGFzcz0idGFiIiBkYXRhLXRhYj0iaWRlbnRpZGFkIj5JZGVudGlkYWQg"
    "PHNwYW4gY2xhc3M9InRjIiBpZD0idGMtaWQiPjA8L3NwYW4+PC9kaXY+CiAgICA8ZGl2IGNsYXNz"
    "PSJ0YWIiIGRhdGEtdGFiPSJhdXRlbnRpY2FjaW9uIj5BdXRlbnRpY2FjacOzbjwvZGl2PgogICAg"
    "PGRpdiBjbGFzcz0idGFiIiBkYXRhLXRhYj0iZG5zIj5ETlMgPHNwYW4gY2xhc3M9InRjIiBpZD0i"
    "dGMtZG5zIj7igJQ8L3NwYW4+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJ0YWIiIGRhdGEtdGFiPSJy"
    "dXRhIj5SdXRhIDxzcGFuIGNsYXNzPSJ0YyIgaWQ9InRjLXJ1dGEiPjA8L3NwYW4+PC9kaXY+CiAg"
    "ICA8ZGl2IGNsYXNzPSJ0YWIiIGRhdGEtdGFiPSJjb250ZW5pZG8iPkNvbnRlbmlkbyA8c3BhbiBj"
    "bGFzcz0idGMiIGlkPSJ0Yy1jb250Ij4wPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0idGFi"
    "IiBkYXRhLXRhYj0ieGhlYWRlcnMiPlgtSGVhZGVycyA8c3BhbiBjbGFzcz0idGMiIGlkPSJ0Yy14"
    "aCI+MDwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InRhYiIgZGF0YS10YWI9ImludGVsaWdl"
    "bmNpYSI+SW50ZWxpZ2VuY2lhIDxzcGFuIGNsYXNzPSJ0YyIgaWQ9InRjLWludGVsIj7igJQ8L3Nw"
    "YW4+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJ0YWIiIGRhdGEtdGFiPSJyYXciPlJhdzwvZGl2Pgog"
    "IDwvZGl2PgoKICA8ZGl2IGlkPSJ0YWItcmllc2dvIj4KICAgIDxkaXYgY2xhc3M9InNlY3Rpb24i"
    "PgogICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiPlB1bnR1YWNpw7NuIGRlIHJpZXNnbzwvZGl2"
    "PgogICAgICA8ZGl2IGlkPSJyaXNrLXNjb3JlLWJhbm5lciI+PC9kaXY+CiAgICA8L2Rpdj4KICAg"
    "IDxkaXYgY2xhc3M9InNlY3Rpb24iIHN0eWxlPSJtYXJnaW4tdG9wOjE0cHgiPgogICAgICA8ZGl2"
    "IGNsYXNzPSJzZWMtdGl0bGUiPkhhbGxhemdvcyBkZSBzZWd1cmlkYWQ8L2Rpdj4KICAgICAgPGRp"
    "diBpZD0icmlzay1maW5kaW5ncyI+PC9kaXY+CiAgICA8L2Rpdj4KICAgIDxkaXYgY2xhc3M9InNl"
    "Y3Rpb24iIHN0eWxlPSJtYXJnaW4tdG9wOjE0cHgiPgogICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0"
    "bGUiPkFuw6FsaXNpcyBkZWwgY3VlcnBvPC9kaXY+CiAgICAgIDxkaXYgaWQ9ImJvZHktYW5hbHlz"
    "aXMiPjwvZGl2PgogICAgPC9kaXY+CiAgPC9kaXY+CgogIDxkaXYgaWQ9InRhYi1pZGVudGlkYWQi"
    "PgogICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+"
    "SWRlbnRpZmljYWNpw7NuIGRlbCBtZW5zYWplPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImNhcmRz"
    "LWdyaWQiIGlkPSJpZC1jYXJkcyI+PC9kaXY+CiAgICA8L2Rpdj4KICAgIDxkaXYgaWQ9ImFsZXJ0"
    "LXJlcGx5dG8iPjwvZGl2PgogIDwvZGl2PgoKICA8ZGl2IGlkPSJ0YWItYXV0ZW50aWNhY2lvbiIg"
    "c3R5bGU9ImRpc3BsYXk6bm9uZSI+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIj4KICAgICAgPGRp"
    "diBjbGFzcz0ic2VjLXRpdGxlIj5SZXN1bHRhZG8gZGUgYXV0ZW50aWNhY2nDs248L2Rpdj4KICAg"
    "ICAgPGRpdiBjbGFzcz0iYXV0aC1ncmlkIiBpZD0iYXV0aC1ncmlkIj48L2Rpdj4KICAgIDwvZGl2"
    "PgogICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+"
    "RGV0YWxsZTwvZGl2PgogICAgICA8dGFibGUgY2xhc3M9ImR0YWJsZSIgaWQ9ImF1dGgtZGV0YWls"
    "Ij48L3RhYmxlPgogICAgPC9kaXY+CiAgPC9kaXY+CgogIDxkaXYgaWQ9InRhYi1kbnMiIHN0eWxl"
    "PSJkaXNwbGF5Om5vbmUiPgogICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xh"
    "c3M9InNlYy10aXRsZSI+VmVyaWZpY2FjacOzbiBETlMgZW4gdml2byBkZWwgZG9taW5pbyByZW1p"
    "dGVudGU8L2Rpdj4KICAgICAgPGRpdiBpZD0iZG5zLXBhbmVsIj48L2Rpdj4KICAgIDxkaXYgaWQ9"
    "ImF1dGgtYWxpZ25tZW50Ij48L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2PgoKICA8ZGl2IGlkPSJ0"
    "YWItcnV0YSIgc3R5bGU9ImRpc3BsYXk6bm9uZSI+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIj4K"
    "ICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5TYWx0b3MgZGUgZW50cmVnYSAoUmVjZWl2ZWQp"
    "PC9kaXY+CiAgICAgIDxkaXYgaWQ9ImhvcHMtbGlzdCI+PC9kaXY+CiAgICA8L2Rpdj4KICA8L2Rp"
    "dj4KCiAgPGRpdiBpZD0idGFiLWNvbnRlbmlkbyIgc3R5bGU9ImRpc3BsYXk6bm9uZSI+CiAgICA8"
    "ZGl2IGNsYXNzPSJzZWN0aW9uIj4KICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5BZGp1bnRv"
    "czwvZGl2PgogICAgICA8ZGl2IGlkPSJhdHRhY2gtbGlzdCI+PC9kaXY+CiAgICA8L2Rpdj4KICAg"
    "IDxkaXYgY2xhc3M9InNlY3Rpb24iIHN0eWxlPSJtYXJnaW4tdG9wOjE0cHgiPgogICAgICA8ZGl2"
    "IGNsYXNzPSJzZWMtdGl0bGUiPlVSTHMgZXh0cmHDrWRhcyBkZWwgY3VlcnBvPC9kaXY+CiAgICAg"
    "IDxkaXYgaWQ9InVybC1saXN0Ij48L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2PgoKICA8ZGl2IGlk"
    "PSJ0YWIteGhlYWRlcnMiIHN0eWxlPSJkaXNwbGF5Om5vbmUiPgogICAgPGRpdiBjbGFzcz0ic2Vj"
    "dGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+Q2FiZWNlcmFzIGRlIHNlZ3VyaWRh"
    "ZCByZWxldmFudGVzPC9kaXY+CiAgICAgIDx0YWJsZSBjbGFzcz0iZHRhYmxlIiBpZD0ieGgtdGFi"
    "bGUiPjwvdGFibGU+CiAgICA8L2Rpdj4KICA8L2Rpdj4KCiAgPGRpdiBpZD0idGFiLWludGVsaWdl"
    "bmNpYSIgc3R5bGU9ImRpc3BsYXk6bm9uZSI+CiAgICA8ZGl2IGlkPSJpbnRlbC1sb2FkaW5nIiBz"
    "dHlsZT0idGV4dC1hbGlnbjpjZW50ZXI7cGFkZGluZzo0MHB4IDA7Y29sb3I6dmFyKC0tdGV4dDIp"
    "O2Rpc3BsYXk6bm9uZSI+CiAgICAgIDxkaXYgY2xhc3M9ImxvYWRlci1yaW5nIiBzdHlsZT0ibWFy"
    "Z2luOjAgYXV0byAxMnB4Ij48L2Rpdj4KICAgICAgPGRpdiBzdHlsZT0iZm9udC1mYW1pbHk6dmFy"
    "KC0tbW9ubyk7Zm9udC1zaXplOjEzcHgiIGlkPSJpbnRlbC1sb2FkaW5nLW1zZyI+Q29uc3VsdGFu"
    "ZG8gQVBJcyBleHRlcm5hcy4uLjwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJpbnRlbC1u"
    "by1jb25maWciIHN0eWxlPSJkaXNwbGF5Om5vbmUiPgogICAgICA8ZGl2IGNsYXNzPSJ3YXJuLWJv"
    "eCI+CiAgICAgICAgPGRpdiBjbGFzcz0id2Fybi1pY29uIj7impk8L2Rpdj4KICAgICAgICA8ZGl2"
    "PgogICAgICAgICAgPGRpdiBjbGFzcz0id2Fybi10aXRsZSI+QVBJcyBubyBjb25maWd1cmFkYXM8"
    "L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9Indhcm4tYm9keSI+Q29uZmlndXJhIGFsIG1lbm9z"
    "IHVuYSBBUEkga2V5IHBhcmEgYWN0aXZhciBlbCBhbsOhbGlzaXMgZGUgaW50ZWxpZ2VuY2lhIGRl"
    "IGFtZW5hemFzLiAKICAgICAgICAgIElQSW5mbyBlIGluZm9ybWFjacOzbiBXSE9JUyBlc3TDoW4g"
    "ZGlzcG9uaWJsZXMgc2luIGtleS48L2Rpdj4KICAgICAgICA8L2Rpdj4KICAgICAgPC9kaXY+CiAg"
    "ICA8L2Rpdj4KICAgIDxkaXYgaWQ9ImludGVsLWNvbnRlbnQiIHN0eWxlPSJkaXNwbGF5Om5vbmUi"
    "PgogICAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIj4KICAgICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0"
    "bGUiPklQcyBhbmFsaXphZGFzPC9kaXY+CiAgICAgICAgPGRpdiBpZD0iaW50ZWwtaXBzIj48L2Rp"
    "dj4KICAgICAgPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InNlY3Rpb24iIHN0eWxlPSJtYXJnaW4t"
    "dG9wOjE0cHgiPgogICAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+VVJMcyBhbmFsaXphZGFz"
    "PC9kaXY+CiAgICAgICAgPGRpdiBpZD0iaW50ZWwtdXJscyI+PC9kaXY+CiAgICAgIDwvZGl2Pgog"
    "ICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJpbnRlbC1jb25maWctcGFuZWwiPgogICAgICA8ZGl2IGNs"
    "YXNzPSJzZWN0aW9uIj4KICAgICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiPkNvbmZpZ3VyYWNp"
    "w7NuIGRlIEFQSXM8L2Rpdj4KICAgICAgICA8ZGl2IHN0eWxlPSJiYWNrZ3JvdW5kOnZhcigtLWJn"
    "Mik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6MTBweDtwYWRk"
    "aW5nOjIwcHggMjJweCI+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OmdyaWQ7Z3JpZC10"
    "ZW1wbGF0ZS1jb2x1bW5zOjFmciAxZnI7Z2FwOjE0cHggMjBweCI+CiAgICAgICAgICAgIDxkaXY+"
    "CiAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4"
    "dDIpO21hcmdpbi1ib3R0b206NXB4Ij4KICAgICAgICAgICAgICAgIFZpcnVzVG90YWwgQVBJIEtl"
    "eQogICAgICAgICAgICAgICAgPGEgaHJlZj0iaHR0cHM6Ly93d3cudmlydXN0b3RhbC5jb20vZ3Vp"
    "L2pvaW4tdXMiIHRhcmdldD0iX2JsYW5rIiAKICAgICAgICAgICAgICAgICAgIHN0eWxlPSJjb2xv"
    "cjp2YXIoLS1hY2NlbnQpO2ZvbnQtc2l6ZToxMXB4O21hcmdpbi1sZWZ0OjZweCI+b2J0ZW5lciBn"
    "cmF0aXMg4oaSPC9hPgogICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgIDxpbnB1dCB0"
    "eXBlPSJwYXNzd29yZCIgaWQ9ImNmZy12dC1rZXkiIHBsYWNlaG9sZGVyPSJQZWdhIHR1IEFQSSBr"
    "ZXkgYXF1w60iCiAgICAgICAgICAgICAgICBzdHlsZT0id2lkdGg6MTAwJTtiYWNrZ3JvdW5kOnZh"
    "cigtLWJnMyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIyKTsKICAgICAgICAgICAgICAg"
    "ICAgICAgICBib3JkZXItcmFkaXVzOjZweDtwYWRkaW5nOjhweCAxMnB4O2NvbG9yOnZhcigtLXRl"
    "eHQpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pOwogICAgICAgICAgICAgICAgICAgICAgIGZvbnQt"
    "c2l6ZToxMnB4O291dGxpbmU6bm9uZSI+CiAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1z"
    "aXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDMpO21hcmdpbi10b3A6NHB4Ij5VUkxzICsgSVBzICsg"
    "aGFzaGVzIMK3IDUwMCByZXEvZMOtYSBmcmVlPC9kaXY+CiAgICAgICAgICAgIDwvZGl2PgogICAg"
    "ICAgICAgICA8ZGl2PgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxMnB4O2Nv"
    "bG9yOnZhcigtLXRleHQyKTttYXJnaW4tYm90dG9tOjVweCI+CiAgICAgICAgICAgICAgICBBYnVz"
    "ZUlQREIgQVBJIEtleQogICAgICAgICAgICAgICAgPGEgaHJlZj0iaHR0cHM6Ly93d3cuYWJ1c2Vp"
    "cGRiLmNvbS9yZWdpc3RlciIgdGFyZ2V0PSJfYmxhbmsiCiAgICAgICAgICAgICAgICAgICBzdHls"
    "ZT0iY29sb3I6dmFyKC0tYWNjZW50KTtmb250LXNpemU6MTFweDttYXJnaW4tbGVmdDo2cHgiPm9i"
    "dGVuZXIgZ3JhdGlzIOKGkjwvYT4KICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICA8"
    "aW5wdXQgdHlwZT0icGFzc3dvcmQiIGlkPSJjZmctYWJ1c2Uta2V5IiBwbGFjZWhvbGRlcj0iUGVn"
    "YSB0dSBBUEkga2V5IGFxdcOtIgogICAgICAgICAgICAgICAgc3R5bGU9IndpZHRoOjEwMCU7YmFj"
    "a2dyb3VuZDp2YXIoLS1iZzMpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyMik7CiAgICAg"
    "ICAgICAgICAgICAgICAgICAgYm9yZGVyLXJhZGl1czo2cHg7cGFkZGluZzo4cHggMTJweDtjb2xv"
    "cjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTp2YXIoLS1tb25vKTsKICAgICAgICAgICAgICAgICAg"
    "ICAgICBmb250LXNpemU6MTJweDtvdXRsaW5lOm5vbmUiPgogICAgICAgICAgICAgIDxkaXYgc3R5"
    "bGU9ImZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLXRleHQzKTttYXJnaW4tdG9wOjRweCI+UmVw"
    "dXRhY2nDs24gSVBzIMK3IDEwMDAgcmVxL2TDrWEgZnJlZTwvZGl2PgogICAgICAgICAgICA8L2Rp"
    "dj4KICAgICAgICAgICAgPGRpdj4KICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6"
    "MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bWFyZ2luLWJvdHRvbTo1cHgiPgogICAgICAgICAgICAg"
    "ICAgSVBJbmZvIFRva2VuCiAgICAgICAgICAgICAgICA8YSBocmVmPSJodHRwczovL2lwaW5mby5p"
    "by9zaWdudXAiIHRhcmdldD0iX2JsYW5rIgogICAgICAgICAgICAgICAgICAgc3R5bGU9ImNvbG9y"
    "OnZhcigtLWFjY2VudCk7Zm9udC1zaXplOjExcHg7bWFyZ2luLWxlZnQ6NnB4Ij5vYnRlbmVyIGdy"
    "YXRpcyDihpI8L2E+CiAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgPGlucHV0IHR5"
    "cGU9InBhc3N3b3JkIiBpZD0iY2ZnLWlwaW5mby10b2tlbiIgcGxhY2Vob2xkZXI9Ik9wY2lvbmFs"
    "IOKAlCA1MGsgcmVxL21lcyBzaW4gdG9rZW4iCiAgICAgICAgICAgICAgICBzdHlsZT0id2lkdGg6"
    "MTAwJTtiYWNrZ3JvdW5kOnZhcigtLWJnMyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIy"
    "KTsKICAgICAgICAgICAgICAgICAgICAgICBib3JkZXItcmFkaXVzOjZweDtwYWRkaW5nOjhweCAx"
    "MnB4O2NvbG9yOnZhcigtLXRleHQpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pOwogICAgICAgICAg"
    "ICAgICAgICAgICAgIGZvbnQtc2l6ZToxMnB4O291dGxpbmU6bm9uZSI+CiAgICAgICAgICAgICAg"
    "PGRpdiBzdHlsZT0iZm9udC1zaXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDMpO21hcmdpbi10b3A6"
    "NHB4Ij5HZW9sb2NhbGl6YWNpw7NuIElQcyDCtyBvcGNpb25hbDwvZGl2PgogICAgICAgICAgICA8"
    "L2Rpdj4KICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmZs"
    "ZXgtZW5kO3BhZGRpbmctYm90dG9tOjRweCI+CiAgICAgICAgICAgICAgPGRpdiBzdHlsZT0id2lk"
    "dGg6MTAwJSI+CiAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6MTJweDtjb2xv"
    "cjp2YXIoLS10ZXh0Mik7bWFyZ2luLWJvdHRvbTo1cHgiPlNpbiBrZXkgbmVjZXNhcmlhPC9kaXY+"
    "CiAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10"
    "ZXh0Myk7bGluZS1oZWlnaHQ6MS43Ij4KICAgICAgICAgICAgICAgICAg4pyTIElQSW5mbyAoNTBr"
    "IHJlcS9tZXMpPGJyPgogICAgICAgICAgICAgICAgICDinJMgV0hPSVMgLyBSREFQIChpbGltaXRh"
    "ZG8pCiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAg"
    "ICAgPC9kaXY+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDxkaXYgc3R5bGU9Im1hcmdpbi10"
    "b3A6MTZweDtkaXNwbGF5OmZsZXg7Z2FwOjEwcHg7YWxpZ24taXRlbXM6Y2VudGVyIj4KICAgICAg"
    "ICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IiBpZD0iYnRuLXNhdmUtY2ZnIj5H"
    "dWFyZGFyIGNvbmZpZ3VyYWNpw7NuPC9idXR0b24+CiAgICAgICAgICAgIDxzcGFuIGlkPSJjZmct"
    "c3RhdHVzIiBzdHlsZT0iZm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDMpIj48L3NwYW4+"
    "CiAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDxkaXYgc3R5bGU9Im1hcmdpbi10b3A6MTBweDtw"
    "YWRkaW5nOjEwcHggMTRweDtiYWNrZ3JvdW5kOnJnYmEoNTksMTMwLDI0NiwuMDYpOwogICAgICAg"
    "ICAgICAgICAgICAgICAgYm9yZGVyOjFweCBzb2xpZCByZ2JhKDU5LDEzMCwyNDYsLjE1KTtib3Jk"
    "ZXItcmFkaXVzOjZweDsKICAgICAgICAgICAgICAgICAgICAgIGZvbnQtc2l6ZToxMnB4O2NvbG9y"
    "OnZhcigtLXRleHQyKTtsaW5lLWhlaWdodDoxLjYiPgogICAgICAgICAgICBMYXMga2V5cyBzZSBn"
    "dWFyZGFuIGVuIDxjb2RlIHN0eWxlPSJmb250LWZhbWlseTp2YXIoLS1tb25vKTtjb2xvcjp2YXIo"
    "LS1jeWFuKSI+bWFpbGV2YWwuY2ZnPC9jb2RlPiAKICAgICAgICAgICAganVudG8gYWwgc2NyaXB0"
    "LiBObyBzZSBlbnbDrWFuIGEgbmluZ8O6biBzZXJ2aWRvciBleHRlcm5vIHNhbHZvIGEgbGFzIEFQ"
    "SXMgY29uZmlndXJhZGFzLgogICAgICAgICAgPC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAgIDwv"
    "ZGl2PgogICAgPC9kaXY+CiAgPC9kaXY+CgogICAgPGRpdiBpZD0idGFiLXJhdyIgc3R5bGU9ImRp"
    "c3BsYXk6bm9uZSI+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIj4KICAgICAgPGRpdiBjbGFzcz0i"
    "c2VjLXRpdGxlIj5DYWJlY2VyYXMgY29tcGxldGFzIChyYXcpPC9kaXY+CiAgICAgIDxkaXYgY2xh"
    "c3M9InJhdy1ib3giIGlkPSJyYXctYm94Ij48L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2PgoKPC9k"
    "aXY+PCEtLSAvcmVzdWx0cyAtLT4KPC9kaXY+PCEtLSAvd3JhcCAtLT4KCjxzY3JpcHQ+Cid1c2Ug"
    "c3RyaWN0JzsKCi8vIOKUgOKUgCBIZWxwZXJzIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApmdW5jdGlvbiBlc2MocykgewogIHJldHVybiBT"
    "dHJpbmcocyA9PSBudWxsID8gJycgOiBzKQogICAgLnJlcGxhY2UoLyYvZywnJmFtcDsnKS5yZXBs"
    "YWNlKC88L2csJyZsdDsnKS5yZXBsYWNlKC8+L2csJyZndDsnKTsKfQoKZnVuY3Rpb24gZWwoaWQp"
    "IHsKICBjb25zdCBlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogIGlmICghZSkgY29u"
    "c29sZS53YXJuKCdlbGVtZW50byBubyBlbmNvbnRyYWRvOicsIGlkKTsKICByZXR1cm4gZTsKfQoK"
    "ZnVuY3Rpb24gYXV0aEJhZGdlKHJlc3VsdCkgewogIGNvbnN0IHIgPSAocmVzdWx0IHx8ICdub25l"
    "JykudG9Mb3dlckNhc2UoKTsKICBpZiAociA9PT0gJ3Bhc3MnIHx8IHIgPT09ICdiZXN0Z3Vlc3Nw"
    "YXNzJykgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1wYXNzIj5QQVNTPC9zcGFuPmA7CiAg"
    "aWYgKHIgPT09ICdwcmVzZW50X3VudmVyaWZpZWQnKSAgICAgICAgICAgICByZXR1cm4gYDxzcGFu"
    "IGNsYXNzPSJiYWRnZSBiLXdhcm4iPlBSRVNFTlRFPC9zcGFuPmA7CiAgaWYgKHIgPT09ICdzb2Z0"
    "ZmFpbCcgfHwgciA9PT0gJ25ldXRyYWwnKSAgICByZXR1cm4gYDxzcGFuIGNsYXNzPSJiYWRnZSBi"
    "LXdhcm4iPiR7ci50b1VwcGVyQ2FzZSgpfTwvc3Bhbj5gOwogIGlmIChyID09PSAnbm9uZScpICAg"
    "ICAgICAgICAgICAgICAgICAgICAgICAgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25l"
    "Ij5OT05FPC9zcGFuPmA7CiAgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1mYWlsIj4ke3Iu"
    "dG9VcHBlckNhc2UoKX08L3NwYW4+YDsKfQoKZnVuY3Rpb24gYXV0aENhcmRDb2xvcihyZXN1bHQp"
    "IHsKICBjb25zdCByID0gKHJlc3VsdCB8fCAnbm9uZScpLnRvTG93ZXJDYXNlKCk7CiAgaWYgKHIg"
    "PT09ICdwYXNzJyB8fCByID09PSAnYmVzdGd1ZXNzcGFzcycpICByZXR1cm4gJ3JnYmEoMzQsMTk3"
    "LDk0LC40KSc7CiAgaWYgKHIgPT09ICdzb2Z0ZmFpbCcgfHwgciA9PT0gJ25ldXRyYWwnIHx8IHIg"
    "PT09ICdwcmVzZW50X3VudmVyaWZpZWQnKSByZXR1cm4gJ3JnYmEoMjQ1LDE1OCwxMSwuMzUpJzsK"
    "ICBpZiAociA9PT0gJ25vbmUnKSAgICAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybiAndmFy"
    "KC0tYm9yZGVyKSc7CiAgcmV0dXJuICdyZ2JhKDIzOSw2OCw2OCwuNCknOwp9CgpmdW5jdGlvbiBh"
    "dXRoQ2FyZENvbG9yMihyZXN1bHQpIHsKICBjb25zdCByID0gKHJlc3VsdCB8fCAnbm9uZScpLnRv"
    "TG93ZXJDYXNlKCk7CiAgaWYgKHIgPT09ICdwYXNzJyB8fCByID09PSAnYmVzdGd1ZXNzcGFzcycp"
    "ICByZXR1cm4gJ3ZhcigtLWdyZWVuKSc7CiAgaWYgKHIgPT09ICdzb2Z0ZmFpbCcgfHwgciA9PT0g"
    "J25ldXRyYWwnIHx8IHIgPT09ICdwcmVzZW50X3VudmVyaWZpZWQnKSByZXR1cm4gJ3ZhcigtLWFt"
    "YmVyKSc7CiAgaWYgKHIgPT09ICdub25lJykgICAgICAgICAgICAgICAgICAgICAgICAgICByZXR1"
    "cm4gJ3ZhcigtLXRleHQzKSc7CiAgcmV0dXJuICd2YXIoLS1yZWQpJzsKfQoKZnVuY3Rpb24gZGVs"
    "YXlGbXQocykgewogIGlmIChzID09IG51bGwpIHJldHVybiAnJzsKICBpZiAocyA8IDApICAgIHJl"
    "dHVybiBgPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+4pqgICR7c31zPC9zcGFuPmA7CiAgaWYg"
    "KHMgPCA2MCkgICByZXR1cm4gYDxzcGFuIGNsYXNzPSJiYWRnZSBiLW5vbmUiPiske3N9czwvc3Bh"
    "bj5gOwogIGlmIChzIDwgMzYwMCkgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25lIj4r"
    "JHtNYXRoLnJvdW5kKHMvNjApfW08L3NwYW4+YDsKICByZXR1cm4gYDxzcGFuIGNsYXNzPSJiYWRn"
    "ZSBiLW5vbmUiPiske01hdGgucm91bmQocy8zNjAwKX1oPC9zcGFuPmA7Cn0KCi8vIOKUgOKUgCBU"
    "YWIgc3dpdGNoaW5nIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApk"
    "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGFicy1yb3cnKS5hZGRFdmVudExpc3RlbmVyKCdjbGlj"
    "aycsIGZ1bmN0aW9uKGUpIHsKICBjb25zdCB0YWIgPSBlLnRhcmdldC5jbG9zZXN0KCdbZGF0YS10"
    "YWJdJyk7CiAgaWYgKCF0YWIpIHJldHVybjsKICBjb25zdCBuYW1lID0gdGFiLmRhdGFzZXQudGFi"
    "OwogIFsncmllc2dvJywnaWRlbnRpZGFkJywnYXV0ZW50aWNhY2lvbicsJ2RucycsJ3J1dGEnLCdj"
    "b250ZW5pZG8nLCd4aGVhZGVycycsJ2ludGVsaWdlbmNpYScsJ3JhdyddLmZvckVhY2godCA9PiB7"
    "CiAgICBjb25zdCBwYW5lbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0YWItJyArIHQpOwog"
    "ICAgaWYgKHBhbmVsKSBwYW5lbC5zdHlsZS5kaXNwbGF5ID0gdCA9PT0gbmFtZSA/ICdibG9jaycg"
    "OiAnbm9uZSc7CiAgfSk7CiAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnRhYicpLmZvckVh"
    "Y2godCA9PiB0LmNsYXNzTGlzdC50b2dnbGUoJ2FjdGl2ZScsIHQuZGF0YXNldC50YWIgPT09IG5h"
    "bWUpKTsKfSk7CgovLyDilIDilIAgQVBJIGhlYWx0aCDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIAKKGFzeW5jIGZ1bmN0aW9uIGNoZWNrQXBpKCkgewog"
    "IHRyeSB7CiAgICBjb25zdCByID0gYXdhaXQgZmV0Y2goJy9hcGkvaGVhbHRoJywgeyBzaWduYWw6"
    "IEFib3J0U2lnbmFsLnRpbWVvdXQoMzAwMCkgfSk7CiAgICBpZiAoci5vaykgewogICAgICBlbCgn"
    "YXBpLWRvdCcpLmNsYXNzTmFtZSA9ICdhcGktZG90IG9rJzsKICAgICAgZWwoJ2FwaS1sYmwnKS50"
    "ZXh0Q29udGVudCA9ICdBUEkgYWN0aXZhJzsKICAgIH0gZWxzZSB7IHRocm93IG5ldyBFcnJvcigp"
    "OyB9CiAgfSBjYXRjaCB7CiAgICBlbCgnYXBpLWRvdCcpLmNsYXNzTmFtZSA9ICdhcGktZG90IGVy"
    "cic7CiAgICBlbCgnYXBpLWxibCcpLnRleHRDb250ZW50ID0gJ0FQSSBubyBkaXNwb25pYmxlJzsK"
    "ICB9Cn0pKCk7CgovLyDilIDilIAgVXBsb2FkIGNvbnRyb2xzIOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgApjb25zdCBkeiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkcm9w"
    "Wm9uZScpOwpkei5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsICgpID0+IGVsKCdmaWxlSW5wdXQn"
    "KS5jbGljaygpKTsKZHouYWRkRXZlbnRMaXN0ZW5lcignZHJhZ292ZXInLCBlID0+IHsgZS5wcmV2"
    "ZW50RGVmYXVsdCgpOyBkei5jbGFzc0xpc3QuYWRkKCdkcmFnJyk7IH0pOwpkei5hZGRFdmVudExp"
    "c3RlbmVyKCdkcmFnbGVhdmUnLCAoKSA9PiBkei5jbGFzc0xpc3QucmVtb3ZlKCdkcmFnJykpOwpk"
    "ei5hZGRFdmVudExpc3RlbmVyKCdkcm9wJywgZSA9PiB7CiAgZS5wcmV2ZW50RGVmYXVsdCgpOyBk"
    "ei5jbGFzc0xpc3QucmVtb3ZlKCdkcmFnJyk7CiAgaWYgKGUuZGF0YVRyYW5zZmVyLmZpbGVzWzBd"
    "KSB1cGxvYWQoZS5kYXRhVHJhbnNmZXIuZmlsZXNbMF0pOwp9KTsKZG9jdW1lbnQuZ2V0RWxlbWVu"
    "dEJ5SWQoJ2ZpbGVJbnB1dCcpLmFkZEV2ZW50TGlzdGVuZXIoJ2NoYW5nZScsIGUgPT4gewogIGlm"
    "IChlLnRhcmdldC5maWxlc1swXSkgdXBsb2FkKGUudGFyZ2V0LmZpbGVzWzBdKTsKfSk7CmRvY3Vt"
    "ZW50LmdldEVsZW1lbnRCeUlkKCdidG5TZWxlY3QnKS5hZGRFdmVudExpc3RlbmVyKCdjbGljaycs"
    "ICgpID0+IGVsKCdmaWxlSW5wdXQnKS5jbGljaygpKTsKZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQo"
    "J2J0blJlc2V0JykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCByZXNldEFwcCk7CgoKZnVuY3Rp"
    "b24gcmVzZXRBcHAoKSB7CiAgZWwoJ3VwbG9hZC1zZWN0aW9uJykuc3R5bGUuZGlzcGxheSA9ICdi"
    "bG9jayc7CiAgZWwoJ3Jlc3VsdHMnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogIGVsKCdsb2Fk"
    "aW5nJykuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICBlbCgndXBsb2FkLWVycm9yJykuaW5uZXJI"
    "VE1MID0gJyc7CiAgZWwoJ2ZpbGVJbnB1dCcpLnZhbHVlID0gJyc7CiAgX3Jlc2V0UGhhc2VzKCk7"
    "Cn0KCmZ1bmN0aW9uIF9ydW5QaGFzZXModG90YWxNcykgewogIGNvbnN0IHBoYXNlcyA9IFswLDEs"
    "MiwzLDRdOwogIGNvbnN0IGRlbGF5cyA9IFswLCB0b3RhbE1zKjAuMTUsIHRvdGFsTXMqMC4zNSwg"
    "dG90YWxNcyowLjU1LCB0b3RhbE1zKjAuODBdOwogIHBoYXNlcy5mb3JFYWNoKChpLCBpZHgpID0+"
    "IHsKICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAvLyBNYXJjYXIgYW50ZXJpb3IgY29tbyBk"
    "b25lCiAgICAgIGlmIChpZHggPiAwKSB7CiAgICAgICAgY29uc3QgcHJldiA9IGVsKCdwaGFzZS0n"
    "ICsgcGhhc2VzW2lkeC0xXSk7CiAgICAgICAgaWYgKHByZXYpIHsgcHJldi5jbGFzc0xpc3QucmVt"
    "b3ZlKCdhY3RpdmUnKTsgcHJldi5jbGFzc0xpc3QuYWRkKCdkb25lJyk7CiAgICAgICAgICBwcmV2"
    "LnF1ZXJ5U2VsZWN0b3IoJy5waGFzZS1sYmwnKS50ZXh0Q29udGVudCA9ICfinJMgJyArIHByZXYu"
    "cXVlcnlTZWxlY3RvcignLnBoYXNlLWxibCcpLnRleHRDb250ZW50LnJlcGxhY2UoJ+KckyAnLCcn"
    "KTsgfQogICAgICB9CiAgICAgIGNvbnN0IGN1ciA9IGVsKCdwaGFzZS0nICsgaSk7CiAgICAgIGlm"
    "IChjdXIpIGN1ci5jbGFzc0xpc3QuYWRkKCdhY3RpdmUnKTsKICAgIH0sIGRlbGF5c1tpZHhdKTsK"
    "ICB9KTsKfQoKZnVuY3Rpb24gX2ZpbmlzaFBoYXNlcygpIHsKICBbMCwxLDIsMyw0XS5mb3JFYWNo"
    "KGkgPT4gewogICAgY29uc3QgZWwyID0gZWwoJ3BoYXNlLScgKyBpKTsKICAgIGlmIChlbDIpIHsg"
    "ZWwyLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOyBlbDIuY2xhc3NMaXN0LmFkZCgnZG9uZScp"
    "OyB9CiAgfSk7Cn0KCmZ1bmN0aW9uIF9yZXNldFBoYXNlcygpIHsKICBbMCwxLDIsMyw0XS5mb3JF"
    "YWNoKGkgPT4gewogICAgY29uc3QgZWwyID0gZWwoJ3BoYXNlLScgKyBpKTsKICAgIGlmIChlbDIp"
    "IHsgZWwyLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScsJ2RvbmUnKTsgfQogIH0pOwp9Cgphc3lu"
    "YyBmdW5jdGlvbiB1cGxvYWQoZmlsZSkgewogIGVsKCd1cGxvYWQtc2VjdGlvbicpLnN0eWxlLmRp"
    "c3BsYXkgPSAnbm9uZSc7CiAgZWwoJ2xvYWRpbmcnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsK"
    "ICBlbCgnbG9hZGluZy1tc2cnKS50ZXh0Q29udGVudCA9ICdBbmFsaXphbmRvICcgKyBmaWxlLm5h"
    "bWUgKyAnLi4uJzsKICBlbCgncmVzdWx0cycpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgX3Jl"
    "c2V0UGhhc2VzKCk7CiAgX3J1blBoYXNlcyg0MDAwKTsgLy8gZXN0aW1hY2nDs24gZGUgNHMKCiAg"
    "Y29uc3QgZmQgPSBuZXcgRm9ybURhdGEoKTsKICBmZC5hcHBlbmQoJ2ZpbGUnLCBmaWxlKTsKCiAg"
    "bGV0IGRhdGE7CiAgdHJ5IHsKICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKCcvYXBpL2FuYWx5"
    "emUnLCB7IG1ldGhvZDogJ1BPU1QnLCBib2R5OiBmZCB9KTsKICAgIGRhdGEgPSBhd2FpdCByZXMu"
    "anNvbigpOwogICAgX2ZpbmlzaFBoYXNlcygpOwogICAgaWYgKCFyZXMub2spIHRocm93IG5ldyBF"
    "cnJvcihkYXRhLmRldGFpbCB8fCAnRXJyb3IgSFRUUCAnICsgcmVzLnN0YXR1cyk7CiAgfSBjYXRj"
    "aChlKSB7CiAgICBlbCgnbG9hZGluZycpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICBlbCgn"
    "dXBsb2FkLXNlY3Rpb24nKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgIF9yZXNldFBoYXNl"
    "cygpOwogICAgLy8gTWVuc2FqZSBkZSBlcnJvciBhbWlnYWJsZQogICAgbGV0IGVyck1zZyA9IGUu"
    "bWVzc2FnZSB8fCAnRXJyb3IgZGVzY29ub2NpZG8nOwogICAgbGV0IGVyckhpbnQgPSAnJzsKICAg"
    "IGlmIChlcnJNc2cuaW5jbHVkZXMoJ2ZldGNoJykgfHwgZXJyTXNnLmluY2x1ZGVzKCdGYWlsZWQn"
    "KSkgewogICAgICBlcnJNc2cgPSAnTm8gc2UgcHVkbyBjb25lY3RhciBjb24gZWwgc2Vydmlkb3In"
    "OwogICAgICBlcnJIaW50ID0gJ0NvbXBydWViYSBxdWUgbWFpbGV2YWwucHkgZXN0w6EgZW4gZWpl"
    "Y3VjacOzbiBlbiBlbCBwdWVydG8gY29ycmVjdG8uJzsKICAgIH0gZWxzZSBpZiAoZXJyTXNnLmlu"
    "Y2x1ZGVzKCdDb250ZW50LUxlbmd0aCcpIHx8IGVyck1zZy5pbmNsdWRlcygnbXVsdGlwYXJ0Jykp"
    "IHsKICAgICAgZXJyTXNnID0gJ0Vycm9yIGFsIGVudmlhciBlbCBmaWNoZXJvJzsKICAgICAgZXJy"
    "SGludCA9ICdJbnTDqW50YWxvIGRlIG51ZXZvIG8gY29tcHJ1ZWJhIHF1ZSBlbCBmaWNoZXJvIG5v"
    "IGVzdMOhIGRhw7FhZG8uJzsKICAgIH0gZWxzZSBpZiAoZXJyTXNnLnRvTG93ZXJDYXNlKCkuaW5j"
    "bHVkZXMoJ21zZycpIHx8IGVyck1zZy5pbmNsdWRlcygnZXh0cmFjdCcpKSB7CiAgICAgIGVyck1z"
    "ZyA9ICdFcnJvciBhbCBwcm9jZXNhciBlbCBmaWNoZXJvIC5tc2cnOwogICAgICBlcnJIaW50ID0g"
    "J0FzZWfDunJhdGUgZGUgcXVlIGV4dHJhY3QtbXNnIGVzdMOhIGluc3RhbGFkbzogcGlwIGluc3Rh"
    "bGwgZXh0cmFjdC1tc2cnOwogICAgfQogICAgZWwoJ3VwbG9hZC1lcnJvcicpLmlubmVySFRNTCA9"
    "CiAgICAgICc8ZGl2IGNsYXNzPSJlcnJvci1ib3giPicgKwogICAgICAgICc8ZGl2IHN0eWxlPSJm"
    "b250LXdlaWdodDo1MDA7bWFyZ2luLWJvdHRvbTo0cHgiPuKaoCAnICsgZXNjKGVyck1zZykgKyAn"
    "PC9kaXY+JyArCiAgICAgICAgKGVyckhpbnQgPyAnPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHg7"
    "Y29sb3I6dmFyKC0tdGV4dDIpO21hcmdpbi10b3A6NHB4Ij4nICsgZXNjKGVyckhpbnQpICsgJzwv"
    "ZGl2PicgOiAnJykgKwogICAgICAgICc8ZGl2IHN0eWxlPSJmb250LXNpemU6MTFweDtjb2xvcjp2"
    "YXIoLS10ZXh0Myk7bWFyZ2luLXRvcDo2cHg7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubykiPicgKyBl"
    "c2MoZS5tZXNzYWdlKSArICc8L2Rpdj4nICsKICAgICAgJzwvZGl2Pic7CiAgICByZXR1cm47CiAg"
    "fQoKICBlbCgnbG9hZGluZycpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgZWwoJ3Jlc3VsdHMn"
    "KS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKCiAgdHJ5IHsKICAgIHJlbmRlcihkYXRhKTsKICB9"
    "IGNhdGNoKGUpIHsKICAgIGNvbnNvbGUuZXJyb3IoJ0Vycm9yIGVuIHJlbmRlcigpOicsIGUpOwog"
    "ICAgZWwoJ3Jlc3VsdHMnKS5pbm5lckhUTUwgPSAnPGRpdiBjbGFzcz0iZXJyb3ItYm94IiBzdHls"
    "ZT0ibWFyZ2luLXRvcDoyMHB4Ij5FcnJvciBhbCBtb3N0cmFyIHJlc3VsdGFkb3M6ICcgKyBlc2Mo"
    "ZS5tZXNzYWdlKSArICc8YnI+PHNtYWxsPicgKyBlc2MoZS5zdGFjaykgKyAnPC9zbWFsbD48L2Rp"
    "dj4nOwogIH0KfQoKLy8g4pSA4pSAIE1haW4gcmVuZGVyIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApmdW5jdGlvbiByZW5kZXIoZCkgewoKICAvLyBGaWxl"
    "IGJhcgogIGVsKCdyZXMtZmlsZW5hbWUnKS50ZXh0Q29udGVudCA9IGQuZmlsZW5hbWUgfHwgJyc7"
    "CiAgZWwoJ3Jlcy1tZXRhJykudGV4dENvbnRlbnQgPQogICAgKGQudG90YWxfaGVhZGVycyB8fCAw"
    "KSArICcgY2FiZWNlcmFzIMK3ICcgKwogICAgKGQudG90YWxfaG9wcyB8fCAwKSArICcgc2FsdG8o"
    "cykgwrcgJyArCiAgICBuZXcgRGF0ZShkLmFuYWx5c2lzX3RzKS50b0xvY2FsZVRpbWVTdHJpbmco"
    "KTsKCiAgLy8gV2FybmluZyBib3gKICBjb25zdCB3YXJuV3JhcCA9IGVsKCd3YXJuLWJveC13cmFw"
    "Jyk7CiAgaWYgKGQucGFyc2Vfd2FybmluZykgewogICAgd2FybldyYXAuaW5uZXJIVE1MID0KICAg"
    "ICAgJzxkaXYgY2xhc3M9Indhcm4tYm94Ij4nICsKICAgICAgICAnPGRpdiBjbGFzcz0id2Fybi1p"
    "Y29uIj7imqA8L2Rpdj4nICsKICAgICAgICAnPGRpdj48ZGl2IGNsYXNzPSJ3YXJuLXRpdGxlIj5G"
    "aWNoZXJvIHNpbiBjYWJlY2VyYXMgZGUgdHJhbnNwb3J0ZTwvZGl2PicgKwogICAgICAgICc8ZGl2"
    "IGNsYXNzPSJ3YXJuLWJvZHkiPicgKyBlc2MoZC5wYXJzZV93YXJuaW5nKSArICc8L2Rpdj48L2Rp"
    "dj4nICsKICAgICAgJzwvZGl2Pic7CiAgfSBlbHNlIHsKICAgIHdhcm5XcmFwLmlubmVySFRNTCA9"
    "ICcnOwogIH0KCiAgLy8gQXV0aCBiYW5uZXIKICBlbCgnYmFubmVyLWZyb20nKS50ZXh0Q29udGVu"
    "dCA9IGQuZnJvbV9yYXcgfHwgJyhzaW4gcmVtaXRlbnRlKSc7CiAgZWwoJ2Jhbm5lci1zdWInKS50"
    "ZXh0Q29udGVudCA9CiAgICAn4oaSICcgKyAoZC50byB8fCAn4oCUJykgKyAnICDCtyAgJyArIChk"
    "LnN1YmplY3QgfHwgJyhzaW4gYXN1bnRvKScpOwoKICBjb25zdCBhdXRoID0gZC5hdXRoIHx8IHt9"
    "OwogIGNvbnN0IHNwZlIgID0gKGF1dGguc3BmICB8fCB7fSkucmVzdWx0IHx8ICdub25lJzsKICBj"
    "b25zdCBka2ltUiA9IChhdXRoLmRraW0gfHwge30pLnJlc3VsdCB8fCAnbm9uZSc7CiAgY29uc3Qg"
    "ZG1hcmNSPSAoYXV0aC5kbWFyY3x8IHt9KS5yZXN1bHQgfHwgJ25vbmUnOwogIGNvbnN0IGFyY1Ig"
    "ID0gKGF1dGguYXJjICB8fCB7fSkucmVzdWx0IHx8ICdub25lJzsKCiAgbGV0IGJhbm5lckhUTUwg"
    "PSAnJzsKICBbWydTUEYnLHNwZlJdLFsnREtJTScsZGtpbVJdLFsnRE1BUkMnLGRtYXJjUl0sWydB"
    "UkMnLGFyY1JdXS5mb3JFYWNoKChbbGJsLHJdKSA9PiB7CiAgICBiYW5uZXJIVE1MICs9CiAgICAg"
    "ICc8ZGl2IGNsYXNzPSJhdXRoLWNoaXAiPicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJhdXRoLWNo"
    "aXAtbGJsIj4nICsgbGJsICsgJzwvZGl2PicgKwogICAgICAgIGF1dGhCYWRnZShyKSArCiAgICAg"
    "ICc8L2Rpdj4nOwogIH0pOwogIGlmIChkLmF0dGFjaG1lbnRzICYmIGQuYXR0YWNobWVudHMubGVu"
    "Z3RoKSB7CiAgICBiYW5uZXJIVE1MICs9ICc8ZGl2IGNsYXNzPSJhdXRoLWNoaXAiPjxkaXYgY2xh"
    "c3M9ImF1dGgtY2hpcC1sYmwiPkFkanVudG9zPC9kaXY+JyArCiAgICAgICc8c3BhbiBjbGFzcz0i"
    "YmFkZ2UgYi13YXJuIj4nICsgZC5hdHRhY2htZW50cy5sZW5ndGggKyAnPC9zcGFuPjwvZGl2Pic7"
    "CiAgfQogIGlmIChkLnNwYW1fZmxhZyA9PT0gdHJ1ZSkgewogICAgYmFubmVySFRNTCArPSAnPGRp"
    "diBjbGFzcz0iYXV0aC1jaGlwIj48ZGl2IGNsYXNzPSJhdXRoLWNoaXAtbGJsIj5TcGFtPC9kaXY+"
    "JyArCiAgICAgICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1mYWlsIj5GTEFHPC9zcGFuPjwvZGl2Pic7"
    "CiAgfSBlbHNlIGlmIChkLnNwYW1fc2NvcmUgIT0gbnVsbCkgewogICAgY29uc3QgY2xzID0gZC5z"
    "cGFtX3Njb3JlID49IDUgPyAnYi13YXJuJyA6ICdiLXBhc3MnOwogICAgYmFubmVySFRNTCArPSAn"
    "PGRpdiBjbGFzcz0iYXV0aC1jaGlwIj48ZGl2IGNsYXNzPSJhdXRoLWNoaXAtbGJsIj5TcGFtIHNj"
    "b3JlPC9kaXY+JyArCiAgICAgICc8c3BhbiBjbGFzcz0iYmFkZ2UgJyArIGNscyArICciPicgKyBk"
    "LnNwYW1fc2NvcmUgKyAnPC9zcGFuPjwvZGl2Pic7CiAgfQogIGlmIChkLmZpcnN0X3B1YmxpY19p"
    "cCkgewogICAgYmFubmVySFRNTCArPSAnPGRpdiBjbGFzcz0iYXV0aC1jaGlwIj48ZGl2IGNsYXNz"
    "PSJhdXRoLWNoaXAtbGJsIj5JUCBvcmlnZW48L2Rpdj4nICsKICAgICAgJzxzcGFuIGNsYXNzPSJi"
    "YWRnZSBiLWN5YW4iIHN0eWxlPSJmb250LXNpemU6MTBweCI+JyArIGVzYyhkLmZpcnN0X3B1Ymxp"
    "Y19pcCkgKyAnPC9zcGFuPjwvZGl2Pic7CiAgfQogIGVsKCdiYW5uZXItYXV0aHMnKS5pbm5lckhU"
    "TUwgPSBiYW5uZXJIVE1MOwoKICAvLyBDb3VudGVycwogIC8vIEd1YXJkYXIgcmVzdWx0YWRvIHBh"
    "cmEgZXhwb3J0YXIgeSBlbnJpY2htZW50CiAgd2luZG93Ll9sYXN0UmVzdWx0ID0gZDsKICBfY3Vy"
    "cmVudEFuYWx5c2lzID0gZDsKICByZXNldEVucmljaG1lbnQoKTsKCiAgLy8gUmVuZGVyIHJpc2sg"
    "c2NvcmUgKHByaW1lcmEgcGVzdGHDsWEpCiAgcmVuZGVyUmlzayhkKTsKICByZW5kZXJEbnMoZCk7"
    "CgogIGVsKCd0Yy1pZCcpLnRleHRDb250ZW50ICAgPSBkLnRvdGFsX2hlYWRlcnMgfHwgMDsKICBl"
    "bCgndGMtcnV0YScpLnRleHRDb250ZW50ID0gZC50b3RhbF9ob3BzIHx8IDA7CiAgZWwoJ3RjLWNv"
    "bnQnKS50ZXh0Q29udGVudCA9ICgoZC5hdHRhY2htZW50c3x8W10pLmxlbmd0aCArIChkLnVybHN8"
    "fFtdKS5sZW5ndGgpOwogIGVsKCd0Yy14aCcpLnRleHRDb250ZW50ICAgPSBPYmplY3Qua2V5cyhk"
    "LnNlY3VyaXR5X2hlYWRlcnN8fHt9KS5sZW5ndGg7CgogIC8vIOKUgOKUgCBUYWIgSWRlbnRpZGFk"
    "IOKUgOKUgAogIGNvbnN0IGNhcmREZWZzID0gWwogICAgWydGcm9tJywgICAgICAgICAgIGQuZnJv"
    "bV9yYXddLAogICAgWydGcm9tIChwYXJzZWQpJywgIGQuZnJvbV9hZGRyXSwKICAgIFsnUmVwbHkt"
    "VG8nLCAgICAgICBkLnJlcGx5X3RvXSwKICAgIFsnUmV0dXJuLVBhdGgnLCAgICBkLnJldHVybl9w"
    "YXRoXSwKICAgIFsnRGVsaXZlcmVkLVRvJywgICBkLmRlbGl2ZXJlZF90b10sCiAgICBbJ0VudmVs"
    "b3BlLVRvJywgICAgZC5lbnZlbG9wZV90b10sCiAgICBbJ1RvJywgICAgICAgICAgICAgZC50b10s"
    "CiAgICBbJ0NDJywgICAgICAgICAgICAgZC5jY10sCiAgICBbJ0JDQycsICAgICAgICAgICAgZC5i"
    "Y2NdLAogICAgWydTdWJqZWN0JywgICAgICAgIGQuc3ViamVjdF0sCiAgICBbJ0RhdGUnLCAgICAg"
    "ICAgICAgZC5kYXRlXSwKICAgIFsnTWVzc2FnZS1JRCcsICAgICBkLm1lc3NhZ2VfaWRdLAogICAg"
    "WydYLU1haWxlciAvIFVBJywgIGQubWFpbGVyXSwKICAgIFsnQ29udGVudC1UeXBlJywgICBkLmNv"
    "bnRlbnRfdHlwZV0sCiAgICBbJ01JTUUtVmVyc2lvbicsICAgZC5taW1lX3ZlcnNpb25dLAogICAg"
    "WydFbmNvZGluZycsICAgICAgIGQuZW5jb2RpbmddLAogICAgWydQcmlvcml0eScsICAgICAgIGQu"
    "cHJpb3JpdHldLAogICAgWydCdWxrIC8gTGlzdCcsICAgIGQuaXNfYnVsayA/ICdTw60gKFByZWNl"
    "ZGVuY2UgYnVsayBvIExpc3QtSWQgcHJlc2VudGUpJyA6ICcnXSwKICAgIFsnSVAgT3JpZ2VuJywg"
    "ICAgICBkLmZpcnN0X3B1YmxpY19pcF0sCiAgXTsKICBlbCgnaWQtY2FyZHMnKS5pbm5lckhUTUwg"
    "PSBjYXJkRGVmcwogICAgLmZpbHRlcigoWyx2XSkgPT4gdikKICAgIC5tYXAoKFtrLHZdKSA9Pgog"
    "ICAgICAnPGRpdiBjbGFzcz0iaWNhcmQiPicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJpY2FyZC1r"
    "Ij4nICsgZXNjKGspICsgJzwvZGl2PicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJpY2FyZC12Ij4n"
    "ICsgZXNjKHYpICsgJzwvZGl2PicgKwogICAgICAnPC9kaXY+JwogICAgKS5qb2luKCcnKTsKCiAg"
    "Ly8gUmVwbHktVG8gYWxlcnQKICBjb25zdCBydEFsZXJ0ID0gZWwoJ2FsZXJ0LXJlcGx5dG8nKTsK"
    "ICBpZiAoZC5yZXBseV90b19kb21haW4gJiYgZC5mcm9tX2RvbWFpbiAmJiBkLnJlcGx5X3RvX2Rv"
    "bWFpbiAhPT0gZC5mcm9tX2RvbWFpbikgewogICAgcnRBbGVydC5pbm5lckhUTUwgPQogICAgICAn"
    "PGRpdiBjbGFzcz0iZmluZGluZyBmLWNyaXQiIHN0eWxlPSJtYXJnaW4tdG9wOjEwcHgiPicgKwog"
    "ICAgICAgICc8ZGl2IGNsYXNzPSJmaS1pY29uIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDIzOSw2"
    "OCw2OCwuMjUpO2NvbG9yOnZhcigtLXJlZCkiPuKaoDwvZGl2PicgKwogICAgICAgICc8ZGl2Pjxk"
    "aXYgY2xhc3M9ImZpLXRpdGxlIiBzdHlsZT0iY29sb3I6dmFyKC0tcmVkKSI+UmVwbHktVG8gYXB1"
    "bnRhIGEgZG9taW5pbyBkaWZlcmVudGUgYWwgRnJvbTwvZGl2PicgKwogICAgICAgICc8ZGl2IGNs"
    "YXNzPSJmaS1kZXRhaWwiPkZyb206IEAnICsgZXNjKGQuZnJvbV9kb21haW4pICsgJyDihpIgUmVw"
    "bHktVG86IEAnICsgZXNjKGQucmVwbHlfdG9fZG9tYWluKSArICc8L2Rpdj4nICsKICAgICAgICAn"
    "PC9kaXY+PC9kaXY+JzsKICB9IGVsc2UgewogICAgcnRBbGVydC5pbm5lckhUTUwgPSAnJzsKICB9"
    "CgogIC8vIOKUgOKUgCBUYWIgQXV0ZW50aWNhY2nDs24g4pSA4pSACiAgZWwoJ2F1dGgtZ3JpZCcp"
    "LmlubmVySFRNTCA9IFtbJ3NwZicsc3BmUl0sWydka2ltJyxka2ltUl0sWydkbWFyYycsZG1hcmNS"
    "XSxbJ2FyYycsYXJjUl1dLm1hcCgoW2sscl0pID0+CiAgICAnPGRpdiBjbGFzcz0iYXV0aC1jYXJk"
    "IiBzdHlsZT0iYm9yZGVyLWNvbG9yOicgKyBhdXRoQ2FyZENvbG9yKHIpICsgJyI+JyArCiAgICAg"
    "ICc8ZGl2IGNsYXNzPSJhdXRoLWNhcmQtbmFtZSI+JyArIGsudG9VcHBlckNhc2UoKSArICc8L2Rp"
    "dj4nICsKICAgICAgJzxkaXYgY2xhc3M9ImF1dGgtY2FyZC12YWwiIHN0eWxlPSJjb2xvcjonICsg"
    "YXV0aENhcmRDb2xvcjIocikgKyAnIj4nICsgci50b1VwcGVyQ2FzZSgpICsgJzwvZGl2PicgKwog"
    "ICAgJzwvZGl2PicKICApLmpvaW4oJycpOwoKICBjb25zdCBhdXRoUm93cyA9IFsKICAgIFsnQXV0"
    "aGVudGljYXRpb24tUmVzdWx0cycsICAgICAoYXV0aC5yYXdfaGVhZGVyfHwnJykudHJpbSgpXSwK"
    "ICAgIFsnU1BGIHJlc3VsdGFkbycsICAgICAgICAgICAgICAgKGF1dGguc3BmfHx7fSkucmF3X3Zh"
    "bHVlfHwnJ10sCiAgICBbJ0RLSU0gcmVzdWx0YWRvJywgICAgICAgICAgICAgIChhdXRoLmRraW18"
    "fHt9KS5yYXdfdmFsdWV8fCcnXSwKICAgIFsnRE1BUkMgcmVzdWx0YWRvJywgICAgICAgICAgICAg"
    "KGF1dGguZG1hcmN8fHt9KS5yYXdfdmFsdWV8fCcnXSwKICAgIFsnQVJDIHJlc3VsdGFkbycsICAg"
    "ICAgICAgICAgICAgKGF1dGguYXJjfHx7fSkucmF3X3ZhbHVlfHwnJ10sCiAgICBbJ0FSQy1BdXRo"
    "ZW50aWNhdGlvbi1SZXN1bHRzJywgKGF1dGguYXJjX2hlYWRlcnx8JycpLnRyaW0oKV0sCiAgICBb"
    "J1JlY2VpdmVkLVNQRicsICAgICAgICAgICAgICAgKGF1dGgucmVjZWl2ZWRfc3BmfHwnJykudHJp"
    "bSgpXSwKICAgIFsnREtJTS1TaWduYXR1cmUnLCAgICAgICAgICAgICAoYXV0aC5ka2ltX3NpZ25h"
    "dHVyZXx8JycpLnRyaW0oKV0sCiAgXS5maWx0ZXIoKFssdl0pID0+IHYpOwoKICBlbCgnYXV0aC1k"
    "ZXRhaWwnKS5pbm5lckhUTUwgPSBhdXRoUm93cy5sZW5ndGgKICAgID8gYXV0aFJvd3MubWFwKChb"
    "ayx2XSkgPT4KICAgICAgICAnPHRyPjx0ZCBjbGFzcz0idGQtayI+JyArIGVzYyhrKSArICc8L3Rk"
    "Pjx0ZCBjbGFzcz0idGQtdiI+JyArIGVzYyh2KSArICc8L3RkPjwvdHI+JwogICAgICApLmpvaW4o"
    "JycpCiAgICA6ICc8dHI+PHRkIGNvbHNwYW49IjIiIGNsYXNzPSJlbXB0eSI+U2luIGRhdG9zIGRl"
    "IGF1dGVudGljYWNpw7NuIGVuIGxhcyBjYWJlY2VyYXMuPC90ZD48L3RyPic7CgogIC8vIOKUgOKU"
    "gCBUYWIgUnV0YSDilIDilIAKICBjb25zdCBob3BzID0gZC5ob3BzIHx8IFtdOwogIGVsKCdob3Bz"
    "LWxpc3QnKS5pbm5lckhUTUwgPSBob3BzLmxlbmd0aCA9PT0gMAogICAgPyAnPGRpdiBjbGFzcz0i"
    "ZW1wdHkiPk5vIHNlIGVuY29udHJhcm9uIGNhYmVjZXJhcyBSZWNlaXZlZC48L2Rpdj4nCiAgICA6"
    "IGhvcHMubWFwKGggPT4KICAgICAgICAnPGRpdiBjbGFzcz0iaG9wIj4nICsKICAgICAgICAgICc8"
    "ZGl2IGNsYXNzPSJob3AtaGVhZCI+JyArCiAgICAgICAgICAgICc8ZGl2IGNsYXNzPSJob3AtbnVt"
    "Ij4nICsgaC5pbmRleCArICc8L2Rpdj4nICsKICAgICAgICAgICAgKGguaXAgPyAnPHNwYW4gY2xh"
    "c3M9ImJhZGdlIGItY3lhbiI+JyArIGVzYyhoLmlwKSArICc8L3NwYW4+JyA6ICcnKSArCiAgICAg"
    "ICAgICAgIChoLmlwX3R5cGUgJiYgaC5pcCA/ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25lIj4n"
    "ICsgZXNjKGguaXBfdHlwZSkgKyAnPC9zcGFuPicgOiAnJykgKwogICAgICAgICAgICAoaC53aXRo"
    "X3Byb3RvY29sID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLWluZm8iPicgKyBlc2MoaC53aXRoX3By"
    "b3RvY29sKSArICc8L3NwYW4+JyA6ICcnKSArCiAgICAgICAgICAgIGRlbGF5Rm10KGguZGVsYXlf"
    "c2Vjb25kcykgKwogICAgICAgICAgICAnPHNwYW4gc3R5bGU9ImZvbnQtc2l6ZToxMXB4O2NvbG9y"
    "OnZhcigtLXRleHQzKTttYXJnaW4tbGVmdDphdXRvO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pIj4n"
    "ICsgZXNjKGgudGltZXN0YW1wKSArICc8L3NwYW4+JyArCiAgICAgICAgICAnPC9kaXY+JyArCiAg"
    "ICAgICAgICAnPGRpdiBjbGFzcz0iaG9wLWJvZHkiPicgKwogICAgICAgICAgICAoaC5mcm9tX2hv"
    "c3QgPyAnPGRpdiBjbGFzcz0iaG9wLWZpZWxkIj48c3Bhbj5EZTwvc3Bhbj4nICsgZXNjKGguZnJv"
    "bV9ob3N0KSArICc8L2Rpdj4nIDogJycpICsKICAgICAgICAgICAgKGguYnlfaG9zdCAgID8gJzxk"
    "aXYgY2xhc3M9ImhvcC1maWVsZCI+PHNwYW4+UG9yPC9zcGFuPicgKyBlc2MoaC5ieV9ob3N0KSAr"
    "ICc8L2Rpdj4nIDogJycpICsKICAgICAgICAgICc8L2Rpdj4nICsKICAgICAgICAnPC9kaXY+Jwog"
    "ICAgICApLmpvaW4oJycpOwoKICAvLyDilIDilIAgVGFiIENvbnRlbmlkbyDigJQgQWRqdW50b3Mg"
    "4pSA4pSACiAgY29uc3QgYXR0YWNobWVudHMgPSBkLmF0dGFjaG1lbnRzIHx8IFtdOwogIGVsKCdh"
    "dHRhY2gtbGlzdCcpLmlubmVySFRNTCA9IGF0dGFjaG1lbnRzLmxlbmd0aCA9PT0gMAogICAgPyAn"
    "PGRpdiBjbGFzcz0iZW1wdHkiPk5vIHNlIGRldGVjdGFyb24gYWRqdW50b3MuPC9kaXY+JwogICAg"
    "OiBhdHRhY2htZW50cy5tYXAoYSA9PiB7CiAgICAgICAgY29uc3QgY2xzICA9IGEuY2F0ZWdvcnk9"
    "PT0nZGFuZ2Vyb3VzJyA/ICdmLWNyaXQnIDogYS5jYXRlZ29yeT09PSdzdXNwaWNpb3VzJyA/ICdm"
    "LWhpZ2gnIDogJ2YtbG93JzsKICAgICAgICBjb25zdCBpYyAgID0gYS5jYXRlZ29yeT09PSdkYW5n"
    "ZXJvdXMnID8gJ3JnYmEoMjM5LDY4LDY4LC4yNSknIDogYS5jYXRlZ29yeT09PSdzdXNwaWNpb3Vz"
    "JyA/ICdyZ2JhKDI0NSwxNTgsMTEsLjIpJyA6ICdyZ2JhKDEyMiwxNDQsMTc2LC4xKSc7CiAgICAg"
    "ICAgY29uc3QgdGMgICA9IGEuY2F0ZWdvcnk9PT0nZGFuZ2Vyb3VzJyA/ICd2YXIoLS1yZWQpJyA6"
    "IGEuY2F0ZWdvcnk9PT0nc3VzcGljaW91cycgPyAndmFyKC0tYW1iZXIpJyA6ICd2YXIoLS10ZXh0"
    "MiknOwogICAgICAgIGNvbnN0IGJkZ2UgPSBhLmNhdGVnb3J5PT09J2Rhbmdlcm91cycgPyAnPHNw"
    "YW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+UEVMSUdST1NPPC9zcGFuPicKICAgICAgICAgICAgICAg"
    "ICAgIDogYS5jYXRlZ29yeT09PSdzdXNwaWNpb3VzJyA/ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi13"
    "YXJuIj5TT1NQRUNIT1NPPC9zcGFuPicKICAgICAgICAgICAgICAgICAgIDogJzxzcGFuIGNsYXNz"
    "PSJiYWRnZSBiLW5vbmUiPm5vcm1hbDwvc3Bhbj4nOwogICAgICAgIHJldHVybiAnPGRpdiBjbGFz"
    "cz0iZmluZGluZyAnICsgY2xzICsgJyIgc3R5bGU9Im1hcmdpbi1ib3R0b206NnB4Ij4nICsKICAg"
    "ICAgICAgICc8ZGl2IGNsYXNzPSJmaS1pY29uIiBzdHlsZT0iYmFja2dyb3VuZDonICsgaWMgKyAn"
    "O2NvbG9yOicgKyB0YyArICciPvCfk448L2Rpdj4nICsKICAgICAgICAgICc8ZGl2PjxkaXYgY2xh"
    "c3M9ImZpLXRpdGxlIiBzdHlsZT0iY29sb3I6I2ZmZiI+JyArIGVzYyhhLmZpbGVuYW1lKSArICc8"
    "L2Rpdj4nICsKICAgICAgICAgICc8ZGl2IGNsYXNzPSJmaS1kZXRhaWwiPicgKyBiZGdlICsgKGEu"
    "Y29udGVudF90eXBlID8gJyAmbmJzcDsnICsgZXNjKGEuY29udGVudF90eXBlKSA6ICcnKSArIChh"
    "LmV4dGVuc2lvbiA/ICcgwrcgLicgKyBlc2MoYS5leHRlbnNpb24pIDogJycpICsgJzwvZGl2Picg"
    "KwogICAgICAgICAgJzwvZGl2PjwvZGl2Pic7CiAgICAgIH0pLmpvaW4oJycpOwoKICAvLyDilIDi"
    "lIAgVGFiIENvbnRlbmlkbyDigJQgVVJMcyDilIDilIAKICBjb25zdCB1cmxzID0gZC51cmxzIHx8"
    "IFtdOwogIGVsKCd1cmwtbGlzdCcpLmlubmVySFRNTCA9IHVybHMubGVuZ3RoID09PSAwCiAgICA/"
    "ICc8ZGl2IGNsYXNzPSJlbXB0eSI+Tm8gc2UgZGV0ZWN0YXJvbiBVUkxzIGVuIGVsIGN1ZXJwbyBk"
    "ZWwgbWVuc2FqZS48L2Rpdj4nCiAgICA6ICc8ZGl2IGNsYXNzPSJ1cmwtd3JhcCI+JyArCiAgICAg"
    "ICAgJzxkaXYgY2xhc3M9InVybC1oZWFkIj4nICsgdXJscy5sZW5ndGggKyAnIFVSTChzKSBleHRy"
    "YcOtZGEocyk8L2Rpdj4nICsKICAgICAgICB1cmxzLm1hcCh1ID0+CiAgICAgICAgICAnPGRpdiBj"
    "bGFzcz0idXJsLWl0ZW0iPicgKwogICAgICAgICAgICAodS5pc19zaG9ydGVuZXIgPyAnPHNwYW4g"
    "Y2xhc3M9ImJhZGdlIGItZmFpbCI+YWNvcnRhZGE8L3NwYW4+JyA6ICc8c3BhbiBjbGFzcz0iYmFk"
    "Z2UgYi1pbmZvIj51cmw8L3NwYW4+JykgKwogICAgICAgICAgICAnPHNwYW4+JyArIGVzYyh1LnVy"
    "bCkgKyAnPC9zcGFuPicgKwogICAgICAgICAgICAodS5kb21haW4gPyAnPHNwYW4gc3R5bGU9ImNv"
    "bG9yOnZhcigtLXRleHQzKTt3aGl0ZS1zcGFjZTpub3dyYXA7Zm9udC1zaXplOjEwcHgiPicgKyBl"
    "c2ModS5kb21haW4pICsgJzwvc3Bhbj4nIDogJycpICsKICAgICAgICAgICc8L2Rpdj4nCiAgICAg"
    "ICAgKS5qb2luKCcnKSArCiAgICAgICc8L2Rpdj4nOwoKICAvLyDilIDilIAgVGFiIFgtSGVhZGVy"
    "cyDilIDilIAKICBjb25zdCBzaCA9IGQuc2VjdXJpdHlfaGVhZGVycyB8fCB7fTsKICBjb25zdCBz"
    "aEVudHJpZXMgPSBPYmplY3QuZW50cmllcyhzaCk7CiAgZWwoJ3hoLXRhYmxlJykuaW5uZXJIVE1M"
    "ID0gc2hFbnRyaWVzLmxlbmd0aCA9PT0gMAogICAgPyAnPHRyPjx0ZCBjb2xzcGFuPSIyIiBjbGFz"
    "cz0iZW1wdHkiPlNpbiBjYWJlY2VyYXMgZGUgc2VndXJpZGFkIGRldGVjdGFkYXMuPC90ZD48L3Ry"
    "PicKICAgIDogc2hFbnRyaWVzLm1hcCgoW2ssdl0pID0+CiAgICAgICAgJzx0cj48dGQgY2xhc3M9"
    "InRkLWsiPicgKyBlc2MoaykgKyAnPC90ZD48dGQgY2xhc3M9InRkLXYiPicgKyBlc2ModikgKyAn"
    "PC90ZD48L3RyPicKICAgICAgKS5qb2luKCcnKTsKCiAgLy8g4pSA4pSAIFRhYiBSYXcg4pSA4pSA"
    "CiAgZWwoJ3Jhdy1ib3gnKS50ZXh0Q29udGVudCA9IGQuYWxsX2hlYWRlcnNfcmF3IHx8ICcoc2lu"
    "IGRhdG9zKSc7CgogIC8vIEFjdGl2YXIgdGFiIGlkZW50aWRhZAogIFsncmllc2dvJywnaWRlbnRp"
    "ZGFkJywnYXV0ZW50aWNhY2lvbicsJ2RucycsJ3J1dGEnLCdjb250ZW5pZG8nLCd4aGVhZGVycycs"
    "J2ludGVsaWdlbmNpYScsJ3JhdyddLmZvckVhY2godCA9PiB7CiAgICBjb25zdCBwID0gZG9jdW1l"
    "bnQuZ2V0RWxlbWVudEJ5SWQoJ3RhYi0nICsgdCk7CiAgICBpZiAocCkgcC5zdHlsZS5kaXNwbGF5"
    "ID0gdCA9PT0gJ3JpZXNnbycgPyAnYmxvY2snIDogJ25vbmUnOwogIH0pOwogIGRvY3VtZW50LnF1"
    "ZXJ5U2VsZWN0b3JBbGwoJy50YWInKS5mb3JFYWNoKHQgPT4gewogICAgdC5jbGFzc0xpc3QudG9n"
    "Z2xlKCdhY3RpdmUnLCB0LmRhdGFzZXQudGFiID09PSAncmllc2dvJyk7CiAgfSk7Cn0KCi8vIOKU"
    "gOKUgCBTYW1wbGUgZW1haWxzIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgApmdW5jdGlvbiBsb2FkU2FtcGxlKHR5cGUpIHsKICBjb25zdCBwaGlzaGluZyA9CiAgICAn"
    "RnJvbTogIlNvcG9ydGUgQmFuY2FyaW8iIDxzb3BvcnRlQGJhbmNvLXBoaXNodGVzdC5pbz5cclxu"
    "JyArCiAgICAnVG86IHZpY3RpbWFAZW1wcmVzYS5jb21cclxuJyArCiAgICAnUmVwbHktVG86IGNv"
    "YnJvc0Bkb21pbmlvLW1hbGljaW9zby5ydVxyXG4nICsKICAgICdTdWJqZWN0OiBVcmdlbnRlOiBW"
    "ZXJpZmlxdWUgc3UgY3VlbnRhXHJcbicgKwogICAgJ0RhdGU6IE1vbiwgMTQgQXByIDIwMjUgMDk6"
    "MjM6MTEgKzAwMDBcclxuJyArCiAgICAnTWVzc2FnZS1JRDogPGZha2VAcGhpc2h0ZXN0LmlvPlxy"
    "XG4nICsKICAgICdNSU1FLVZlcnNpb246IDEuMFxyXG4nICsKICAgICdDb250ZW50LVR5cGU6IG11"
    "bHRpcGFydC9taXhlZDsgYm91bmRhcnk9ImIxIlxyXG4nICsKICAgICdYLU1haWxlcjogUEhQTWFp"
    "bGVyIDUuMi4yMlxyXG4nICsKICAgICdYLVNwYW0tU2NvcmU6IDkuOFxyXG4nICsKICAgICdYLVNw"
    "YW0tRmxhZzogWUVTXHJcbicgKwogICAgJ0F1dGhlbnRpY2F0aW9uLVJlc3VsdHM6IG14LmVtcHJl"
    "c2EuY29tO1xyXG4nICsKICAgICcgICAgICAgc3BmPWZhaWwgc210cC5tYWlsZnJvbT1iYW5jby1w"
    "aGlzaHRlc3QuaW87XHJcbicgKwogICAgJyAgICAgICBka2ltPWZhaWwgaGVhZGVyLmQ9YmFuY28t"
    "cGhpc2h0ZXN0LmlvO1xyXG4nICsKICAgICcgICAgICAgZG1hcmM9ZmFpbCBhY3Rpb249cXVhcmFu"
    "dGluZSBoZWFkZXIuZnJvbT1iYW5jby1waGlzaHRlc3QuaW9cclxuJyArCiAgICAnUmVjZWl2ZWQ6"
    "IGZyb20gbWFpbC5waGlzaHRlc3QuaW8gKDE4NS4yMjAuMTAxLjQ1KVxyXG4nICsKICAgICcgICAg"
    "ICAgYnkgbXguZW1wcmVzYS5jb20gd2l0aCBFU01UUFM7IE1vbiwgMTQgQXByIDIwMjUgMDk6MjM6"
    "NDUgKzAwMDBcclxuJyArCiAgICAnXHJcbicgKwogICAgJy0tYjFcclxuQ29udGVudC1UeXBlOiB0"
    "ZXh0L2h0bWxcclxuXHJcbicgKwogICAgJzxodG1sPjxib2R5PjxhIGhyZWY9Imh0dHA6Ly9iaXQu"
    "bHkvYmFkMTIzIj5WZXJpZmljYXI8L2E+PC9ib2R5PjwvaHRtbD5cclxuJyArCiAgICAnLS1iMVxy"
    "XG5Db250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL29jdGV0LXN0cmVhbVxyXG4nICsKICAgICdDb250"
    "ZW50LURpc3Bvc2l0aW9uOiBhdHRhY2htZW50OyBmaWxlbmFtZT0iZmFjdHVyYS5leGUiXHJcblxy"
    "XG5abUZyWlE9PVxyXG4tLWIxLS1cclxuJzsKCiAgY29uc3QgbGVnaXQgPQogICAgJ0RlbGl2ZXJl"
    "ZC1UbzogdXNlckBnbWFpbC5jb21cclxuJyArCiAgICAnUmVjZWl2ZWQ6IGZyb20gbWFpbC5naXRo"
    "dWIuY29tICgxOTIuMzAuMjUyLjApXHJcbicgKwogICAgJyAgICAgICBieSBteC5nb29nbGUuY29t"
    "IHdpdGggRVNNVFBTOyBUdWUsIDE1IEFwciAyMDI1IDE0OjMyOjEwICswMDAwXHJcbicgKwogICAg"
    "J0F1dGhlbnRpY2F0aW9uLVJlc3VsdHM6IG14Lmdvb2dsZS5jb207XHJcbicgKwogICAgJyAgICAg"
    "ICBka2ltPXBhc3MgaGVhZGVyLmk9QGdpdGh1Yi5jb20gaGVhZGVyLnM9c2VsZWN0b3IxO1xyXG4n"
    "ICsKICAgICcgICAgICAgc3BmPXBhc3Mgc210cC5tYWlsZnJvbT1ub3JlcGx5QGdpdGh1Yi5jb207"
    "XHJcbicgKwogICAgJyAgICAgICBkbWFyYz1wYXNzIChwPU5PTkUpIGhlYWRlci5mcm9tPWdpdGh1"
    "Yi5jb21cclxuJyArCiAgICAnREtJTS1TaWduYXR1cmU6IHY9MTsgYT1yc2Etc2hhMjU2OyBkPWdp"
    "dGh1Yi5jb207IHM9c2VsZWN0b3IxOyBiPWZha2VzaWc9PVxyXG4nICsKICAgICdSZWNlaXZlZC1T"
    "UEY6IHBhc3MgKGdvb2dsZS5jb206IGRvbWFpbiBvZiBub3JlcGx5QGdpdGh1Yi5jb20pIGNsaWVu"
    "dC1pcD0xOTIuMzAuMjUyLjA7XHJcbicgKwogICAgJ0Zyb206IEdpdEh1YiA8bm9yZXBseUBnaXRo"
    "dWIuY29tPlxyXG4nICsKICAgICdUbzogZGV2QGV4YW1wbGUuY29tXHJcbicgKwogICAgJ1N1Ympl"
    "Y3Q6IFBSIG1lcmdlZFxyXG4nICsKICAgICdEYXRlOiBUdWUsIDE1IEFwciAyMDI1IDE0OjMyOjA3"
    "ICswMDAwXHJcbicgKwogICAgJ01lc3NhZ2UtSUQ6IDxhYmMxMjNAZ2l0aHViLmNvbT5cclxuJyAr"
    "CiAgICAnWC1TcGFtLUZsYWc6IE5PXHJcbicgKwogICAgJ1gtU3BhbS1TY29yZTogMC4xXHJcbicg"
    "KwogICAgJ1xyXG5ib2R5XHJcbic7CgogIGNvbnN0IGNvbnRlbnQgPSB0eXBlID09PSAncGhpc2hp"
    "bmcnID8gcGhpc2hpbmcgOiBsZWdpdDsKICBjb25zdCBuYW1lICAgID0gdHlwZSA9PT0gJ3BoaXNo"
    "aW5nJyA/ICdlamVtcGxvLXBoaXNoaW5nLmVtbCcgOiAnZWplbXBsby1sZWdpdC5lbWwnOwogIHVw"
    "bG9hZChuZXcgRmlsZShbY29udGVudF0sIG5hbWUsIHsgdHlwZTogJ3RleHQvcGxhaW4nIH0pKTsK"
    "Cn0KCi8vIOKUgOKUgCBSaXNrIHNjb3JlIHJlbmRlciDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIAKZnVuY3Rpb24gcmVuZGVyUmlzayhkKSB7CiAgY29uc3QgcmlzayA9IGQucmlzayB8fCB7"
    "fTsKICBjb25zdCBzY29yZSA9IHJpc2suc2NvcmUgIT0gbnVsbCA/IHJpc2suc2NvcmUgOiAxMDA7"
    "CiAgY29uc3QgbGV2ZWwgPSByaXNrLmxldmVsIHx8ICdzYWZlJzsKICBjb25zdCBsYWJlbCA9IHJp"
    "c2subGFiZWwgfHwgJyc7CiAgY29uc3QgZmluZGluZ3MgPSByaXNrLmZpbmRpbmdzIHx8IFtdOwog"
    "IGNvbnN0IGJyZWFrZG93biA9IHJpc2suYnJlYWtkb3duIHx8IHt9OwoKICAvLyBDb250YWRvciBl"
    "biBlbCB0YWIKICBlbCgndGMtcmlzaycpLnRleHRDb250ZW50ID0gc2NvcmU7CgogIC8vIENvbG9y"
    "IHNlZ8O6biBuaXZlbAogIGNvbnN0IGNvbCA9IHsKICAgIHNhZmU6ICcjMjJjNTVlJywgbG93OiAn"
    "Izg0Y2MxNicsCiAgICBtZWRpdW06ICcjZjU5ZTBiJywgaGlnaDogJyNmOTczMTYnLCBjcml0aWNh"
    "bDogJyNlZjQ0NDQnCiAgfVtsZXZlbF0gfHwgJyM3YTkwYjAnOwoKICAvLyBHYXVnZSBTVkcgY2ly"
    "Y3VsYXIKICBjb25zdCByID0gMzQsIGNpcmMgPSAyICogTWF0aC5QSSAqIHI7CiAgY29uc3QgZGFz"
    "aCA9IChzY29yZSAvIDEwMCkgKiBjaXJjOwoKICBlbCgncmlzay1zY29yZS1iYW5uZXInKS5pbm5l"
    "ckhUTUwgPQogICAgJzxkaXYgY2xhc3M9InJpc2stYmFubmVyIj4nICsKICAgICAgJzxkaXYgY2xh"
    "c3M9InJpc2stZ2F1Z2UiPicgKwogICAgICAgICc8c3ZnIHdpZHRoPSI4MCIgaGVpZ2h0PSI4MCIg"
    "dmlld0JveD0iMCAwIDgwIDgwIj4nICsKICAgICAgICAgICc8Y2lyY2xlIGN4PSI0MCIgY3k9IjQw"
    "IiByPSInICsgciArICciIGZpbGw9Im5vbmUiIHN0cm9rZT0idmFyKC0tYmc0KSIgc3Ryb2tlLXdp"
    "ZHRoPSI3Ii8+JyArCiAgICAgICAgICAnPGNpcmNsZSBjeD0iNDAiIGN5PSI0MCIgcj0iJyArIHIg"
    "KyAnIiBmaWxsPSJub25lIiBzdHJva2U9IicgKyBjb2wgKyAnIiBzdHJva2Utd2lkdGg9IjciJyAr"
    "CiAgICAgICAgICAnICBzdHJva2UtZGFzaGFycmF5PSInICsgZGFzaC50b0ZpeGVkKDEpICsgJyAn"
    "ICsgY2lyYy50b0ZpeGVkKDEpICsgJyInICsKICAgICAgICAgICcgIHN0cm9rZS1saW5lY2FwPSJy"
    "b3VuZCIgc3R5bGU9InRyYW5zaXRpb246c3Ryb2tlLWRhc2hhcnJheSAuOHMgZWFzZSIvPicgKwog"
    "ICAgICAgICc8L3N2Zz4nICsKICAgICAgICAnPGRpdiBjbGFzcz0icmlzay1nYXVnZS1udW0iPicg"
    "KwogICAgICAgICAgJzxkaXYgY2xhc3M9InJpc2stZ2F1Z2UtdmFsIiBzdHlsZT0iY29sb3I6JyAr"
    "IGNvbCArICciPicgKyBzY29yZSArICc8L2Rpdj4nICsKICAgICAgICAgICc8ZGl2IGNsYXNzPSJy"
    "aXNrLWdhdWdlLWxibCI+LyAxMDA8L2Rpdj4nICsKICAgICAgICAnPC9kaXY+JyArCiAgICAgICc8"
    "L2Rpdj4nICsKICAgICAgJzxkaXYgY2xhc3M9InJpc2staW5mbyI+JyArCiAgICAgICAgJzxkaXYg"
    "Y2xhc3M9InJpc2stbGV2ZWwiIHN0eWxlPSJjb2xvcjonICsgY29sICsgJyI+JyArIHJpc2tMZXZl"
    "bExhYmVsKGxldmVsKSArICc8L2Rpdj4nICsKICAgICAgICAnPGRpdiBjbGFzcz0icmlzay1sYWJl"
    "bCI+JyArIGVzYyhsYWJlbCkgKyAnPC9kaXY+JyArCiAgICAgICAgJzxkaXYgY2xhc3M9InJpc2st"
    "YnJlYWtkb3duIj4nICsKICAgICAgICAgIE9iamVjdC5lbnRyaWVzKGJyZWFrZG93bikubWFwKChb"
    "aywgdl0pID0+CiAgICAgICAgICAgICc8ZGl2IGNsYXNzPSJyYi1jaGlwIj4nICsKICAgICAgICAg"
    "ICAgICAnPGRpdiBjbGFzcz0icmItY2hpcC1sYmwiPicgKyBrICsgJzwvZGl2PicgKwogICAgICAg"
    "ICAgICAgICc8ZGl2IGNsYXNzPSJyYi1jaGlwLXZhbCIgc3R5bGU9ImNvbG9yOicgKyAodiA8IC0x"
    "MCA/ICd2YXIoLS1yZWQpJyA6IHYgPCAwID8gJ3ZhcigtLWFtYmVyKScgOiAndmFyKC0tdGV4dDIp"
    "JykgKyAnIj4nICsKICAgICAgICAgICAgICAodiA9PT0gMCA/ICfigJQnIDogdikgKyAnPC9kaXY+"
    "JyArCiAgICAgICAgICAgICc8L2Rpdj4nCiAgICAgICAgICApLmpvaW4oJycpICsKICAgICAgICAn"
    "PC9kaXY+JyArCiAgICAgICc8L2Rpdj4nICsKICAgICc8L2Rpdj4nOwoKICAvLyBGaW5kaW5ncwog"
    "IGNvbnN0IFNUWUxFUyA9IHsKICAgIGNyaXRpY2FsOiB7IGNsczonZi1jcml0JywgaWM6J3JnYmEo"
    "MjM5LDY4LDY4LC4yNSknLCB0YzonI2ZmNmI2YicsIGljb246J+KclScgfSwKICAgIGhpZ2g6ICAg"
    "ICB7IGNsczonZi1oaWdoJywgaWM6J3JnYmEoMjM5LDY4LDY4LC4xOCknLCB0YzondmFyKC0tcmVk"
    "KScsIGljb246J+KaoCcgfSwKICAgIG1lZGl1bTogICB7IGNsczonZi1tZWQnLCAgaWM6J3JnYmEo"
    "MjQ1LDE1OCwxMSwuMiknLCB0YzondmFyKC0tYW1iZXIpJywgaWNvbjon4pqgJyB9LAogICAgbG93"
    "OiAgICAgIHsgY2xzOidmLWxvdycsICBpYzoncmdiYSgxMjIsMTQ0LDE3NiwuMSknLCB0YzondmFy"
    "KC0tdGV4dDIpJywgaWNvbjonwrcnIH0sCiAgICBpbmZvOiAgICAgeyBjbHM6J2YtaW5mbycsIGlj"
    "OidyZ2JhKDYsMTgyLDIxMiwuMiknLCAgIHRjOid2YXIoLS1jeWFuKScsIGljb246J2knIH0sCiAg"
    "ICBvazogICAgICAgeyBjbHM6J2Ytb2snLCAgIGljOidyZ2JhKDM0LDE5Nyw5NCwuMiknLCAgIHRj"
    "Oid2YXIoLS1ncmVlbiknLCBpY29uOifinJMnIH0sCiAgfTsKCiAgaWYgKGZpbmRpbmdzLmxlbmd0"
    "aCA9PT0gMCkgewogICAgZWwoJ3Jpc2stZmluZGluZ3MnKS5pbm5lckhUTUwgPSAnPGRpdiBjbGFz"
    "cz0iZW1wdHkiPlNpbiBoYWxsYXpnb3MuPC9kaXY+JzsKICB9IGVsc2UgewogICAgLy8gQWdydXBh"
    "ciBwb3Igc2V2ZXJpZGFkCiAgICBjb25zdCBPUkRFUiA9IFsnY3JpdGljYWwnLCdoaWdoJywnbWVk"
    "aXVtJywnbG93JywnaW5mbycsJ29rJ107CiAgICBjb25zdCBMQUJFTFNfRVMgPSB7Y3JpdGljYWw6"
    "J0Nyw610aWNvJyxoaWdoOidBbHRvJyxtZWRpdW06J01lZGlvJyxsb3c6J0Jham8nLGluZm86J0lu"
    "Zm8nLG9rOidDb3JyZWN0byd9OwogICAgY29uc3QgZ3JvdXBzID0ge307CiAgICBPUkRFUi5mb3JF"
    "YWNoKGx2bCA9PiB7IGdyb3Vwc1tsdmxdID0gZmluZGluZ3MuZmlsdGVyKGYgPT4gZi5sZXZlbCA9"
    "PT0gbHZsKTsgfSk7CgogICAgbGV0IG91dCA9ICcnOwogICAgT1JERVIuZm9yRWFjaChsdmwgPT4g"
    "ewogICAgICBjb25zdCBncm91cCA9IGdyb3Vwc1tsdmxdOwogICAgICBpZiAoIWdyb3VwLmxlbmd0"
    "aCkgcmV0dXJuOwogICAgICBjb25zdCBzID0gU1RZTEVTW2x2bF0gfHwgU1RZTEVTLmluZm87CiAg"
    "ICAgIGNvbnN0IG5lZ2F0aXZlcyA9IGdyb3VwLmZpbHRlcihmID0+IGYuaW1wYWN0IDwgMCk7CiAg"
    "ICAgIGNvbnN0IHRvdGFsSW1wYWN0ID0gZ3JvdXAucmVkdWNlKChhY2MsZikgPT4gYWNjICsgKGYu"
    "aW1wYWN0fHwwKSwgMCk7CiAgICAgIGNvbnN0IGdyb3VwSWQgPSAnZmctJyArIGx2bDsKCiAgICAg"
    "IC8vIENhYmVjZXJhIGRlbCBncnVwbyBjb2xhcHNhYmxlCiAgICAgIG91dCArPSAnPGRpdiBjbGFz"
    "cz0iZmluZGluZy1ncm91cCIgc3R5bGU9Im1hcmdpbi1ib3R0b206OHB4Ij4nICsKICAgICAgICAn"
    "PGRpdiBjbGFzcz0iZmctaGVhZGVyIiBvbmNsaWNrPSJ0b2dnbGVHcm91cChcJycgKyBncm91cElk"
    "ICsgJ1wnKSIgc3R5bGU9IicgKwogICAgICAgICAgJ2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpj"
    "ZW50ZXI7Z2FwOjhweDtwYWRkaW5nOjdweCAxMnB4OycgKwogICAgICAgICAgJ2JhY2tncm91bmQ6"
    "dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1czo4"
    "cHg7JyArCiAgICAgICAgICAnY3Vyc29yOnBvaW50ZXI7dXNlci1zZWxlY3Q6bm9uZTttYXJnaW4t"
    "Ym90dG9tOjRweCI+JyArCiAgICAgICAgICAnPGRpdiBzdHlsZT0id2lkdGg6OHB4O2hlaWdodDo4"
    "cHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDonICsgcy50YyArICc7ZmxleC1zaHJpbms6"
    "MCI+PC9kaXY+JyArCiAgICAgICAgICAnPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHg7Zm9udC13"
    "ZWlnaHQ6NTAwO2NvbG9yOicgKyBzLnRjICsgJztmbGV4OjEiPicgKyBMQUJFTFNfRVNbbHZsXSAr"
    "ICc8L2Rpdj4nICsKICAgICAgICAgICc8ZGl2IHN0eWxlPSJmb250LWZhbWlseTp2YXIoLS1tb25v"
    "KTtmb250LXNpemU6MTFweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsLjA2KTsnICsKICAg"
    "ICAgICAgICAgJ3BhZGRpbmc6MnB4IDhweDtib3JkZXItcmFkaXVzOjRweDtjb2xvcjp2YXIoLS10"
    "ZXh0MikiPicgKyBncm91cC5sZW5ndGggKyAnIGhhbGxhemdvJyArIChncm91cC5sZW5ndGg+MT8n"
    "cyc6JycpICsgJzwvZGl2PicgKwogICAgICAgICAgKHRvdGFsSW1wYWN0ICE9PSAwID8gJzxkaXYg"
    "c3R5bGU9ImZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMXB4O2NvbG9yOicgKwog"
    "ICAgICAgICAgICAodG90YWxJbXBhY3QgPCAwID8gJ3ZhcigtLXJlZCknIDogJ3ZhcigtLWdyZWVu"
    "KScpICsgJzttYXJnaW4tbGVmdDo0cHgiPicgKwogICAgICAgICAgICAodG90YWxJbXBhY3QgPiAw"
    "ID8gJysnIDogJycpICsgdG90YWxJbXBhY3QgKyAnPC9kaXY+JyA6ICcnKSArCiAgICAgICAgICAn"
    "PGRpdiBjbGFzcz0iZmctYXJyb3ciIGlkPSInICsgZ3JvdXBJZCArICctYXJyb3ciIHN0eWxlPSJj"
    "b2xvcjp2YXIoLS10ZXh0Myk7Zm9udC1zaXplOjExcHg7bWFyZ2luLWxlZnQ6NHB4Ij7ilr48L2Rp"
    "dj4nICsKICAgICAgICAnPC9kaXY+JyArCiAgICAgICAgJzxkaXYgaWQ9IicgKyBncm91cElkICsg"
    "JyIgY2xhc3M9ImZnLWJvZHkiPicgKwogICAgICAgIGdyb3VwLm1hcChmID0+IHsKICAgICAgICAg"
    "IHJldHVybiAnPGRpdiBjbGFzcz0iZmluZGluZyAnICsgcy5jbHMgKyAnIiBzdHlsZT0ibWFyZ2lu"
    "LWJvdHRvbTo0cHgiPicgKwogICAgICAgICAgICAnPGRpdiBjbGFzcz0iZmktaWNvbiIgc3R5bGU9"
    "ImJhY2tncm91bmQ6JyArIHMuaWMgKyAnO2NvbG9yOicgKyBzLnRjICsgJyI+JyArIHMuaWNvbiAr"
    "ICc8L2Rpdj4nICsKICAgICAgICAgICAgJzxkaXYgc3R5bGU9ImZsZXg6MSI+JyArCiAgICAgICAg"
    "ICAgICAgJzxkaXYgY2xhc3M9ImZpLXRpdGxlIiBzdHlsZT0iY29sb3I6JyArIHMudGMgKyAnIj4n"
    "ICsgZXNjKGYudGl0bGUpICsgJzwvZGl2PicgKwogICAgICAgICAgICAgICc8ZGl2IGNsYXNzPSJm"
    "aS1kZXRhaWwiPicgKyBlc2MoZi5kZXRhaWwpICsgJzwvZGl2PicgKwogICAgICAgICAgICAnPC9k"
    "aXY+JyArCiAgICAgICAgICAgICc8ZGl2IGNsYXNzPSJmaS1jYXQiPicgKyBlc2MoZi5jYXRlZ29y"
    "eSkgKyAnPC9kaXY+JyArCiAgICAgICAgICAgIChmLmltcGFjdCAhPT0gMCA/ICc8ZGl2IHN0eWxl"
    "PSJmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTBweDtjb2xvcjonICsKICAgICAg"
    "ICAgICAgICAoZi5pbXBhY3QgPCAwID8gJ3ZhcigtLXJlZCknIDogJ3ZhcigtLWdyZWVuKScpICsg"
    "JztmbGV4LXNocmluazowO21hcmdpbi1sZWZ0OjZweCI+JyArCiAgICAgICAgICAgICAgKGYuaW1w"
    "YWN0ID4gMCA/ICcrJyA6ICcnKSArIGYuaW1wYWN0ICsgJzwvZGl2PicgOiAnJykgKwogICAgICAg"
    "ICAgJzwvZGl2Pic7CiAgICAgICAgfSkuam9pbignJykgKwogICAgICAgICc8L2Rpdj48L2Rpdj4n"
    "OwogICAgfSk7CiAgICBlbCgncmlzay1maW5kaW5ncycpLmlubmVySFRNTCA9IG91dDsKCiAgICAv"
    "LyBDb2xhcHNhciBncnVwb3MgZGUgYmFqbyByaWVzZ28gcG9yIGRlZmVjdG8gc2kgaGF5IGNyw610"
    "aWNvcyBvIGFsdG9zCiAgICBjb25zdCBoYXNDcml0aWNhbE9ySGlnaCA9IChncm91cHMuY3JpdGlj"
    "YWx8fFtdKS5sZW5ndGggPiAwIHx8IChncm91cHMuaGlnaHx8W10pLmxlbmd0aCA+IDA7CiAgICBp"
    "ZiAoaGFzQ3JpdGljYWxPckhpZ2gpIHsKICAgICAgWydsb3cnLCdpbmZvJywnb2snXS5mb3JFYWNo"
    "KGx2bCA9PiB7CiAgICAgICAgaWYgKChncm91cHNbbHZsXXx8W10pLmxlbmd0aCA+IDApIGNvbGxh"
    "cHNlR3JvdXAoJ2ZnLScgKyBsdmwpOwogICAgICB9KTsKICAgIH0KICB9CgogIC8vIEJvZHkgYW5h"
    "bHlzaXMKICBjb25zdCBiYSA9IGQuYm9keV9hbmFseXNpcyB8fCB7fTsKICByZW5kZXJCb2R5QW5h"
    "bHlzaXMoYmEpOwp9CgpmdW5jdGlvbiByZW5kZXJCb2R5QW5hbHlzaXMoYmEpIHsKICBpZiAoIWJh"
    "IHx8IHR5cGVvZiBiYSAhPT0gJ29iamVjdCcpIHsKICAgIGVsKCdib2R5LWFuYWx5c2lzJykuaW5u"
    "ZXJIVE1MID0gJzxkaXYgY2xhc3M9ImVtcHR5Ij5TaW4gZGF0b3MgZGUgY3VlcnBvLjwvZGl2Pic7"
    "CiAgICByZXR1cm47CiAgfQoKICBsZXQgaHRtbCA9ICc8ZGl2IGNsYXNzPSJib2R5LWdyaWQiPic7"
    "CiAgaHRtbCArPSBzdGF0Q2FyZCgnUGFsYWJyYXMnLCBiYS53b3JkX2NvdW50IHx8IDApOwogIGh0"
    "bWwgKz0gc3RhdENhcmQoJ0VubGFjZXMnLCBiYS5saW5rX2NvdW50IHx8IDApOwogIGh0bWwgKz0g"
    "c3RhdENhcmQoJ0ltw6FnZW5lcycsIGJhLmltYWdlX2NvdW50IHx8IDApOwogIGh0bWwgKz0gc3Rh"
    "dENhcmQoJ1NvbG8gaW1hZ2VuJywgYmEuaXNfaW1hZ2Vfb25seSA/ICfimqAgU8OtJyA6ICdObycs"
    "CiAgICBiYS5pc19pbWFnZV9vbmx5ID8gJ3ZhcigtLWFtYmVyKScgOiBudWxsKTsKICBodG1sICs9"
    "IHN0YXRDYXJkKCdPQ1InLCBiYS5vY3JfdGV4dCA/ICfinJMgVGV4dG8gZXh0cmHDrWRvJyA6IChi"
    "YS5pc19pbWFnZV9vbmx5ID8gJ1NpbiBkZXBzLicgOiAn4oCUJyksCiAgICBiYS5vY3JfdGV4dCA/"
    "ICd2YXIoLS1ncmVlbiknIDogbnVsbCk7CiAgaHRtbCArPSBzdGF0Q2FyZCgnVHJhY2tpbmcgcGl4"
    "ZWxzJywgKGJhLnRyYWNraW5nX3BpeGVsc3x8W10pLmxlbmd0aCwgKGJhLnRyYWNraW5nX3BpeGVs"
    "c3x8W10pLmxlbmd0aCA+IDAgPyAndmFyKC0tYW1iZXIpJyA6IG51bGwpOwogIGh0bWwgKz0gc3Rh"
    "dENhcmQoJ0Zvcm11bGFyaW9zJywgKGJhLmZvcm1zfHxbXSkubGVuZ3RoLCAoYmEuZm9ybXN8fFtd"
    "KS5sZW5ndGggPiAwID8gJ3ZhcigtLXJlZCknIDogbnVsbCk7CiAgaHRtbCArPSBzdGF0Q2FyZCgn"
    "TGlua3MgZW5nYcOxb3NvcycsIChiYS5taXNtYXRjaGVkX2xpbmtzfHxbXSkubGVuZ3RoLCAoYmEu"
    "bWlzbWF0Y2hlZF9saW5rc3x8W10pLmxlbmd0aCA+IDAgPyAndmFyKC0tcmVkKScgOiBudWxsKTsK"
    "ICAvLyBLZXl3b3JkIGludGVudAogIGNvbnN0IGtpID0gYmEua2V5d29yZF9pbnRlbnQgfHwge307"
    "CiAgY29uc3QgZG9taW5hbnQgPSBraS5kb21pbmFudDsKICBjb25zdCBpbnRlbnRMYWJlbHMgPSB7"
    "dXJnZW5jaWE6J1VyZ2VuY2lhJyxtaWVkbzonTWllZG8vYW1lbmF6YScscmVjb21wZW5zYTonUmVj"
    "b21wZW5zYScsaW1wZXJzb25hY2lvbjonSW1wZXJzb25hY2nDs24nfTsKICBpZiAoZG9taW5hbnQp"
    "IHsKICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9InNlYy10aXRsZSIgc3R5bGU9Im1hcmdpbi10b3A6"
    "MTRweCI+QW7DoWxpc2lzIGRlIGludGVuY2nDs248L2Rpdj4nOwogICAgaHRtbCArPSAnPGRpdiBj"
    "bGFzcz0iYm9keS1ncmlkIiBzdHlsZT0ibWFyZ2luLWJvdHRvbTo4cHgiPic7CiAgICBPYmplY3Qu"
    "ZW50cmllcyhraS5pbnRlbnRzfHx7fSkuZm9yRWFjaCgoW2ludGVudCxjb3VudF0pID0+IHsKICAg"
    "ICAgY29uc3QgY29sID0gaW50ZW50PT09J21pZWRvJz8ndmFyKC0tcmVkKSc6aW50ZW50PT09J3Vy"
    "Z2VuY2lhJz8ndmFyKC0tYW1iZXIpJzppbnRlbnQ9PT0naW1wZXJzb25hY2lvbic/J3ZhcigtLXJl"
    "ZCknOid2YXIoLS10ZXh0MiknOwogICAgICBodG1sICs9IHN0YXRDYXJkKGludGVudExhYmVsc1tp"
    "bnRlbnRdfHxpbnRlbnQsIGNvdW50ICsgJyBjb2luY2lkZW5jaWEocyknLCBjb2wpOwogICAgfSk7"
    "CiAgICBodG1sICs9ICc8L2Rpdj4nOwogICAgaWYgKGtpLm1hdGNoZXMpIHsKICAgICAgT2JqZWN0"
    "LmVudHJpZXMoa2kubWF0Y2hlcykuZm9yRWFjaCgoW2ludGVudCwgd29yZHNdKSA9PiB7CiAgICAg"
    "ICAgaHRtbCArPSAnPGRpdiBjbGFzcz0iZmluZGluZyBmLScgKyAoaW50ZW50PT09J21pZWRvJ3x8"
    "aW50ZW50PT09J2ltcGVyc29uYWNpb24nPydoaWdoJzonbWVkJykgKyAnIiBzdHlsZT0ibWFyZ2lu"
    "LWJvdHRvbTo0cHgiPicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9ImZpLWljb24iIHN0eWxlPSJi"
    "YWNrZ3JvdW5kOnJnYmEoMjQ1LDE1OCwxMSwuMik7Y29sb3I6dmFyKC0tYW1iZXIpIj7imqA8L2Rp"
    "dj4nICsKICAgICAgICAgICc8ZGl2PjxkaXYgY2xhc3M9ImZpLXRpdGxlIiBzdHlsZT0iY29sb3I6"
    "dmFyKC0tYW1iZXIpIj4nICsgZXNjKGludGVudExhYmVsc1tpbnRlbnRdfHxpbnRlbnQpICsgJzwv"
    "ZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9ImZpLWRldGFpbCI+VMOpcm1pbm9zOiAnICsg"
    "d29yZHMubWFwKHcgPT4gJyInK2VzYyh3KSsnIicpLmpvaW4oJywgJykgKyAnPC9kaXY+PC9kaXY+"
    "PC9kaXY+JzsKICAgICAgfSk7CiAgICB9CiAgfQogIGh0bWwgKz0gc3RhdENhcmQoJ1VSTHMgb2Jm"
    "dXNjYWRhcycsIChiYS5vYmZ1c2NhdGVkX3VybHN8fFtdKS5sZW5ndGgsIChiYS5vYmZ1c2NhdGVk"
    "X3VybHN8fFtdKS5sZW5ndGggPiAwID8gJ3ZhcigtLXJlZCknIDogbnVsbCk7CiAgaHRtbCArPSBz"
    "dGF0Q2FyZCgnQ3VlcnBvIEhUTUwnLCBiYS5oYXNfaHRtbCA/ICdTw60nIDogJ05vJyk7CiAgaHRt"
    "bCArPSAnPC9kaXY+JzsKCiAgLy8gRGV0YWxsZSBkZSBoYWxsYXpnb3MgZW4gZWwgY3VlcnBvCiAg"
    "aWYgKChiYS5taXNtYXRjaGVkX2xpbmtzfHxbXSkubGVuZ3RoID4gMCkgewogICAgaHRtbCArPSAn"
    "PGRpdiBjbGFzcz0ic2VjLXRpdGxlIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij5MaW5rcyBjb24g"
    "dGV4dG8g4omgIGRlc3Rpbm88L2Rpdj4nOwogICAgaHRtbCArPSAnPHRhYmxlIGNsYXNzPSJkdGFi"
    "bGUiIHN0eWxlPSJtYXJnaW4tYm90dG9tOjE0cHgiPicgKwogICAgICAnPHRyPjx0ZCBjbGFzcz0i"
    "dGQtayIgc3R5bGU9IndpZHRoOjUwJSI+VGV4dG8gdmlzaWJsZTwvdGQ+PHRkIGNsYXNzPSJ0ZC1r"
    "Ij5EZXN0aW5vIHJlYWw8L3RkPjwvdHI+JyArCiAgICAgIChiYS5taXNtYXRjaGVkX2xpbmtzfHxb"
    "XSkubWFwKGwgPT4KICAgICAgICAnPHRyPjx0ZCBjbGFzcz0idGQtdiI+JyArIGVzYyhsLnZpc2li"
    "bGUpICsgJzwvdGQ+JyArCiAgICAgICAgJzx0ZCBjbGFzcz0idGQtdiIgc3R5bGU9ImNvbG9yOnZh"
    "cigtLXJlZCkiPicgKyBlc2MobC5ocmVmKSArICc8L3RkPjwvdHI+JwogICAgICApLmpvaW4oJycp"
    "ICsgJzwvdGFibGU+JzsKICB9CiAgaWYgKChiYS5mb3Jtc3x8W10pLmxlbmd0aCA+IDApIHsKICAg"
    "IGh0bWwgKz0gJzxkaXYgY2xhc3M9InNlYy10aXRsZSIgc3R5bGU9Im1hcmdpbi10b3A6MTRweCI+"
    "Rm9ybXVsYXJpb3MgZGV0ZWN0YWRvczwvZGl2Pic7CiAgICBodG1sICs9IChiYS5mb3Jtc3x8W10p"
    "Lm1hcChmID0+CiAgICAgICc8ZGl2IGNsYXNzPSJmaW5kaW5nIGYtaGlnaCIgc3R5bGU9Im1hcmdp"
    "bi1ib3R0b206NXB4Ij4nICsKICAgICAgJzxkaXYgY2xhc3M9ImZpLWljb24iIHN0eWxlPSJiYWNr"
    "Z3JvdW5kOnJnYmEoMjM5LDY4LDY4LC4xOCk7Y29sb3I6dmFyKC0tcmVkKSI+4pqgPC9kaXY+JyAr"
    "CiAgICAgICc8ZGl2IGNsYXNzPSJmaS1kZXRhaWwiPicgKyBlc2MoZikgKyAnPC9kaXY+PC9kaXY+"
    "JwogICAgKS5qb2luKCcnKTsKICB9CiAgaWYgKChiYS50cmFja2luZ19waXhlbHN8fFtdKS5sZW5n"
    "dGggPiAwKSB7CiAgICBodG1sICs9ICc8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiIHN0eWxlPSJtYXJn"
    "aW4tdG9wOjE0cHgiPlRyYWNraW5nIHBpeGVsczwvZGl2Pic7CiAgICBodG1sICs9IChiYS50cmFj"
    "a2luZ19waXhlbHN8fFtdKS5tYXAocCA9PgogICAgICAnPGRpdiBjbGFzcz0idXJsLWl0ZW0iIHN0"
    "eWxlPSJiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIp"
    "O2JvcmRlci1yYWRpdXM6NnB4O21hcmdpbi1ib3R0b206NHB4Ij4nICsKICAgICAgJzxzcGFuIGNs"
    "YXNzPSJiYWRnZSBiLXdhcm4iPnBpeGVsPC9zcGFuPjxzcGFuIHN0eWxlPSJmb250LWZhbWlseTp2"
    "YXIoLS1tb25vKTtmb250LXNpemU6MTFweCI+JyArIGVzYyhwKSArICc8L3NwYW4+PC9kaXY+Jwog"
    "ICAgKS5qb2luKCcnKTsKICB9CiAgLy8gUHJldmlldyBjb24gYXN1bnRvIHkgY3VlcnBvIHNlcGFy"
    "YWRvcwogIC8vIFRleHRvIE9DUiBzaSBlc3TDoSBkaXNwb25pYmxlCiAgaWYgKGJhLm9jcl90ZXh0"
    "KSB7CiAgICBodG1sICs9ICc8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiIHN0eWxlPSJtYXJnaW4tdG9w"
    "OjE0cHgiPlRleHRvIGV4dHJhw61kbyBwb3IgT0NSPC9kaXY+JzsKICAgIGh0bWwgKz0gJzxkaXYg"
    "c3R5bGU9ImJhY2tncm91bmQ6cmdiYSg2LDE4MiwyMTIsLjA2KTtib3JkZXI6MXB4IHNvbGlkIHJn"
    "YmEoNiwxODIsMjEyLC4yKTsnICsKICAgICAgICAgICAgJ2JvcmRlci1yYWRpdXM6OHB4O3BhZGRp"
    "bmc6MTJweCAxNHB4O2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTtsaW5lLWhlaWdo"
    "dDoxLjY7bWFyZ2luLWJvdHRvbTo4cHgiPicgKwogICAgICAgICAgICAnPHNwYW4gc3R5bGU9ImZv"
    "bnQtc2l6ZToxMHB4O2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2NvbG9yOnZhcigtLWN5YW4pO2Rp"
    "c3BsYXk6YmxvY2s7bWFyZ2luLWJvdHRvbTo1cHgiPk9DUiDCtyB0ZXh0byBkZXRlY3RhZG8gZW4g"
    "aW1hZ2VuPC9zcGFuPicgKwogICAgICAgICAgICBlc2MoYmEub2NyX3RleHQpICsgJzwvZGl2Pic7"
    "CiAgICAvLyBTaSBoYXkgaW50ZW50IGRlbCBPQ1IsIG1vc3RyYXJsbwogIH0KICBpZiAoYmEuc3Vi"
    "amVjdF9saW5lIHx8IGJhLnRleHRfcHJldmlldykgewogICAgaHRtbCArPSAnPGRpdiBjbGFzcz0i"
    "c2VjLXRpdGxlIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij5QcmV2aWV3IGRlbCBjb250ZW5pZG88"
    "L2Rpdj4nOwogICAgaWYgKGJhLnN1YmplY3RfbGluZSkgewogICAgICBodG1sICs9ICc8ZGl2IHN0"
    "eWxlPSJiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIp"
    "O2JvcmRlci1yYWRpdXM6OHB4IDhweCAwIDA7cGFkZGluZzo5cHggMTRweCI+JyArCiAgICAgICAg"
    "ICAgICAgJzxzcGFuIHN0eWxlPSJmb250LXNpemU6MTBweDtmb250LWZhbWlseTp2YXIoLS1tb25v"
    "KTtjb2xvcjp2YXIoLS10ZXh0Myk7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFj"
    "aW5nOi4wOGVtIj5Bc3VudG88L3NwYW4+JyArCiAgICAgICAgICAgICAgJzxkaXYgc3R5bGU9ImNv"
    "bG9yOiNmZmY7Zm9udC13ZWlnaHQ6NTAwO21hcmdpbi10b3A6M3B4Ij4nICsgZXNjKGJhLnN1Ympl"
    "Y3RfbGluZSkgKyAnPC9kaXY+JyArCiAgICAgICAgICAgICAgJzwvZGl2Pic7CiAgICB9CiAgICBp"
    "ZiAoYmEudGV4dF9wcmV2aWV3KSB7CiAgICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9InRleHQtcHJl"
    "dmlldyIgc3R5bGU9ImJvcmRlci1yYWRpdXM6JyArIChiYS5zdWJqZWN0X2xpbmUgPyAnMCAwIDhw"
    "eCA4cHgnIDogJzhweCcpICsgJzttYXJnaW4tdG9wOjA7Ym9yZGVyLXRvcDpub25lIj4nICsKICAg"
    "ICAgICAgICAgICAnPHNwYW4gc3R5bGU9ImZvbnQtc2l6ZToxMHB4O2ZvbnQtZmFtaWx5OnZhcigt"
    "LW1vbm8pO2NvbG9yOnZhcigtLXRleHQzKTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVy"
    "LXNwYWNpbmc6LjA4ZW07ZGlzcGxheTpibG9jazttYXJnaW4tYm90dG9tOjVweCI+Q3VlcnBvPC9z"
    "cGFuPicgKwogICAgICAgICAgICAgIGVzYyhiYS50ZXh0X3ByZXZpZXcpICsgJzwvZGl2Pic7CiAg"
    "ICB9CiAgfQoKICBlbCgnYm9keS1hbmFseXNpcycpLmlubmVySFRNTCA9IGh0bWw7Cn0KCmZ1bmN0"
    "aW9uIHN0YXRDYXJkKGxhYmVsLCB2YWx1ZSwgY29sb3IpIHsKICByZXR1cm4gJzxkaXYgY2xhc3M9"
    "ImJvZHktc3RhdCI+JyArCiAgICAnPGRpdiBjbGFzcz0iYm9keS1zdGF0LWsiPicgKyBlc2MobGFi"
    "ZWwpICsgJzwvZGl2PicgKwogICAgJzxkaXYgY2xhc3M9ImJvZHktc3RhdC12IicgKyAoY29sb3Ig"
    "PyAnIHN0eWxlPSJjb2xvcjonICsgY29sb3IgKyAnIicgOiAnJykgKyAnPicgKyBlc2MoU3RyaW5n"
    "KHZhbHVlKSkgKyAnPC9kaXY+JyArCiAgJzwvZGl2Pic7Cn0KCmZ1bmN0aW9uIHRvZ2dsZUdyb3Vw"
    "KGlkKSB7CiAgY29uc3QgYm9keSAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgY29u"
    "c3QgYXJyb3cgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCArICctYXJyb3cnKTsKICBpZiAo"
    "IWJvZHkpIHJldHVybjsKICBjb25zdCBjb2xsYXBzZWQgPSBib2R5LnN0eWxlLmRpc3BsYXkgPT09"
    "ICdub25lJzsKICBib2R5LnN0eWxlLmRpc3BsYXkgPSBjb2xsYXBzZWQgPyAnYmxvY2snIDogJ25v"
    "bmUnOwogIGlmIChhcnJvdykgYXJyb3cudGV4dENvbnRlbnQgPSBjb2xsYXBzZWQgPyAn4pa+JyA6"
    "ICfilrgnOwp9CmZ1bmN0aW9uIGNvbGxhcHNlR3JvdXAoaWQpIHsKICBjb25zdCBib2R5ICA9IGRv"
    "Y3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICBjb25zdCBhcnJvdyA9IGRvY3VtZW50LmdldEVs"
    "ZW1lbnRCeUlkKGlkICsgJy1hcnJvdycpOwogIGlmIChib2R5KSAgYm9keS5zdHlsZS5kaXNwbGF5"
    "ICA9ICdub25lJzsKICBpZiAoYXJyb3cpIGFycm93LnRleHRDb250ZW50ICAgPSAn4pa4JzsKfQoK"
    "ZnVuY3Rpb24gcmlza0xldmVsTGFiZWwobGV2ZWwpIHsKICByZXR1cm4ge3NhZmU6J1NpbiByaWVz"
    "Z28gc2lnbmlmaWNhdGl2bycsIGxvdzonUmllc2dvIGJham8nLCBtZWRpdW06J1JpZXNnbyBtZWRp"
    "bycsCiAgICAgICAgICBoaWdoOidSaWVzZ28gYWx0bycsIGNyaXRpY2FsOidSaWVzZ28gY3LDrXRp"
    "Y28nfVtsZXZlbF0gfHwgbGV2ZWw7Cn0KCi8vIOKUgOKUgCBETlMgcmVuZGVyIOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApmdW5jdGlvbiByZW5kZXJE"
    "bnMoZCkgewogIGNvbnN0IGRucyA9IGQuZG5zX2NoZWNrIHx8IHt9OwogIGNvbnN0IHBhbmVsID0g"
    "ZWwoJ2Rucy1wYW5lbCcpOwoKICAvLyBDb250YWRvciBlbiB0YWIKICBjb25zdCBvayA9IChkbnMu"
    "c3BmX29rID8gMSA6IDApICsgKGRucy5kbWFyY19vayA/IDEgOiAwKTsKICBpZiAoZG5zLmNoZWNr"
    "ZWQpIHsKICAgIGVsKCd0Yy1kbnMnKS50ZXh0Q29udGVudCA9IChkbnMuc3BmX29rID8gJ+Kckycg"
    "OiAn4pyXJykgKyAnIMK3ICcgKyAoZG5zLmRtYXJjX29rID8gJ+KckycgOiAn4pyXJyk7CiAgfSBl"
    "bHNlIHsKICAgIGVsKCd0Yy1kbnMnKS50ZXh0Q29udGVudCA9ICfigJQnOwogIH0KCiAgaWYgKCFk"
    "bnMuY2hlY2tlZCkgewogICAgcGFuZWwuaW5uZXJIVE1MID0gJzxkaXYgY2xhc3M9ImVtcHR5Ij4n"
    "ICsKICAgICAgKGRucy5lcnJvciA/ICdFcnJvciBETlM6ICcgKyBlc2MoZG5zLmVycm9yKSA6ICdW"
    "ZXJpZmljYWNpw7NuIEROUyBubyBkaXNwb25pYmxlLicpICsKICAgICAgJzwvZGl2Pic7CiAgICBy"
    "ZXR1cm47CiAgfQoKICBjb25zdCByb3dzID0gWwogICAgWydEb21pbmlvIGFuYWxpemFkbycsIGRu"
    "cy5kb21haW4sIG51bGxdLAogICAgWydTUEYgZW4gRE5TJywgZG5zLnNwZl9vawogICAgICAgID8g"
    "JzxzcGFuIGNsYXNzPSJiYWRnZSBiLXBhc3MiPkVOQ09OVFJBRE88L3NwYW4+JyArCiAgICAgICAg"
    "ICAoZG5zLnNwZl9wb2xpY3kgPyAnJm5ic3A7PHNwYW4gY2xhc3M9ImJhZGdlIGItaW5mbyI+JyAr"
    "IGVzYyhkbnMuc3BmX3BvbGljeSkgKyAnPC9zcGFuPicgOiAnJykKICAgICAgICA6ICc8c3BhbiBj"
    "bGFzcz0iYmFkZ2UgYi1mYWlsIj5OTyBFTkNPTlRSQURPPC9zcGFuPicsIG51bGxdLAogICAgWydS"
    "ZWdpc3RybyBTUEYnLCBkbnMuc3BmX3JlY29yZCB8fCAn4oCUJywgJ21vbm8nXSwKICAgIFsnRE1B"
    "UkMgZW4gRE5TJywgZG5zLmRtYXJjX29rCiAgICAgICAgPyAnPHNwYW4gY2xhc3M9ImJhZGdlIGIt"
    "cGFzcyI+RU5DT05UUkFETzwvc3Bhbj4nICsKICAgICAgICAgIChkbnMuZG1hcmNfcG9saWN5ID8g"
    "JyZuYnNwOzxzcGFuIGNsYXNzPSJiYWRnZSBiLWluZm8iPnA9JyArIGVzYyhkbnMuZG1hcmNfcG9s"
    "aWN5KSArICc8L3NwYW4+JyA6ICcnKSArCiAgICAgICAgICAoZG5zLmRtYXJjX3BjdCAhPT0gMTAw"
    "ID8gJyZuYnNwOzxzcGFuIGNsYXNzPSJiYWRnZSBiLXdhcm4iPnBjdD0nICsgZG5zLmRtYXJjX3Bj"
    "dCArICclPC9zcGFuPicgOiAnJykKICAgICAgICA6ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1mYWls"
    "Ij5OTyBFTkNPTlRSQURPPC9zcGFuPicsIG51bGxdLAogICAgWydSZWdpc3RybyBETUFSQycsIGRu"
    "cy5kbWFyY19yZWNvcmQgfHwgJ+KAlCcsICdtb25vJ10sCiAgICBbJ01YIHJlY29yZHMnLCAoZG5z"
    "Lm14X3JlY29yZHN8fFtdKS5qb2luKCcgwrcgJykgfHwgJ+KAlCcsICdtb25vJ10sCiAgXTsKCiAg"
    "bGV0IG91dCA9ICc8dGFibGUgY2xhc3M9ImR0YWJsZSI+JzsKICByb3dzLmZvckVhY2goKFtrLCB2"
    "LCBjbHNdKSA9PiB7CiAgICBvdXQgKz0gJzx0cj48dGQgY2xhc3M9InRkLWsiPicgKyBlc2Moaykg"
    "KyAnPC90ZD4nICsKICAgICAgICAgICAnPHRkIGNsYXNzPSJ0ZC12JyArIChjbHMgPyAnICcgKyBj"
    "bHMgOiAnJykgKyAnIj4nICsgdiArICc8L3RkPjwvdHI+JzsKICB9KTsKICBvdXQgKz0gJzwvdGFi"
    "bGU+JzsKCiAgLy8gQ29tcGFyYXRpdmEgY29uIGxvIGRlY2xhcmFkbyBlbiBjYWJlY2VyYXMgdnMg"
    "RE5TCiAgY29uc3QgYXV0aFNwZiAgPSAoKGQuYXV0aHx8e30pLnNwZnx8e30pLnJlc3VsdCB8fCAn"
    "bm9uZSc7CiAgY29uc3QgYXV0aERtYXJjPSAoKGQuYXV0aHx8e30pLmRtYXJjfHx7fSkucmVzdWx0"
    "IHx8ICdub25lJzsKCiAgb3V0ICs9ICc8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiIHN0eWxlPSJtYXJn"
    "aW4tdG9wOjE0cHgiPkNvbXBhcmF0aXZhIGNhYmVjZXJhcyB2cyBETlM8L2Rpdj4nOwogIG91dCAr"
    "PSAnPHRhYmxlIGNsYXNzPSJkdGFibGUiPic7CiAgb3V0ICs9ICc8dHI+PHRkIGNsYXNzPSJ0ZC1r"
    "Ij5TUEY8L3RkPicgKwogICAgJzx0ZD5DYWJlY2VyYXM6ICcgKyBhdXRoQmFkZ2UoYXV0aFNwZikg"
    "KyAnJm5ic3A7Jm5ic3A7RE5TOiAnICsKICAgIChkbnMuc3BmX29rID8gJzxzcGFuIGNsYXNzPSJi"
    "YWRnZSBiLXBhc3MiPlRJRU5FIFJFR0lTVFJPPC9zcGFuPicgOiAnPHNwYW4gY2xhc3M9ImJhZGdl"
    "IGItZmFpbCI+U0lOIFJFR0lTVFJPPC9zcGFuPicpICsgJzwvdGQ+PC90cj4nOwogIG91dCArPSAn"
    "PHRyPjx0ZCBjbGFzcz0idGQtayI+RE1BUkM8L3RkPicgKwogICAgJzx0ZD5DYWJlY2VyYXM6ICcg"
    "KyBhdXRoQmFkZ2UoYXV0aERtYXJjKSArICcmbmJzcDsmbmJzcDtETlM6ICcgKwogICAgKGRucy5k"
    "bWFyY19vayA/ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1wYXNzIj5wPScgKyBlc2MoZG5zLmRtYXJj"
    "X3BvbGljeSkgKyAnPC9zcGFuPicgOiAnPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+U0lOIFBP"
    "TMONVElDQTwvc3Bhbj4nKSArICc8L3RkPjwvdHI+JzsKICBvdXQgKz0gJzwvdGFibGU+JzsKCiAg"
    "cGFuZWwuaW5uZXJIVE1MID0gb3V0Owp9CgovLyDilIDilIAgRXhwb3J0IOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApkb2N1bWVudC5n"
    "ZXRFbGVtZW50QnlJZCgnYnRuRXhwb3J0JykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBhc3lu"
    "YyBmdW5jdGlvbigpIHsKICBpZiAoIXdpbmRvdy5fbGFzdFJlc3VsdCkgcmV0dXJuOwogIHRyeSB7"
    "CiAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaCgnL2FwaS9yZXBvcnQnLCB7CiAgICAgIG1ldGhv"
    "ZDogJ1BPU1QnLAogICAgICBoZWFkZXJzOiB7J0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9q"
    "c29uJ30sCiAgICAgIGJvZHk6IEpTT04uc3RyaW5naWZ5KHdpbmRvdy5fbGFzdFJlc3VsdCkKICAg"
    "IH0pOwogICAgaWYgKCFyZXMub2spIHRocm93IG5ldyBFcnJvcignRXJyb3IgZ2VuZXJhbmRvIGlu"
    "Zm9ybWUnKTsKICAgIGNvbnN0IGJsb2IgPSBhd2FpdCByZXMuYmxvYigpOwogICAgY29uc3QgdXJs"
    "ICA9IFVSTC5jcmVhdGVPYmplY3RVUkwoYmxvYik7CiAgICBjb25zdCBhICAgID0gZG9jdW1lbnQu"
    "Y3JlYXRlRWxlbWVudCgnYScpOwogICAgYS5ocmVmICAgICA9IHVybDsKICAgIGNvbnN0IGZuYW1l"
    "ID0gKHdpbmRvdy5fbGFzdFJlc3VsdC5maWxlbmFtZSB8fCAnZW1haWwnKS5yZXBsYWNlKC9cLlte"
    "Ll0rJC8sICcnKTsKICAgIGEuZG93bmxvYWQgPSAnbWFpbHByb2JlLScgKyBmbmFtZSArICcuaHRt"
    "bCc7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGEpOwogICAgYS5jbGljaygpOwogICAg"
    "ZG9jdW1lbnQuYm9keS5yZW1vdmVDaGlsZChhKTsKICAgIFVSTC5yZXZva2VPYmplY3RVUkwodXJs"
    "KTsKICB9IGNhdGNoKGUpIHsKICAgIGFsZXJ0KCdFcnJvciBhbCBleHBvcnRhcjogJyArIGUubWVz"
    "c2FnZSk7CiAgfQp9KTsKCi8vIOKUgOKUgCBJbnRlbGlnZW5jaWEgZGUgYW1lbmF6YXMg4pSA4pSA"
    "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
    "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACgpsZXQgX2N1cnJlbnRBbmFs"
    "eXNpcyA9IG51bGw7ICAvLyByZXN1bHRhZG8gY29tcGxldG8gZGVsIGFuw6FsaXNpcyBhY3R1YWwK"
    "CmFzeW5jIGZ1bmN0aW9uIGxvYWRDb25maWcoKSB7CiAgdHJ5IHsKICAgIGNvbnN0IHIgPSBhd2Fp"
    "dCBmZXRjaCgnL2FwaS9jb25maWcnKTsKICAgIGlmICghci5vaykgcmV0dXJuOwogICAgY29uc3Qg"
    "Y2ZnID0gYXdhaXQgci5qc29uKCk7CiAgICBpZiAoY2ZnLnZpcnVzdG90YWxfa2V5KSAgZG9jdW1l"
    "bnQuZ2V0RWxlbWVudEJ5SWQoJ2NmZy12dC1rZXknKS52YWx1ZSAgICAgID0gY2ZnLnZpcnVzdG90"
    "YWxfa2V5OwogICAgaWYgKGNmZy5hYnVzZWlwZGJfa2V5KSAgIGRvY3VtZW50LmdldEVsZW1lbnRC"
    "eUlkKCdjZmctYWJ1c2Uta2V5JykudmFsdWUgICAgPSBjZmcuYWJ1c2VpcGRiX2tleTsKICAgIGlm"
    "IChjZmcuaXBpbmZvX3Rva2VuKSAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY2ZnLWlwaW5m"
    "by10b2tlbicpLnZhbHVlICA9IGNmZy5pcGluZm9fdG9rZW47CiAgfSBjYXRjaChlKSB7fQp9Cmxv"
    "YWRDb25maWcoKTsKCmRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdidG4tc2F2ZS1jZmcnKS5hZGRF"
    "dmVudExpc3RlbmVyKCdjbGljaycsIGFzeW5jIGZ1bmN0aW9uKCkgewogIGNvbnN0IGJvZHkgPSB7"
    "CiAgICB2aXJ1c3RvdGFsX2tleTogZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NmZy12dC1rZXkn"
    "KS52YWx1ZS50cmltKCksCiAgICBhYnVzZWlwZGJfa2V5OiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5"
    "SWQoJ2NmZy1hYnVzZS1rZXknKS52YWx1ZS50cmltKCksCiAgICBpcGluZm9fdG9rZW46ICAgZG9j"
    "dW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NmZy1pcGluZm8tdG9rZW4nKS52YWx1ZS50cmltKCksCiAg"
    "fTsKICB0cnkgewogICAgY29uc3QgciA9IGF3YWl0IGZldGNoKCcvYXBpL2NvbmZpZycsIHsKICAg"
    "ICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgIGhlYWRlcnM6IHsnQ29udGVudC1UeXBlJzogJ2FwcGxp"
    "Y2F0aW9uL2pzb24nfSwKICAgICAgYm9keTogSlNPTi5zdHJpbmdpZnkoYm9keSkKICAgIH0pOwog"
    "ICAgY29uc3QgZCA9IGF3YWl0IHIuanNvbigpOwogICAgY29uc3Qgc3QgPSBkb2N1bWVudC5nZXRF"
    "bGVtZW50QnlJZCgnY2ZnLXN0YXR1cycpOwogICAgaWYgKGQub2spIHsKICAgICAgc3QudGV4dENv"
    "bnRlbnQgPSAn4pyTIEd1YXJkYWRvIGNvcnJlY3RhbWVudGUnOwogICAgICBzdC5zdHlsZS5jb2xv"
    "ciA9ICd2YXIoLS1ncmVlbiknOwogICAgfSBlbHNlIHsKICAgICAgc3QudGV4dENvbnRlbnQgPSAn"
    "4pyXIEVycm9yIGFsIGd1YXJkYXInOwogICAgICBzdC5zdHlsZS5jb2xvciA9ICd2YXIoLS1yZWQp"
    "JzsKICAgIH0KICAgIHNldFRpbWVvdXQoKCkgPT4geyBzdC50ZXh0Q29udGVudCA9ICcnOyB9LCAz"
    "MDAwKTsKICB9IGNhdGNoKGUpIHsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjZmctc3Rh"
    "dHVzJykudGV4dENvbnRlbnQgPSAn4pyXICcgKyBlLm1lc3NhZ2U7CiAgfQp9KTsKCi8vIEN1YW5k"
    "byBzZSBoYWNlIGNsaWMgZW4gbGEgcGVzdGHDsWEgSW50ZWxpZ2VuY2lhLCBsYW56YXIgZW5yaXF1"
    "ZWNpbWllbnRvCmRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0YWJzLXJvdycpLmFkZEV2ZW50TGlz"
    "dGVuZXIoJ2NsaWNrJywgZnVuY3Rpb24oZSkgewogIGNvbnN0IHRhYiA9IGUudGFyZ2V0LmNsb3Nl"
    "c3QoJ1tkYXRhLXRhYl0nKTsKICBpZiAodGFiICYmIHRhYi5kYXRhc2V0LnRhYiA9PT0gJ2ludGVs"
    "aWdlbmNpYScgJiYgX2N1cnJlbnRBbmFseXNpcykgewogICAgcnVuRW5yaWNobWVudChfY3VycmVu"
    "dEFuYWx5c2lzKTsKICB9Cn0pOwoKbGV0IF9lbnJpY2htZW50RG9uZSA9IGZhbHNlOwpsZXQgX2Vu"
    "cmljaG1lbnRSdW5uaW5nID0gZmFsc2U7CgpmdW5jdGlvbiByZXNldEVucmljaG1lbnQoKSB7CiAg"
    "X2VucmljaG1lbnREb25lID0gZmFsc2U7CiAgX2VucmljaG1lbnRSdW5uaW5nID0gZmFsc2U7CiAg"
    "ZWwoJ3RjLWludGVsJykudGV4dENvbnRlbnQgPSAn4oCUJzsKICBlbCgnaW50ZWwtbG9hZGluZycp"
    "LnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgZWwoJ2ludGVsLWNvbnRlbnQnKS5zdHlsZS5kaXNw"
    "bGF5ID0gJ25vbmUnOwogIGVsKCdpbnRlbC1uby1jb25maWcnKS5zdHlsZS5kaXNwbGF5ID0gJ25v"
    "bmUnOwogIGVsKCdpbnRlbC1jb25maWctcGFuZWwnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsK"
    "fQoKYXN5bmMgZnVuY3Rpb24gcnVuRW5yaWNobWVudChhbmFseXNpcykgewogIGlmIChfZW5yaWNo"
    "bWVudERvbmUgfHwgX2VucmljaG1lbnRSdW5uaW5nKSByZXR1cm47CiAgX2VucmljaG1lbnRSdW5u"
    "aW5nID0gdHJ1ZTsKCiAgZWwoJ2ludGVsLWNvbmZpZy1wYW5lbCcpLnN0eWxlLmRpc3BsYXkgPSAn"
    "bm9uZSc7CiAgZWwoJ2ludGVsLWNvbnRlbnQnKS5zdHlsZS5kaXNwbGF5ICAgICA9ICdub25lJzsK"
    "ICBlbCgnaW50ZWwtbm8tY29uZmlnJykuc3R5bGUuZGlzcGxheSAgID0gJ25vbmUnOwogIGVsKCdp"
    "bnRlbC1sb2FkaW5nJykuc3R5bGUuZGlzcGxheSAgICAgPSAnYmxvY2snOwoKICAvLyBSZWNvcGls"
    "YXIgSVBzIHkgVVJMcyBkZWwgYW7DoWxpc2lzCiAgY29uc3QgaXBzICA9IFsuLi5uZXcgU2V0KAog"
    "ICAgYW5hbHlzaXMuaG9wcy5maWx0ZXIoaCA9PiBoLmlwICYmIGguaXBfdHlwZSA9PT0gJ3B1Ymxp"
    "YycpLm1hcChoID0+IGguaXApCiAgICAuY29uY2F0KGFuYWx5c2lzLmZpcnN0X3B1YmxpY19pcCA/"
    "IFthbmFseXNpcy5maXJzdF9wdWJsaWNfaXBdIDogW10pCiAgKV07CiAgY29uc3QgdXJscyA9IChh"
    "bmFseXNpcy51cmxzIHx8IFtdKS5tYXAodSA9PiB1LnVybCk7CgogIGlmIChpcHMubGVuZ3RoID09"
    "PSAwICYmIHVybHMubGVuZ3RoID09PSAwKSB7CiAgICBlbCgnaW50ZWwtbG9hZGluZycpLnN0eWxl"
    "LmRpc3BsYXkgPSAnbm9uZSc7CiAgICBlbCgnaW50ZWwtY29udGVudCcpLnN0eWxlLmRpc3BsYXkg"
    "PSAnYmxvY2snOwogICAgZWwoJ2ludGVsLWlwcycpLmlubmVySFRNTCAgPSAnPGRpdiBjbGFzcz0i"
    "ZW1wdHkiPk5vIHNlIGRldGVjdGFyb24gSVBzIHDDumJsaWNhcyBlbiBsYSBydXRhLjwvZGl2Pic7"
    "CiAgICBlbCgnaW50ZWwtdXJscycpLmlubmVySFRNTCA9ICc8ZGl2IGNsYXNzPSJlbXB0eSI+Tm8g"
    "c2UgZGV0ZWN0YXJvbiBVUkxzIGVuIGVsIGN1ZXJwby48L2Rpdj4nOwogICAgX2VucmljaG1lbnRE"
    "b25lID0gdHJ1ZTsgX2VucmljaG1lbnRSdW5uaW5nID0gZmFsc2U7CiAgICByZXR1cm47CiAgfQoK"
    "ICBlbCgnaW50ZWwtbG9hZGluZy1tc2cnKS50ZXh0Q29udGVudCA9CiAgICBgQ29uc3VsdGFuZG8g"
    "JHtpcHMubGVuZ3RofSBJUChzKSB5ICR7dXJscy5sZW5ndGh9IFVSTChzKS4uLmA7CgogIHRyeSB7"
    "CiAgICBjb25zdCByID0gYXdhaXQgZmV0Y2goJy9hcGkvZW5yaWNoJywgewogICAgICBtZXRob2Q6"
    "ICdQT1NUJywKICAgICAgaGVhZGVyczogeydDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24vanNv"
    "bid9LAogICAgICBib2R5OiBKU09OLnN0cmluZ2lmeSh7IGlwcywgdXJscyB9KQogICAgfSk7CiAg"
    "ICBjb25zdCBkYXRhID0gYXdhaXQgci5qc29uKCk7CgogICAgaWYgKGRhdGEuZGV0YWlsKSB7CiAg"
    "ICAgIGVsKCdpbnRlbC1sb2FkaW5nJykuc3R5bGUuZGlzcGxheSAgID0gJ25vbmUnOwogICAgICBl"
    "bCgnaW50ZWwtbm8tY29uZmlnJykuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgIGVsKCdp"
    "bnRlbC1jb25maWctcGFuZWwnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgICAgX2Vucmlj"
    "aG1lbnREb25lID0gZmFsc2U7IF9lbnJpY2htZW50UnVubmluZyA9IGZhbHNlOwogICAgICByZXR1"
    "cm47CiAgICB9CgogICAgZWwoJ2ludGVsLWxvYWRpbmcnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUn"
    "OwogICAgZWwoJ2ludGVsLWNvbnRlbnQnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgIGVs"
    "KCdpbnRlbC1jb25maWctcGFuZWwnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKCiAgICByZW5k"
    "ZXJJbnRlbElQcyhkYXRhLmlwcyB8fCBbXSk7CiAgICByZW5kZXJJbnRlbFVSTHMoZGF0YS51cmxz"
    "IHx8IFtdKTsKCiAgICAvLyBDYWxjdWxhciBpbmRpY2Fkb3JlcyBwYXJhIGVsIHRhYiBjb3VudGVy"
    "CiAgICBjb25zdCB0aHJlYXRzID0gKGRhdGEuaXBzIHx8IFtdKS5maWx0ZXIoaSA9PiBpLmFidXNl"
    "X3Njb3JlID4gMjAgfHwgaS52dF9tYWxpY2lvdXMgPiAwKS5sZW5ndGgKICAgICAgICAgICAgICAg"
    "ICAgKyAoZGF0YS51cmxzIHx8IFtdKS5maWx0ZXIodSA9PiB1LnZ0X21hbGljaW91cyA+IDAgfHwg"
    "dS5kb21haW5fZnJlc2gpLmxlbmd0aDsKICAgIGVsKCd0Yy1pbnRlbCcpLnRleHRDb250ZW50ID0g"
    "dGhyZWF0cyA+IDAgPyAn4pqgJyArIHRocmVhdHMgOiAn4pyTJzsKICAgIGVsKCd0Yy1pbnRlbCcp"
    "LnN0eWxlLmNvbG9yICA9IHRocmVhdHMgPiAwID8gJ3ZhcigtLXJlZCknIDogJ3ZhcigtLWdyZWVu"
    "KSc7CgogICAgX2VucmljaG1lbnREb25lID0gdHJ1ZTsgX2VucmljaG1lbnRSdW5uaW5nID0gZmFs"
    "c2U7CgogIH0gY2F0Y2goZSkgewogICAgZWwoJ2ludGVsLWxvYWRpbmcnKS5zdHlsZS5kaXNwbGF5"
    "ICAgPSAnbm9uZSc7CiAgICBlbCgnaW50ZWwtY29uZmlnLXBhbmVsJykuc3R5bGUuZGlzcGxheSA9"
    "ICdibG9jayc7CiAgICBlbCgnaW50ZWwtbm8tY29uZmlnJykuc3R5bGUuZGlzcGxheSA9ICdibG9j"
    "ayc7CiAgICBlbCgnaW50ZWwtbm8tY29uZmlnJykucXVlcnlTZWxlY3RvcignLndhcm4tYm9keScp"
    "LnRleHRDb250ZW50ID0gJ0Vycm9yOiAnICsgZS5tZXNzYWdlOwogICAgX2VucmljaG1lbnREb25l"
    "ID0gZmFsc2U7IF9lbnJpY2htZW50UnVubmluZyA9IGZhbHNlOwogIH0KfQoKZnVuY3Rpb24gcmVu"
    "ZGVySW50ZWxJUHMoaXBzKSB7CiAgaWYgKCFpcHMubGVuZ3RoKSB7CiAgICBlbCgnaW50ZWwtaXBz"
    "JykuaW5uZXJIVE1MID0gJzxkaXYgY2xhc3M9ImVtcHR5Ij5TaW4gSVBzIHDDumJsaWNhcyBwYXJh"
    "IGFuYWxpemFyLjwvZGl2Pic7CiAgICByZXR1cm47CiAgfQogIGVsKCdpbnRlbC1pcHMnKS5pbm5l"
    "ckhUTUwgPSBpcHMubWFwKGlwID0+IHsKICAgIGNvbnN0IGFidXNlQ29sb3IgPSBpcC5hYnVzZV9z"
    "Y29yZSA8IDAgPyAndmFyKC0tdGV4dDMpJwogICAgICAgICAgICAgICAgICAgICA6IGlwLmFidXNl"
    "X3Njb3JlID49IDUwID8gJ3ZhcigtLXJlZCknCiAgICAgICAgICAgICAgICAgICAgIDogaXAuYWJ1"
    "c2Vfc2NvcmUgPj0gMjAgPyAndmFyKC0tYW1iZXIpJyA6ICd2YXIoLS1ncmVlbiknOwogICAgY29u"
    "c3QgdnRCYWQgPSBpcC52dF9tYWxpY2lvdXMgPiAwIHx8IGlwLnZ0X3N1c3BpY2lvdXMgPiAwOwog"
    "ICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJpY2FyZCIgc3R5bGU9Im1hcmdpbi1ib3R0b206OHB4O2Jv"
    "cmRlci1jb2xvcjoke2lwLmFidXNlX3Njb3JlID49IDUwIHx8IHZ0QmFkID8gJ3JnYmEoMjM5LDY4"
    "LDY4LC4zNSknIDogJ3ZhcigtLWJvcmRlciknfSI+CiAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6"
    "ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXI7bWFyZ2luLWJvdHRvbTo4cHg7ZmxleC13"
    "cmFwOndyYXAiPgogICAgICAgIDxzcGFuIHN0eWxlPSJmb250LWZhbWlseTp2YXIoLS1tb25vKTtm"
    "b250LXNpemU6MTNweDtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjUwMCI+JHtlc2MoaXAuaXApfTwv"
    "c3Bhbj4KICAgICAgICAke2lwLmNvdW50cnkgPyBgPHNwYW4gY2xhc3M9ImJhZGdlIGItaW5mbyI+"
    "JHtlc2MoaXAuY291bnRyeV9jb2RlKX0gJHtlc2MoaXAuY2l0eSB8fCBpcC5jb3VudHJ5KX08L3Nw"
    "YW4+YCA6ICcnfQogICAgICAgICR7aXAuYXNuID8gYDxzcGFuIGNsYXNzPSJiYWRnZSBiLW5vbmUi"
    "PiR7ZXNjKGlwLmFzbil9PC9zcGFuPmAgOiAnJ30KICAgICAgICAke2lwLmlzX3RvciA/ICc8c3Bh"
    "biBjbGFzcz0iYmFkZ2UgYi1mYWlsIj5UT1I8L3NwYW4+JyA6ICcnfQogICAgICAgICR7aXAudnRf"
    "bWFsaWNpb3VzID4gMCA/IGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1mYWlsIj5WVDogJHtpcC52dF9t"
    "YWxpY2lvdXN9IG1hbGljaW9zbyhzKTwvc3Bhbj5gIDogJyd9CiAgICAgICAgJHtpcC5hYnVzZV9z"
    "Y29yZSA+PSAwID8gYDxzcGFuIGNsYXNzPSJiYWRnZSIgc3R5bGU9ImJhY2tncm91bmQ6cmdiYSgx"
    "MjgsMTI4LDEyOCwuMSk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpIj4KICAgICAgICAg"
    "IEFidXNlOiA8c3BhbiBzdHlsZT0iY29sb3I6JHthYnVzZUNvbG9yfTtmb250LXdlaWdodDo1MDAi"
    "PiR7aXAuYWJ1c2Vfc2NvcmV9JTwvc3Bhbj48L3NwYW4+YCA6ICcnfQogICAgICA8L2Rpdj4KICAg"
    "ICAgPHRhYmxlIGNsYXNzPSJkdGFibGUiIHN0eWxlPSJmb250LXNpemU6MTJweCI+CiAgICAgICAg"
    "JHtpcC5vcmcgPyBgPHRyPjx0ZCBjbGFzcz0idGQtayI+T3JnYW5pemFjacOzbjwvdGQ+PHRkIGNs"
    "YXNzPSJ0ZC12Ij4ke2VzYyhpcC5vcmcpfTwvdGQ+PC90cj5gIDogJyd9CiAgICAgICAgJHtpcC5h"
    "YnVzZV9zY29yZSA+PSAwID8gYDx0cj48dGQgY2xhc3M9InRkLWsiPkFidXNlSVBEQjwvdGQ+PHRk"
    "IGNsYXNzPSJ0ZC12Ij4KICAgICAgICAgIFNjb3JlOiA8c3BhbiBzdHlsZT0iY29sb3I6JHthYnVz"
    "ZUNvbG9yfTtmb250LXdlaWdodDo1MDAiPiR7aXAuYWJ1c2Vfc2NvcmV9JTwvc3Bhbj4KICAgICAg"
    "ICAgIMK3ICR7aXAuYWJ1c2VfcmVwb3J0c30gcmVwb3J0ZShzKQogICAgICAgICAgJHtpcC5hYnVz"
    "ZV9sYXN0ID8gYMK3IMOabHRpbW86ICR7ZXNjKGlwLmFidXNlX2xhc3QpfWAgOiAnJ30KICAgICAg"
    "ICA8L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7aXAudnRfbWFsaWNpb3VzID49IDAgPyBgPHRy"
    "Pjx0ZCBjbGFzcz0idGQtayI+VmlydXNUb3RhbDwvdGQ+PHRkIGNsYXNzPSJ0ZC12Ij4KICAgICAg"
    "ICAgIDxzcGFuIHN0eWxlPSJjb2xvcjoke2lwLnZ0X21hbGljaW91cz4wPyd2YXIoLS1yZWQpJzon"
    "dmFyKC0tZ3JlZW4pJ30iPuKclSAke2lwLnZ0X21hbGljaW91c308L3NwYW4+IG1hbGljaW9zb3MK"
    "ICAgICAgICAgIMK3IDxzcGFuIHN0eWxlPSJjb2xvcjp2YXIoLS1hbWJlcikiPuKaoCAke2lwLnZ0"
    "X3N1c3BpY2lvdXN9PC9zcGFuPiBzb3NwZWNob3NvcwogICAgICAgICAgwrcg4pyTICR7aXAudnRf"
    "aGFybWxlc3N9IGxpbXBpb3MKICAgICAgICAgICR7aXAudnRfbGluayA/IGDCtyA8YSBocmVmPSIk"
    "e2VzYyhpcC52dF9saW5rKX0iIHRhcmdldD0iX2JsYW5rIiBzdHlsZT0iY29sb3I6dmFyKC0tYWNj"
    "ZW50KTtmb250LXNpemU6MTFweCI+dmVyIGVuIFZUIOKGkjwvYT5gIDogJyd9CiAgICAgICAgPC90"
    "ZD48L3RyPmAgOiAnJ30KICAgICAgICAke2lwLnNvdXJjZXMubGVuZ3RoID8gYDx0cj48dGQgY2xh"
    "c3M9InRkLWsiPkZ1ZW50ZXM8L3RkPjx0ZCBjbGFzcz0idGQtdiIgc3R5bGU9ImNvbG9yOnZhcigt"
    "LXRleHQzKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTFweCI+JHtpcC5zb3Vy"
    "Y2VzLmpvaW4oJyDCtyAnKX08L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7aXAuZXJyb3IgPyBg"
    "PHRyPjx0ZCBjbGFzcz0idGQtayIgc3R5bGU9ImNvbG9yOnZhcigtLWFtYmVyKSI+QXZpc29zPC90"
    "ZD48dGQgY2xhc3M9InRkLXYiIHN0eWxlPSJjb2xvcjp2YXIoLS1hbWJlcik7Zm9udC1zaXplOjEx"
    "cHgiPiR7ZXNjKGlwLmVycm9yKX08L3RkPjwvdHI+YCA6ICcnfQogICAgICA8L3RhYmxlPgogICAg"
    "PC9kaXY+YDsKICB9KS5qb2luKCcnKTsKfQoKZnVuY3Rpb24gcmVuZGVySW50ZWxVUkxzKHVybHMp"
    "IHsKICBpZiAoIXVybHMubGVuZ3RoKSB7CiAgICBlbCgnaW50ZWwtdXJscycpLmlubmVySFRNTCA9"
    "ICc8ZGl2IGNsYXNzPSJlbXB0eSI+U2luIFVSTHMgcGFyYSBhbmFsaXphci48L2Rpdj4nOwogICAg"
    "cmV0dXJuOwogIH0KICBlbCgnaW50ZWwtdXJscycpLmlubmVySFRNTCA9IHVybHMubWFwKHUgPT4g"
    "ewogICAgY29uc3QgdnRCYWQgPSB1LnZ0X21hbGljaW91cyA+IDAgfHwgdS52dF9zdXNwaWNpb3Vz"
    "ID4gMDsKICAgIGNvbnN0IGZyZXNoICA9IHUuZG9tYWluX2ZyZXNoOwogICAgY29uc3QgYm9yZGVy"
    "Q29sID0gdnRCYWQgPyAncmdiYSgyMzksNjgsNjgsLjM1KScgOiBmcmVzaCA/ICdyZ2JhKDI0NSwx"
    "NTgsMTEsLjMpJyA6ICd2YXIoLS1ib3JkZXIpJzsKICAgIHJldHVybiBgPGRpdiBjbGFzcz0iaWNh"
    "cmQiIHN0eWxlPSJtYXJnaW4tYm90dG9tOjhweDtib3JkZXItY29sb3I6JHtib3JkZXJDb2x9Ij4K"
    "ICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDo4cHg7YWxpZ24taXRlbXM6Y2VudGVy"
    "O21hcmdpbi1ib3R0b206OHB4O2ZsZXgtd3JhcDp3cmFwIj4KICAgICAgICA8c3BhbiBzdHlsZT0i"
    "Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEycHg7Y29sb3I6I2ZmZjt3b3JkLWJy"
    "ZWFrOmJyZWFrLWFsbCI+JHtlc2ModS51cmwpfTwvc3Bhbj4KICAgICAgICAke3Z0QmFkID8gYDxz"
    "cGFuIGNsYXNzPSJiYWRnZSBiLWZhaWwiPlZUOiAke3UudnRfbWFsaWNpb3VzfSBtYWxpY2lvc28o"
    "cyk8L3NwYW4+YCA6ICcnfQogICAgICAgICR7ZnJlc2ggPyAnPHNwYW4gY2xhc3M9ImJhZGdlIGIt"
    "d2FybiI+RG9taW5pbyByZWNpZW50ZTwvc3Bhbj4nIDogJyd9CiAgICAgIDwvZGl2PgogICAgICA8"
    "dGFibGUgY2xhc3M9ImR0YWJsZSIgc3R5bGU9ImZvbnQtc2l6ZToxMnB4Ij4KICAgICAgICAke3Uu"
    "ZG9tYWluX2FnZV9kYXlzID49IDAgPyBgPHRyPjx0ZCBjbGFzcz0idGQtayI+QW50aWfDvGVkYWQg"
    "ZG9taW5pbzwvdGQ+PHRkIGNsYXNzPSJ0ZC12Ij4KICAgICAgICAgIDxzcGFuIHN0eWxlPSJjb2xv"
    "cjoke2ZyZXNoPyd2YXIoLS1hbWJlciknOid2YXIoLS10ZXh0KSd9Ij4KICAgICAgICAgICAgJHtm"
    "cmVzaCA/ICfimqAgJyA6ICcnfSR7dS5kb21haW5fYWdlX2RheXN9IGTDrWFzCiAgICAgICAgICAg"
    "ICR7ZnJlc2ggPyAn4oCUIGRvbWluaW8gcmVnaXN0cmFkbyBoYWNlIG1lbm9zIGRlIDMwIGTDrWFz"
    "JyA6ICcnfQogICAgICAgICAgPC9zcGFuPgogICAgICAgIDwvdGQ+PC90cj5gIDogJyd9CiAgICAg"
    "ICAgJHt1Lndob2lzX2NyZWF0ZWQgPyBgPHRyPjx0ZCBjbGFzcz0idGQtayI+RmVjaGEgcmVnaXN0"
    "cm88L3RkPjx0ZCBjbGFzcz0idGQtdiI+JHtlc2ModS53aG9pc19jcmVhdGVkKX08L3RkPjwvdHI+"
    "YCA6ICcnfQogICAgICAgICR7dS53aG9pc19yZWdpc3RyYXIgPyBgPHRyPjx0ZCBjbGFzcz0idGQt"
    "ayI+UmVnaXN0cmFyPC90ZD48dGQgY2xhc3M9InRkLXYiPiR7ZXNjKHUud2hvaXNfcmVnaXN0cmFy"
    "KX08L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7dS52dF9tYWxpY2lvdXMgPj0gMCA/IGA8dHI+"
    "PHRkIGNsYXNzPSJ0ZC1rIj5WaXJ1c1RvdGFsPC90ZD48dGQgY2xhc3M9InRkLXYiPgogICAgICAg"
    "ICAgPHNwYW4gc3R5bGU9ImNvbG9yOiR7dS52dF9tYWxpY2lvdXM+MD8ndmFyKC0tcmVkKSc6J3Zh"
    "cigtLWdyZWVuKSd9Ij7inJUgJHt1LnZ0X21hbGljaW91c308L3NwYW4+IG1hbGljaW9zb3MKICAg"
    "ICAgICAgIMK3IDxzcGFuIHN0eWxlPSJjb2xvcjp2YXIoLS1hbWJlcikiPuKaoCAke3UudnRfc3Vz"
    "cGljaW91c308L3NwYW4+IHNvc3BlY2hvc29zCiAgICAgICAgICDCtyDinJMgJHt1LnZ0X2hhcm1s"
    "ZXNzfSBsaW1waW9zCiAgICAgICAgICAke3UudnRfbGluayA/IGDCtyA8YSBocmVmPSIke2VzYyh1"
    "LnZ0X2xpbmspfSIgdGFyZ2V0PSJfYmxhbmsiIHN0eWxlPSJjb2xvcjp2YXIoLS1hY2NlbnQpO2Zv"
    "bnQtc2l6ZToxMXB4Ij52ZXIgZW4gVlQg4oaSPC9hPmAgOiAnJ30KICAgICAgICA8L3RkPjwvdHI+"
    "YCA6ICcnfQogICAgICAgICR7dS5zb3VyY2VzLmxlbmd0aCA/IGA8dHI+PHRkIGNsYXNzPSJ0ZC1r"
    "Ij5GdWVudGVzPC90ZD48dGQgY2xhc3M9InRkLXYiIHN0eWxlPSJjb2xvcjp2YXIoLS10ZXh0Myk7"
    "Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjExcHgiPiR7dS5zb3VyY2VzLmpvaW4o"
    "JyDCtyAnKX08L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7dS5lcnJvciA/IGA8dHI+PHRkIGNs"
    "YXNzPSJ0ZC1rIiBzdHlsZT0iY29sb3I6dmFyKC0tYW1iZXIpIj5Bdmlzb3M8L3RkPjx0ZCBjbGFz"
    "cz0idGQtdiIgc3R5bGU9ImNvbG9yOnZhcigtLWFtYmVyKTtmb250LXNpemU6MTFweCI+JHtlc2Mo"
    "dS5lcnJvcil9PC90ZD48L3RyPmAgOiAnJ30KICAgICAgPC90YWJsZT4KICAgIDwvZGl2PmA7CiAg"
    "fSkuam9pbignJyk7Cn0KCgo8L3NjcmlwdD4KPC9ib2R5Pgo8L2h0bWw+Cg=="
)
try:
    HTML = base64.b64decode("".join(_B64)).decode("utf-8")
except Exception as _e:
    print("[maileval] ERROR cargando HTML:", _e)
    HTML = "<html><body><h1>Error</h1></body></html>"

_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "maileval.cfg")
DEFAULT_CFG_PATH = _CFG_PATH

# ---- MULTIPART ---------------------------------------------------
def _multipart(body, ctype):
    m = re.search(r"boundary=([^;\s]+)", ctype)
    if not m: return None, None
    bnd = m.group(1).strip('"').encode()
    for part in body.split(b"--" + bnd):
        if b"filename=" not in part: continue
        fname = "email"
        for pat in [b'filename="([^"]+)"',b"filename='([^']+)'",b'filename=([^\r\n;]+)']:
            fm = re.search(pat, part)
            if fm: fname = fm.group(1).decode("utf-8","replace").strip(); break
        sep = part.find(b"\r\n\r\n"); skip = 4
        if sep == -1: sep = part.find(b"\n\n"); skip = 2
        if sep == -1: continue
        content = part[sep+skip:].rstrip(b"\r\n-")
        if content: return fname, content
    return None, None

class H(BaseHTTPRequestHandler):
    def log_message(self, f, *a):
        print("  "+self.address_string()+" "+(f%a), flush=True)

    def do_GET(self):
        try:
            p = urlparse(self.path).path
            if p in ("/","/index.html"):
                self._ok("text/html; charset=utf-8", HTML.encode("utf-8"))
            elif p == "/api/health":
                self._json({"status":"ok","version":"1.9","app":"Mail Eval"})
            elif p == "/api/config":
                cfg = load_config(_CFG_PATH)
                self._json({
                    "virustotal_key": "***" if cfg["virustotal_key"] else "",
                    "abuseipdb_key":  "***" if cfg["abuseipdb_key"]  else "",
                    "ipinfo_token":   "***" if cfg["ipinfo_token"]   else "",
                    "has_vt":    bool(cfg["virustotal_key"]),
                    "has_abuse": bool(cfg["abuseipdb_key"]),
                    "has_ipinfo":bool(cfg["ipinfo_token"]),
                })
            elif p == "/api/debug":
                info={"python":sys.version,"platform":sys.platform,
                      "HAS_EXTRACT_MSG":HAS_EXTRACT_MSG,"HTML_ok":len(HTML)>1000}
                try:
                    import extract_msg as _em; info["extract_msg"]=_em.__version__
                except Exception as e: info["extract_msg_error"]=str(e)
                try: import dns; info["dnspython"]=True
                except: info["dnspython"]=False
                try:
                    import cryptography; info["cryptography"]=cryptography.__version__
                except: info["cryptography"]=False
                self._json(info)
            else: self._ok("text/plain",b"404")
        except Exception: traceback.print_exc()

    def do_POST(self):
        try:
            p      = urlparse(self.path).path
            ctype  = self.headers.get("Content-Type","")
            length = int(self.headers.get("Content-Length") or 0)
            if not length: self._json({"detail":"sin contenido"},400); return
            raw = self.rfile.read(length)
            if p == "/api/config":
                try:
                    data = json.loads(raw.decode("utf-8"))
                    self._json({"ok": save_config(data, _CFG_PATH)})
                except Exception as e: self._json({"ok":False,"detail":str(e)},500)
            elif p == "/api/analyze":
                fname, content = _multipart(raw, ctype)
                if not content:
                    self._json({"detail":"fichero no encontrado. ctype="+ctype},400); return
                print("  [file] %s %d bytes"%(fname,len(content)),flush=True)
                result = analyze(content, fname or "email")
                # Añadir hashes a adjuntos
                if result.get('attachments'):
                    result['attachments'] = analyze_attachment_hashes(result['attachments'])
                # Detección de homoglyphs en dominio From
                from_domain = result.get('from_domain','')
                if from_domain:
                    spoof = detect_domain_spoofing(from_domain)
                typo  = detect_typosquatting(from_domain)
                spoof['typosquatting'] = typo
                result['domain_spoof_check'] = spoof
                print("  [ok] headers=%d spf=%s score=%d"%(result["total_headers"],
                    result["auth"]["spf"]["result"],result.get("risk",{}).get("score",0)),flush=True)
                self._json(result)
            elif p == "/api/enrich":
                try:
                    data      = json.loads(raw.decode("utf-8"))
                    cfg       = load_config(_CFG_PATH)
                    ips_list    = data.get("ips",  [])
                    urls_list   = data.get("urls", [])
                    risk_prev   = data.get("risk", {})
                    hashes_list = data.get("hashes", [])  # SHA256 de adjuntos
                    print("  [enrich] %d IPs, %d URLs"%(len(ips_list),len(urls_list)),flush=True)
                    result = enrich(ips_list, urls_list, cfg)
                    # Consultar hashes de adjuntos en VirusTotal
                    vt_key = cfg.get("virustotal_key","")
                    if hashes_list and vt_key:
                        result["attachment_vt"] = []
                        for sha in hashes_list[:5]:
                            vt_res = enrich_attachment_virustotal(sha, vt_key)
                            result["attachment_vt"].append({"sha256": sha, **vt_res})
                    if risk_prev:
                        result["risk"] = rescore_with_intel(risk_prev, result)
                        print("  [rescore] score=%d level=%s"%(result["risk"]["score"],result["risk"]["level"]),flush=True)
                    print("  [enrich done] %.1fs"%result["duration_s"],flush=True)
                    self._json(result)
                except Exception as e: traceback.print_exc(); self._json({"detail":str(e)},500)

                except Exception as e:
                    self._json({"ok": False, "detail": str(e)})

            elif p == "/api/report":
                try:
                    data = json.loads(raw.decode("utf-8"))
                    self._ok("text/html; charset=utf-8", generate_report(data).encode("utf-8"))
                except Exception as e: self._json({"detail":str(e)},500)
            else: self._ok("text/plain",b"404")
        except Exception as e:
            traceback.print_exc()
            try: self._json({"detail":str(e)},500)
            except: pass

    def _ok(self, ct, body):
        self.send_response(200)
        self.send_header("Content-Type",ct)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Access-Control-Allow-Origin","*")
        self.end_headers(); self.wfile.write(body)

    def _json(self, d, code=200):
        body=json.dumps(d,ensure_ascii=False,default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Access-Control-Allow-Origin","*")
        self.end_headers(); self.wfile.write(body)

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7531
    srv = HTTPServer(("0.0.0.0",port), H)
    print("\n  Mail Eval v1.9  ->  http://localhost:%d\n"%port, flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: print("Detenido.")