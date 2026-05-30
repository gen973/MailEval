#!/usr/bin/env python3
"""Mail Eval v1.91 - Un solo fichero. Uso: python maileval.py [puerto]"""
import sys, os, json, re, traceback, base64, tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

def _install_deps():
    pkgs = [("extract-msg","extract_msg"),("dnspython","dns"),("cryptography","cryptography"),("pytesseract","pytesseract"),("Pillow","PIL"),("requests","requests")]
    # oletools es opcional — Defender puede bloquearlo por ser herramienta de análisis de macros.
    # Si no está instalado, el análisis de macros Office se desactiva silenciosamente.
    try:
        __import__('oletools')
    except ImportError:
        pass  # opcional — no instalamos automáticamente

    # pyzbar requiere libzbar nativa (no disponible en todos los sistemas)
    # zxing-cpp es alternativa pura Python/wheel para Windows
    for qr_pkg, qr_mod in [("pyzbar","pyzbar"),("zxing-cpp","zxingcpp")]:
        try:
            __import__(qr_mod)
            break  # ya tenemos uno
        except ImportError:
            import subprocess as _sp2
            result = _sp2.run([sys.executable,"-m","pip","install",
                qr_pkg,"--break-system-packages","-q"],check=False)
            try:
                __import__(qr_mod)
                break
            except ImportError:
                continue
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
Mail Eval v1.91 — Motor de análisis de cabeceras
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
    subject_brand_mismatch: object = None
    lang_domain_mismatch:   object = None
    sensitive_form_fields:  object = None
    domain_age_dns:         object = None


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

    # ── Módulo 5 — checks avanzados de phishing ──────────────
    # D1: Lookalike de marca en asunto
    r.subject_brand_mismatch = detect_subject_brand_mismatch(r.subject, r.from_domain)

    # D2: Consistencia idioma / TLD
    _body_text = (r.body_analysis.text_preview or '') if r.body_analysis else ''
    r.lang_domain_mismatch = detect_language_domain_mismatch(
        _body_text, r.from_domain, r.subject
    )

    # D3: Formularios con campos sensibles
    _html_body_for_forms = ''
    _msg_obj = getattr(msg, '_msg_obj', None)
    if _msg_obj and getattr(_msg_obj, 'htmlBody', None):
        _raw = _msg_obj.htmlBody
        _html_body_for_forms = _raw.decode('utf-8', errors='replace') if isinstance(_raw, bytes) else _raw
    else:
        for _part in msg.walk():
            if _part.get_content_type() == 'text/html':
                _pl = _part.get_payload(decode=True)
                if _pl:
                    _html_body_for_forms += _pl.decode('utf-8', errors='replace')
    r.sensitive_form_fields = detect_sensitive_form_fields(_html_body_for_forms)

    # D4: Antigüedad de dominio vía SOA
    if r.from_domain:
        r.domain_age_dns = estimate_domain_age_dns(r.from_domain)

    # Re-score con los nuevos hallazgos
    r.risk = calculate_risk(r, r.body_analysis)

    # M6.2: QR codes — necesita el msg objeto (no serializable, se extrae aquí)
    _html_for_qr = ''
    _msg_obj_qr = getattr(msg, '_msg_obj', None)
    if _msg_obj_qr and getattr(_msg_obj_qr, 'htmlBody', None):
        _raw = _msg_obj_qr.htmlBody
        _html_for_qr = _raw.decode('utf-8', errors='replace') if isinstance(_raw, bytes) else _raw
    else:
        for _part in msg.walk():
            if _part.get_content_type() == 'text/html':
                _pl = _part.get_payload(decode=True)
                if _pl: _html_for_qr += _pl.decode('utf-8', errors='replace')
    r._qr_codes_extracted = extract_qr_from_email(_html_for_qr, msg)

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
    d['double_extensions']       = getattr(r, 'double_extensions', []) or []
    d['ip_urls']                 = getattr(r, 'ip_urls', []) or []
    d['qr_codes_extracted']      = getattr(r, '_qr_codes_extracted', []) or []
    d['subject_brand_mismatch']  = getattr(r, 'subject_brand_mismatch', {}) or {}
    d['lang_domain_mismatch']    = getattr(r, 'lang_domain_mismatch', {}) or {}
    d['sensitive_form_fields']   = getattr(r, 'sensitive_form_fields', {}) or {}
    d['domain_age_dns']          = getattr(r, 'domain_age_dns', {}) or {}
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
        # Español
        'urgente','urgentemente','inmediatamente','ahora mismo','actúa ahora',
        'actúe ahora','plazo','expira','expirará','vence','vencerá','caduca',
        'caducará','última oportunidad','tiempo limitado','en las próximas horas',
        'antes de que','vencimiento','lo antes posible','a la mayor brevedad',
        'responda hoy','responda antes','en 24 horas','en 48 horas',
        'su acceso expirará','su cuenta expirará','acción urgente',
        # Inglés
        'urgent','immediately','right now','act now','deadline','expires','expiring',
        'last chance','today only','within hours','limited time','before it',
        'respond immediately','your account expires','48 hours','24 hours',
        'time sensitive','immediate action','act immediately',
    ],
    'miedo': [
        # Español
        'cuenta suspendida','cuenta bloqueada','cuenta desactivada',
        'acceso restringido','acceso bloqueado','acceso suspendido',
        'actividad sospechosa','actividad inusual','actividad no reconocida',
        'intento de acceso','inicio de sesión','verificación requerida',
        'confirmar identidad','verificar identidad','validar cuenta',
        'será eliminada','será bloqueada','será suspendida',
        'acción requerida','acción necesaria','acción inmediata',
        'problema con su cuenta','su cuenta será','acceso no autorizado',
        'detectamos','hemos detectado','alerta de seguridad','alerta importante',
        'riesgo','peligro','compromiso de seguridad','brecha','vulnerabilidad',
        'hackeado','hackeada','robo de identidad','fraude detectado',
        'su contraseña','cambiar contraseña','restablecer contraseña',
        'datos comprometidos','información comprometida',
        # Inglés
        'account suspended','account blocked','account disabled','account locked',
        'access restricted','suspicious activity','unusual activity',
        'login attempt','unrecognized login','verification required',
        'confirm identity','verify your account','will be deleted','will be suspended',
        'action required','unauthorized access','we detected','security alert',
        'security breach','data breach','compromised','your password','reset password',
        'identity theft','fraud detected','your information',
    ],
    'recompensa': [
        # Español
        'has ganado','ha ganado','felicidades','enhorabuena','premio','premios',
        'recompensa','gratis','gratuito','gratuita','regalo','regalos',
        'descuento','oferta especial','oferta exclusiva','seleccionado','seleccionada',
        'elegido','elegida','ganador','ganadora','dinero','transferencia',
        'herencia','inversión','retorno garantizado','beneficio','ganancias',
        'efectivo','bitcoin gratis','criptomonedas gratis','tarjeta regalo',
        'voucher','cupón','bono','cashback','reembolso especial',
        # Inglés
        'you have won','congratulations','prize','reward','free','gift',
        'discount','special offer','exclusive offer','selected','chosen',
        'winner','money','transfer','inheritance','guaranteed return',
        'bitcoin free','crypto free','gift card','voucher','bonus','cashback',
    ],
    'impersonacion': [
        # Organismos España
        'agencia tributaria','hacienda','aeat','seguridad social','sepe',
        'dgt','ministerio','gobierno de españa','policia nacional','guardia civil',
        'correos','banco de españa','cnmv','registro mercantil',
        # Banca
        'banco','entidad bancaria','su banco','santander','bbva','caixabank',
        'sabadell','bankinter','ibercaja','abanca','kutxabank','ing','openbank',
        # Big Tech / servicios
        'microsoft','apple','google','amazon','paypal','netflix','spotify',
        'dropbox','adobe','facebook','instagram','linkedin',
        # Soporte técnico
        'servicio técnico','soporte técnico','technical support','help desk',
        'microsoft support','apple support','google support','amazon support',
        # Genérico
        'su proveedor','su operador','su compañía','its provider',
    ],
    'credenciales': [
        # Español
        'introduce tu contraseña','introduzca su contraseña','introduce tu clave',
        'confirma tu contraseña','confirme su contraseña','pin','código secreto',
        'datos bancarios','número de tarjeta','cvv','cvc','fecha de vencimiento',
        'número de cuenta','iban','código swift','credenciales','usuario y contraseña',
        'nombre de usuario','iniciar sesión','ingresar','acceder ahora',
        # Inglés
        'enter your password','confirm your password','enter your username',
        'your credentials','credit card','card number','cvv','expiry date',
        'bank account','routing number','social security','ssn','login now',
        'sign in now','click here to verify','verify now','confirm now',
    ],
}

# Pesos para scoring contextual (cuántos puntos por match)
_INTENT_WEIGHTS = {
    'urgencia': 1,
    'miedo': 2,
    'recompensa': 1,
    'impersonacion': 1,
    'credenciales': 3,  # pedir credenciales directamente es muy grave
}

def analyze_keyword_intent(text: str) -> dict:
    """
    Detecta patrones de intención en el cuerpo del email con peso contextual:
    urgencia, miedo, recompensa, impersonación y solicitud de credenciales.
    """
    if not text:
        return {'intents': {}, 'dominant': None, 'matches': {}, 'weighted_score': 0}

    text_low = text.lower()
    intents  = {}
    matches  = {}
    weighted_score = 0

    for intent, keywords in _INTENT_KEYWORDS.items():
        found = [kw for kw in keywords if kw in text_low]
        if found:
            intents[intent] = len(found)
            matches[intent] = found[:5]
            weight = _INTENT_WEIGHTS.get(intent, 1)
            weighted_score += len(found) * weight

    dominant = max(intents, key=intents.get) if intents else None

    # Riesgo basado en combinación de intenciones (más grave si se combinan)
    has_fear    = 'miedo'        in intents
    has_urgency = 'urgencia'     in intents
    has_creds   = 'credenciales' in intents
    has_impers  = 'impersonacion'in intents

    if has_creds and (has_fear or has_urgency):
        risk = 'critical'
    elif has_creds or (has_fear and has_urgency):
        risk = 'high'
    elif has_fear or has_urgency or (has_impers and (has_fear or has_urgency)):
        risk = 'high'
    elif dominant in ('miedo', 'urgencia', 'impersonacion'):
        risk = 'medium'
    elif dominant == 'recompensa':
        risk = 'low'
    else:
        risk = 'none'

    return {
        'intents':        intents,
        'dominant':       dominant,
        'matches':        matches,
        'risk':           risk,
        'weighted_score': weighted_score,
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
    # Pagos / banca internacional
    'paypal.com','paypal.es','stripe.com','wise.com','revolut.com','cashapp.com',
    'zelle.com','venmo.com','square.com',
    # Banca española
    'santander.com','santander.es','bbva.com','bbva.es','caixabank.com','caixabank.es',
    'unicaja.es','sabadell.com','bankinter.com','ibercaja.es','abanca.com',
    'kutxabank.es','openbank.es','ing.es','bancosabadell.com',
    # eCommerce y logística
    'amazon.com','amazon.es','ebay.com','ebay.es','aliexpress.com',
    'correos.es','dhl.com','fedex.com','ups.com','seur.com','mrw.es','gls-spain.es',
    # Big Tech
    'microsoft.com','apple.com','google.com','google.es','adobe.com',
    'dropbox.com','salesforce.com','oracle.com','sap.com',
    # Email / nube
    'outlook.com','hotmail.com','live.com','gmail.com','yahoo.com','yahoo.es',
    'icloud.com','protonmail.com','zoho.com',
    # Redes sociales
    'facebook.com','instagram.com','twitter.com','x.com','linkedin.com',
    'tiktok.com','youtube.com','whatsapp.com','telegram.org','discord.com',
    # Streaming / suscripciones
    'netflix.com','spotify.com','hbo.com','primevideo.com','disneyplus.com',
    # Organismos públicos España
    'hacienda.gob.es','agenciatributaria.gob.es','dgt.es','sepe.es',
    'seg-social.es','administracion.gob.es','policia.es','guardiacivil.es',
    # Cripto
    'coinbase.com','binance.com','kraken.com','blockchain.com',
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

    # ── Módulo 5: nuevas detecciones ─────────────────────────

    # D1: Lookalike de marca en asunto
    sbm = getattr(r, 'subject_brand_mismatch', {}) or {}
    if sbm.get('mismatch'):
        brands = ', '.join(sbm.get('brands_found', [])[:3])
        add('structure', sbm.get('risk','high'),
            f'Asunto menciona marca(s) ajenas al remitente: {brands}',
            f'El asunto contiene referencias a "{brands}" pero el dominio remitente '
            f'es @{r.from_domain}. Técnica habitual de phishing: simular una marca '
            f'conocida para ganarse la confianza del destinatario.',
            -25 if sbm.get('risk') == 'critical' else -18)

    # D2: Consistencia idioma / TLD
    ldm = getattr(r, 'lang_domain_mismatch', {}) or {}
    if ldm.get('mismatch'):
        add('structure', 'high',
            f'Idioma del email incompatible con TLD del dominio ({ldm.get("suspicious_tld","")})',
            f'El email está redactado en {ldm.get("lang_detected","?").upper()} '
            f'pero el remitente usa el dominio @{r.from_domain} '
            f'({ldm.get("suspicious_tld","")} es un TLD de alto riesgo). '
            f'Los phishers suelen usar estos TLDs gratuitos o de baja reputación '
            f'para campañas en otros idiomas.',
            -20)
    elif ldm.get('suspicious_tld') and not ldm.get('mismatch'):
        add('structure', 'medium',
            f'TLD de dominio remitente de alto riesgo ({ldm.get("suspicious_tld","")})',
            f'El dominio @{r.from_domain} usa un TLD frecuentemente asociado a '
            f'infraestructura de phishing y spam.',
            -10)

    # D3: Formularios con campos sensibles
    sfm = getattr(r, 'sensitive_form_fields', {}) or {}
    if sfm.get('has_sensitive_fields'):
        fields = ', '.join(sfm.get('fields_found', [])[:5])
        add('body', 'critical',
            f'Formulario solicita datos sensibles: {fields[:60]}',
            f'El email contiene un formulario HTML con campos que solicitan '
            f'credenciales o datos financieros directamente. '
            f'Los servicios legítimos nunca solicitan contraseñas, CVV o datos '
            f'bancarios a través de un email.',
            -35)

    # D4: Dominio reciente (estimado por SOA)
    dad = getattr(r, 'domain_age_dns', {}) or {}
    if dad.get('is_recent') and dad.get('age_days', -1) >= 0:
        age = dad['age_days']
        add('reputation', 'high',
            f'Dominio registrado hace ~{age} días (muy reciente)',
            f'El dominio @{r.from_domain} aparenta haber sido creado recientemente '
            f'(estimado por serial SOA: {dad.get("estimated_date","?")}). '
            f'Los dominios de phishing se crean poco antes de las campañas '
            f'para evitar listas negras.',
            -20)

    # Credenciales en keyword intent
    ki2 = (r.body_analysis.keyword_intent if r.body_analysis else {}) or {}
    if 'credenciales' in ki2.get('intents', {}):
        cred_matches = ', '.join(f'"{m}"' for m in ki2.get('matches',{}).get('credenciales',[])[:3])
        add('body', 'critical',
            f'El cuerpo solicita credenciales o datos financieros directamente',
            f'Se detectaron términos que solicitan datos sensibles: {cred_matches}. '
            f'Los servicios legítimos nunca piden contraseñas ni datos bancarios por email.',
            -30)

    # ── M6: QR codes sospechosos ──────────────────────────────
    qr_list = getattr(r, '_qr_codes', [])
    for qr_url in (qr_list or []):
        add('body', 'high',
            f'QR code detectado: {qr_url[:60]}',
            f'El email contiene un QR code que apunta a: {qr_url[:100]}. '
            f'Los QR codes en emails son una técnica para evadir filtros de URL '
            f'y llevar al usuario a páginas de phishing sin que el escáner lo detecte.',
            -20)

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
# MÓDULO 5 — DETECCIÓN AVANZADA DE PHISHING
# ═══════════════════════════════════════════════════════════════

# ── D1: Lookalike de marca en asunto ─────────────────────────

_SUBJECT_BRANDS = [
    # Banca y pagos
    'santander','bbva','caixabank','sabadell','bankinter','ibercaja',
    'abanca','kutxabank','openbank','ing','paypal','stripe','wise','revolut',
    # Big Tech
    'microsoft','apple','google','amazon','adobe','dropbox','oracle',
    # Email / nube
    'outlook','hotmail','gmail','yahoo','icloud','protonmail',
    # eCommerce / logística
    'correos','dhl','fedex','ups','seur','mrw','aliexpress','ebay',
    # Social / entretenimiento
    'netflix','spotify','instagram','facebook','linkedin','twitter','tiktok',
    # Organismos públicos
    'hacienda','aeat','agencia tributaria','seguridad social','sepe','dgt',
    'ministerio','guardia civil','policia',
]

def detect_subject_brand_mismatch(subject: str, from_domain: str) -> dict:
    """
    Detecta si el asunto menciona una marca conocida que no corresponde
    al dominio remitente. Ej: asunto contiene "PayPal" pero From es @gmail.com
    """
    if not subject or not from_domain:
        return {'mismatch': False}

    subject_low   = subject.lower()
    from_dom_low  = from_domain.lower()
    found_brands  = []

    for brand in _SUBJECT_BRANDS:
        if brand in subject_low:
            # Comprobar si el dominio del remitente corresponde a esa marca
            brand_clean = brand.replace(' ', '').replace('-', '')
            if brand_clean not in from_dom_low and brand.split()[0] not in from_dom_low:
                found_brands.append(brand)

    if found_brands:
        return {
            'mismatch':     True,
            'brands_found': found_brands,
            'risk':         'critical' if len(found_brands) >= 2 else 'high',
        }
    return {'mismatch': False}


# ── D2: Consistencia idioma / TLD de dominio ────────────────

_ES_LANG_MARKERS = [
    'hola','estimado','estimada','querido','querida','buenos días',
    'buenas tardes','atentamente','saludos','su cuenta','su contraseña',
    'haga clic','pulse aquí','acceda','verifique','confirme',
    'le informamos','nos ponemos en contacto','adjunto','adjuntamos',
]
_EN_LANG_MARKERS = [
    'dear','hello','click here','verify your','confirm your',
    'your account','your password','please click','sincerely',
    'best regards','we noticed','we detected','attached',
]

_SUSPICIOUS_TLDS = {
    '.ru', '.cn', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw',
    '.top', '.xyz', '.click', '.download', '.stream', '.gdn',
    '.loan', '.win', '.bid', '.men', '.work', '.party',
    '.date', '.faith', '.review', '.trade', '.webcam',
}

def detect_language_domain_mismatch(text_body: str, from_domain: str,
                                     subject: str = '') -> dict:
    """
    Detecta inconsistencia entre el idioma del email y el TLD del dominio.
    Un email en español desde .ru/.cn es sospechoso.
    """
    if not from_domain:
        return {}

    combined = ((text_body or '') + ' ' + (subject or '')).lower()
    from_dom_low = from_domain.lower()

    # Detectar idioma predominante
    es_hits = sum(1 for m in _ES_LANG_MARKERS if m in combined)
    en_hits = sum(1 for m in _EN_LANG_MARKERS if m in combined)
    lang = 'es' if es_hits > en_hits else 'en' if en_hits > 0 else 'unknown'

    # Detectar TLD sospechoso
    suspicious_tld = ''
    for tld in _SUSPICIOUS_TLDS:
        if from_dom_low.endswith(tld):
            suspicious_tld = tld
            break

    # Detectar mismatch: email en español/inglés desde TLD sospechoso
    mismatch = bool(suspicious_tld) and lang != 'unknown'

    return {
        'lang_detected':  lang,
        'es_markers':     es_hits,
        'en_markers':     en_hits,
        'suspicious_tld': suspicious_tld,
        'mismatch':       mismatch,
        'risk':           'high' if mismatch else 'none',
    }


# ── D3: Formularios con campos sensibles ────────────────────

_SENSITIVE_FIELD_PATTERNS = [
    r'password', r'passwd', r'pwd', r'pass',
    r'pin\b', r'cvv', r'cvc', r'card.?number', r'cardnum',
    r'credit.?card', r'debit.?card',r'account.?number',
    r'routing', r'iban', r'swift', r'bic\b',
    r'ssn\b', r'social.?security', r'date.?of.?birth', r'dob\b',
    r'contraseña', r'clave\b', r'pin\b', r'número.?de.?tarjeta',
    r'datos.?bancarios', r'número.?de.?cuenta',
]

def detect_sensitive_form_fields(html_body: str) -> dict:
    """
    Analiza formularios HTML buscando campos que soliciten datos sensibles:
    contraseñas, CVV, números de tarjeta, datos bancarios, SSN, etc.
    """
    if not html_body:
        return {'has_sensitive_fields': False, 'fields_found': []}

    html_low = html_body.lower()
    found    = []

    # Buscar inputs con name/id/placeholder sospechosos
    input_pattern = re.compile(
        r'<input[^>]+(?:name|id|placeholder|autocomplete)=["\']?([^"\'>\s]+)',
        re.IGNORECASE
    )
    for m in input_pattern.finditer(html_body):
        attr_val = m.group(1).lower()
        for pat in _SENSITIVE_FIELD_PATTERNS:
            if re.search(pat, attr_val, re.IGNORECASE):
                if attr_val not in found:
                    found.append(attr_val)
                break

    # Buscar labels que mencionen datos sensibles
    label_pattern = re.compile(r'<label[^>]*>(.*?)</label>', re.IGNORECASE | re.DOTALL)
    for m in label_pattern.finditer(html_body):
        label_text = re.sub(r'<[^>]+>', '', m.group(1)).lower().strip()
        for pat in _SENSITIVE_FIELD_PATTERNS:
            if re.search(pat, label_text, re.IGNORECASE):
                if label_text[:40] not in found:
                    found.append(label_text[:40])
                break

    return {
        'has_sensitive_fields': bool(found),
        'fields_found':         found[:10],
        'risk':                 'critical' if found else 'none',
    }


# ── D4: Estimación de antigüedad de dominio vía DNS SOA ─────

def estimate_domain_age_dns(domain: str) -> dict:
    """
    Intenta estimar la antigüedad del dominio consultando el serial del
    registro SOA, que muchos registradores encodifican como YYYYMMDD.
    Sin APIs externas — solo DNS stdlib.
    """
    if not domain:
        return {}
    try:
        import dns.resolver
        from datetime import datetime, timezone, timedelta
        answers = dns.resolver.resolve(domain, 'SOA', lifetime=5)
        serial  = answers[0].serial
        serial_str = str(serial)
        # Muchos registradores usan formato YYYYMMDDNN (10 dígitos)
        if len(serial_str) >= 8:
            try:
                date_part = serial_str[:8]
                year  = int(date_part[:4])
                month = int(date_part[4:6])
                day   = int(date_part[6:8])
                if 1990 <= year <= 2030 and 1 <= month <= 12 and 1 <= day <= 31:
                    created = datetime(year, month, day, tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - created).days
                    return {
                        'soa_serial':    serial,
                        'estimated_date':created.strftime('%Y-%m-%d'),
                        'age_days':      age_days,
                        'is_recent':     age_days < 30,
                        'method':        'soa_serial',
                    }
            except (ValueError, OverflowError):
                pass
        return {'soa_serial': serial, 'age_days': -1, 'method': 'soa_serial_unparseable'}
    except Exception as e:
        return {'age_days': -1, 'error': str(e)[:80]}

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

    html += f'<div class="footer">Generado por Mail Eval v1.91 · {ts}</div>\n'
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
    "ZT4KOnJvb3QgewogIC0tYmc6IzBjMjM0MDsgLS1iZzI6IzEzMmQ1MjsgLS1iZzM6IzE5MzQ2Mjsg"
    "LS1iZzQ6IzIwM2Q3NDsKICAtLWJvcmRlcjojMjU0MDcyOyAtLWJvcmRlcjI6IzMxNTA4MjsKICAt"
    "LXRleHQ6I2M4ZDhmMDsgLS10ZXh0MjojN2E5MGIwOyAtLXRleHQzOiM0YTYwOTA7CiAgLS1hY2Nl"
    "bnQ6IzNiODJmNjsgLS1hY2NlbnQyOiMxZDRlZDg7CiAgLS1ncmVlbjojMjJjNTVlOyAtLWdyZWVu"
    "LWJnOiMwNTJlMTY7CiAgLS1yZWQ6I2VmNDQ0NDsgICAtLXJlZC1iZzojMmQwYjBiOwogIC0tYW1i"
    "ZXI6I2Y1OWUwYjsgLS1hbWJlci1iZzojMmQxYTAwOwogIC0tY3lhbjojMDZiNmQ0OyAgLS1jeWFu"
    "LWJnOiMwNDI2MzA7CiAgLS1tb25vOidJQk0gUGxleCBNb25vJyxtb25vc3BhY2U7CiAgLS1zYW5z"
    "OidJQk0gUGxleCBTYW5zJyxzYW5zLXNlcmlmOwp9Cip7Ym94LXNpemluZzpib3JkZXItYm94O21h"
    "cmdpbjowO3BhZGRpbmc6MH0KaHRtbHtiYWNrZ3JvdW5kOiMwYzIzNDB9Ym9keXtiYWNrZ3JvdW5k"
    "OiMwYzIzNDA7Y29sb3I6dmFyKC0tdGV4dCk7Zm9udC1mYW1pbHk6dmFyKC0tc2Fucyk7Zm9udC1z"
    "aXplOjE0cHg7bWluLWhlaWdodDoxMDB2aH0KCgoKLyog4pSA4pSAIEhlYWRlciDilIDilIAgKi8K"
    "aGVhZGVye2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OnNw"
    "YWNlLWJldHdlZW47cGFkZGluZzoxNnB4IDI4cHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFy"
    "KC0tYm9yZGVyKTtiYWNrZ3JvdW5kOnJnYmEoMTIsMzUsNjQsLjkyKTtiYWNrZHJvcC1maWx0ZXI6"
    "Ymx1cigxMnB4KTtwb3NpdGlvbjpzdGlja3k7dG9wOjA7ei1pbmRleDoxMDB9Ci5sb2dve2Rpc3Bs"
    "YXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7Zm9udC1mYW1pbHk6dmFyKC0tbW9u"
    "byk7Zm9udC1zaXplOjE1cHg7Zm9udC13ZWlnaHQ6NTAwO2NvbG9yOiNmZmZ9Ci5sb2dvLWljb257"
    "d2lkdGg6NDhweDtoZWlnaHQ6NDhweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1"
    "c3RpZnktY29udGVudDpjZW50ZXJ9Ci5sb2dvIHNwYW57Y29sb3I6dmFyKC0tYWNjZW50KX0KLmhk"
    "ci1yaWdodHtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxNHB4O2ZvbnQtZmFt"
    "aWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLXRleHQzKX0KLmFwaS1k"
    "b3R7d2lkdGg6N3B4O2hlaWdodDo3cHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDp2YXIo"
    "LS1hbWJlcik7dHJhbnNpdGlvbjpiYWNrZ3JvdW5kIC4zc30KLmFwaS1kb3Qub2t7YmFja2dyb3Vu"
    "ZDp2YXIoLS1ncmVlbil9IC5hcGktZG90LmVycntiYWNrZ3JvdW5kOnZhcigtLXJlZCl9CgovKiDi"
    "lIDilIAgTGF5b3V0IOKUgOKUgCAqLwoud3JhcHtwb3NpdGlvbjpyZWxhdGl2ZTt6LWluZGV4OjE7"
    "bWF4LXdpZHRoOjExMjBweDttYXJnaW46MCBhdXRvO3BhZGRpbmc6MCAyNHB4IDYwcHh9CgovKiDi"
    "lIDilIAgVXBsb2FkIOKUgOKUgCAqLwojdXBsb2FkLXNlY3Rpb257cGFkZGluZzozNnB4IDAgMjBw"
    "eH0KLmhlcm97dGV4dC1hbGlnbjpjZW50ZXI7bWFyZ2luLWJvdHRvbToyOHB4fQouaGVybyBoMXtm"
    "b250LXNpemU6MjhweDtmb250LXdlaWdodDozMDA7Y29sb3I6I2ZmZjtsZXR0ZXItc3BhY2luZzot"
    "LjVweDttYXJnaW4tYm90dG9tOjZweH0KLmhlcm8gcHtjb2xvcjp2YXIoLS10ZXh0Mik7Zm9udC1z"
    "aXplOjEzcHh9Ci5oZXJvLXBpbGxze2Rpc3BsYXk6ZmxleDtnYXA6OHB4O2p1c3RpZnktY29udGVu"
    "dDpjZW50ZXI7bWFyZ2luLXRvcDoxMHB4O2ZsZXgtd3JhcDp3cmFwfQoucGlsbHtiYWNrZ3JvdW5k"
    "OnZhcigtLWJnMyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2NvbG9yOnZhcigtLXRl"
    "eHQyKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTFweDtwYWRkaW5nOjNweCAx"
    "MHB4O2JvcmRlci1yYWRpdXM6MjBweH0KCi5kcm9wem9uZXtib3JkZXI6MXB4IHNvbGlkIHZhcigt"
    "LWJvcmRlcjIpO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjQ4cHggMzJweDt0ZXh0LWFsaWdu"
    "OmNlbnRlcjtjdXJzb3I6cG9pbnRlcjtiYWNrZ3JvdW5kOnZhcigtLWJnMik7dHJhbnNpdGlvbjph"
    "bGwgLjJzO3Bvc2l0aW9uOnJlbGF0aXZlO292ZXJmbG93OmhpZGRlbn0KLmRyb3B6b25lOjpiZWZv"
    "cmV7Y29udGVudDonJztwb3NpdGlvbjphYnNvbHV0ZTtpbnNldDowO2JhY2tncm91bmQ6cmFkaWFs"
    "LWdyYWRpZW50KGVsbGlwc2UgYXQgNTAlIDAlLHJnYmEoNTksMTMwLDI0NiwuMDcpIDAlLHRyYW5z"
    "cGFyZW50IDYwJSk7cG9pbnRlci1ldmVudHM6bm9uZX0KLmRyb3B6b25lOmhvdmVyLC5kcm9wem9u"
    "ZS5kcmFne2JvcmRlci1jb2xvcjp2YXIoLS1hY2NlbnQpO2JhY2tncm91bmQ6dmFyKC0tYmczKTti"
    "b3gtc2hhZG93OjAgMCA0MHB4IHJnYmEoNTksMTMwLDI0NiwuMDgpfQouZHJvcC1pY29ue3dpZHRo"
    "OjU2cHg7aGVpZ2h0OjU2cHg7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2JvcmRlcjoxcHggc29saWQg"
    "dmFyKC0tYm9yZGVyMik7Ym9yZGVyLXJhZGl1czoxMnB4O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVt"
    "czpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjttYXJnaW46MCBhdXRvIDE2cHg7dHJhbnNp"
    "dGlvbjphbGwgLjJzfQouZHJvcHpvbmU6aG92ZXIgLmRyb3AtaWNvbntib3JkZXItY29sb3I6dmFy"
    "KC0tYWNjZW50KX0KLmRyb3AtdGl0bGV7Zm9udC1zaXplOjE3cHg7Zm9udC13ZWlnaHQ6NTAwO2Nv"
    "bG9yOiNmZmY7bWFyZ2luLWJvdHRvbTo2cHh9Ci5kcm9wLXN1Yntjb2xvcjp2YXIoLS10ZXh0Mik7"
    "Zm9udC1zaXplOjEzcHg7bWFyZ2luLWJvdHRvbToxOHB4fQouZXh0LXRhZ3Mgc3BhbntkaXNwbGF5"
    "OmlubGluZS1ibG9jaztiYWNrZ3JvdW5kOnZhcigtLWJnMyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIo"
    "LS1ib3JkZXIpO2NvbG9yOnZhcigtLXRleHQyKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250"
    "LXNpemU6MTFweDtwYWRkaW5nOjNweCA4cHg7Ym9yZGVyLXJhZGl1czo0cHg7bWFyZ2luOjAgM3B4"
    "fQouYnRucm93e2Rpc3BsYXk6ZmxleDtnYXA6MTBweDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO21h"
    "cmdpbi10b3A6MThweH0KLmJ0bntwYWRkaW5nOjhweCAxOHB4O2JvcmRlci1yYWRpdXM6NnB4O2Zv"
    "bnQtc2l6ZToxM3B4O2ZvbnQtd2VpZ2h0OjUwMDtjdXJzb3I6cG9pbnRlcjtib3JkZXI6MXB4IHNv"
    "bGlkIHZhcigtLWJvcmRlcjIpO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Y29sb3I6dmFyKC0tdGV4"
    "dDIpO2ZvbnQtZmFtaWx5OnZhcigtLXNhbnMpO3RyYW5zaXRpb246YWxsIC4xNXN9Ci5idG4tcHJp"
    "bWFyeXtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7Y29sb3I6I2ZmZjtib3JkZXItY29sb3I6dmFy"
    "KC0tYWNjZW50KX0KLmJ0bi1wcmltYXJ5OmhvdmVye2JhY2tncm91bmQ6dmFyKC0tYWNjZW50Mil9"
    "Ci5idG46aG92ZXJ7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2NvbG9yOnZhcigtLXRleHQpfQouYnRu"
    "LXNte3BhZGRpbmc6NXB4IDEycHg7Zm9udC1zaXplOjEycHh9CgovKiDilIDilIAgTG9hZGluZyDi"
    "lIDilIAgKi8KI2xvYWRpbmd7ZGlzcGxheTpub25lO3RleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6"
    "ODBweCAwfQoubG9hZGVyLXJpbmd7d2lkdGg6NDJweDtoZWlnaHQ6NDJweDtib3JkZXI6MnB4IHNv"
    "bGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXRvcC1jb2xvcjp2YXIoLS1hY2NlbnQpO2JvcmRlci1y"
    "YWRpdXM6NTAlO2FuaW1hdGlvbjpzcGluIDFzIGxpbmVhciBpbmZpbml0ZTttYXJnaW46MCBhdXRv"
    "IDEycHh9Ci5waGFzZS1pdGVte2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjhw"
    "eDtmb250LXNpemU6MTJweDtmb250LWZhbWlseTp2YXIoLS1tb25vKTtjb2xvcjp2YXIoLS10ZXh0"
    "Myk7dHJhbnNpdGlvbjpjb2xvciAuM3N9Ci5waGFzZS1pdGVtLmFjdGl2ZXtjb2xvcjp2YXIoLS1h"
    "Y2NlbnQpfQoucGhhc2UtaXRlbS5kb25le2NvbG9yOnZhcigtLWdyZWVuKX0KLnBoYXNlLWRvdHt3"
    "aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWJv"
    "cmRlcik7dHJhbnNpdGlvbjpiYWNrZ3JvdW5kIC4zcztmbGV4LXNocmluazowfQoucGhhc2UtaXRl"
    "bS5hY3RpdmUgLnBoYXNlLWRvdHtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7YW5pbWF0aW9uOnB1"
    "bHNlIDFzIGluZmluaXRlfQoucGhhc2UtaXRlbS5kb25lIC5waGFzZS1kb3R7YmFja2dyb3VuZDp2"
    "YXIoLS1ncmVlbil9CkBrZXlmcmFtZXMgcHVsc2V7MCUsMTAwJXtvcGFjaXR5OjF9NTAle29wYWNp"
    "dHk6LjR9fQpAa2V5ZnJhbWVzIHNwaW57dG97dHJhbnNmb3JtOnJvdGF0ZSgzNjBkZWcpfX0KCi8q"
    "IOKUgOKUgCBSZXN1bHRzIOKUgOKUgCAqLwojcmVzdWx0c3tkaXNwbGF5Om5vbmU7cGFkZGluZy10"
    "b3A6MThweH0KCi5maWxlLWJhcntiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBzb2xp"
    "ZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6OHB4O3BhZGRpbmc6MTFweCAxNnB4O2Rpc3Bs"
    "YXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47"
    "bWFyZ2luLWJvdHRvbToxNHB4fQouZmlsZS1uYW1le2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2Zv"
    "bnQtc2l6ZToxM3B4O2NvbG9yOiNmZmZ9Ci5maWxlLW1ldGF7Zm9udC1zaXplOjExcHg7Y29sb3I6"
    "dmFyKC0tdGV4dDMpO21hcmdpbi10b3A6MnB4fQoKLyog4pSA4pSAIEF1dGggYmFubmVyIOKUgOKU"
    "gCAqLwouYXV0aC1iYW5uZXJ7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29saWQg"
    "dmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxNnB4IDIwcHg7bWFyZ2lu"
    "LWJvdHRvbToxNnB4O2Rpc3BsYXk6ZmxleDtnYXA6MTJweDthbGlnbi1pdGVtczpjZW50ZXI7Zmxl"
    "eC13cmFwOndyYXB9Ci5iYW5uZXItZnJvbXtmbGV4OjE7bWluLXdpZHRoOjIwMHB4fQouYmFubmVy"
    "LWZyb20tbWFpbntmb250LXNpemU6MTNweDtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjUwMDttYXJn"
    "aW4tYm90dG9tOjJweDt3b3JkLWJyZWFrOmJyZWFrLWFsbH0KLmJhbm5lci1mcm9tLXN1Yntmb250"
    "LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0Mil9Ci5iYW5uZXItYXV0aHN7ZGlzcGxheTpmbGV4"
    "O2dhcDoxMHB4O2ZsZXgtd3JhcDp3cmFwO2FsaWduLWl0ZW1zOmZsZXgtc3RhcnR9Ci5hdXRoLWNo"
    "aXB7dGV4dC1hbGlnbjpjZW50ZXJ9Ci5hdXRoLWNoaXAtbGJse2ZvbnQtc2l6ZToxMHB4O2NvbG9y"
    "OnZhcigtLXRleHQzKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTttYXJnaW4tYm90dG9tOjNweDt0"
    "ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6LjA1ZW19CgovKiDilIDilIAg"
    "V2FybmluZyDilIDilIAgKi8KLndhcm4tYm94e2JhY2tncm91bmQ6dmFyKC0tYW1iZXItYmcpO2Jv"
    "cmRlcjoxcHggc29saWQgcmdiYSgyNDUsMTU4LDExLC4zKTtib3JkZXItcmFkaXVzOjhweDtwYWRk"
    "aW5nOjEycHggMTZweDttYXJnaW4tYm90dG9tOjE0cHg7ZGlzcGxheTpmbGV4O2dhcDoxMHB4O2Fs"
    "aWduLWl0ZW1zOmZsZXgtc3RhcnQ7Zm9udC1zaXplOjEzcHh9Ci53YXJuLWljb257Y29sb3I6dmFy"
    "KC0tYW1iZXIpO2ZvbnQtc2l6ZToxNXB4O2ZsZXgtc2hyaW5rOjA7bWFyZ2luLXRvcDoxcHh9Ci53"
    "YXJuLXRpdGxle2NvbG9yOnZhcigtLWFtYmVyKTtmb250LXdlaWdodDo1MDA7bWFyZ2luLWJvdHRv"
    "bToycHh9Ci53YXJuLWJvZHl7Y29sb3I6dmFyKC0tdGV4dDIpO2xpbmUtaGVpZ2h0OjEuNTtmb250"
    "LXNpemU6MTJweH0KCi8qIOKUgOKUgCBUYWJzIOKUgOKUgCAqLwoudGFic3tkaXNwbGF5OmZsZXg7"
    "Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVyKTttYXJnaW4tYm90dG9tOjE4cHg7"
    "b3ZlcmZsb3cteDphdXRvO3Njcm9sbGJhci13aWR0aDpub25lOy1tcy1vdmVyZmxvdy1zdHlsZTpu"
    "b25lfQoudGFiczo6LXdlYmtpdC1zY3JvbGxiYXJ7ZGlzcGxheTpub25lfQoudGFie3BhZGRpbmc6"
    "OXB4IDE2cHg7Zm9udC1zaXplOjEzcHg7Y29sb3I6dmFyKC0tdGV4dDIpO2N1cnNvcjpwb2ludGVy"
    "O2JvcmRlci1ib3R0b206MnB4IHNvbGlkIHRyYW5zcGFyZW50O21hcmdpbi1ib3R0b206LTFweDt3"
    "aGl0ZS1zcGFjZTpub3dyYXA7dHJhbnNpdGlvbjphbGwgLjE1cztmb250LXdlaWdodDo1MDA7ZGlz"
    "cGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O3VzZXItc2VsZWN0Om5vbmV9Ci50"
    "YWI6aG92ZXJ7Y29sb3I6dmFyKC0tdGV4dCl9Ci50YWIuYWN0aXZle2NvbG9yOnZhcigtLWFjY2Vu"
    "dCk7Ym9yZGVyLWJvdHRvbS1jb2xvcjp2YXIoLS1hY2NlbnQpfQoudGN7YmFja2dyb3VuZDp2YXIo"
    "LS1iZzMpO2NvbG9yOnZhcigtLXRleHQzKTtmb250LXNpemU6MTBweDtmb250LWZhbWlseTp2YXIo"
    "LS1tb25vKTtwYWRkaW5nOjFweCA1cHg7Ym9yZGVyLXJhZGl1czozcHg7bWluLXdpZHRoOjE4cHg7"
    "dGV4dC1hbGlnbjpjZW50ZXJ9Ci50YWIuYWN0aXZlIC50Y3tiYWNrZ3JvdW5kOnJnYmEoNTksMTMw"
    "LDI0NiwuMTUpO2NvbG9yOnZhcigtLWFjY2VudCl9CgovKiDilIDilIAgU2VjdGlvbnMg4pSA4pSA"
    "ICovCi5zZWN0aW9ue21hcmdpbi1ib3R0b206MThweH0KLnNlYy10aXRsZXtmb250LWZhbWlseTp2"
    "YXIoLS1tb25vKTtmb250LXNpemU6MTFweDtmb250LXdlaWdodDo1MDA7Y29sb3I6dmFyKC0tdGV4"
    "dDMpO3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtsZXR0ZXItc3BhY2luZzouMWVtO21hcmdpbi1i"
    "b3R0b206MTBweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHh9Ci5zZWMt"
    "dGl0bGU6OmFmdGVye2NvbnRlbnQ6Jyc7ZmxleDoxO2hlaWdodDoxcHg7YmFja2dyb3VuZDp2YXIo"
    "LS1ib3JkZXIpfQoKLyog4pSA4pSAIENhcmRzIOKUgOKUgCAqLwouY2FyZHMtZ3JpZHtkaXNwbGF5"
    "OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZpbGwsbWlubWF4KDE5MHB4"
    "LDFmcikpO2dhcDo4cHh9Ci5pY2FyZHtiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBz"
    "b2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6OHB4O3BhZGRpbmc6MTFweCAxM3B4fQou"
    "aWNhcmQta3tmb250LXNpemU6MTFweDtjb2xvcjp2YXIoLS10ZXh0Myk7Zm9udC1mYW1pbHk6dmFy"
    "KC0tbW9ubyk7bWFyZ2luLWJvdHRvbTozcHh9Ci5pY2FyZC12e2ZvbnQtc2l6ZToxMnB4O2NvbG9y"
    "OnZhcigtLXRleHQpO3dvcmQtYnJlYWs6YnJlYWstYWxsO2xpbmUtaGVpZ2h0OjEuNH0KCi8qIOKU"
    "gOKUgCBBdXRoIGdyaWQg4pSA4pSAICovCi5hdXRoLWdyaWR7ZGlzcGxheTpncmlkO2dyaWQtdGVt"
    "cGxhdGUtY29sdW1uczpyZXBlYXQoNCwxZnIpO2dhcDo4cHg7bWFyZ2luLWJvdHRvbToxNHB4fQpA"
    "bWVkaWEobWF4LXdpZHRoOjU0MHB4KXsuYXV0aC1ncmlke2dyaWQtdGVtcGxhdGUtY29sdW1uczpy"
    "ZXBlYXQoMiwxZnIpfX0KLmF1dGgtY2FyZHtiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFw"
    "eCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6OHB4O3BhZGRpbmc6MTRweCAxMHB4"
    "O3RleHQtYWxpZ246Y2VudGVyO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4yc30KLmF1dGgtY2Fy"
    "ZC1uYW1le2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMHB4O2NvbG9yOnZhcigt"
    "LXRleHQzKTttYXJnaW4tYm90dG9tOjhweDt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVy"
    "LXNwYWNpbmc6LjFlbX0KLmF1dGgtY2FyZC12YWx7Zm9udC1zaXplOjE0cHg7Zm9udC13ZWlnaHQ6"
    "NTAwO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pfQoKLyog4pSA4pSAIFRhYmxlIOKUgOKUgCAqLwou"
    "ZHRhYmxle3dpZHRoOjEwMCU7Ym9yZGVyLWNvbGxhcHNlOmNvbGxhcHNlO2ZvbnQtc2l6ZToxM3B4"
    "fQouZHRhYmxlIHRke3BhZGRpbmc6OHB4IDEycHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFy"
    "KC0tYm9yZGVyKTt2ZXJ0aWNhbC1hbGlnbjp0b3A7bGluZS1oZWlnaHQ6MS41O3dvcmQtYnJlYWs6"
    "YnJlYWstYWxsfQouZHRhYmxlIHRyOmxhc3QtY2hpbGQgdGR7Ym9yZGVyLWJvdHRvbTpub25lfQou"
    "ZHRhYmxlIHRyOmhvdmVyIHRke2JhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwuMDE1KX0KLnRk"
    "LWt7Y29sb3I6dmFyKC0tdGV4dDIpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTox"
    "MXB4O3dpZHRoOjE5MHB4O3doaXRlLXNwYWNlOm5vd3JhcDt3b3JkLWJyZWFrOm5vcm1hbH0KLnRk"
    "LXZ7Y29sb3I6dmFyKC0tdGV4dCl9CgovKiDilIDilIAgSG9wIOKUgOKUgCAqLwouaG9we2JhY2tn"
    "cm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJh"
    "ZGl1czo4cHg7bWFyZ2luLWJvdHRvbTo4cHg7b3ZlcmZsb3c6aGlkZGVufQouaG9wLWhlYWR7cGFk"
    "ZGluZzo5cHggMTRweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7Ym9y"
    "ZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVyKTtiYWNrZ3JvdW5kOnZhcigtLWJnMyk7"
    "ZmxleC13cmFwOndyYXB9Ci5ob3AtbnVte3dpZHRoOjIycHg7aGVpZ2h0OjIycHg7Ym9yZGVyLXJh"
    "ZGl1czo1MCU7YmFja2dyb3VuZDp2YXIoLS1hY2NlbnQyKTtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5"
    "OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMHB4O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50"
    "ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmbGV4LXNocmluazowfQouaG9wLWJvZHl7cGFkZGlu"
    "ZzoxMHB4IDE0cHg7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZyO2dh"
    "cDo2cHggMTZweH0KQG1lZGlhKG1heC13aWR0aDo0ODBweCl7LmhvcC1ib2R5e2dyaWQtdGVtcGxh"
    "dGUtY29sdW1uczoxZnJ9fQouaG9wLWZpZWxke2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRl"
    "eHQpfQouaG9wLWZpZWxkIHNwYW57Y29sb3I6dmFyKC0tdGV4dDMpO2ZvbnQtZmFtaWx5OnZhcigt"
    "LW1vbm8pO2ZvbnQtc2l6ZToxMHB4O2Rpc3BsYXk6YmxvY2s7bWFyZ2luLWJvdHRvbToycHg7dGV4"
    "dC10cmFuc2Zvcm06dXBwZXJjYXNlfQoKLyog4pSA4pSAIEZpbmRpbmcg4pSA4pSAICovCi5maW5k"
    "aW5ne2Rpc3BsYXk6ZmxleDtnYXA6MTFweDthbGlnbi1pdGVtczpmbGV4LXN0YXJ0O3BhZGRpbmc6"
    "MTBweCAxM3B4O2JvcmRlci1yYWRpdXM6OHB4O21hcmdpbi1ib3R0b206NnB4O2JvcmRlcjoxcHgg"
    "c29saWR9Ci5mLWNyaXR7YmFja2dyb3VuZDojMWEwNTA1O2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2"
    "OCw2OCwuNCl9Ci5mLWhpZ2h7YmFja2dyb3VuZDp2YXIoLS1yZWQtYmcpO2JvcmRlci1jb2xvcjpy"
    "Z2JhKDIzOSw2OCw2OCwuMjUpfQouZi1tZWQge2JhY2tncm91bmQ6dmFyKC0tYW1iZXItYmcpO2Jv"
    "cmRlci1jb2xvcjpyZ2JhKDI0NSwxNTgsMTEsLjI1KX0KLmYtbG93IHtiYWNrZ3JvdW5kOnZhcigt"
    "LWJnMik7Ym9yZGVyLWNvbG9yOnZhcigtLWJvcmRlcil9Ci5mLW9rICB7YmFja2dyb3VuZDp2YXIo"
    "LS1ncmVlbi1iZyk7Ym9yZGVyLWNvbG9yOnJnYmEoMzQsMTk3LDk0LC4yKX0KLmYtaW5mb3tiYWNr"
    "Z3JvdW5kOnZhcigtLWN5YW4tYmcpO2JvcmRlci1jb2xvcjpyZ2JhKDYsMTgyLDIxMiwuMil9Ci5m"
    "aS1pY29ue3dpZHRoOjIwcHg7aGVpZ2h0OjIwcHg7Ym9yZGVyLXJhZGl1czo1MCU7ZGlzcGxheTpm"
    "bGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZTox"
    "MHB4O2ZsZXgtc2hyaW5rOjA7bWFyZ2luLXRvcDoxcHg7Zm9udC13ZWlnaHQ6NjAwfQouZmktdGl0"
    "bGV7Zm9udC13ZWlnaHQ6NTAwO2ZvbnQtc2l6ZToxM3B4O21hcmdpbi1ib3R0b206MnB4fQouZmkt"
    "ZGV0YWlse2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTtsaW5lLWhlaWdodDoxLjV9"
    "CgovKiDilIDilIAgQmFkZ2Ug4pSA4pSAICovCi5iYWRnZXtkaXNwbGF5OmlubGluZS1mbGV4O2Fs"
    "aWduLWl0ZW1zOmNlbnRlcjtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTBweDtm"
    "b250LXdlaWdodDo1MDA7cGFkZGluZzoycHggN3B4O2JvcmRlci1yYWRpdXM6NHB4fQouYi1wYXNz"
    "e2JhY2tncm91bmQ6cmdiYSgzNCwxOTcsOTQsLjEyKTtjb2xvcjp2YXIoLS1ncmVlbik7Ym9yZGVy"
    "OjFweCBzb2xpZCByZ2JhKDM0LDE5Nyw5NCwuMyl9Ci5iLWZhaWx7YmFja2dyb3VuZDpyZ2JhKDIz"
    "OSw2OCw2OCwuMTIpO2NvbG9yOnZhcigtLXJlZCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSw2"
    "OCw2OCwuMyl9Ci5iLXdhcm57YmFja2dyb3VuZDpyZ2JhKDI0NSwxNTgsMTEsLjEyKTtjb2xvcjp2"
    "YXIoLS1hbWJlcik7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI0NSwxNTgsMTEsLjMpfQouYi1ub25l"
    "e2JhY2tncm91bmQ6cmdiYSgxMjIsMTQ0LDE3NiwuMDgpO2NvbG9yOnZhcigtLXRleHQyKTtib3Jk"
    "ZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcil9Ci5iLWluZm97YmFja2dyb3VuZDpyZ2JhKDU5LDEz"
    "MCwyNDYsLjEyKTtjb2xvcjp2YXIoLS1hY2NlbnQpO2JvcmRlcjoxcHggc29saWQgcmdiYSg1OSwx"
    "MzAsMjQ2LC4yNSl9Ci5iLWN5YW57YmFja2dyb3VuZDp2YXIoLS1jeWFuLWJnKTtjb2xvcjp2YXIo"
    "LS1jeWFuKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoNiwxODIsMjEyLC4yKX0KCi8qIOKUgOKUgCBV"
    "UkxzIOKUgOKUgCAqLwoudXJsLXdyYXB7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHgg"
    "c29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjhweDtvdmVyZmxvdzpoaWRkZW59Ci51"
    "cmwtaGVhZHtwYWRkaW5nOjdweCAxMnB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWJv"
    "cmRlcik7Zm9udC1zaXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDMpO2ZvbnQtZmFtaWx5OnZhcigt"
    "LW1vbm8pfQoudXJsLWl0ZW17cGFkZGluZzo3cHggMTJweDtib3JkZXItYm90dG9tOjFweCBzb2xp"
    "ZCB2YXIoLS1ib3JkZXIpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMXB4O2Nv"
    "bG9yOnZhcigtLXRleHQyKTt3b3JkLWJyZWFrOmJyZWFrLWFsbDtsaW5lLWhlaWdodDoxLjU7ZGlz"
    "cGxheTpmbGV4O2dhcDo4cHg7YWxpZ24taXRlbXM6ZmxleC1zdGFydH0KLnVybC1pdGVtOmxhc3Qt"
    "Y2hpbGR7Ym9yZGVyLWJvdHRvbTpub25lfQoKLyog4pSA4pSAIFJhdyDilIDilIAgKi8KLnJhdy1i"
    "b3h7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTti"
    "b3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjE0cHg7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9u"
    "dC1zaXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDIpO21heC1oZWlnaHQ6NDIwcHg7b3ZlcmZsb3ct"
    "eTphdXRvO3doaXRlLXNwYWNlOnByZS13cmFwO3dvcmQtYnJlYWs6YnJlYWstYWxsO2xpbmUtaGVp"
    "Z2h0OjEuN30KLnJhdy1ib3g6Oi13ZWJraXQtc2Nyb2xsYmFye3dpZHRoOjVweH0KLnJhdy1ib3g6"
    "Oi13ZWJraXQtc2Nyb2xsYmFyLXRyYWNre2JhY2tncm91bmQ6dmFyKC0tYmczKX0KLnJhdy1ib3g6"
    "Oi13ZWJraXQtc2Nyb2xsYmFyLXRodW1ie2JhY2tncm91bmQ6dmFyKC0tYm9yZGVyMik7Ym9yZGVy"
    "LXJhZGl1czozcHh9CgouZW1wdHl7dGV4dC1hbGlnbjpjZW50ZXI7cGFkZGluZzoyOHB4O2NvbG9y"
    "OnZhcigtLXRleHQzKTtmb250LXNpemU6MTNweH0KLmZhZGUtaW57YW5pbWF0aW9uOmZhZGVJbiAu"
    "M3MgZWFzZX0KCi8qIOKUgOKUgCBSaXNrIHNjb3JlIOKUgOKUgCAqLwoucmlzay1iYW5uZXJ7ZGlz"
    "cGxheTpmbGV4O2dhcDoyMHB4O2FsaWduLWl0ZW1zOmNlbnRlcjtiYWNrZ3JvdW5kOnZhcigtLWJn"
    "Mik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6MTBweDtwYWRk"
    "aW5nOjE4cHggMjJweDtmbGV4LXdyYXA6d3JhcH0KLnJpc2stZ2F1Z2V7cG9zaXRpb246cmVsYXRp"
    "dmU7d2lkdGg6ODBweDtoZWlnaHQ6ODBweDtmbGV4LXNocmluazowfQoucmlzay1nYXVnZSBzdmd7"
    "dHJhbnNmb3JtOnJvdGF0ZSgtOTBkZWcpfQoucmlzay1nYXVnZS1udW17cG9zaXRpb246YWJzb2x1"
    "dGU7aW5zZXQ6MDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2FsaWduLWl0ZW1z"
    "OmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pfQou"
    "cmlzay1nYXVnZS12YWx7Zm9udC1zaXplOjIycHg7Zm9udC13ZWlnaHQ6NTAwO2xpbmUtaGVpZ2h0"
    "OjF9Ci5yaXNrLWdhdWdlLWxibHtmb250LXNpemU6OXB4O2NvbG9yOnZhcigtLXRleHQzKTt0ZXh0"
    "LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6LjA1ZW07bWFyZ2luLXRvcDoycHh9"
    "Ci5yaXNrLWluZm97ZmxleDoxO21pbi13aWR0aDoxNjBweH0KLnJpc2stbGV2ZWx7Zm9udC1zaXpl"
    "OjE1cHg7Zm9udC13ZWlnaHQ6NTAwO2NvbG9yOiNmZmY7bWFyZ2luLWJvdHRvbTo0cHh9Ci5yaXNr"
    "LWxhYmVse2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTttYXJnaW4tYm90dG9tOjEy"
    "cHh9Ci5yaXNrLWJyZWFrZG93bntkaXNwbGF5OmZsZXg7Z2FwOjZweDtmbGV4LXdyYXA6d3JhcH0K"
    "LnJiLWNoaXB7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9y"
    "ZGVyKTtib3JkZXItcmFkaXVzOjZweDtwYWRkaW5nOjRweCAxMHB4O2ZvbnQtc2l6ZToxMXB4O2Zv"
    "bnQtZmFtaWx5OnZhcigtLW1vbm8pO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47"
    "YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxcHh9Ci5yYi1jaGlwLWxibHtjb2xvcjp2YXIoLS10ZXh0"
    "Myk7Zm9udC1zaXplOjlweDt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6"
    "LjA1ZW19Ci5yYi1jaGlwLXZhbHtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo1MDB9CgovKiDi"
    "lIDilIAgRmluZGluZ3Mg4pSA4pSAICovCi5maW5kaW5ne2Rpc3BsYXk6ZmxleDtnYXA6MTFweDth"
    "bGlnbi1pdGVtczpmbGV4LXN0YXJ0O3BhZGRpbmc6MTBweCAxM3B4O2JvcmRlci1yYWRpdXM6OHB4"
    "O21hcmdpbi1ib3R0b206NXB4O2JvcmRlcjoxcHggc29saWR9Ci5mLWNyaXR7YmFja2dyb3VuZDoj"
    "MWEwNTA1O2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwuNCl9Ci5mLWhpZ2h7YmFja2dyb3Vu"
    "ZDp2YXIoLS1yZWQtYmcpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwuMjUpfQouZi1tZWR7"
    "YmFja2dyb3VuZDp2YXIoLS1hbWJlci1iZyk7Ym9yZGVyLWNvbG9yOnJnYmEoMjQ1LDE1OCwxMSwu"
    "MjUpfQouZi1sb3d7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlci1jb2xvcjp2YXIoLS1ib3Jk"
    "ZXIpfQouZi1va3tiYWNrZ3JvdW5kOnZhcigtLWdyZWVuLWJnKTtib3JkZXItY29sb3I6cmdiYSgz"
    "NCwxOTcsOTQsLjIpfQouZi1pbmZve2JhY2tncm91bmQ6dmFyKC0tY3lhbi1iZyk7Ym9yZGVyLWNv"
    "bG9yOnJnYmEoNiwxODIsMjEyLC4yKX0KLmZpLWljb257d2lkdGg6MjBweDtoZWlnaHQ6MjBweDti"
    "b3JkZXItcmFkaXVzOjUwJTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnkt"
    "Y29udGVudDpjZW50ZXI7Zm9udC1zaXplOjEwcHg7ZmxleC1zaHJpbms6MDttYXJnaW4tdG9wOjFw"
    "eDtmb250LXdlaWdodDo2MDB9Ci5maS10aXRsZXtmb250LXdlaWdodDo1MDA7Zm9udC1zaXplOjEz"
    "cHg7bWFyZ2luLWJvdHRvbToycHh9Ci5maS1kZXRhaWx7Zm9udC1zaXplOjEycHg7Y29sb3I6dmFy"
    "KC0tdGV4dDIpO2xpbmUtaGVpZ2h0OjEuNX0KLmZpLWNhdHtmb250LWZhbWlseTp2YXIoLS1tb25v"
    "KTtmb250LXNpemU6MTBweDttYXJnaW4tbGVmdDphdXRvO2ZsZXgtc2hyaW5rOjA7cGFkZGluZzox"
    "cHggNnB4O2JvcmRlci1yYWRpdXM6M3B4O2JhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwuMDUp"
    "O2NvbG9yOnZhcigtLXRleHQzKX0KCi8qIOKUgOKUgCBCb2R5IGFuYWx5c2lzIOKUgOKUgCAqLwou"
    "Ym9keS1ncmlke2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8t"
    "ZmlsbCxtaW5tYXgoMTgwcHgsMWZyKSk7Z2FwOjhweDttYXJnaW4tYm90dG9tOjE0cHh9Ci5ib2R5"
    "LXN0YXR7YmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVy"
    "KTtib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjExcHggMTNweH0KLmJvZHktc3RhdC1re2ZvbnQt"
    "c2l6ZToxMXB4O2NvbG9yOnZhcigtLXRleHQzKTtmb250LWZhbWlseTp2YXIoLS1tb25vKTttYXJn"
    "aW4tYm90dG9tOjNweH0KLmJvZHktc3RhdC12e2ZvbnQtc2l6ZToxM3B4O2NvbG9yOiNmZmY7Zm9u"
    "dC13ZWlnaHQ6NTAwfQoudGV4dC1wcmV2aWV3e2JhY2tncm91bmQ6dmFyKC0tYmcyKTtib3JkZXI6"
    "MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1czo4cHg7cGFkZGluZzoxMnB4IDE0"
    "cHg7Zm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDIpO2xpbmUtaGVpZ2h0OjEuNn0KQGtl"
    "eWZyYW1lcyBmYWRlSW57ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoNHB4KX10"
    "b3tvcGFjaXR5OjE7dHJhbnNmb3JtOm5vbmV9fQouZXJyb3ItYm94e2JhY2tncm91bmQ6dmFyKC0t"
    "cmVkLWJnKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjM5LDY4LDY4LC4zKTtib3JkZXItcmFkaXVz"
    "OjhweDtwYWRkaW5nOjE0cHg7Y29sb3I6dmFyKC0tcmVkKTtmb250LXNpemU6MTNweDttYXJnaW4t"
    "dG9wOjEycHh9Cjwvc3R5bGU+CjwvaGVhZD4KPGJvZHk+CgoKPGhlYWRlcj4KICA8ZGl2IGNsYXNz"
    "PSJsb2dvIj4KICAgIDxkaXYgY2xhc3M9ImxvZ28taWNvbiIgc3R5bGU9ImJhY2tncm91bmQ6bm9u"
    "ZTt3aWR0aDo0OHB4O2hlaWdodDo0OHB4Ij4KICAgICAgPGltZyBzcmM9ImRhdGE6aW1hZ2UvcG5n"
    "O2Jhc2U2NCxpVkJPUncwS0dnb0FBQUFOU1VoRVVnQUFBbVFBQUFHVENBWUFBQUNHYmc2QUFBRUFB"
    "RWxFUVZSNG5PejlWN0FrVjVhbWkzMXJiM2VQaUNOU0F3a2dvYlhXV3FNRXFsRFYxVlhkUGRNOWMz"
    "dnUyUEJlY2tpYmEzeWdNTDVTbVBHQlQzeWdHWG5OeUxFNzAzZG1lcnBucWtWcENhQ2d0UllGallR"
    "R1VoOFJFZTYrOTE1ODJPNGh6b2x6VHNwSzVYL2FTWThJVjl2VjhuK3Z2ZGEvaEFZTmptR0l5S3J6"
    "VmZVUDFKSUdCNFBtK2pWb3NES2E1K1BJd2hnek9JZEg0MXdlNlBVMVI3SXhEUm8wYU5DZ1FZTUdE"
    "ZFpHUThnYU5HalFvRUdEQmcyT01ocEMxcUJCZ3dZTkdqUm9jSlRSRUxJR0RSbzBhTkNnUVlPampJ"
    "YVFOV2pRb0VHREJnMGFIR1UwaEt4Qmd3WU5HalJvME9Bb295RmtEUm8wYU5DZ1FZTUdSeG1yaTJR"
    "ME9PNXhvdXZjbk9qSDE2QkJnd1lOVGc0MEhySUdEUm8wYU5DZ1FZT2pqSWFRTldqUW9FR0RCZzBh"
    "SEdVMGhLeEJnd1lOR2pSbzBPQW9veUZrRFJvMGFOQ2dRWU1HUnhrTklXdlFvRUdEQmcwYU5Eakth"
    "QWhaZ3dZTkdqUm8wS0RCVVVaeXRCdlE0UGpHcU9qRWdRbE1tQ1hUTURJdnNCYmtnUGZYb0VHREJn"
    "M1d4Smh4TlVSN3ZIVGE0RWpncENka0o3cU8xWkZzdnpEdVloMTlUSmZ2MVF6V0dYNFhrS3hxb3dk"
    "UlJBQnhFQUlLU0xVaGtmZ0hvRUVRbElCQjlTQ01RMjF3anZhMFFZTUd4eitPb2wwWWYzM1ZYNFpX"
    "ZVdqL0F5S0NpQ0lHVkNHc2FqcVhkcGhyK3owK3FLYkhPVGs3MXQ3L0p6MGhhM0Q0b1RDMERZUDd1"
    "ZTVkQVpoQlB5c1NxdXAzVlZROVlxdWZkTGg2YmE5cWdxYll1SXNWSDZnVkhpUVpuK29LdngrdXFi"
    "RXJORytOWmc1bUgyWGl0b2E5V2hOSHUvMXJZYTMyclhYOGg3citvZUpvNy85STQwZ2YzMkc1dnF0"
    "c1k3RCtDdlpoa3YyUkVXSTIyajRkTTZ6MWI2TU4xQ1ZUU0pJRVZjWDdnS3JHT1g2NDdXWDkyV1hI"
    "RXRhWU5qaWNPTTRmMTBQSHNjYVFqeThZaEpweGFOVmJDaFZ6V3JLb3hyL1l3ekxWVHdMV2d2cG9i"
    "YVJhZnkwb0lCWkIwT0FPMDdFMGFOQ2d3WW1DcGVIaGxWMnQ3TElJR0FQcVl1OVhhNVpXTGJmc3JU"
    "ZkpucDhBT05iZS80MkhyTUVoSWQ2dUkvRUZFb1l6bHQ3clF0VWxpOHZHSWMrQW1xcjNOcUd6SjJh"
    "SmswMXNSZmdzS2pMb2dxNDhDaEJRaVo2MVNWT0RyRHAvclNsQkQybDlVWE5Jb3h0R0pKNmZxdmQ3"
    "dEVkaGo3ZHBmZjVXSEQxYTQ3d2U2dnBIdS8xclBSOUgrdjQ5OHNkM3BLZUhldjdHcDh2dGtWbjFl"
    "STBzdFQvVjhtcFFBUTNSM2hwandBZ0VIL2NqVUJtd3dXQmszUEx5R0xGQTNKbEs5WU5VZnl4YnRN"
    "RWhRdFplNU1UR3NjYVFqeThZSW1PcUxBSUFTN3hjbGZXUUNhZlJ3TUMvWmlDNjBBMmdCaFdEQmlF"
    "bytNcFVUTDVkVjBvVVhzdFNhR1hWanU5SFFNeUl3VjU2cjZweTFNY2NqL1g5TjJPV3h6YU85UEVk"
    "N2V0ZnI3L1NjbXBXWUlOS0ZmU3hnaDBiU1pZYWpJRXFhRFdDVWRsSE04Sy9vbzAyeUVpOG1GYi9B"
    "bTQ1SWRPUnYrTVV4OXI3di9HUU5UaDQxRU9NRllrYVFJZkRraENRcFlFSzlUTlEyUkpENVQ0SDFF"
    "Y0NGbnRzZ2sxYWlNYWxhb01RSklBYVJHVGtnUm4wSWNmYnB5TmV1d2tZckY4dmQ0QlR3YTQ2WDRN"
    "YzFIYjNkL3VqOHhXL2JMOXJyYi9XOUVpMy8yaFAxenErUTcyK1IvcjREM24vaHd2SDZ2RWQ0OWQv"
    "ZVNkcVpMMko5Z29ZWldjclhjUEtIaHNMSWRUN2lZSDl4aEFEL0EyVVJSZHNnQ0NnZ21BcVNqWU1S"
    "WWxlTkVQUU1DUmx1bVRhNExDZ0lXUU5EZzJERGtabEdBWmtUS3FlVmsyNVlxeVhqcmk3dllIRXhO"
    "OWNBSytWWGRBRU1TbVlET2ZjNkU0WWM1ZXJqaGlFQ1lUc2dBNUFEdXB2N1QwZTNIYjNmL3NyZFZQ"
    "M2QvMmozZjZqalNON2ZZLzg4Ui90L1I5cEhPbmpPOXJYZjZtSFpxMzFET1B5RXl0NWVPSVd2Qjkr"
    "cnJxK0JORXFtU3BBTmhYdHFQRkFEQnZ4V3U5aHhBdFhlODJVZzh0c2I3QmZXTjFmZHhMZ1dITlpI"
    "bmN3STUrcjU3UU8zRGZWN1JVcWc2QzRjVUlsOVFaUzBBU3dJQzFJTzBoclJwTzB3NmJOcDZKaUVa"
    "dUFNWWcxcUZRcDNBb3RTVEcxMTc3YXBFcFlJVVpqK2UvQkhWb00yRm94WktsTkRtdU15VnJ0SUNn"
    "QlBXd3hjbGJNSWEydi90QmliQTUxLzJ0ZG43WGF0OWI1VzJ2N2gzcitEL1g0OW0vL0t6MHYrM1A4"
    "eDhQeEhmejl0ZGI5Y2JqV1grazQxTE5pN0J4QUNJN1Y5TUdzalo0dU1jUFAvWDZmdWJrNUZycnp1"
    "SDE3QlVwUUI2R01POFRGNzZMeHR4R1RQVFRjcHJMc2Z1SitqeGNjYSsvLzFWdXpQeHM0eERIOFk1"
    "M3duT2pIZDhpb1RvKzFFRng4VEJNTElwYlNlUXdKV0VQcHEvTmdFOEJVMXFVTmJJTFdSbVh6S1p5"
    "MjdXek8ySFl1VzA0NWsrbVpqWmlremNaTnA2QVkxTmdxRWhYVXhHMHBZQ1VCSTFneGlKMGNCSXpS"
    "WlFhK0ppNHJHVHdCRUJremdKT1dDOTRQZ284bkxXL04ya0hQbyt1dEZzUTh1dHhhN2RyZjZlRU1p"
    "cTdiTjlwT3JmWGtEbks3azg3ZnBQTndzTWMxdWx4UVhUYmZpSXo5dnRKMlI2L2IvdHczK3pzZDNl"
    "Nms5aTA5dndkMC82eEN4SllTbnFXRW9YNk9WbnQrSnAyL3BlMnB6OC95WVBVSnovRWExNzNleitq"
    "Kzl1ZjVXK3YrWGJyZDBlWHFPTTJsN1VXVm9Ecngrbzh1djdSOTlYcjEvaEtUeGc1dFphOUdDU3BB"
    "VUllcUIweVVEQktwaGlWalNJZTFNdmhOVlFraFVKWWwzVzZYb3JmQW5zOC9vYit3aDg4L2ZaK1BQ"
    "dmc5WWVlSFVPNFQ2QU01SnJPRS9tS01UREVHQ2JZU0xVb0lPQUlsaWh1OEowLzQ5OTBSeHFHeERV"
    "NTh3bktpSDkraElrMWJjVmhSL1dDQU1yRXhkcUYwY1NneWJYVlEwNkhNUFdnR3RLQTFqV3pZcHVk"
    "ZGR5K2JUanVYczgrOWdOTlBQNHZPMURwRVdxZ2tJQW1MdlpLQXhBQi9OQWI0cXc2OGJpS0NWZ2JJ"
    "R0lPWTVlYzdYc1BZaTR2Wm5EcjRQQ2twWVBTYVQ3cCtTMytybDU5MHI2eDEvVWZuTDExL1BFWnU4"
    "akpyYmQrWTVjZDNPT0c5SDN5ZWRCNE85ZjZmZEU3MzU1azhITStkcWc3TzMrajIxcnBtQjdxUC9a"
    "Mi8ycklyN1hlbDYxOHZIOWFRalZIVkZiY2Q1NjB1dERmNnZLM1VodEZsSi8yKzBtK3JiYU5HV0Yz"
    "OWRPSTJKbTF6MG5Nb0lvUHRyOVNPU2NkZXI3dnF2dFFzdS85Ry8ycTdaVVdCTUhidVJIUkF5Tkpz"
    "ZVZSU0NJRWlML0g5TGxNb2llYVUrUUlMODEreVorZDJQdnY0RGQ1NS9Ya1dQM2hkMEQ1SWdXbWxh"
    "TmxIaXhJQldqYWw4QTd3NkVnYzI0bit2anZTYUFqWkdqalJqKy9Ra0NDa0FCaEtyUEVJaWcreEY2"
    "MEdrZ3lLa0VIWkJsa0gyU21hYmpxVFN5Ky9tVXV1dlltTjUxMkE2YXlqMVdyakErUzV4M2xJa3c1"
    "SjFpWXZQUzVFVldublBTNkVnUkZVRGFUR1lobnZGWTRTTUZoQ0VDcTluWUZ4QzhJZ1BtSS9YZ1Q3"
    "KzNMWlg4VGU3Zjd0NzFEdnhTT0JTUytrSTluTy9kMzIvajUzQjBLaUQ0WVFyWVdEc1ErajYwd2lY"
    "S3NSNG9NaGpLc1JzZ1BkMXFUMkhlZ3pkU1FJK1VyUC9pUkNQTjcrbFluVnBPL0xpVmh0cDhhSmYz"
    "MWVCcDZuc0FJeGpITUgyNnJ0b0xGeEgwbVNMTnVlaUJBOCtMS2szKzFoZ2djdFNZeW5uU21wNWl6"
    "dSs0TDVQWi93Mmt0UDhNN3J6OEN1VHdUbU1XM0ZhQi9SRWxGd1pXejdhZ1Mwd2NwWTFoazQzQnM4"
    "VUJ6ckYvQkVQNzVEUTRMUUFrRHdXQ2xBQWg0UUM3WUZSV0hCcmdNM0JldlAwYXR1L2pZMzMvNEFH"
    "emVmUzg4TFJkdFNBQklVcnhVNVVrSEZnQ1pJa3FJQlhQQjRyL2dRQmtZUUlKRjZhbEFqSkdJSUVy"
    "QUlRY0FvdzZsUmpNWXN6bm9xSG9LWXNlWFV5UGg2UzZiMStqSEJTZ25DNVAydDhudWNydERPa1dt"
    "OS9aWGF0OWI2K0xEcS9MWFdYMnU2VnZzT1p2M1YycmMvN1IyOVBvZnp1UFpuZXFEbjgyQ3V6K2p4"
    "clhYZjFkdGZkVG1qbURCNWF0VU12cXNGRXdRdkljN2ZqL1luWWxhOEhtb0VmRmgxL2xyUDE0SGVQ"
    "d2M2ZiszdDI0TmVQeDZmcjc2Ymllc05wN0xzUEVGRm1MVW16b29ZeFZxTE1jTk9hcjFjN0R3TlBY"
    "dk9PY1JFd2hhY0p6aUhhQ0N6a0lyRGFvK083Zkh4QnkveDZnc1A4dDZyajhMOFIwS2FJeWFQempP"
    "QXNOeVQzMkQvMEJDeUE4U0pmbnlIQmdPMFNFeUNDMzNBWTYxaUVvc1hnNlFkZkZkZzluUTkvK3E3"
    "dU91K1ArV3NDMjltVDlleWR5N1FtcDRsTDNNQ0hpdUdyTjJpMVVxd0ZyeURNc2FUb3NyQVN4WkMx"
    "VnVVZUc0OUFZd09ZcmlHVTFEUkZXSmZRalUxR0ZhT01VR3FmVEVlbzdKOE9Sa3NYLytPRG1OQ1Z0"
    "cStBdFlJS3Jvc2RtYzAxbTIxb04rMWdwcVBkRkQ1b1FidDcyOE0wK2p2R0RuZzRPOERtUzVOaXBp"
    "MHZ6OVUwUHJvL05GMmpjNWZyWDJqUWVjcm43ZEFGQktkUEkweG1NdC9uOVNlL1QzTzBkaTBsYllU"
    "aFV4MVA5cC84T2QzcGRpNC9iOC96WWg5WUtJZFdCcURPQ2tXYmxLc1lOREl2bGF5QnhBSmF3MFJS"
    "Z2daR0JQdFpmMEtDMkZnc2ZBT2ZDaFo2QzJRdGpMU3BBTnFva3laUnZtRlJHQzJvNnhyOXlrV1Ar"
    "VzFGMzdKb3cvK0xiMlBYaEZrQVZLZzUrT0JqMkJTcUVXRHlXZ0kyUUhpUkQrK1E0ZkJXRXVvWW9t"
    "eVZvZkNDUVFEZEpnKzYxSzkvN3Yvakt0dXVaOCtzK3p1V3B5c28rY1R1cjJjMlU0TDFGYzl1Qmdj"
    "bXBoWWd5MUpZbnlLYWtYR2ZFM0tsT0FGVDhDYkVBbU5ESU5YNjFHY1pkZE9obkZrZytsQXBtUHl0"
    "YTUvV3VreUxoK0tXSG5aNVFpckJzT3VGSCt5MnZjL05BNGtCbW9TRGlYR2JTWERmeURQM09qK0Qr"
    "WWFyTldHdzVYRmRTREh0TnJ3OGRqM1NUcFkrN0hOMGZiRUlmLzl3NlJ6c3RyTGU2VjVrNFprVnhw"
    "eTNKOFlzcFhhQ2VQM3grUm5WVlo4M2tWcUVyVDY5VnR0U0xoZWJkUm1qUjIvaTk2MWFOdENGVXNy"
    "MkNUYVF1Lzk0RGRWQnJVclE0QXlPRXdpdU9ESlN3aHFRU3pXUnNGdUMyU2lpTi9IMWcyRzlhMCs3"
    "NzM1SkkvODl1LzU2STFuWWVFclFSZkI5eVllejRuLzdqdDBOSVRzQUhHaUg5OGhRYXEvZ1RST2lq"
    "RXpoQ0tCMXFsNnpzWFg4U2QvOGQremJ1djVsTWw2dmx6MDlMUURuUTRsMFFNVytvRjJZa2d6aGtR"
    "S3hSZ1pGdWJXeXBVZmlNS3hMdXJyZUFWczFjTWZJV1NWa3d4WjRWMWY2K2lveGxnS1dQazZUK0lM"
    "bzVlMC9yelNiYkxXN1NNQ1MrK1F0ZTZaQTdrbmovVDlkNmpQeDhHdXZoSlJYdnI5WUxkZmIyZnBD"
    "MzAxZ3JOV3ZOSEI0RUFUSkE0MEJqSCt0UEoyMTRvaFc0dnZXR3NPaXJDczlGTGZuMFNBOGMrcnQy"
    "LzhXVjUrL1dKYzZ2aTJoaVNKd2FsYjdiN1RGWlpaYWZsUjFPZDNwZTM3WXZUSGFBZXRsU3FHTE42"
    "LzFwcnE4M2g3cXhGTThrQ00relZnMGpna0dtMnRaem96R0ovVERnVXpxVEtiS0l1N3YrS0pCMy9O"
    "Y3ovL244RnNGeHQyREpKN2xpWTdORGd3TklSc0Raem94emU0QTJwaXNVVFBacVN2T0dIZEVLWERF"
    "bUlzVnBnQ1B3MnM0OEtiN3RjLy92UC9qczFuWHN4OG5yQlFHb0p0VXhyWTNZWEZzcVRWVGtrazl2"
    "S0N4cHBxTmxGU1M2elJwaDZERURPNUtnVlpIejFsM29QVFFOQ3lEc2hBakNMWVFVRHI1R3RYMTgy"
    "c2o2dzZyaFVVdG9PSGlRcmJNYkFESThuWThrdVhXMm45ZXJxU2gyYXRGL3IrM3BlSHkwTnpvRGdT"
    "aEdUU3ZQM05RbHdMQjBwMjlpZlFmVFV5YzZEWTMwU0RBNzFmbGlhVnJMVGV5a1J2ZFEvbldzUnE3"
    "YUQ1MWUralEwMHFXU240dnY0ODJ0RmJ1bHlkQlRuSWlxd3FaY2lJUFJyOWZiU1NScTJrUDRvVk15"
    "NmhpcHNkNm8ySjJFSHNtR29WVzJaaVRDb1dVaU9EV0U2c1FZSlNCZ1VmcXQ4TnBRcGxFSHk5VzFO"
    "WmZ2R0lRR0lGOFFYdEpNR0dFbE9VckcrMzJUU1RzZk9MM2J6NzJzUDg4ai8vMzhCL0twU0xvQVdt"
    "U3BwYXlzZUcvWGF6aFA0M3hHMFVSM2U4NHlUQTBYb2g3aGRxRDVjU0RRaFVjcTRCclI2VVlhY3FH"
    "Vm1KK0t1NCtMT0J4R2M0TndOczVKS2J2Nk4vOUMvL0RjbkdiU3lFQktjWnZvaEZPYXlCdklSZTZR"
    "bUpwVS9NeEF4ZXlmc0xKQVNtT3lsWmFnaStqS0t2WWl1aW1PRFZFcnhVUTVlaGVxRlV1dExxNDdJ"
    "eWZCRU9EQ1lyRDBuRlpZZUdidFR3MWRzZG5ZN09OeVpadHA3RWdCY2c0TDB1Mjg3by9MV3cwcERO"
    "d1JDeXBlZWhmcUdzTkc5MC9aV21rOXE2MHZES2F1dXVoRVAxRmg3cWtPcGFXR3ZJZFMxUHdWb2Vz"
    "TFd1ejByYk9wVGZSM0dvUTg2clpWU3VsR0Y1b0Y3Qi9kMy9KQnlPYk15SXBRcjZsWERxRWlJMVBs"
    "MU9USmRPdmZjRCsxVGJqVkg3SWJVTzJVaHNtVWtzMW9CWU14NGJ4L0M3K2tBcENia2tNUWxMWTBm"
    "WGhDaGJsSmtZd21kOFRCYklFb014NEgwVUgwcFR5MnpIOCtxVC84aXYvdmIvQlR0ZkYybmxwTDVI"
    "a1h0c2t1QmRsRlFSamVGbThWV1RVdFpsOEtTS1EybEkyUUJONmFRR0F3eTE5WWM4YllpaEVSbERa"
    "VytjUzRFWnJyNzl1M3JQSC8wbHZXUWQzbG4yNWlWcHEwMG5HWHEzakNxWlVad0FoYktZT3pJRHMr"
    "MHBXb2tTeWk1bE55Y2hNRE05QmNTeUhsUTlRaTl4cUdSb3ZIeTFUR3puT0dFWmw3bFkxdnhsUTFE"
    "akhvT2h4TWJ5RjJHTVY2dVhMeWR1RDdQVTZDL1g3Vm9OaytKb0R1U0Z0ZFFEdC9TRmFNemtGOEZx"
    "UTBFcmVTTW1iWCt0ZUthalRZZ09IZnRQdUNaaE9IdysrVHpJQkkybmc0bEhXbW1aUXlVc29WSnkz"
    "eDhvQ2pLeVRRRmJ4WWtlclZqSUF5SE1rNzVQZW01R1B5ZHAvWXIxRTZkckViSmd4ejJBNDFPTndz"
    "QWpYczRZTHhZR21aWkxkY3ljYzNqdjhlSlJ0U3owRGQ1a1pHSnBweWFXc3ZNZ1RyRkdNQ2J1SjRS"
    "QUVFTXAwY3ZsTVlnM1hITEQxMUJLZnYwLy9kOVZleDlMRWFMMldWbU02OXNOKy80NjZjY0dGUnBD"
    "ZGpKanlZTVFxaUt5RXlGVnVtSGRzNnZxcUtsWFNOb2dNMnk3NG5hOThSdmZwN1AxUExyWkRQdjZu"
    "bFpybWl3VnJJK2FOY0dCV0VHVEJBSjBqSkQ0RkZPQzBZRFhuTlFFMWs5TnMzNWRoM3h4SDRab2RG"
    "U2xNaXlDQm1LR1pkMjJwYzFsYU9oVzlTcXc1T1cwWkJGakozc29SZzNqU2dIRkVIdTR1b0xGa2Yx"
    "d1VHc1lKemlUOXJFcS9QaTZ5N2FoS3cvNzdZK0hhNlVYeWtvNDBCZnZXc3VMSGhxaE9OSWV1TFVJ"
    "NDZpdzdxUnRUeHJTUGhCQ3RsWU0yYUVLQjljNlYvdURTZmZacE9NL2xqeW93dmp6dmZUN3FIMklN"
    "WFVqSVJGQ3RJOHJJbFNka3VFNW1PUkJITFZMNDgrZXhidWExVlMyU0FWTFZOTTNhbkQ1dUlwK1Vo"
    "RlFtMWhJaEMwYkVoWjZpL1I3U25CdGpIVHdDb3JFdkN3Yk93MGVSWUlEMVdnemdxRU15dlRVTEpk"
    "ZGNTdjdIdmlYUFBQamY2L2tYMGpwKzFVTEhhTHhqVkVmVmFBdTlXU3JrWmxWVC85Smg0YVFuZXdZ"
    "ZEZaSFBXQnhHZ1o2K0JVa1VKZTlGVFdvMmxnS3FlelFPZnNxdmZ1UC9qbFRaMXpNaDN2NnREYk80"
    "azBMOFlaZTRjblV4dUZIQTVKQ21vQ1VrSlF3bFNxSk9Ld1dHSHAwNTNmeTFwdnY4UGtuNzdHNHNB"
    "ZWpSU1Jrd1NHaFZ1cXZZcmxrdVE3U3FBNVdyWk8wVkE5b2t2N1FKUDBzZFg3d2ZaTCswMW82UnFt"
    "eHErb3M3YThlbGdTZHVKMEQxVkhhSDMydC9kM1BwUFlmcWk3VTRkYjlPbGc5c2NPMS9haUx0L0w4"
    "MGZ0cjBuWlgwdkhhWC8yM3RaWmJxMzJIZW54cjNWZjdwWk4yRksvdjZIdzFzdXk1cjY5Zi9YeU9U"
    "dmZ2L0N4di8ybzZldVB0RlRTa0E5V0p1bk00cUZvaWdyVjJRTWhDaUFRd3l6STZuUTVacThPV2Jk"
    "dFl2L0ZVMW04NkM1dEJ0Ky9wT2tIU0taS1d4RUxqVmFkTjBGaU5SVUZEd0h2UEYvTnpwQ0hoM20v"
    "OEpidS8yTTI3VC93ZCtOMng1RksrT0FpQmdWQ1BjekJROXA4UVIzZXlveUZrSnpsazdGdW9mRTVS"
    "Q2lJK2ZtNXNvWnFRV1ZFY0NUYlpqSGNaZDM3ckw5aDB3ZlhzOWpQSXhuVjh0bnN2Vzdac1FuM2xG"
    "VXNnUzZGZmdpL2pFS09FQlRaTU9kcVVMTTd2NG9QM2ZzOWJyNy9BeHgrK1JiN3JVeWptd2ZjRnpj"
    "R1hETVk4QVVRcWwzY1l1cjFYbTlZaVFmWDNVYkdndGFhMXFOakJyRjh2dDlMK2wvNitkQ3BtdU55"
    "a2R1enYrdnU3L0lGT2w1Nkh0Yzd6NGQ3L2taNnVkWjNYT3A2RFhYK1NxTlZLeXhtWlBMOFNYcDM0"
    "KytFNnZ2MDUva24zN1ZyNzM5L242MGpmVDB1dncyaTdLcDIwWmUwWVBkN1ZqZ01UU2NtQnRtdHcv"
    "YXFhd0RWVWlYYXgrb09ZL1RRSlNRTHBOTFEzNlpiVHp1T2NDNi9tN0F1dlpldFpsM0hHS1dmUzlj"
    "cXV4VDZ0ZGdkUml3WVRaWW1xMjhrRWp3K0JKSjBsbEMwV25PV211LytjRDdlL3ArNkxseVhrbndN"
    "bUpobGdxMkIrRnhNSUJBWUNqMDM4MkJnYVFuWVNReGo2eEVZZkN4M01wVnFpam1PSU0wVWdxRUVs"
    "dzNjTjU5LzVYYjNvbXJ0WmtCbjIrUmFkYVlQdHpGQTZhS2NRbkkzdkJzQzVRTnJ5VEU4TFdmQzBp"
    "cTk0NmFuZjh2Z2pEN0x2dzNlZ1B5K1FFLzhjMkFDaEptUERWZ25SL2d6dDBZalZxbWVNR3F1SlI2"
    "K1QxeHVlQk1SWWxtWkhMYzJpcW45ZmxrVWxnVGdhc1h5N1l5K3EwZCtYVFlWaFpPNlM1ZXVUc1Jv"
    "RzZ4M2tXMm10OXJIVzlnMERKZDlKMnozVS9mOGhwdnRET0ZhYWhnTllmL3lHM3IvMjFaOVgydDRr"
    "akM2L1Z2dlcycitabkQyOE5GdDVwZm5xZFBsMmhlWDM3WXJUL1R4UGE5Mi9xeDc4cFBiRlB6SFY4"
    "YTF3SGdiUC8rU0x6MENiWjlTd3JUVWRhOHVvbDJuMFhGWXJXQUZqa0RxNUtZUktNd2h3Y3pDL1Yz"
    "YnUvSnlkcnovTEsyZGNwSmZmZURlWFgzOFhtODY0bEUzVHMvUmNnWkxHMElDUW9ob1E4WVRxbi9v"
    "TW04N3k2WTU5bkxudEN1Nys1bC93NEY5L3JPUjdKYkVLM2xWTmpoNnl3UXRIb1NGank3RS9KcjNC"
    "SWVCWXpyS01mWmVxSGJBa283S2U0MEdxYkprcUdDQjJjdHA0TnBDZGVyWCtOLy9ELzVtcE15L255"
    "enhqbmhiOVV0aXl6dUFYbFpaQ3lFdXlMQ05Kd0ZyUHBnMEdDYnZZOWNuTC9PcS8vbi80NnFNM0tM"
    "LzhVc0JCb3VCeXdFZHhReitNUTRESVRRYm5WQk9VaEVBdGpUSE1hb3J4Wm43WjcvWDNTZG1Vbzh2"
    "VjMzM1FTTFRxckNiczJIU3dIc1AxUnBkUGJXdGlkaWJMc2kwblQyUEl4L0xmMXpxT3BldXZkYno3"
    "ZXo1V21xNjB2b2hkZHZ3cm5ZK2pNVjNyL08zdjhSL3EvZy9IZmliZFQ1UGtFZzVrdTJ1MUt3eGVy"
    "Q3NjSDZ2dmI2WHM1UDNkLzZGZXZ6cExlbi9PeDZUNzFnZGRkVDFyMHRYYlIyVmJEektwUVFlV2NU"
    "S2NkeGdacmZITE1NNE5ROHRPVS9ncU5NVmFNRzJTYzYvUUcrNzhMbGZkOEUzVW5rSXc2d2tocFhR"
    "MUIzUW9CZDRyL1M0azJUU3VES3lmZ25YcFR2NyszLzgvK095MVh5UHpIMHRLRHdpVUtDcHV6QU1n"
    "RS9vZkp6c2FRbmFFY1R3UnNvRWVqUzRoWk1RSFNTcDNzMm9DT2dWeUNsLzc1LzhudmVLT0g5QnJi"
    "MkJISC9vMm95d0RzNm5CZXFValFpaVZOQldTRk5wcFFkdk04ZmJMRC9MUVQvOGRpKzg4STlBRkFn"
    "UGxWMElrZmhVUkd6MkRkZEtCWUlrUmJWTDVZVVpLanpDNXhOSEJUQWVsWFVhK0w5MmZWbWZ3U094"
    "L3RYWXQzZS9obnRiZkRrYzcvMURuNVZEYU45ay9jdVRPNzlHOFA5WTY3aU45L0N1MWI3WG42bGk4"
    "Zm9lMi8yakI0dFFzbTRJT3ZvTk1YRzRwNmtTaGVtcU1pUm1TUzVhTjh3MnhBd2ttTWRESktQczUw"
    "SVpUTDlFekw3NkY3Ly9wLzRDM3ArQlpUOThiU2xYVUJsUkt2QStJVGxFV1lESWdsS3pQdXJoZGIv"
    "QjMvK1AvaGU2bkw0cGxBYUdNdEZNQ2RRS1dLREVPYm5DZUdrQXpaSG5FQ2ROUjFSazdXRWdBVFFH"
    "cU1BbUhNZERxUUc4UnNwbFppam5EYVZmY29OZmNmRDl6Mm1FeEI3RUptVUNhQ3NZNXJBYThqN2VZ"
    "RDVENG5Ka3B4eE1QL29qSGZ2Rlg4TmtiZ3EzaUVwVFltdzEyWUxCcThxVWp4cU1jRU1XNnA5bUhx"
    "cGQ1SlB3WVM3ZGJmOWNqdEwrRGJkZXhPajNVZHRyOWVPR2RET2Z4Y0IvWDBUN3VsZlovb08wNlZv"
    "OWovNmF4bG02Y3lvUnB2WnhNbkQvYyt3aXFuK3UzamxzeXUwYWM3NUZxVzZvZXlYc1lDMEU4N0hw"
    "SFBubDhKMyt6dTZzLytJdC9RM3Y5ZVhodDRVanA5a3VtTm5SWW1Pc3psWUp0Z3pmUVcrelN6b1N0"
    "Mnk3ZzFydS94WU4vOHc0K2RFbXRpZVZWeElMSllua0JYYUZoSnpsT2VrTFdJRDd5ZzhkaitLWURE"
    "S294QmtBRWlqd3VYb1FFN0RRWFhYRXoydDRJekNJb29oNnBNaUdOOXhnVnZITlJWRkE5NjZZc2p6"
    "NzQ5eno1aTcrQnozNHZKZ3RJV1dDcVdwWUFLcFdzUldXUWFtb1dYZk9HVWYvTmdCYkpTaW8vemZT"
    "NG40cXVPci9PTUR2cTdXeW16ZlJBcHhyd0ZlMDZ1TzJFYUFtRmtTeE14ck5RbFJXelBJR0JsODBR"
    "bDdVQlBDVk9GOUFnN0h6OWQvTFR2MFh2Kys2LzRQU0xibUR2RjNPWTFqb0tCNjJwTmk2SE5JTitX"
    "WkIxTWh3Qkp5M092dVJhMXA5enFlN2J2aytDbEdBa3ZrU0NyVHI3T1EyV295RmtKelZxb2hNcTVl"
    "VDY5ekN5eEhCYWVxQXpBd1hJS2VmcEZUZmVqVSttMFVEVXZ3a0JLa0ltR3AzaXFZVXNDNlFtNSsx"
    "WG4rWEpYL3puNkJuekMwZy94MXFKUGhDaEVuMk5wa2FvWHJaTEhaaWo3VHdPblk4TkRneHJ5SXcx"
    "YUhEOG9yNjNKK2dvN2hlMGNqVFZRMzhhS1pvU2JhY1NCMHgxYlA3SXRHcERMWE9XaGtqVURHQzB4"
    "TE9JMDVMUFgvbUZQTGV4cmZkdW5tWjI1blFLbTdCUXhPMVlqYUZuSWU4eFBUdUQ3M2JwZTh1WkYx"
    "N0YrWmZmd0lzNzNzUVhYZEFRdlhzQm9LcXRxWTBKWHpwQ1oxWllyc0ZKZzNvNGtDSFpFYWg3WHdK"
    "WXpFajJkQUtoeFRtWFhzK21NeTZtNTRSQ0FmVllWVklCS3daakVvd3h0TElFRzdvVTg5djV6VS8r"
    "SFh6K21wRGxaS2tpNmhBZFJrS01ldW1VcWxsMUk4ekkzK2h2elF1N1FZTUd4eVBrRUtkQU5JSUpT"
    "anFjNnBMcDB2bjF0TEtoZzRUVkVEMVlFaXlKUXFKOVdxMFM3Qnh2UC9OVGVmYXBuN0p1eW1QSlkv"
    "SzdCMk1nTVRHMHdDSmdVdm9saEhROVoxOTZIV2I5NllxMnFSVFVFRngwQTRnOTZjbllKRFFlc3BN"
    "WWNjQ3ZHZ1ljN2FWcFRjUUNsa2l3U2cyVm04eEF1bDR2dXVJMnVpNmw3enpPQUZMR0xNeGdVVEVv"
    "S1U0ZHFmYWgyTVhMVC8rVTR1MG5CTE1QK3ZPVUNodW0xN1BRendtcVZXOE9WQzJoSG9wVUFMOWtH"
    "TFdDTUdSd3paTjlBbU1OeG4wOHhtZzJhQUNWd1RNTWpOK0JaaFFBTEltcFZRemo4aHUxb1p3UXhU"
    "WllKbnFyZ3FhRDJEUkRpYUI0MzBPeWdKWTdlT241QjduNDZydElwaTltT3B1aFV6YzlRTXRrYUtH"
    "MGtqYWw2L1BsM2k1Yno3MmNqYWRmeUs2ZEg0UExxekp6T1lhRVFNTFFpRGZ4WkRVYVFuWlNZemhr"
    "T1FZQm95T2hvMW96dENUR0FKeHhOdHZPdTR5OWkxSHhWZkF4VzBoQUpZMEZ3QVBZWUFsYUVMcTdl"
    "ZkYzUHdMZFJhdFZVcFRSSVBSS1I5Q29VRlBiR0ozMEF0WUpuNGNyTkRpQnNaWUR0T0ZqRFk1ZlZD"
    "Ny8raDQrME9uWWwyb0lRNVpNQjdaOVFoUmEzUW12QXRHaU9VMkl0UVpHT3NsRkRqTlQ2QmZiNWZX"
    "WG50S2I3anFYTEtOSzVJS3lETFNUTnQ2QmJRRTJZMjl2Z1RNM2IyWGIrVmV4NjYwWGxXS3ZpQ213"
    "SHNTNGlwQlpHakkyam9hUW5mU294d0ZaNW9tSytUeUt4Mk1NK0FEWUZtZWVkekdkMlZOWmNDa2lp"
    "cFhZeS9Fa2VMRUVBMTdCU0l3UGUvdk5GMkRYKzBKWWhCdzZLZlRMaEg3aEVGdWlFbUlzaERDWmFP"
    "bnd4V3hHZmhzL2hnWW5JdGFzVmRrdzhnYkhOZHphaTZ5QVFSellDSlkrTFdzK0hhRmV6aEFnMnZx"
    "S3RIbW9SajJxTDZYajNUZGU0Y1lidjAxcnFzZWlVMnc2UlpuSEtpeUZRdGtIa3hva2JkTlg1YXp6"
    "cnVTVnppWlkrSWpFakNnMGhnQ2sxWVpQWGxLMlZJV2hlWk9kMUZqaUxsN1M4MUtHK2pWSldnVWJ0"
    "S1k1NWJSekNDYkJwaTBNQVJ1aUFLTVBzZllaRW10VnRoSm9teTdQUGZGYlpDcEJGTHlEb29DZ0Nv"
    "a2QxalViemVMVzRaL29lQWpaRUdiaXJ3MGFOR2h3Zk9Bd0VSR1ovTGZDejJONVVVQWRLMUxaZTRk"
    "SENWVlhweXloMWVsQWZ3RzBULytMN2V6NjhrUFMwR1ZkMjJLckRZbkVXTEt5NzFFUG5VNkhoVzdP"
    "eGxQUGhHd0RhSUlSRyttWDFObWRCMDlHVDFRY3NvZnNXQlkrM1I4YzYrMDdzZ2dJSlFBYUVxaVZs"
    "S1VXd29oS1lBN3daWUJzR3BqU004NjRFSnVsRkF0ZHBxM2dBZ2daWXBQbzRBcVFTV0RhN21YKzA5"
    "ZnhjNStpODNOa0NmZ1Nralk0YnlFVVF6Nmx4SUJTVFNzQ1ZuZkwvTUI2aERyWVgwSHIyQW4xQTRH"
    "TUJzY2ZaRm1mZmh4TEJTMGJORGdRckhWL0hjOGUxdGp5dXRKQWZFN3ExNWt3N015dWhLREVFVk5s"
    "c0EzQllyQkU3NVdTcUNlZjcwRW1JQ1gwZHNtWEg3NmwxMTV4SDJVQnVZR2tZeWg4M0U2N2JTQ1VT"
    "TitUMlJUYTY5bDQycG5zK2NRU3lQQkdjVUVCaDhGWDhjSU5halJEbGljNURLNEs3TGVNeWgxcTlT"
    "cjBvM3JRS3RDYUpldk1nQWpXRHJjU0pCa0VuQnFCaEI2WjlQbm95NC9ReFRsUVMyZHFQWFA3OXBI"
    "bmdCU1F5SWhIYkNUYmsySDRLUktKV0wzNytQakt5UEsrZWFTUFp6UXgrdzJPSkU3bys4dFV4MWZi"
    "emZIT3k2amUyR0Q1cFpKR3dlQzF0dm5ncTY2d1lMQ1ZjVzVieUlPaWRNRXZzR1BuNXhUQlEySmp0"
    "SmxFZDV3WVJiM0RpbGJSeVJac2kvYk1lc0RnSFNndE1BRjhEMFNiOGtsTDBCQ3lCaFVtUHhaalBV"
    "aUZkR2FHbVprWlZBV3hGaDhDUWN5UWpGSDF6SXlBR2o3KzdNc281WnhPTWI4d0IwQ1dXTVFrNVBt"
    "b09LQlVlM09SQWtybEcxazZJcW1BSnZHUGVvSEdpOUtnUVlPVERXRm90cXRzeWFWSy9URWFiRFMw"
    "WTBqZWhFQ2lnbUNxd1VPTFNob1R2ZFFqK0Vva0E1d0h1NzVGSGpKMjl4ZjVxdWlUVENleHZ1V0lK"
    "eTdXekdSUU96TkpValp1M016bldVWlpsR0RTT0w3WllDS2FBSndHYTJMdy9JUkFwOU9oMCtuZ25B"
    "TTFlQklDZGlBc2F4V3NnS2hCSldIZmdvTnVBSitSVFc4aGE2Mm5MQldYNTdSc1FvSVpPTW1GVUEy"
    "YmhscDNZMXg3REVEamtsSXYzNUN4QmcwYW5LU1FpbGpKSkJGdGlGSDVNaXJlT0M3c0tJeVVKeDhi"
    "NTZ5ekxpR0V1SWs4VitoNzlwWEtqbDRmM3dGWENjOE9oa29ySWlaaVFRU1RKS3hmdng2YnBzUE9m"
    "ZlZDYVhqWmNqU0VyTUVLbUJ3MGIyMktOU25PT1p5R0dBa2djWmxhNWJtcWRvT1NjT050OTdEeCtq"
    "dWd2VVg3aTBKZVdveE1ZY2t3WHJCWWtxcGlvVWdZN3RJdTNiV05mMUtYVHlxUlFRcDNnd1lOR3B4"
    "Y3FHbFZiU3BsTER1OUptSVZHUk9xNzB2WGpwMWFJMVZuV0Z3TUp4RUhZckJwaTc1Q0dSSW8yN0R0"
    "TXIzcGp2dVoycmlWdVg3TXZOY2x3NktoamlnaEVyVE8xQlRXcEZXYkdoYTJHcG9oeXdhclFwQ3hC"
    "ODVYa3YwaHhFZFpqTlFWMVRCMVZxUkdDV2N2S2VkZmNRT25uWDRxYjcxOE5jODg5R1B0ZmZDYWVQ"
    "cTBzZzVGTVZmNXVsWWdWa3IwaUtrWlB1R3EwVmpVL2EwbUFLRkJnd1luS1NiVG14RjlzOEhJQXNT"
    "NnY2TkJXNEdCMnBBQkVVVXBvNjAxS1o2RVJaY0FNOWdOcCt0WlY5ekMxWGQrbjNPdnZaY3ZldE1z"
    "ekJmTUpCbTFMZFpxaEFTTnNiMHg1TVJpekFnUlZJVVE0ckJtTTdpeERBMGhhN0FxQmxsSzFrQXdP"
    "QmVpaG93RnhCQlU4Q2cyYUh5b3RTNExibkNhOE5tT09iWnNQcE9iN3YwQjU1MTNDYzg5L0JOOTdm"
    "RmYwZTN0RWNNNm9GK3hPQUhSWWZud0VMVngxRmM5cXpyZlUwcEE0ek1QazhWNEdqUm8wT0Frd1BL"
    "Unl1cVZyaklrWDZNaXNTTXlRdlg2V2cwOEdLbnJTMnIxd3l3VTA4eWNmNDNlY05jRFhIejFiYVFi"
    "em1MWGJ1ajJ1a3hQenlBaFNzZ0twaHE2akFaWjY4cm05YUNxZ0lpcGVHSEF5UEdlVUhGazBCQ3lC"
    "dnNGcVdxUGVlK3JJRTZMaU9CVW8zU0lLQklVcTFGS0pJaUFaTFEzYkdWZjNtVmZBUnZQdUl6Ny84"
    "bHBYSGp4RlR6M3UxL3FKNjgvSTFYWHJPcWlsVlY5UzdBRHdVS29SVERxNzJNSm1VMHZxMEdEQmlj"
    "eGxMcGZXZzFQamhHZFlaeXQ2R0FBY3pCWTZhbk1yNHlzYWl3d0EyYWpYdjdBbjNIRDdYL01LV2Rl"
    "U2RkbnpIVTlMaVJzbkxYa2VWV05YSWFqS0xFdXBsYWQ5R2pYb3dpc1VXT01oTkN3c05Wd3lJVHM1"
    "TmJ4T3Y0aDFiK1ZybUt0QTZYeG9TSkwyd0E0NXdoSndOWXB6eUVNZW1yR0dEeUcwZ3RGRUpKa0Jw"
    "VTJ1MTJYVTJjNlhIM25IN04xMjRXODkvck4rcHRmL1JEMmZTYUVCYkNleEJSbzBVVVZVZ0pLZ2VL"
    "ck1rNUNyaU11OTByb09RNnJucGozNGZHdTg3Y1dqdmYycjRXamZmMk85djZQTms3azQ2czdwL0VJ"
    "cTBpeTBhRUREWWdFVk9OUVlwYkdrUWRmU1R0bVNheFJYQUlpQ1U1c1pHakpCczY4N2w2OTV0WUh1"
    "T1RhYjVLSERld3BwaWc4VVJCY1lwaFpacFJnaFZBMVFsVlJGVENHV0JCUGNTNkFpVWxmM2p0SU1n"
    "aUJFS0tRYkRqR085U0grdndjNlBxTmg2ekJHcWdlOE5FYlI0Y3hBZEU3RnJCVnRnM0VJY3dnWnFE"
    "YTd3UTBTUWgrbW4xRlNVaFNaazY3bEt2V244SkZWOS9BNzM3N1kzM2orVWRnN2pNcHl3Q214VXdi"
    "eW41T0prTFFnRU9yM3B4ZzBnd3ZCUlFNREVHREJnMGFuR3dZYWtST3NvRnhpTEtUUmJIdXNveTBy"
    "WlhFVklDKzh3UnBFMVFJcmdXMnpleDVWK2cxdDk3TFpkZmZ3Nll6TDJOdk42UFVEakZRSkNKeURJ"
    "K1ZVTm40T3JWZ0NGV05jY1RFS2k1YWF4Z05pcDAzbUlTR2tKMzBxQjNlZHEwRkI1REt2eDE3UTJH"
    "UVZRbTFYVEJvaUxFSkFRZ2VraFRTeEZJNnkxeVpNNTFzWU1NcHA5RGVjQ2JmLzhzTE9mK1NHM2pv"
    "MTMrcmkrKzlMUGk5TEdpWGRtTEozYkR3dUpERUVrMjVnclNRMUtLdXoyb1ArTW51SVdqUW9NRUpp"
    "bHJCb2laRk9qcHJLR2RSRm5IYWJnT2EwTTBkWUJHWkpaZzIrQlJtdHVrRjE5N0JEZmQrbDdNdnZZ"
    "YVFUYk96NXltRElRNHpSbjB4SXpFcVRNVVJUSUN3bkVMVUlTc21oTXBycGtzWEdKMDBHRUZEeUJx"
    "c0NKbFFlR1NvTXhQbmFEV0U2TFZXaFRaRHZSbU5ibWtYSURnZ2krRUp6bVhNNTQ2aThIU3lhVnpo"
    "dWVxMkJ6anovRXQ0NktmL1NkOTY4U0ZZL0Z6NjVUNk1EUVNmVjdaSFNaTldUQ1R3b0VXdDV4L0cy"
    "dGVnUVlNR0p3MXFVamJ5ZFNBRFczMXdDZ3Q1dFp6TUFpM1FGSHlIalJkY3B6ZmY5WDB1dmY0KzJs"
    "dk9aSzZFZmZzS2dnbzJFVVFDdGxiOVJnZ1NCcFZjbGlLU3IwakNQRUpRQ0ZWdHpFSGpCc3NlenBO"
    "d1lxQWhaQTJXbzFKYWpoazVkWXhaZk14RkRDSjJRTXBVelREd1hrYXlNa1d4S3JSc0hGa3NTNlVz"
    "Z1VUSUVrRkNTdWxqc2ZFa1djZFhDMTJtTnB6SEEvL3NmOHU1bDF6Tll3LytneTUrOEtvRXR4ZmFI"
    "WXdCMzE4a3VCSWpDUVpUbVlUVnZXT05CNnhCZ3dZbkxBYXlGckZ6S2xVaHZEb3FPQVR3TlVOTE91"
    "QmJFRHBnWnFDeldTKys1VzZ1dXY1ZUxyajBMcnlkNGZQZGtDdllkb2ExaW9oRDhJaFZKQmlDRlVR"
    "cnFTT1Z3WHVpdHJKcVlyWWxXa2tUVGZLUUxXbDZneUVhUXRaZ0hDT0NmcUlHSTFJcDZGY0VUUVJq"
    "ek5CRFppcWlwdEZsN3FsRUtqUUt2ZnBlb0owbFpLbEdkWDhmRmZ3UkNGVU1hcjlVMG5TR1BYa1hM"
    "UndYM2ZBZE5wOTVDVTgvOGxOOTc0VUhZZC9INHZONWtCVEVvVnBpZ2VsV2k4VzhpTFhVSnFBaFl3"
    "MGFORGc1RUR1bXRnbzlNUWdxVmFkVkFCSklwK1B3cE15dzd1SWI5ZHJiN3VPYU83OUd3VHAyNUla"
    "K3orRkpTRnN4K0w5MEJWa0xrRUJRRTkxdEtwWE1SWW9JQksveFhXQVV3a2kyNWNCVFZsUEVFUzB5"
    "STVoRzAzc2lHa0xXWUZXSUNJSWRhTXFNbHNZUUxGRzF4Z3pTcCtNdllGUXc2dkMraXpVcDdTd2hK"
    "SXJ6SHVmQmF5eHFxNkpnRFgwUFlxWUlTWWZQOWk3U21ybUk3L3p6L3gwdm5Ic1JyenoxYzUxLy9U"
    "R0JlZHFkRlBwejRKUWlkMVY1OFpYN1dnMHBhOUNnd1FtTktwWk1VRVRyTVlwSWxNUW1wSjBPcFRm"
    "UjliVitxNTUvNDllNTVmWUhPUDNpcS9pNFY3QlFlTEpTbVc0bmREeTRQSkMwUE92WFpjemxYUUtX"
    "UUlJaTJHclVKS21JbjhkSGlhTzZHa0RWb0tCbXNsV1dvU3hINHlGYmpvYVFOUmhDWk93cHNYV3Nt"
    "Rlo2enJWK3ExUVBleFhvR1gzVzFlZVJ6TW9VdzVSWWpPL2hjd3RKaWtpS2tkamJTbXdjNWx4YzdB"
    "TkNZZzFPQkczUFVNZzBIKzNaemNYWGY1c3p6cm1JMzc5NHBiNzY2TS9vZi9tV0VCS21Va2R3ZzRG"
    "VWdHR2NRcDN4V1FlOVZrMGNZdGhqRTl3RWNjVnhUS1owalJCYWd3WU5EaEZMN05OS2RtaGdnNFE0"
    "ckRDd2JjTUM0MUVZeUZXakZ3YUh4VXVLWDdTUXpyTGg2cHYxMW52K2hFdXV1ZzFKTi9INXZweHVN"
    "b1Z0ZDBoc0MxOUdRdEJ1R1FJNWUzYk53VlFITHdhUFlCUVNoYVRTTFFzQ0FRdEJCeDF4UnlYMFgw"
    "VVNTeDFiUENiTEg2WERCKytMQmdNMGhPd2tSM1FzcjJ3R2ZDZ3hFb1l4V3hJd0ZoSUVTMVJjRGlF"
    "UWpGYWVOSU9EU3BuWk1tVXR4Z3ZldHRpWE83THBqRjZwOUIyRXdwRVpvWk8xQ0Y3SW5ZK2FOc2FR"
    "b3pnN3c1eHRZVGF2NDhvN0wrRHM4MjduOVNkL3BCOCs4eFBwRnAvUzdnU2tDT0JLQUxJc3dZZUE4"
    "MUVCTVd0QmtZOGZrV2lkb3AwQm9UcXFNT0pRSDA4U29QcW1vNmRvc0kzUkpZNE1UbllQMy9HZUpY"
    "dTAyM2UwOTMra2NWemZINk1kUm9BUjRWWVlzVVFDSm9FeTFLRmlsZjJwYTFWV01oUkdIRzBiN1hI"
    "aFFaTTJ1RFp5K2tWNnpWM2Y0Nlo3dnNmR3JSZXhkMEhaTitmQnpKS1VIdkZLUzVRMFVid1h1bVZC"
    "WWlHZFdzK2NjOWhXVm9sMTk5Z3lsZER2RmVSMm12aytwQWxZSWNhcWFLMkxGckFoSU9KSkVCS3JF"
    "SUpBSERrSlBnNmplbDJiangzdDYzdW8yei9ROVJ0QzFtQkZxT3F3RnF5RVFTOG5EbG1DRFlKcVFJ"
    "azlKQ1NXMFRBaStJcXY3TnY1TVRPcFozcnIyVGdSdWtXUG9naGs3V21TVmtMdzBGMG8wT0JvdFZw"
    "WUUram1mZFMwbUpscXNXOWZvTjFxTTl0cGM5b0ZNNXgrK3VsOGVlMTErdnpqLzhobkx6NHFTSjlX"
    "ek9lbUtBcFVGV010SVhpS2Z0MzJ5bWJGdWgxRU1oV1BwYVpTTlNVYi9qOCtmM2hTRHRmWmJkQ2d3"
    "VW1QWlI3ODBRTGdnVFFSQ3FlVXJscWs5b3FaTkxJMFZ3MWIrSUtTZ0tvRjI4YVpCUHcwRjl6MUhi"
    "M3U5dTl3NGRWM3NlaW4rZWp6SHRncDJ1MFVINGhEandvVU9VVlFKR3VUeldTNDBqTy91RWhuNHpy"
    "bUZ4YkpLTmpRRWJKaUZ6dDM3TUN2TzVmTzdFYWNBL1hSQzZaYTlWVTFja1VUb2k5TXFySjRTNHRY"
    "YXVNaFc0YUdrRFZZRmFxUlpOVkVmMVQySWc1bm1saFFscW9ZR3RYRVFNdjArTzJ2LzVwVDF4bXV2"
    "dlUrWmphZnhiUmRSNUsxOFFIbTl3WnMyNUMyTTR6UHdQZXhRZGxnTFQ1WTNCeHN5UXdtZ2VCSyts"
    "cXljZk9aWExyMWRLWlB2WngzTHJoVG4vL0YvNWU4KzBYTXIwNWEwWlZlRklpV3BJbmdYVy9zb1k4"
    "bW9ZeEZkSWZKNFlQUDQ3R21sUUZaMWtscmhpa2JOR2h3aUZCRzBoTWhsb2lyRlBjSmVBeUVxa2gz"
    "MUZuRkNEZ2ZJT1FJUFRJVE05VzlDTGE5RHBjTGhHbGE1MTJoTjkzMWJhNi81UnUwWjdmaVpZWWlE"
    "MHduTGRMTXhvNXcxOU5xR2RKVW9OTmlNWWVGTWlaSXBsWm9kZHJNNzkxRFpoMW5ibXJCd2xjODg3"
    "dWY4c3dMTDNIUjdYL016Vi83UHZOT3E2ejdlQmh4T2t3QUczYm9SMlNTR3F5SWhwQTFHR0tRSWpN"
    "a1luWHE4bEpXVWo5czlmTkhGVXdxQXI0cVQ5bVNIQzIvNHJsLy9JVTg5L3lqZXUvOVArREthKzZt"
    "YlRmamdrZVNHWGIzSU8xVTZ6bFBTeXhUYVF0WHdueS9KTFZwZElOTHdJbXdwMjhvMnROc09lZEdU"
    "anZ6Y3JadVBZVVhuLzZwZnY3OHM0TEwwY1NERmRRRlN1ZXdKQ3oxZy9tQm9HS291blJtMmZIRjRR"
    "Q0c2NDdFZUpqcTk5SDZtZzBhTkdod29KQXg4MktXMkpKWWVrNVFUR1ZUMWRjdjdVcmVJa0E3aFc3"
    "SWNMbUZUZWZvbVZmZHliVzMzODlGVjl5RU1UUHNuczl4Wlk5MmE1cFdscEgzWXozaW1TbUxjNDRp"
    "RDRoSlNOdUdLWUhDZ1pRbHVFVzJyazhnMzhkbnYzK0JKMzc5OTN6MjFHK0U2VTA2azMyVDNzSk9U"
    "TEtlMGZDTm1wQ054aGczMnBEN2o0YVFOUmpIQ3V4aVlzOUdBRnhWK2x1UUtyeGVxbGlDbElLVzlF"
    "RG00TlBYNU9GLzl4NVBudnRidmUvZVArWHlLKzhnVFFQZFZzSkNIakFPcG14R0toa3VqMjd1OWV0"
    "VGN1OEl3U09Ka0theklNSmlIN3BBMjB4eDllMy9nbFBPdUpMbnovaTF2dmIwejJISDI0SVdrQ2d0"
    "bStMeWdDR0ZnVzZaajEzQW1sbFZOVHFYUi9aWEM5VEVyZks2anhibnJVTW5HalJvME9CQUlSak1T"
    "UGRPYTEzRk9uQ2ZHQ3Nta2xheCt4N0JrUW9rSnNwUHFJZGVhUWpNTUhYZXRYcmQxLzZNeTI3K0px"
    "ME4yOWlURzhyY2s4Z01XVXNRTVhqdkVWR3NUUkFMQ2JFMlpla0N2VjdBVzBNN2crbEVzR1ZCYjlj"
    "SC9PcEgvNUZQWDNvTWVqc0YzUWRGa0dKeGw4N09KT3p0ZWFocldJNGVXMFBJRGdvTklXdXdIRXM5"
    "WkRWYkdSSDVpNEovMFVBZ0FUVEJhTFFsQVJBUDFzSjBta0xvUStJQlIvN3VDL0tMRHovUWQ2NTlq"
    "bXZ2L0NZYkxybWFaSG9hNDlwb29UaFhZQ1hCSklGZ0FrbWlHSk5RQktxZW5DVkpZaHQ3ZmZpc3A2"
    "dy83UnJ1ZWVBMHRwMXpQaTgrK1kvNjFlK2ZGaFoyMHZjNVFscTFLQjZERWlVN0ZEOHlYQkJHUEdJ"
    "c0NiU3RhM2xTR2N3aG91Ukdnd1lOR2h3c3BPcmdHVUtWOFUyZGxhaUFKREhSS1lwT0lCaUNHSHEr"
    "ajVMZ2FkTmVmNVplZHUzZFhIZmY5em50a2x2WjU5cnMzQ3NrN1JZMmlYM093cFdvVlJKalNkcEM2"
    "Wlc4Y0NRRzJxMFVreGg4djhTMkRWT0owdnZpWFQ3OTRDVisvdmQvaGQrMUhZcmRndmFBQXNuV0Vi"
    "Ums3L3djd2NSaTRhcWpYckphVG56NWtHV0QxZEVRc2diN2h4RVAyVEN1VE1GNkZBY2tJQlpiWmM2"
    "SUFzRlNkaDM0Qkl3SHE1QXNnTS9sdldmK2dmZmVmbHF2Kys2ZmNzYUZWM1A2NlplamRnb3ZiVXlX"
    "RVNTd2tQZFJEV1RKTkNaSlNDVUdpbVlLb2dXRmxnVGJZVzh1ZEpKVHVPaXFiM0xHYVJmeTFpdVA2"
    "RXRQL1lMdTlsZEV6VHhPdTBCWkJmWUxhSUpvQ3lHZ0ZFQkFLeS9ZdUpmTU1CcGZGaEVtZkdyUW9F"
    "R0RBMFZkK28yQnd2NWd6aUFCcVl4WjhKSmcwaGJCVzNJZlFLYWdzNW5wVXkvVjI3NytmYTY3N2V1"
    "WXFWUFkyMHRZS01IU3d2aFlzaTZFZ0xFV0VzT2lLK2ozY3lUTm1KNXQwZStXK0NLblpRS2Jad3hX"
    "dXV6WS9qclAvK1p2ZWZXeG4wSFlKNVQ3c01hUnBoWjFRbDQ0K2tGcFQ2OWpicEdxWm1XTUk5T0JO"
    "RkpkZUU4YkQ5a0JvQ0ZrRFE0SWRTbU1tcEFKSnBheHJmVCtRdlZRb29BMzJHcTRFQVRLUG1JZDJE"
    "N3E1NkRia3hmLzluL2szYXR1MDl2di9nNFhYWFl6ZG1ZelhSZHdhdWpNZHZDU1VPU09rRHRTTVJq"
    "MXVLSlBJbzdNSnV6emZkTFdGTjNTc3BpbnJOdHdDVGZkZlNhbmI3dUV0MTU3U0YvNzdkOEtZb0ZG"
    "VkVzSUJoTU1vamFxV1kvUXFrRWE5aUR6cVo0M0RQNnZKVEpxbjF1REJnMGFIRHpjNE5QUVV4WUd1"
    "bDQyVVFxbllEemVHbkFXekF5ZHJlZnBXWmZjekQwLytPL29iRHFYSGluNzl2UnhLR21yalNxVXZS"
    "aGY1cTJoOUk3Y08wd2laRE16ZUZVV2l6NVRMVXZIS3VzVFQzZlh4enp6MU1NODgrQS9VSHo4aWdo"
    "N3NSUllDVmhqS1lvODV0T0x3VHVoS0J3aEpJaXVGbWU4TWhtckNWeURJUnBDZHBKalVLdFNaS0pi"
    "T1lhVU1vaXhHdFNIRkRBbXdmbUFWcnBjS2tvSVNwQzZxcHJIbFQ2dTZPS3dvSlk5d0NNVzFFZGpO"
    "UC9TWS9MTDdXL29KN2ZmeC9WM1A4QXA1MXhCcWh0WjZFZVh0NFlFY0xISWJlSkowd1R4aGw2Ulkx"
    "TW9YUmQxS1lhTWZibVFrYkxsbk5zNC9id3JPZXZDcS9XcFIvNkJQVzg4THVnaTBoSW9jN1NNQmN0"
    "SFEvNGhqbHg2clh1b3hMazY3THZxSUJhdC9uNWtjYVIxZUk3Mjl0ZkNXdnMvMmpwRnh6cU85dlU5"
    "MW5XaWppWlVvdTFKSk9wem9RbGdxanhMajVxQUoyQmFFRUpWK0RmYnhJWkxidGU3N3YwVExyLzVm"
    "cjUwSGZhV0NiaVNKT21RaVkwU0ZBRnNBdjErb0xQTzRFbklpNUpXbGlBZW5Pc3oxWUxwZGlCemMz"
    "encyZ3M4K2RzZjhkRnpqMEgrbFhTWUo1TSsvVXJPb3VjVWE5c1FMS2dsc1czd3NhczZYcTh5Mm13"
    "ak1UNU9aRkJMYWZueDc4ZWxPNTZ2Ny81ZzZmUFRFTElHQjRUUkdES1BFRUpyK0dCWlVQRW9KYXJn"
    "cGNTTFc3cUJRVkM4aGh5MGkwa3RidmQyZWYzbi80bnQyOS9VdXgvNEN5Njg4aHRzNm16bHE1MDla"
    "bWM2T0pmUTYvWHhFdWo2RW5XR2Ruc1cxQ0VhU1dPd1FxRlJtTFpnaWxUaDNDdS93ZWxuWGN5cnov"
    "MUtuM3ZzcCtpWDc0dXFCMks2a2pxREpReHFjQVlmZVdsYUN4Y09Zc2ZxR0FtekxKYXNRWU1HRFE0"
    "R05nSG5xdHEvS0cyVEFSQ0N3NnREckNXNEFPazA3Yk92MEd0ditTT3V1UDRiekc2OGlDLzdDWHRJ"
    "S0JSU2lmNStMOUVlR2d4ZURWT3pobTQveHJwbWFScDNSc202ekRDVjVDeDgrVDVQUFBWTFhuejQ1"
    "L0RaZTRJVVRMVnlXbVVmVjRXeE9RUWx4ZFdqSFNva0lSWlQyaC9JQ3AzOUJzdlJFTElHcTBJblBI"
    "U0RJY3U0UUV4VWxFcEZBb2RTRU5SUjBpV1FFODJCSCtzU1NZaGxPQ3dGdnR4VENUMTdGbDUvVm43"
    "MjRYYTkrUFkzdWYyZUgzREpKYmZ3eVJjTGxENmhrN1ZaeUQxcXAwald3WHdPTFUyUkFNWW9BVStR"
    "Z2lDS1U2SFVoT0JubU4xMEJWOS80QUl1T1A5NmZ2ZUwvNlNmdi9PVUVIWlR1SG1NdE1pTUFBVWhS"
    "UEtZVkVaU1JwSVVxa090WUpibXF6ZG8wS0RCZ1VFck1tWXRSZ3l1TE9tRlJWTGJRak5MVVFvVUNY"
    "UTJzKzJxVy9UVysvNlljeTYvRlpkc1lGOC9JYmNHN3d1c05TUTJWcHkwZ0FtR29GR2FzZGVMMnJH"
    "dFZveS9OV1hPcHBrRUtlYjQ2UGZQOCtDdi9qMTdQM29aOW53dVVOSkpEYTQvRDFRUmJHSlJhUkdw"
    "UWhKdGVGQlNQQzBDUGJTcVpibmswS3AzeEpnSHFCckNWSnJoeXBYUUVMSUcrNGRCb3VVd2hpeUV5"
    "b05VRTdKSzdpS29Cd2w0SEZIV3NQYVNEVDFMdFNmYlVtSVFNdE5DVThOQzRXSGhLM243NFgvUTkx"
    "NTlrVHZ2K3hPdXZlbnJuTHI1QWo3YlY1SklRbDloc1FldE5DcFltRm9BemNUZVdKQkt5RllOZlMr"
    "MEpXTStHTTY5L0E3T3ZlQjhubm4wUi9yZ3IvNEw3UHhFZ2dUNnZvaGpsWktEbG5nWC9XR0QzdXRJ"
    "NndkbHBzWXlNWS9ZV1cvUW9NRUpDNFBRSW5nbHFBT2JvTlpTaUNFNEEwd3p0ZTBTdmYxclArRDZP"
    "NzZOWFhjYSszSkxVU2FVMXRBdlMxbzJ4UmdsRVNWVm9sdmZWRU9JcW1RdG9VVXNiNVJTa0tWOTho"
    "MWY4ZkpUditQSjMvd3RMTDR0aE4wUWNxd0VRbWt3dHBMNHNhREJ4b29Bd2NRZnZBT1VWSlRVZ3Zn"
    "Nm03SVdmbVZZUjdpQzFBV1FKMGhzTnhoSFE4aE9jZ3g4WFhVay9rQnhXWkJSYlptUmo2cEswSUFR"
    "OVdla0RyTlNnQVNsaGZxY01CSnZoampBeDh5YktuSmUwVUVBYXhrY1JhK0hJY1cyRWtxM1UveG51"
    "L2pkUDN5aTc3NzJKSGZjOXhlY2RjbnRCSmRRaElSV0o2TzNtTlBLMm9PbUNRbGdzVlhOVFVTWm5j"
    "bllzM2NQczZtaFBkVWh5ODdnNXEvL0N6WnZ1NVluSC9tVmZ2TEM3eURmS1VnWHNqWklEODBYWTBX"
    "U3dSR1A1ajgxYU5DZ3dlR0FRU1JGUXdCak1lMFdvZDhEU1pFdDUraDVsOXpDbmZmK0dXZWNleTFU"
    "bTA1bDV6d3M1am5TU3JGSklDdExySGNrbU9oNThvR2dJTllnQnF3Nk1tc29lNHRrOUprMkpaKys5"
    "eEsvL0llL1p1OWJMNFB0Q3N4aFRZN1JRQWlRRTBnU2cwa0NSZFhSanRYQlE5UXlraGc0SnRaZ2tn"
    "empEQm9hbm5Xd1dCb2oxeEN5QnF0aUVOUmZmeDl4UWF0NkxCYUVTaXVIS0NrQmlCZ3diZEMwV2pF"
    "U0pBbFJKVm9xUXFZVytoNDhqaXpyNEFNVStUemdXTGQrUFhQN1BwUlBYOXJKMzc3N2U3M3NsbTl4"
    "NDMxL3h1Yk5aN0xYZFpuZHVJR3kyMGZGZ3RpcWNMakVJdWRZa01DT0hYczU5WlNOYUpuenhlNEYx"
    "czFPTTVWdDVaUUxaL25UODY3a2Q2ZHY0LzIzbnRINWQxNEV0MCtRRXBJV2xEbGw1U21yanpqcWpp"
    "bExhN0kxYU5DZ3dTU3NudlNnaEpDRGJRR0cwQk13bStpY2Y0WGVldGYzdU9LNmU5aDgrcVhzMkZQ"
    "eXhXYzVTYWRGMG1xeDBDM0F3THJwV1h5M1R4SzEvQ21KM3F3a0ZZd29FbktLeFoyY2Q5cDZQbjN2"
    "ZmY3dUgvK2FEMTk2QXVaM0NQUXh4aFBLUllJUFpKbWdZdkRlNEx6SFZiRzBHRGRJYWpLaUlIR0kw"
    "dHMwWm4yS0hXUlRyaFNBWDNuckd0YTJIMmdJV1lQOXc2VEhTUXZFbEZpalNKaEdTZEVBUVJPUUJK"
    "RnAwRmJNSHBLeTZtSFZPald4UjFaYUtBM2dBejAvUjVKTzBVNFRpcjVuZnQ5dXJFQ2dqL2E2OHVh"
    "akgvUGhCOC9wamZkK253dXZ2b2R5TVNkdHRhT1BUVFBBUmkrWjF2RmZodW1ORzFpY0N5UkppOVpN"
    "aTRVeU1GK1VHTk1pdUI3ZitNRy80SjNYTCtDWkp6Ynd4V3RQS1BPRkVCeTBMQzBKdUY0eGRncUVz"
    "TXdsMzZCQmd3WUhEazlueHRBcit1Qm1ZUFlzdmVTNis3bnBudTl4MnJsWFVDYlRiTi9aeDA1MVNE"
    "b0paYWxvS1V4M01rd0FYWUEwdE1rMHFtRUVRQ3lrTmxwQ3lpNm5yRmVlL05WLzRQSGYvSkM1RDE4"
    "WDNMNFltbUU5d1FkYW5UWjVyMCt2cUl5YVRTQk5NTDZIZUNBRUpPbURnaEZIa0lRZ1VOcUUwcllJ"
    "eG82UHBNQndWSVFsSHFBeFlmRS95QWsrN3RBUXNnYXJRZ2JNd3k3TGxGRWh4bXVocUlSQlhjc29C"
    "MGpscVlLeEliKzZHcEhHanBkelFBcWtCdktBS3haeGFxS2Z5d2lveHlqNE1BK21vTGY5S1huMHI5"
    "L1hUOTk5blZ1Ky9nTm16NzZRMG5SUXIyaklJTVJiV2lScW9uWG5JV2xGRjM3aHdZdWhkSUhnQSsz"
    "V0JqN2VzNXN6TDcrRDA4NjdtRmVldjRZWEgvdVo1aCs4SWhUN3lFTWZJY1hpc1hqcUdEalBTTmpZ"
    "b01USnFOZXM4YUExYUhCY1lKVlkwS1Y5cnZIWlEwSFhaZk5IVnpReThEQ0p4bVFnMFJoU0VjVFE2"
    "eXFZRHJQblhLdTNmdTB2dU96YWIwUG5kSGIyRFlWWVRKYlJ5d3NNWFl4SnNDYkRsVUFCK0VpK2F1"
    "dGpBQnNnOHdIamRxTzlyL2poZi95M3ZQbjhnN0RuSTBFWElZM1ZWVVFnbEpEMytvREJXb3V2RFp2"
    "M2c0UW1ZQ0QyYlRVTWRCb2RRbEJUZVFETjhpQjlsWEZTMWpDdy9jSXhUOGdPVmVmbWFPdmtITzM5"
    "N3grR2l0RkxZVXhNbjhaSURPelUrS2NpcUNUNGFzaFNUU3RtWEpyNDdKa0VFdXNJTG1lZzVhVXhk"
    "aDZCc2s0R01FQUpsS05aaTlFTE5SYkhwZkZtOWJhUGxwL0srOC84Rjk1LzdTRzk5ZnYvaW91dXZa"
    "dHRwMS9NWWkrd3NKQWowb3J0Q0pCbVVIcEg4QTZUR295a0dHUEFHd29QaFd4aysrNkNkZFBuY08w"
    "OS81SnQ1OTNNY3cvL1NMYy8rMnZZczEyU3BJOTFlMGx4QTlOckRFaWFraGNLcENDQ1NVek0wZ3d1"
    "SHE4SUlySFczQWhESGVxNTZjamhyb0xqWGNmcEQ3WDlwYy9ac2ZGY0RYRzAybmU4WDk4amlyb3l4"
    "K0FReGtuV1VvczRMZ1p0QnY4YkZER0dNbmhVb0k2WVFBVjFnSW1lZTRNbE5VSndQWHdvRUp1aDJU"
    "WXV1L2ZQOU5iNy9vVFpMUmV6dHovRFFqZEJrcWhuclFXa1NVWnFFMElJZU9kUmJHMkd5WUZPRnJY"
    "TU1uTFdkenhoNFhOZWV1TG5QUG5RajVqNzZIVkJGekZTWmJ1N2dHcFZGMEJqYkpnUU82aFIwaUwr"
    "SHJRNlFnTnVrRUVmUjBCUVNFTEFCQS9lRGdMNVJXUTgrUXNsaE1wcXJxUnpXZmZpVjhEeGNuOGRy"
    "dWY3bUNka0RmN0FHTG1QQWd3OVFLb1RuaHNUcTEyR1lTcHpWVE9wR3A1MGlCbDZsc0FRSlBhKzZ2"
    "MU1kSGVQWWlRMlFZT0RVSUFxNGhmQUZQTFVYLysvK2VDZGQvVDJPeC9nZ290dlltYlRWdmJNTzdx"
    "bGtMVXRmUTlwSzhHcDRKekRhMGxxTWxEbzlSeHBPOEdtQ1hPTE9mdjJMYkpsMHdVODhFLy9OUjlm"
    "ZmpWdlBQdHIvZUN4bjBxSm82UkhPNFVFUjc4c0NYbEpZdHNZbTFLVWpsRG13Mk9QQnpLdStqOXEr"
    "SThQRzlPZ3djbUJNVklHeXozZVM3OVZ2VXJBSmkyOHk2T0FZWTJCeVZPU0xNT1ZpZ2FIWmluOUlH"
    "aG9ZOUoxbkhyMkZYcjNuLzBicGs2OW5QYUdNNWwzSFJhY29WUVpLQVZsTnNiVXEwWnlVN29ZdUor"
    "a2xsWXI2bTJYWlorcE5reVpSVDU4ODBXZWZlZ2ZlZisxeHduelh3ZzZUNkk1b21Wc21rclZLNjZ6"
    "c0liazB4T1cyYVlZMXkrUkJJNGNOejZnM2tmQ3RjeWV5YkFXc2s3dTZEZVlqSWFRTmRoL0hKYmVp"
    "b2wxSS9jVG84R2lJWVF4WVZxS1JSRExsMC8rVFA3KzNkL3I3Vi83SGpmZCtVZk1ydHRHc2FoMHl3"
    "eVZTTDVVTGQ0TDRoM0JCckxFMExZSjg5MGU3WGJHZE10UzJsZ28xN1JuT1ArcTJ6bnJnb3Q0ODlL"
    "cjlZa0hmMHk1L1UxWlRCejBkd1BRRW9mNlBzSDNzVlErUnN0QUNtU2dmdXVIWlpjaUFzMlFab01H"
    "eHdDV21iUG9KWW8veDRvY0luSDBiYmhvMU5HbktxWmQrSUdrTkdsU2VmR2o2ay9zclBWenNuWUxa"
    "d1dmOTRCMUpOc3UxMXR2L1E1WDMzWS82ZWF6Nld1YmZpR1VybVFtTVpnbzJCODVtWGRrV1lMM2di"
    "d29TSklXblk2bHlHSFhqcjJjdnRHd2NVYVkzL1VwRHozMksxNTQ4cGZvcDI4TFlSNTBFV05MdEs3"
    "akN5T2R4dVdrYytJcFVzWml2K0pwQ3RGYk55QmtzVnJMVWdmWXBISktEVlpIUThnYXJJcEJUMmVW"
    "K1ZUbE1xVFdBeHZScFJsejVXcGQvM0wvdWQzQTVUMEJsb0F2OTJHbWhMRHpMWG5pYno3aG5iZGYx"
    "N3UvOVUvWWR0RjF0TTA2OXZVRFpaRVFTR2lsaGpUTENCNThVZUxWczc2ZGtlZDlWSlNwZGtvSWps"
    "MTd1bVNaWmYzbTg3bjZ2bTJjZWVsTlBQN2JmOVFQSC8xNWRPa2xQVUk1aHlFZjlobXJjTGtvN2xF"
    "M25xRTlHcXVMV1Zlc3E1SUU5dTlVTkdqUTREQkRSaDYrOGVISWdOWlZPY2JDRFVZa2d1cTFqR0NN"
    "SlFTUEQ4T1JVTzlMMnRrVVBRL0JDY3ljeXRuWGZrMnZ1L1VCenIzZ1ZxWTJiZU9USGZNNExEWVlV"
    "bXRpdDgzbHNhU1NVWXdWOGw2QlRRM3IxcytROS9yczNUVlBPMnR4d2JZWnpPSW52UHI0SXp6OStJ"
    "UHNlZXNWeVBjSnBnK3BRNEtQZ1dJTWF3eEhjbG1UTXBsQVNwZWp0dFV4Rml6K0VDcFN0bEo4MlBD"
    "OTBSQ3lBMEZEeUJxc2lnRVpHL1ZNalNGYUlDT1dPb1FnVkduUWthUk5qaDA0V05RZU14SEJhQ0JM"
    "b2QvZEFhVFFMdG54eG0vbGh4KzhxdWZmY2ovM2ZPdlBPV1hMK2VRK1liRVhXT3lXRkVGSU00dXhC"
    "blVlRWFHVlpSQTh3U2tZUTlwZWh4UERqa1ZoYXFhTmJycUllLy8wZjhQSGw5L0lJei82OTFxKys2"
    "S1VOc0g0WGF5YktnZ0tSVC9HdkFVZ1RWdjRBQ0dVZy9NVEcwOWxBQzNRb3RMQ3B2R1lOV2p3aDBm"
    "dHhLNnhMRVpzcWJ6TldBSkFIUnNWZzBTREUyelZ6VW9Ga3NSUUdzdGlYb0xkd05SWjErcDFkMzZQ"
    "cSsvOERyT25uTWVldkdUSDNoN1NtVVU4SkI2c0tsTG1CRmRnTE5na0k5ZUFUUTB1bEJUZFBtMERa"
    "MnhLOGZrQ2kxKyt5OU8vK0ErOC9jcmpGRjkrTEdnWnpVcTVBR1dPVFpYZ0F3TkZvcUVFWkd6L3Nx"
    "SGFBOE5vL09hb04weDE3WTU4Zzhsb0NGbUROYkhhZ3lVRGoxZ1Z0MWxaT0FQTEFoM2p4dlNnUno1"
    "SHlhQ3E0cnpEZUpqTkxLV1c5UHE3d2N5RFc1VDNuL3FSZnZEN2wvajZBMy9KMlJkY3g2bW5uczll"
    "bEwyTE9kQWl5VnFFeExMWUxlaTBNcklzeFhzbGR3VU9vdmhpQm52bVFlZ1FyT1hDYSs3aTlGTzM4"
    "dXlELzZCdlBmVVFvV3RsYis4VGpFQ1dRQ2hqUkc5WmpoanlaVVl2SUZHNmxqZzhzbjlEQncwYU5E"
    "Z3lXSk9YTENOaUkwbFFHaW92VzRLWWxDUkpDRWFZOXo1cSt0Z05YSFRIZC9YbWUvNHBwNTkvUFVX"
    "MmtjLzNsZVFxcE8wTzZ1TW1uY1pZc1N6TlNES0xHa0d0a2lBWUc3QWVFbEUyVFZuQzRoNmVlKzVo"
    "bm43b0graS8rNHhndWlTWnhSVTk2QmNnY1lqU2xWV1NaOTMwMFFPVnlsMjJ2MWhpdEVVRVkweE1r"
    "Tkp4cGY2bWJPWEJveUZrRFZiRm1JZHN3b01XSDBRZEdiSmtVRXFqL2p1U0hTVUh1Q0lPRWlZQ1Nj"
    "dlRML2ZCM3A3b3drNSs4MWNmNjRVMzNNZTF0MzZMcmVkY3lkYU5HK21MWmJGdzlIT1ltczZZNndI"
    "OWtuYVdrclphU0FCWEtpNEliUXY5RWtvdjdPNTVwdGVkeGYxLy9qOXcvbVczOE51Zi9zOWFmUGFz"
    "QkxlSHZvSnRHWUp6NEV2QVl5ZFkrcUZ3UmoycklXTU5HaHlUVUlZdXREb3p1cG9hb3N4UFMxSUtM"
    "UWw0c0RhV1lRc2RTTGZDYWVmclBmZi9NeTY4OGpZMm4zRXhjOTNBM0w0ZTNpWWdCdGRWV29rZ3Bo"
    "b2tWYUdvWkNSOENKUXVwejNWd3JzdXMyMWxOZ2w4OHZielBQYXJmK0RENXgrRHhhOGthNVdVL1gx"
    "NEg5dVRKRkdLb3ZSeGVERk1zcjI2N01PcWlIRjBNdmFETVZFcXc1amxTdjNIUzJia3NZaUdrRFU0"
    "Qk5Sa29vNFhpeDlOVlZUV0lwVVJxOWlhVmgyelE5eHI3U0tQdzZPUUpoWmYrbWlBZW82MkJhOGxa"
    "VmxBdVNqdlB2SmZlZS90Vi9XR3U3L0RGVGQrbmM3R3MybExHOU5wMDh2QlpHQWx4UVhRU3RzbkVh"
    "RW9QTDcwdEpNRTFGTDZoQVduZUpOeSt1VjM4eTh2dklJbmZ2WnY5ZDFYSDZQNGRMdDRjc3hVRzNG"
    "ZGZIOEJOQXlVMk9xekZmMWhJY2FtSE9LUVFZTUdEUTRlbzBuUGNiaXl6ajZFT3ZuR1ZGeWpWbWV3"
    "bGNrYjhyUzZpeVdWOUU4SzdhMTY5cTNmNVpiNy9wU3RaMTVPUDdUNWFIZEJVS0hkN3RBYWxvU0VB"
    "cElVZ28wZUxSOWk2YUtzWldqWkRubC9ENmR0bUtLWSs0d25IL3dGenozOEV4YTN2eUdVQzRqTmNm"
    "MEZNaE03eE01RGNERTJWWmRKZWpDSWhSTTROTHRURWJKQmg3czI3OVZRWmMzZDFwSjhhckFjYXhL"
    "eW82MmpkYWpiUDlwcy9XanYvNEF4R3NBNUdwUTVjRW5yUUluWkdBTlNGeHNmWnRvSWdqRVM0eUNz"
    "Z0xyNHRCcUQrbXF3YnVRQlB1QW1qZzVkQ3BRdTFzaXNCd0R4ZFl4OWlaTVNUVXIwcTVma3VSKyt6"
    "M3Z2dktiM2ZPdlBPZnZDNitrVDZLc2g2RlEweWxVTW1JWW9obWdra2pGWDlGSDFaRm1iUWx2TTlS"
    "d2tiVFpNcmVQZUgvd2Z1T0RTdTNqKzZWL3BaNjg4UXVoK0toaElzd3d0Y2l5Mk9xWFJPZ2JjYU5a"
    "OFJWS1BmeDJlbzQwamRaNE85YVV5bGhWOEVOdHZyditSeFZDc1lqa1pFMklIelJEdFZaSlU4bUpW"
    "UEx3eGh0SjdURGFORmdMbExObDUxK3N0WC9zenpyLzZIdXowVm5hWENibFhnalZrTnNGcklIUWhV"
    "VU1yQlMvUVhTd3hWWWhFV1FwT0FsT1pZY3A2dG5ZeTNuN2xVWjc4emQveDBZdVB3T0pPa2N5Ulpq"
    "bGx2aENISnNPdzFXTlNPNU51bllOMXlBOFNzcVRTV0J5U3NxV3EvS1BUd2Z1aWdzaDRLYjQ0Ni9p"
    "L3h3L1hjOXA0eUJvY0VnYXhBOHRtVEhqeWo4QnpOOUFWVklCMFpCZ3dtdG8waGNMM3dKWmdQSHRl"
    "L28zOHc0ZnY2SlczZjV0Yjd2NGVaNTk1R1ovdm5hT2Z3L1RzT3NSQXR4c1E3MWpYemdobEgzeUJo"
    "b0FQQW1tYnROWENDZXpMd2JPZWM2LytPcWVlZFQ0dm4zMHVyenp4Y3kwK2UxUEtjaDZEUlV3Q29V"
    "QlJFc0FaajFPdFpMV0pNZjBOR2pRNFNsZ3FTelBrTTRaSXdsU2p6RmhaUnF1U2lNR1lqRUtoVEJO"
    "Q21TQ2J6dFpyYjMrQWErLzRQaHUyWGNhYzY3QzdGeWcxNEtqaXpCSlBtbVprR1ZoZmVjVFVNVE9i"
    "VWdUbzluT1NOQXE5U3I2QWQzUDg1cUVmODhhekQ3SHY3ZWNFK3JRNlN0R2RvNkFrU1F5K1ltTzZ5"
    "dkV3eUJRTlk4ZFd6VmtUSzNHTnhnTjIrTkVRc2dZSGhlSERXRHY3WTFGeHkyaXY4d2kzZ2VqSnFx"
    "RUlucXhxa1VPbGpINThRL1RTbVlYWXVqMjV2UGJ3UHYzazdaZTQ3ZjQvNTR4THJ1WDBMV2V3YzJF"
    "WFhaY3dPN3NlWXpMbTkvU1pTaXhwMWtZclVVWnhnU1FEcjFBNDZLVUpQaS9aY3NyRmZQUDc1M0xW"
    "RmJmeTFJTS8wdDgvOXlCaDdoUHBoaTZwU1JBdEtEWEhqOGFsTkdTc1FZT2pDRFBNUWhxTGVBOERK"
    "N1ozVVYrdzFiYUl6ZkRPMHM4VnZDV2sweEFNWjl4d3A5NTY5eDl6emtVM1lLYTJzbGhZK2k0bnNZ"
    "WTBTY0cwTUFxdWdMSUhhaUN6SG13Z2E2WE1MU3dpUm1tbFNpZnhiR3dMMjk5OGdkLysvWDlneDV2"
    "UFFDOFdBMDhva0x6Sy9oU0RJNDFabm9OQS9mbzRScUNNSENPRDR6dFV5TmlJeWZKNUdpYkhIRGRZ"
    "SFEwaGEzQkFHTVFOTFBsTW5WMVRQWnl5bGpkc3pBQWVRbnZxemNXb0xCUVpLa29MZ0I4U29NSkRX"
    "SWdDcm91Znl0NjNkdkdMdlYvcTVUZmZ3NDEzZkpOVHQxMU1OeVFzOU9kdzBtYmRiSnVpVnlBMndW"
    "cEwwQUxuQWo1M0pFa1NCUnd0ZUxWOHRhOWdVWVJUenJxSlAvcno4em52dkN0NS9vbWY2cGR2UGk2"
    "bHpvRnhSRUhKVU5uREJKT21oTEtnQ2V4djBPQW9Zb1RFeUFnWnExRjZLTHlTZFZvNGFVZmx3R1NL"
    "Wk9NMnZmN2U3M0xGRFhkeDdrVlhzZGdYZHUzdDRVMUdrbVE0SjZpTGNXZ0NaQUlrY1I5QkFzWTZ1"
    "b3VMVExVc1NSSm9wNDdGdlIvenM1LzhuRmNmL1Nucy9sUW9kak9kQktaU3cyS3ZwUEJnMGdRdmFW"
    "U2dyYk1NUnRWcmw1clZ3ZmVvcXlhWXl1SWNtTjBadGZkTGh5T2JrZlhEZzRhUU5WZ1ZLMGxlakpF"
    "eElOYWZ0SlZLZlZnV08zRGsybGZ0WFdydG04by9Wek5Dc2RGTEJnT09wdVVDQ1Nra0h2ZlZHL0w2"
    "VHo5ays1dlA2eDNmL0Q1WDN2ZzExcTA3amJsK1FlNDhJb1plNFZFTjBRc29BVU1nVWJBSnFGV3NO"
    "WGhhZEx1QlhXcllPSDBLRjkvNFI1eDYvc1U4K2NoWit0YXJEOEdPZHdXRmJHWWExODhKdVJJS1JT"
    "YnBIVFZvME9BUGpHZ3Zsb1IzZ2hqRVpDZ3RpandGMmpDeldTKysvZzR1dSs1dXJycmpqK2k2aE0v"
    "bjlsRzRIREpJTEhodmFSUDFDUHNGSUo1VzIySVRjTDZrTEhNb0NqYk50akN1UzJaeXRyLzVBci84"
    "MFg5ZzhmZlB4VUxnYnBHWlRIQkZsM2xYNmFZbEtVVlFZbjU1M2FsZHVSWnh4TGg5R1IzZWxBTWta"
    "YlVRYkYzS2FTQVd5ekRqdnNIQm95RmtEUTRZUzhsWS9aQU9zbXVDeHJITG9LdWFpVU9GRW9OaTY4"
    "OURvVlUzWE1McndHNGxLU1FtcFN4TE5KUUVWNElrUU03Qys4L0tMLy9qZHYzd25UZTUvV3ZmNTVS"
    "enJxWkxtekpyTTkvMUZBVllhMGtTU3hJMEttRG5pc21FYnJla25VeXhhWXNoNzhNSE8wcGFXY0la"
    "RjF6UHZSdlhjY2I1Ri9IQ2t6L1RmZSs4Sk1YODNzZ2VFYVFaczJ6UTRPaWpTdjJXcXREMktJSWtz"
    "ZnhheU1ET2twMTloVjU3ODllNDRkWjdPZVBjYS9ocVhsaklBODRsMkNRYW95S1BlaE5wRWszUGRB"
    "dUNXSUl2eWNzZVFRTHRMR09tazVFVXUxbmMvUkVQUGZaejNuajBwekQzbWRBcXNjVUMwRWRkVEFx"
    "S3RLdnE4SVlRK1ZlYVFwN1hMWTJITXVId2xzV1hTZlZad3dGcDZRODYyQk9WK29lakp2VWVtNFNV"
    "QTBkRHlCb2NFRWFKbUlnUTFCTWZRRHVJSjRnUGFSaDZxNDVZWTBERmppaFBlMFI5cFJQRW9HT1ky"
    "UXd4Q2QyaWo2dkZoV3pNRU1VNzJtMkxTUUxkaFUva3JkLytrTGRmZTFWdnZlOVB1UHIyNzFDbVd6"
    "Qm1GdHN5K0ZCbFlDS3habDNweUVpWnRXMThjSHkxdXlDSXdheFBLYVhGOWowNTdlUjBycnpsenpu"
    "LzNCdDQrWW1mNmN0UC9KaHl4N3NpekxOdU9tRitzZC8wS1JzME9CcFk1cGxlV2xEY2tHUWR5a0tn"
    "TmNOcDE5eXB0My90QjF4MDFSMW9zb0dQZGk5U0JFRnNSaXF6YUJDc2hmWTBsQVYwZXg3bkN0cnRE"
    "RVJ4UGtlTU1OM3VZQVdLeGIyODk5cmpQUEdiSDdMd3p2TkMwZ1gyUXJlSE1XQVM2RHNQcG8yeExa"
    "d3JLNDFETUJJUWx3OHM3TkpnL1ZFdjN6RDdzdktrRFV4NEZVSnhvS2pJMkdwbDdSb2NIQnBDMW1B"
    "Y0kxN24rSENQS0ZOUFpBNEcwSUgraktvUUJJd0tpRG15MFZGcTR0K2duUldxWXhDaVdHemg2amd0"
    "UTJJVHhCcEtsMFB3aUlGK0x3ZHkwclJOV2M2aFg3NGhULzVrbjc3NjhndDg2MC8rRlowdDV6STFz"
    "NVhGUXNselQ1SWsyS3hGYWkxSk1IRjAxQXBUclE2bGdkeDdTcTk0RmNxeXcwSjNrUzJ6NTNQZjkv"
    "NTdMci9zS3A1ODZML3FPNjg4SXZ1NnU4QzBHS1JCNkhndlY4WlN3cGRtVTYyTXBUM2U1Um13cTgx"
    "czBPRDR3VEtGaHhWY1JPTS9Wd1hFcS9DSzhVV2ovSVd2eXB1VjVRelp0dlAxbXR1L3hjMzNmWS8x"
    "V3k5azU1eGpZVytQckRPRldFOE0xNUJZRE54QjZhb3VhbVpKa296RWdpdHlFczNaUE4waFN3dmVl"
    "dXRsWG5uNkliWS84WE5ZK0ZSZ0VWeE9LNGxkeHVDam5FVVFpd2FQRDlVUXBjUzZtZmlxRnE2T0h0"
    "WCtZTVNXUzFqKy9LOHk2cmlhaHl3cTlBOFR2V29aTkNSZ1JyZlhoR2VzaWpVSjJWcHV4eU90bzNP"
    "eTYvVDhZWTUvOVVmWkFENG9tT2oxRXFNWWlaNGlJd2xCQTE1TUpHT1ZCMXNsMG94UVY0eFRON2Fi"
    "dzFQbkxBeURXVWNzczBwRlh5U1dKS21YVmNENUlqYXNNZ3lEa25TQUwvdFlIR3BLUXJlVWhiZDM4"
    "TVAvNS9ONitaMFBjUDJkMzJYemxuUHB0anM0TTROREtaeVNoYWp3YjYzZ05Pb1dXVWtJSmhwVWJ3"
    "eVpuV0d2eituM016WmNkQ2RmUCtNeU5sLzRPMzMyc1IvaFAzNUdrSGxJVEpWYkh5VXlyRVFKV1RO"
    "U0NGTkVVYU5nTkdvUDFkMWZ4bDg0UzY5bWJRSjF1S2x4ckhJcGp2YnpkN1QzZjZqMjcwaHYvMFMz"
    "ZjZ0QmdMVDZYRkxkMzB1RHdLcS9wTlk5ckFpWFNJSll3ZnRlM0pZVlJGS0N0d1JOZ1JuSU51ajV0"
    "MyticTI2OW43T3Z1cDF1YVBQbDV3VkpNa1dyblJDOHA1MGxlRitpRkZoalVFblF3S0N3aVRHV290"
    "ZGpKb05ONnpNV2Q3L0RrMC85Z3VlZStEbjV4NzhYS0VGSzBCS0NKOC9MOGY3U1lBU2lHcHJVUVBD"
    "VFNjMUtWRWRIUDlTakNUcGNZOFNNREUvc3lHMVZLL1ZIVlg1UVk3QmlTRXdWZzZhUjVOVTZaY3R5"
    "Q3VwaHphV2FaTHFxNlRrcDBYaklHdXdmcW03TytKQmxGVDVRVzhLNkE0VkI4SVJWM2lWMUJjZERE"
    "UU1keEh4RW4vemc4ekRoYU56RE5NQ0F4STNYa2pUaUVIVUVTcFNjRUVwNTQ4SC96UGIzMzlSYnYv"
    "WW5YSFQxWFJSVzZKVUZXV3VhbVZaS2J6SFE2M2xzT3lHeFFwNUhWZTdwVmtxM1crS1RGS1hGWWdE"
    "clUyWTNiZUNxdXpkenptVlg4TnhEZjZVZnZQNEVZY2Zuc1Rod2xtRFVZNEpEZktqOWp6R0xWQVBl"
    "ajRWc1ZDZlFWRG1tOGV0YUliNE5HcHdvV0VaQ0pyaURqUkZjcUxNbmxUUkpDQ0ZRT0VlYVdvclNn"
    "eGRNMmlab0FqTERsc3R2MHl0di9RYVhYZjkxUW1jejg4VVVpd1dJblNMSllpZXdMQUlTbEt5VmtD"
    "UW02cFZWYmZBK2hqUzRvczhwR3p1WVlnOHZQL003bm52NDcvanFyYWVGY2dkSUhrTXNDQU03cFpN"
    "T1lUQktzVHIyeTQ2T2RGQW5lc2YyRTVNNkNvUHMrOHI5T1BnK1lveU1WdjNoL1czdlNZYUdrRFZZ"
    "RlpONlBLTVlwRDlYcnFuWUN6MytIclZSK1o3STdUeFFvUDE5SUZNc3Z2K3EvSGIzWG4zbm5iZTQ4"
    "Zlp2c08yOHk1QTBZYzlDU2RMcU1KVVl5dUR3b1dRNnM2QVc3d0pUR0ZJQkVVTWVFaFlXKzVRQnNq"
    "Umg5clJ6K1A1LyszL2t0V2QveDFPUC9WTG4zbjVSS0hZU3hHR05FcndidVA0TmdzRWcxaEFNK0hx"
    "WTA5ZGsyRlJ0cnhQYXcvanhqSDBZUGZERGVSWWJOUGpEUVFYY0VtOVlKQVBSQzZZSVlreU1kUklE"
    "U1NSSjZ2cFlvSjFBcnpTMHB6Y1FncUhvQWV1MjZSVzNQY0FWZDN5UGpXZGRSazg3OVBvQm4rOGpF"
    "VU9hV2tSYkJKdVNaQ2ttZ1c2L1FJSkVUemt4aXpJeG50a3A2R3dVUHYvNEpWNTg0amU4L09TdjRZ"
    "djNCTG94bWNqbmlKZ2pIMnQ3R0RGWnFYOXB4djJoZTQ1UFZqU0VyTUZCb3c3Z3Iwc3BMWjkvbkx6"
    "dEs5YWpnSzlzZCtTWEpWa3JvUWdGdUhuWXUxMCtlblNYN3ZqMEhXNis3VjR1dmZZT1R0dDJCYnNY"
    "dS9UN09WbldwdE5xVVpaS25qdUMweWl2VVNwaWhLeVZSTkZFOGZUS0FrSkNtbTNtaWx1L3kxa1hY"
    "c1dMVC81S1gvamRqMkRuQjFLR1JUcWRoTEszV0pXQmltK2M0QVBlbXlqbk1iRkxhNG1VZU56ekYx"
    "RjUwVVl1eTNGeWhSbzBXSTU2aUJMQWcyQklNVlVuTXNhdnVqcndQQkc4UkRzVmlKNmFKTTFJYkp0"
    "KzF3QXRUci8yTnIzeDd1OXo5dVczd3JxejZMcU1mZnQ2R0F4VDdXazZtY0Y3VDVFWEJLL1lWZ3Rm"
    "YnlkR0VpQTRPcmFrbFpSMGtweW5ILzBsYjc3OE9KKzg4QWowOXdya1lBMnBLaG9zdmg2S1BOWXhh"
    "c3NuRUxKUlNGMjNXS1FxWTd4OG1RYVQwUkN5QmdlTXNWcVNTenhrazVZNW5sRHIxZFlsMnJ6dlZU"
    "SDNMVXpiRVBwZDZiMjdoMGQydktYYjMzbVdXNzc3ejltODdXSk9PZlUwRnVZOGUzZlBvZHJCSmkw"
    "c01WUEsrWUk4bENRbXdkb0VNUzJNdG9BWnZwcmJ5M1M3eFpZenJ1R2VCODdtOU5NdjRmbkhmcXBm"
    "dlBrMHZmNm5ZbHR0Zk9oajZ1enk2c1dqMmlhMjBJRzRKWUg2OVplNnRQbEkzQWFqeVJvakdWZ05H"
    "aHlQR0F6ZEcxQ0xWTDdrV3NKQzhaQ0NsekNJa1doTmQ5QlNtTzk1SU1Gc1BrY3Z2ZmwrYnZqYUQ5"
    "aDg5alhzN1FtOWhVQTdNOHgwMnVCam1OU2lFNHhKc08wMnFUcENDSlNsaWJwakxtQ2xZTXY2Tmkx"
    "YjhNRmJyL0R3Q3cveC9HTS9oWDJmQ0c0aGxoVkpBdlNLUWZTV3dESngvV01ONDF5c1Rpd3dBMEtt"
    "MWU5TGExYldoR3preHo5WW00OVhOSVNzd1FGaHJIQXNPdlpkNnZuSDIzT25FNzdXOFhDVjVBK1NF"
    "N3E3QUlza2JYVHZ2SHo0OU9kOCtNVTdldVBkMytXMlc3L0R1blhuWTZaYUxPWTJKaE9ZU25Jc0ZS"
    "S3hxRHJ5SWhaaHQ3UXdpYkIrdzBibTV1ZjVmRmVmVFRPYnVmekc3M0xxYVJmdy9CTS81cFZuZjZG"
    "KzU1c1NkZFVjSm9WVzFvSXl3YnNVaitJcHhnOUFaWGtXNVNCZ1krZzFhMkk0R3B3UUdOemZCc1ZR"
    "S3g5S1ZjODJ0WUc4S3BKQkFtaEt2MnNodEdCNkUyZGNjTFhlOXZVZmNObXQzMkxSYnVEVFBZNHlK"
    "TFRTaEtMMEdCY2dLRDRvVHNIWWxEU3pwQkxqMEdLZ2VtQTZDNnh2QytYQ1I3ejV4bE04OGJzZjgv"
    "a0xqd2hwUDNyWEtRRWhrd1F5UlFzM2xLUllTbmhHRCs5WTdOZ3VJV1NUaU5aUXExTHJaVVlqWHh1"
    "c2dJYVFOZGcvVkkvVGFNbU1RU0RxNFBQdyszR0JPdlc3L2d5amVRR3hONTFCVWRSWlV3RkxRSHlK"
    "aU9Cc1Nmam9SWG51UDc3SCs4KzlvUGQ5NnkrNStNcHZvS1RzWENnb2s0U3k5Q1F0SVUwenJDaUpF"
    "MFFOU1lnMThycnpPVm5Td21qQ252bkFva21ZT2VNYWJ2K2owN2pvK3R2NDVZLy9yUzdzZUJOMmZD"
    "REJkK21MSlZVQlNxSmtaRW1vQkI2SDdSOHBNQ3pRbEdacWNFS2lkdStPOUM1S3dCQVFQSVpBYW1P"
    "MnMxT3c2VFJlcDhEUE1uM1JEWHJaZFhkeTg5M2ZKcG5kd2x5WXBwc3I3YlROVkNLVURubzlZYWFW"
    "a2RyNG9peDlJQzg4L1R6UU5RbUpNYlRJbVcwck0xbWYzWisvdy9PUC81am5IdmtwN05vdXBCcUxW"
    "eG9RYjlDK295Qm1VU2FWRktKM0t4M2NNWXlCOTJzbElqYitmZW44Qml1aklXUU5Wc1drQVAybGhP"
    "eDR4dEo0cWpxRHNSYWM3dWQxK25ya2JxTHhzNm9pUlI1ZDlXbk83dDgvS3ovODdDdTkvSlkzdVBY"
    "ci80UlR0NTdIbDNQemlHbWhZbkhPb3g1U2toamtyK0FMNkxSYTVMNUVqQ0h0R0p5SHVSS3k5cW1j"
    "Y3Y3Ti9QTi9mUmF2UGY5Ym5udmtKMXArOEpxb1c2U2dwQ1dDa1pKUVpZL0J5UENqaGhXSTJIQ3dz"
    "c25DYkhDOFE2aVN2eFY4VloxRENWVVdYK3lrOUFwSTJ4QkNDOTlOWVdhYm5uWE52ZHg0NXg5ejlt"
    "VTNzS0F0dXBvaVJVQ0NRQWg0YnpFQ00xTlJZN0NYTzhTWHBGWXcxcEFJbEZaSVUyVlRwb1NGVDNu"
    "KzJjZDQ0c0Yvb1B2MnM0TE9neW1nWDBRQ1VwVVRzUktOU05CS2pzZHp1RXI2L2tGUWo0TFVHSkN5"
    "TlR4a0RmWWZoMHpJR3AyeEV4dExzeXpyQjAxVjhaV3c2ckoxUm5wUVk5ZHZOTWJnTUEyYUhjcjlN"
    "Um9UREtPRVpyeGxxbFd3Zi9XakdaYkdKTk1VTGFBd2k3RDM5L0xHYnovbG5mZWYwUnZ1K1NPdXVm"
    "bCtTRStoNTFMeVBBWWFKeGJTT3JUTEI5UWJqRXR3eG1NUVZLRHZTNHBnYUdVekdMT05XKzcrVjF4"
    "dzNxMDg4WnNmNnZ2UC9SSVdQNVBjTG9EcllnRXJ0UWR2ZUlyckVjcngwei8wcE5VMFR0ZnducDNv"
    "T21PSGlxT3RnM2F5bzA1dE1RSU9oOWJGcnhHOENtSmI5UHNXWkpiMldWZnFUZmY4Q2RmYzhRRHBo"
    "alA1Y2wrSk15MGtnWllhVFBCWUg4TURzQzFJWXZLeVNSTk1hdkd1cENpNzJDeGxxbTFwU1kvUDMz"
    "dUtGeDc3TWU4OSt4RE1meUVrT1pSZHBIUnhoRlJORlNsbW95ZGI2NTVkZFFCTHd5V080ZXM5cVdT"
    "ZTl4NVJYUll6Vm9ldUhHMzdzUmFPdGZQZGVNZ2FIQlJFQktIT29xa0lsaTVmWnZtS0hIT2RwcnBK"
    "dFJUcmFBelpFR0hRbS9XVmh5dUdwWFF3V0l4MTlMVUhZWUZ5K3g1NStzSGQrdjdiTC9HMSsvOEZt"
    "N1plenNiMUc5bTNBSG51MEtrRW04UWhrTXhXQmxzRVRFQ01raHFMSzVYRmVVZmJUdlBWemo3VHN4"
    "Znh3UGYvMTd4OThTVTg4dHUvMW56N0MwSmJVRi9naTk3Z09CSkw3SUhIRUpwSzFISDU0UnhqbDZC"
    "Qmc0T0NUU0M0ZU04RDhjRVVDMlJncDFIZmh2V242d1ZYMzhITmQzK1gweSs0bWtXZnNXUG5BcVZw"
    "eCtkWVFTMmtxU1ZOTEZwNTE0S0JiaEcvbGQ2aG9jL3NkTVowVzlqeDJkdTg5dnJqUFB2cmZ3ODcz"
    "eFhLTGxDUUlJUVF5VmhtTEVYUUtwcHRhVmpCOFlsYTVIVllPc2xVcEtZaXdyWHgvQU9Rc1JNUkRT"
    "RnJjRUFZN1NVdGRVa1BDTmdLOFFYSUJHWndsREZzcFZreUhaK0wycUdMclBJMGVWSnlZc3lLQ1k3"
    "TWhsaW15ZVhvOW1mbHEwL2U1ZTgrK2tDdnZlbCticnpqZTJ6YmVoRjd1ckIzc1l0cHBjeXNUOW03"
    "SjI0eWFJa3ZDcXlBdFNtSldpQkJIS1JKbTlKNzFIZ3V1Zjdybkg3QitUejk5Qy8xcmNkL1J0anhr"
    "ZGkwZzJyQXV4N09lNHdKSkVrVWtZV3EyWFVTN0tUUTJtUHNtalJvc0Y4UTZMdXFMMk9KdVM5S1ZZ"
    "NXNIYmhaV3VmZHFIZC84NTl5elMzZklEY2R2cHBmaEN3ajZ3aWgzMmM2U1hFdTRCVktUZkFvNmtz"
    "c0hwTllwbG9admRKanM0Uk9Ob3RmL0pKM1gzNlJseC81TVo4Ky9WUEI3Z0I2WUlVc3lTRDNnK2ZK"
    "aFZyeWRVS01wOVlKTnNkUGZPZEFjWCtrbHFXcWpIdm1CeVgwVG95UWxqODBHa0xXWUZWTWVxaEVC"
    "Q01HVVJuTWp4Nnp3UUxqT2pYVmI4Y2lsdk9URUdVbEpzMWRKaWNCTGc2T2dDOUl4TkZLd1Nzb0pa"
    "NEZpZytmbFdkMmY2bGZmZm9CMTkvK2JjNjc3RVk2bXpleHIxdXdkMWVYcERXTFNOUkJDdDRTU29m"
    "UEF3WkxJaEtWK1FXYzgzanZjRW1IcVZNdTRabzdaemp6N010NDZWZC9wN3ZlZlZuSXUyQmEyQmI0"
    "M2h3aGxCampocVhqcXVUTDVjcm1rL1RLR2pRNE5qRTJaQ1p4T0RHVUpjRkQwdTdnY2dFL1RYcnFS"
    "WHJPNVhkeTk3Zi9rblREMmV5VFdlYTZVUGdXcVJkUzQwbU5vR1VmaXlFekZtTTFlc3NRMGlRbHl4"
    "TG1GaGVZbmNtWWFsdDJmdjQreno3OGo3eisrTS9oODk4TDdJRXNqN0k0aFZMbWVaUzZxWVJwbzdj"
    "OTRCa1pvcXpKbU1aaHpJamo1L21MOGtiUlErYTlqME93STVuMjlWUTVEclB0andFMGhLekJBV0Uw"
    "UGt3cVJkV2xYR3RzbVdPVWlBR0R0UE5JU2NhTjR0RDN0NExIRElDQVNSMGhPUEFCNXlCeGRibDFN"
    "TkxGdG9YKzNEdnk0Wk9mOC9IMlYvU0dPNzdEZGJkOWswMWJ6cVZsTGZ2NisraDdRV2pSc3Uyb1Ur"
    "YUp3NDBKSUo1Q0N5UU5KSzAyQzJYQjNsMmVySDArRjE5eklkczJuOHNiTHp5cXp6MzFPL2g4Tzc2"
    "L0tHUVdRcGZnRmpFNDZpaVdXaEZEajBGUFpZTUdCNEpvVnd3a2JhQU5wZUx5RnJRMnNmWEM2L1c2"
    "T3g3Z3dtdnVaZXJVYy9oa1Y4bmNYTUhVVE1iTVRKditRa20vMTZQVFNpbTlJVXN0clFSU0tRZ2Fj"
    "SGlDdGlpRFo4dVdHUlozZjhJN0x6N0xpNC8vZ28rZS81MlE3NEZNYVdjWi9lNWliRTh0ajRORlRJ"
    "cXFVdWhJc09rb0JsemxPUFVoaldUYUQzOGFrckd4T0xLR2xSMFFHa0xXNElBd1NyU01HSHlsaEQz"
    "dUlWc2VBRG9JTmp2R1VDVTdBYU9tSTR4OHJ5VWNKd3hwU2lDRU1oNnZOWmhROXhiajBxcFE5aGFy"
    "cU9PQS8veDFlZWJudTNUN3U2OXg4KzNmNU5Kcjc0TDJPdVp5Uzk3UHlRdXdTUWN4SUNhV2haSEVJ"
    "cVM0SXNmN1FKcE9NOVhlU0ZuQVoxL3U0NXl6cnVmbXpXZHgrbm5YOHNLVHYrYlQxNTVXNWo0VENM"
    "RVlmT2doVWc1YUxrWUlhbVBSZDFXT3A5NTVnNU1iNDZFU0lHSUp2UUMwZ1E3SjF2UDBxaHZ1NC9y"
    "YjcyZnpXWmZSTTFOODhPVmUwdWtOYkpxTjhqWGRic0JnYUdYcjR2T1FDbUtVMHVWNExiQldhTGRi"
    "aUNnaExMQnIrMGU4OHNTdmVQbXhIMUY4L3JhZ0MyUXRDTUhSWDhpeFJyREdSR21MRUd0bU9pMkdY"
    "akV4QTUyMFFYbW5TajRIb3UwNUhrblpVa0pXWXpTTTVWanVqQityYUFoWmcvMkRNRWFvUmduWXNv"
    "TGpjRng0eUlEeEVja1JMN3NabjhYU0dwR0tpZklTZzJEaUFFYWlDei9Fb1Z3bGtKZ1VIMkpOU3BN"
    "cGZ2NWorZkxGTC9qTjUyL3EyNjgvdzAzZitGL1EybkFlTTdPemRQdXc2QXFRRkxWQzRhR1ZRTDl2"
    "c0xaTk83T1lBTDBGaHduQ1ZHczlIMzYrRjJ0Ym5IYlJ6ZnpwQlpmeTFvdFg4ZWd2ZjZpOTdhOUly"
    "T1VTcTVFYjhURUpveTZ4WENsc0g1ZHZnd1luUGFKQ3ZHRFRkZmd3eGRZTHI5UGI3LzhuWEhEVjNm"
    "VHNOSjh1QmtJYW1Ob3dReStmcHo5WGtwcUV0cDJPZENpQU00QVBNYzVMVTJ5U3NXSEcwazVoOGF1"
    "UDJmSFJxL3ppYi84dGV6OTZWY2gza1NZRlJqeEYzZ2Nnc1lMM1V3UXZSQVcwRXEwektHc2gycExx"
    "ZzFSa3pHTUpneGZ2YUlmd1dFZTA1VEl4Um5pU1VuK0RBMGREeUU1aXlDcmZKa0pyRld4THJVZ2pK"
    "SU5JcS9vWk5BSmlhdTlMOVNjam5oaXQvVEptVGRtRlB6UkduZXlUSE81MXhGV3RjMlJzSkhJYXdL"
    "dUMrcXAwUzdUS29Vci9VbGZpWFZsRkg1ZjBQbjlUM3ZyOEU3YS8rNWxlZitmM3VPcUdPMmkxTjVJ"
    "SFM4aG1DRGJEQTEwSGFXWXdHbnY0TnNCVUs4RXFGQjZtTjJ3QWdZV3lTeW16WEhIekE1eC8wZVc4"
    "K09qUDlabmYvUVNkKzFTOGRFRWNWaHhvM1NldlJENEdCMXRmMnhvVGlwT1BMcUJtMlhJTlRrS005"
    "MXBXbkxYQ0l1UHFEN1VuYWFsWTh3QUdKS25vVEFMU2dkWnBldE05MytPbXU3NUxlL001N0NsYTlQ"
    "SUVieE9jQzVTTFBWcUpwZFd5TVJzekJFUXNLbEE2U0pPWUFDUEcwRW9DVmd0MmZQSUJ6L3o2di9M"
    "cWIvNE95cjBpNVY0UytvZ3JjYlZnaklVUUZJTWhZQUdQR0lPMUlTcWlCV0tTZ1lTUloyWDFjM0c4"
    "WWREaDF1SDNpVWQxck5lR09vWncxQWxaa3hxN09vNmt6bHVzdFd0cWN4Smppd1l4K0lyb3lLQ2RX"
    "QkJCSllrNjJNRlFLZ05KSFZPVHNjRi9BVUpCMER6V2NOTUFvYXpyRUJGQzNZMGM3T0hvWUpMOVlQ"
    "VVdqYTRTeWtuelI3S3FsbTZ0TG5hTUFmYlMzLzViZWZMelYvanlyVHYxaHEvOWdLMlgzTW9jSmJ0"
    "emgwbW1ZcVdBSGdUdjZSaExZa0hMbU9hZnByRFE3NUpOdFNEcnNPZ3N4bVJzT09zVWJyaC9HK2Rl"
    "Y2h1Ly9mRmY2Yzd0cnhKNlgwcVFMc2FXZU4rTDBTdUQ5NFRCSm0xc0FGK1dTRFhrYW9ndkZ5OGpM"
    "MHlvWHBxMmRvVldaV29hbkhTUUpkUFJXVG9lZlZtanZsUHF6azZ0b1JlOVJDWjJXRVNxanNQSXBo"
    "WEVKQVNkaHRDQm1kTjA0M2xYY3U4Ly9WOHhmY281K0tsTjdPd0grZ1VZc1dRbUlWTklUQnZYajV1"
    "MGxhT3FWd1l3U3F0andPZFlYN0N1QlZyczVQVm5IdUtKWC84ZGkyKzlKR2dQSzRxVkV0VmhsR2tn"
    "bWpNTTRCZUp3Zm1LQmhjZjcyWG5ZK2hKcjRWcmRXUmJ4enBxempYNkxxcExKMFdSN0ZyeW90WWpx"
    "MnFKVmdTdHlzNFVPUHp2KytPZFB5eDlQeDkxUXRiZ1dNQ0k2Unk1dndNQk8yWmRUQlU3RUljTEFs"
    "SERSK3B3SklnZTdWRE5sVkE5TUNORGV6b0llVCtDeDNQb09IeVBlVmd5SGY0dU9HYVNRSy80bVBl"
    "ZSs1bDgrc1ZIZXRYZEgzSDFIUTl3NXFaejJiWFFZMzZ1cERNMVE3dHRZNC9iUTlhSzA5dzVacVk2"
    "a0FpbEI2Y3ArL3BDR1dCNjZqUk91V2lLLytYLy9oSWUvdmwvNXVtSC9sNzkzby9FYXgrVFdRZzU2"
    "b3NvWEthQ3ovdUVLaitzbGJRZ09QS1ExMkV2eTA5TTNTcytiT2Vwd1lrQ1dlUGhHYjJGdkVLYUNs"
    "WXNSZW1xTjMrSXRjS0p0NmV4Rms4YlY2YWdNN0RoTEwzcG51OXh4d04vemk2N2lUeVpwU2dER2h5"
    "bVpXalpEQ3ZnSExnY3NpdytmVVVSaTR5M1VxSFVrdDdDUEdkdW1hYWxKWjl2ZjUzbkh2OHBiei8z"
    "YTlpOVhVaExNcVBRYzNISW43b1lVNlZIT0pDUUNSVTdtM0NBQTRSbHM0K1hZY3Fsa0pFaHkyRUdm"
    "V1NuK3pkTWVXemIvYU9OaHBBMTJEOVV3ZXAxTUdkUVJ5Q05rZy9FK294U0M5TElvRmNVWFRscXFs"
    "aW1LZ05SeldFa1BNY3ZGTU84VTVBVWNQUS9mVnVlL2NmL1NiZS8vVHJYMy8xdExycjJkamEwcDlu"
    "Ym5hZm5FbHJaRkFaaHZ0c2pFOHU2bVl5aThEZ1hTTVdRSkJibmxTSjMyRmJDelBSNnVzNXcyL2Yr"
    "R2VkZmVRVlBQZnhqZmYrWjMwb285b0pKSVhUald3cFBZZ1ZySVpTT3JuUFY5YWxjQ3JVUjFXcVlV"
    "d01TZzJPaTlFbkR5azVPMUc2dUpTUzlSaGhiZE9tTE9BYTdxNEhDeGZFOWE0U3BMQ0Y0UjE1VTRx"
    "eGlLV21EYjBHMm1ZdHVmMEJ2di9lUDJIcm01ZVN5bm83TUVBcklpejZJUTVLRVlGT0NDcHBBMW9a"
    "ZURsWWNyU25GRlRtOWJzNTBhNFpUdDI1aGZ1Zjd2UHJpd3p6MStNL0kzMzlSQ1B0aXFuUndGUDJD"
    "VktxWXl5cWpYQWRCQ3ljUDZzNzJhS21rV3RabytIdGwrdXVFTHByU1NRZURocEExSUJvWXUrWlNk"
    "YnB6Q0ZIdVVOV2o0b0RvcGxZTUlvb3FtS0NvQ0JKaWtEdTIxdCtwTW5BR2lkOG5PZElrRG1NbVlN"
    "UVRGaitWcjU3L0JZL3Mra1IzZmZJT045ejdYVTVadHhWbk11WVdGeERKT0hWckIzV3dkM2VQVHRa"
    "QnF4ZGEwakprbVpBN1E3Zkk2VG5GaUpMWmFUWmZlQlBmM0h3NnZ6LzNFbjMxcVFmWi9mNmJBcFoy"
    "VzNIRlByd3Y4VldsNHdIQlNwS1k2bG1wSzBWQ1ZsWlpZaEZCbXRUMmt4bVR2V0YxV2E3aDUrRUsx"
    "YlMreVV3TW1NQURQcEQzQ2lDK21HeG5IWXU5QUxLZTZRdXUwT3Z2ZW9EcmI3bWZxUTFuc3RDRGJs"
    "K2lZSEl3WkNhQnpLQUNQZGZGMkRaWlp1azVhSGNnbElIdTNCNW1XZ21uYnBtaXV6alA5dGRmNHFt"
    "SC80NlAzbm9hZG4wc3lEeDBET1FGbEdXc2V1RkRGZFJCRlJzNlRQQTVxYkFrWTM0MDQzVkkySTVD"
    "dTA0d05JVHNwTWZxcGFZbkNzTnFMQWFpNmxFOGlCSWtqYUZpQ2hwaXNIaWdEcGt5R0UycWlDUWR5"
    "SzVLNVY4N2FVbVpNSWlWSVY4Z3NJQ1JCREVGM2UzUHlyTWZ2c1lYSC85ZXI3amxhMXgrNDcyc1Ar"
    "VlU1aFk5QzR0ZGdqY2thVXFTQVpyaVNvL3ZGNUFKcVRGb2twQUh4N3FONjlpNWM1NDlpeVZiTjV6"
    "UGRWL2J5clp6cnVTbFIzK3RienozTy9xTEh3bTBzVW1DOXoyb1ltMDhnT3NEbldxWWVWSWxnd1lu"
    "TTJyZmFTUXB3OEwxTU9vQlgvS1dYdnF3ZTRmSkV0TEU0UEs4V2lTbG9FWG90WkF0NStnbE45ekR0"
    "WGM4d0xZTHJxWTBVM3l5dTRjUENSdlhyYVBjNjBoUXhHYVFRSWtTNkVGU1FLdE5ZZ1ZYZ3ZHV2pk"
    "TWJXSjhGRnZaOHhBdFAvNElYbi9ndCtRZHZDSkpEVWdKOTZIWkJmVXhNMGpvQ1ZJY2psQ0tvVkNT"
    "eVFZUERqSWFRTmFpd25CYkZpS0xLOEZTeFlHWXN0VmtKRXFnbFlqMktxYnhnVGd4ZUJRMlZkeVd1"
    "UVczaVpQRDlKT3h0RGxERm54aERZaTIrS0JFdHlVVHhlSXFROC9GVHY1Q1AzMzFOUC8zd1RXNjU3"
    "NC9aZE1aRitGTHBoNFNwOVczbTkwRXFrS1NXc2loeGhjT21CcE1rV0pPd2MxZEpaMllXOWJOOE1U"
    "ZkhEQm1ubkg4VHQ4K2V5ZGF6TCtYcGgvNnJkbmU4TGI3WUF3SW1LL0dEV0I1aUJnR3cxSU42MHBM"
    "b0JtT29TVmsxbUkzQnNDUWNmd2xHN2h3TllBMGhMOGdWT3EwWnZET1VQb0hXRnFaT1BVL3YrdTVm"
    "Y05hVnQ5TFpkQmFmTHpwQ1VHYldiU0U0MkxGbmtRMmRhZkl5VVBvQXBhQVdFcHVCOFFSWE10M0tJ"
    "QVRXelZvNkJENzQvVE04OHV1LzRlTlhIb0wrRGtFOXhpcmlDN3lQbW9GWkdqdVNJVHFNcWVQMGE1"
    "WDZWUS92Uk1WbzhQeUlCdG00T093ZnVsRW5IaHBDMW1BRlNtVEdQdm54M01Mb0pUT0tpcWw4MVpG"
    "NGVhMjB1RkM4V3J3YXdNYThRNUdZZ2FneGcrOWtzMm5Mb05Xb1lCbHdHcXI0aTVReWVCSVJwbHFH"
    "TW5RcGQ3d2xyLzdrTXo1OTkzVzkvZjUvd2xXM2ZRdWZUdkh4bDNPVVlZWWdoZ1RReENEZTQ3MG4r"
    "RGhrYkVsWTJGZVFKQmxKdG82ZUsvaHN3VEd6L253dXUrczB6cmpvTXA1NzlDZjYxcE8vZ3Q1bkVz"
    "SWltSG5FZXpJTDNqa1VWMGtOeUlDbkRjVjBUL3FyMkdBTW8xbkVrMzRmZis1VFVad29ZanYwZlNz"
    "V0ExKzNUYSs4N2R0Y2YvZDNtTjEyTVYxdDg4V0NFRXliZGp1aG40UExlMlJaUWtrTTFIYzRDSUlZ"
    "d1pKaVFvSU5pczhMTm5TRTdwN3RQUFgwcjNqeDhSL1QvZmhWd2U4RjdjWGhOeDlJVENCTm9TempI"
    "MVRQNXFCdm9vTjd2WmE4V1o3eGNtSmlMTXV5K3F0RFY0YUpYbkhadXJoNC9hL0JnYUVoWkNjeEJz"
    "V21SN0ZhSEthRXdWOGR2S2xxSWltclBDaGE2U01vNEJTQ1ZuM295Z3JYRDJsWW1wMTVNa0xBRjlX"
    "cGtlZ3djSU1UVW1COGpoS1lTanYwbVdmM0cwL0lUejcrU045OC9UVnV2UHM3bkhIaERTemtoc1cr"
    "a25lN29BRnJMYUlHWXl5SnNSaTFHQk9IWEx5QzB3eHZNZ29QZS9zbEc3WmN4RGYvN0Y5ejJUVTM4"
    "Zmh2ZnFnN1h2bWRvR0RTRXUrN1VBM1hHTnlJcDRDVHowUFFZQ0tXU3NRTTc1SGwyY1gxTFRNYzVv"
    "U3lWTEwyREhtUmdIYlljTWt0ZXZzMy81d0xyNzZUMEQ2RkwrWnpKR3ZoTUZGSngwTWlrQ1FaeHNC"
    "Q3Y0ZE5FMUtiUk5rRklGRWxGU0dUd093VWZQajdaM2ppNGYvQ3g4LzhRaWgyZ3MyeG1jZjN5MGdi"
    "RlZ4VnJreE5ESGNOQ3VWZ1ZMS09pWXVhaWthSHgzS3krZmRyTCtFa3BmNm1WTktoNDRnVHNyVlNZ"
    "WTkzSFpGakhmdDNma05GcW9aWUZxd2JnRFMrNUNVb1dacFFlaE1KaEdaRGNsVjNvaW9sYmFlVk1H"
    "eHdrQnB3WUJKSXJTSFBReFVJZXVRZTRtUDUvaHJWYW9yNnNmV3J5dUR4S0VvSytMSkhLMUdLUlBC"
    "em44aDd2L2t2N1Bqb1BiM2lscTl6M1oxL3pMU2RwbWdyaXoxSDRWTFMxZ3lLcGN3ZG1ZV1drUmpM"
    "RjBBdFNCSVZOSngyNkpJZ1pKeDkyVjJjc2UwQzNuejJCbjN5NFIvUi8reE53U1lrYVlFclkyeFpZ"
    "c0Q3cURsbnJTRjQ4RXRUL2h1Y05LaUNHT3JhRDRPa3l6cjRxcGF0VUkxRGdJYnEzakh4ZTZrZzZS"
    "UjVZVEFiejlGcmJ2c09WOTMyUFRhY2NTbnpmb3JGQlFoTVlkWFFzbkhiaVVUdE1tOE0vYktnTkI0"
    "dlFxcUdVSlMwSldIanVwUlVsWVhkbi9LTGgzN0lXNjgrU1AvRDV3WG1TS1lONGdwY3R4aVFRbVVr"
    "a1VVajZSdHFyQ1ZqSFZTcFBYd2pJNWZIcm9VNVBCak5zcXhQVEFoaFVHQWNqZkpHeGd6ckdzZE0v"
    "RERlNFI0dGhkSUFXUDUrYWp4a0RWYUVJR1RTd2x1SDl5V29JcUlraVNVa2h0U2tXQk1OcTQvMXRR"
    "Y3g2bUxyQjFTcEkyUk5HbC9pSVlDckZXVlBkR3UyQ21KYS84aVhBVVpVOG0yQzh3NWNQMHBLU2dE"
    "dm1YdnpTWG55dmRmMXpkZGU1TWE3djgxbFY5MktsWlJkOHpuR2Q4Z3lpL1VKM3NYVG55YVFadEIx"
    "U25leFJOT1VxU2xEYjBGSjJ4MUNNczI2cmV1NCtiNHRuSEhXeFR6NytNLzE3UmNmd2hVN0pib2tQ"
    "RmlQTFJ6cVFWMWdWSTZwd2NtSmV2ZzZha3FQM3dsQ0pQQTFBcFVLanFhSWpXcjd3YzV3empXMzZ2"
    "VjNmcGR6TDdzZG5UcVRQWG1MK1I0VURxYW1ET284NGdQdFRvb3hrQmNCRndJbVNXbW5MZks4UjVu"
    "blRLV0dUVk9DelhmejZ2TVA4K1FqUDJIZjIwK0IyeW13QUpMakZzS2dFSGlhV1ByT3c1Qm5ES1U4"
    "S21ua01hWldxL1RUM1Blak9DNUs1QjBuYUFoWmcxVlJha2x3cm9xL3IzdEVrUmdvZ1g3dVVSSlFp"
    "WEZNZGV5M2hCZ1FMcDY2Zk5Mb1ErdFA2dlRLQ2pKK0NvU0FHV1M5R2dLRzNBdVFEbkxLMHdSUzQv"
    "REZYdkppbit4OTVlZjg1b3ZmNnlmdjNzZDFkM3lIMDA2OWpOMkxqdmtGVDZmZGlRcmx4TXpZVUFh"
    "bUUyRnFOcVVmQW1XdlpOMTBpOHdLdlZ6cExnWTJURzNsM0t1L3lkU1dzem5ueXB0NDVPRy8xL3pU"
    "MTRUK0xwd3BTYk9BNUQweURSaGo2UG93TWQrc050SWhOQjYwa3dGMStNUEFzVlI5U0Z1V3ZPOEJn"
    "MG5iQkc5eFFVQlMybHUyNlYzZitXL1lkdUYxYkQzM2NuTFdzWFBCMEMrVk5Ha3gxWWIrd2dMclox"
    "cE1UNldFRUZqb0YzZ1ZTRnFZQlBKdVFBdlB4dWtXNjFxQno5NS9odWNmL1JIdnZmWVE3UHBROEl1"
    "WXhKQ1M0ZktZSFI3OXc1QjdQMWF0WWpCZGNVeis1TDZYZFNSUXJCNnlIQzJkMU9EUTBSQ3lCc3N4"
    "R0Q2THNHTHh4cVBHa3RwYXBUa1dyRjQzbFE2OFh0NUZvaFcwd0ljQzFTNkVQbWdPdUhFU05oQ1ZQ"
    "Tmw3VnNsQTdYdFkwSHlrZ0RrbXBuMEJsRGxsdVlnU21KWW9iN0hnSFh5K0tMLy8xUmQ4OGNsMnZl"
    "clc3M0gycGJjd3ZmNFU4cnpFbFI1SkxUWXhXQW1Vb1VSTHlCSkxwNU5TNWdYZXBLZ3hxTW5ZMTRl"
    "ZVQ1Zys3WEt1Ty9OY3RwNS9NVTgvOFZOOTU2bGZ3Njd0VW9ZdTFrNFR0S0QwK1lxdnFJR3hibkRp"
    "WXFtaVJTVVZNUmkyRXNoekQ3WUY2UXpCQ1dnTHB0ZnBGVGZld3RXMzNNczVsOStCYjIxazNtWHNY"
    "UWprVGtpekZrYWdMRHdiMTAyRDc5TmJXQVJqYUtWdGpMSDBTcVhvZXRwQldEODdSZWgveFhOUC9Z"
    "WW5ILzdQK08wdkNPd0dLYkNwWUVxRDh3VlNQV0ZwbXFFVTlBZVpLUlVKMCtFVEdEK1BGbm9LZzV6"
    "d3V0WklnL0ZoekFhSGpvYVFOUmpIQkV1VEpBa0JLQ1hnbk1PWERrMENSZ01oWDhRNVIxbG85SjRC"
    "SmxYU1ZHaVpRQ0lGR0EvcW9HU01rRFVaZXF1aGVoa0k0S3JoM1pFUTZyd3FaRzd4YUthRXdySDM1"
    "UWZsMFk4KzFJdHZlNHVyYnZvYVcwNjdnR3htSFhQZEhtVVpTTE9NTkxVNDUxRHZTR3dDSm5xeGpE"
    "RzBPakYrcHV0Z3NhdWthY1lwNTl6STF6ZWN6b1VYWE12emovMWN2M3JoRWZIbFBucVNZTVNBT2tU"
    "Y3hGaTlZemwrcjhGaHhwTDRvSGpsVTB6V0p0Q0JJZ1ZwazV4N3VkNXl4OWU0L3FZNzJiVHRRcjdj"
    "VjVEM1VrSkk0eENrclpLRFBFaUluclhTTzhRb1dTSW9KYTdmSTAweXRzeDJXQWU4Ky9xTFBQdjBm"
    "K0g5VjM0QmMyOExzaGpmYkwxWUFKeEswTlZVbVgrNUs0Y2RDU0ZtMDlRRndBZTM3Rkl5TnV4NmpG"
    "Y2dPRGxSZThBYlFuWjQwUkN5Qm12Q2U0OVRYMm43ZUl5RnJKVWltb0F2a2N5Z2JZTks5T1E0TGZG"
    "YWtQZyt2dXlTR3FWMERDeVpGVUFOUVUyVlBYQXlEd1c0Z1ZVZmxlZ05nLytyYzZNZ2FZemJDNlhE"
    "ZWNXYXFFRldGam1JUTlvcHV2dE5lZnRuSC9QWis2L3FEWGZjeitYWDNzSG05V2NRN0F4NzUvdVVQ"
    "dERwekFBdzMrMHpNOTNHT1NoS3grSkN3SW9oU1JNUVE3OFVGbmYwMlRoek90ZmMvRjNPM0hZQno1"
    "NStqcjcyek1PNHI5Nlg0UGNoU1k0RTN4Q3lreFpEVDlKb0lwQ0lKVWlDa2tGcFlkM3BldjcxOTNE"
    "REhkL2lqUE92d3BzcFB0d1pTTnFiS0p4R0FrWWRZNnBZSzdTbk0zYk5MYkJoNHd6dGx0RHZ6V1BW"
    "czJYakZGWWhuL3VLNTU5NGxHY2Yrd203M24xVVNQZEM1cUVQOUdMeVFDdHA0VjMwYlJsallnakdh"
    "TkQrS0FFYkdSa1lVb3lSWjNDd2VDMlV2RktkMmhNY0k2V1RhcVgrWVRELzhITlRPdW5BMFJDeUJo"
    "TlNLa2RtSVZoclNGQktrOURwdEdtMzI1VFcwdS8zV1Q5bDhLNUhubnQ2M1I3ejgvUHNtOS9MM3Zu"
    "ZHlNSjI1dlo4SWJoOGtGNHVDa1lURk1GZ1VIVW43NmpscUNFakR2SDQrcEdzc2xNVE95UnB6Z1VL"
    "RFhHSXhXUlJpTUtYV0tCbFBkYnRwUnM4TU1mQ203K1IzMzN5aG43NDNtdmNjTmQzT2YvSzIyaE50"
    "WmpmMDhYMVBaMk9wVDNWWnFFSDFnS0pJVEVlMFRpdUxHSVJGV1puTzh6UGxiZ2ViRG45S3U3LzR5"
    "MmNmZDZsUFBub3ozWEh5dytMU2Vjd1pUR0lGYXQ3elpQUzRodWNnSmdRUXhSTHFLV29aRkFhMXA5"
    "M2hWNS8xM2U1OHVadmttMDZsMTJMaG9VOEpXc2xHQmxxRWxvYkF4NExKeFFlK2puWW1SbHlBNzJl"
    "SWw3WXVxN0RkT0o1KzlVWGVPbXhuL0hXZzM4bDZDS1NHa1NWTUc4UjJsaWplSmZUbDd6SyttWkVQ"
    "SzhpVkJLOXpNTnM1OW9UTnQ0dHFydU1BekpXMWJlTUFiTW5sMkovWFZ6Y0dETld5N0xCNFVGRHlF"
    "NXloRUhCM0FwMTNLYkVsT1VxSEI4WFBBUkhjSE9VaTUremI4OXVkdTNkeDV1ZnYwZHZmZys3ZHUx"
    "aHg2N2R6Ty9iaTNZWEllOUN1Uk9LcjdCTDVHbTAybWRVOVY2dEZNK0tFVXJWdE5ZSm43ejhRR2R0"
    "MEJ1ZVZQNW52QWY4aDRRQVJrY3pMYzI0OTEvaVNHOFlXVDdtL2xzZ3JmUkZQRXJBTzFBOExjQWtm"
    "VW9SM1B4MjJmN0kzL0h4UisvcU5iZS95M1czZllQenpqZ3ZsbC9xNW9ocGtiU2orS1ZnYUdjdFRG"
    "RHlQSys4RkJuNzVxRFZTbkhBSnp1N1RMZW11ZXpHYjdKeDYxbThmdTRGK3R3di93YnZXb0owUVF2"
    "RXVGaVRzNnFMQ2FOZWhYbzY2WHlQL0xhc1kyMG1MOFBTNVJvY01KYStTM1h5enlPekdCYWJoNEZu"
    "U1NxcEd6RmdXaUF6SUxOY2M5LzM5T3Fidjg2NWw5M0NQdGZtczUwT1RkZVR0cUwybDVTUVZEcUYz"
    "bGRDb3liR0h4b2k5OGw3bnRtMjRkVE5NNVI3UHVQSmgzN05Vdy85bklXM254U3lYWkF2b25tQ2tp"
    "SlloS1RxMEJoVUEyTGpJK01EaERCQ0lJTXVzeURWakFuSGZCSmdmMlhFUm9ZclJRUU40MmR3VE45"
    "U1I5OHRaa0pwclFhalNJNjBUdGpSN2lVM09taXJ3Y1F5MFlNQTFxRzdSdkU0QVdPaTFwUWlrQVlX"
    "ZDczUDMvNy8vcS8wQ21IUHJwMzRQWjhJb1dZTk9ueW9CYUNFMEl0OXlORUhzK3B6VmhGbmlKcEJ5"
    "cnlPVGVzd1dsWXdGSFhYZDRSNW1iRWd0WkgxcXA2dDFxV2NxbU1XdHl4ZGYyd1BoM2gvckhYL2hS"
    "R1Y2K0d3eWZEek11cWlWRkxpOVp0VENTT3JHY0E3NWYvUDNuOCt5M1ZsV1o3Z2I1OXpoYnMvQVUw"
    "QlFWQ0JBTFhXbXFHREVSbVJHVlZaS3FzNmUycHMybnJNNXNQWWpObjhEMk50WS9ObGJNcTZxNmV5"
    "cXJLNnF5b3pJNklpZ2lGSkJyVVdvQmFnQWdFQ0pQUVRMdTY5NTV3OUg4Njk3djRlQUdvR0NjSVh6"
    "UEg4K1hOeC9ZcHoxdGw3N2JXTktVZ3NPTHRBZU9zSmVYYnZEdjNncmFlNTl0YnZjOWEySzVpWm5l"
    "SHdvS1RycHlBeEdBK0R2bUtDSnpFdE1QRmpKSVd5M3JXU2QraVJNcGp2WTJmTzVNcGIvZ1Zubkhr"
    "dFR6LzhlOTM1MUIraCtrQ0N6Q04rSHFQUjZUd29WRUZRdGZYK045R1BMbFJ4aG13T2tCeE50a1JB"
    "Z2pCcTJ5UzE5UWRMejRlVCtSTCtMQkRpTVJucXFFWVBqemM4R3g0bG02QmljRzUwM0t3SmtVaFpJ"
    "RTlqZWxKbVdIWFI3WHJGdFhkeXhiWGZvMXUxMlQxdnFFS0tOVFplbWc0eTRtRVhpWXNTcHdFdjBZ"
    "QVlBUk9VMUZuV1RDVjBUTWtITHo3SDQzLzhyN3o4eUMrRi9udmtiU2dIM1RwSXA2QU9wWXFqaTQ0"
    "V1d1cHJiN0g0RzhNbWxiWGovc2Raam8xT3NiRHNmRHV4MDVYTlpUVFdKTy9vNjJsWVhLbnhGMVZV"
    "bXFpaFdjSm9JeG1MQTBaakZPdWNJL29mSWFPV1MzV2c4Y1RlZlo5N2RIQVNJVHVwMFlUblI5WVVT"
    "OE14Y1p4T3NyanE5R1hGL1BzN1pQN0E3amlaZWtlU2hMak1yZE5VU0x4d1I3VG9XTFBsU0RDN1hO"
    "Zy9XbHlOVW1ETkkwc3NnWVp3akU4ZFVqOUpoNmtVWFVZR3gzVWZTOFc2WHdhTzNqdmhJLzdlUE9p"
    "VzhGRFYwWUJxaURZWE5wUzRxaVNaV29FTGgyWFBvM2Z4czdkZTFXdHUvejZYWDNNTHE5YWNRK0pi"
    "elBjOHpublNOTWVhaEtwVUpCRTZzOUR0ai9hN0t2aVFvS0dOK0JUeFU3Uk9tZWJtSDV6Rm1Wc3Y1"
    "NW1IZnFZTGJ6NGkzZ1p5VzFEVXphSkJTYk9VRUJUdlhHemhnR0pxYzluNEZMT1VsQjIxVDh5eE8w"
    "dE04UG5ncUxSajNPdUppUTc1bmtEdzBlcUdSc2l0aXZlS3lkcFJQRisyNExTejllTHJ2c01sVjMr"
    "UHRSc3U1a0EvcC9TdDJGS055TnZTeG9wRllnR21TSFRGTDRJaUNwa1ZOSlM0Y3BIVDFxMW1jT1J0"
    "SG52eWZoNi85eC9vNzl3dXRsV1F0d0pGdDRjeE5TbWc3aUx5Y1JaUVRXVHYyRi85WStBRVp4RWZo"
    "czl3ZlMxcGQwbHpYT29Nd0VtclMvbGttQkN5a3hrQ3pjVGV5TWlHeG9kajZUMHBMWGxpQ1luZzFT"
    "SGFoMFNRVk9McVdDeE5kRXlqT3ZjWXNyU3c1UDNISDJzMnBVbmREUXNLaWFhbXdMQUx3TkhiWDcv"
    "UEtHQUVHR3h0aURaT0RSdi9vWEhFdHoyUkI0dlJIdFY2eFQvS1BBU21wdHAwZTNNZzBYcUE5OStX"
    "Si83ei80KzNYM3RKYjd6bGgxeHl4WGVZYWFmTTlTb1crd05jMmlhWnp2RUJEaXdPeURPTDBjYWRY"
    "QWpCNHF1RTRGTlVJV3RQazh5dVlPdTZWV3c0NzB4ZWVIeXJ2dkRJcnlnTzdoU3NZY1YwaThXNXcw"
    "alpJeE13bVdWUU51Mm5QU29XYmRwckxVdUJBYWhSWWs4YkgwbDJmSEJwSkhHQ1Q0ZmpYRlAxSGdj"
    "TUxzUllXYXlvOVZGa1lBSkdQY0VJYXFmeFZRNnRVM1hUK1ZkeDFhMC81TnhMcjhOblUreGJIRVRU"
    "YUF4S1JtSUVzV0FzSktZZ0dFZXZBakVaVmxMeU5NVVBGS3FDRlIzRDZ2V3p2UGpNNzNucTRWK3kr"
    "K2w3aE1GaHNDVytIK2loNU1rTVZlakhNV2VDTHc3SFdBaU5hMFJQNmlUVDU0d0pJVHZKTVI2eWJy"
    "Sjh3OStCVkZLOGVxcXFKTEdHVm1JSWVJSVBlQVEzcm50U1dPTGZNeWIxT2w3ZFFDQXVuZ3hMRjFI"
    "TlJSNkdyMnNpWDgwTEJUUU1SZkZOdG5MMDZ4THhHT1lZRS9kSXFQdDFnYW5UUzdWeFkxQ3FzZ2Vx"
    "MkN3am0wcm9EeHdNNXRuLzlIM3k4emQyNkxzdnZjeDVGMS9IcHZNdXBwTjNPRGdZVUZZS1NZWnQx"
    "YUxsNE9zZFplUE5OSFFQRm9wQTEzazZyWndWNjgvbnBoK2V3dGtYWE1MVDkvOVNkejkxbjh6Tkh5"
    "Rk5PclFrVUZZRFhPbGpBckp1dzRUeG81elZNSlZNclFHcUdZTTB4NzJKZGxyaTBMWFU2SE9DVDRh"
    "NHg4ZnRIQXphZUhFSmdNSGtHYUVxQ01IUkhBdnZ0YjdVMjRTcVEzdjlCWHJWdGQvbGlodSt4NnJU"
    "em1PdUZBNGQ2ZU50Snpyem00QWtEakVXSXdKSmhVbzBqVTViRm1NTlpXOUE2RldzbnA1aHR0MWkx"
    "NXZQOGNpdi84RDJCMzhPUjk0UWRCNFNSNXAyQ0VYQWw1YlM2ZGkyVHZCRlEwUSt0bFZSa3kyWjRK"
    "UGhhMC9JVG02TjJFZWdrV0RwaVBpTWtuK05kcXNrcUk4UkxDOG9hV3hTSGNBamNibHJxRVVCVFR1"
    "a092MmsxQlByaUVnTkM1MmF6NjdILzlESVVwckRaV3NDMW14UmFOSWt6UnZFVktzdXM0MklVZ1dQ"
    "T2M2cWVYeU0rQnBJR01ZdytqYmpXV2RmS1hrQ3J1clJQOVJEa2pidDZWbjZSUjg5L0lZODg5di9o"
    "WjJ2UDZhWDNmZ2R6cjNzSnRhc081dDVGMWlzQ2xRc0FSc0xNQnI1Q0hWQTFFUUNiSUtRdDNOS1g3"
    "RjNvV1RON0dtY2RlWDM2YXpld0p0blhhQlAzLzF6cWtQdlNsWE4wVElaZVJJb0s0Y0xzYnF6MFp5"
    "SWFFMEcwdEYzMFlEZzBFWTMxbnlwSVRsY29ueVo0RE1qWmJqL05aTGRvQVZJQ1JhU1ZvTDZGbjVB"
    "TEIreGF6anYydS9xK1ZmZXlrV1gzRWphWHN2K3c0R0ZVcEZzQmEwVXVvWEQ0REMyUWt5SlNqeWlX"
    "b3Z2YlpMZ3E0cFdHcGhhYlRIRlBsNTc5aGtldmZkbnZQZjBQUUpId1BTd3FjT1hGVlV4QjFpTVRR"
    "bGVrZU9tdVNmNEluRzhLdXBvQ0QyNlAyRmxud3hmZTBJMndVZWdUazNxc3NtOElXWkZhTkpMWUl6"
    "VThwK0V6RnBJVW5yVm9IN211Q2hiR0RPanFXZHhYWklpT1VwU2NMenJkbmpSSCtNSktzUUpKQ3Bl"
    "dEJtY1pVeWxwa3VuN2FPMDRIb0NyN0NWbXZnMlpNelV4MUh3S0ZZaHk0U3lqUHN3RWJEYXA1anZr"
    "NUNSNWkwS0xUbjQxdU55ejc2M2RjY2JMM0xKOVQ5ZzA5WXJhZVdybVM4ckttOEpTR3hYQS9WeGpO"
    "WWJGc2h6SVhnUE5zVm1LNWtySFBQOWdoVnJMdVNtSDJ6bHpETXY0TmtINzlJZFQ5d3JnOEZCQnVX"
    "QVJyK1gxQ2VaMUxVYlRZUHFlRUJTbW1SWHFLTmxjUk5xMjQ5Sm11b3pveEZtbStGaXpCQklpT2RS"
    "Q1FSd1pieUFFbkJPd1Ztd0t6ajluQ3YxN0F1dTVkcnYvQ1V5dFlhZVppd2M3dU5DaC9hMHhUbVlP"
    "d3hwTzRtRVd5czBPSUlJYWl4S2kwUU1xY0pzUzBnWmNQQzlIVHo1NEs5NTdzRmZ4N1pIcllxV2VB"
    "YmRQc0ZCS3dVdlVEbFA4SjZzbFZNT2xwNEh5MFhXa3dYNTU0ZGo3ZHZ4dE9Yby9tU2ZmMXBNQ05s"
    "SmpZVFlKOUVRMHo1MXhFbVdWdHdZRXdOV3BRK29Pc0JpdkJCOEg2aUdVVEFBNnJaSzZOZ0ZQSDRk"
    "MXdKMDBURUtONjVsVVpiZGFhYm81U3V5SnIwMXFzQ0RtQjZKUDBjdjkwdmVQNm1mRzFOZUltT090"
    "U2NpaGdMbDVhUXNIa05mS2xrU2oyR28yNUJhUUNncGk3THVGcE5BdDVSM0g3K0xBN3QzNnJZcmIy"
    "ZmI1YmV4WnROV0RwVkNZVm9FVWtKZEZtVUlXSFVrZVBMNjJBOUtRMkVzdHBXUnRSTjZEaFlPTGJM"
    "cTdKdjQxc2J6T2UrU0cvWGhQL3lVSXp1ZUVVd2Z5Y0dWaHpFU0k1eGlRSVBIYUdEOG1FbzBSU0Jv"
    "ckN5TmkyNFhiOE5JMnA5b1gzOE5vZlcxTG1ycW1tdFhMOFlxQWhWcFppbnd0WmxxQzJiUDBJMWJi"
    "K0w2bTM3RTFrdHU0djBTZWdORnRTTExXeVJpcWVyQlk3WWRyUzBVRzVkTVJrQXNZaktNc1dRVzJr"
    "R3hpNGQ1OVpWSGVPRHUvOHJoRis2UFViR2tna0ZCRWFncG9zRlZZSzBoejJKejhYSllORExCRjQ0"
    "UHFTYWNSTUkrUDB3STJVbU5waklKUmlaWGRicGlMSDBZdEU0cGFrd0pKb21Cb0FSZllaZFBpS3F4"
    "OGttYSs0S3FvR1B4ajBhTFloaHh1WVpyaldlbVlDelFkdFNxS3hBa3hPakpzSDU2akZndEh5T09H"
    "aTlpU3V4RUgwcEcyeDVHNmQzNnAwckFXaWc4aUs5VGpHTmFPMHRkOEdnY1NhcW9GdlIyYlpkbmRy"
    "L0pyamRmMGd1di9pYm5YbkV6d2pTRmFlTTBKWklrZ3hoRmdxRGxnQ3pMU1BLY1ZCSUdKYlZRRzB3"
    "NnpWeFJNZE5xY2M2VjMyUE5obk40NFlsNzlObkg3MEUvMkNtSUk1akRrVlkxYVE0Q2hncEk2Z3JZ"
    "eGl2S2pDSmx6UmZYQ1JuN1RGaXk3MktLMGd5WFlqWFJMa0FsaDNTV21iTXUwOHV1L3pNdXZPS2J0"
    "S1kyOHU2QzBqZVdrS1prTnNFaFZKVVNLaUZSeUd3ZExGY0RJVVBVUlZFL2h0ekNsSVc1ZDE3bWlY"
    "dC96Z3VQM0FXOTk0UjhBS0VFVjBiRDRoQXJQWTBtbE9ydzNxRytWa1hJUkZEK1plR2pqSjhuR3JK"
    "UGgyUVNYdnh5OFZsOTBvNzMrdWJ4NDRXUkd6c0oxWHFWV1ZjbkRxTk95bERBR2JtYXE2djRsTW9W"
    "SURGcTFwWVJweHVQZUlVUVY5NUdvMWxrb1BFN0d2bldpQmkwOHZVVUcyL1J0VnVRZXZLMURWRXpN"
    "Y3JUeU5XOGo1R3ZTZ0tZTUtyR1JHTGJGdCtRdmNhUnU5NUNjYVB1d0kwdTZrTjI4Zkw5K0ZHUEw4"
    "Y1hlWDJOU2ZEcS9kK1FNcWxKYW0yMk9WWTUxOFRTUmg3akJvTEJEZm9JSlVZTXdaVHNmL1ZldVcv"
    "SFU3ejUxcE42d1RWM2NNYTJxeWwwaW9VdTJIU2FOTWx4ZzBDbmsxRlZmYlR5Sk5iU0ZrRWNCQU5K"
    "Q3NHbWRIMUtNSWJwOVpkdzR3ODJjTmI1Vi9Mby9iL1d2WS8vWGlBalZFZUFnRWtOK0lEM0JRbGwv"
    "YjJFRkJ2MWlqV0RzRFlTeWFBVFB2WnhZSXpCV292M2Z0aFJvZjRMcUNFeFFxQ0N1bXRHcUtQWFNU"
    "YUZsaTJZM3FUblhYazcxOS94NTZ3NzgySU9kZ01INXd0c1ozcDRMWHVWdWpaRENDYW1GbjFLN0Yv"
    "cndaY1dEWjRWTXhtclpoTDJIWGlQN1M4OHhJTS8vZmRVUjNaRC83Qmd5dHBPcDdIYWlPZDJFUUtH"
    "Y3NsM2t1Tnc4VTk2dlUxOEtqOG14dmREN2RSdnJVWExZKytmWnI4TysxMHUyYzhUcG5ZOFRDSmtK"
    "empHQjR6eHdlV2o4dm1xTWZLUUp6R05GU2UzT3QxSGd0UmliaEVocUl1QzYxcTBMd1pzRWdtWnJ3"
    "UlJTOUNZOUZSQTFXQnNpcGlFZ1ZQQXhoZElIVHBycXZhR0pMQkJ3QThyNTJMRUsxaEIxUlBVSVU0"
    "Um8xZ0JreHBFSENsaFNOQml3S1NoaHJFaTBKZ1l6UUVsYUxuVVBtTzhpT0FFUlVQS2prcTZhbjJn"
    "R3QxVi9lVEdyMnlwQ1VuanlSWVpqbEZQQ0JWSXdhNkhmaWE3MzNsSkw3dnhCMXg2N1RmWnRQWmM1"
    "dnVCL3FBaXpWTXFBOFpNWVFNRUYwaEVtTEZRS1F6NmtMVGlMcTQwcDVDYzZVN09ocTNUM0RhOWxn"
    "TVhYNmwvK0llL2dmazlnbDhnVUFCZE1PRHE4OU9vVWtVNlAveWVUUk9BMUViL3FoUDhFSDZoT0JZ"
    "Ukc3bXNXL0RFU0NkeFA5b1dpRW5RUVVMbE9weHkvaTE2K1kxM2N2RlYzMGJiYTlpL0VPZ3ArQVQ2"
    "dllLWnFSWWdzUWVsZ1ZZbkdnSVArakEzdjBnbmE0SHp0SzFsZHJxRCtDTzgvZnpMUFBINFhieng2"
    "SzlKM1p3a2c4TTRkUmcxaUpOWWZVc0N4cU1TSXkyK2xqbEFqTENCcmM4SFB4eTNKdmhxWWRKUzZa"
    "TmpRc2krUm1qSTE4ZTlFQXlBR3hrSVFFeHBCWUVxVkhXeUtFR013ZG9NTlJrUThMN0NsUjVIQ21F"
    "V2FNZHFTMnZxbjZtR0pBZWJNcnRtTFVtVzAycFBrN1k3WkZrTFROMjlMaWppRkhVZTV4eVZLNm1L"
    "QVVYWnBTd0dCRGVnWERnY0NWd29STDJyeVZtb1hkNExrQjc0QVJCWGJLZ2hoTmhJT0UwVEJzVUFn"
    "aU94UW1vYXdqaGE4SVZocXZiRWhGbDJmMG1Vak9iSHVOYksxTVJzVk1uWVBEV0lSbzJkQ3FnRDdZ"
    "UDE2THN2eUxQN1A5QkR1OS9reXB2L2pQWG5Ya2srdTVLNXZxT1FCQkZJQWtoUVVqOGdNNFk4U1pq"
    "S0REM244UUpPbE1YSzR6T1l5bGR3eXFhTE9lMlVzMWc5dlpFbkgvcXR2clg5ZnFnK0VJd0hVOFZ0"
    "Yk5Ma1EzUCtwUFl1am9hK2ZxTHIvMGdzSjJMR0dMejM5WUlzVURzSVlzU1FUazB4S0J5UVl6YWNw"
    "NWRmOTMydXV2Nkg1Tk9iNlprWkRoMnE2QWRvdGR1a3FjSEtnQ3drNUlraEdDZ0M5SHVLV3NGYW1G"
    "b3hqUnRVdEZxR0ZTMG81M2Z5N01PLzRQRUhmb2I3NEdWQjVsSFhyNWRPRnBFY0Y1cjRyWUJKSUF5"
    "RzU2ZlcwZmhobGNIUXVHWkN5TDVLK0NUMkdDYzZQbTBHNjNpWUVMS3ZJVDVKbUgzNTZSSWt3ZGlV"
    "TkUzd1lxaXFPSkVISjZNSWx4am9kTEN0VlJxU3RiU20xN0ZxN1JwV3Ixbkh5dFdyV1RHN2lzN01M"
    "SG1yUTlhWndpWXBhYXROa3VaZ2t4aE5jeTYyL0NrRElZUTRTWGdYbzNHK3hGY2x3WmNFZGJpeVI2"
    "KzNxUE56aHpoeTZBQUhEdXpqMEtGRCtNV0RNTGRYNkIwaHJwVUZUSUJRNG9QSEY1NnMzWUZRRVh5"
    "Rjh5T0xqQ2JhRW5mVjhmZlhWMzJWMTZRZ2owSVRUdERsejJvRWZ2RjNNV0dzanFJbWNuVkZoS2dq"
    "czRJVGgrKytMenNmL0NXN2Q3NmpWOXp5ZlM2KzlwdWNmdm8yOXN4RFdjWkkxblJ1eVZUUW9zQ1hC"
    "V0lOZVpLaHFjV0xwZlJRT2tVRFdMWFkwT0dNYlRleitwU3plTzM4UzNuc2tWOW83NjNIQlZWSUhO"
    "Z0NQOUNZdWdyVTZXeUxrVFIrZDQyRktCTWNIODFZWUcwc2xQQmpMTFlSQ1NSWm0xSXRnMTRDclhX"
    "c3UvQjZ2ZkxtNzdIdDBsc0p5V3JtZTRaZVArRFRGbGFWb25La1dEcXRGbllRcXk5TkNxMWNTSTFR"
    "ZUVmd2tTU3RtYzF3QzRkNDljV25lT3IrbjdQdmhUOUN0VStTZkVBWTlHbEtiR0pkc0s5OTBaUjRu"
    "alkvUjc2R0RmMGErYWROeU5oWENlT2RWYjdxWStkWEVSTkNkaEpodWU0cDFzdWxwRGJISnBZZ2hz"
    "SlZPT2ZqaEM0Q2RLQXppMW14UnFlbjF6RTFzNXBWcTA5bDdaclRhSzA0bFpsVHo4RzBaMmkzMjJT"
    "dE50WmFqQ1JJWWpFMmlTdDBZOEVrVkJLalYwWGxjT3J3S09RbWl2NVZzYUpZS3lSR3lReFlVYkxF"
    "WWlUZUI0ZXJTdnI5THIxZUR4MHMwSDEvcCs3YjlSYTczMzJMUTRmMjBGODhDTDFEZ3V1QzlaUkZO"
    "NDc0d1VLU2sxdURLTGpTbzFvTFhFN1FRYjFKTTQzTHNIWDhqeklXQVJ1dmhCMVdNWVpsakR5QXBr"
    "UkJmWnowZkZVaFFKWWFTcitBMy9Xc1BQbXpYYnJ2dlpjNC84cHZzUG1pYjFLMXBxSHloS0tpOEdC"
    "Rk1La2xDSGhmZ0xGSWtwTFptSGdNWHFrOFZENWxYd1h0Rlp1NDhQb2ZzR2JUWnA1NjlHeDkrL243"
    "NGRBdVFidlJPTllvNmozZTFhbzMxYWgxdzR5bHFDYzRIcXkxaEJDRzEzMk1IcWNFRlNxdmVHZUJH"
    "ZXlwVy9YYTIzN01wZGQ5aTg2Nk14bElpd056Q3lTdEZsa2VGMmUrVWxKU3JBaStpSEtIUEJPTURi"
    "aXFpeHJIZEphU21nUUpqdTcrblR6OThHOTU3cEZmd1BzdkNlRUlKcTJReW1GcVpZRVB0WWRnS0Fn"
    "U3RhdXFBdHIwMlRWSHJaa0NGY0FrWGZrVndoTGQyRWtTSWZ1OE1TRmtYME1jUzBzMkZGZU9QYTRZ"
    "U2d5bForUU5ZWEtZV2tHeWNxMjJabFp4Nm9aeldibG1QYWV1UDRmVmF6ZVF0MVppa3c2SmJVUGE1"
    "a2dSOEVsR0taYXlMblFVRVd5d1dHdXBuQnZUckVqZEtzZWdwSWd4VkJwTlpqVkU5My9qbzBtb0ZV"
    "VkU2T1E1SWhyNzM5V3BrSHg2TlVuYm82NWs1WnB6V1hmMk5XeXJCbmkvU0c5aFAzdDJ2YTd2N1h5"
    "VnVRTjdtRCt3Q3dhTFFuY2VYRVhSMU9UWHhmVFErR0tkbUZnYUh4cHp1bS9Ta2VQUTVYZVdSaCtH"
    "cjhQVk9wMUFhaEtxVUZCVlhmSldoOEwzb0x0TGRqN3dVM2ErOExSZS9jMzNPUHVDNnpoajgxWXFt"
    "ekMzNlBHMmhjbGFnT0o5aWFvU1hBRVloQlRVRWtLQ1EwbFM0YjM1T1RxSmNPcVpWL0x0ZGV0NTQr"
    "eEwyUDdZSC9UZ2EwOUJPU2RJaGMwQ1lrdDhWUkJDbmJhZTRHUEJMOHZ0V211cHFvcWdGc3dNck5p"
    "Z204Ky9qdXR1K3hGYkw3eUZMdE1jWHZTRURQTHBHVW9QeGFDZ3Fpb3ltNUJsQ1paYWQ1cUNiY2VV"
    "cHlzODA0a3lteXU5dWZkNWYvY083dnZkUDdEMzVjZWd0MHRvbFJpdENEMkhCc2h6UTFtRm82NCtZ"
    "eFNwcS9oMDNEMjZQa2wxZVVYMUJGOUpqRWZMSnZoNG1CQ3lyeEUrck9KeU9TR0QrbEpKVWpBWkpH"
    "MWtlcld1T2ZWTU5wMTlNWnUzWE1MYTA4NWlldlZHZ3BraTJEWlZKWFNMd0tDc2NKV01LbXg4UUVN"
    "anVEY2tTWUpWUlVPZ2s4WlRMT3EyQWhLMFhxMTd2QXBWa0tHcFlJSkV3YjZ4R0NJaEU2ZW9CbHhR"
    "SEFGREZKSklVRW9zaFZsQjJacEdVb2ZGMFZweE51ZHR1SXh0Vnk1ZzNTSUgzMytIK1FPN2RlKzdy"
    "N0ZuNTJ2TTdkOE52WGxCWGF4S3FJb1RlelhYVks0QzQyU3NhWnJldE1SaStKY3dmS0VpcUdZMHBh"
    "YUN3OWFSaHdhRE1NcFNGOFVpWUVsTWlna090MytIUFBtLy9VOThjUGt0V3Q3eUF6YWVkeld6S3pZ"
    "eG9NV2lnMTRwckp6TjhRNmtxbEFmYXZ1U1dKRW5Samc0NkRLOVpnVkc0YjFEYzNSa0xSZGY4V00y"
    "bkhZaEx6MTlIMDgvL212bHlMdmkrd2ZqY1U4TStBcENRSXhCL1dSaS9qZ1FrUmdWQzRHcXFvOXhl"
    "eFg1aHN2MW10di9FVmRlZFN1dDJkT1lINlIwbmNkNWl5dWdLcFNBSjdXVzFreU9MeDBMM1FVU2s5"
    "RHB0UEVDOHg1eURjeDJabGlWT2VZLzJNRVREL3czbm43NFZ3emVmeVg2enBtQWRpc0NrT1l0eEdR"
    "TStyMjZmTG9tV1BXYU1HaHRWcXREQjdPUjBmUHdDeTEvWUlJdkMrTStaTEdnTWtiSVRnWkM5bm1u"
    "WlNlRTdFdUdqalY1bExIUjVsaTlINWMrMUZROXlwSW5pTVkzYXBKU3J2NkRpaEFrQVN4SWt3cElZ"
    "T1hwdW5MOW1XelpkaG5uYnIyVTA5YWZSOVpaaDZQRHdPVWM2UXNWQ1Y0dFRzR3J4WlBXNXZDQlJG"
    "eWMvRzA4T1JNeGlBckJ4WUZjNmdsejNDTldOU0FhTDlwTXBQWXEwMUVWbFZkVW8vQTRaRklQem9J"
    "WWkyQlFqZEwxZ0xKUWVFS1NZZFNpUGlVVnBaM04wR212QVFvMnJUaWIvSUlTOGZQTUhYcVBuVysr"
    "eU91dmJOZTMzM3daRHV3UlRGcGJmOFNlaUZLbk1LVytOWEs4MGI1dlBMNkU0U3BkeC8rMnRHcFVD"
    "Q1Bmck9hNTQ5ZndaeDJ2ZE9ubmpYLytzYlJsamZEZllLTG1UcGVlS2VPYjZrZHlzdUYrTUhoc0NK"
    "aTZDbEtrNE4xbjc1SjNkN3lnVjl6eEYxeDZ5MTh3dlg0clUwbUx2QTBMdlFEZTF3THlLTlFPdmk0"
    "Y1VXaDEyc3gxZTZTazVLMFZsRlZnZjk4emU4b0YzUGJETTlseXdTVTg4Y2d2OWEybjdvRnl2Nmgx"
    "dFNsZWhURjFiY2VTL2JqOFd4OU4yRDcyN2ovbWZQTFI3LzlKY1BSd2JzWSs4bmp2UFZaemFzYlBR"
    "VFBTLzlYSHM2bEVOVllSYTNDVmdHbVJyanlWOWVkZXFiZi81SDlrNXZTdG1IU0cvWXVlcWdxWU5J"
    "bHJOSWlXR0NHaENwNnFYNkJBMnNvUk1ReDhSWllFV3FteXFwMlRsUE84K1BRalBIYjMzN1A3cGZ1"
    "RjRuMm1wcFRlWWhFOThCS29IRlNERW5DeENJakFzQmNYdmw2NU1leXdNZjZOSjlUN3E0dkdSN0F1"
    "aWgxaTJKRmxmRUw3K3ZPMFQ0MEpJZnN5SVdNL2xXRmZTYWtudS9Hbk5ETFdFV2VyTFExTXpjS0NH"
    "YTRvN2RoRllRVUtKVlpNYWdKTVF6WkRaL00yWFgvV0JWeDAxUzNNckY3UDZwV25rNlRUbEQ2aFd5"
    "UlVQcUZ5REh0Y3FzYjNNZ3FwYURUd3RBRlhsaGhqb3IwRVRkeGxGSlZ6b1k1MFlVYzl6b2FWZm9x"
    "b0lRa2pBamI4dG1KQm9CaFVaRm1HdFlaQWlDMThUSXlxZWVmcFdBaWhqS2tORWNER1NCNkNtSlFC"
    "Z1N4Ujhud2xyWTBidVhEVDVXeSs0cnU4dDNzbkIzZS9xUzg5ZEEvZGc3c0poL2NJMGtXMUM2YkFH"
    "c2lzb1NnQ1dXckFaUFNMc3ZiOE1IVTVhdTNoMWh5WXVoZWoxTk9INEJISytPZWpEeWhMZW41K2Fo"
    "eHJtZ29mcXF3NmRzd2hMTkdqQWNQMnBGcFhvamJqYUtWZ3hVVFNxZ09tMHdIZDNnNTU1bGYvWDk1"
    "NDlSbTkrbzQvWit1VnR6T3phZ1BCQkRUSjZBK0VmcVVrU2R3QlFhTVRpckdHNlZZYlZ5bFZnTW9h"
    "U2pGVUFqMlRzdUh5Mi9udW1lZnc4dGFMZU96ZW4rbmduUmNGRkp0NlFqWFBlSkdzTnFSa1hDTUhU"
    "V2xldkt0TEUyQXFvK3V1OFdzYlBYblpUdFJ4d2owK3EzdzZxaUNNT25JMjhVeU5Wc3RqMS9reW5k"
    "L1llUVl1RWpKVFA2WVplQXNhTzVDMjBwRW5TT1dob0lMV3FhU25YNkJYMy94anJyajUrOWlwdFN3"
    "VVFyR29JQzJrbFVlU1cxL3ZSVDlnRXlFMUJoRkw1VDArRUNzcHFaaEpLbFprRllmMnZNQVREOXpG"
    "QzAvOEFmYS9JL2g1MEQ2OWhUQTZHcTdaYXlGK3IrRVhYVWEzeHNUNzQ5RGovdkxwTWZFWisyaUlO"
    "QXZRR21GVWlCVmNRbFQzMXJXeHpkeFRWK3NITkJhVXVLZ094QW80UlpaZlcxOFNQcXNQM2VkOS9r"
    "d0kyVmNCdXV6bk1URTBwbUNKeUhYSW1BSlcwdG80TlFDQ1NSSXFCZlZSbkM5ck4rcmFNeTdpelBN"
    "dTU3d0xydWIwelJkeXFLdllkSWErV3NwZTlQTkNFcVFPcEJtTkFRbmo0OStrYmpwczZ3MllYVG1O"
    "cTRpQzMxcXIwaEEwRllrWHIwUlQxMGpVb0RFdHJiT1BTMUtxVWt0R3BMNmc4VEVhVndXb3ZLQWFM"
    "UzBnVHFTcG9SNGNGSzgrQ3NqRmdoWEVRS1VHaDlJYktLWTB0TkkydHIyWmRadFBZKzJwMjdqODRw"
    "dlkrL2FMdlBMUzQvck9HOXNwRHI0bERBN2hmSUh6RlozMk5MMStEM0FZU1RDSnhia2k3cFFsVWI5"
    "NGI4UzdobFBQVWNRN2Jyd1orL2w1amt5ajkvcXcwMmtraGc3TEhsK09vNk8xS2pGNlpoVTZyVmhs"
    "bVV0QmFmck12L0c0M0xQclRYM2p0ZWU0NnRZNzJiejFDdm8reHh1REpDbGlZNVRFdVlDcXdmVUtz"
    "anloblZvY2NiY3FVQUxlRzdyN2U2eHNyZU9xbS82Q2M3ZGN5UGFIZnExUFBmZ3IvUHhld1hqYVU0"
    "Rit0eGNKUkpxQUppUHh2eld4ejJaTnRwcnZjVlJsNnZqMWQ3enhlVWtrOGsrUjR2NHdTdDE4dnNH"
    "MEVrTGg2cWNHVEpxalZZbFhaVkJGMGtzdXFMUFFYczg1MS94QWIvam1QMlBsNlpld2Y4R1IyWnpL"
    "QjBLQUpFbHBMcyttd0RGdkc3eVAvU045aUJIa2RtckljME1uTXlTOXd6ejkyTDA4OGVCdldIempH"
    "YUhhRDlvRFBLMld4ZlZEdmErVCt0c3N0VnFKWC9YWTMzTkNsYjc2aU9RcnJtUkNQU1kwaEV6SEYw"
    "S01qVGxqaTlCSnNHd3BKb1RzeTRTYXNaUlJNd0NIWVgrNWNjandCQjRSTTZNQm81QmxnS2FVbGFF"
    "aXc5b3B2RmlDQTB4Q2N0cEczWHplSlp4MzZYV2N1ZVZ5cGxadW9LZ1NEaDVSeEs2Z0xPTUFIQWlR"
    "S0dJOVFUMHUxSDVRUm1KcTFVYVBLaEdMMUpUc3lHS2RaVkJURXpHaStYdjlIZExVTFAwK01tcTVZ"
    "YlQrTzlTVmx0Rnl6TmVaQzQrU3BwSGF4S3lHWU9vVmpWTlFaNGNEZ2xpSHNRR2tqSTBHNm0xSTB6"
    "UjJDL0FHNzVWeVlCQkpNSFF3SnFOTUxPZGNkaHZicnJ5V0QvYnU0T1huSDlQWFhucUNJN3ZmZ0lY"
    "RDBodFVTTjRtTTByUm44TlVmWElnc2VCY3M4aVBjY0ZRcnhVak54c2R5OUh4cmcveGtpak9pV3Zi"
    "RURBVXBWQUZqOGVRSnBiQ0JpajN5YzdIZnNuT2w1L1U4Ni83QnBmZjhDMDJicjZJQXdzRERzMDVU"
    "RHBMYnR0NER6TjVIaGZOcmtMeFpGYXdXWTZyUEc1UWtka1dWYWtzYXNMMHVvdTQ3bHVyT1BYTTgz"
    "anlpVC9vdnBlZmtQN2lJVWd5VE12Z2V3dkFZTGdRRDM2MGw5RW13aHpKZ0craTBUWGhIUFZPSDBz"
    "WjFqcW01ZC82dzMvLytGQU1XcWVPUnpITmFtbUt1MW03S0tQT0UrZ3dKU21MZ1Z4c0hZMHV3WmRZ"
    "bXhCTVNoWEFoUnpNTEt1MlhhV1hYUGNkenQ1MkUrbk1laFo2T1pKTTBSMEVWSVRNR0N4S1FoVFMr"
    "enB0dURoUWJCby96YnVTbFcxbDlYUkM2TzFqN3IxM2VPRDNQK09kMTUrRmZXOEtMRUFHbEE0OEZK"
    "VmJFcXZVK25ZaVN6WW5HR0ZZcUhXY3YwK2lqNThjRTBMMkpTSUdnNXBERU8wdUZVWXJ5RGoyUXYy"
    "alNiZVlPcmxrZ0N5Qm9vd3VYRmxyRmI1cVUza0wrVXFkMlh3TzUxMThKWnZPdllBenpqNmZwTE9h"
    "YmsvNDRDQ0l6VW16bklXZVE2eEJVa2dTZzBrQ0tnN3ZTa29mMjVWRXQvc0VJNG9sUllNTTJ3aDJw"
    "a1orWGxwSDA0S0M5MG9JTHFiMnhxSXh3MGlZaVlZRmxUTVk3TEM5aHFuNzMwVU5pVkNXanFaakFG"
    "WmlwRTBhQWdrMmdCaURNUlpyNG50NEtoUkhDQjQzR0pDYUZDTTVJa2tzcXc4Qkg2TGVwcDJ2NGtD"
    "eGdDRmpadjFGM0g3MmhWeDF5M2Q1L3VsSGVlbVp4L1hRVzYraUM0ZWtDRDFNTWsxS2dycnUwRkIz"
    "cERpTHpabWJLTUJSRTA4OUc4WERPb3EyTEVsUG5XQlFNZlNDME1xbXNRVDZSUStNd2JiYWVEMENC"
    "K2ZrbGQvdVlmK3UxL1dTYTc3QjVxMVhjZXJNUmhiNlBZcEJSYWM5RzlPSEhneU96RVlIV0hHT1JG"
    "Tk1rbUtKSkw5WFdQcjl3T3BWbTduczFvMnNQWGNiYjd6NG1HNS84RzY2TzE4bkRBNEwwa2J5SEIw"
    "c0VnTGtLYmhhdjc2MHoyY1lwVEdIbm11ajV6Unh6a2pTR2hveFJyekdWdjZmN2VBWlBHbDkzNDNl"
    "OTFnaU43WDFlZDhraUNMWlRFbWp4RUVqK1JGanFVeENSUXJTSnR0MHNXNjc0bll1dis3N3JEeHRD"
    "NzFCeW53M3B2NGxOWkJhckEwa0FsWUNKbFJSb29mZ3NiUmFoc0lwb2lVcnB5eXJXeFg5L1R0NC9w"
    "RzdlZmFSZXloMnZTbFFRREtJaXprdGhwRndheU1wWGhvbm1hakJUalRvOG9YSldJSFlTTUEvOXR6"
    "NnpvUjNmM0pNQ05tWGpHYUNidElvQVkyaDN1T2N6ZlZVTVZ4NUZnNlNMSWRrQmIwaWdkRFcvSXdM"
    "dVBTR2IzSGg1VGV3YnVQWjlKMWhmdEhSUGVoSmJKdFdLL2F6NlJYUVdtSHhXdUkxVUtuaXkvZ0p4"
    "dVNrYWJ0MittN1NWbllZeVlxeDVxajdNa1NQb3hCcUFiY3FtVEdZeE9DS1NPb2FsL0JFb2gyR3RR"
    "bkdncm9LcEdLOFV0QnBRRFZHRGFZNk9hWHp1QkMxS3dRelRJbWFSSWE2bE9oWkZHK0dwRTdiUmdL"
    "b3dlTUNtTnJ5M1ZpUEpJSXhDWXVGSjh0WG9BYm1YTUZDcjZRMWZUYVgzYktKSzY2L2s5ZWVmNXJY"
    "bjMxRTMzcjJZY0xpZTlMSGs1R1JVc2JXVWNwUU16YlNMSTBkc0VZalUzKy9ScjlrNmlaUkovTGtw"
    "Qml3YllvZ1NQQnhPUkVLUXErSXFUS2I0WDNKZ2VmdWtYdmZlbDIzWEhVSFY5NzBBOWF1UDUrQkV3"
    "cTNnUE5wTkpCdHBaalVVcm1Td2FEQWlOREtNd2I5T2hXU2dqRnQ1aXBZNkJaTW4zSUIxMy9ySE03"
    "Y2RESFBQdm9IWG43c1htVmh0NmpyUVQ2RmRYMWNGY1lPaGNhQ0VDRXVFbXFOSW41RWtFZlBidExK"
    "TVBJNVcwYmtQamVNaGNDaUNITUp5Uk1WMEdRc0dWNHZrdXJucFhVWlNrcUtUUklXWEVVWkVscW5u"
    "S01ienIrV3EyLy9TOVpzdm9Sa2FpMzdEa0czTzJDNjNhWnRvZHQzMkN6QkdoTjNpVFlGT0lveGdp"
    "RlFPRWRtbFpscFExck84L2J6ai9MTUE3OWk5L09QUVBlUVlDQkpBb1ErYnJBNDNMYUdqTVhkR00v"
    "NjBaNmJrTEt2TzNUWURtVkN5ejRKSm9Uc1M0YzcrcUZoV3h1V25zK21Ga016aXF5WWZJWmVaY0Za"
    "c3ZWYjlkcGIvNHlyYjdtVGJPVUczajg4NExXOVBWcnRGYVJaaDBUQUZZRnVQMnF2cEphaWVSUFFJ"
    "QVNObFl2QlE2SktJaFp4amZCR1lyckhHUExhRDh3YWkxWnpaS25HMUtBeGhDQjRId2l1SkFTSHpT"
    "MmlzWmZlc0lyU1JuSm1FRXpPMGk5SUk0c3pCSlQ1eFNPMFJMQkppbVFwcW9JTGRldVhrQ0cyTTB5"
    "dnhINTZkYzdVYUUwQ293OVRzRFU1VXgrN0FnUUZGekEycGZJR0NZSkltOFIyS0pzb25GM0Z4ZGVk"
    "d3RublhzUWJXeS9oMlVkK3AvdDNQQ1ZsZFFqSEFLTVZ6ZXpaVE50SHBTaTFybXpGMUZPU1AvWXhQ"
    "MEdoNm1yckNZZVZRQ3VLK25BTzFKVkFpV21sVlBON1pNZTlQMmZYT3p2MTZwdSt3M2tYWGNXYTFX"
    "Y2cyUXlMaGFjc0J3UlZFRXVTdEVBVG5JTWtnMzRmdElKV0s5WlR1SUdsWDNuS0pHUDF4Z3Y0OW84"
    "MmNPYVdDM25nN3AvcjR1dFBDMzRCSndib1kvQVlsQ0JOejhNeDdkNlFYTVhIRGNvNGhXdnVqZmpS"
    "NTAwaTRuNkxST3dZaTdBQTFIMWw0M2E3V29OWmF6RVZlcUVrcFVNZktKMUI2YkIreXhWNjVXMC81"
    "cHpMYnlNL1pTdjdGb1g1UTNIeGtMWmFGTTVER2Vqa1NVeVExbzNCRllNYUpURnhpV0hWTWQwU1RC"
    "Z3c5LzQ3dlB6VWZiend5Rzl4Nzc0b2hFWGF1VUc4dzVVREFpVXB0YXBCb3pPSmpuK044ZjA0bWFk"
    "UFNNUjJXMlBYUjVQdE9PcDVqRVZ6SndmNmsyQkN5TDVFMVBSbmlZcW9pWmFwSnMyVHhwNGZvMmVO"
    "NVlKS0RsVUhUamxUTDdubWRtNjQvVTdXYnR6S3dhNnc1K0FpbWt6VFd0WEJWVERvVjRnUFpHTHA1"
    "SWFzMWxrZEhuZ2NNVnBsYlVaQ3dPRlE3MEVMeEhrTTBjNGlzWmJFMUphcUNrbHd6TFlUZ2wvQWRl"
    "Y295ajVGcjh0aWQ1NjV1VVAwQndzY1ByZ1BEU1hPbFhoWDFRMitQU0pnVkVBempFbWpkMW1hazJV"
    "dGtqUWpTVEtNdGJTblZwRG5PZE96SzVpYW1TWExXZ2dXbXlhWWRKYkZuaVZJSHVzRWF0MlkwOWlj"
    "T21pZ045OUhqV0RUakNSTk1DYUpWV0pFSFZoaW9Ld3F2SWNraTZMbXFvSkJGVW1BUldobnA3UHQ2"
    "dTl3eGpubjgrS3pEK3JUajk1RDlkNGJFclFIMmdVR3NZRzVOQUptSXAvV0JFZ3hJeVVUVVJsWHB6"
    "cFBlRVZyQUFwb1dWSVZYQkdveWpnRUo4UkJ1VklJZ3g1aXAxQmRaUERXay9MZ3JsZjF2ZXR1NG9Z"
    "N2ZzU0tqWmNnTW9PeFVGUWdKaVBKTW55SXFmZzBnL1pNZk0vZ0kxblBrd1FqQ2I0cTZhbGp1cjJH"
    "clpmZHp1eXE5VHoxOEIvMGphZnVoNFgzaEx3Z1ZJZUpUY3UxRmdUNHlKcnJpa2xSUnhERmFGUG4y"
    "T2dFbW9pT0hsdDQvSGtjT3drZ3hURlQyekc5SGMyTG13S1Jla2tVSjd2NlhGY1JuQWRDQzJiVzZ5"
    "VlhmWlByYi84eHA1MTFHUU9aNWIzOWZTVHYwSnFxaTNPY1luMGc4UldxSmFtbVFCcXRhZ1NzVFJD"
    "akpLR1AraTR6QkhhOC9BU1AzZnNMM3QvK2tGQWRnZFNES3hrVUE5cElZNkFTRnlXMXJsSU1HQnV2"
    "cGFOMzAxaGw4UWw5L3A4a09NWXhHazlaTWlSZ1l5K1pwQ3cvRlNhRTdFdUdyOGYvWWZTSXNVa2RV"
    "K3ZLbW5KN0FhbXJGd1V3VTZ5LzVrNjkrdWJ2YzhGbDErSm9zZWRJU1NsdGtxa1pDaThVUlZRM1ph"
    "MlUzTVltMERoUFVUcWNLcTJwRmdOSDlBMExZRFgyZDdhcUpDYW1JM01MZWFwazFtT28wS3FrSEJT"
    "RWFvSFhkcjdBL0tHOXZMOW5Ed2NQN1dkeGNaNXkwS1BYVzBETExsUURDS1ZFTTA4UDRvaXBId1ZK"
    "d0RjUkpHSWF5U1NOYVZLOG4rYVE1VXhOelRDN2NoVXJabGV4Y3VWSzFwNnlqaFdyTjNEcUdaZENz"
    "b0k4YTJPU0RDK1d3aW45b21UZ2xKbFdpeW9JVGkyK0F1ZGpad0NUUUpwQ0NIVkVJRTJ3dFZDL3Fx"
    "SW9QRzhuVlAyRWlveEFnbG14bVl0dldjUHBXNjlnKzFPUDZOdlAzQWVIM2hDWVI2VUVyVkJLYkdp"
    "bTBhV2VWVTFVTThDd2JlUUpMU0tUZ0NTQ1ZnVlZpTkVySVVvZ1BjU1VtdVFNTktDK0R6YXJSWS83"
    "NUsxSGZzRmJyejJyTjl6NTM3UDUvR3Zac1BFOCtvVmxmckhDbHdra0JqRXhsaGhjN0hHWUdFTmE5"
    "MU5WSHdtdkptME9MSFpKVGNhNnpaZHgrNnFObkxaeEMwOCs4bHN0M25wR3NCNVlCTzNYVWRXUkZo"
    "TkNiS2d1VVNwZ0ZFYXR0SkxhR1NzZW5KaEFYNVpxKzF4STJkajlKV1JzbEVodFRFcWtMa2hvOUlr"
    "eEM1NUJPazNyck12MGxsdCt6SVdYZkpPMHM1NFBGaE42TG1DeVRxeHFyVHhpb2hXTDRnaTFpWE44"
    "THgranlRUlNFUktwRUYyQThoQy8vOFhmOGZJekQxSzk5NXBBbnpSWHFzRThhQ0RMREw1MHd3Ymx3"
    "eVprU1NSLzNqWDdhRXdNVysrL0phMVdKemloY1R6bmlJbW8vNU5qUXNpK1lIeVl6NG1PVlBwRHp5"
    "ZDhvekVLcE1aaTB6WUxSWVdTZ21sRm5aUllaczQrVHkrNy9wdGNlZHMveFNXcm1Dc3NoVmVjYVNN"
    "bXd6bURPc2hTR1ZtVmhUZzIydHlBRlZ6ZE9EeWgxa0lGU0xGazFwSUlKS0ZpcHBNUnlqbjY4M3M1"
    "TUxlSEEvdmZaTytlTjNsdjl4c3NISHFmL3NHOWdpc2prM0YxS200OE4yRjA2V3BZaVIva0ZTaHFN"
    "Y3pZZmdxQytpSGpoQ0pPd04zOTBNV3dWeXlrU1JRVkphbXVQZk1zV2pPcjJIakdGclpzdVpSVFQ5"
    "OUN1N1dHTkoxaE9tdXoyQXNFYnlOSmtHaS8wUlFHaEFCRy9kQ1NRME1kK2F1M3RTcWdYM2hNeDFM"
    "NmxIN2ZrcVN6ckQ3elNxNDc5VHkyWFhrREQvenEzMnAzNS9Pd3VGK1EyTGN4aEVFOGZrUURXeDJi"
    "ekVOVGVUbE95RTVBeE5aYkNoVkRVdUUxUnJBaWtZa250dE9ZQmhRVTlRVVV0WGViQ2h5czVKRy8v"
    "WCt6L2Z6cjlNYWJ2OGVGbDk3SUthdE80ZUQ4Z0g1bHNLMFdwYXN3dG5iMko2YWFyZHBJeW9Jd0dJ"
    "REpadWtOQ3VZWCs4eE1yZVhTbS82TVV6ZWZ5NDZYSHRibjcvdHBqSlpwZ3UwSXRpd0pSUjliMXpi"
    "RzJCbTF0akNlQXlFb2hnb2pCcXROcEN5ZWtrTS9wbU01TjM4TUxHbGZKdlcxWWFJQnF5dGpWQ0dS"
    "Sm5VZnI2ZGhoYUtBVFRzb1VsZFF0NkcxZ3MyMy9WQnZ1dVdIckQzbGZIclZMUDFCanRQb0QyVmMx"
    "SE5sSnNiWFJDQ1loTko3cXFxaVpRM3R4Q0RHWTZWaVpkdmlpem0yUDNVM2o5MTNGM092UFMyRWVh"
    "QVBPc0FOUEdnY3BJb3lrREMyeUdoK0xpa2NUcFlSMXpDVTlvOS90eE1WbjlYSDZyTysvaytDNVF1"
    "UE9sVnByUjFHeUJvMDZjcjR0R2o0N1dMN1BGVnFBYkxFb2pDekxLcjJaZUFyc1gvSE1DRmtYeWJH"
    "UlNwajFZTjVFamxMNVNvR2hXS1RhWngwd0NXd2RxT2VlOWwxWEhYZHJaeDF3VlVjNkhid09vT3FV"
    "dm5ZbjlLb2pUb3ppVTdkSWNSVVFsV1ZPRkd5MUdCVHlOT0VYcmVQWU9nWVE1b1lVbUk2d2cvbXFZ"
    "b0Zubjc2V1E0ZDNNbWVuYS93d1o1WFlXNnZvUE94TkM2cFM2aDhZR2l0clFwbXJFMlRyOFgxeEpT"
    "cjFLUnNhSytwV3Y5ZDZ0aGdGRjVyRUZRRVE0S1hNZEVNQWs3QVdYQWlCMTdkQlNMczNqN05ZMU5y"
    "ZEhyVlJrNDViUXRubm5zcHAyM2F4bW1ubjRzMUthV21sSnBRZW9NUEFZSWxCQ0ZyR2J5dnFMekhT"
    "RXBtREVsYTc3TUFuWmF0bFY4Q2FSdHZoVjVJMEN4bjVuVGhuLytmL2g4OGZ1L1BlZjZ4ZTVXRE93"
    "VTNqNHBIeFJIVVk3RUVQQjRmWTJiVzRrMnRKdjlxalFXZkdBMmZXRElnU3hNZEczbk5SZmo2Mk5m"
    "blF4Q0N4SkxjM2d2M3l4OCtlRmYzNzlyQnBkZDlpMVhyenlIektYT0RmdFFtcGhrYUJPZDhKRXNt"
    "cWlnSHpoRk1Gc21aVFhBVzVncFBaU3hUcDU3TFJiT3piTjZ5bGFjZStvM3VmZnArOGQxRCtCRE5K"
    "bkpBcGNTbUlYWWtxR0xrRklVc2phZHhjQTE1aUtSc0dOVVJJSHgyMnhKUkVDc0Vyemlub3dLZk1W"
    "OHVtMFU5RmdLU1QrRzFEVVVLWnByMmFWdjBqbi84TDFteDhSeFdyTjFNTjNTWUcxaWNONlFKSkFs"
    "a0pnYW1EWUFZeXVBcGd5SnBUbXRtQ25FRmcyS0JGVzNMYkZ2Wi8rNkxQSDcvWGJ6NDVJUDRnenVG"
    "c0FEYVI2aUFLaExyWnNLdHY3MWZjZ3FNSGZkeDc3WjZ4U1BqdjM3cVBUZkJsNDBQRFRTb1RqUmtu"
    "eElUUXZabFFpVUttWHowN1NHcFZUbFY5QllUSTlpa1RWbGFrQmFyTDdoQ3I3NzF6OWg2MGZXWTlt"
    "b09MV1JVdmgxTkgybUt0R0lGcGtoY2dmUVhBalkxSkFtME9sbGpKWWJ6bnFJc1dObHVZZFdSU0lG"
    "cWorNlI5OWo1enZPOC90S1Q3SG4zRmR5K2R3WFhnMnF4WHZxR09LbHFnS3IyMHhLTEdJT0kxbG9x"
    "UllKSDhYR1YzeXlpNnN4RjlCaHI5a0hEdFJTUk9Mekg2emlTczZBKzNyY3lwZzZ1UTMzQnhMeWpH"
    "R0FBM2ZkazhjamJMTDc5S0c4OU53T3o2M1RWcVdkeTZvYnpPR2ZybFp4K3hvWE1USjFDVWFWVUxp"
    "T0l3VlY5VEpiU1NtTGxhYWlpVlVJSURFdjNTMWZoMVpFa0NRR2xLQncyemVsTW5Vb3JXODF0ZC83"
    "M2JMbmdLaDYvL3hlNisrbDdoWDVBTTBkWkxwS0dwbmxWelYxOUVsTzFwUFgrSENaNlRrQklUYWhI"
    "VVNhYW4rSllzdUJBVUJrWnk2T0t3ZUdaQit2UXZmT3kvUmM3ZVAzRmgvVG03LzRGV3krN2hmYUsx"
    "WFNkVUZSQ2tKUThheE1DOUlzS1VVaW5NbnJkZU13a2dhd3pSZUY2ekpjRlU2MDJzNmVjemZTS1Uv"
    "anVLV2V6KzRKcjlLa0hmc3ZoVjUrU3dBSWhDeFJsVlVlYVFMSkl2SHlsbEs1T2F3NHpsRm96aVBv"
    "TExYSHNiNDdzcDl0L29mSFNRMGdsWGtOS0ZhT1BGa29QNUlETjBjSkNtRWJXYmRGcnIvMGVWMXoz"
    "VFZhZGVUNDlrekR3VUZRZXRRRVphOVZSOUdHNkJTS0dvb3B4MjdRRnBjTGhCY2QwVXJGaHpUVDBQ"
    "dUR4UC95V3ArNy9GVWZlZVVFb2p3QUZJcUhXclFJa0tMRjl4MUk2bW96TnV6SjJIb3puSmVzSzFR"
    "a0xPL0Z3akdQMnNSenN2MkxScHhNQkUwTDJKVU93MGFKQkE2RUU2Z2hEMzRGdFRlTUhnbG16UVMr"
    "NDRnNnV1dkZPTm02NWhtN1Y1dUNjSTRRc1ZqclcwVFZyR0ZXOWFIUk5icWNta3J0YUgxVldBNUpV"
    "bVdvbFRFM25zSENJL3Z3QmR1MStrNWRmZm9MWFhua0MzYk5EOEVmQUZCQUdOSTI0clRVa0pnVXYr"
    "TkxpZlJUa3hNRTZoaGNVUllPSDRPTDNXaklwTDV1NGwvNXB1TjBZWWdtK2dEYlc3V0xIeEFxTllz"
    "VkVDMytBUkxCNUN1MkE5NHRRTHNEQkQrVHdvVGM0L1BMRHZQcklYVHE5NlFMT1BlOXF6ajduVWs0"
    "OTdXemFNNnVwRWt2ZmxiaEJnWWFFTkptaTFZNkVyS2pBaGVocFpxeGdyRUdDNG9QaVMwOHBLZnNX"
    "SEN1blY3UHQwdHZadU9GTW50cDB0ajc5NEYwTTlyd3NhRVd3MWJDcmdmZjFOL1ZRTnhxcEI2MFRs"
    "WkRCRXMvN0poME56ZXBnR05RY0RjNE4vWWpsS3drZThYT1FkeGdFUisrdEorVjMvMm0zdnZ2Mksx"
    "eHh3M2M0L2F4TDZFdWJJc1JETFpxUjVpbk9lZnFGUjR5TjVEbUFTU0V4TFlyUzB5MlU0Slcyblda"
    "NnRzTVZOMjdrM0xNdjVwbUhmNjNiSC9zRC9mMXZDK0toTFZBTjBOTFhSaVE2VEY4ZWRWaGlvOWlo"
    "eFA2enM0dEdhWmhnRVlJNlZGMXRmUk0vWDFwUmVrQ1pnbDNOYVpkOVU2Kys3azdPMlhvZHM2dE80"
    "K0E4ZEQxVVJwSE0wR3JadU9EeEFYVkNxeVgwKy9IU2FiWGl6KzRBU0dEdHlvVGNlMTUrOW8rODhP"
    "Z2YyUDNDSTNEd1RZRkZjdU5KVXVnWEJTcTFnZld3ZmNZeXdiWWNkV2ZaZnFzWGNJeWREcDl4ejAz"
    "dzVlT3JsdTc3T21CQ3lMNUVpSUlXRloxT2gxNi9EeWkyUFJYN05SWUJYN1N3Rzg3VG0rNzRNZGZj"
    "OUgxYUt6ZHphRUU0UEY4UnBFMm5MWVF5UnNKTVhkVVVwRW0zUlcrdzFGcktYa253SloxcHk2bXJX"
    "dGlrWk83SUhqN1l0Wk4zWDNtRXQzYzh4N3N2UGdmZEl3SmxYSkZUUURYQXRsSkNwZldFRlIzOGg5"
    "dVBnSzFRMGFFeDdMZ3dHVmc2OG9hbEl2ZjRKcU5aYjJRcWVBejNaMjFhNEl6bFMxU1pubW96R0JR"
    "NFYrRmRHVVZnalc1TmZIeC9XMEhmeStLTGU5ais0a05zWDdOZUw3cmlhclplZUJVYnRsekZxcWxU"
    "U0tkbTZBOWdvZGVsM3hNa2JaSGtockpRSkRIMVZCUGJOclhTQkZWTHFBS3RxV2tPTG5ZcEM4ZnBh"
    "N2J3alR2L21yUE9PcDhINy81NzNmbkVQYUowY2Fhc2o0OG5WTTNrTks2Nk9WSFJDT0hnWTMwUGJT"
    "eHpSeDBjMCthVlJZK3BxVGJkb2tMbmRzb3I5LzZNM2ErL290ZmUrZ1BPdStRR05tNCtuME9MZ1FO"
    "SGpoQ1NGcExrQktLY0VBZWxDNmdQV0F2dHJJMm9RVFJnVE1LUnhTNCtFOVpzdUlqYmZuQXE2OCs1"
    "Z01jZi9wM3UyZjZ3MEorSHZJTWtvSU41VUlkSlFVS0ZEd0VybzI4Ni9nMC9MMUc2RUMxZ2ZIQkRX"
    "MkZqVTBpaXlrMEhGcVFONjg3V2k2NzlIdGZjK0VOV3JOdkNZajlqLzc2U2RpdUxpNis2N1pob3dJ"
    "VUtpMkNUaktvSXRHY01WTERZTFRFbXNHWkZScUNrZDJnUGp6ejZXMTU1OGg3Y1d5OElZWjVXcTRL"
    "eUlBU0hxK3FnNEpCbjZUSDJCRU95Tld5Sk51VGU0ZWpuU2hNaE56VXhPNUhQLzVNVXFpUGZ5ZEZE"
    "VVI3R0tHVTV3U2ZIaEpCOWlSQUZTMENMUHFLS2tzWUtzNUNCbldYZHBkZnE5LzdzWDdCMnczblFX"
    "c2Y3aHowRGw1Tk01ZmdLRnZ2UVRodi9LMFZydDBpdmpxRFJQNzV5U3FkbG1HNW5UR1ZLTmRqTHUy"
    "Ky95RFBQUE1oYnJ6NUovODJuQkFaeG5NMXFOL0FRZFdSNGgrKzZZY1lta29vNDZHcDlVY2JlbDh1"
    "KzJITHB3RERGTXk3bmhaaitORWVuTW1yaUphS0l0WFhqOGZyeHBuZG5MZkx1ZHVlQkdHc3dSaENK"
    "YmxMeG8ySno4eWlnVzRTa1RoTWUzaUV2L3ZFTlhuemdMclpjODEwOWU5dFZYSER4ZGF4Y2V3YXRy"
    "TVY4SDdxbG8xY3B6a2hkQUJBSWxjTktRcDdtV0F4VkZWTTU3YWtwaW43SnpqMTlUbG05aXZPditq"
    "N1oxRm9lWFhHYXZ2TGdMMkZ3UUlMdmpmUlR4SVk1aVVrb1F6aUJvd1ZoTEZZeU5yRU9pemM0bXJF"
    "SWhMb2t2dEVlcFNaS0RRZmRQZ1pJOHhsS3Y4RENHOC9JM2Z2MzZzN1hYK0NTNjcvRnhpMVhjTXJL"
    "MCtoV2xtNFpzR0p4VmNCYVEyNWl6MFY4Rk1YSGRxZUdZZ0N0emhST0EzdU96RFBWV3NHMmE3OUg1"
    "N1N6MmI1aGk3NTAveTloZm8rb3J5Q1pCVk1ScWdWQ25Vb1BqTTVZbytOZWM1L0hVWXY3TE5UUllH"
    "TUVhMW9FaytDY3hIRkFadGh3NWExNjFVM2Y0L1J6TGtWYXA3SnZJQXhDSUo5dVUvaFlNWndra1E5"
    "NTlkR2tWeXpHZ3BNb1dUQVdwb0pucWgxSTVTQ3Z2UGc0VHp6OE8vWTljUThraFpCVk1PZ3lHUFJJ"
    "SllyL1hhaS9xeTYveU0weUlsWGYxN0c5OWFIcHlTaDEwR1dWbHhOOFJiSDhPcTdKV0VQS3hvZjdT"
    "TWJxS1BpRWxYMWlUQWpabHdpRDBnS0M5MWpBbVJhNERuUk8xUzNYZjVkcmJ2a2U2ODY4aUw3UDZj"
    "NEZLazFJODN4bzZOcHBOZDVNSGk4T1UxY3Noc1RWZkVUb0pJYVp6RUwvRUMrLzhCVFBQdlpiM25q"
    "eEVUaXlTNkJQMHNsd2xVYlRwM0lrMGhZRUl4azZqSWdGUWhoZGdFQWtSVHFhcUpaZ3VFcU9UOUto"
    "VUhucEtDMElxc3RJR2tRWmRRQ1JNTXg0TlhVRFM5N0dCTVFraUlMemJwblJoS0dUNWxSZXFieGpx"
    "RndUd0ZwTWJ0bnh4NS9LanFlZjBKZlBmWkR6THJtUmN5KytpUlhydHhEU2xJWDVIbDVpUGpnQVFR"
    "eTVHcHlYbXFBYWdvZktWeVJwUnBabEhKcUhJL01GTTJzdjRZZC9lU1lxTGQ3ZDhiajIzdDR1TUEv"
    "YXg5SjR1WlYxUmVLSkNtVjV0ZUdTWDNYa3F4ZC9yWWx5bzB0aWFJMktBRFB0R1VRdHhhREFVdEhL"
    "Ty9TT3ZDVTdIbnlQSFM4L29SZmZjQ2VYWFA5RFprODVuOVIxNlBiNkpIa2dxSWtlZW1MamVlR2dX"
    "YnluQ1ZTVmt1VUcyMW5CNGNFQ2h3NEc4blVYODYwLzM4SWxaNTNITXcvK1VsOTc2aEhCRGVMSkxH"
    "MUFTVk53VlVtUStIQ1RVeGR0cW1ZLysvNUxjc1g3Nk1zbkpxTXNLaUFCdTVKOHpXYTk4WTZmY1Ba"
    "RjE3Tnl3eGFPbEpiRFhZL0xMQ0czbEpTWXNxU1ZXRnBpa1JBbnc5U2txS1Nvd3FvMUNZY085a2pw"
    "czI3V3NManZEUjU2NkM2MlAzWTM3b08zQkNtaGR0aEhBalpKUnBId2NkYmNtQm5YaXl0Zm0xM0lV"
    "U2JIRFRtcmZ4dzFKNXNvUDlDRXh0SmpncTgyUkVDSGZTdDFTWVFzVmx0VGE0Tkh5N1BHTkhhQ1Q0"
    "WUpJZnNNR0kvM3hBVFUrRy9OcWtIclV2bFJPRi9xS0VuajN4TUFtMDNqeWdUeVZYcnBOMzdDTGQv"
    "N0s3TFpEUnc0VW1IU1Z0VE8xNlFrZVBCQlVXTHZ4K0NsVGdWNEV1TkpqQ016U3NzcXh2VjQvZG50"
    "Ykgvc1B0NTU4VkU0dkVzd2k5aTBCQXBjdDF0ZlBMRmZaS3ljRTRJR2dpcVdwa1BqdUN0VC9ITFNU"
    "RlQxWDdYK3ZWWjNMYWxNYTVLUXkxTVVZa3g5Z1VmUnpDZzdFbDJodzlqN0N4eGxRQmdDYUhCamVu"
    "S0xFWU5xTkp5b3FoSWxmZytEUml0eFFweHdpc1VZVmxoNFUzWTl2WWRkcnp5alR6NzVJQmRjZVR2"
    "blhuSWQ2MDg3bS8zekE3eFBVTEZJa21FMFZta0dCWnNJK05pQndOWUhNd0FpT1gyWDAvT0I3Lzdq"
    "L3dzUDNYczZUdzBxWmYrcmdocDgyUjFhYTR5a1ZrZVQwcVZSeG1ZdmNQVHp2bXdzVzBHYnNmK2Jl"
    "MkhadmVIcm1rS1BBQXY5UGhZaHhkQXlRcWk2NUVhUmRzSmc0VDE1NGE3L3lBdmJuOVByYnY0UkYx"
    "eDJHNXRXbnNZQ2djVnlnQnNVdEpJcGNwTU9mVit0amJxektqaktnV0lTUVpNMllsTUdDdnZtQ3M2"
    "NDRDYlduMzRtWjIyN1ZoOTU2SGZNdi9PU0lBWVNvYXdXaGhyMVlUTnlsVnBUeFlkR2dZNnBrNUtq"
    "Q1VvSUlVYjJqRUZzSzU2UHJiVmNkTTIzOVpxYmY4VDZzeTZuRjZZNDFCVVdQWmhPaHlReEZGUVlJ"
    "SjlxWVZHY0Q0UXErb20xc294NFdTbURic1dtVXp0bzBlWFZaKzdsc2J2L0svdWZmMGdJY3lUR1kz"
    "eFZSd0lGaCtLOU9VcjNPZHg4SFg5bzZWS2lPYkxMZjQ0M2JoOUJKd0wvRXh4TmhpUTA5amZOd3J5"
    "ZUZ5eExGMmRMUmlvOTV0MEorQmlFN0lUd1NmbVNZR0RZR3JqQzFONUxnSVNoK1dSUU1Ka2hhRnA3"
    "YndVMEtGbE55QndacERPeG5jbTZEWHJMai80SExyMyt4MVJ5T2djUEM2V3pUQ1d4Rk45NmNKVmly"
    "SkFZSVppWXRweWFNU1NhVS9VV2FHZU8xZFBnRnZkejhOMDN1UHV1ditlOXQxK2kycmRUb0I4TG9x"
    "VEErNExHVFVKcU1oUWE5b01acGhQaUF2a1lFMzlERHNjZjBsRzJhdWlkZE5RbHQvUjNIZW9RNGhD"
    "K05NQXkraTJNSGp6bXV6VS9QUjZ2eDQ0NU5RT0gxQ09GNEVtU0VCdFFwd3NRRm1YKzVkMDg5c2JE"
    "dlBQaWpYclJaYmR6d1dXM1Vjb016a1JoZWQ4cm1sb2tUOURneWJDeHdYbnA4SjY2TDZDaENsQ0VH"
    "YnE5RGxkOTYxK3phdU9aM1BlYnY5SHFsWWRFVFp5SVV5QTNKWVBnQ1Jpc3pmRStGaEZnQW1rYVRX"
    "cEhBNXRoZVgzYkYwM0tQdGIxdld5QXJSTnh4MzdLZUNwVGliMGtCVUN3dGViSVM3UXZEYldQa2U4"
    "Nk1CbGt3SzRuNWJILytqTDdYLzZEWG5URGQxaDN4WGZJODJrQ2dZUUJpZFVoeVRHMkJhS2tyWlFn"
    "VVByUlFpZ0VoNWVVQTY1TjJ1bHc5alViV1hmVzVXeC8vRGY2d2tPL2hNRXVJVzJCbEdoVnhvaU94"
    "RjZ1cVUzcUZsd0ZpYkYxOUxhZW1NYm9hSE1OcEdrS1JxbktjclFuRWdFUFFTMUozc0lWZ3BadFZw"
    "eDlxVjUzeDU5ei91VzMwVnE1aVVObFJzOWJ5dFFnS1ZTVnh4VUZhUXJ0ZGd0VjZIWkxraVNsbGVl"
    "b0Q1UWgwTGFCaElLVk00YTliejdGMHcvK2doY2UralVjZmx2UWVkcXBRNnU2azBKOVlFWlgvUEdQ"
    "N2VpNGhpVi9IbGRFanY5Yy9oNGpJcmIwZlU1VWZOYjViL25ydjRwUnBXTjl4U0VoUTlFUVNIMGRm"
    "a2lhNElER2lLMUd2ekpFQlZPWDhnUWR5Z0UrQ2w4Mi8vaFQrOHhOSW1SZklJTEVCVytvZkIxT3lp"
    "QW9ZZ3pHS000SlRxWUlWY2JzbGd2MXB1LytoQTNiYnFIcld3eThFQ3hNdGFBWVFGVjZXcG1RNVFi"
    "dmxSQ2l0bWwyQ3NvQnFPK3plaXBoUlJvNDlONXJQSGJmTDNubWtkOFRGajhRQm9lQkFwc0ppUWt4"
    "YWhRWXBoeVBzZVUwbytoSG5lN0hvMXVmL0RMNThNdno0NzdmOFo5WCsxalVlcGpHdE5BMDBTMFVE"
    "ZDBZa1NzSzNuL21kL0wrSzl2MXVjY2U1S1p2L29SekxyeVdSVzlSRE01azBVaFhMRlVaNDRHcGdF"
    "MFZRb2dWbXQ3Z2dLeGplZjI5dzJ3NCt5ciswVit0NHJmL2U2S0huMzlZU0IyOTRqQUVKVWt6TkNT"
    "VTNrVkNaMU1xVnl3alk4djMwMWZYUnVBak4ybnNDWEVsSFJtYXF0YldWVTF1V2hFeEVHTDhKZ205"
    "Mkh1eFd1VE5aMzh0Yjc3NXZKNnpjeGVYM1BCZE5wK3hsZTVpbjZvYU1EMjFDcWNKQzRzbGFUdGpv"
    "VjhTVUxKMmpnZ1VSVUVpaHFucE5nY09EbWluYmFheW5KbE5HVGVzWHNHbXJlZng5Q04zNlFmYkh4"
    "RE1BRklYbTJXWEJSb2NsZlBEaUs4TFM4OTRJZFMyTTRiRXhLaHpVVlYxZ0xPdXZnbStYcHdaUWpK"
    "TEtBMU1yOU5MYnZnTzE5NzZROVp0dkloQ1pqZzhTRmgwU3VYclkyNE5VNWxGc0RnWGNGMVBwY0xV"
    "VkVadzBPLzJ5QlBvZEN4VFNVRXVmWjY1LzI0ZXYvOVhISG54VVVIbm1KcTJoSDVkMFgyODQvV1JC"
    "L0RvYTNYNWRYL2N0MWhDeGlZNGtURDBGV3VzYm1wU0JxTjR1SU02cWx6cnlMNkM0OU5YR1JOQzlo"
    "a1FvRTRjakVjRjZwVmpUWXl0aVpweTFKRW1ocXB5OWFUZWpqWmVSbGg3NFpWNis3Zi9pbTJYM0VG"
    "WHA5ay9YNkVVcU1ucDlpRExJYmNXRnlwQzFRZVRrZGlVSklIZ0hMTlp3VlFPeGZ3SFBQakFBeno2"
    "eDE4eGVPZGxvQ2U0QmNCakU0TlZ4WldlVUMrQ2pXMVNnbC8vcTJhSlEzbzlrSWdJcnBTb1k1UDRu"
    "Q3hOSVVrcGZRR0RQYkwvclFmNDJYOTRSYmZkOEIxdXV2MkhyRjE3Tm4wWHFFZ29Dc0VtMFJGZHhl"
    "SFZnWnBvTUdvTnFZWDVoWksxcTJkUnJWaTU1angrOHMvK2J6eThacjIrY3Y4L3hId3piY1FJcmhv"
    "QWtLUXA2aHNUMWFYZlFaZnJkYjRXaDYzT1dTNUQ0L2p0YXpLaUlTNGtiTnJDMnBTeWNEQy9UOTc4"
    "emYvS3d1Nlh0THI1VHM2Ny9GYVNOUnQ1LzBqRjRpQXdOWnRST1doUFpkRzZ6anRVaFhaZG9kbnZ3"
    "OVJVQ3l2S2d1K3g0QjNUSzAvam5LdS94OHdwVzlpMTlXWjk5TzYvUncvc0VGOGNKRTFMeFBxWVln"
    "UnMxcUtzNmcwVlFScXpYd1VqSWZhRmRkQ3lLZGJrQkJTUDRrMDhWNVFjdEVYN3dtdjAraHUveTdZ"
    "THJxTXpjd2FMVll0QlNBaVMwTTZGbGxGVVBWVTFJRlNnbWlBaFFiMlFwWWJCZ3FlVktiTnBJR0dS"
    "bGRid3didXY4T0RkLzQyM25uc1lEcjBuNkFDc3ArZ1ZlQmVKY0paa2xLNDhhdDlQTU1GUldCYkpH"
    "U2RqeDhOWE1kcjNWY2VFa0gwRzZGRGNDdFN0V0liOHBsNHllQjlYQ1FsZ1hZa1lTeGtzbGNzZ2Ji"
    "UHk0aXYwMjMveDEydzU3eHNjbWt2b1Z4WmpVdFE3ckhHWTNPQzhwNndxakExa3FTV3hVY09pcFdm"
    "TjFBQ2pSOWo1NnFzOGNPOWQ3SG42RWVnZkZtd0pPaURObzNOLzhCNWZ4c0hYRUZ0ZWhOcEg3T3VN"
    "NHcwS2NVQnBGRXNwcXRIRXRpd3FqSFBZek9DekFxb3VoQ1B5NmgvZTU1MjNYOUJ2Zi85ZnN1M0Nt"
    "M0JZcW5aR3owUGh3ZmtRcS83Rm9Ja1pwbTl0RWdNaXZVcWdTRmk3NWp4dStkNWZrWGFzUG4vZlQ0"
    "WHVJWndySUUwd29qZzNBRjlyM2lURmE2ampsYldCYk9QNlVSKzJFLzNveVZCRkY3L2xlT3VWWnJ5"
    "M1ZtSjNCUVZmRHZEV1kyeENrQko4bDMzUC9VN3UydjJtdnZYV3ExeDEyMSt5OXN4TGFEbkwzR0lV"
    "ekxlekpEWXZMMlAxWVdhaitlL2lvQ0RMVWx6aThOYWlwQ3dVUXBVbXJONTRLUnMyYm1QanBpMDg5"
    "OGd2OWJXbmZ5MVZmdy9HRHNoYjRFdFBWUTVpaWFPSm9YRFYyTG1pS1VEeEVoZGs2aDJsVjBJOVhp"
    "Z1pKcGxCTzZzNSs1WWY2clpydnNHMkxWY1JRb2VEY3dMa21NUlNWb0hFZU5TWHFGYUlLbGJpa0Mz"
    "V2tOUTFESWwxbUtyTGJDY2cxUnlQL2VHM1BIelB6L0Y3ZGdoMElWVlNJMVNEUGk0RUV0c0dOZlJj"
    "eVRGdExDYVk0RGhvUlAzRDN5ZE54RDlYVEFqWlo0RkEzSVVCMUkva01XT0tYbFhJYXJHNzlaQjNw"
    "aWg3UUdzTkt5KzRXdS84cTMvTnVrMFhjS2pJV1NpRVBNOFFvcllqU1MxZVM2cFFnakdrV1FjVXFr"
    "RkpsanBXVG5sQ2J5ZFBQL3BiSHZqajczSHZ2aWxvQ1MyZ1hBUTN3RG1IcmNYeUFsaXhpRW53dnA3"
    "b2RSVFZXL0xWNmxueDY2UVJQUFozc2RHYVUxS0NWbFFVcUs4SVJSVUx3dHFncmdBWk1OanhrUHpp"
    "ZjltdDczL3JuM0R6TFQrbU0zMGFYbExVSmxScThaclZ3bTNGaFRMdWU1dFRGWTZwcklPclBIc1BI"
    "V0hUaGkzYytJTi9oY3RhK3ZKdi9oNzYrNFhNa2RtS1lyN0FBbTNicHZDQjZJNGVpR0tyMFZZM3hS"
    "Ukx0RG9uTU1LWTZxb2hzMURyRk9zMHZ6WWR5MzFGcUQwdVpscmdRNWZlZ2RmazVkOTh3TjVkNytp"
    "VnQveUl6UmRlenlsck50RXRETjNDNFNyRnBqa21RQm1sbEt6bzVCejJEZzJRSlRtdHBJTjRqeHNV"
    "TEJpSHp6TE91dUlPVnF3L2c5UE91MFNmZmVpWHpPOTRYUHFESStTMlQycWhGRGZpTkVHR2VzeG0y"
    "OFhXcFRCV0NUNUJReHVZNHF6enJ0T3QxOTdLNWx1K3k0SjArS0NmSVQ2Tmp2eUIyS0RlR3F3eERJ"
    "bytRVDFabHBGbUxWeGxLQVlPOVlHcHRpSXNNTk1PdlBmbWR1NzUxWC9pd090UFFqZ2loRU9reHFP"
    "RmkxcFdBVEU1UWJXT2pDZWMySjBpSnZoVEkyWVRScllXeTN0WmptUFNPdW1UWTBMSVBpdUd4cVpM"
    "UmE3TjdDa0VrcHFnT2FEYjh5QXJPZVdTbS9SNy8vUi80UFR6cjJMdi9oNmhVcVpXdEFsVjdLVFVh"
    "aVU0UElPeVM5NXBnMmFVdllKV2tySjZ0a1dvRG5Eby9UZDQrTmYvbmgwdlBJb2UyQ2VraWxoRmU5"
    "SGdzcFVsVkdVRk1LeVc5RXJkR3pnU2thKzdNZU5IRTBvbDRBanF5R3hLSWpuT0J6d0JZNkhxRXlz"
    "M2ZDK0dwZnA3NUlsZi9JMit0K00xYnYzdVQ5aDA0UlcwazVVVVBtVnVFZnBsZ01SZ1VrdGloTEp3"
    "VE0va3VINk0wTXhNcitESUlCQ1MwN25qQi8rYVRISzIzL3RUNWNoYk1oQ0h0Ullid2xpeGd5ejVN"
    "VjYrOTNVWTZnSm1MT2x2UU1Pb25HODhVaFlDTmswd2toQkNsR0FsWWlnR0pXa0M3VlpGMzgxeitJ"
    "WDc1ZTdYWDlJenIvOE8xMzNyeDV4eTVrVzBaNllwZlVLdlg3ZTlDdEZGV1RWMnN2Qml3TU9nSDBn"
    "d0pFa0hMUFEwMEQzY3BUT3pnY3R1L2d0TzM3aUZKKy83QjMzejZYc3BGdDhUWkI0U04xSXFoTmg5"
    "UWVwaFZZMW5FRHhZZ3c4V2FORTZiYXRlY3NVM3VPTHFiM1BxdVpmd1hxVU1LdENRWWlSQks2V3Fs"
    "RHcxVEUzSHQwM3pHUkNIQkU5UlZJUUFhWmJTU1EybU9rQVk3T1BSKysvbjBYdC9BZnZlRUhTQnhB"
    "NW9HWS96TWMxdEpFYnNpbEFBYVF4RHBnbFV4Wi95Y0U5d29tSm9ZeEhUODZiV1J3NGZHME9Uemp5"
    "Nm9HdUNqOEtFa0gwbUJKQnE5S3N1KzV1T2dob2lobEpqKzVOVEw3NVJyLzNXUDJiVHR1dlpmUWo2"
    "YmdWVEdZU3hUa0RXZ0FaRGUzcUdvRXF2TzBDTGdqVXRTeDdtZVBuRmUzajgvcDl5NE5uN0Jlc2dV"
    "eGgwVVR5SmphK3Z5ajdKMEhkMUtmSHlLRW1TRWR4eUg2R1RDUUZyUGI0V0JRMThWYnRtUlVJUUN1"
    "SUJMQUFMV2R0U2RnOUQ2TXQ3Ynoyb2YvOGZYdVZiLytoZnNHN3paYXhlY3dtNXRPbjVnQnFETVJh"
    "eGxwYUZ4VzRnTThMMHFveXFLaWdMNkhSV1FyYVMyNzcvTDBqd1BIWDMzeXR6dXlSYXd4ZVV2c0NT"
    "MXUxOEd2K3UwWlovSGNoWWd5V1Z1dlcrYjFML3hvdzh4Ynh6ZUtKT0Q0Yk9XRlFPMGxDUzRGR3A4"
    "SU9ldlBQNFQ5bTk0eW05OFRzL1lmMjVsN0hpOUswa0lhZFNRZEkyR3FBY0ZJZ2QwTXBTeEhRSUpw"
    "SVdiMnViaXdCNXU4M2hJNGNvYk1MNnM2N2ttNnMzc1A2c0szbmlzVDlvc2VNeElka0gxVnk5VFJa"
    "SVVURjRZdE55ckVUMm1LMWc2c3pMOVByYmZzS1YxLzJRdExXVzl3NldGQ0xrU2V6VkdrS0FERnB0"
    "ZzFmb0ZsQU5ISjJwaE1Ra3VFcElyR2RxS3NGSWdNRitqcnozREwvL2IzL0wvdWVmRnFRQVd5Q3VJ"
    "dkVWRGtkQ1BGZWMxblVFZ00wdFBqandCWlBvMkFTZkdEVVJhMGhabEJrY2c1Uk5DTmtueG9TUWZS"
    "YlVLL2RqbWc1cFk3TWtGTUdpdEZFenc4cHpydEJiZi9oWG5IWFo3Yno4MWdGSTF6SzdJcVpSK3VX"
    "QVZUTXRRb0RGWGtuV3lpaThvYW9xVmt4bHJGN2JZWEgvVzl4LzkxMDg5ZUJQQ2UrL0xHUWgrbWxw"
    "SU0wRWdoSXF6N2kzZGpOeENaRFlsQ3JFdEZEbFR2YlZjY0NGMktYQUVHZitnQkxiUFZzVVQ0WVFK"
    "TnFObFBPTDJDeEQ3WURRZTF2SzNsN3UrbmZ2YzlrZGY2blgzdHhpZXRYWlZGbUx2a0JWUXVVOWFX"
    "cXh1U0ZMWTVRaVZJQWtWQlVjR2NEcHM2ZnlyUi84RmEwMDQ2R2YvNDM2N3ZzaU5xQVVlSW94L3k2"
    "R2d2RkdQM1ppbThwK1BJUVFOV1JpRGE1cWpIMURUR0dHZ00xYStLcWdDa29pbms2ZVVsWURCcjMz"
    "Y01XYzNQODNiM0w2RmJmcUZiZmN5Y1p6cnlCcHJhSmJlQ3B0azdjemNtTW95eEtuRlNaUHdjSWc5"
    "cy9HR2tQVkhkQnVyeUk0eDU1RGZmSnNEUmZkOUJQV25IMDFPNTYvUjEvNi9mOE0vbjNCVjRDaW9u"
    "aGpRSk9vWGZBWnJObWdGOS93Ylc3KzVqOWkxWWFMT0RDbnpCMzJURTFubUFHSVV3SWVNWXFxby9C"
    "SzdCMXB5VHNKMXNTb3VRbUJWYk1aVTIxNDY2MVhlUFdaZTNqMnQvOGVGdlpHcVlJSVZpdWdxRzFB"
    "WWxTOG9WeldSUGQ5WHhlUVNHclI4cXRacVR2QlZ3OHk5RW1TSmNhdnl3dW1KaWZVcDhkSEVyS3Zr"
    "NGJvODRZQXJTUjZSV2tDd1JnMGpzc0lnVXdFcjVZa1cwbFI1a3lkZWJsKys1LzhqMnc4LzFyZU96"
    "Z2dhNjhpQkhBRHFBYVFHRXVhd3FBb0NUb2d6ek44TDdZeld0V0J4UU92Yy9jdi9tZmVmdUF1b1Rn"
    "Q3hrT3ZDMVJBb0NwR1hwc04vTmg0NjRIS04yR2ZPcVY2akpEem54SmZxcytNakc1aHJCRjZqQ1NZ"
    "S1BZUHNZclNBa2hBdlVOTWlWaUFnQlp6YlAvRmY1VDk3KzNVYi8zNVg5TmFjejdPcjhLa2JTb1g3"
    "UWxhclZnaFdaYUIxT1pZSTZpUHpkOFBMM2hPbVQyVlc3LzF6NWsvT01menYvdlBPQVJqWFl5WUdP"
    "bzBuZ1hKNDR4YUY1Q2NDTEdOajN0OFAydzE3YjB5TEcxc1hsZUh6WHhSUXQyKzNhblFMUUlpU200"
    "VmxVV1FBWHVmL0lYYzljcmpuSGZOdC9TeW0zN0V1ck11WnlBZEZuc0Z1VzJSSkkyUmNNQ29JYStk"
    "S1lJRENTMWNxWWc2eUZvTXhGQ1VLZTExMjdqMkcyZXk1ZlJOdlBiVTcvU1ZGeCtIN2dlQ0hWQW5H"
    "b0UyTTF1dTBldHYrd3N1dnVxYkZNa3NiMzFRb1ZrYm5SVVdTbWg1SlZWQnJjR0p4NXVBUVFqQkUz"
    "d2dTMVBLZ1dNNmc5V3pLV0Z3Z08xUFBjSkQ5LzJhdVJjZkFQWUxmakYrcHRPeGhWaGp3Tkg0KzRW"
    "aHBMRkpCMnZsdi9KejU1ZnRRL1dueGxmeCs4UjJlblh2U28yMkZ6SVdKZFBhZ3FtcFhCY2pTQkNN"
    "ak0xRWRhWExKLzErbjNWL2ZOWkt6OC9iWis2ak1JbVFmUVlZUUN0b1o3QllnZm9BTnNjaWlDdHdh"
    "a25TV1lyU01uWDI1ZnFObi93ZldiMzVVdll0R2lwdGtTUVc2Mk4wckpORGFsTU9IamhDbWdrclpt"
    "WVlMQlowOHB5WkZaYWRPNTdrL3QvK2V6NTQvaDRJK3hCMUdPOWcyY1RjWEFManA4RndISmJsanl4"
    "LzVrbUtaZnFzbUM0TGhIZ2thNjJkZ1JCZHpRa3gyb0JXK0dxQjlsU2I5NTc1bmZ6Tm5qZjArLy9z"
    "LzhyWkYzMkwvUXVRUzV1OGJWanNMdUt0TXQzcEVBckZGMHFXR3JJTUNHME9Md3lZdGl2NDVwMy9r"
    "bEFPOU1VLy9wMEUwNHROMGFON2NEMmdtVmlCR3lvQ1g1Zm81bWVsbGFNZXFVcHM3U0lJaEpKRUhD"
    "NFVUT1VaZzJvL3I5Ly9EN0xqelIxNnhhMC81dUpydjgzNlU4NW03bkFKU1VLQ3cvdUM0Q3lKWmpo"
    "djhXV3NrbFVSZ21taGRXaFNKZGFHVnFIRmxrdS96K3JWRzFteCtVSmVldmtSWFhqektjRVhtTTNu"
    "Nm5uYnJ1SG1tMzlDUHJPWmdqWE05Y0NSSWdtVVFYRkZsK2wwbWhSd2F0RGdVRld5MUJKQ29IUURF"
    "aXFtTWsvT2dQM3Y3T1M1UisvbW1RZCtCWE43QlJheHBvdG9VVHVteDhydldQME5veE43V1gvSnlT"
    "VS93U2ZBT0tlUXBrVUxqRVhJbW9kR2ZvTHhkWk1UN1pOaVFzZytEOVJ6aWtsVGdsZThEN1RTS1Nw"
    "bktDcExkdHBXdmVIYmY4bld5Ky9nb0d2Ujd3YlNQR2ZRcThpTWtCdlFTdkhPMDg1YVdHdVFNdEN5"
    "eXFxT3N1UGxSL2pqNy80ZEI1LzR0UkNPUVBCa3RYOVRISGliaUZjNFp0ems2TllsWXh2OXRWSWpm"
    "Um9rZFFScWJML1ZwRXUxR29zeXhEaVpCSXRLUGQwcHRGQ0s3Z0VRQi90ZWxWLy83ZjlUci9uZUIx"
    "eDV3eittUU9qMkJPTU5uVmFMeEJqS1VHQU5aRGJIbFlFZ1FtcGF6QTM2YkRodEt6ZCsrNS95N3Q1"
    "ZE9yL2ovbmhpVk4xNmU2TGdYU1JGc1RFaEpXR3NSK2lKaVU5ZFZMS2tnR3UwREduYXVZakV0SHlh"
    "UWE4b1VYR1F6cUR2dlNoUC8rZWQ3SDNyUmIzaFd6OWgwNFczY0xoWEVZb0JtWTBtS0ZWWllFT2JQ"
    "Qk9xQUU3cXdBQVNyelFOV0kza1psOHZJVHYxTWk0OFpSTWJMcjZhUFh0ZjBmNWdublhyVG1QRDZl"
    "Y2krZWtzVkJsRnQ2Q1NGTWtnbElFa2MrUXRpMmhnMEE5VXF0Z3NJelZRRlFXR2twbk0wYlk5T21i"
    "QWp1MFA4WnQvK0k4VXUxNFJUTUZzeDlKYlBFd2FZblRSMDBnVDZuTjVHUGdlVDNlUEloWldSOTZK"
    "azJsemdrOEtHVXRiVG5qWDU0Y0pJZnVNTUFiS1dxU1ZweW45TWpZSGxtd2FYM21ZT2wyLytlTi94"
    "WVUzZlovRFpjTDhRTEY1SHNkTjlaaGdzQWs0TnlCb29KTjBTQ1VoQWRvcHZQWDhmZnptcC8rRzdt"
    "djNDNllIZUtRcXNlUmo1S3NSc2NVQjl5TW51V05wM2s1RzZDaTZjbFNrWmxqaDE3UzdNYkhrV3dH"
    "MVVmT2o0SEcwalVHbVdpeVVCUnphSVUvOC9OL29ZS0hMVGQvKzUxaTdoc0syOEtWbjREMVpDb2tS"
    "ZkZuaVhZQzBSZUVoTVczZTNkZGw5cFJ6K2ZhZi94LzQ1VSs3V3J6emxLQ2hkaWVJSkRCb2pJb3FF"
    "S1N1U2p5cE1iNmdDTEZmS2JIWGFBQ2NyeGNrMXBDMEUxeFJRbldRUFkvOVF2NytuWmYwNG0vOEpl"
    "ZGZjU3ZuYnQ1Q3YxdHdlUDhSbEp3c3k2bENWQk9hV3Jjbk5TODNvbGdwOFZoNlBzR0lJVTFYTVhW"
    "cW02Mm5id2Fwa0NCb1NEZzQ1ekZXeVBLY0pJbk8vbVZWSVZTa1dVWi9VTkJ1dFdtbFVTL25La2VX"
    "T0ZwcG9KTjVYbi8rTVI2Nzc1ZnNmZW9CSWN5VHR3TGFuNk5jTEZsaEV3b2Y4SFdmVm9QR1FvTHgy"
    "L0w0dVpwaFNuTlVZMzJ5bjBNVGZDZytZcTRZendwR25kbEh2MmFDWTJOQ3lENERBbERVWTVsSWJG"
    "MENDWGw3bW41UHdhN2t4aC84QzdaZDh3M00xQnE2K3d1eUxFTUVxckppcHQxQ0ZIcjlCZG9kaXda"
    "bFlXNmVVMWV0SXFmZ25SY2Y0NWQvLy8raXQvTUp3Ui9CcGdiZmR4Z1NzQmJuUjgyK2w1Ny9ZeW1L"
    "WTJFOGJYR3lCOGlnbnJGclVyWnNNRkVKb0ZGM04yb0FMaEFpUWZNNE5FM29MaXdBa014WTNPSk9l"
    "ZjUzL3lzMkZIcmpIWDlOdTcyZVE3MlNzbkIwMXJSanY4R3FwTldhUlFVT3ovVlp1YnBOUlp2OTNa"
    "TE5GMXpQell0SHVQdC9uMU1PdlMzWWdpeDErS3BIMERKK3ZnU0dOajhuOCtBbldwTlNqNjNqbWRE"
    "MFlBVU5kU1BZb0xqdVlxeWM3TFRSNmdqbG5xZmxoWi91WnUrT0ozWCsydSt5ZWN2VlRNMmNRcThT"
    "Rm90NVBFSXI2V0JWRU5JWU5SVUlDTjZBRnlXTjNkRG9sNFpxWUxEU0lrdmJpQnFjYzdSbnBvRm9G"
    "Qnk3RGpoYU5vbFZubDFIbXJUeFFOa2JnQnV3ZGtXYkZSM0xucmRmNGJubkgrYUIzL3g5Rk8yN2d4"
    "RDZvSjdNT0VLQXZuZUFJV0RyMkxoZkZqbXNvU3k5NWtjNzc0czZLaE9jNUJDUllmdWtDVDQrSm9U"
    "c00wQUZQQVpKRW93dnNRcnR6aFNMdlQ2d2tvdnYrRE85NFRzL3diWFdjYkNyMkNRbnNiSGFMa3RU"
    "dEFwVW9wZ3NwNmdLVElDVnEyWXc5SG51cVh1NC85Zi9nZDdPcHlScGwxZ0p1TVVLQzlna3ArOHFs"
    "RkFuVVdvUHArVXJYVFZMU2RuWHlML3FjNEUwKzQxUlN1ZFlKTGFKTkF5alVkSGlJS0RrN1l6dVlJ"
    "QUF1VTF3QzR1WXhLTCtDTS8rOGorSWhwWmVmZHRQMkxEK1hQYlBEU2dHTGdwaGJiejBxZ3BhVTIy"
    "NkJaalVNQ2piN084NnRseDBLOFVQK2p6NGQvOUdXZHd0SlgxU0FnRVh0NmZ1MW5CaUJ6ZDBkREor"
    "R2xLcHhGVHhHQ2x0akhKRGs4WlBVeGhhdThUUEt4YVBrQWwwOGphOVlqOEhIdit0L1BhVlYzVGJE"
    "WGR5NmZYZlljV3BaMkZuTTRJa3VMSkFOVVdDUVlNbDFPSmxORUdBUWIvQ3BpbDVic2l5VGxTMFNZ"
    "eDJHVlVHcFdLTjFBM1BYVXhYbTlxcnJIYjFId3o2dEl4alpscXdiaCt2UGJ1ZHgrNzdGVzgvZnAv"
    "Z0ZrRktiS0tJRjV4M2VLSzBzTjIyZFB0aGJHMGxROXVRbzRpWk5udG5mUCtjM0Z4K2dvK0pqMWow"
    "TFU5Wk5tUnNRc2crT1NhRTdETWhBWk9qSXZqZ2FGdEJ2QU1zcTg2NVVHLzkvbDhnMDZjelg2U1VU"
    "akZHa0FveVN6U2VIQXdvalNWcjVmUVhsZHdFRU1lTHo5L1AzYi81dC9pZHp3b3lvRlZXK05LVEFw"
    "aG9HS3RHUVd6c2V6aWNsY1BZQkdlVy91UW9pVy84cytweE5HWW5BWm9KSGVyOVpLTGRBQkNiUnp1"
    "V0dGRTM5N1VtY2dKRlZVSUdLWUtXamh3d3psSzZIaVhLOXQvK085RXM2SFYzL0RQYU0yZFFMU3BC"
    "TEZsT1RHOEhhRStuN0pzclVKK1E1QzBPOVhyWWZEWFgzUERuek8vYXpTdFAvRUxMK1FVUkV5TWdN"
    "UVVIeTF0Ym5yQTRpamg4L0pjWUpaSWthU3hBRWtiRFdvQ3lJRWtZOXBGMUlSS21DcUVjVkxFYU9z"
    "c3B1dS9LcTcvN1gzbnJ0VWYxc3B1K3l6bVgza3krWWlPYXorQTB4UVVCSHpBK1ZwQlpuNUZvWU5v"
    "RVZDdlUxV0ptYXhDeGlKcmh4SlJZWWl1dWtPRXFLQ3VQR0llbzRQb1ZLNlpiVExjSGRBKzl3Wk9Q"
    "LzRabkhycUxjdmVyMGNyQ094cXRxRFVHa2haT0J6aWdxSHdNbG82ZENFWnRMYVkydzMycDQrUERr"
    "SlNkMEV4K2dpOFpRL05YMWFXaS84WVpZMExJUGhVbWhPdzRLL1NqRmdWTEpvM3hIamFqTzRVWCts"
    "NllQbldMM3Y3RGYwbSs3bHoyekFjMFRUR210bzFNb0J4VXFDcWQ2YmlpWGxqb01kTnFNNU43WHR0"
    "K043Ly8yYitGZDU4VmFSVmtsYU1zZTFnTXJUUm5vZXBIVzRZOGorR1ZJVDU4Z0oxY0doK0ZKbHBt"
    "bHYwZWp1cXR1T1ExV1FKVjdGVTR0RXZBMVNSWm9kclBjM2Y5QnpRWWJ2dmVmOGVhbWRPWTYwWUNZ"
    "WktVMU1EY1hNSDBkRTYvZ3FwU3NxekRvY1VTYWJXNS9ZZi9IZk9IOXZMMnMzc3hhVURMeFhwam1s"
    "eDV2U202Zk52RGtqOUhtUHFjRHA4dE12VjU0OWg1OTQ4SFdlYkh0cXpVWGdpb2c4cUZZZERJV0FG"
    "SklSaGFKcUVvRitMelRFNzV6aFB5eEo0MzJmWE9hM3I1elhkeXhubFhNdEEyYUlMSG9GaFUwem9u"
    "YWtoTXdLcUNoV0FVcnk3MjNaU1VKSWtHcndNWFRZWVRFd09iQnNXcWtKcUsyWTdCK3ZmWjhjeVRQ"
    "SFRQMzNIa3hRY0VYUVRyb0NxR3RhTUJRK3l6M2xRUU1kU0p4WDZDb3lNdDJLR05TRHlEUjlIejhj"
    "WEZwOTduRTV4VUdGK1VqdmV5L0tnRzR5S1dKVTZKdzNuVEhPdnBFd0RKVjkzbjVRdmRQbGwyZnl5"
    "RE1oekNwRTREako5RU1qYnhTUUhPa2VWVGxJVUZzNDRMYi9sTE5sMzJYWFl0cFBoc210UkNiNzdI"
    "VEo2U0poYUhZbHNaM1RKV2dTVyt6N3FXOHVhTEQzUGYzLzEvWU5memdsMkVzcUJ3ZytGRzlWMVJm"
    "M2FBWW1SN3NHUVBESDlaU3RDT1pZTXhmUHdMUE1SZitmTnJlS2VoNE9OaHA3cm4zM2o2WjhuK0RU"
    "QVk3YzJvSnpRWUJFT01hS29ZWEcrZlBQK0x2OUhWV2M1dFAveHI2RXh4b0c4UWF4bFV5dlIwamxQ"
    "SUFpVEJVWlVCWjNPT0NKajJlbTc0MFYvei9wN1h0UC8rZHNFQ29jZDBLMmR4c1QvNkVwckMwSmU5"
    "QWxQRU9YdU10eW1HVU1mK2pwWEsvaUx3UlIzZjVSeE9JUGJZMDlqanNubXN1WDZYblA4Qm9uZWZv"
    "WFFqc3dnZkJpQWUzSDcyUHZGTDJmdk1mWHJaTi82Y0M2NjRtVTNuWHNGaTJlTFFmSVhhakpCRi84"
    "RE1KMlJXVVI4b0FoaXIyQ1RCaStDQ295b3JralFoeTRUZ1BNWXJxVEdraWFValhYcTdubUQ3NDNm"
    "eDlHUDN3OXcrd2JqWTlOYVZ0WG1GMW81aWRRK0pvRXV2MldFVXJKNGtoK3E1K3JzT2Yxc3VaL2dz"
    "ZS85UGh5OTlmUGlLajE5Zk5LSUhHWWd4R0dPaURySjI2SytxaWhDU21ING4rbVhHQlVJWU92VmJh"
    "ekhHZ0RHS2lJakluL1RVKzZLUHorZDlma3dpWk1kSWx4eWJ2NGNSRVd0U1ZrcnMyeUpRZWdQcEtq"
    "WmQrVTA5OS9JN1dOQnBLcHNqQnZvOXlCS0RtRmlPYnpQRG9JSjJHNnB1bDNNM3J1THRGeDdtdmwv"
    "OUxlWHVGd1Rwa2xMaXFzRlNodGg4WmxRcmYybzk5OWQ3Q1Bta1dGcWxkMXdjS3pxMi9ER0phY3dB"
    "b0lyRmdYZTByYUZmSFpUN2Z2SHYxV1F0cnYzZVA2T2R0U25VNGxHS3hzT3VjcVRCSUZsR2tFanc1"
    "a3BoZHUyWlhQK2R2K1RlbngxVzVuZEsza2xabkQ4Y0Iwc3p2bTFOY2NMNDRvR2hzNzhNLzM3Q2k4"
    "K0cwUEhJMEpoTzZualBXUTQzWE1FSGhJQm9BTzlRU2xRTDJmN0x2MkhIaTgvb0ZkZC9qd3V1K2hh"
    "bnJ0ek00Y1VCM1NJaHl4SVNHN09LRGdHYm9rWW9mY0FIVDVCQUswdnhib0FyKytSV1dEVXpSVzRE"
    "Qno3WXc5dTd0blAzMy85UERBNjlLUXdXaVN0Q0JSY3c2ckJXOE9ycTQrc1pQOVJCUDZ5aWV2VFk1"
    "RnFmNFBPRTFBdTZjYWYrNHo1My9POUg2V0pPOW1xa1kyTkN5QnFNblJ2SGpDMEpMTEVZVUtMWEVk"
    "VHBqNVFWWjIzVkcrNjRrMU0ybnNNSC9icWczSUVFejh4VWk4SGlIQjVoZW5xVzBrZjUwaWtyRSti"
    "MnZjNkRkLytVUXk4L0lZUWUwQ05vc1RRVkUrb2NoVUswWUJnbElpYW45WmVIcGcvMkVpSWtvNGlN"
    "TlZENUhtbWVVM1VQeUwyLy9UdGR0WEV6bXkrK2dXSnhBSFlhRjRRY2h5Uks2U3hpaEZ4aFVKV1U0"
    "akN6TTV4LzNYZDQ0KzFYZWZmQi80cjNYUUNTdE83RU1CU2FOMFFya3NXbFJaaVROTUd4TUg3dFNP"
    "UDZLeG92ZFIxQThIVGZmRkVlZlArZzduejdYUzY3N2x1c1ArdENXcTBPaTRXeVFFYmhZNkZObm1m"
    "WUJFSmxrR0RJQk1xK1p5cHJrMDlaTXVtUitRTWMycnVMUngvNFBhOC84Q3NZN0JXa0gxUGZhQXk3"
    "QlUrb293eEMxTWlac2FLRmNkL0JDU2I0SXRFRWVKWkhlbzVIeUtKYi80aU1MWC9kMXoyaStGbHhj"
    "aE95bzg0TnN5dzdOV2FEb0V0Zlp5VEVsYmRZTUIxSVZuTDVUZC9oN0F1dTRZT2VSdWR0WWwvRW9I"
    "NG85M0xPVWZZSFpKTFNNaDViSGVEZVgvMG5kajMrZThqSzZBMDBLT0pxdlc2c3JLTU5nbnI3N0dS"
    "QS9vcmhhTUlUSlBhV0JnL2FKNW5wNEE2OEkzZjkvTi9wbjAvbHJOcDBNWWVyRHNFRnJIaU1XQVlD"
    "M21sdEhpc1ltekpYbE15MFZuSDFIVDltNFlNZGV2aTFoeVJ0cmNEU1IwTVpUMDhKQkcwYTU0eFgw"
    "eTJGTHI5elVvK1BnZUhWTG1HWWNrRVZveFZCYWlaa0V1anVsWGNmL2hYdnZ2MnFYblg5YlZ4NnhR"
    "MmNldnBtNXNSZ0phTlpMQlZsN0dPcUhsS0Y2Y1JpWFpkT1VpTEZJVjdjL2tmdXUvdm5sTysrSWpC"
    "QWNvRmdVVmNTKzJGNjBJQXhNR1RWeEhNSldLSmZIVmVKVFREQm53ekxlbG5DaHhPdDBXSnhnby9D"
    "eVUzSTRMaWtiUFQzSlNJY1JPdStoZ3JCV0ZSenNETnN1L0Y3ZXNtMTM2Uk1aaGw0aDVxRVZJVFV3"
    "bUFRV0NoN3JGd3hCVlZGMGU4eU96TkRyb3M4ZnU4LzhQSkR2d1IvVU1SNnd1QXdxWW5weUNXOTV4"
    "aHR4aWdXWS9DVHdmaExoelRuakk3eWcxcFgvbFVlMm0zRFlyOGJVNXJwRklNZGo4dDl2K25vOS83"
    "Si81bDhaZ3FuaHFJc3NKS0FzY1FtMFVLU1d0UWFlbFdnR0FpYnRsN0ZOYmYvaU4rOTk2Wld2YjFp"
    "VW91RnVrMmNnMkc5YmRPRW0yTjRsZFhueS9qSzR5U0ZOblltVVd3RzZMQTFsZ0VJWlRUaUZRZnBk"
    "Q1JNZTU2VHAzNzVwaDdZdVozenJyaUJVeSs1am5UMk5GcjVETUY1VkRKc1p1SVlVVUp1QXJrRTNu"
    "cnRhZjc0Mi8vTXZoZnVGOHdDNUNXVVhiU3c5UUZzdEYrQkpMT29EM2dmTFhLRzI4dEp6cDhuK0ZJ"
    "eFRyckduZnFGeHJGL1RPeGZDN0tYRUxVSktmdElUQWpaa3NtcUtWMDZCbXJCdjIySW1ZQmlRVG9r"
    "YTgvVkc3LzU1MHl0UFlNOWh3cGFVeXR4M1lCSm9PaFZkRG90QmdVVVpTQUpuaFhUR1MzNnZQUHlv"
    "enp3bS84Q0M3dUVKS0JGRjZzZVk2SXhlNUxVVmUvTDB1M0RoWHlkdHZUSDJOd0p2bmcwNVBnb1Nq"
    "eDJDaVZKSk9SSkNxNWFnSllGWDdIMzZYdmxudGFNZnVNbi8zZGFkZzJsQkNwZllXMkxOREZvNWRF"
    "UVcvZWtXVTZseW1KVnNmWEsyL2xnMXc2Mi8vby9VcFJsck55RHV1ekVEV3Z5anRxZThjcmdDWWtm"
    "b1RsV2pkQnVTTWJpZm0xbFFyOGNvS1hEWm0yOEpGRE95enRQN2VPZDE1NWl5OTUzOUxTekxtRHpH"
    "ZWN5TzcyT1ZqNURLKzNnQ21Vd21PUGRuVy95eXZOUDhNcHpEeElPdmlYb0VYQUw0QXRFd0VnR05r"
    "VlU4TDVDVVZ4VkhjVzhKbFBaQkY4WmpEVVdOOFlzMFlkRkFoWUoyYmcxQm5yU21pdDlJcHowaEt3"
    "WmgwY3U3RWZiSGtBOStkWlJoUmlwTmFpMFlIcURYbmJUOTFtOTZVTG1CNWFxanFCWkU4dmNLMEFT"
    "YUNVdGVnczlsSks4WTluNytyTTg5T3YvZ243d3BpQTk4QjVMaFpWaGx4eU1CVDNLYTJvbzYvMzhk"
    "OFlFbndxR1VEZnRHVjhOQ2lxSzJGaVoxTWtzeGtOWjlpQ2ZnbUtPbmZmOVNsNDgvV0k5KzlJN3lG"
    "ZWN4bnpYa2VLeEloUWFVRks4R2xLZ2t3bnpDMzFtVjYvbjh0dituRjA3WHRXRE94NlJvQ1dDaTBH"
    "VzVUR1U4U2pZa05UcjhOZXhqTmdFR2lQUzQ3dkxBSzcyL3dzNHRGeEFSTEJKUnBDQzBLM1k4YXUv"
    "bFIzVDYvU2w5UnVZbVYxTm5yZEJEZjFlais3OEhJZmVmQzM2aVVrSnhpR21RSHpVaGhtQnlqbEds"
    "YjFMcjJtYkhEdEtQc0VFZjNJY0k3bzFTbHRLREZEb1NFUDJVWllZRXh3Ykp6VWhhd1pkYU1UeHkw"
    "bDhHRWJHeHArSDFLVyswbVoyODhWY2ZjdVBXSFE1dlZLWm1wbGxZYUZncXBVandOVGFsTDM3S3JK"
    "T1N0NXUwOWFLeFVQdjhmSVRkN1B2eFljRk95Q1JnSGRWTkYrdnorRXNOL1NMWm9Zd1EyMUxuSExk"
    "aEpaOTVURHUrajlxZGowb0E5T2RqRzYzUkFXUzFPQjZDMkJTTUFWUC9Qby9zV0xOcVd4Y3RSWUlP"
    "RDlBcEUwd2xpUTNtQkFKdWszQVNzSjhaVG5sckV1NTRwWWY4SWZkT3pUMEI2SjBHWit4ajY1Zkdo"
    "VWIxSnMxZlBTa0x3bzVLcVc3RkhaTXY5bFV6NFpRVzg2RUFtTXRZWDYzSEpwN2wwUERGOEV3OTVu"
    "VjVuUytBdWRRUElJaUtvU2daSW1sOGc1VkpVbWluWUQzbnFEeHVDL1ZUUjhyeURBWkFTYjQwNlBS"
    "angxUDJIK3NueE44TkQ2U2tIM1pQaXhmeXNFY0c2RFQxT0lxVDVKRVBWQlFnOWljWU5xUXJOWnYv"
    "K2hmTVVoV1k3V0Y4eFZTVkt5Y3pnbVZ3d1hENHFKaGRtWEtmQS9TSEJLdGVQR1pCM251OS85RnNy"
    "eWdLZ29DRlJiQmgvaWhBZWlOazdIaGhBcmdDRitoOC91em5oOWY5dXMvdi9OcnJLMVNMZHpTb0Jo"
    "ajZQZExUUDF3S0FQR1NQVHFjWDA0K0s3Yys0dS8xVHRYbjA1cjdkbUlaZ3lDcC9TUVNCS1B2aWl1"
    "VjVCbUNXVXBERnB0enJyNFJzNjQ5Qm5lZmV4bkpLMk1xajlQYmI1QW1zYUc5ekxhbFByTE50c1pq"
    "bEdDY0dMaU14Mi9aWVVONHdzdnFQZlVHSWNOTUl3RVVOKzNya3RDM2JEYktHbzlFRkNwRThkaHJG"
    "S3Rac0JhOTBVVkJPK3E0V2Q3TjBhdTZtTTJMT3h1UXByRGcvbnhpTmlYUFg1UDhEVkJVelU1dG5J"
    "eHhzUklXRkJVcFk2T05XWms4ZHdLWVppeS9KSTIrNHM5L3ovdjYrZnJNaTUvL2hBRkNiaktJeExi"
    "NFJtYkFEa3FiWEFwWjE5NUN6T25iY0VuTXd5OFJTVkZ2U09VQmFnbnRSSW54d0k2YmNoTnhmN2Ry"
    "L1BvSDM4RnRvY3Y5bUdwTURYcEN2VXRwaytiRmpETHBvaGFMTzVsRXQzNHNqRm1Nc0dRU2pjenFF"
    "SkRwcFVFRFJhanNUYldCQ0VKaWdrVnNJamYrWUk4Lzhodnlmd2loZXVoMXBEbUtjR0Roa0NDa2lh"
    "V3pDWUVwL1FIZ1h6bFppNjc4VTdTMDdacTFSZElPcERrS1BGY2xXWU1iRTRRQ2ZFMmlhZ3NnWXpk"
    "UmpCRDBxUjF3VVp6ak1kdlFCM3hjaWdWVUVLSUVURFZjZjgzbHZqQkxUOEdrMEY0Z2hNS3g0aDhI"
    "WXVZZkJRWm11Qm9UTWFDR2tkVlZtcE1WeHJpUUJvQTU0RjBDbndPYTg3UWEyKy9rODdLMCtsWENZ"
    "UEN4eE13T0lwaWdQY08xZGg3TUxjd200R3RqdkRJM1Q5SDMzdEZMSXRZS3FqMVIzRVlqNjFaNnB3"
    "SFM2ZUtzY20wV1lSTWp0NVhFR09rRE5BZzhZWTB5YXFoMXN0UVlVMEYvZ2p2UFBvYjNuL3phZkpN"
    "TUdsQ1lwWFVLQzJycEtKMU90MlF1SkxlM0FJRlUydzgvM3EyWFhFN21CbXdVMkJidzhwS00xNXRN"
    "QllaRzdvODFQMEVKbWhvc3hrdWpCaGJJSGtNbmdRbEFUR29qSzdOYVAxcktUQ1V4bEpnS1RFVUNr"
    "N0IxZEd4VU4vR1pjMEJoNmRhc2cwTmhsSS9aVFFFREZsZ1dIYWJZSUkvUFpiMnNseEt4aVpFN05O"
    "ak1pSVAwYXlCUjRQY3NLb1NhTFhiUUJvblB1bHd5ZlhmWnVPNWwxSDZoS3FLL2s5SmtoRUFiOENM"
    "VUxnS1gvV1p6WldPOW5uOXlYdjU0UEhmUTlKRHRZdXR2WWJDTUJEY25NaE5vMnZHbU9KNDVHV0Ny"
    "d3FPYlVVd21peDFTTC9pekRyaVNBbzREQVhvSXN6dmxDZnUvU2xhSENTekpVWUhDQldwamFtQUtp"
    "aXU4bVRXb0NFdzEzTTRNOE1GVjl5S09lMDh4V1VnT1lpTmZUSjFaTS9TTEM2TzFrb3RjL1UvQ1hH"
    "c2I3ODA2bGxqaVh3Z0dkMDNkWU5LYVc0V05DVTJxUmVDbDJHa1V1Rm93L0psK0RpWDk3R2plaE5N"
    "OEtmRHNjall1RGZaK0U5cE9vNVA4SkU0dVVmakdzZHV0aEoxTnRiV3oxRUJTYUVTMkxoVnI3ejV1"
    "N2gwRnVjQ21UVzBzaXoyK3BLRVlITTBiZU1OSkFSYUxISms1M1llK05XL2grcUFFTG9ZR3hob1kx"
    "bmhXRG9Gaks5K0ZUVEVET3J5Zk1rRVh3R01SMVhHSjh0UTA2OVJzaXYrQzdGaUR4ZnYrd0d0bGtK"
    "WVlQN0ZSK1MxSis4bEt3L1JTUldEdzRXQUY4R1lCSUtRMllROGF4TzhvZThUMW0wNm53dXZ2QTFv"
    "Z1JNd2VhM2ZPTTZrTFpPSmZDbWFhTmc0RVF1MWRjallUY2R1NDIyekpJenRhQk03YW1oRHlzWnZk"
    "V1N0anBRdEoyYWpNV2k4MnR2RU1QaFlLRnhZZXNaTmp1VUVmd29zYllPa0h5dEM5bUhDL3dtT2pa"
    "T2FrQzJOaDBIVE5tWGM2aUxVRmVuRm9JU3NBNUp6NFZVM3NuclRWdVo3QVlMU1NSSVNLNVN1WWhD"
    "Z0NJYSt4cVJVS3dQdEh1VEpQL3dEdlBleWlPMUJXTUQ1ZXF3ZDF0bUhzYzhmM1dKajRZQmxiQUFl"
    "L3Zta1BueGZBZFJSa2Zyb3lMS2sxOUhwcGFqakd0ZWVBV2dZWUJNSG9jdHpmL3c1aTN0ZVk2WU5h"
    "WnJpeFVKaTZlU0NJVEFvQXlFWXZQZDRCMnBuMkhicDlYREtHUW9wU1BRR0dwKzRqMDNnSitjT0xG"
    "LzZqQkV4T2NhTlViL0xTTFpkL1hodFhhR2VVWE56SDFteGhqcGZxWEZSTlQ2dnlmSldTTXV0ZDVa"
    "aXZPaGdNc1ZOOEtmR2tGalZKQ3lFY0JRcE95NFpFMUhrby90Zm51eVlqTXJVcEdoWk9HRmtYQkQ5"
    "eEVEQUtjbVo1K29sVjkxSXp5VU1na1dDSjdNQjhZN2dnVFNuTkJrREw2aE5FRi93eGd0UDhQSmpk"
    "NU9aTHEyd1NNdlc0WXQwMmVmS2FBVWVpWmhiUXNhV2tyS3h0TWtFWHg1MHlWRUJSb2MwVmtneW10"
    "Qk5HUDVCbXdNcW9ENUV2V0dxc09jVmVlM3hQOUNmMjAvV1RnbXBVR2w4SDhFenFEeEZnT0E4dml6"
    "b0RqeW5iTnJDdHN1dWhkYTBvbzE3OW1pcmpqOEVUZ2JIMGRKbkxOSjFuTjBpZ0ZYRnFwS294c0lN"
    "N3pIQkk5NWpnOE9xdzRZS0d5b1NyYkE0QkRlV3JCNW5aQ090R3NlOUhYczdKdEd4Q2I1TWZGd04y"
    "Y2RwUWo3QkNDZjliTDZrVCtTWXlHTko1RXdnYmErQTBPYXM4NjdpMUUwWE1yZm9zYWFGSWNYR1dC"
    "cEpMa3hOR2JJTVRBamt4aVBGWVo1NDRDN0M0SDBoSENZeklSSzM0MEdhVHo0NmtYcFVXbU9TdXZ3"
    "SzRHam56cU95eXNlYTVHczlWNkJPWWZrS1V5MkFkSG5saWJzNThPNXI1SFU2ckY5NHlrcEJMSksy"
    "eU5LTTFGaEVEWlV6dEdiV2NlNUYxMEo3RFpEZ3hTQmk2L1RiMGxaZ1VoZXF4Q0lETXptRkduekVu"
    "Q0hIMkZHUm9JMXVBa3RLY2hvY05jaU9wU0Yxekh4NjFHSGgrR05BZk42a3ducUNFd3l5UEVrL09Y"
    "dVBoWS8wSWZ1OGZUWStLVnYrUW4xeXhuSUFpWSs2SDA4ckRuWW00SWxCamVBVHFyN0N5alAwa210"
    "L3hFSi9CcUZDWFJ5Q1JhRHlKYWFkNGp5MFJGQS80TFIyeXFOLy9BMTczMzRDd2lFQ2dYNEZTV1lw"
    "blllUzQyakNSbWt0T0xvMTB0TFdPRjl1cGRXWDdlUHlXVi8vMlh4cWxoNmhxQTliL25wR2d2cmhn"
    "L1VQQVd4SzVTdmFDYWdyVUlWaTRYMTUrSGQvcDV2T3U1aUVOZVJaUmtpRW9sUmFxYVVxQXUxV2l2"
    "Y0JLOEtoK1pJekxyaUJUVmZld2E1NzN3SmI0a01KS2tTZitRcHdpTVlnWEV5eU5SRld6eGQ1RG4z"
    "MWZiQSt2RmhtdVBuMVQzK3M1NDA5ZHJ5MVZxeWMxUEhmeHY1MlBDSVdsajN2NkNQMVVYdnZ5OSsv"
    "SnpaTzl2MW5UT3dXMFhpTUdReCtpV0EvTGtFYWwvN2dheFZIL1hmVjhKbjI0Y2tXWFR2cEkyVERz"
    "NGNtSlJnUTdEQ3FvUUpCRE5EbXJFdXVZMnJGQm9La0lIbk1MbW8wakRWcGdqRWd2a0xjZ0ZOWDVS"
    "emMvVHJQUG5ZUExPNFRremlNalFPcTkzWEpsU1FmT3FMcWNXNFJrN0wzcndhV1doQWMrMWdkNTBF"
    "MWlJbkVhRmkvSnhXNExvYy9lSWZYbjN1VW1jeGpUY2xnVUNGSlN1WEIxVTd1bFF0ZzBsaElrcTdn"
    "clBPdmhOV25LWm9nSmgxYVpUUnM0cWhFMk1rMTFuMUt5SkxiOGE3Smo3b2RIeCtQakRYNCtPODd3"
    "UVJmUEk2cXBxd1JVNW5MbGljZmt2MlpJR0pDeU1ZcXB1SVBqNHhWVHRrRXZDcTBaL1hLcTI2ZzNX"
    "NVRWWUVRQWxWUXZJbXU2RW5heHBJaXFxVEcwVW85TDc3d09ITnZ2Q3dRYUdWNWJYTUJPalFQblF5"
    "cEp6VWtvSFdFcXVIb3hxYWdudXFEWGZMTW8vZmp1Z2RwV1k5M0JkWkdKWklrQ1ZoUUl3U1V5Z1hL"
    "eXJGbDYwV2NjdVlGVUNXMStoQ1dSSUNXbkc1TC9kSW1tR0NDQ1k2THhneTJNV2lxQ2RpSGFjUk85"
    "dWppcDhHRWtCMTF6alNWVXpsSUZ2dlFTTUtwbTgvbmpMTzJvVURoaXBpNkVFdXcwWGRNZ0ZCQklq"
    "RGJTdm5ndmRkNTRaa0hRU3ZRZ0s4Q1ZlMERLY21RbVUyaUZDYzdxaEtvelVNTlNHS2pndC8zMmZm"
    "bVM3eiszR05rRE1neXhUbUhDeDZUUm1LV0pMVmtQQWpkUVVGbmFoWG5iYnNhbUVKSnNFbGVGeFNN"
    "Vmh5ajA5MHpjZTZmWUlJSlBpNk9KZDQvRmltYk5CYi85SmdRc3JISWdRNy9keUFKS2kwR1hxQTl5"
    "OFZYM2tCblppMVlRNUphRU1HbUJxZWdWcWtjZUdmcFpDblRMZUhsWng5azRaMFh3WmFnSGxkRi93"
    "d2pFRUk5Q1RZbVp4T2NuQmlURkhtaWVVSVpGREVLMm9lRnZUejEwTzhvNTk1bk9vT3k2bE1HVHpC"
    "UWxDRjZrSXBnczV6S1FiOFV0bXk5R2s0NVY1RWNaMnVIV0tOSVhYb0N0WGJOK0xFVXdnUVRURERC"
    "eDhmU1ZDWDFiV2wwWVVMS1BqbE9ia0oyTERGR2MySnBBcVRnVW1aT08xUFBPZjl5U3JVb2hpUk5F"
    "YkY0b0ZRWFJkSXV6bkV0WStnZTJzT3J6ejhDdmZjRktURm1yQUpQNG5QaDVCTXNUbkEwUkdOYVBF"
    "Z1VqSmZlb2NFQkJmaDVtWC90V2ZhKy9TSXBKWWxWckxXb2dTcDRFQ2hkUUkwaHFORHRWcXhhZHc1"
    "bm4zZDE3RzNweHFOalRmMWZnMmJoTVNGbEUwd3d3VWZqNDdSSU9wWmIvd1FmSHljM0lhTXV0S3pQ"
    "bTVIa3NDbUxTNEZwenRsMkRTdldiYURuQWk2RVd1aGZwNWxFcVlnbW5RSkkxZWZWNTU3Z3lLNlhR"
    "QmVBa3NRS3FXU2tObzNWS0kyL252OHcvNHNKdnU0WU4yOVZGUkJEVUVBcmpIV2dYU2ozeTB0UFAw"
    "QjNiZy90VEVuU2VKNmF4T0lOVkJyd0FRS1d5aWNVYm9yekw3a1pWcTVYSkIwckU0ekdaNDNOUm54"
    "VW1TakRKNWhnZ284TEhSc3dZaFhsc1FlUWlmL1lwOE5KVDhnTWhyRUFWaVJsbXRUc0tvUHA5YnBw"
    "eXhXWXpncWNHbHdBRUt3VkpDR21qZW9tNGtud2hQNDhiNzc4RE15L0w5QUgxOGRWQTV3Nkt1L3hH"
    "a3VKMDFackl1cWZZQ2xNVXNmK2xkUUVFa29JUFhZOS96aEhQbmlYVENyUWtxb0txRWlzN2syU1NO"
    "Qk1na2pPWWg4Mm4zTXhzMnMzUVQ1RDdDWVEvYTRDWnN3ZGZvSUpKcGpnMCtIRHlOYUVpSDE2bU9X"
    "T3V4L213UHQ1NEtNKzc1TisvbkpoNGNlcC9oaStGa0REcUMyZGlmT2htdGl1aGlyUVdiK1ZjN1pk"
    "VDZFWkpXRFRMTG8zZWNVWU1MYTJ5dkFETWlrNXZHODNPNTU1Rk53aUdBZStSUEJMTXFNaFFEVVlm"
    "T3A5K0ZYQ1o5bi9Yd1g4cWMvLzVUQVF1KzBNN1ZmaVp3WlhJcUVQVXNIaUIvTDhVdzlndFlmUkFz"
    "RmhqRkM2YUd4UmVSQXNRUks2SmRqV0dpNjQ3SHFRSEVnZ3lRRWx6M0lDWU5NeGY3UXZHRi9tOWYx"
    "RmJQL0poaTk3LzMvUitMcC92OCtLc0d6MUpraU1LQURlZTBJSWhLREQyTUs0bmt4RXNOYldFaUNG"
    "VDNFTmZWSys4RlhpRjU4R2t3Z1pDYWIyRi9LQUQwVHRqUXRnY2phZGVSblNXa2RKRWxzaDFUb2NF"
    "VVY5d0xuWUZtVjJLaUV4QmErOThCZ3M3aGUwaXUyNzZzOEp0V25vMGxNZ1RGSkdFMFFvWXhIVGFM"
    "c2lnT2dBdEdELzdqYzR0UGR0cGpLUVVHRXNXQ3N4NGtxamV6U1l0SU50VGJIdTlITmg3ZWJvU1Zh"
    "VHZSQ2kzakdNRFo0VFREREJCQjhYeXNjalZoTXkrK2x3a2hPeTJCQWFETDVKNVppbzVVR0I2VlY2"
    "enJhckNIWWxBMjhKSmtGTmZHSmlvR2tjYkNYUXlqM0Y0bDYyUC9VQWxGM1FnTlRpL1VqRTZramNN"
    "UnpiSnpoNUVUaDI1dHByclJXekFTam92dk1LTzE5OWxqWWxOaFN4VXJjaGJUSWlaVFkxZUF1bmJk"
    "ckcrbzFiUVhQUUJHdVVvTkYzeFRkRnZwTkJjNElKSnZnNEdCOHJQa2EwYVJKaC9IUTR5UWxaRlBD"
    "SGhpVUppSzJiUlV0Q2U5M3ByTnR3Rm91Vm9lOE1hdEw2Ulo3RUdGSmpTVlJJalVBMXg2NjNYNkMv"
    "NnpVd0ZkWllHcVBpVWZQeXNmanZ4SUpzZ2hwUnQ5aTBNSXFWa1NyZ0JheTFZQVhLZVhubjFXZXBG"
    "Zy9RdHA1cVVCQkN6QjZJS3FJaFZtQUtMUFNWcVpXbnNmR01DOERPb0Y0eFZsSEtPa2RhTHpqMHBM"
    "LzhKNWhnZ2srSjQ1T3g1dWRraHZ1a21JeklUV3NaWTZEV2hFRUEwK2FVMDgra05iT0tYZ1dWdGdo"
    "cXNhSm9LTEVtUmhnc2xxazhvU29Pc2VQVko4SE5DY2Fqemk5dFVUTnNNRzJHRDQyYTJreHdNbUpK"
    "YjBJRmdxZGg4VnEzN1hMQmd6Z0lBL2EvOHhyNzM5MUJKeFc4aTRheUJnak9ZWUtTcHdJV3VyMGUy"
    "RGFienJ3UU0zdUs0Z0ppcXNpL3hOUVdHT1lvZmNnRUUwd3d3VGcraWxNMVpHd1NJZnQ4TUNGa1JF"
    "RTBOdmFWRExqWVVUeWQwazJidGtDU1UybXNwb3phbTRBWU4zeXRVY05VbmpOWTJNZXVuUzhBZmFo"
    "NkNNUW8yYmpyUU1QQTFFeDIvQVExNG9rUkMwenFoNVI2SkJTQzE1aGpUSUVqNzh1dU4xOUIzSUJX"
    "bGd3SFMwTkFOSkFZRUJNSXRkZmQ2YWVmdzRiMVo0SmFWRVBVNGc0SFRqdlc2M0tDQ1NhWTRNTWhJ"
    "bEhVZnd4Uis0UjhmVDZZak1iVWxTTnFtMTlBbFBiTWFzNDU1eUo4cUh0WkFrVUZFRWhNUU5Takhq"
    "S1RFSnhuejU2MzZPOS9GN1Q4LzdQM1o4R1dIR2VlSi9iNzNEM2lMSGZMSFFrZ3NSQUxBUUlrRnBJ"
    "Z0FaSUFsK0lDc2xoVnJDclcyajJ0VXZkMDk0eHNXcG9ubVVrUGV0Q0xUQ2FacEpIWmpOUXlxNUY2"
    "dXJ1cXU3cW0xaTRXaXl4dXhYMERDWUxFVHV4STVKNTV0M05PUkxqN3B3ZVBPTnU5bVFDWUNTUVNO"
    "LzZ3ZzdnWjU1eUlPQjRlN24vL2x2OVhwd2dZTkZyR2ttWm5zWksxMk1rd2FOMFh4dGJTTVNrVG1u"
    "TDNFTUdYRUVzT1AvMEVHMmVPMCt0MWs4c1NjTTRsVFNBZ3hvcThtek1xb05mZnhiWFh2RFZWbmFC"
    "SjVGUlFoekVaYlE5czBhTEZLOEZZN0hXS2tCbGp6bG5IY2lkbUpaOHZXa0kyTHI1Y1o2bXBnTzNo"
    "Vmc2eDU2cWJHSGxQOUo0WW9CcEZBb0xhUEswUTFOUExJUXpYT1ByaXM3QnhVcUNnMHpWWUdoRzlK"
    "bDZuZmhFWlIvdTMyT0Y0WmJVa25iV0lsa0RKMnFuRGJKNDVSajhERFNXWlJEcE9NTWJocTBnSWdi"
    "empHQmFlUUlkZEI2K0hiQWsvU2ZjRjlUZ3JNeUtQTFZxMGFIRXV5Q1E0Yk1wQ0Z1dnRuTXNTa0Rw"
    "RzFXdzN6TFJyd1czaEx2WUZuQy9PajRXbnpFY2pwaTR6NHpBVmhMaklsWGY4RXNkWXBneVJURXBN"
    "S1N6a2pzb2JFSXRSVDhjRXVnWTJ6eHpqc1o4K2tGeWR2VWd4TExBWUhEMDhNWW01U0RGckpkUEdP"
    "bkx1U2ZsOFRjR3Y5U3JsamI0S2VxTzNYOU1INDNodEZDZkVYY0dSUTFXUkFZSEk1dUVuNU1UaHgv"
    "WFEyOS9QVW03b1NFVU1EcFVPWHNFYVF6bllKSE05aHFxc3ZPVjI3S0U3TkR4N1dpck9rQ3RZUE1P"
    "cXFndXJ2ckh2M3h1OWY3M1I4WEw5ZjZlMzcwNy8vUzhIa1VhUlI0bXhWZ3BRSFJNeUl3cnFFVWtt"
    "Q0VFbXdmNDFTYXVxQ3F4VlJLU3BUcU4xVXRzYnZmVmY3LzdSV3NpSVNXa2ZzT0lnV0ZqWXA0djdy"
    "Nld3aTZnWWJJeFlUWHBqUVNGbzQzTDBpQjl4NnVqekRNOGNBejhDWHpYU25uZzh5ZTNrSnE3TEdi"
    "VExoQjJQY1Jlb0NicWFxWDBSTkdMVE1JY1FJQXc0Y2V4WmlzRnBPc1pqQ1poRzQwN1MvOUxnR2Fp"
    "aXdTM3ZwNy8zR2pCOWpPdmpBR2QwN0pwdnUyQ0xGaTErRVlocGlObVVmaUpwV05raWlhR3pBNDI4"
    "MFpuWVJVSkx5RWgxS1NHVmw2a3dMTys3akN1dnZMTHVTQ25vT3FxZ0tvM2dNS3FLS0JnOGg1OTdC"
    "azZmbGtiTFlycFIwNkZuNVM3bTlyUm9NWVhabnFGRURBYUxyV1ZUSWk4Ky96VHJxeWZwWkhibTgw"
    "bVR6SUlhWWxTcTRPbjAreHc0ZURtb1FVeXFaZG5va0wzaGw2Y3RXclM0cU5pMm9zZVUxYldKSTJ0"
    "ZTB5UXN4dGhhSUY4bGRqUWhhMlFIR3JOK2NodGw3RHQ0Slh2M0g4Q1hWZXBjZFNCK1ZDRnEwb01G"
    "Z3hVbGxnTmVldUVwS0ljZ091NnJ0dmF2ei9UbXViNjVWYm0veFU3R2VKalR5WTdHOGhXcGRjb2tz"
    "SDdzSmM2Y2VvbThrY1dyYTFTcTFJUU1RNGhRQmNXNm5QMlhIUVNUNDZONWhWRnJMVnEwYUhGMmpJ"
    "UDh0d251MzFZMDlpeGFaUzFtc2FNSkdkUWR3Mmp0TEZkd1BmWmZjVFY1dDA5VlZhbnNUQjN3RHlr"
    "Y0xFNTlkL1gwRVk2KytIT2dTc2VwYXBOdEhjVi90aWxRcC83Zm9zVzVvS3BFUEdJaVpBS0RVM0xx"
    "K0FzWUxkT3FkRzV3aXdoUjBsWXg3RGx3T1N6dFVYQUVUTjNuVGV1dWJOR2l4U3ZETnBhdWFUSzJI"
    "U0ZyTEdUVFZqSnBpbDIyMkJZdElXc3NXdFlDZ2xuZXEvc1B2UVhWWkk1Tm43R29xV1VGcGxTSWpT"
    "aW5qejNQNW9uREVEMkkxTll6Sm9IWjA0U3NOVTIwZUJuTUQxV3B4bW9kbXlFS0pvQWZjdnp3TTFU"
    "RE5UQ0tObnAzZFIybHhrb1dFWVpWWUdsbEg3MTlsME13eEhwL1NqU3hyKytQYTlHaXhTV0ZYOVRq"
    "MkpDd1ZIdzgvdUlIMm1IWThZUU02czVqVXJtay91N0wySFA1TlpSVm9OZkphakptd1ppNnhFM3FX"
    "eFloazhqSjR5L0ErbkhCYVpMYW5KcFJoY1p0eWF6b3A4N3VhckhUTWZjWWp2WHFTQ1MvbG5CMUpr"
    "SW9RVXVPdmZnVWc0M1Q0eFZubE9uRmdxMExYRnJLRU9rdDdXTGZaWWZxekY1SmVaM1NQdm90V3JS"
    "NGJkSEdrTDA2N1BoUnVRblFUOVl3SVZ2ZVQzZlhma0lJZERJM3lRYVo2bGRTMTZVMEFzUFY0K0Ez"
    "UVQwYS9Jd3hUQW1rVkdDZDB5SnIwWUl0NWpDempRazFDYjVLcW5rdkNuRUVXcko1NmdqRllKWEdv"
    "dzVUaTFBMWlOaEUxa3hPWjJHSlhYc1BBam5ZREd6OTJJdHI2MW0yYU5IaVZlUFZ5QW5WTVdUU1dz"
    "bGVIcSs1RHRtbG9vTlRWUlZJbjZXOWwyTTd5M1R6UHF2ckJYbmVZVGlvY0ZueThxaUZHQlhuRE91"
    "cnh6bjh3cytCQXFnd2RlaTFzeEE4T0dPb1l1UjhlTzhicFgwdVZWeVM3VGN0a1dJTk1YclVnQTgr"
    "RVNqajRjeHhUcjcwUExzT3ZaUFJhRVMzdjBCWnBGcXNvMUdGeXpNUWl6Z0J5VGh3K2JXUTlaR3dT"
    "b3lLdUM3cXR3b1V6eit2bDJUN3ZZNTRvNDl2NTN2KzgvMyt4VzZmQzNYK04rcHo4VnEzYjVZSlZh"
    "VklIYjZqS0hoUGpFbUUrbXlLL0ZJTG1EVnhacGhhSXlPSm1zRk1LTm5aZjhQTFhmL0Y3bDhYR2p0"
    "K2VUeStueEhvTExDdzZ3REI5ZkUra3Jta3VKOENGNmUrcEFFTm5tSzB5WERqUkNxWHBISG1tQXI0"
    "dW5wekhiV3pqWVdzelhsclFTMW5BZFB5c0drLzZGd0ZjQ09hUGw4TlplMzBNVUtvVXUzS0dHcUxM"
    "Qmhqa2RxRldaUVZRU3lkL2dwMEZsVTFsUUxUTjdnZ2JJc1dMUzQrcXFwT1A0c1I1eHlaemJDOW51"
    "WjVYc2RkSjJ3SjNPY2NCY2Jib1A2ellzY1RNcWhGNmxTaDA5UGwvVmNSWFIvdlBaM01ZZ1NjTk1I"
    "OWFTNlVHSkJZc2JsMmd2WFR4MG5Xc1VhZGVFS3pHb0hZOUpwcWFxVTUwT3Y1TTF0Y2lvakpYS2FZ"
    "cEhzbldtZnpEam4rMGd0VTVRaGpJTVlBZUVSVGY2MFh0QlMrUWlWallXa1hkbW4zN0lLZzVXUXRX"
    "clE0QjZZNEYwVlJVSVdLVUpaU0ZBWGUrN05hb0thMXliWWpaUzBuMng0N21wQUpRQVJqa3VkV2JJ"
    "ZkZYZnZCZEZCVlhHMk9iVHBVaWpKVGpFUTBscXllT1VteHNTcmdnVHFiaEdudHFGbjdsMkRZNFUz"
    "ZTRxeUliTEhnVDJWT3Frb3FKaDRoRXdIMW5EcCtoTElzc2RhaTlhSkFJbU15TmhZMkZrdC9ZWVgr"
    "NGdxZ0dITXBGQzFwMGFMRnhZWk81ZitJQ0ZZczRoeFpsdEhyOWVyUFROeVcweVRNR0xOdEFmTHpM"
    "V2YzWmtiTERrZ1prMkRBV0Z4dkNhK0pvTVZRSVRIVzlicHFDNW1rbUdncmtmWFZrMUJ0QUFFa2pp"
    "VXZ3bHhpNWZsRmtiVjRVK1BseGlZMVlGelN2NnZOcnc0RkRReFdWeW1IQTdMTUlrU01uUzVka2xM"
    "T3hScDhpTmlzUzM5eGFWeUhMaDJibVVMQjgwcmJsMXI4UllzV0xTNHNHc1VLcWNtVk1RWU5nZEZv"
    "UkZWVk0yUEVOQ2xyaU5nOEladU1OYS83VDdrazBQSUVHRnUyOHF5RHpSY29BaEJBUTBSanJDZXFW"
    "SXZaaW1Kc1JFUlpYenNOc2NKYUdSOERhaVYvU1RXVUp0M1ZZREN0Rm1lTFY0bVVNUmthQjdnQ01h"
    "bjJsOFdRd1dDQWN3NFJ4Um1aNlYreEhpQ3JLbUJkemtKL0NhaGQ5RDdGbTdYOXNVV0xGdWVDY3hh"
    "TmtlQjlTaXlxQlYrYkdMTHRGbTluRTQxdGNXN3NlRUptZ0ZnWEYrOHZMZFB0TFZGV3lmMW8wSHFp"
    "bTFqSFJCUW5nSG8yTjlkVGdMK0dPdmc2dVllU0ZvRW1sZjhXTFY0UmF1c1dVNFYzMVlBWVZKTUZ0"
    "N2JqRXB2c1NGOHhIQTNBSlAyN2laRHg5SEVOM252eXZNL2l5Z280TjQ1ZE5MWVZobTNSb3NYWmtl"
    "YTh5WURTeVR1WVBGZGp6QzhVUDlZU3RIUGpOWmU5ZUtQRE9rdmhCWEQwK3N0ME9oMEczaFBVRU1R"
    "bXJTWUROaWFmcGRhenBTSGlSNXMwRW1OakdBTWhiRGxQbk0rbW5KWTJhTEZ6Y2JaU3AwMy8wRGht"
    "V0dLRUdMWHVYeDZxQWFFWVlEVmxaeHBqVWxwNjdSS3dwcEhNRUV5blIzOXhEN2d1bEltNE9lZW95"
    "dXIxK1owdFdyUzQ0R2ptbzdTUmVqc3hCT2hjck9qMGxKTmlvaWZ6a3NVd1BYTkZHbTFEUTRweEZi"
    "d3ZpV3ZINVlrSHY2cVNkWGpiSFI4aWFnK0RROG1KbXFPNFpKUVFpeGcvMGFCV2c0aEhWREVZb3Ja"
    "SmJmTndyN1dPeDhXT1EzbTUzK2MxZ3NsQk0vb3J1MU84V0FpWXJNL0lnOWprZDh5czRLUEhkUnk5"
    "M09CUHZrQXNDbUJLa0ZQaUpJQ001UEtFNld6TE9iUWhPbTg2SFpsWGhTbFMzbVRud3JUQWF3U3RJ"
    "RlFva2FxV3FoREFtb293T2ltYlo0NXB4MEFwbHJMMFpOYWdRVkExWk1aaWZJWERzRlo2RmkrN0Jt"
    "Sk84QWJySE41WGRmdExHelAySnNYRmZyNHVkcCs2VU9lLzJMOWpXMHhWOUZBRlVhMFR4eVp2eU53"
    "a2s5NU43MWtTQ1JNaUFZUFdZVFdodHNvcnFieGE1VFY1ZmhSQ0xERVNPZlhnNStRN0QzMkR4MjYr"
    "VnovNGljOXk3VnZlenREM01IWXZnMmhZS3lJcks0NnlYS2ZqYXZlU0tsMExzU3p3V0hMYm9RaEZP"
    "czh2aURlYlR0Nk85NmtwdGRLNVdGUXlMSUpFSmFyZ3NRUWdLSWhHcEY0L1JBM2dLMkpWYnBVUmFC"
    "WDVXN3dhVFBXVm1XNHovb2VueWVJZGR5MEJwUUl0SUl5UTRPdmdzdlNBeDBaT0plcDRRSTZTZ2V1"
    "QTZXSnFBaFpiMlpVV0xkNGNHTS9yQnVaY0wybmNpR1BpbytoNDRvOTRBaEVsRUFsRXFZQ1FEbVBO"
    "M0hHUzFxSFJraXlleG9UanJMLzRJSC94ci85UGZQVnYveWRNUEk0TnEzUnNZUDhCUjFYRk9zU2lU"
    "Sk1vWUtVaXo5STFWcUVkZitheDQxMldORklVYXJEV2pobHJLb2lhNUFhU1czSlN1VDdHU0tncXlu"
    "SjBjUys5eFd1T2k3MkNPdWQ1VlVsNlFDWE4ybXFTNlZTdm1odjNwVFZrV1laMVRpVVZZWm95eGJW"
    "bzBlS1NRMk5XbnlxWlBPMlRTUmF1K28xNkdBdmo1RE5ESktKdTZtQVNtUG82WTNWcDFhbGpna2NS"
    "VW8zZGVPcUlZQmY0OFpmK1ZJOGNmNUg3ZitOZnNQZnFaWTZkVmpMbjZHYzlDSFlzNGprS1ZTSnB4"
    "dEh5c2Exb0NSbVFqTGVNMDNxblVWZDVTSkFrOXhxangvdUtzaXhUdkU3OWlUZWtXYnZGSlkxcFF0"
    "ajByM0UvaTVHSlFHTzI3ZmRUcGxQRUdFT2U1MlJaUmhSRDBEamw3bWo3YllzV2x5Smt4cXllWXIz"
    "Ry81UTQ0OVljZjBSSno3OGhUWDJOTE9IVXNRUXdxaWhhMTN0bThnYTFWMGtETUNUcjlhZ0dSK1RJ"
    "QTUvbmI2M3Erei82anpodzlWM2ttY09HZ0MvTDlLWE00R09kSkM0SzFrRm9ZMWluc2VNSm1hcWtB"
    "RVRqY0M3SDJvd21wc1kwZWltMXNyN1FsT0pTUWdpcC91VVVHaDJuRmkxZUN6VGtiTHFQbFdXWnJM"
    "bHo1S3JoY1dtQmtRaVpjdzduSEdYek9kbUc1TTJkciszUExWcThNWkd5cnBNQllSeC9DbHVKbUV5"
    "L2VaWjlEUm1yMWN5ZFRMSzlvMDdlMHVrRG1FQnVsSExqTU5KUjFBdzQrb08va2MrdnIrdkhmeVhq"
    "MXR2dWdWRWQydU5MRVd0eERvcVNtc3kxbU1jT0oyU21saFlBUkxEV1lxMU5WZ1cxVzVJZ2s4c3kr"
    "ZEdqZWtLc2t1U0FUaWJLZGhKcmNTRXhYU2xpTy9pNjBDOTJXZzlJeHVucUtUMDlwWm83NXliMTU4"
    "NnphRytMRmkwdU5xWXJ2OFR0eVJoc0pWM1QrejB6RmpMUk90aS9zWlJKYy9SdG9CQ3FUWEtCVUVM"
    "SUEyU1d3V1Bma3I4dWM0M0ZKdTk5MTd0WjdpU2FvYU1LbjlXbkUrWXVzZ1hzZUVMV1FNQTRySFZZ"
    "bTZXNEd3UWo5ZXBBSTFGamJiN1Y4VGJHMWduK1pzY2JnVnpQazdKcDBqL2ZCNVBscXlGa3lVSVdh"
    "bkhqN1Z6eTQrKzBhTkhpRWtRekxoakFieVZqTU9PT25QVmVHa1E3Q0JaREhDY0FtZHBNRmdrSUJw"
    "R1VIQ1NxdFNZaVNkSkNJNTA2L01HU3JHcUZiZ0lRbnZ1Qi9OVi9QS1ZMN2c4WWJiNUVaZ3lWR2tL"
    "WkhGS1lsb3h0aHgxUHlLWW5vNG15c0VXWXVDc2JFaGJWbytwcVFoYkdrMStiVWRuaTlZYkl4SDAr"
    "L25kVFc2bGVOWXVoQ2Q4ZmZ5WnBGaytUdUsyTGl0WTYxcUxGcFlVVXdNOVdNbGI3R1cwekpreDlY"
    "akRZUkxtQXBHR29KbEtKb2xKYjIwMUVOZFp4WklKb3JYVVdFNkh6VkdTU0xGNVZDWktCWmlYRVUz"
    "QnNKSC94bi82MVhybDNEODU0UEJaSG1qKzlyeE1PSkxiejV4UmVscENkYjViWnhmNysyV0pqSmx1"
    "QlduVzQyKzFTbGlYTzljZ0Z5bEhxSzhZa2ZSWkNza2lvU2RZeDlYN3MrcGsrejNhQjJHOVVYT3dz"
    "d2pkNisxeHNUTmVYaElrYS84UkM1c2x5UnhHVkdCV1hkWWhpaUFxMmRtTmFhNU9MUFlRVTFFL0VP"
    "a2NJNWJidGZ5bmRremQ2LzMyalgxK0wxeGF2NWYxUHZLanhMY1p0eVppb29aLzNxY29LQVRvdXAv"
    "SWxGUldaY3lDZVVUVklMa1FMZEJuSGtZM0xoalF1elVMUkdMQTRPamdNbGdxREoySmpoVEZnSW9S"
    "UWdad0cyV1R6eFRWNS9EbEJmTVFoR0J3aCtpWkg4elVuWXhlYmY3d2M1cisvNHkxa3hoaDhuZFli"
    "YTljT0pOT3N0ZU9TZjNYRFRXcHppZGlKZzcxRmk5Y0pNMEg0d2lRbWpHUU5tMTBNekFiM3E0YXhp"
    "MU5FMnd6aEZpMHVhZFNKWnRQQit6SithMndacThxS2puUlJWVWErSUJKeDNaeWgxckpOS3lCTDBG"
    "bk9kR0hQRXAybEhrRWp3N0ppN2VnWk9PeUZDc2doTnhtdXNLajN0WEtaSmFwSjQ0aUdTWlVhMitn"
    "bmpvQU1JY1BVaEl5YWpJVjJ5Tm1DSFUvSVJDVGw0VXFncWtwRWFwMnhPcWhmSmhHSTQ4K1BZM0Zx"
    "c2FkTDNjclE0dExCZkwvS3NvbmNSZU55UjhkZEUyVlM1ektFZ0svcllFcmFpZEhaWTdiOXRrV0xT"
    "dzF4b2djN2xUMlpISkdDWUZDRlVQOW51MEtSVmNrNmRRQU92bnRCYjMvM0hSdzRkQVc5WFl2ay9S"
    "NGhDc1BOa28xVEEzNys0TS8xUjMvL1hYaEdKZGlBSDFia0dKWTZLNXdvQmlnV3dTTHFhNE5hU0lZ"
    "dkE2bmFTRkdYYU1yUjhWVk5ERzh0SnRqaGhDd3BGQk1OR0UyNllqVzg5MWpaMmp3aUZtTWMxbVE0"
    "MThGckd5VGQ0dUtoMisyT3JXTGJhZWhGalZoVFc0SzluK25qeGhna3RtU3NSWXRMRlUyQzJWVG82"
    "SmpsTkJ6TjRhZ29pUVN5NVp4Uk1RQ0YvRzJpOTN6MlRnNitkVDhIcmp4SW9ZRXpvMU1FQkhFR1hY"
    "RHMyNytmeG52VmFRQUEzYVJKUkVGVWEyLytFRGUrOVZyKy9rKytvS2UrZDBySTBzeDVvamlGU2dh"
    "YWF0ZzA4V2dhSVd4aFhIWDlYUnd6V21rdFpyRERDUm1vcHE2RUtFVXhCQ0lpU2RIWVRGV2hFQ3dp"
    "SG1vTFdaWmxkRG9kL015eDJtN1c0c0xpYkgxS1JGQVJlcjFlSW1KaE5yNU1ES2tRZVoyQUFrbXpi"
    "SnFRdFdqUjR0SkZzalZONllOTnlWczBvVitDSVJMd1ZJU09weklsOUtEN2prdy8rWTgrd2VXMzcy"
    "WERibkNrUE1GR3NZbVhnT3ZrWks1RDFzczVNVGpNSUM1d3c3dXZZM25wMS9sTCsxZDYvSUhqVXRa"
    "akM2Rklia3ExNHpxWmdrbVdzU1lPRFVna3JLcExOSkgrMzVySXRtREgxN0tVdXFRRHhqQWNEb2t4"
    "emxnYW1qZ2NZd3lDcmY5dHliS2NicmM3OWJtMlo3VjQvU0NwSGhJTEN3dmovanFmQU5Ca0FvZVF0"
    "a1ZSVUZXVlRNZU5UYjlhdEdoeGFhRWhaVEpGeHFnbGI1S1FlY1RqQ1daaU90aDMzMTc5NVQvNEpO"
    "ZSs4MXFHVkl3cWoxY2w3M1hwOUh0RUFzTnlnNDNSS3AxRnkxRFhPWHo2V2ZaZHQ1dGYrNE5QYy9C"
    "OWw2VmltSXRBRGxpUHBVU29FRFFWTEk4bWxWMEs2Wm9hRXBacVovcXRMdFlXUUV2SWFsbUExRjNX"
    "MTljWmpVWXp1azhOSVJPWmJTcm5ITDNld2xsanlGcTBlSzNReERGaUxkMXVkMllCRVdPY0NmeHY5"
    "UEppWFdhSnFrb0R0U3BhNzI5SldZc1dseUtTTUt6VWV2Mk4xcXFobnJPTUlSQ0lOaVJmV0IvMjNi"
    "TmJQL3JaRDNITnU2L2hlSEdDNGFaaWhndDAvUXE5dUVTMzZ0RDFIWlpkbndOTHUxZy9jNUw5ZTFj"
    "b3pZQ25qLzJjdlRmczQvNy80bjRXN2wzU0pENldMc09JWW9nNEZJUEJzWURvSWtnUGpCdHJzQWNM"
    "YXNlWDNtSU9PNzVKbXVMaCtCR2o0U3BGT2NSclRCa2pHc2VadjJvRnhDV3loZ0hYd1diZFd1VnVt"
    "dXlieVV2TStJM0dmTnk4eGw5cTBZSkovNW50RW9abXhLdnptS1lDZFRPUURpYnZnckZJQkZ2SE0w"
    "clVXZ2N5RFk4U0ZRa0ZoQkhFRWsyUi9FZ01MUkZyMFdJN3lEYXZiVDltenYxU2s5eUhaOXVlN2ZE"
    "Ym5YL3VwYWs4ZUpKME5TbFEzamJXTVdPSVJnazJFbXlBRGx6K25vUDZxZCs3bjRNM1g4Ymh0UmZZ"
    "OUJ2WUxNTklGdzBDbGVBMHAyZTZTQ1ZzbnRsZ2FXR1pZNmVPSWJrbFg4azRzdkVTZTY3Ynk2Lzh3"
    "YTl3K2FldVVMcEFEbVVHd2FURWdTWjMyMkFhVXgxcVU2ajJPRDh1VXU5b0tNZ3NGVG5uMURqVFlL"
    "K2svZWRmcysxL3pxYmZNalNhdWRlRmhYdWo2K0M4RmpvaDB4WUVVVERpaURwRXl6VldOOVpZV2JG"
    "SUxPbWFTQkVOWW1CUWduR09vSjdOelJHNzhoVVdsaStET2h1ekVSLzJhbEltaVJpd3NjNHlBVE1X"
    "NTdNcDEyVmFOK1lpem9mVHdxTGI3Vy94R3FPT296QVlMSTArZGpOd0dkQU1yQ0JoTUg3OHJURVUz"
    "aUlyKzNSbDN4V1V3Wkk3aDNvbGs5UkgwM2duYU1qcHUwQldubUh0cFNkQkt0UUkwWmQwczV4UlZW"
    "N1NZUnl2ZFQ5OUxYUVFMK1Q1WHc3dGMzeHVOSXZqY1N0Sm5QL0E5aGhuTVpwWHNLNmVUUEhheEZq"
    "Vnl5cXRvNUFiUDQxT24zTTdwbGE3SkpOQUprUUo2ZCsxYTlCRVUyc05CcXJvMDNvdWd4cy9kWVAr"
    "MG1jL2hEc0F4OVlQRTNzak1JYktGeGlyaUJIRUdId29pTUZqbmFYVDdWSlZBWmYxa2pTVUJDUXJP"
    "VDQ2U3U5QXptZis2YS95Ti9JNWZlNHJ6d2tub2JRZ1E4aW82R1VkaHI0Z0VLQnhsMnA5blJHY1pn"
    "aUNId3RUejVLYkpqYXUrYjlPdnpHZU53V0pabHRhTk45c1crbWUxTFVKWk9ZOFd6K3J0ZFNvcWE5"
    "aCt1Wm9rci9hdnJCVSt2YXJmUDdhb0g0VmpGR2lSbUsxU1l3ZVl3U2o5ZTJxMjlQRCtOR0xBb2dq"
    "N3k3WDFvbjBhSmx4a0tLWlBEVDFObldCeHI0Uko4Ny90c2Jxem9Wcy9kTXdHYmVTNXNwa0JCcUhY"
    "WWdBT1ZtK2lISGRsR0FWVTNaVGtzZXpSRW1rTHFuMVc4U1BLRGRQZzBRQ3lkc1FxamJBdjhYT3h1"
    "eDArUXJKMk5SM1k1M2UyQkNJcmRzNHMyMjB3MUx5bUk0dklGSXZ3cVlKMTlZTG5OMm5zMys3TENO"
    "R1QrR0xGTnUxQXZUaGprKytSOS85MFhjaWUrQmtlUUtmZVZRZ2xCNEpuanpMd1FZS1AwS01KKzht"
    "S1oxUlVaQzdIaHBOVFZ3aUdpdDhySEM1UXpMbGs3OS9QMTlmK0pZKy9QbWZDc2RBY3JDRk1CaXRK"
    "OE9FbjJxUXVrMk5HS1F1UlFpZ1Voc3VwcHA4bnVKTW1rUm0ya1RyQmV6WmJsVnoyc2swMjV3bjF2"
    "ZlBqQTgzZmU2dEpDOVZObml0bHpjdElSdXpYRTlSRlBqUkpoMExGU2x1ck5GekFzWWxsSXdxS3NM"
    "QzhoSzRuRmdLbVVsTTJxS0o5WXNEbVdkYmVzNS90bWdCNTFwdnBVRzdHWmg2QzR0a2VaY1lJRFpW"
    "U09vRWxLYm5HWnZjR0w0c1dGMDdVeDlFVWNacVFTMWE3R0JzbzNEZllQN3htUCszMUdSQ2FwRlQ0"
    "V1czTUNOcnlaaE5UTE1DSmJueXRuazhwYmxta3JCK2hzV1N5cWlGNkJsWlRXLzAwK3Rkdi9NQmZk"
    "ZUgzODNpd1VXT3JiNUl6Q3hJUmhnRyt0a0NtZWxSbEFVbFE2UWJNVjBvS0tqbENzbWlRYjNEWW5F"
    "aUJDMG9kVVNJRlZVT25lVXVuL2pkajNQdzhuMzY1VC8rS3ZGWlpPZ0NDNHNkNHNDUXFTV3FwTVFp"
    "aVNnZTFVQTFyNTFXazh2cGJORlpkMkd0WFJZblM5Y29FV3hJam9TekRHVm50WGMwWkZaamFtdVpQ"
    "Y2IyWTNDc2lkdzBYYnV3WStnT0oyUW1OVzdqRmhnT1piaStxa2JTNmlXcVlneFVkV0IvakJGRUNS"
    "RlVERXZMSzlEcEs2VVJNVXIwaVhNTEpzWHB6S1Q5dG1oeEZrd055SE9sd3RNZW5Yd01nVkNiVjN1"
    "TEszUTZQY3FvMkhxeGdFYTBWdTl2Q294Yks1VGxpUFhWTllnZTZreGlqYTE1dHNVT3g4dVNzVm1i"
    "MTNaR3JCa3YxdG0yMCtlWjlYcHRQZTlVYkZQamtOdk9CU2VBcTYxdEVjVjJMWGdQR1N6ZXRxenZ1"
    "Zjk5M0hUM0xXZ2ZubDk5amtFMVlIbXBoMVJRamtveTE2RWNqakJPNkhZNkJGc3lHbzBJNnJHbVE2"
    "K3pnQitBaG9oZzZYUWMxaWthU3FKVUJLM1kxRTJHZnNTZEg3cUQvUWYyOEZmLzM3L1E0VStqYkdx"
    "UlBFMitRMktJQmxFaDJlZTFZWk96akduT01xaFNXNnEwcWJkSmJWV3IvUWlxcjU0UE5UZFA1djQ5"
    "MThqVHhIQysvV1ZtbEw2d0Uvd09KMlFKNCtZdGg2eWVlZ2tUQ3JBUU5aV2wwR2FWVS9jU0RVcFF4"
    "K0x5SHZxTHV4aXNaNlN1RXJDU3hEaTFXZUhVblN3OVo2bEkyQnZKTGpISkp0Vlh0TC9GYTRWbTFW"
    "WDN4clFjVEN1NG1DWUNUSEpKK3RvWHViUjdEeTd2TVBTS1VVQUZYMzk5SEllbWtGbkQydVlHdzgz"
    "VnVqTkhSUEo2Y0R1WFBhNUZpemM1cHVmVEtSZmdPUEZxYmp0eFFVSWp4ZlZxSDZGbS9iL0ZDRFlt"
    "WTJZY20yWm5ZdFJxRng5MnZDK3pHVVVvR1lwSEt3OTc0S3A3cnRCMzMvOWUzbkxYalJ3Zm5hU0lK"
    "V1dueEdSQ1dWVmthdWhuUzVSRGp6aEZKZUNMQUJKWjdDN1I2WGJ4WGhsdFZqalR3WWVBSjZRSWFC"
    "T3dKa1c4cWlyRGFzRHVsWDJjMmpqRi9wdjM4aS8rRC8rY3Yvbmp6K21UZi8yOHhLQkVLYkJWRjB1"
    "R1JSQWlGWUd4VHRuc1Q1dmNFa2tXTWpObVJvM0RWMmMvRjEwSzFkaWVLby9kdzF1ZHlZMjNJYkR0"
    "RFp6aldjckVZamRySDB2ZWhndUZscEFCUWJXT3lLODRmZXhGWXJXQmt6NCthbTBaQXh4SVhZRlZT"
    "VDcxNVpVOXJPeTVuTUZMRHhQeFFNQllFQjlvRkltMzN1dDJBbXhSWTQ2d2IrMFpUWlZmeGRqMHVT"
    "Q0FXbkJkZHUrL0hIRVpaUmx4WkNDQ2p3R3J0UXV6SGllTUJOWlhUeEVIbTZBQmpDRm9STVNnMnZi"
    "SEZpMm0wUkNpQ2JhU3N1bTlyL3I0dFFVc2FtM3RybGRiamVHbXRpZHRNYXpWNWJpVG14UUlFaGxS"
    "cFhneEIxd0JkMy9pblhyWC9YZVRIM0E4ZC9MbmFGOFlWaU82L1FVc09lWDZDTHpRdDMwcVZVeEhL"
    "VWNsWGVuUnRYMEdKd1ljUG5hRVRtK0J5dzVkUVRTUklodFJha21wQTJ3ME9DdFl5VUVOSm5kc0ZH"
    "dlkzTEFaUGRsU3hzZi95Y2U1K3NiSDlNdC8rZzE0VGlWc0RnbGxnVE9kVkFjNkpCZHJJMGVXckdm"
    "VHJUMDFKbzFkaVpwaXQ3VXhiQ1RZY1d0dGJ5eExaN0xqVHpkbmdOcHdBbHZJVjkzWTIxcnNtdXM4"
    "Mi9uT0Z5MGhJekV1a3psaThLeWRPSXdPMTdEWkFvV1A5WU1Ua3FkZUJJeWd4bUpzUm45cEw3djJI"
    "dVFsTXJBQjlSV1pNVlFFSlBqSnphN3ZYbHBiMmRTZFdzTlRpNWZEMU9xd3lmK0lhc0JrMEZuUnZR"
    "Y1BnY2xUZkVhV0JyV2tPNVpvbkxYZzZrRGNNNmVPUVRFQVZWeWU0VWZWZVdmd3RXaHh5V1BhTWpO"
    "bkFaRTVPalQ5OFRpejk5VTVycVNtZk1tRW5ZSkNwZmJpVGRKNG11Qnprd0xYVFNRWVJhVk9LbXNV"
    "Y1J5d0MvYmRjWlhlOTlGN3VPYW1LeWp0QmljMlQ3QzRaUEUyVUJZVmZyU0J6WG80Vy85T28yUzlM"
    "cXVERS9Uekhydk1QdGFmVytPN24vc0JUejN3RkZmY2RBVWYrZFdQMExtc1M3WW8rRTZraUNWUkRW"
    "WXluUGJRQUloaFZBMkptVkFSMlFqcjdONjloeHMvOGxZV0xsL2s3Ly9reXpwOHZvUVhvdmhpbUFZ"
    "eEEwYUVUREtvVEswKzBLQUo5cTlKSjZGT1JLb3RXblB1M2hCRFNxaGpma0hiZUJxMlR4Tkk1S3BP"
    "MnB2eGZNNWVTNG92MjNyazEwb3ZyQ1ZrQUtvWWE0a2g0RGRQSXRVbXBwTVkrYmo0c3FRSFNZd1Fy"
    "VUdjSSs4djBscytBTFpQTkg0Y1VHMEl5ZXBHZlRQcmNMTEV6NXRidjdVTHRXaFJleDRuU3pCSmNX"
    "RkFYU0JZd09UUVhXUmgxMzVVaEJEaitIcytna09ScUJockVEejRndUg2S3ZpUlFDUjNCZzlKZzYv"
    "dGh5MTJNT1oxcHViZFVkQXNwTk5mYVQ5VHoyZjkyUzAxamJkTzJUTDFWMFFRbFJtYlRVTXNxQVVa"
    "bElnM0llbDdUWXVwTnN5dEE5eTFSMis5NXpiZS9hNTNzTGlVc1ZhZXBnZ2JSRnRRYlJaNENmUVdP"
    "aWlHY2pnZ3MxMTZ2VDdxVTczbVhTdjd5VXZIMFVlUDhmMi8vUUhQZnZFWm9ZVERSdy96NTgvL3Fm"
    "NzIvL3Ezc1JaNjNReE1Sb3hnSkFkMXhCZ1Ixd1NxR2x4dUtVWWx4d2JINkdkOTl0KzZsMy8wdi8w"
    "OUh2Lytreno0dFlkMDlaRTE0VFJRcExKdVhqMk9uTzNIb0ZjNkxzMkxWakMrYTZtbEJkMHFKalpP"
    "MXB5MmVLWHZUdEV0bmQ3R01YRnJuS0N2QlM1NVFuWkJZcHljeFZjVjVEbmxrV2M0ZmVRWkR0NTBB"
    "Nld2eUswamR3NDBZa1FKMFpEblhYd0FOVjB1dS9JRzBCeXZqazZlc1RHcXlBMEVkUVNOMDlSN3Fx"
    "TzhjbjU5dmpwSUw0ZXpmYitOSFh1OXNZMFJYSUNZUXZoOUlDWHV1aTdxaGQxWFhzZml5Z0dHUmFE"
    "VDZWSlZFU3VHUE04SUdsTmNTRlhTRVkvR0ljOCsvUmo0QXF3eTJCeVJkM3FVUlhVUmZ1ZWxoVGY2"
    "Yy9CR3Y3Nlh3MnV0czNhdTR5ZlhvZEx2OUJnVVF3Q3l2RU5SRmlDcFdrdlVpR1FHYXkweEtqSG94"
    "T3NSZ1NpMWdxQVpaK0hEeExvMmJXVkxvZWl6TnJXR1c0bWtNa2VtRG5nUFJJb0ErU0lFWDM4NXF6"
    "KzhDTHR1M2FmWHYvTW1idnJJN2ZnRnBhTGtWTFZLdEVPc2k0Z0JGeDNPNXBURGlrNDN3M1l6eW9I"
    "SG00cHV0MGUxWHJHUzdlWDVSNTduRzMveExVNTg5YkF3QUtjV1B3cHNib3prUC94My8xNC8rbzgv"
    "d25YdnV3Rm5MRDVYWWhCR1pjUTVSOUFSa3FXRXQ2b0Nhek1Dc0ZFTjJZd0R1cDB1TjMvNEJ0NzZ6"
    "aHQ0NnNkUDY4Kys4VEJISHo0aEhJY3dpbWpYcHpZRmJCMUNvU0dNU3hpS0pFdWlpWUdtNlpWSndw"
    "TE10N1hFMmhpUzRyK3p6T0s5VC9GK2dHUmdqQkNqb2dIeUxoUUZkRG9HWXl5alFhcGtrdWM1bzdL"
    "YUdwWE4rUGpKWlZ3ZjhEemRYZlA5ODVJblpCY01JWUFPd1orVzFXUFA2WUViS296Sms0V3JEckJP"
    "blNBcEkwY0JqK0d5UXplUVhYRzlWc2NmRkY5M2pSQkJUR045bUdmNjAzKzMxb2tXRTB4RUNpZXd6"
    "a0h3R0syVFRJSUIwMlBQWmRmUVc5N0h1alo5TEMzNW9sQlBEQUZEUmVhRVluMk5Zbk1kMUkvTjc5"
    "NzcrZE8zYUxIajRDU2pLQW9NamlpUlVWblU3a0RGTFRoaWtiVHdmYWpuZ1J6SVVuS05SSkRTWUVJ"
    "dExxc1FRMU9XTEtVUE5qWXZvVkc0a0RRSjErYVpTa3RTRlRTTE1lQ0pxQ2lhZ1hGUWVzWmxqemlF"
    "SG5yYlZWei90dXU1K3NacjJYWGxIbzV5aW1BREdnTkJDb1Nxems1TTRlcTVkZlE3UFlhREFsQ1dG"
    "bFlvUnhXRDRTWUhscS9rNlIrOXdOZi8vSnVjK2NaaEljQktaeGsvS0hFb1BrU0dqd2I1bXovOG9u"
    "N0NSMjc3MEIyYzJEeUZ5U3dyZTVjNWN2d3cyWUlRZlFWUkVMWEVrTDZuQnZJOFkraEhxRVlXVm5y"
    "YzlQN3J1T250YitYVTA2ZjBaejk0aktkKzhneURaemNsbGg2cXBHYUFTVzBzRWJ3UEVPcmdmaXRZ"
    "VGFTM1NhYlFNVUVMazZBT1RVU3RJVzJsOTRnRForM0U4RVZJQlhZc0ZCNWtFWXBSaENxU2RZVnFG"
    "QmlWQlpuTjhTSE1XRFlua2hlTlMxVFBoNDl0N1k4WDdsQ1hLRnlkUWl1YUpxeXd5WW5EVDNGanJI"
    "RFpBc1pIakNhclZ2TGYxOW1ITVJHeVBRZXU0Y0JWTi9IaVN3OFJYQW94RE5Rck41MnNwcFFVeERs"
    "akc3dTBGN2N0TGlET1pqZlY0REVSeENSQ2hoZm9MZWhsVjk2QTdhNmdSY3JER2cveVRQcWVTTVFL"
    "SER2Mklxc25qNElKQ0Q0bHFvUndsak8yYUxGVFlHb0xtOFZhUXhVODJEUkJhd2xWVlkwRlZyTitw"
    "akY2Q1JzS20ybXFTSkVFZ1JERGJERFp0TkhEMWhOM3ZXa1NNMDN0U2xQcWtrTXVNSjQ4bWc5bTRL"
    "NUJEMXh6R2RmZGVoMVgzblFWKzYrK2pJVTlpNHhDd1puaGFUcXVJR3FWcmlINkZGb2pCaFZITkpI"
    "MVVVQkVXVjdjUlRuMG5EbTJ5VlVIcjhTSjRja2ZQTVZYLytTN3JILy9pRkNraXgrVkF3eEtqa0Y4"
    "SkFTSVAwZis5bDkvaVpNdnJ1a3YvZVl2VWVXUkYxNDZUSGU1UTJrMnNCMEl3MGcxQ25STWorWGVD"
    "bFVzV1ZzL1E5YTNsTDRreEpMUXJkaDc2QURYWGZVV0xyL2xDbGFQYmZEdzl4N1JNMGRQOC93enp6"
    "TjRiaWlzcDdiU1JqTEtwTDlEVkNCZ3hHSEZZbFFTRFhOSi8xTmluWHpYRElOelc2OEJHaDNzbWxp"
    "N2ZncnhNSDBJSjFQYlYxWVRLd3FSS3BSMXRtMWpYTkdwdjV0d3BBc3JIZFFTc2xBM2FPUE1qeFdu"
    "RGovTGFMUkIxdDlMREFGVG01TXR0bGFpU1RlL1ZDSFBGdGg3K1Z0NFVkS3lTVEtTcXV4TUlOQ1Vs"
    "SUVDVy96VXJaV3NSVjJUYm01dmJBeTBBcUlaNEdCeEQvc3V2NGFBb3huOXBjbEFVa0FEUXNTUXlO"
    "eExMenlMbmpvQ3NjSVFrVHJCeExxYzRGdTEvaFk3R1lJMUdVVXRkY1JDUFVSM0lMdmU2ZTN2dVoy"
    "OSszZXplOTllQUQxejhoUW5qcDNnekpremhFSGc4Sk12VVEwcWlRTWdHYUZtb3cvcWtrWXpubFd0"
    "SlpTYWVMRG12UVdRWGVqdUEwc2N1dllxRGw1ek9WZmRjQ1VMKzVmSlZqSkdXakNJNjJ4c3JpZFpK"
    "bGRpdEVoeldJeXBVb3h4WUIwQlNlWDZ4TkJ4SFlickhsZFozckwvT3N4UStlYVgvb0h2L09YMzRY"
    "R0VVcEJPanBTQk1uaHlRR3dIRFo0bDE2V1N3UEM1aXUvOSsrL0x4cG1oM3ZkcjkzTEZsUWM1V1I1"
    "alZHN1M2ZWYwOHo1ZUlSVENhTFBFWklhbGhSV3FNQ1R2T0VTVVVUWGt4ZFhuNmJsRitpdUw3Tm16"
    "aTArKzQzNkt0UkZIWHpqQ2MwODlwMGVlUDhLSkYwOXc5Tm5qNkl2MTRGWUNvOVNXVVQweCtvYlZF"
    "aG9Id1RRc1RhcHFtb3Y3WUpZdEN3czk3Uzh1c0h2M0NnY09IR0I1N3hMZFhSbUR3U1l2UHZNU3gx"
    "ODR4dUdIVHdnQlRGZUlteEdwTmRBaWpjNWpjNDhiTTkyRm5iOWJRZ1pBUkRRQ0FZM0s2V012Y09i"
    "MEtmYXNYRXNvRFZhVUtFcW9Jd0NOcG9uU3ErSnRqLzJYWHdmZFJjV2ZGcGQxQ0w1QXhCSGlwQ1RF"
    "bGhDaHFZRFFGaTBtMkpyVlk4Uk1sbnVtdzhwbFY3UDd3Q0VDSFJSZmEvVTBDVVdwV0xpSVQrSXNz"
    "ZVRFMFJlZ0tnUVRaN3BobTJYWllxZER5S2lpVHpVaEZ5UzVNWEk0OU9FcjlMNVAzY2VWMTEyQjVH"
    "QXloekVHeTNWRXJ4UWJJMGFEa3VHZ1lyZ3gxRk9uem5EbXpCbld6cXl5c2JIQjV1YUFvaWlvUmdV"
    "eGdvYUlxbUp0Um1ZZGVaN2puQ0YzUXRhejdOMjdseXNQSFdMWC90MTAreDA2aXoyNlN4MkNVNktO"
    "bEtZZ2FBRWFpWnJLRjRXcVpNSGxtQmhUOXJWMUlKSVNkaUxFYU1na3AxZ3JXYktMSEZqYXorcXpw"
    "L2ptNTcvR3cxOTlSRGdLbE9Da1R4Z05RWlR1WWtZb0tqYXJnZ3lMUmtjMUNMaXNneDhVUFB3Ly8x"
    "Uk9IajJtSC8rTmozTGdyWHRaV3JBYzN6akZwdCtnMjFzaXozT0daWUZVZ2E3TkNkSGlna21Dc3Jr"
    "aktuZ3RPVjJkNXZSb0ZST1BzTnhiWWZkTnU5aDd3eDVpRWFnMks4NGNXZVhNOFRQNjlLTlBFMFpL"
    "c1ZZd1doOVJERXRpRlNGWWd2V01aQVB2UE00NXNvNmoyKzJTZHpPeWJnZnJoRDE3OTdLd3ZNanV2"
    "WHRZV1ZtaXY3aEFyOWVqMCsvUjZTU1hxc1h5am8zQXhwRjF2dnZGYitzUHZ2Q2d4Tk8xcFN3R1lr"
    "Z0N2VnNxbTd3R0hxNmRUY2hrS3ZleDlpNDZQTU8xVTNMODZFdDYyWTJBVFluSEtscGJIWkxvYTR6"
    "Sm5GdFl3OTRycnNKY2RnWHh1ZWVvQ01rMUtZMURmRUxmZFo2VXRURmtMYWF3NWZuV3hrQXV4Qmpx"
    "REV2SGxZZXVvYit3bHlJS3FzbGRPYzRHRjBrMThrUndKaklhYkhMcTJFdWtvbktLRS9EMWNVTm9n"
    "L3BidEpoWXE5SjI4YzYrZnVKM1A4SGl3VDZuOVRTVlZvUmhoYXFRMjV5dTYrSVdMZElYRm0yZkhq"
    "MTI2MTVFQklzUVk4VDdRUFNCd1dBRUlSSkNXaWdaSkpHSHJJTzF3dkpTajdJc0NCcXhtVXNCL1RF"
    "U3JUSnlKWU55UkZrTjhiNEVxMWlYVXYrdDBWUm4wa055dVNvWWd4ZEZRN0lZMkNCMHM0d09HY3Nz"
    "OGRTUG51S0wvK0Z6clA5NFRacWdObE5CN2p5REtpWXBpRnpCR1h3VmNYbE9XU1hmcWE4Q2VhZFBh"
    "UWNjL2ZveCtZL1AvWkYrOURjL3hNMGZ1SmtEblgwTXBHSnpOS1RLQXIybEhqRjZOa2ZyOVBNdTZq"
    "MitERmduWkowYzAzRjRBbVZJK2p3RE02QW9oNFRLWTRMUTdmZFlmc3NTdTY1ZTRjYTdia2lXc1ZI"
    "RWx3RmZCa0tJcVUySmFKNElxekVHNDFMYjJzd2d6aUlXeXJKRW5NRm1EcFZJakpFejRRemVuNkRj"
    "Q0VTVWhkNHlDNHM5OXQ1OGdJL3V2cCtpcXZTaHYzcFlKbUZpdFFXeVpnQXo0N1RFQzByTWRqWWhJ"
    "OGxVeEJpUVd1TENBbjYweVVzdnZzRE5IaklyZGJxcjRqV1ZaVmJTamZVYUdYbGg5OTZEWEg3b0ds"
    "NTg3bnZqb0Q5dGFtNEpLUUJvMjdUZUZpM1lOc0Z5R3BOTU1nTjVoNnV1dmc2WGRWa2J4MFFra2Rm"
    "eDRXcFNab3poeExFam5EN3lVb290MFFwckVqVWJsd0pyMFdJSHcxTWxWMVRqM3JvV3ZmZVQ5N0x2"
    "MmozOC9QaVRzQWpTTVZockNDRXlLZ1pzQmtzbU9abXhsRldWeUlDeEdER3BycVJSZ2sxeHlaMTlI"
    "U1FLTVNhaUpyV0xTMlZFSlpFWHl4TkpWOHhLS3JxTndVdWtLaXJDSUpEbmpqeXpaTjI2U0pLdmlG"
    "VkpWRTBsampwTEtJS3hZQXlJS2pZR25EanlyRU5YT2hTKzRodWYrd28vL3BzZkNZZEo1VHNIS1dr"
    "ekFpRVdkRjBLY0I5c3BpQjRrMmNwck15Q2N4bE9EZVZna01hcURNcG5rYy85Mzc3S2MwODhwN2Zl"
    "K3c2dXVlMHRtR3lObzhVeFJ0V1E3bUlYbDF2d1NzZmtaR1FZQk84alpWa3hNcW0ycGJNNXZncVVO"
    "ZW5SR0JscGdWT0RNUWJ2S3d5QzdWdk1va0dNcFJucUpGcjZyZzh4eFFJR0RRU05sRnFoV2hKandK"
    "dEkxRUFzUTZwa0tJSnhCdGR4V09mUURGWkhhNXhaWCtYVTJpbXUzWDBWdDczdkRwNzYyUk82K1ZR"
    "bGNUUXRWelVubVhDQnlSaTBoSXdZazVWQTFPQWtLY1FRTmpsOTlPY1VHOGZwOVBZU28wbFJuTlMr"
    "eW1pSUtrUXNNY0t1bFYzczIzOFZMNW9Gc282anJNNGtpMFZzNHNmaTJOb3hkV1phVXRaaW1velZW"
    "SDhTYjFLSExFUWpLWE0zeXpDTGUzVC93V3NRMThjUEZXc0VOQzBEMU5hcnVhQWdGb1BuMVBIbjRP"
    "UnpFRWNZS3B5bWVRZnJpQjVhQzIyTG5RcVZGQTZRWjRZeVBReGNlL3RiT0hqVEZSemZQRUcrcThP"
    "QUVURW1WNkdJa1BlNldPTlFEOE55aE9tQTF6U0h4QmpIMFFZaWdyR1dRYkdlRmtocTZoQ0JXaDRq"
    "S2xFQzBTaGl6ZFQrWk9WeHptR2l3WnFrS0IrclNDZ3JuRUNlNVlnSVBpaEJETkVJR1FhTHc5Uld1"
    "STV4TEpnRm5udjBCYjd3WjEvZytMZFBDVU9nVEZheEhsMGlGYm1MREgycVNOUEpEYU15b2hXWTNC"
    "TExDcXlsS2txYTlFVUJiSldPVVFyODlDK2VrcGVlUHE1MzNmOGVibnpmVFZ5Ny96cE8rcE1NaHB1"
    "NHpGRGhhM3VFWUdyUGtxSjBUSWJMSGFPcXhNZVF4akFMWWcwaEJLSW00V3B2VXhJU0ppMHkxVXlF"
    "WGdYTDVtaUkwMnpjNWttUUlxUUVQQUxCMUJxTlJsTng4N3IwSWFFZ2xwR1FwZlB0M2JPSDBZbE5U"
    "cGFudVB6R2cxeDd5MXY0MmRPUDArajNUdWJ1cWZHeWRWbStCakFSeUhFaFJ5bm85dzJqMFpEVko3"
    "L081cEg3MlhmVGh6aTVWdEpmeUJnTkJwaG9FT21SOTJGMU5aRGxzRGtxdWZHbWQvTGdsdzlxc2ZH"
    "OGlPMm1tbHRham9NMlRXeDBiMnJJS3lOa2w3ck8wTXZodGRaWmUwTmpTcGZWYU1SU0ovZ29lRTN4"
    "SUdUZ1k1V1dzeFRjZU91N3VPTHF0L0hzeVZYSVY0aGVXZXc3aHNNUlBuaHN4MUlSc0RFamhBRlBQ"
    "ZlU5TUNjRTFsa1NRMVdtODVScWF0VmpRVGo3UFhoVHQvOGxnRGQ2KzUvdjgvdGEvNzd0anQ5Y3M0"
    "aWl0aHE3empCd3hWc1AwVHU0d0ptTm84U29xWmFqTjNRN2d2Y2wzbnM2M1Y1NllrekFvRlFhNnZn"
    "d2k3aFU0OUY3ai9jZVcvOWJveWZXWXVGaUpNV2ppU1ZHajRZVStaK2tMMHl5RkRYWFhTVVpEU3VD"
    "dFhtS1pmTEovZW1CYUF1c3pZaVZJbXJaMTkvSGd1dngwaE12OGFNSEgrUUwvL01YSlo0R1Zra3V5"
    "bWh3WkttZUpFTGxxV3M2UWxFMktXdENxSXJVSUg0NnJDSFc2Z0tUWkZLcndzbnZyOHZubi93U1Qv"
    "N29XYjN6L25keDFSMVhVUzZVbks1TzRWMUpLUUZQeEtpQlN0RktzVlVjRXkvckxNWllWQU1oMUxV"
    "bGpRRVJyR1pKd0VQcmNPd29JSW94RGtHSUZueU00NnlKcHZLbmlHS05vYWdLc201R0pCSzh4NGpE"
    "R1lkUm0zVFZTbzlZWWJCeEJ0ZTFySlZyOUpkNlhIYmRJWDdXZVR3bEZFaUszVytFRXlZNC81Q2or"
    "ZjdaRWpJZ0ZXODJTYzA0ZWhBUG8rTnkvUG1IOWZxYjM0Y3hCcFZrbG80cUdBTWJBM0M1cFlvbFlq"
    "dnMyWGNWbDE5M0d5ODljQVMxT1lSTnlBeTFHUUpnVmhVNm1kQmE2WXNXWTR3SE9aSWl2NnBMYWRX"
    "ZEhFSUpuVVd1dU80bTFQYXdyb3M2a0pFalZJQjRqR3Q4N3BGdUo2YzR2Y3FwbzA5RFBJT2pJRGFL"
    "LzVCR0ZpTk5xY3dXTFhZY1ZPSlVYRythNktPRGtDblJKbUZZSzdVaXZmYzRZeUVZTmplR3VDajBl"
    "bDJxTUVLcFhaV2FNaHNqNE1TaXJ0WWdFNWxhZTAvMmlVS3Z0MEQwaVlpa3VPU3ArVUlzZVo0bmQ1"
    "elhWQ0t0bGxrd3htSk5WdXVrd1hKbmtUMmRYWlNuU3I3OW5lL3l2UzkrbCtNL1BwbFVHMnJMbUdn"
    "aUxLRW1ZMXF2Q0hVYlVpRzFHb0JPRHc3ekhqdFNDUUZCMGRPZUo3L3lwRHoxODJmMGh2ZGN4enMv"
    "OWs1dWVOY05iSVExaG5IQXhuQ0RXSG1jeWVqMk1ud1JHUXcyeVB0ZFlneG84S2dHUkFVbmFaRW8x"
    "RlZJcEdtelJ0ZEhhbmtReFRnQkN6YW0wZFBVSXJOQmxSZ0QvVHpEQjA4TUZSTEJXVU5tTE5GSGlx"
    "S2s1N3FBVWdvRWt3aTBkeUZWUm1pVUYrcTJHcmVUVE9ieUN6MTB0b1NzYWZWYTRNMDNjVFhGT2s4"
    "KzloTnV2L3MwSGJzYlg0R1NKNnVGZ2Fxb1dGeko4QU9EUm1WeDVRQzMzUDVlWHZyeHQwZ0NkUVZP"
    "REQ3NjlBanE1T2FsQ2JGMVY3Wmd5eURYYkUwdGQwaFFyRnNnVkJhMyt4cTkrcnBiR0hyd3FUSXht"
    "VURsSTJveWpGVVV3YW5ReXlMUHYvQVV4ZUhuNjJWZGJETHdhM0ZwVGJHTkxSbHJzZE1oeVdJVlRS"
    "aGJxVVJBakk0VjQwTUlpQ1IzWWd4MVdSNFZKR1k0azlXSk44a1YyUXoyS1hFbVRGbmtKdFpFQmFJ"
    "cTY4VW0xa282cjdQano4VDZTUjJVR3pUaHlOako0MnFNSVl2Q1piM0xXVFJMakZhSC9PaWJQK2I3"
    "WC9rK3gzOXlQSlVvQWhqUUtOSWlrbW8vVWhzZmpBSFZYOXpDb3hMeEN1UW02WGtXa2ZpMGw4ZVBQ"
    "ODd4cHc3cnoyNjhncnMvOGw3MlhMbUh5M2Z2WnpXdWMyTDFGQnVNeUxvZEZoZDJVUXpYVXpaNGZR"
    "K3N5eEdqaE5xdGE2bDF4a3lpZ0txS2FpVFUyZVRLRU1FZ210ck9TYkpJV2tDajFocHhrZHhrWUNC"
    "NnhSbkZpYU95aVJTSEpxTnYzQjNTdFV3STJldUhuVTNJRkt4WWdrYWk4UmlSK3VZSWFNbXhaeC9s"
    "NlBOUGNNV045M0Jxb3lTWXZINUlGWmVseFVjbmMxUWhVSnFNYTI5NEIvMUROK2pnK1o4SXRvUDZV"
    "ZElGbEttSmNPcmNDVzBNejQ2R0pudDQ2aDhUSFdpaGthaHdoQ29EN1hIMTlYZXhhOTgxckJXUkVB"
    "MnhKQlVMeHFERzRrUEFxQ0hQTEM0TWVQYnhIOEhHcWdCWUVhSW13cGEwcDJPS2NYd05BbE5idExo"
    "MGtNaVh4UkJ0SW1SajE2R2tTVC92NUZTakFjRUhzcnhIN2h3aU1CcVZaTVpPU2liVjdpZGJXM1Jp"
    "RE9PL2dUb01hNHFVV1NWenJxNmZKQ21XS2xDVERpVUdjRFpEWW9vdHM5YW1MRUpKVENFTFhVWXZq"
    "SGprb2NmNDRiZSt6K21IVHdxYmpBdDNNQ0o1LytwWU9WV3R4V2hUWEhOVXpobXU4SXJnYW1tbnBx"
    "S0FBQnR3K25zYmN2cUJ4M25xMjAvb05XKzdobHZ1ZWp0WDMzSXRiOWwzRFZVV1dSdHRzTForaGw2"
    "K1FCcjVrdVNVSDRYME42Q2laRmxHbFBvY0lpQUJFWnZtVkswdG5DaFJJa2FiMnVVbXVTN0ZrYm1N"
    "RU5KOVZaV2szQjhCMGRvR3M3MUxPOTMvODJ1YVh3UTdtNUJoVXFBaGRTYUdDVWtuMXBua3RqeDFX"
    "SjUvOGlkNjNVMTNFVDJvczZqVHBQL1M3K0I5eERsRGpCbWprTFByc211NS9tM3Y1S0ZuSDhOMEFv"
    "eUcySnB3MVNrQlRKcDhWaE9xeFE2RU5zcVFhYlVaTlRrc3gvSXFSRlM2eEpHQmxiZm96Vy8vTU43"
    "dFl1UXp4TG9Vd1JCQkhFUXNQbmc2Q0lzZFIzSDZHVjU2NnNjUUM1eXphTkI2b1p5bllza2FJSVpH"
    "dkt4Rml4MkpwTmszeVloUEdjcDE1UXVCTE12UzVBeDExcCtuR2dVVzh6NU9iSjBJbGl3M01XcWRj"
    "Wms4TFQ0MlJLQUpLTmN4S1JNUm9sR3FMQklFTkFSOEZiRFIwbkVkY3R2QldVczFDamd5dXJaSExq"
    "bHhxS3lkWHVQSWkwZFpQN3JCZzEvK0NadlByZ2xyakMxaFZPbnZUaThuakh4YWZ0WFgxM2huRzdL"
    "aE9oZEs4Mm93ZFJ4aW1qSnpZN0V4SlRpRVNoaytxZkx3VTgvdzhOZWZZZmUxQzNybExWZHg2S2Fy"
    "dU9MNlErdzlzSitSMzBTY0lKWTY0RC9Gck5uTVlEUERxQnFCSklrTGxJbTFVSktGUDVCY3ZFMEdx"
    "NmppSkltNVdnUmZRVlVwWHN1YVpBbEdrbkovUU92Nm1iVjI0L3p2dXdoT3JCMU55QVFnMUZXd3RF"
    "ekdLcUdPci9GUW51SDVweDZpM0RoRlppNWpwT0NNVUJGeEdaUkZpWkV1MWhxRVBxNmY4WmFiM3Ns"
    "RFgvK0N4cUlRSnphSmRvNmZncWFVYk9POWoyMEl6MDdIVkZpRW1nalJZZXJLYkJZb293STk5bDl6"
    "QndldnZvMjFBaXF4S2RWZElGWnBiQW94eFpXSWdqT0JGNTk5aE9HeFowQXJYSXlwVGh4cE1sQTFx"
    "WCtmejJEY29zVWxEbW42LzZRbzR1UzltcEFaTVlRcVRmb0wzUVVHbzRDR1FML1R4d1JGb3VKY210"
    "U3I0SmtVV2d4RVZZeGFWQ09OaWhYVUJJN2s4b3lqRXBjNW5PbGhjME5HUnNmME1aVVFoNUU5MlNL"
    "ak13VnJKOVo0N3FYREhIbitLTTgrK1RRbkhqOG1uQ0dSc0RvSk1sMXZXbndaQkZNNW9vOGdNVm5I"
    "cDROVXFiOVRGK0wraFREMVZSSG9TSVpVcG5icEdqSUVVd1VLQ2VEaDlNYW1uSDc0VVg2NjhpZ3JO"
    "eTNxMVRkZHpUVzNYRWQzVjUvZHUzZlRXMWlnbTlsazdUSUNWbkRTSjRxdkNXNUZWRThWSzZLUEtZ"
    "dXl6bDQxQ0VZc0dZNU1hamV5Q0oyOGg3V1cwaGNNcW9LZ25rRTFKRVpQcjk4ampOSzliY2p5eGNh"
    "T0ptUXdEckVrVExOOWpTbERFc3V4NXgvbnlETlBzSHp0NVF5SzlCbnJCRitXNU5iZ05XV0VWRGlH"
    "SHE1OHk5czRkTXM3ZWVFSFJ4R3hzN1ZIcC9xOTBmaUxQZ1l0M2tTUXNkQmdCVkluRVNFWXFVTklv"
    "NFhPYm4zYjdmZVNMMXpPcXZlb2MwUWZ5REpIckxOL1lvUzg0N0JWUmJWK21pY2YrUzVzdmlSR1Bh"
    "YUppelFRNmxIWm1aUTJQek9xdG1peHc5Qmt1VFZsY1pJZHVTWk9JblVNR0hWY1diSzZMUGFYRUN3"
    "L2YrSkpkaS91WnFHL1JMZmJSZXNGdURHT1RzZlI3UVNzYzBuMndSaU1uWnd6MUptQkZvc3pEdkhn"
    "aDRGcTZQSHJucldUbTJ5Y1hPZXBuMzJidFdQckhIL2hCSnRIMXBKTE10YkhNeGx4VUdDem5NeFpS"
    "b01DcVZNTVFLbENMVlNvcjlIenJTbjV1NnJTM3hVVkZvZmdrZ1NIV0VvZEplMjFFRkJmaDBlY2dO"
    "VlRHL0xRQXcvejBPTERjRG02OStxRFhIWHQxVngrNVVIMlg3YVAzYnRYNkN4MnlFd25aYk02bTA1"
    "bXdLdXZkY2Y4T0ViUGlPREVJSnE4WHNrcnE1VHJubUNWMWJVQkl4Mnh1SGVKekVYV1J3VVpzMWF4"
    "eGxJMnpueThDQVJ0eHhNeVFjakY0cVZDSFRUUG81aVl4T1ZPUENjdlBmK283cnYySHJRQzBhU3dY"
    "QllEbHZwTGhFTHhJV25GYk1UQS9nTlhjZFBiMzgwTDMvOFNVYkk2S3FqMmRVc0V2UWlSZ2kzZXNE"
    "Q1F6UEhOZ3FBT1hnMlFzb3VrUjIvZklhNS8yMTE0dXdSeEJEWkh2VWZFMVlHNXFmOTFyRVdMRWNQ"
    "MVk3ejA5RU5RbmlHWFpJa0ZjTG1oa1JTQzJqclFjckVXT3hacGJCNWJ5WlRaQ1puMDcyNjNRMWtN"
    "R1EySCtOS3lhM21GemRVTnZ2R2xieko2b0lCZHNHdnZubFMySjg5WldGNWdhV21Kdkp2UjdmZVFS"
    "a0hlcHVXL2p3SHZQUnBTU2FCUWVEYk9iSERteENyRHRSSGxac25nOUFCL3VoQldxZFZiNjIwVWlH"
    "Wk11cHgwQ0VWRmhjZGhhOW1IaU1GZ1hVYmhpeVE0YTFLTTJyZ2VJNXczNFJCSWNheDFTeHJqMEdq"
    "eEtKNUExSUJnMDJsQ2lySExNZ0dqVkpXbU9CNFByQ01uSHovQ1NUbkNqM3ZBYnJTL1o0bUZwVDY3"
    "OXU0aTZ6a1dGbnQwbDNyMCsxMXNuaElnSUVWZWpHUHVLazlWZUVhakVlVXdTWlNNUmlQV2h1c2NQ"
    "bjZZL2RmczU4Ty84bUVPWExVZnJ3V2hLbkVrbC9MRWhhdGIrc0RyaWZNbVpPZXJRM094ZGFnaVNk"
    "aFA2empueG1DZ0FaQUFjWlBISC9vdWI3LzdOMWhlMkV2aEM3b0xHVVU1U3Y1c0NVUXhLSlpoS0Fu"
    "UzVkWjMzczBEWDd0SlQvLzhPOUx0TGpFYXJkTHRkeGdPUnlEUTdYYW9CcjcrL1hDdVdmR05ya04w"
    "dnJqWS9lTmk5Ny9rdkFoMTNUVEFLQ0VxTGpPVWhRRWNkOTU5SDNzUFhzUHhVc0IyOEw2aWs3c1VC"
    "T3VGaFFYd1E4LzZtVFd1UDdETU43LzVBMDYvOElRWVUySUNSQ3F3VUZTUkpIQnM4RDZPdmZNWDAx"
    "Wi9zZHYvZkhHcFgvL0w0YzM0KzhaV01WWHErUGhVdGFJaUVTVk55UzZxU3BaMUtLc2lCZEpiaSsz"
    "a29JYXU3YUJuQWp5UDhDU2MwVlBwUUNrV1piTHRUZjI3V1lzMzdsRUZOcWduSWNZYTR1UEhjZXl4"
    "bWQ2bllCTFpvYmFNTjFOWFd0dzEvNDU0bithWW9CQkQzRDZQVE05OUQ4OTEvNU91cG80UEdhSlBp"
    "MHRNbWp1YmQ1dkRSMHNvRkZNSUdaRWdLWEZoSnB0eEV6aUpER1NkZ1ZubnVCeE5ZNk1EY2lhRnc1"
    "dWk3TlZVbXdVbXhEVk1IYk1XZUJ4d1J2ZXlTRmdiMFVYd2txb2pCRW1pdjJMcTJMNllOTkxHNFNS"
    "anNuN1dwcmhnMlBFV3NtMWp1TWFFT2FJNjVQU3A1em55M01OY2U5dTluQ3BDVWxDMmxxcXFBSk1z"
    "Wmw2eGtqRW9JM20rd2sxdmZ3L2ZlZVpoaHY0TUVUTW1Zd2lNaGtNc2tEa293dnpKVyt3a0pCMmtD"
    "QUVraDNHOHZlMkJNYXhjZTZ1KzVaWTdLZFFRVFhLZDVOckJhWEtsNEZQR3BZYVNQUXNacHc3L25L"
    "Y2UvVDRNVDJHa3JJM3ljeU13RTNkNW0xalNvb1daYVBQRmlZVmtub29ZRWFLQ3hRSVJGektLeXBP"
    "TmNtS010YkJNZ2twU3Y5ZTE4U2ttSkEzR2FmZk9aQkRzK1B0Q1N2QkpMdExKdGVnME9Xc2dVN3Mw"
    "V2RxYmowM0hvMitmM1grV2Y3OEtxSkRpVVVrRU1JVktwNWkxOGZXcG1UREdaTGVybXlIRGFNUjRC"
    "WjgrSCt2dnFTaHFJTlkvUWoxZ2szTmdac0JxeU5mMGI1ai9QWTNhdGtMWGQ4ZzFSd2tVa3JSbkNY"
    "T1pyOU1Xc29zd01PNW9NYXkwOEloMWFQMTR4empZTTlVZHF5aFBQUzgvZi9TYjlPd215MTJEOFFI"
    "bjhsUStxVFozYWhRMEd0WUhGZW9XZWNkN1BvanN1MFpqZEpEMTB2RUZYRGE1K1dKYTkrWE9SaVNx"
    "VDlrL21oN0dwTnB0cVdJSDNDNXV2dU1EWFBYV3Q3TlpCa28vcWJjYVkwU0RKODhOd1FkY3FOalZN"
    "UngrNmtHT1BQa2dhSWwxUXBSYXMyZDhUaytUSEw3REgvOFdPd3pqN01ucGZYT1RlU1BRT3UrNm1t"
    "UmYybnBlcUY4S1VSMUtCdHBCTlUrQ3pqRkRRNVpXV2FZREprZE1CeU5kakhRUjZXQk1KN2tnTlRT"
    "K045QWt4MENja01QbTJtWXNaZE1FVDZZdVI2akxCczBhM0NZLzB5U1MxTHpPQTRvaFlBaGk2dkFL"
    "WnAwOVNyb0NiVWhhckkxWGhncER4Q0VwREorTW5FeTdaTm9sMXg1NTdKQ0hERmNKcmdSYmdDdkFq"
    "Y0FVSUNPUUFteGhjS1hEbGdZcFNSYXpDcVRlbXNZdEdrQmlDa0pUZ1dDVCtLL0toSzVPMy9PV2tG"
    "MGtOR0taTVBralNadlV2VHdUS0UveDFLUGY1ZFRoUjFqS1FFc1BhaERqVXVCbkdWSXFyWStVbFZD"
    "RW5EMVgzTVQxNzNndnlCSklGMXdIRkh4Wld6WU1ETXZBTnNtMkxYWVFGTEEyS1Q2R0VXbUF6dnRR"
    "T2ZMTDM2bzMzUDUrcExQQ0tIcktFR3UxaW5xd0ptSWQ0RWNzWklyZk9Na3pqLzhRTm84SWxNbHRJ"
    "VXFvNDh6R1djVGpzbDFtU3Ztc1JZczNMNmFKMkhha3JCSHZqclZrdzdSYmM5cWxaK3JQU3RRNm5p"
    "dDlQbXFqYWo4dVpwa2tGcEJKTFV1bC9vNGkydWlDK2ZTeUlibEpKUjBuYWlSRW5aVHJtV1pYODB4"
    "cit1ZlVwS2doWnZPY1FzWXZjMkZtbm5IczY5UjE2TnlMeVhhaWdqYnhNTmJjcVRaNDFYcUowU0RC"
    "RXRRU293WHZzTkZoTk1OcGxySlJwVU5HQjBlSGxGK1pZeVc5VEwwbHVuRjdxUnA4VkR4S1pRS1Zo"
    "SW1NeGhRdUppSGI4UzdMNlFLVG91bUJTeFpXbHlZckFSaXljZVJuOHVoRFg5Y1BIYm9acTVZcWds"
    "b0x4dURMa201bUdRWEJtQTZqeXVPa3g5dnYraWhQUHZKajVjaFBoZHhqeEJQTFFDZTNxWVlZT3Zi"
    "QnQ5aWhrSWlxd1JraEJNVzZicXBqeVRKM3ZPK1hPZmlXMnppNldtRTZQZXdvNHNRUWc1QWJoeEtw"
    "eWlHWjllenVkWG5wc1IveDlDUGZBMTBIVmFwUXp4NXhxMk5TeDZOb0swemNZdWRDNXF4RVNVK3Nz"
    "WkNsTVJxWjVOdU11VmtVSkNZWHBjaG9TM3hSTTgvSHhxMjJEVGxDSUdUVUptOXFFem16SkdhTzBF"
    "aXpnTkk2V1l3NCtkNjJQM0QyK3hOY2dPZGVZaE1FUFVIalpXS3IyelRwS3RhTldRdlRGbE1OMTRq"
    "VWptWGhhb21laWJzMm9rM0d1S1lUSlZvWmlJMWJheVpEc3ZaTDF0OFBDRkdnTWtwcEkxRVU2OTlZ"
    "ZVUwN2Uza3NVeThtN3FEMHp3ekZKYUVuQ3FoTzh2Tkh2c3ZwWTRkWjdIYVM2ZHJVcG13c2hsUy96"
    "SWlsaWhtbk51RFFEYmR6L2UzdkE5T0ZLdEp4V1ZvbGhVZ0lUWlRuenI0Rk94cDF2L1BCazBtSGZy"
    "NklpRWwxNXc3ZXFPKzYrK1BFZkRlbkJsVmFDSXVtTWRDbmFJeVVsbC9SNytWMEpmRDBvdzh5T3Z5"
    "RW9NTjZzS3lYclZOOGJOYXIwT1JIdFdqeDVzVjJnZW5OdnJGTGNpYXl2Q0ZrWVlhZ1RkN1c4WDVz"
    "UGVjM0ZxTEdRa1Y2bWZyOXBKWS8rMG94b0V3QyttZDlpM05Nd2N5OUV1VnBETjR5YjVGNnZSQnJs"
    "MlNNMjVLeExTMHZUUVpEQldicVpTTnFBMm9DMGNUMEl0UXV4VGkrRjJQVEgwM3NtaWVPRzdGS2d5"
    "Tk5QVkRGTUFsR00vVTluaTR1djEyRFRRc0R2OTVvUitNcFUrdTA5Vld4b0RZOU5kYURIZkRDTXov"
    "ajRRZC9TQ2FXcE02Y1ZrRFdPa0lBNTFMZlZEVU1OU2U0Wlc1L3o3M2tiN2xGVVVzSVNtNGdCQVZ5"
    "akZ0b1hVWXRRQTNCS3dSREtJR0YzYnozL1I5bGVkKzFuRmdQdU40S3c3SkFUQXIrajE3SDQ2RExE"
    "Sm1ESTg4L3l4TVAvd1IwQUthdUpOeVFNVkdhUjkzTS9QVkdXaHUyYUhIaE1lK3FQSnZyVXVwbkpW"
    "bGxKbkZFMC9Ga1UwZE5NY08xV3l2VmhxM2ZtblBYamNQRHRubmhEZFk3bkhmWTVoVWNKbVNZa0NF"
    "aEEzVXpzVjdhdURVbG9FUk1vL21GR1l0ZWJIRVhwa3V1aVdLY2VaMVgyemF4MW5IeXR4Mm5SR1pF"
    "TXBTTVdDLzgwbENVdkVLQ0lvM2NoTURFZ1JsQS9maWxNYjFFQTZJQmcySUZja2xhaXRLUXNhbFlN"
    "QkZ3aEhUMm9KaVFQcEo1eFFYRmVTVVBpdFU0RTBNNFhhV2hKV1FYQmZXc3BvbmRLNVBFaldUZ0RC"
    "alZ0Tk1IOU9ReGVlUW4zMGZMVmFRYUVVc2wrb2lWWkVnekJncWZ0RHpWOWpnekZLNjU3azV1ZnR0"
    "N0lWdWhISUYxeWJwbWN5RlMxZy9KWk9XVFlnM01SRVc2eFJzYTgzR3NNMWJYTFc5dTg3bmFaUkdJ"
    "RkVHSmREbHc4Q2E5NjU1UHNPbHpUbStVTE8rMmpIeEZYY0VsVFJwMXVudHVJdUxYZVBxSkJ6ajU3"
    "TU1nSGtmQUdvRXFwT0JnaFhFQU1rMy9uczhOYjlGaTV5R2k5UVNzWTBKbTZ2aXVGR1BwNjA4Wk5F"
    "cXkybWhFVk5GbzB3SXBqRDFvUUpvSG1ycVRNdjZ2OFlaTVhvYWt6Ty9JY1BWL3lkdHlsdml1Wm5I"
    "VnhOYVk2VStaOFZaZTUybDkraGZOWHNuOCs1T2ZZSnRJb1duTFlQMTNrNmpaZUt5bVcwNEpTYTFm"
    "QXlGV2RSRjRaa2xvelpDVmtDeG9NZFp6ZUNSb29LSkVZMHpHTkJvcmFTTUdQR2NobTc4UnJ6Rkpj"
    "K2VyTTNPK09qUVhWY2RHU1dTTU9tNXMzQlNDNkRCMUNLK0VDSjE4bWMzQzhjSkQzK1dSbi93RDE5"
    "MXhMMmZLQWcwNWhUZGswcUh3MEZtRU1xYTVNQ05uV0JuZS84SFBjT1RoNytteEp6ZGxWQTRRQ1pp"
    "OEpBUVBaVXFOMGRwUmJ0Q3hMNTF4a1ZXMnhnSTBrK3dsSGdQMGN2M3Z0Y2I1OUw5cDAzeWtYc2cy"
    "OTJyNnNDcmpXSlZHNDJoOEFBVmNKQVFENVBRVzNxSjN2UE9UN0Qxd0U0ZUhqc1ZkR2NkT0szbTNR"
    "eEJQMElDelBkUUtvWXJzc2dQQ3huTTg4SU8vaGVLRXBCa0NPaWFWUzZvYVlTSUFjYWpXUVJNNkxk"
    "cHo4WEFwNmxoTjQxSy8vamVqenRnMDVrVmVZZHBsSldBVUg5TGlHd1VuQmlzT3Ewa1lVSXpIT0V2"
    "MGppb0tWZ0pSUzN5bFkxZVl0Y2tWRnB2NEptU3JtM09ieFU4RUNvcXpYL3ZNSitkMmFqcG1uSXZV"
    "Mm5LM3p2UDJ2ZXo5bC9xWDFlTmJVN3U1MlRaeldmTUxtc00xWWExMmlzZzJQWEdlVGs3bk11ajRn"
    "N1ZFUnYyL3NmRkNtak9tSGRHYXhtMkZXTU1nTHlodFFZaUNGWmVzZEZQRVZrU3dWbEpWaFJrcjQz"
    "dzd2RGFrZDRkYnlGS3hlbFBmWlJWQnhkWUVxRGFyUmxqTU80d0dROENERHZuK2QvNk8wZG9MNUF4"
    "QXEvUmd1d2hTTXFwR2VGVnNscGo3b0JJNkM1ZngwVi8rUjJEM3Fib2xPdjBGcWxFMUZTRTZQU2lt"
    "bm5wV3E4c1lPLzdXdlNHd3JZV011WjNicFprMzcyZk4zeG5RNVlaYjcrSDI5M3ljOVpHaENHa3N5"
    "WE1oYzRaaU5NQmFKZThMbzJFeS8vZXlraDkrOHd1c3Z2Z295QkFya2pSbTYxamZHV0VWRVpEYURT"
    "SVRXMW1MRmpzUktnMHBxM2RJaWpPU3VnUVBVTWN1QlZSVEpVclZnSXFma3I0NGovUFB1USszdWhQ"
    "bm5sSGQrcHI5enVzTW9SN1RKdTBRbWNoYkpFd3VOcEVxSVU2Y2xzU3BROEhNcmRpQ01Sazdod2RD"
    "MUkwbE9OUkFrRWtWRkNYZ1RhUXlJWldRaTFJN3h4SlpWcDEyZTc1U2wrV0ZuWWZiV1gwYVUvb3kw"
    "Mm5EeGtFS0dDekJiTXJSSDMrRHB4Ny9BYmticFpwYUNFaUZHSThFTUVIcDFza2RvM0tFNisvaStu"
    "ZmN5OXZ1dVIrTmxtQTdFT3ZWd3hRRGx5bEszblRlWmdXd05XQ3pNVTIzdC9CaVlzc2lhdG9FWDVz"
    "M3Q0d2YwKzk3UUhNd1BiSzkxK2pONzc2UGhjdXU0dlNnVENyaU1RbFU1NnFwU3B4emVCOFlGUVhk"
    "am1IdDVGRysrNjJ2d2NacHdZS3hFV3RsN3JybTQ4V1NpNzZOSUd1eDA1SGNVN014WlBPeFp2TVNH"
    "REhHYlN4Z094QTZ1MjFhYkZZNFh5WXZFYUtZVk5tbWVkVmFabE5oK1ZSTTFCSWJXYXBHc1djTEta"
    "MkNUSTFvWnpQOGJuY1B0eXVWMU1hUVhRVE10cmVaMmFIVVpsVUxHNE1DSXhGMEJHRWQ0cXI4NkR1"
    "ZlorUGtDMlEyclFoS1A4UTZJYk1PRXhVblFBellMR2U5Z28yd3lQdnYvMTJXcjd0ZGkwMFAwa05p"
    "WGsrTWFkMWd4a3JMamFhTjJlNUNRUytRaGt5TEM0Qkd6MnNLMDhRc1NqS1hvd2dCaTA0eXJBUUlG"
    "bUlYc3QzYy92NlBjZm5OZC9MaTZRRmxYZlBVS3RnUVVSOVk2dllSRFd5dW55SHZLcmt0ZWVCN1g0"
    "UERUd3RaV2hSNFh4SlFuSnRhWDgrNHZIVk14dHF3L2hZN0hTS0NNU2FKTXh2R1JjUzNJMlhidlhZ"
    "NnpoWXFPdzdSRi9CMW91TTQ5R1k2dEdQOGQyM1ZxbCtCMmRmTStSb1g1VGFrREdiZDhDS3loWjF0"
    "bDdBeFRib3ZKblkwSVd0Z3h2ZGdpZ0RWeHF1Z2swbE5UQVYrRlZqajVFKy9LUTg5OEZWeUY4aWNF"
    "R0tGcXRhcTZ5SEZYR29rNzJhc2JrYldXV1RYMWUvZ2c3L3krOURaQjI2WldLVXE5YUlST3piZ1Rz"
    "eW1zU0ZsMHk0dlRSa3JqWDJzblZBdkhocmVGY2N5MlZ0Zmx1WVZ4NUlxcGhsUW9nWDZFQmJZZmVP"
    "NzlSMzNmQUt6K3dyVzZXSzZHVVVGVHBLRkxCWVZYWmVCcjhoY1pPK3VEaSs5K0JnLy9OYmZReHlB"
    "RHFCS2JuVWZTTzUzbXZGcWExUkcyM2RhdEppTEs2c0pXVVBLNWovM1JwdThMellTbjRyalZ5T21O"
    "azVTR3l2NFQ3K1lZM0ZUNzVtNTE5VG5tcFp1ZkVKTnNQLzRXbDdCWUhZMnErZjh2b3VKbHBCdGgv"
    "cStxU1JDaGtuSmFwbURWSk5oQkxyQlQ3NzNaVmFQUDRVekk2eElLa2hhYTZZWWpSampLQXV3M1p5"
    "QkNnUHRjODJ0NytlbSszNU5xVHFnWFJRNzkvQ25lSUJwTDN6Q0pFOUYycW4wRFlOWjBqTkZ6R3JL"
    "UEcvNW5JSGtFUHF3NnkzNmdZLytPcnV2dW9sakd4N3A5dXU2bFpBWnlJMGhNeGxWVVVLTTdOMjFn"
    "RlFuZWZDN2Z3K0hueFRzQ01vTm9DTExFaEdyZ2hLMlc3bzJwMzVOV3FORmkwc0xNNWF1S1pjbHNN"
    "VksxbngrZXR0aUxseDJldWZaWXIyMmlZVkwrK2RpYk1jQ2I4eVFzc2F3dHQwRnpGckgyUGJlbnMw"
    "bC9VWkFTOGpHbUE5eXJoL0t4cE5aTzhWRkkyZ0ZPaUs4OUtUODhKdWZvMXA3aWE2elNadkdCSXhM"
    "S3kyOFVKVWdEZ3FGRFEranVJZjMzdmZiN0w3cHZZcGJSdXRpQ2R2cEFtNGZkRDNkaTl2QTdJdVBx"
    "ZUJiaVZQeEZKT1Y0MWJMcDZST1FRZXo2MXE5Njk1ZjVhMjMzOGRRKzZ5VlNlWXdoTFFBRU1CWFNy"
    "ZXpnQTlDNWlDVEVVODg5QTJlZnVCTG9CdUlGS0FGeHZpVU5VUmRyM2U4QXExUHJBb2F4d05hKy9D"
    "MzJPbVlkejF1TjJGZjdFendTdzdOdU5ONENtTGpzelF6UTZWRW1KYWRTbFBhTmdsUTV4aXA1Qnhr"
    "YlB2UGJ5VmwyOTNmdHBibFJVZE5jTVlDYzhucExaSW10MjdYVWh2QXNBS1pOZUNIUFBPZEx6QTg5"
    "VFI5b3pnRHhrUnNabEtHUjFDNk9RdzNvTk9CamRFSXp3SkwrMi9nL1IvN2JlanVWYVJIa0l3b1pp"
    "eENFSm55dDQ4bEVxYXpiaHExNDVhTVhYUTA5MmpjYnlia1M2YnVUME9mQTRZb2ppZ1pTSTlyMzNZ"
    "MzcvblFyK1BkYms1dlZpd3Nyb0JOSXNPeFN2bzV3K0dJdkFmT09UcVpvVncveHVNUGZCV09QeUhv"
    "Sms2ck9nNFJ2QWV4ZGY5UldsTllpeGJuUUZNcmNydWc3bk5OMnR0WnozWXFaaVFwenZFaDBZaFJj"
    "QnJITDF1UFd6Sk55cWJKMmZqNzZlOXBDWXptM0s4VTJ4YVhQeHNadTBnd1p3dFczQ2xCaTAwMnlE"
    "aTNVYlVXMDFSUVNTUU1HSTNTSHdhUUFGcUdaQ2xiZlZHKzlZVS9aZlBNOCt4YXlxbENDZFpSZVhB"
    "ZElYZEFxQ2dMajRpd05paUoyVElIcjd1RDkzenk5MEc3U0djSnlER2RQamEzZFRwMm1saUIydkl5"
    "dGJSNEhZblkvSXJpYkdiZjF3cVhUUDhVbUwwL3MvY29Bc1oxaUNZSHljbFhMcU43NkszNnFkLytM"
    "Nm55ZmF5T0RHSjd4T2l4R2lGNmhJQlhaWEc1eC9vUSt2MmNiaFo1N01Gdjh1SzNQeWZJR2xDZ3Zz"
    "Sktpa3RUU1pJWGFaU2J6bEtaalhocmJhc1hCbWQ3RGw3cDg5RStYNjgveHI4dnh2RWpvcHFDaGVj"
    "ektrVW1tbUxHbVBIN3hwZ1VvaUpicld4djVyYWJ4bVNSeWF3a3hjd0hrblNVRXpDcVNiUWF4YUgx"
    "RnZMeHYydHZ3aGFMMmV4NTUwa1pOTk4yS3ZLZU1panJjUkNTNnpPbUJXMk1rU3pMZ0ZuOU9Hc3RJ"
    "WVR4ZmIxWVpIdEhXOGptYjJycUJFMW5hT0tCVXBIeEpuQmJjSFZzRUpnWWdBRW5mdlExZWZLbjMy"
    "VHo5QXQwTWtPbll4bVZKYzVCNVNHelN0ZFpPbGxHVkdGUUtIYnBDbTY4ODROY2Q4OG5WTXNjc2lW"
    "aUpmaEs2Q3gwazVWalJ0Uno2aHBidkxFd2Y0OXFLR0JkUFdCWlN4a2libkUzc0VnNXl2aVYzL3Bu"
    "YU84QTJ0a0ROa2R3cVlkSkttMXZSWEZPV0IrTUlGYUVNT1RVMGFmNDRUZS9BUDJVWU9LMDJsTFJR"
    "YmVNSlMzMWF0SGlYR2hjVk5Oa2FqdTM1Y3U1dW5ZYXRoQ3h1Yml3ekdVWVVUU0dzVFdzS2E0MDBV"
    "bFVERXBtRExrME5RMlV6R1gxUWMxNDJ4dzZzTjA0OTR2aGpXVHQzTkdFREpqVUtvV3A0RUptT2xX"
    "VDA5SGtRalk5MEJJaGprQlgrZTdmL3duSG5ubVF2UXRkNHNqVDdSZ2lpcGdLbHdsT0Jhc0dNWjYx"
    "NFRxajJHWFA1YmZ3NFYvNXgxeCt4MzFLNklOZGhHeUJZbFRoYXZhK25lYUt5cFJyOHpWdG5SYXZH"
    "TnZjcHdpTWZLMnBvd2E2dS9DYkF2M0w5TDJmL2kvMDVqcy9USld0VUFpVWdiUXlDd0VUa3hobGpC"
    "NGxrR2RLUHc4WWY0WnZmZmt2V1gvaUFXRjRHa2Mxcnk0MjFzNmJESkJUMXRXYW1HMGZyOWlpeFE2"
    "SE1xTXZ0bDBzMmV0cHZid2tjSTVtRUNENkFtclhwSFdDa1RRZWxpUlNaYklKd2ZMUm94cHdOaFZo"
    "OHI3WS92RFRCUEFDM29hTGNVL24rOVNPSjJSYnhPVVV0blBvTkIrYkpVRVJLeVg1QW5EMGNmbnh0"
    "ei9IK3VHbjZHcEp6eWxSUnhpYkxLWlZGZkErME1rTllnMGJRODltMWVIZ05YZHkzeWQrSDNmMU81"
    "UzRBRzRCTk1QWC9uT1pKNG4xM3pORXNzWEZ4Vm1ZemZnZU9RZTJCOTZCTEhMait6L0p4MzcxRHpn"
    "MXpCa0ZsMGliSjdsUUlOWE1pNmx3MW5DNHprSlg2YnNCano3d1ZaNzR4dWRCMXhHL1RtNm5WbFE2"
    "dmRtdWM4UXRaTEVsOUMxYUpDakpaZGtJaG83M3ExNVVsL0liR21meDNqUjh5UkJ4SnBXZ0NzRElL"
    "eU9nRk5BdWRIWVpLZ2VtRDFwN0VpcEFOVVZUVDNRRnR1RmQ1OGdnbjhGWlhNZG55NlM5MlBlMEpX"
    "Uk44TE5PMG1rYmU1aU1BK2ZUQjVyL0Frb2dFS1VpeTVWcTh6VGtCWWUvOS9meXJiLzdqNnlZSVYw"
    "cHlBMTRGSFdtMWdjTjVCMUhyOWZCWmptajZEaTU0VGgwNDkzODhtLzlsN0QzV3FWd21JVjl4REls"
    "RHhpbUNyRUM4d0syTFM0eXhwYXhpZHhGc3hzQmsyVmdNN0JkMEI1WHZlOVQrdUZQL1JOT2J2Yllx"
    "QmJ3R0xRT2VMVmlNSklzc1I2TEY4WFpBSDZOSXovL0lWLzZ5LzhSQmk4S2NZQ1RSTjRtOFJSSmVo"
    "YTFiUHRZNit5Zk90WUxhdEZpNTJKK3ZtNEkyVHdwZyswek1Gc3dFK0l6eWVDTzlWc2h4WmtaMEJ5"
    "MEQ3b0FwWVcxSWxJb2pFemF4Mkk2VEtscGpyVjFFSFU2M3B3WStxdFpTWjZEbEozVC9keG1XYjdl"
    "YUlSV0c3SFZXZG1VOU8vcGpNWUk0bEhqVVFtb2lmaFlvZXJwbXdEVkdvOTg0Mjk1K3FkZlovZUN3"
    "MmdFc1lpejJJNUJUY0I3RDFIR0Vpc2JaWmZRMmMrTnQ5ek4rKy8vRFZpNVhPTkdBZVQxdFRYWE1s"
    "VXFTZWNFOWxwY05NaFliMnhLaDR4R1dGS0kxaWFwYW0vWmUvdmQrcEZQL1JhZGxVTWMyOGlJMlFL"
    "S1lBampMTTBRRFdXQVVSQkNoTVdGbkhMaktQL3crZjhJaHg4UlpCUEhDR3R0cW5XSjFLNTBsMEpr"
    "WmZvNjZvbEU1N3VLbVh1MWFMR3pNUzVKUFZWV3B5MlA5REtZOXk0eGI5R0tWREdrSkxWTy9lYVVp"
    "QUZkWUZmNlo2enFtT2srVUdlSnEybVdtczFYNm5IMkF0K1NOMUpNb0x2WUYzRHhNYTMzRzJlbXB4"
    "bW5aVk9rRkVCMExFdmhBK1E1Rkp1cjlMSzlERGVlbDY5ODd0L3I3c3V2Z3ozWFlUSkxDU0FCc1JB"
    "cVFVSUU2NG5HWVRQTDBJUDFYZDUvM3lmcGhuVys5R2QvQ01NUzFhcW1pVEJUZHJVUnkydUR0Uzh5"
    "cG8zcUUyT3I0R2dLMWxJRzZPNWk3M1czNnlkKytiT3M3TCtHSTZkS0ZuYnRZMUJDWmdGS1VFRnhC"
    "QlVxdGFnRFp6dXNycjNJSTkvOUNpLzg4S3RDTnNBV3EzUXNGRDVKYUFnMkxWREg2V0l3SGVVdnlw"
    "WStQUnRqOWhvMVRZc1dseERTWkR4YjUxQmlSRTN5aXJRNEM2YmNsTnRWL3hBRHVKcHNPU0NEL3ZX"
    "NzlLcnJyMmIzM2oxVWhlZm9DeS94d3RQUENTZXFaUHZvQWdWVWxjZldMRTVteXROTk03dVh1NzZ0"
    "MmovemxqSGw0cEd4ZWNMZkVySzYzRVA2cTFGV240dXZPY3U5VXFqNVhQMDlzd2wyazFOUGZGTys5"
    "b1UvMFUvKzNuOExjWkhOWVlWUzBzMGR4bVdJU1IzQ0E2VkNIQ203c2o0cWU3anp2Yi9NNE15R2Z2"
    "dHYvcTJvNitMOUdaSm52ZEVqYTdwOTQ1cnlFeVp3MXN1ZGNxTnQrL3QzTXJaYWlDYnR0MzBjNGVT"
    "REVkVUpZYTV0WXZYdHNLVEhxOHZLb2JmcHB6LzdMemw0M1YwOGR3S2tzNXNpUUJVZ3k5UEtUNUdV"
    "WmFtUUNlUU9GanZLWXcvOWtBZis2by9BbnlhVGRZVDBQWnZsK0dxYmU5ZVFNVDFydDIzUm9rVURZ"
    "U0w4UGZYQVJEUVJNc3NrK3hJZGgyYSthZUozRzNQV09FWjVhNTFrblJzSFpUeWZOSE1TcUVZaVpt"
    "emVhT2JRY1IzS0ROZ1BOM3pnVnIzN2cvZHcrVFdYRVZYSlhaZmgyb0NmZnU4aC9lcm52NEovY2lC"
    "RXNQMk11RkVSdzhSazBuaUtJczI0TzN0ZDAzdkdXcDViZm0vNmhIbURjbXozY3N6d3pXMnliVzVm"
    "NmpaYUJ4OU9GelBWOGY5cVRKT2ZhREVzVW1wSnR6dWtaSVRwUUt4ZTRva2YvR2RXOWh6ay9SLzdY"
    "MUJXR1hSNmFEUU1ocHM0bDlQTE13Z2VtMjFTVlVPRzFSSmlGdW5sTjNEUGgvODVXV2VmL3NPZi83"
    "OEVWd0Zud01UVU02c0ltb0h0UXloQi9Dd1owL21WU3JMaU5KVXlkWXU5WkhxN0ZlZDcvOS9ZL1d1"
    "cU5NZkxyUFMwTG1ZMVE5SWJYcXlXUnJBdVEzQlp6aWdZb25aWXZPNU8vWlhmLzk5dzhLMzM4ZnlK"
    "a3NvdFlYT0w5OURKNjJPNWpGQUpCS1dUQ1IwRFlmTUl3NlBQOHRVLy91OGhIQmZpR29wUGNXTUNQ"
    "cFJnTE5yRXVrd25md0JOSmRUMDEvVHZxUGRNZmE3Rkw0Nno5ZDlYMnE4dlZQOC9XNG1mMS9yNWUy"
    "TS8zNjhNcVVSZUVtR082TGpnZUZRL2ppV0xraDUxRWNGYW0wSVJwbzl4S1dxUE5lT1hNSjcwUkJ1"
    "ZnpNU0VQajlDTlBGY0FWQVR4MHhJTlJMVWtXSG9ZQ2tZcGk4NDRISzQ2WmR2MTN0LzlRT3dFSGp5"
    "MU05WVhPeGpOV2ZYbFh0NDIwZHVwTHZYOFhmLzRlKzBlbXdrd1NvWXdhaEI0b1FBTnFRTUdyblFt"
    "bUROWGVQNG1tMGR1bUZURm50bUhhTTRURFZMMlQ0bWNMeHZ1NG5nTlVZYlFES2pmajhWbzgwMkZo"
    "RUZVWmw2V1ZSVEZ3a1JxaXI1d2xGZy9RWDV3VmYvbkNkKzlEWDJMaWc2R2pKWTMyUnhjWUdvd3Np"
    "blFVQ05nRmdLZFF3cng0YnZJVXRYYzhQdEgrWHVYLytYQ3J0aDZXQTZmeUQ1dUp5Rk11Q3kvbG1Y"
    "YXBQcmovVWoxZXlaZnJ6YTIxLzcrK1oycGpiVHVsOU1EMG5qVHpaQi9EWURUVmJLYnJlTHVweEJa"
    "WWo1Zm5hLzlSNzk5Ty84SzVZdmZ3Y25CNDVoN0NieTVVR0Mwc3RCZmNTSUljWkl0eU9VbTJ0MDJX"
    "UWxHL0NYZi9UZnc4YUx3dWhrbldEQ1dQSmtRaDNUOVc1OXpmMUU1dnR6S3czYm9zVU14c0ZLNTU2"
    "Rm13bjhFcU5mVzNIV243bjFEWjBhQitONHNSZG5JbjZzY3hneEJEeERocmlGREhKZ0Y3empWOSts"
    "OS8zYXZXeTZkWTRORHRQWmExblZVNXd4cHpoU3ZzaW91OG1obTYva2p2ZmRDUXNrdlNBcklKSVM0"
    "bW9UNXZpOHJ4VGJrZVNvOVZ0bnY0TVh5NFhadWl6UEIxS2h1Z1pBS0FWbm9XTXlvdTB5ckJST1BD"
    "bi84T1YvcjdzUDdtSGxzcmN6WElzVUl6RFc0U1ZpYkk3RWZNd0pCaEVHWllHNkRpdFgzTUlkL1VX"
    "Q0dQMytsLzRZNGtqb0ZMamdDY1VJU3dkR0FVZXZma0JDblFQcTAySm4yaFRkVEw3ai90Y0djOCtp"
    "SWFwcG9BbGJ6V00xVXN5VzFGdWpFWW9oVmdTdnl0Q2JwQ1VYbDloOTR3ZjBVNy8xTDdqaWhqdFlM"
    "WVQxelJGWjd1aDNBNkZVMUN1bXpHcXRuc0JpYnZIRkpwZnR6ckhWS2I3NHQzL002cVBmRStRVTZI"
    "QjhHZExjMCtoSW8yR2dSWXNXNTRjVVM2Um5MYTBqU0ZxUXZ3RUN2eThZcHRmbjQwekpXZHU2RW1j"
    "eWdocUxWS2kzOVRxUjNHWTR0WlJhb2lhaVBSaG9CVmZCdXo3OVRuM1h4KzdDZEQxaGMwaG1MQlJD"
    "TGgwcUV4bjVFUXR1Z1gwSERuRDduYmZ4d0pkK3FHRzFUUEg3Um1zcG9McTZ3cFEzQzlnU3JyUDk3"
    "OVR4WjJhS3c3L2NyYndJdDdxZGxjOExpc2xTdVJ6QjRrS2ZvckNVZ3dwQ0FXeXc4Y1QzNUhOLzhU"
    "OHgyampPcnFWRlJxTVI0bURrQzB3R3ZpUjFhaUh0RnpnNUhIR3FVS3A4RDNmZCsxbnUvdmdmd1BM"
    "YmxNRWl4QVY2MlFLT1FFN0VZVEZrQ0JuanVMTEcxR29tdTZiano2V1c5SkFkWHc4emJrMVduVSt6"
    "blkzYnI5ZHBGbFBIU3l4Z0VWV016U0ZrNEJlNDdMMmYwRS8rL24vRHdadnY1c2lHU1dXUnNpNTVa"
    "c0ZYNUNiUXpTeXhyT2hhZ3k4S2NpcDJkU0tMYnBPZmZQL3YrTm5uL2hpNkJjZ1FqRS9lVlZmVFJx"
    "MGpaV2VzWkMxYXREZ3Z2TXdFL0tZaVl6RG5EcHE0QmFkZk0rUGhkRHpIMUppWW1SenJJZnFLekFv"
    "eGcyQ0IvWERuYjl5cEgveXREK0oySzgrODhBU1pWWlk3UFVickJSM2J4VG1ENURBS1E5WUhaK2oy"
    "YzNvTDNYcFltL0phQ2FqRWlVUGpGeGo2WnNqWTFQYWM3Zk02bzdXUW5ROEVpRTNmVE9wbEZxbFpm"
    "Q0NZQW5USTZTY2Y0c2dMejNERDdkZlQ5NDRpUUtEQ3h3NFNUREp5cEs5anV4MnF5ck1hQXJsYXZD"
    "eHgxd2MveTY2Vi9Yenh6LzlRL1lsSFJjdzZ1eGR5Z2kvWkxEeW12bzJ4U1ZEUU9OdFp0MWxGVER1"
    "N0xublQreStJZWFmZkRPYmJMd0tpZFlIY0NrR1FPdXB3c2JmRWlhRkF0cDhiUC9KWmZkLzl2OC9p"
    "Z2JkeWRETlEyUndWUTJaQWZXQTRHdEIxbGw0M3cxZ0JCeDBiNmJtU2xUencvWC80YTc3OHAzOEll"
    "a3FnQkR0TXQxUVpsMWh0V0hhNmd1cTFicVlXYjJDTTNXZmJGTWR1OGVweExwMngxTWFYWUt6WU9T"
    "QTZvUUFUcTlPVTlXbXNMSENXQTBUSFFyN0FhTGdPQkhxTE9jTWl3QUc0NTUvY283ZDk5SGJXZTJ0"
    "c2JKNW1lVitYYnNjUXFvcU95Vkd2YUpiRzBES1VqS29SV2N4d21Vbk1wQUFsSUdKb05FQm55T0dX"
    "dU5tWHgweXQxcmt2Tmxheml4a1AyQzZ2endjS0dsTEdoa1dJVkFoS1pqUEVtaFRzM1Z2bWpnOS9s"
    "TjI3OTFJVUJXSlNXdlhTeWpJaGVybzVkRXlLUGZNZWpBVXlRM0JRWlk3Q2RGanpYVzU1NXlmNG5U"
    "LzQzM0haVysvVktpNXdiSFBFcVdLVEtCR2xUQjBYR0ZPTCtXQzRiWVBpV2t3d3BmSFdtUEtudys3"
    "R3FWaEpFRmlwOEVRR1pKd1lXbGk4VnUvNDJPL3FaMzdudjJiL29WczR1am9nNE1pN1NSUzQ5SUJZ"
    "WExhSXgxSEZnRGpCaUdmM2ttTlhML0RJajcvS2wvNzZqK0QwVXlMZENzb3ppVnpYbVNZeE1zN3FU"
    "Tm5BN1ExdDBlSkNRRVJlMWtMVzRNMVNmRjNxOFBpWnZFcVpzNG8xbUo5RDZyK2RPRGFHRzJUR0lU"
    "bWNHcFp3QU83NjdMdjBQWis2bTdBY09WR2NwTEtlN25LWDBoZjQ2T24xTytQNHN4Z2pIWmV4c3JS"
    "TThFcjBVeGxXdFF5SlRya2RwMzdBcThKMkJlRFA5V290WkpjWVJKT2RCTURZUUJXcVZQb2hPSWhk"
    "NkYvR2JYZi9xbjcwRTcrTDlLN2kyR1pKc09DTUlYY0dMWlNPZ0xxSVZwN1NhOUtUa2tDVVFMQ1dV"
    "aDFFeCtrSWgyNTlINSs5YkM5Lys1ZTc5S252L0psb1BxRDBhM1h0dzlwNk1uYi9iOGUxSnlKNzA2"
    "RURPeFh6S1E2TnBoZHFHYWZYaXFaQnFqRnptOGFFbnU2VkxGNnZ4RjI4LzVPL3l5Lzk4dTh4MUQ2"
    "blQyMndaM21aemJJZ2xCbDRKVVJIbG9IdENpSGtEQ1dTUzBYZmVETGQ0UEdmL1pqUC8rVy9vVHI4"
    "c0dUOVFEVTRTZWFVVUJPeGRPTWtCUnhIeGVCcksxM2MwZmV3UllzTGlYTlp4M1JxZ0gwekVMS0VW"
    "OEJxenJhWVY0TWhCZkg3YnFEc0FIMjQ2emR1MC9mLzZnZllzQU9Pclo4azcrVm9WYks2dVVrbldK"
    "eko4TGJDNWdZckJtZTZMSmdGbkRxZWYrWTUxbzZ2Q2dHc1dFSUl0WTh5dm1vQ3R1VTNzTlZDcG14"
    "RHhtZ0oyU1VLZzhVQmdhQVZYa2haSmVRZys3anhuUi9YVC8vV3Z5UzRQYXlYWUp4bGNhSERxRkxX"
    "VG02dzBPbFNGcHRZWXhBVGNBWndqcUN4Sm51T2lDTVlJUUNucXNEQzNrTjgraC85cjNqZ3ByZm9O"
    "ejcvNytEVXp5WEtSdTNUU3RJSnliSTdrWlJOMXQza3pweXZ4Ym5UMGJSTGt6YzEwYnlwQlFQVkVP"
    "dW1IWnZ5amFhUUMxa2t1K0oyUHZNNy93MXZlOXVkckc1VWVJVTg3N0s1UHNCMk9wUkZvTlBKOFI2"
    "R0ZUZ0ZselZhUGtwdU5obWRlcGJQLytXL1llT0pCNFM4eEcrZW9wOHJWVksyU09kR3dMaDZjSXln"
    "dmlWaUxWcGNTTlFUL2pRcG15ZGRXNndvYnhvMGxXaVlWcndZeDVmVlpvZTV6ME1RaisxYmhyNkFE"
    "cnpudCsvVWUzL2pYb29Gei9FelIra3NMVEFhamJEQjBPa3VZaU9FVU9GbFNFWkdoNHhNdXVSVnh0"
    "cUpOUjcvOGVOd0hDZ2hxc3k2VkRWdXRkcWRKK2J2NVNzSzluOE40VjVwcHpxYnpzMmJIVTFNd2Z5"
    "TmE5ckRZZkFFZ2lFcGVnWUhkb21yN3Zxa2Z2SjMvaFhEL0hJR3BhVlFoY3ppZlFCVkZySStFa3lx"
    "ZUMrZ3JzS0hDdlVsMW5ZeHJvdEdrNEwrTzNYMW5WZ2lZdWt1WDg3TjcvME5EbDMvZHY3ekgvMWZk"
    "T09GaDRXTmRjZ2N4Z1JpT2NDZ1dDS3B0R3R0UlJGTEVJT1BLVFFkWTBGanJWQzJQYzczUHIvVy9l"
    "UzhkSkFFeERuVWUxUWp1Y3N3VWRIb3A1NUpWOWVidEtqTmExZW13ZXplejhFYjNxZWYvcWYvWjBL"
    "Mm55TkZDUkpTZkprcXZheEhHUnpXQ0pXSFNrRXlDRVRVUjdyT3NkeTFISHYyWWY3bVAvejNyUDcw"
    "ZTRJZFFiRktKb0d1eThCWEZINXlIZWsycGNLN0xWckEyZnYzNnpVK3Z5bm1nYnFvT015T0o4MjRi"
    "NHdaWi9tNVduOHNoSUF4NWhYbk9GK0krZk5zOFlMbmg1cUl6Sk94K2kwbkhWUmpiWGhJYzRuQllL"
    "d3dDaU5pNWdraHdsNTQrMi9lcXZmOTNrY29Gd29PSDMrUi9rSWZMUVV6c3ZSN2k2aEVUbTBlcGRN"
    "VmxwYzdqRGFHNU1VQ2wrODZ5TEhESi9qUC8rNXpIUG55VWNHRGRaWTRhQ0psUVJ0alF0eDZuU0xV"
    "ZXRpMXg2cDJQOCtyR2NVWUNTRVFRa2ozMnlhNW9hQUJ5WlAyWFBDQmFDTEdYSnhvcnRaQzlnclFQ"
    "S3pHR0xJc0E5SURxUUZLcmVqa1hjb3dCTy9BN3VheTkzeEtQLzdaLzRwMWRpR2hTeWtHRlk4VGd4"
    "SElzTWtTSTFCWnh5Q1VkQmY2TEdVd0dCYjRhTEVZcWhLNk9lUzFCeTJLWVJRVjBTNTAraXpzeWZt"
    "ZC8rWC9ubTk5NmMvMGthOS9EUVpuSk1ZaFdJdWx4TVdTcUdXNmRzQnJJQ3FJc2FqWUZBQzNUWERq"
    "VG9JR1A3WjhWYjdDQVhtZHFJb0toVWFVRG1vWElPUWdYVGh3bFg3Z28vZHozNmYrQ2M4TTloRXhk"
    "T2hpUkxFYVV6eWhDaHFGeldHZ3MyeXhBc1BoQmowWFdGbm9FWWVySEh2MktmN21ULzQxNjAvK1FH"
    "QU4xekdJQmlSQVZWVDRBSk5VV1pjc1k5SW9PRFkvNEhWdXNCWXQzbXc0eDVwdXV5RC9WNXlsZHdG"
    "Z2pObldJdGRjMTNRUjlGZUxSdXc2SFpCdFlzYk1tSXhaSExuSjhiRml4SkFxS0tZSFVTTXN3VHQr"
    "OHc2OTd6ZnY1WmllWUhOOXdQTGVaYXBCUlNoZ3lTMHhXS3NvNG9pbGxUM1l2R0l3UEkwTGpxdFhy"
    "dWJJbzhmNDRwOS9pU1BmUGlwTkhFa29BejIzUU9YTDhlV1pocFRwMUc5K0ZkYXNlYkk5djYvNTkv"
    "aWVYd1JMV1V2SVhnYk5LcW1CcW81WnRvaVFaWVpOWDBCbk4vZytlKzc4dUg3czEvNXJZdmNRbFZu"
    "R3EwRUZqRFcxOG5DNnkxYnFNSzhjdk04NXN6N0NHT2gzRm5BS29ZSmVSc3JpYkdReG9pVjZReEVz"
    "MWdwWjUzSldGdmZ5a2Z1djVzcEQ5L0Nkci95TmJqejVBSVExQ2JtbENpTXk2akxUVXV2aG1ZREpP"
    "Z1N2VzVjUU94RVNJWGZrQm1MbFUzSkZiYXBYRk5kZEpNUXVsRDNJOXVzTjcvMFlkMy80MCt5Ny9I"
    "cU9uRjZneWl3YTB2M01vaU9vRWxYd2FpaUJiTkZTaHVSdHpJMlN4VTN5Y3AwWG52Z0pYL25jSDdQ"
    "KzZOY0ZWbE1saGdBeEJJanBHdExhc0NuQjFNaGhBMUs3TVp0YjJKS3lGaTErTVp6bCtVa1Q4bVJ5"
    "bnYvSTYybUIzTzVjRi9MOFcrUXQ2dkZQQUVlR1lIQTRmUFNNS0FpRUNSbGJnVnQrN1JhOTl6UDNr"
    "bC9lWTdCMmpLQWU3ejFhQmJwMDBNcGdvNlZqKzVnSTFXQ0VrdzZYTGV6aitCTW4rY3AvK2lyUGYr"
    "VUZvV1Njd0NScXFIeTViZFZLd1V6MFh1VmxzdFVhd2lVVHoxWkR0c2JraThsOU5zWmdqR21GWWQr"
    "b2lESE91QzNMc21ic0lyZzhJNWg2d2l6N1hIblBMK3VIZnZXZmt5OWV3NW1pUXlXUlhpOGRKNWxB"
    "RmRVMDkwclQ0UjJFd1lEZFMzMmNoZU5IaDFocjJiV1VNeHdFckxXRUNNYUFOWTZvVUpYZ0pXbTkr"
    "R0ZPTjcrVzIrNDZ5QldIYnVZSDMveHJIdjdlRnpXY2VVYVFQcVVweVV4RjFKQ3EreWhRbG1BZE9N"
    "T09WMDBRQXo1UXhqcjJ6b0E2RUxHVTNsRVdBblRvWDNPYnZ2T2VYK2IyOTl6UHdxNnJXZDBVTnFw"
    "QXRJeEhqRUNHMGJTaXJlclZaNGhDbGd1anpUWDZybVIvQng3NXdWZjUwbC85VytLTER3djVNTG1z"
    "UTRVZlZXbE10QkEwU1Z2RU9uNWp2b0JKYmFGdnlWaUxGaGNLYzg5U00wRTM1QXg5L1dQSTVxMWkw"
    "L3RlKy9NbnVZa01SMGxGSUJERVExWmIxbmJCelo5K3E5NzdtZmVUNzh0NDVzalR1QVdobDJjTTFq"
    "YnBtUzR1czJ5c0Q4bnpIbXFFemRVMUZ2c0xMT1JMbkhscWd5LysyNjl4NU52SGhZTEVSb1lnVVZM"
    "SVIxVVN4LzZiT0RNQ3BtTGpjVnk2OTZ4b1lzS21DZGlVQ0xEVTl4WG1yR01YQ1MwaGU0V1lOZzg3"
    "NTdEV1VxcEJTd3R1RDVmZCtUSDlwVi8rQS9aZStRNk9uUEVnT1kzU3NSTkpoV29WTkNiVk1tTlRt"
    "YTFpOHpqWDdGdGg5Y3dHRzJzVkI1WjNVNVlscXllUHM3eThpS29Rb2lDeGc1aFVOU2xaYndJeFdq"
    "eHdjbDNvWkk3ZFY5ektCeis5bTJ2ZWVncy8rZDRYOWNXSHZ3V0RrMUxGSVZqRjVCRkNKSllGK0lD"
    "WXJTdS9IUVVGd3VReHQ5ME9tSnd5S0ZRRzZNSHlaWHI5SFIvaVhlLy9GRmRjY3dkVlhPYjU0eVBV"
    "OU5sOXdMRmFlQ1FHaEhSL29yRXBNMUk4MkFvYks0cjFUZmIwdS9TMTVNR3ZmNTV2L04wZkV3OC9L"
    "TGdDVzVVNGlWU2hBb0U4ejZsaXdKZVQ2SlRHVHRZTVNqUGo4STYrZ1MxYVhIaE1yQ2dYMzROd05w"
    "SndJVWxoc2podG44VVlpUmdyK0ZBUnFPZ2U3REJhSDhJaTNQNWJiOWYzLy9vSDJNZzJXVi9iSkhl"
    "Z280Q1cwTXR5akFwbEhFS1dwSmxDQVN0MmlmM1picDUvN0dtKy9HZGY0Y1RYVHNvNExIYVFaRFND"
    "Um9xcUlIYzVJejlpUnBVZnBwSU1YdVh2bkdyTHM3a3ZMellwYXduWkswRGpwZ1RHSmszdlBScHpz"
    "THU0K2oyZjBrOSs1cDloRmc1eDRrd0Jkb0gxdFhYMjcxK2lLcXU2dEx3a1VWRnhXR2VUeFV1SEhO"
    "Z2p2UFQ4ZzN6dVAzK0o5WTNBL1ovK0RGZGVmUzJoSEdGdGh4QXRSSXVQWUVPeW5oaVhYRldDVWd5"
    "RmJFSHdJZWZGMDZzczlYWnh5M3Z2NThCVjEvUFFkYmZ3K0UrL294c3ZQZ0dyUnlUNklYUWc2emlx"
    "MFNiRU4zK0ErTXMrV0txNHJJTzREcVZhR0FwSUIvWmNvU3RYdnBXN1B2QUpibnpiZStpdlhNbXhF"
    "eU1HNVlqZTRtNEFqcCtzV0Z4cXl0R25Va1oxNkFWR0ROWkVyRkd5SllNZG5lTEgzL29DMy9yTC94"
    "K3NQeSt1RjRuRE5XeVR1QWxFSjVReG9EN1Vhc05DQ2lUVDhRQ1VUUGhtaThXc1JZc1dGdzdUTHNz"
    "RzI4Vnh2ZVkycWpxR2JLekZ4WVE0R0dQRzg5SXZncFNKYnlhMnAyMStqTVd5R1RaUW81REhSTWIy"
    "d0cyL2RwTys5OU4zVWV3dU9ibDZpcjd0c0dDNkZKc0RyTFYwRmpzTS9ZaGdJL1Fkb1JpdzNOL05p"
    "dXpoK1llZTV5dC84UTFPZk91a1VKRzhOQ0prT1BEU2xBNm5pc1gyeVFiRThhSlV4d0g5WjhITEVO"
    "WnBDMW56Ny9FOWIyVXYzbmh3enVGOVNuV2JkbHNhWTVEZUxxNTh4LzM2YTcvMXI3Qzl2WndhS3RI"
    "QjZ0cHBGcnQ5L0NoaVlzUmFnME94SWppbkdCc0lSRXkxeHZDbEovaXJQL3kvYy9TeHg2Qzd5Rjl1"
    "UE1LOXYvUXIzSHJudlp4Y1hjVjFkNlBXb2hLb0pMa3VqVW1pREQ0R05ET01JcmpNNExKRnpnd0hy"
    "SitzMkxYM1pqNzA2YmR5NDYxMzgreWpEL0RJQTEvVDFXZCtDc09qRWsxRnp6blFpbEhZdVVZV1Vj"
    "aE5EdEZTanBKcmtzWEw5TUFOdC9QMnV6N0NkYmUrbTg3eVpReER4cWt6bm1BNzVDdDlBaFdxU24v"
    "RmtoTnF1ZGdxRllySElERUZvSGJFVXF5dnN0eXArTnJmL1JFLy91dC9CNndLV1lIZlhNY0NPVTNK"
    "RXZBaEFqVVpRMmlLbGxNSHNhYkJzNjVab2xuOUt5cmU3S1M2Ull2WERDTG5uTFJWZFNxT2VLdFY1"
    "YlZHazgxcHJaMXhXVFlaZytlTEpsZytURnZJeHMwUnNabWhyQlRwMUlYRSszRHJwMi9RRC8zNmZX"
    "d3VESG5xekl2MGwvcTRVcWcyQml4b0IrY3lobVZGY0o0cTg2Z1dMTG9Gc2pMd3pJT1A4dFUvL1NZ"
    "bnZuTmNxQ0RQKzVUREVabk42ZVVkQnRVbUVESFdVQVcvdGV5eXpsL2p5MkRNM003MWtkbDd1K1Zj"
    "cnlOMlBDSGIwZ2ZuZGpRU0NBcGtuWnl5VkNEREx1NWovN1YzNkdmKzhYOUxrUjhBNlZOcGlRYkx2"
    "ajI3MlJ5T0p2SUpLbUF0WWlJaUVTc2VxazJrUE1iLzUvL3hmMlQ5NkpNQzYrRFBVRDE5akMvLzVZ"
    "dTZlZVlvNy8vd3I3TStHa0JtMGF4RHBja0pHa1NKVWZEcXNUWVNvaWQ0VXVaazNrV2NZYURDMnBs"
    "TjlsNTFHMWRkZXpQdnV1c0RQUGJBUC9EZ2QvOWVqei8xRXhtV3ExQkhVYWFhbG8wanZkYWphWWpD"
    "ZG9PVmJFTUFtajU5ems3OGNxbkVjUkliOERLZmZHV1lCR2VtVmRUcytWVXNvNWdCUGVqdDBjdXZ2"
    "NDEzdlBlajNIajcrK2p1dXBLMXluRmlxR0J6U3VOVDJydEVqQVhSQ29QRkdFZU1rcndiUmhFOG9o"
    "VVpRdGNVOU55QS8vUS8vbmNjL3Y3blUvQytGRkFPY2M2aTN1REg5ZG9zWTlYWjNDWHJaUlhHcmRh"
    "c0dwblpVOThuaWVtN0YyWEw1TDVmbE8wRlNFKy9xTzEzbnR0eFo3N1k5K0VYM0o0dnB2dmhGT1Nz"
    "VnVTcFltbWFuQmNwMldseVBhS2dSakdpZGF4dmV0YUNNUmlwdGUyMXFjNENLcEd6SmtnMXhwYloy"
    "UExwdDlMN1ovdXVoZGlKeElVSW5icmhLbUFJaktqWFkxT2g3M1B6VjJOdmFpeGhLZmEwR1hNaXFp"
    "bHpjZjVlaUNiVnltRzFnZXM3cWhpaEQ3Zi96bTE2ejYvZFRibFVjV1Q5S04ybEhBMFZWUUdMcGtO"
    "bU1xSXFFcUZqZThRd3hFUll6cFk1K2R4cHZ2YlgvOENKNzU0U1NyQ3lSTGt4WkhseGhXSXdaSE80"
    "U2U1eXZDL3h3ZFBwT1lxSjdzOXNJOVgzWE9xR0RkSjhZR291VXlDNnVoMTlxb1Vwb0dKUURXaVVk"
    "TytnenR5VXRLZ1dPem5WdUIybi9xbk43dTFTRHM0UEwwdkkzc3o2WXdJNE1VU045UTFsMHNZQ0Zw"
    "UGNqSURyUUlXQ2RDRy9qSU8zZmxSLzZUTi93R0Q1RUVQdFErbFExeU54TFNVekRpVmdPeG1ybTV2"
    "czJiVkVSQmdOVG5Ob2Y1K1hqanpKZi9qRC95dWJ6L3hZMEExY3p5RjVvTm80QllkWDVRZGYyTkF6"
    "enovT3AzN2puNUYzcnlEWVhheFZzQmtzd1JxQ0dLSlZYTlJVcUJvbHhFQ2xnVklGalE3WFcyRE5S"
    "NExKNlIrNG1YZDg1RXF1dSswRFBQM0VUL1NCNzM2ZGt6LzlMdWk2cUUva0xNc3NncWVzaGt5NllC"
    "cUFqS21qbUxUT0FwZ25aWTFaZVJ3Z21iYXE5UXBVNTVjNlRaV0QyZU0wcWMzTko2Mlowb0RiWnRp"
    "S090a3JJbGlwOVhKaVJPdjhvS0FCd1dESmNNNVIrU3JKSUpwbE1QdjBzbmQ5a1BkKzRLTmNjLzJ0"
    "WklzSEdOSG5WR1VZVkVvcEFWSEJPb2NRMFZoQ2lPU1pvK3N5Z3JlSUZUQVExWk5sU3JlclZPc3Zj"
    "ZWJvVS96WnYvbC9zdm5TWTRJZWhUZ2tOMExRNUpZVUxCV04yclVnSkNrVk0vSTRXd2Z1MW0wN1ho"
    "aHFRNWhuVzIzU1l0dHNFMXVjYktmZkY3djkvbGU2blU0UDMyNzdjdVBGeTMzL1piZm0zQk4rMURr"
    "Q0lGdmZQK2Z2czF2Yjc0SnVtNW02UHAreDlUV2FWN1k5My9GWTVpWnlJN1AvUHN0MkhIOGF6MzMv"
    "bWdEcWhIbldwSk90dnR4dm1lcHZNOGRvMmlPVmprdEpkN1llUjRRb0FWT3ZjelJhcUlWR2hRcER4"
    "SHFoRWsyN096QVlsVWhVdkpZWTlaZ2dkYUtQNEtOU0JPamJqSzZ6V0lXcWVUYWIzekxWM1poK3JP"
    "WmNiQWFMcWEzcjFrSlZjMHBUOTJreGprQUpYZGgxMXo2OTVxNnJ1ZmJ0VjJPN2xtTXZIZVhuUDMy"
    "YWw3NzBvbkFZWkdSU014Z2xOdjFaMHExTkFrb0d3UkNJU1FjUndOYUUxT2FFc29ROEIxTXZBaU1z"
    "ZGpPS1VZVTRrcVZxQ1c3NHRWdjF2dC83T0tPRklVOGRmWXFGbFM0OXRSVHJHM1I3UGZJczU4enFH"
    "YktzdzBKdmlkR29aTUV2YzhXdUszbm1KOC93dC8vMnk2eCs3N1NnWUdXQlVKWUl3dnJtMnJqNUNs"
    "K1FCR3FGY2xSN0NMWndIaGxQTjBiVE1qNWFyZWZ1UktJVkVMWGs5SWtTcUtMSDVJNmlDdmdJempp"
    "Q0R4aHJpZEdqYWxCcktJb0tzNUF4cXZ5WXBEZjlxaGt1Sm1Uc3dtUEhXOGlpSnRac0JLS1ZXazhn"
    "ZGRaSXhFcktoQ3hLVWhTK1dXSGZPKzdWVC96bWY0WFpmUTJuZkkrS2pFenIrdUJtOG9CR01heHZE"
    "bGxjWG1Jd0dOSExQSWYyTGZIMEk5L21TMy8xYjlsOC9tY2llVVNMQ2o4Y1lyM0JaUmsrREFrbm41"
    "REh2bm1NamJYVCtxRlAvRGJYdnUxdWVxYUhjWDFLYTFndkFBd2hsTW5WWlFTeEdSWkZWUkN4V0dz"
    "SVh0a1lWWXdJTE9ROVZnNjluZHN1ZXd2N3I3MlRZL2M4eWsvKzRhOTA5ZWdURkNkZWxNcVBnQUN1"
    "bS9UU3JDVlVuaGdoanVQTmxIRzlNME5ha0RRQnNDSWs5NW8yWHJha1BWdG5IaktsbVpOV3NJM0pQ"
    "ZTFQcm9Fd25tZEVoQ3BPQjdkUC9QdXhQa0hlNmVCaklQcVFZdjFxd21qRVlZMURUSWJSSGg1RDZh"
    "SDBLVmgvZWYvbHV1dkt0M0xmWi80RnZiM1hzclJyRDFHNnJKZktNQ2crSnR2aFFqOW5OSUpRRlhR"
    "eVI5N0pNVEZBckNpcXdNS2lZMWlDcUdKMVJFOENQVGI0OFUrL3doZis2UDhOZ3lQQzREaG9rVXFD"
    "UzdPT000allORVJLS2lFaTR0SmNGanloMnByK0dtVjZJVjdUMWhtQ2RwYXR4bnF5cTdjeTliNnkv"
    "ZjVYdWxWejdxM1krcmhtKzIxOGhjZlpicXNBamMrOWFZdFh1MzI1M3pmVlBxL0oxbXgvUDlMeWYv"
    "STV6cmF0OFl1UzJubThRb0kzc3pDZjUxdFRXNTEzQ2M2UTllbC8xLzk0dWZQUHY2L05kNmNPdzZR"
    "c0R0U2NXNXZ2R3BxU1kwd0NBTkp6WlpyZjFhektrd2FYQWdHdHk2V1pldUZuY0xKMVVwNy9lVnZl"
    "Mk9ibmhRQlpEbVZWRDVFbUFpWHNFVzc5MkIzNnZ0KzhtMzF2MzhQcDZpU1ZsdHo0L3V1NC9iNDdl"
    "T0NxSCtxMy80ZHZpNjU2dEJtZTZ4UG5Kc01hUy9CaDVsckdSTEhlVm40RW1ZWEtneFY2blM2anpS"
    "SERVVVZuUWRpc0ZCYmhsdCs4VGUvNXpBYzRHYzZ3dnJiS3lwNFZRaldDc21LbHQ4aW9LaGtXRllz"
    "cnkyUW1ZemlveUdLSHEvZGN5MCsrOVZPKyt1ZGZZL1dCMDhJSWtGUk9McTJQVWp0dmIyQ1VsODJp"
    "Ykt5WDR4czUzYzZhakFnbUNsanc2Z2xhSjllcEpwRlpLMGtTaXVRR2poR3FvQVEvc2JvMlpHem1Y"
    "cjVHZHFrZFRjaVUydFFwZ0xncGE2Y2g1UyttY0cwZmdPNHlsRDMyMy9saC9kWGYvaGQwZGwxQlNS"
    "OHFTeVpnTlNBMkVtMnk1a1ExUkJWNjNRV3FnYWVmQzdzNjhPeWozK1BMZi8zdk9QTERyd2lzSXla"
    "Z2JVWUlFS29JVllGMU9TR09RSlFYSC9xcS9NbUpGL1VESC84czc3M3YwL1I3T1VkT0RjbTFnK25r"
    "bEhrM3lTdVVFRXFsa3drTFBmQVZiSnhlWTNreHg5Z1NZc1dvVUlJdmNMYkQ4b0hyV2RoMWtCdmZm"
    "anN2UGY4SWovNzB1L3Jrejc2SFAveTRVSzBSWTBIaGh3aUtRWEJHMGtyVEpxSVNWWk5lak92V25D"
    "Qk5FaUlwZ3pSOTNqQWNGVTJqTWgwQ2E2aXRrbE91QW0ySTNIaGNWbXllMXpFVDA5YTJadGtpRkZV"
    "RkduR1p4ZG42QVE0eERhQW9aZVdCT2hPaXU0dzdlSzIrOWRZN2VjYzc3K2FxYTkrQmQvdkI5cWtJ"
    "Rk5VSUh3TE9XSnpKMFpoeDVzU1FoY1VGWEtmRHFJUkJGZWwwTWx5ZW9hcWMyZlQwTXNOaVYxbklE"
    "S2NQUDhibi91NVArZWszL2diV0RnczZZS3d0WXRPNnZGNFgxeE9Hb0JwVDlRU3hpTFVnQnFVV29T"
    "TnNNM202Y1NPSnhIRUdabXF4YVJJeDJVNnFNVFFCc2VmK25OU2tPK3IybjV2NWZIMnZ0dHZxbURC"
    "dHY1WG1RVHpyOTg5eGZxYWJabnRTcFdmWnp4YTMrRG0rL3dyYTYxV1IySG9iNTQ2ZjFocno1RXpQ"
    "ZVp6eldxZnI1T2l3UFVkN3VmZlAvVVo2NXNka1lKNUxOZXUzYmM4Mmo3aGxqMkpvS2xjMGh0Wkdz"
    "YjFldmsyTzJMUnRQY0JFQWtteEprNGZFS05tYkRXTkVkUkk3WUlMVUpPeFptRTBIeEMrNWZJYkly"
    "aHQrOHorbnR4MHFMUUFhMUFib1FjM2ZlaHQrdEhmK3doeHVlVGttUk5FVnpFYURubmgxQXZzNnUz"
    "aW5nL2V4VjdacGYvNTMveXRjQVJNVDRpbmFuZWg2MUtVbzlydUhsS002N1JYby9uVHhHUlZpa29X"
    "RFZxTldEQ1dvUWxzQm9WbHVQRXp0K3I3ZnUwRGRBLzIyVmhiSThlVEZ3NWYxWTVoQWV0eXhEaWlX"
    "SWFqU0ZjNjdGczZ3R00vZkl6di9PMDNPZjd0WTBsbkxBSytJbWhLZkxwZ3ZHYWJkcDV2OXFBcDdp"
    "NTVYS2dKbUl6bmw2RGdvcUErRWh1VEpjeVF4ZGRhdW5OSEU3SVprM0prM05xQ1lrMTYxRldCYkJI"
    "S0JRNjk1Mzc5eUsvOFUzcDdybU8xY0d4V0k3cmRwZlI5b3lnbFNpQkVROUFjVllNSmtCUFoyeGVP"
    "UC8wd24vL1RQK1RrUS84ZzJFMXlxZmovcy9mZndaSWtkMzRuK1BtNWUwUms1bE9scTZ1MVJFdWdK"
    "VFFhYU1qQkFCaU13b0FjTGprY2lxSHRjY25sR2Zmc3pPNytPTE03czdVelcxdTcyejN1a2tZdVo0"
    "WXpRODV3QkVZQ0E5ME5vSUZ1dEc2Z0ZWcHJVZkxwekl3SWQvL2RIeDZSTDkrcjk2cXFVZFZkMVkz"
    "OGxXWEZ5OGdRN2g0ZTdsLy9pZSt2cWdZNDV4RHJpS0VDRE5GN3Nqd25PQ1dXaTlSSG5wVGIvdXpm"
    "NitNL2VZaFAvY0kvWk44RjE3SzRWREgwaHNXaHh4VWQ4Z3lDQ0w2Q3BTcVFaNGFaM2hRYVNzUmtP"
    "SnRSaFlyK01DSlNZVndIbTgzaW8ySHZGUjlnM3lYWGNNT0hQc24rNXgvVmw1NzhNYTg4OHpETHI3"
    "NGtHcXUwRWdvMXhBRGVKeDI3SkhXeU1hWXhHNmJWdkdva3hFaG9tdGMxeVNGSEUwY3pFTFQwTUw1"
    "OURwQmVnUGJBWmhVUzZtcnNlWmxHbzZDSlI4MFlERzZVNW1Mb1BmZ0lGSUFGS1dCbUI3M2Q1K20r"
    "aTY3Z3duZThpL011dllidGU4OEQyMk5wcUpUOWlIVjFNeGxhbk0xUVl3a2VmTzJabmVvbDRGNm5v"
    "cm5Na09lTnRpb0kweDFMeDVUTVpqWFBQWG9YWC9uai84Q2hSKzRVYkFrTUVHcXNzNEJOd1NIYWFC"
    "SmJ4WGNtaUNvYW0zWU1hZUJQNkRld3BsRnEyNlExVmFXVjRTaHRTR3RLMmpCZ2JFYVJzZFVDVDhh"
    "UGF3NDY4ZkZuS3pYSnNVVmtxL04wL2RlVGxHUFc0emhGT0s0Yzcvd3R0aWF0YVU1T1R1RktmVFBz"
    "Y05UMzF6c2h0YUJrRXptUityY1piRFJ1Y21OSnkwVkVFZEhST3d3dTBRdEpTR2E0dGh5U2tGU0Np"
    "QW1LMmZFNlJScHFJNU9zREREU3B0QnE1eVdkRzVwLzZkb3kwc3lOQStSMWRkdTBEWVRHZ0lndkRZ"
    "WU10UWExSmU3aWp0NzBjemV5NDVJWjlxKytTdTM3RkZMUXk3clVkY1Z3c0VxVW5HcytlUlZWTWRS"
    "di9ORnR4S2RWbUFaWkZRYlZnSnlNdXRVeXRGYU5qZVd4Z0UvTHZ4UW1aUEF4RUhwQURoZjg0aFg2"
    "Z1MvY2pOM2xlSDcvRTh4TWQraTZEcXNMeTNRNkJXb0R3N0ttTXpWTlVNUEtjc1gyN2c1bVpJWURU"
    "eC9pcjMvdnIxaDZmRldvYU1pMzIzVEw3UXh4OG1Jd3pjSlJOMjNuMXFvZENjbDNUQnRxQzJzSnVw"
    "YnhJRGJ6Zi9TSitQMVlXczJSbHY4VWE4cCt0Z0VaTkFEQTBhcHJIQkZuMHJ3WkZNaG5JRXd6ZC9Y"
    "SDlaYlAvQlk3ejcrZVY0NE1VTmVoTjkzQk5tYnVtb2hLeEd0RWpVWEU0TVRpK3l1Y3RhdkxhMC9k"
    "emExZitWME9QM3E3d0R3Rk5kUURIRXIwSGhwTHZ6VEdQRjhOMFhxSUtYSmllUURLRlhubHZoWCt5"
    "NnV2NkFkdS9qelgzZkJSWFBjczZFNXphTGxtNkN1bXBuUHlISWJsS2o0NGVsUFRWUDBDWHlkOW56"
    "RmRpaTRnNE1PUVFWa0NPVlVBQ1lKTVhjcDUxMXpBQlZmZVFuL3BJUDBqQi9TaGUrOWlkWDQvUjE1"
    "N0FYLzRaU0dzUUNnUkY4aWRVcFlySU9Dc3dUbVhNaEpFeFh0UHJEVXhmZ0FOWGh2MWNVUHpQV3hj"
    "Slk4L0Z4Qm5tc2pTbFBGQVE0bzhRajE0U3d3NWtZdzBza3hEYjRkMmQ1L0Q5ck12WW5iSDJWeDh4"
    "WFYwWm5mUm5kMk55WHBvVnJCWWRSRWNQdFJrM1JTOXBORWxJQjFNdXJTbXZKTkZKZ3pMSVFCRlVS"
    "Q0RzTEpZMHlreWRtMkhtWTZ3Zk9nbHZ2RTNmODJkMy9wek9QS3NaSGFBK0JWVWs2OWFxTnVodWtH"
    "bjdlQVlJMUsxd05WVFJ5RWxYa3JhdDhRaTNJQ3ZrWG12YmN6MEpVWkgzS0RYWHhlcTMyb25ONFR2"
    "TjM5cy9WNjBQeDFyQnBiSThVYWs0MDNnWWJObnYrNEN4L2w5bEE2K05UTnQyS3BzdnIvZG5nQXR5"
    "a25KNjdqK1QzT3JLUGI0QjIxOU5sdENvcTBtbzQyMm14TUpxbWlSemFhL2pTMDJ4bmMzMzBPcmto"
    "ajVZbzFkWjJSZXpJaW1YYmc1MEp6Uk85S2l6TkhpVzVQcXExRzJSMGgxME9iOThvcUcyRmlMRzhO"
    "blV3WWpqYUV6eHJWM3N6MC9sWmJ4L2lWTi96djJZelVVV1E5ZkswSUdqUzlVNzZ5Q1hlL1l6bXZs"
    "eXl6SEpSQWxEanlaWnZTNkJYVmRzemc0d3J3L3pCVWZmd2VhS2QvOHo5OVJua0ppcHNUZ3lWMEd0"
    "WTR0ZXRwMlk2MWRHbGNwQjNRbHczVUtYaXVYb0F1WC90SzErcEgvNXFPc0Zvc3NEdzlpZTNYU01w"
    "V1dYdEhCR2tzWll5TFJyZ0srVnJyWkhOdW45dkx5UXkveWpULzhDa3NQcndyTGtQa1VrOURTSzBw"
    "bXFYM2dXSG1VVDBSR05ZdXR0alR0SExrbjBsQ1ZHQkoxQnlRdVRyV2o2Rm1WWm5FYkZTTUNVWksx"
    "YXF6WlJxVThGa2c3QlRJQlpDTzl1Y1VaY0NTbjZ6b0Nwb0F3elZrM2ZWby85Zm4vRGpkN0VRZVhM"
    "RmwzTy9Ncnk4ek1kbWhkZlpRbU5sQWNnc1VBdWRUczJWSHcvRS91NVBhdi9UWkhmbnlyWUJicDVE"
    "VngyRStOYjhCSFJRZ1lTVXp2TlRXVzlNNkhzc0oyTW9JZmdpNVN2L0tvZlBlL1BLdVAzbmNIbi9q"
    "c1AyRGJoVGV3cTllbERwSEtMeUhPTWoxVkVLSmhmcWxQNW5vSkN0aDBQUjhnK0pvWXFxUk1vb01Z"
    "aTlBQjdTRVdlbDNEanRrTDJMbDN3RlhYZm9MVmhRTWNmdVU1OXIvMGxCNTQ4VW4ydi9Jc2h3NjhT"
    "TGx5U01pbklRN3d3YWRFNkNOMHRlYUVLdzBTYTAwS3lRY2phWXFjbGVSb0drazIvUmExTllPY0Jr"
    "dndTaGlodWVhNnprSFd3NWdkMnB2WncvWTlaN1B6clBQWXNmY0NkcHgxSVhON3pxY3p0NHVsQVdT"
    "ZGFiQmRobFdnWDNuRXUwVHVhN0tVaUYxQWpDVkVNM0xhakFZd2hvWGxWVHFkeENrV3lpVTZMbVBu"
    "OWg2WkFSMnM4dWlQYnVmV3YvM1BISG40Ym9GVkpDeGlwYVJ3TUt3YnhhdkN5R2xiNGdoY1dVM3VH"
    "OFlJVVEySUJiVW9MdjNkVGlBam55TEdOQTVtemQ3WE9rVkxtcUIwM1hkcGZHTms3TGk0WWF2cnQy"
    "eXgvNmpqMnBGdjYwSDErQ0RqWkVhMnBzM2dHT1ZrOC8yTlp1VzQ5ZVJZOVQ4RlluNktkaCsvLzdx"
    "QWpOY3JjZXd6SnVNZ2NsM2V3STExYnZyZ3NkcGlkTTVtcWd0Tks2ejBaZDA1bzZQSC9iVEdWM1RK"
    "eVJTa2FBYVZKaHJQRk0zTHE4QVFwR1lVaGRuNjR6V3p0YldDQmwwelBUYitLU1lrb0NsWVlnQVZi"
    "Y3lmaVRjKzRMRTJ4eFZyMDJjYmpTbHR1NHkyN1lMZ2FHbU56aUxKd1IrVEVWMnFoKzFhWWhZd2hh"
    "RWNEcE5QbU11SWRXQlFKdlBqOU00cDV2dnp2TGo0QWhlLzkySytNRGZIMy83QjE3Vi8vMUF3MEM4"
    "SFdDdUlHaklzUVhWa3d0ZjJ2NWlzR05iQWNpd3B5eEsyd1dXZnZVRnYvc0l0NkRabGVXVUJJME82"
    "aFJEN0pVRXpYTjdGaC9RZU9SSEtRYVRYbldOSGR6ZlBQdlE4dC8zcHQ1aS80NERnMDZQSm1zZmM4"
    "SnBUMVkzSjRSUzlSd256anh1cDIvalN4RWFBUUZaa1pMbWwxSm9RQXBsTEdxN1d3aUppc1dwVGFz"
    "U3FIZzI3S1RKems1dHVxa2s0T1prQXNsRjRaWTF0SWk1ckJVd0hwdmRTN0x0ZWYrR0wvd28zZXdX"
    "SGxnMnVrMUdXTURNencrTFNrSzdKVWhjUTI0QXhoYWlZV0dQaktnZGVlSkx2ZnZWM1dIam9XNExP"
    "WXlueHBhZVExQkU4TVZuWElnVDFqV2RETXNVVlJZWktaR1V3U0FOVFVVRTRESnJKd2FkdjU0Lysv"
    "U042NWZzK3d4WHYraURuWDNJNXBYRWM3Z2VxRUxIRk5zZ0tCakZOK3BsTEFFQTlnS1BqWnJFTzV2"
    "dUFTVkVuNmgyRFFVMDlyT25sbHE2YllXbTF3blgyY2ZhbCt6ajNzcHNveXdFTDh3YzVmT1FBZzZW"
    "RCt0b0xqMUN0enJNNGY0U2w1VVhLd1RKYUQ2QWVnbFlDbWlJVFk1VVNlVGNUZ0c4bnlxRFFVajVn"
    "bWdIWUFobUlBNWVETFJUWEljODdkSHZUek0xdFo5dmNkcktaSGV5OTVIcTZjM3ZadG1NWDA3Tnpp"
    "TTN4M2pLb0E4dXJRaVJuZGRVUVlrMFFpN0dkTkljYlNJUEpGSm54Ukp0aE1xZzByZUo4TTREazAx"
    "TTRDenBjUmZ5UW5iT0c3ZDFWbm5uOEVSNjgrMXZjOCswL2d1cVFVUGRCYXJvT2dnK3Mxa3FlWjJu"
    "bEswbTdoeWdtUmlTczZYVkNoR0ZJOVpWaUZ1dTZoRXJUNUdCdGV1bGJFNmRBQWdqdGtwL1VucU93"
    "KzJhcjYxZnE2Umk3OWwzRCt1UGIvUzFRMlhqOGx0dW0zeDlyVUgwam83SmxIQkMrRGczWmVEMlBx"
    "MEU3Vmp1Y1FQMk9weUVUV1BkY3hxK3Y0UVR1ZnhKZVpLMG4rMFpBTjE1bW84ZW9ReVFsdXorQmlX"
    "blRkbXBOUG1ic0hxMFdlUVE0ZGEyc1k5ZHBiWXJXSnVXenFSdDdVNUdzWWRHRERrUzZIWFJ3SkEx"
    "OEFVYXFNVmhUbzdTUk5pR0JCMUhGcUJDUnNkc21QNnNRYWxRQ3BoQTZVMTJXV0RxNlRxTy9HZ2Z5"
    "Y2JlRGRYNEQ2ZUoxVlFJcG1qTm9VcG5YZzVyaGNra1ZCK1F1WTJabWhtRy9wSzQ5eFZSR2Y5RG55"
    "UHdScG1abjhMRml2cHBuejlWNytOVi84VXQ4NDc5K1EvZC81NGpRZ2JDcVpMWGdnc01CU2lUZ2s4"
    "RlcxdWFFcW9CU2dSbTQrcGZmcisvL3RadHhleTB2SEhtQ3FWa0xIcXFWRlRwWkI3V081VkJoeEpL"
    "TFJVcGx5bmJvK1M3UFAvQXMzLzZMVzFtNTQwQktoMVJDVHpOY0EweDlHK2M1NmxLdHF1N2tSRVpC"
    "Uk9zZmJhcHhCQWVkbVM2OTZSN0JMQk5Dc2twaEJHdlRmQnMxK1V1clYrclNRem4yVExmSVpIQ3E1"
    "V2Nia0NrNGwxajNreStCTmtDaGdLbXpLWFpmb1gvL3QvN3Y5R1Vuc2M3eFR0QUlSUUdoREV6M09u"
    "aWZYTFRWdURRdUJFWGpFRnN0WXVNaC91b1AvMytVejk4bnNFRGU5ZFNyUGdVQnVKeCtYU1Z0dWRC"
    "WTFEWDVyK0dJUkFabFlpcnVGajB3d3JBc1VlTkJobEF1UTFpVXg3N3h1eno5eUoxNjdYcyt3clh2"
    "K3lqbjc3MlVoVkpZOW4xY05rVjNTaWpyRkNWcURYUU1pQlZDRGNNeVJmY01mVEtyV1FPZExNT1pE"
    "Q1V3OEFGckN1b1FXSTBna3JSUzJWbTcyTGZ2S2lSV3ZQUDlueVRXSzVTRFZRYURWUWI5WlZaWEZs"
    "aFpYYUFjckdnNVhDSFVRNnJoZ01Gd2hhb2NVTmMxNm10UUpkYStJVDdNeUZ4QlVYVElpaW55dklP"
    "eE9WTzlPYnBUczJ5YjI4WHN0dTFNOWFicFRrMVQ1RjIwbUdhWXoxRkpSZ2pLb0s0cGh6VytDc1FS"
    "eUxPb0NzWWtoM2xqMXhiTHhrSXVRZ3lXT2thOEVUeENrTFRJdGtCVlZiZ1kyTjZEYVpleCtNb2ov"
    "T0RlNy9DakgzNkhsUmNlRnV3eW1hbklleFpmQmNvNmhYTG5lY0dncXROZzNFUkNpalM1VEVudnRp"
    "c2NxMkVLdE12TU9SZnJPNjk3TjN2MlhjUktxYXdPS214ZXBGeXFKcGtkckJFeUROYUFVd3VtS2Fz"
    "d29nWnBHYjJQbGU5dWZGOEk0WmlwUTlyVjQrWWlDQ04wdS9rUnh3RWt4eU8zUFBiNXFXMk9wV1hi"
    "clA3ajF6eDIvWTVmdmhoMU5LVnN0blhXSHZQM0dKUEdacnljbStVdjNMeHl6Y1AvcWFVQlk3cjIv"
    "STg2WXFROTJPUStvcWpXWTJCamt5SnUwUmVUVnNwZ1hOYjBJY2I2b1ZsMy90cldqSDlYU0tUYmFq"
    "d2lVVVVFb2tOREJGOWlkVlcvZjl1ZnNLcEJXRjBDV20xWTBxTm9FMS9pUkVhS1FnMXB3U1JpbThD"
    "V1pOWXlHdE96Q2hITkZNa04rVlN4aG9zYm5OZStEYTMyQzdUUjNwaE4yNm13R1hYdzVDNW40UHRR"
    "UmloZ01EOWdlR0RJZVZlZnphdkxyektrb29vMTN2aVVvaTFUdXNVVXF5c0RwcWVuS1FjRERnNzJj"
    "KzdsNS9JTC8vUnpmSFAyVy9yOFYxNFJDdkI0akJwY1RKUXFsb2FqclJtTHZFMk1sR3lIeXo1M2c3"
    "Ny8xMjZtZDk0VUw4MC95M1RQSVdGSUtHc3lrMkZjVGgxaGdLZVg1VWp0c0Q0dzEwazhZOS83eXpV"
    "d1pteUJob0NSSEU5TmFPekd6b0UvQmFTMktpbitvbDFTUkRXb3ROYzFqYVZhVVJzZ2gzd3FvOXN0"
    "NlB1VlpGdzJMa1gxVzRPSnlWbEkxQ0FoNHV1NmNTTGY2dWJ0SDZkV1MrYU9OMkMrMVhuSDFsaVdO"
    "L2tOVU8rWkxob2J1SUprMjZBcTJIWEJlL1N6di80dnlMZS9nMzVkMFBjQnJFditaUjQ2YW9sRHBU"
    "Tm4yWDk0bWFuZURKbkFjTERLN2puTGtVUFA4VWQvK0w5U1B2TkRJUjVPWnIxK0U5bWpzRkxYWU14"
    "YUZOdG80UlJZbzROSXlOMlhIaldDRVVIeFFKUFVXa3V3UGFxWDc1Vjd2dklranoxeXQ3N3JQUi9u"
    "aXVzL3pPNWQ1ek1JQTZyYTRqVERPVUZVOEI2MFZpeUN6YUQwS2NkNFlpZFFmT09ZanhHc3k2ZzFv"
    "RTFrVWVJNlMySGFNUUxpeUZ5QkdJdVpta1dtaFo0UnBnMmNZd1dMcExyRXhsazl4aldIeWFDalZl"
    "ZjRzN0xXWXF6RjJneXhCbXV5VkhlVFZqTWFoUUhLYW93RURNTlM4VzE3QlVGTlRzd2pHcE1aMUFL"
    "MjhSRUlCRFNtVnJYV2taRVc0dG9Nb1lha3ZqZUVSTHFybnFrWlE1Y2hnME12OHVNSGIrZmh1Ny9K"
    "d3RNL0ZxcDVKS3ZJZEFCQkdmcm1FZG9NeFRDb0l0cjRrVGdodFdtamJGQk5BMkRKTExDVG1Xcy9v"
    "Qi8rNktlNTRxb2JzUGtNUzROQTVSVzFEdG8wS2FJNEkyUUNCc1ZnVVdPcFRFYmRUR0NiNWJjNzN2"
    "dmJNcEZ2OWU1czl2ZlkyWXcwZE1lNC9tYmwySGk5cmNvd25pN21xSzJhaGtubDFDOWRUNlFOazUr"
    "ZklVcFNKRzIxVlNPYjdoZHo4bU5yWW9YNWFRRnhSQWxiS3NDT2RhNk1hMmxQVUV1MzhWa2lHeU5M"
    "MitPT0hyTmJ4L3J4L21vMVVJU2EzRVdNVlVLTWlGcWNDcVllUUgyWUo1OTZtR2RlZlFsTUJ5TUJy"
    "Wk1keXRrMGhqbnJpREhpOGdJZlN3NitlaUF4LzJRWjBTYmkwSEl3eEluZ25LRTJVSllEZXNVczI4"
    "L2F6a3U4QUVaVFJwZXlJbmM1bFUvQldZbGZVTmZYYjh3MXlhRDRVT0xFTXZTcmtJR1pFbUtsaEdl"
    "ODNQK1ZCL1g4WGVjelUreGd1VnhBQzBFeXczTG9Fd2prbXRQdFRqRmNMc21LbkdnOEw4Ky93bm5u"
    "bmN0bi8vNW51R3ZYM1hyZm4veFk5QUNVdHNMbVhVeGxpUkVLeWFoMUFGa1RBejRGbC8zQ3Rmcnov"
    "L1J6aEpuQXM2OCt5dlJzaHZoQUdOWmtwb01VbG1HSTFBS1NaUXlyRkcxNXpzdzVQUGZ3YzN6dFQ3"
    "N08wcjNMUXRrTUNmMkl4VEpvWElJVW40eStQbzVXSkcwMC9VOHJMYm1KUlZON3RrcHcybnRxV2hB"
    "NzJIMzJucVIwOFI3bkhDR202UHl5clBCRXVsbUhic3h4T0lhcmcwWkxZcE5YdHhrVmR0UjNUd2tw"
    "OVFaNTIydkl4bC9zTnYxRXUrcTFCa3hVdkErNExLTmZHZEFwTHJqeFUvcUJULzBHZTg2L2lWZFhZ"
    "Umd0d1FXY0FTT1dMQWpKYlZRNHNqQmthbmFHdWw5VEZCa1huajNOMHc5L24yLy81Zi9CNExsN0JZ"
    "NkE5akdFeHNFOWFUV1N0Y0NrNVFtUTlPVng3ZlZWV0Jzd2Jkb3Bra3dFd3NncFhxV2Y5T3gxeGNx"
    "VFA1UTdYbnBTSDN2NExxNTczOGU1OUozdlkvZTJjeWhqWURBRUh3emlDckpPQW1hRFFVVzNjRW16"
    "Z29BeGlUY0lRNldLcnlONTdwb0ZkRFBaTno1aFJvU0FZeERzR0F0MVNrUnJndUtDUVVSeEp2blRw"
    "ZmxUd1NscU5mbVZBYkZ1TkR2TjlVVVNjRFN4TVYvR1pNNW9BWmxJRy8ycXFBYXNLSVpJMEtSYlZD"
    "Tmpyc3JhdU5sR2pDaVpNeFRHSUNhZ29VK29Bd04xOUhwZE9ybGhXQVhLY2tCbUE5c0tRNUY1K3ZP"
    "djh0QkRkL0xnbmQ5aThha2Z3ZXFoUkdVaEZTYldJekFkVytzWHpZTkJTUzc2a2FMeGx4dEdKVW9I"
    "emJySmRPeG4yWHZ6TCtwN2J2azhWMTV6QTB2TE5mc1ByR0NMS1lwaWxrRmRFMG5SWTBZVUs0cVR4"
    "QkJ1RUtLeGVNbnd5RG9nOW5vQTJXWnlmQ0RXN0I4NTlXOE55T0lZOTl4UkUvSXg3anQremxhSmdN"
    "RWtJc3lUR0JqSDA5RnNKc2RxeS9TOFgvKzkxOWN6dGM5V2JtS21NWnR0NnQ0R2pjUDUxc0RwMkkr"
    "L1VRdHRBTlNiQm9BY1ZlNW0zM0UxcEZ1WFFVVFRtQ2Z0MGlXUmVxWnRvcHZRR0JQdEJLU3RtbEg5"
    "blVRNlpPUWhZbXlqd2RJY0Z5UEdLMW1kWVR2YmdRSTBOTk4rb0hXS1dMT0sycEdmYTdreWhGcHgz"
    "WnkrSDJJbFJYRkxneDRNU3BDYVFNWFV0bW5JZ1VHa2pzbVpPT2dhczd3eGhoQURxRUVrYmdvN0RK"
    "RThMeWg5R2t0aXFXbndXb1RIdnZ1NHVQQTEvY1N2ZjV4OUY1L0hFMGQrZ3U5VXVGNkc3MGRDREhT"
    "a2d4ZkJ1UnhqY3BhWGw5bC9aRDg3NTNiemdaLy9BRlBkS2YzZW45MEp6eU45R1VBSkRzTzBuV2Jv"
    "QjhrcU53MVgvOHExK3Y1ZnZZVjVQY3pxMGlLek93dTBYRVdyR2l1T3FncEVyNWhPSjJVb0NEQ2RU"
    "WEgrek5rOGN2dEQzUDdYMzJIcGdXVmhtRGhuWFdOQkRtbm1hM3pYVEdQaVBuVWl6UXZSYWlWYmQw"
    "QnBPREhGTmViUmFaamVPWVBKREhsd0dHMDBzeEl4eHBBYmFZaDBEYkdzVXo5SXBxL05iL3dHNmFu"
    "ZTlvQnNYTnJ3MXJXSkt3MXV0c2haN1F2SVRxNTQzeS9yTFovNVIydy83d1lPRGFBZkl0N1VpQjFp"
    "cmVEVTRrSUhveFpWNkJVZHlxcG11aEMyZFNwZWV1SSt2disxMzJQeGtXOExlZ1IwaUZIRmFOS2NK"
    "RGVHQ0xaT09uT21TQU5hWTNCdk90VGFHTnVxbzF5S3dWU0h0amtPSWZWQ1o1QWNOQ3pEY0VubUgz"
    "cUYyMTU0UUg5MHgxWGM5TjVQY2M1RjE3TG52Q3Z4WkJ4WlhxRS84RVJyTVU2SnBTZUVTSWdaYWdz"
    "azd5SU9zQUppR1VRd01VME1CdEpnRnlNbUJnSVpROG1iTU9abWttam14eEFpUmdLUzJlWmxUQ1k3"
    "YWJKcFMxU2lLR29TVFVhN0tsYVZsQUtLZEsya1owc2FodGFkS3BrY0JhZU9MSzVpTkJEVVVac2NI"
    "eDBqVHpXUmhoN05rRFVoejg3VVpEYVNpNGNNU3EwWStvQ3BJVFBDOWltSGlUWDdYM3FVcDU1L2lI"
    "dnYrQnJ6THowR3k2OElXa0poazh0SkpjUm9Ha2ZmWm5JV013YkdraGw4SmplVVZhSUI2WFIzc0tw"
    "ZHRMTEl2b3YxdWc5K2h2ZDk4b3RJYnpmenE0YmxNcEwzOXBCMWNxb2FsdnVlVHEvVHRFTUNsNkVC"
    "d3haQlBCZ0paTVJOd2RobTMwLzBQVG5XOTNFeDB2ajdiYmpYV25tT05qOGRUeXQvZk0xTXU0ME5R"
    "YkRmOHZqank5Wmc0a1RhVXNlQitDYXlLWWhadDY5cGsrYXZqVnZUT0xodjludDcvMlBKc1o5L2Er"
    "eFpINm01RlNBNyt2ZUlTT040dFlVYzIwS1I3cDhXZVRSYnN3NkEwWDVYTXdKc2EzRVpRazJXRm1n"
    "bTZVb2tPbHlNWkJGVXBzaTcyNUtqdnk4YjUzeER1MXhMU3I2MFdOS1FIRHVYanl4UURvWVVPektX"
    "aDRvWXhkbWNxRVBRaUhXQ3J5T1YxdXc4YXlmTUFzdlF2S1NvSk9mL3piS1FIRjMvSkNHV0dOTWMz"
    "YmdONmhEaXF6VS8rdHI5SXRib2U3OXdFK2RkY2g3N3EvMHNyUzZSMllMY1dEUnFTdTdnbGF3b21N"
    "NW1pTFZTaDRyWm5YTjg2QmMveUVBSDNQT1hEeXF2SXVUZ2x5TXI1WUFnQWozbHFsKzhSai8wU3gr"
    "aGMxYVhsZUZyR0IwaVpVU3JDaUhsc2lUcllsekJZRmhqVk5qV21XS2J6UEx3OXgvbHpxL2N5Znc5"
    "UzRuYUlvRHowSExwSjZ0Zm94RXpUWHMwODBRYmMzTXlraWdwRmFNcDhNS25kUm9TSmMwM0xhdnJE"
    "dEVkZTdjVHhTTkdpUUdzTllncVRndzJzNFJoSUhPVzRhQmtlWDY1ZWRrVTBkYjlaU3lLazlHZnAx"
    "VGU5b0RNR0RQU0hyUkp3bHNKQ0s0b1dCMG91SjI4NDMyZjFZOS83amZaZWY3MTdGK0VJNnNScGd6"
    "V0NzYkVwSUNPRHNXQ3NZaVFOQll1c0tOcmVlV3ArL25LSC85dnJEejJQY0V0SXd5aFN0UVBTWS9n"
    "U0RyckRRNmVHMlZzdkU2V0xtMGNSRnZ2b3dhOHRNZUdDaDBNTWJuRDVBYnZWMkgrV1RseVpEL2Yr"
    "TW1QMlgzcGRYckZkVGR6L2p1dVk5dFpGekF6TjVOTVpxVW54RURtTXFCQVRVR1FST1ZWK2VSdm4y"
    "WHBGbTFtQ2h0SjluWjFvSWFpNWRQVlVkRXdTaE1STGlQYUMwTnpVQVJ0VnF2YU9seXVQYTJrRFVK"
    "UWt5QmdHK0VFRFVhVVppV2s2YnZCWWxSUkxEWW03WmpUSm9FQVNRdWFPOGlOeFVZRG9TYldGVEZM"
    "TCtKTVlTa0tSMmFVNGZJUlhudm1HWjU1N0g1Kzh1RDNPZnowQTBLOUFKSTBZbGtuNVVEelE1OFVD"
    "ODQxM0RYTlo4eFpXSm95OXF0SXJ6UEZNRHBXQmdLbXc5UmxOK29IZis1WHVlbm1UMUtaV1k0c2w1"
    "UkRUK2FtVURVTVYxUGJiNTh0Q0dtQmpVR2F1VVBXZ2ljVk1sSjZyN1luYmV4Unh4c3dYbysyNnFq"
    "OTJzTDBWbFBUVWdURTBWYkduTkpiZmFXTU9kVzN4MjNjMzI1bEU2ZDJHUkd2bVliczh0Z0E3emd0"
    "c083Yk92Q3dFWmhzcHNGcnpQbGJYdjJFMnZlbjkwT1I0OVg5bU9CM2ErM2FTSE80eGY3UjNVZWEw"
    "cTF1dnpYdGd6VGVsSEZETWJRWjMwWmdhWVAvMk5qRjhSaWlZUzJMaGRJUWp2WXcycVBUbVFPVGoz"
    "NXMyMHNiUlpReHpiT05BZzZxeFNETGl5dTY4OExkeEdHNnQ3TVdyUk9DRUp0R0xoOXJkdTNaeWZT"
    "ZWJicnl5a0pibGRSTmcwbnAwYmJRWHJhSHRicmxzbzRwZFpNbDhTVlgwSkV1WWd5RC9wQUgvL0pl"
    "T1RqWXJ6Ly9tNTlpMXdXN0VDLzR1azRMV3FuSm1rSFlsNTRpNjJBem9WK1ZyQXhmWTZyVDVaTmYv"
    "Q1RiOTI3bkc3OS9tL0kwUWc5OHFDR0hkL3pDMWZyQlgva3crZTZjbHc0OFEyK2JvN0NXbFlWRk9u"
    "bEJWQ1VvRkhtUFllbXBsanpuN2pxTG1aanp6TDNQOE9VLytGdDR6Z3MxWkFLdW9lK3lDQlhhdU5p"
    "WUJNWTJRV0R0QXVPbmtuYVFIVnNSTlo0TTZWbXJJWnFrdk5oeDFnN205bXlqamdOVVkxcElONHRi"
    "RVNFekdhTFFzUVh6cS9Pc0xpdzJENmpwZitNUnZtMC9ZeFNJZWNya2JRL0lZb3dqeDlUMmhjNnlE"
    "QkdoOGxDR0hwZ3VsM3p3cy9yenYvclA2RzIva3Bmbks0SXQyTGJic0RKb3BvSFlSRDNGOU83R0xM"
    "M00xZy9admQzeXdwUDM4TTAvLzQrc1BQbzlnWGtzQTJMZHJQU0Vodnk1TVJHZ1kwK3loQmFvdGJM"
    "SlVyZ05WMDdSSkk2V29UcDF5dGlvdTFOT3JpTHJZS3lsamlXK2ZKbURqeDZTZzAvZXhkUkZWK3JG"
    "bDkvRStaZGR4NTZ6TDJGNit6NzZMaU9Tb1ZIUlVDRkJLSXhqSnJka0daUmxKRXFhR0ZVVk5iYlJV"
    "RFhGaTRHODBUNmxBaVpObUcxZUVoZnNXTGtGallZMmxWTFNka25qRUR0dUdtbDl5d0pJM2V4THBs"
    "S1I1R1dYZ0o0aFNDZVpnSnRWbDlVR3FJeFdZQXFWSHpGVnV3eXlibzlldDZDYkEvVUt5d2VmNStr"
    "WEh1UFpKMy9FczQvZXcveHpqd3JsSW1pSnM0STFGbzA1OVdwRm05b3B4UXg0OEhuemtGcXZZR2dq"
    "Y3FJWW91UXNhWWRRNTVEdjBFdHYvankzZk9hTDdEN3ZjbFlxWWJXL1JOSHAwcG5xTUJ4NGhwVlNr"
    "R0dzSWRhazhBNk5HSTJvV1hPMkY3R3BEYlFoV053RWtjbXg3RVhqZlcxTVJoUHVsclBvK0FUVFJ0"
    "aTFhcUtqdHlLTjQyeGpsQnBGTEswRFZ1djNyd05lbzV3d2EvdDFkSDVidjFNSHlMWmVJN1VUdWE0"
    "N1ZKdCt0dVhWWmVQMzhmWnRUenkrUm5BcjBaTUt2VmMyYWhjM1B2K05kejhLQUNwYjk1WG1Ba25S"
    "c1A0Z0VXa2NzT082OXROR084WjRlN2ZuTmhxejBiSGlFT1BTN3FiTHFhWUZaWTVCVEU1dmVncWNV"
    "MHFrN1N1UjBkb1EwWlQvMGJhNGZnVU83VC9JanJnYll4d3hSRXhteHNvRkdLV09udTNicHRsNzdo"
    "NVdIbDVvOWtQVW1BSmpQVVQxalZtc3FmTW03U1FPMnVCelp4dmViUktnY3hnS1cxRDZQaTkvKzBY"
    "NTgrRmY2Q2UvK0hIT3YrWUNscXBGbG9hTGVGZFRUR2VJT0h4WkU3Q0ljeGhuc2M2eFhLNlFrWFB0"
    "emRlVEZSMis4Z2RmVlI1QjJBZVgzSGk1ZnV3ZmZJeEJkOGhnc0o4aUYyemxVV3FtOGk3cURJT3l3"
    "dldtS091SzRYTE5udTVPZHNrT25yM3ZjYjc5aDkrRXA3elFwajV1RnZFTnJpUmx6b1NSbWJJZEc3"
    "ZG9pNTlXVk5vazhFMVViTnVGalJJMU9mU2ZkY0U1ZEdkN0xPb3lHRTNhTVJwWGswWmgwNmJEV3Bs"
    "ZmhwWFVVU1NzQjN3MDY0Um1LWEhxS3RISTJ4NlF0V0tNR2ZtT3JXbktlaENtdWZSanY2S2YrTXpm"
    "WS9xc2R6RGZ6L0RPWWpMU1BCY0NOb0tRVEpSaU15VExpUzVwZ2ZiMkNwNTc5QWQ4ODY5L2p5TS8r"
    "cTVnKytUR1U1ZHgzU29vZGNyMlcwTjlJQkNvYVZQcnRLQmk4MlhENkVxc21ScEkxN0tHREVkZCti"
    "UkFxNGNwWkp2QXR0azVsb1lEb2grdyt0U3lQUFRVd3p5MDdXdzk5L0xydWZBZDEzTEp1ejVJMXQx"
    "QnR6T0xzd1hCVytxNkpvYVNFQ0UzalVPLzFxaTR4bGRMUm9Bc2dVSS9WdUExallXSUpjUUV4bHFm"
    "SDJuU2o0d1dHN29Xek5LQ3VxUkJTOWR6cHRXVU5CRjFxbU0xaHhBMWxVa2JYS3B0VkZNaUhTeWNC"
    "Uk94SnRMdFdJcU9RMFBKMHZ4QkRpMGQ0TFduSCtLcHgrN2gyVWZ1aGFWWEJWMEJTb3lMZERQRGNI"
    "V2w4VHBwV3QwNlhKNXlVSmExWDBPbURYQm9IMTNFTml2ekx2Z3U3TDFVYi83TTMrSDlILzFGWEc4"
    "UFI1WnJRaFN5dkFjcWxGVkpYVWM2V1pkT3gxQU5ZWEZ4bWFLYlkwaVYweWpOUkdaR2k4M3htS0pB"
    "NDR2VGFNOUdNRWkyZGpwUHB1TzBvbjM5enVrRzE1eVhERFVHSXhBMGJXUERPaFFsbVFZaVRhb1Zw"
    "T243TGJ0VCtoNHhvL0NLWkNCWU8zN1RyU29XZTl4eUg3ditHL2F6QnZnM1BhK3RiOU51eWNUT09s"
    "UGFPaCt3NXZmTmZNSFdadXBqYUppMi9LVVpGUm9BOWRQVlg1RW9SSWxZYWVIeXlOc251VVdQOXJQ"
    "dTk5SCtFd2hxMk5pdW8zN1UxbkM4L3RKT2tPT05zS1l4VThhMWR4SFRMTUtJeWQxMHBNeG9Bb1Rt"
    "NXVhZzA0RytOcHJySmcxYmM2K29Rb3lLYThZa3JlR2xGMTdtZ3VIRldKdHlRYmJCRzhsS0VUREdF"
    "b0pIY3N1NTU1L0QwL2tUS1VwSEVpQ3pWcG9VamJKdUxtZk1YQXBybzNtN2hnbGxTamx1a3o2Y29T"
    "OVJIOG5tQ3VxcTVNZ1Bqc2czNjIvcHgzL2xvMXoycmt1WW1ldHhvSHlOR0FNaUFkZHpXR09vNmdw"
    "VnBiQUZ2ZWtwWHRuL0d0dW5kM0RqUjk2TmM0Ni8rc08vMFYyenUvbTUzL2c0WVZkZ2VmVXdYV09a"
    "Y2puMVlKQVVEZDBlZzFoQjdyQ1pwUjU2ZGs3TmNsYStreWQvK0NqZi90TnZNbmg4a0tndGZLcUVq"
    "enJpR2RNR2pJMGU0L2p6UEpVNFpteXUxSFUzU1RlcXZjSXM3RDEzRDJxVXVpNkowV056bTdTUm1t"
    "aUpvZy9reGxLWG52MnZ2QW9ER212T2hzbFkxbTFPdWJ6dEFWbnJONWFvRmV3b2x4V0FuZDdHbm1z"
    "K3JSLzdoWC9DM3ZPdjVJWDlDOURwMHQxdVdGNzJWTXMxVGsyaUdBalRhU0J0WEM0cUY0bGhoVmVm"
    "ZjRadi9kVWZjUEQrMndTN1NtRnF3ckJNWGpYU2hCTWJrc3EyamJRTHlldW1WUkMwTDJUcXB3N1Zj"
    "VWRaM3d4WURXeHBxTzFiL3d1aWdRcENVdDZQakJDdEtuWnhhUm5GZ00weG1TUmZpUGtuNUtVZlBz"
    "RkxEM3lOKys2NFJuZnZ1NFJMM25FdEYxNThEVHYyWGtCdmJodFJPbmdNL2VHZ1hlS0Nlb3pYNXJz"
    "bFl2QW1veVpiRzBCYjBzWEd4TlpxZWh2cnd6cU5RUnU0c3JaYXNzMkFha2ZQS0xZYUlkTGswVWFt"
    "aVRUcHlXT1p6SmdpS1NvS2x3Q2ZKT29Ra3hzeUU4bEVNV0dScGRkZTQ4Vm5IK1dKUjMvTWF5Lyto"
    "TlhuSGtuYU1DSTR3V1dHNEEyeHF1aFhBZWRNbW54am8rME1rV3JnTVRoeTE4WEhGUFZxV1RNYmVr"
    "aGdMRXRaSHM3NndLZjBneC8vRmM2NzVGb0dPc1hpYTh0WW03TnRlNC9sWWFEeUhqRUZlYzhRUEN3"
    "c3BRQ1E2ZGtaNnJwTWZiaDVucGlVNnpLS29hVkJWRTBhV0JXYTVNU00vQ09QdDIzN1gvdTl2WTZ5"
    "ZHIxMmY5SUFiSGFjVFYyaTNUOTIvMUd3UTl6OCtyS3hYR3hkM3NnbTk1ZTFwY3BQczRYMTE0c2I3"
    "ck5aTzJqVGoxdldpZVkxM25TTGFTZW85ZnRia3ZlMjM1K3M2QmFmRWRIeEZ2V1hEZVZyOTQvYVZk"
    "Zkt1OW41eHB4NGU3ZHRpNHkxZjlzT1kzT2V3a2dSTmxMWWJmZ2RVdDh4bXJUMDRpUnBwSnY5eWZk"
    "TDJMVnpPOTJwTG9PRjlzeW1NemJYYmQ5YUVSa3BZMTk1OFNXV2w1ZGhMaFVpeG1aY2JRTENiTzZv"
    "dkNlbzU2SkxMK2IydWU4UjUwUGo3cXRyWlQ2QldUdEVVcXBkbjJHYWY4NG1jbkNOeWR4V0QwczZu"
    "WUpoWFhMa3pubjU1dUNiV3E4T2VNZjdMMk5iZDVZRnYwQVFqMlFad1htODFJUXFVQTA5em1mc25O"
    "bURIMWE4dG44LzUxOTFJVi80bDcvS2NEaEF6NnQ1WWY0NXRzL05rbGRRci9USlRRYk8wcThEdnJC"
    "WVk2aDl6VXlSTTFVNW5ybm5ZVzc5czl0WWZuZzFKUzBleWxwRkpSSkY4VTBtQk9kWVU4RHEyak9E"
    "TllCL3FrUTNYcTExWlJCd000YTkrL1pReFJMdlBVRURHVkFGVHg1dE1uR0hpREVacTRzcnZQemlL"
    "MnMrTDZQU3JnRnAwYlhaK2RTR0tMd05BTm02OTNuOEJXaUk0cHl4K09EUkdMRkZUbEFINnNobWRy"
    "RDlndXYwQy8vNFg2Rzljem0wSEJFM1F3aUcvbXFLeXB2cTVkVERBT3BHRHV0R3dFcEE0aksyM3M5"
    "Zi90Ry80ZkFqZDRJdWtEa2xERmFTcjVVa2t0RjFCV3pHZ2xUVURWMXlESWducU5FKzhuYXdicHpp"
    "YVFlbkJNcU1aQ09Ua0xQcG1qN0VKcjhrV0pOWTMxVWpZYkRVOUNhVFJyS3F6K0NwWlhuaHFRZDU0"
    "Zjd2YUxIN1BQYWQ5dzR1dU9RYXpyM29jbVozNzJWdTI4NG1tYmpGUnlVYWhTQkVvM2dNeXo3RkVv"
    "NVNqRFIxaUUxOVRPTmJzUmJSbFBhM1FNM0tXdFhiWjVoQVdnSWJWVXlOWjBVeFRTUk0ydzVHSXAw"
    "c2dkUzJ2VlJpU213dWloRlBmL2t3U3d1dnNmK0Z4M24rNllkNTlibEhxUTY4Qk1ORklheUNEakRX"
    "cDFXNVR5WURRYkVpcUVvRDRGUFpPMWtDd1ZXZFBOL3lOdFNocVZ0UThCaVFBdXcyc0hONnpTLzhY"
    "YTY2OFJaMm4zc0ZSL3BDcUQxVDA5dHdDdlB6UTJ5dkE4YWdVWnBnaERUTHhLalVNVFpwa1dLRFp0"
    "ZEFGTVJSOEVNN2dZNTNseEdoNVhHMmJkb2xhUkJDdTM4MDBKajF4OHVHNzM3MDROSjJCTGhsdy9r"
    "YnpvdWJsS2YxRDF4M1hGdU9MY3MvdXZWUHQ5MVlyZzMzMzZvZDJvbGNqOUlncmQrMnI3eVY5ZnRI"
    "MVRxQlNmdFlFbU1MZHpZdlFldUQxMUs3ck4rU0hPY1oxenF0cjNlcmRWQzJLT2pyYVAvRzdYNFVt"
    "TFBwZFpweGNsU09Ka3BYTjBFM29rbXoxeWF3TnpINXRVcU1HSk1XTlRNek95azYyeGk0cVFTWXFO"
    "ZmFxRFZoa0NpRkpJSUdXRDY0U2xnT2RLWnlCcUVtMmxRYW94YWl4WktEUmlvZHN1MmlPYktkVHN0"
    "K1NLYTdrTjZSQk5RVkdabmhZYTNYYkt6STZLVUdvQXdWZ1RvRmFzVTBaQThYUzF3dWhFSlplSEJa"
    "dnI3NkRjM3puSXMvZEFsVjVxa0lsTDZrckFaWWE4azZHZUlORGtNMTdPTncrRkN5dXJyTTdGa3p6"
    "T1F6dkx6MEtyMlpEc1JBcUFLWlRUUkdRdzBFRVRKWFVNZUE4WUc1ZkR1di9lUVZ2djVuWDZQL3NF"
    "L1QxM0lBemNodFFSVktWQVV4Qmx5RWtNYlN0V2VWdGh2Ny82YnRjYUl5TnRiNDhSN2FPQlJHR3hQ"
    "LzJJNUNaL1pPNDYwbjJzYWhYd1R4TVlGaFNlbnlqT1lNbHl1T0hGcHFpVUZKRnBrNE1uT1BGbUlu"
    "VmZDdHhiMlZlY2FFcEdsU1JsclR0WWNVRzdOTzhFeG5obUNnWDFWZzVzQnVaK2FTaitnWC90bi9n"
    "TmwxTHF0MUJrUElUWjVNYUI2OFJxS0JySnN6djdCS3J6ZUZSSThmem5QaDdsbU92UFk4Zi9aNy94"
    "OE8vK2cyUVpjUTZ3bVZSMFR3YUxNd0dGdmFqMGtxYjlvWnh5YTB0SW0wSmt6YTc5b01aanArQllB"
    "d2lrZ0NxRFlrQmt6V05NL0lidDhPZExGTklHa3dka2dNUTFoYWxITDVKWjU3NWw2ZXU2TkhiOWM1"
    "dW4zdnVaeC95WldjZGM3RjdEdi9VcWJuOXBBVnM1QjNpUWpERUFrdVVtdE43UU1oS0RFazBDTHFr"
    "cjlaTUUxSlI3WEIyTFI2c3Uya0Z4TzNtYlp6UzZzNUlaSlNZM3BDckRGRXN0eVNaY25zbWFtbkt3"
    "WkNRRU9KMFFvL1hHYmg4Q3ZzZi9rWmpoeDhpZWVmZXBpVitmME1ENzhpVk10QW1Xd2NGcHdKK0hK"
    "STNOaHVOQWtFaUtPbUZvSFNOeXRsSTBuTkhXdU1zZFFSUEFYWUtZZ0Z5SXh1dStwOWZPRGpuK2U4"
    "ZDF6TFVBdU9MTkxrVHpQMCszMXk2N0I1MWppV3BvalRFQ09SaU5ya3QrZFZteWpDaU1TRytrTVZJ"
    "NjBKT0NEWU1TMkNicm85bHBqWGlRajB1Q1BSNXRjN2F1OG1sL25waGlKaHhBbTB5VmJqMXI5djV0"
    "ZVV4dUMxL1J2OVR6Znl2Tkg0UW83QTZJYXRrZlI4cEZuTWpXL2hSTnJ6T0RLeTFXOVYvODMzdDBq"
    "MGVENkQxcXh2cDZQcUwzYlQ2N2VVQWhwYndEVFc3cVN0R01XSVc5OWZkVDJYM21qT0hldEFJNzQ5"
    "b0NSeE9XcXRFR3NzbHN5QTBZQ3ZBbG0raS9QT3U1NkZwNTlYZ29yckJIeXNJSHFzZ0c5eUdHdXI2"
    "b3dRbmtNV24xblF2ZnYyVVd2QWlURDBRNHdZZXZrc3cyRk5OKy9TcDQrWmkxeDQ4L2s4L3J0UFlp"
    "UkRvaUg0Z0NzaWRSMGJGNHFXaEljUk5ndXhXY3cxaVhNanZybDlBdEFpaVRFK3hVd0l0aVZPS3hV"
    "eE1IZ3F5Si84ajMvRkovNHZIOU9yYjdtUzNuU0hBMHV2TWQzclV2dVMxWVZsZHM3TjR2MHFWZ1Fq"
    "RGpCa0VsbFpXY0VieU4wVUhXOHdNVkprRml5czFrTnNYakNWZGFqS1NPNHQ1KzIra0lmdmVJUy8r"
    "VTlmUmgveEtSM1NJQVVVQlFKVjZJK2VUUXh4blhKaDlNemEzeGsxODhtQnNmYWlEWUNQUmVKdnk0"
    "M0RtWXh5T01EMWNyeXJ1UExtcTVuYTErTzUvck5FNnlrNkJlVkNuMTVSRUtUQ2UwL1hiY2ZWSFE2"
    "OWZJVHl0Yks1Yms0N2VZOW5WbEZJMFp6akZUdEY4cGJYa01HWWhzQ1NCb2dtUllZMUZoTWoza2VH"
    "Q21SVEVHZlkvczZiOVZkKzQxOFRPbWZUSHhqcUVNbUQ0a2lXeFJoYXRiTmhZV21GcWRscGh2MVZ1"
    "aTV3L3I0cG5uL2tUcjc1MTcvSDRjZnVFSFFCcDRPMVFVWFdWbk1qbS9ZbUQyMXJWV2ZrOVNsenQx"
    "aDFIWFhOSktOeHJRRWNzVTR2a3pHT3pDbVJrdHF2ME4rL0tNT0Y1M241d2R0aFpwZE83enFicVcx"
    "bnNXM1hPZXc3N3lMMjdEdVB6dXdjeGV4Mk1wZlJzUVUyYTV4TGd4QjhoUStDZFNtM0o3YlZZS1g3"
    "aXFSVUlRMW5ZRW9mSllLaENSN3dnYWdlWnd4S2pSQXdOaUpTRXJVaWxEVytIbkJvYVpHbFF3Zlkv"
    "L0tMSEh6dEJSWU92Y1RTNFZjSmgxK0JlbG5JWWtxR0xqWFdCYXhKdzRIM1ZaT0w3VVJGMXJTd1Fw"
    "cGtSSWdoa050T2syckpjczQ3cjljYlAvaHpYSHpOZTVqWmRUNUxmY1ZKUm14ZU5XTlM3amRyQWlJ"
    "UnRhMVpCR0wwalpOcEdHMlQzeDJONzUwMkh6L1NmQ1QyLzdXVU80aytaTzI3TVczQXlPWWFsS1NB"
    "T0xhR1pmeDZyMmVieW5vaUtaaTIzb1p3YkEzUThlbzNIc1Y1ZEQzZ1dNUzRxcm9wSUJ2Ly9YaWcx"
    "N2xqRDdHSnAyM3I4bHViSGZQMzR6Mi9ZMi9ac3U3cnk4ZVd4OG9vZGRMeG5vK085ZWQySm8xTmxH"
    "UGFQNzV0bjl0V3o3LzEzVXR3UjVDWUhMc2RTbTZnRUNVbnNxMjduWFBPM2Nmak8zWlJIVnlncmt1"
    "Y3JESDFKN04vQ2hTeGdLK0JaVGp3ekg0dXUvNXluRmhpOU9SNWdUR0tCbkJTNEJGOHJHRzJZTi9s"
    "Wi9INDlpZUpyOVQwaWxuS3dTQ1ZVOUlDYnFRVldxY0lhMHdIYmNxZmRod2Y4M2FYMXVJZ2toelh4"
    "YVJJOFFnbUdpcGI4YTNmdlpXRnBRVnUrY3pIT0dmMmZQWXZ2VXFVU0xjN3hkTEtNczRvSmlyRFd0"
    "TzhaZ3M2V1FkdkhONTdZaDB3VmhqRUdoRWg3eFpvdE1SaHBDdGQ5dTNZeDEzZnVvL3YvdFYzMENk"
    "U05LVkJLS3hyRnJLYnpHVEhlQ1UyYWs1UGxjUm1ZUk1xbjRJcXhGQU9LemdIOWwxMkZxdGhGVTlO"
    "a2VlRU9wS0xZQ1BVVXVOam9LNXFPdEV3LzlvU3pEZFB5YmVMQWwzWCswWTFmZ05BMlZzZWtJMHlx"
    "U2xZN1JCREloTk1yMmxDNjVWQzF0MUJOY3pZK2E0UDZ1ZS8rTS9venA3TklIYlFnU1VUd1lraXBp"
    "Wkt5clVWY2FnSU05UFQrRG95MjNWczZ3Z3ZQbmtmMy83eWYrSGcvZDhSV0VLTWYxMGFpVE5QV2tB"
    "UUNlb2JMVUZFUTBVY0RGSnVwYnFTbFZjUHNQSUM3TWZ5ZUhkYW1acUdyTWYwam5Qb1RzMnljOGRl"
    "ZHUzZXk0NGR1NW1aM2s2ZWRiRk5XaFNiNVJSRlFaWlpqTE9OcG9jbWtySng4bTlOSmdIcXVxWXNT"
    "N3l2RUNKVk5hUy9zc2pTOGhHT0hEbklvY092TVgvNENQM1ZlZnBIWG9YaEVxeXVDcjRFYXBxRWRJ"
    "a1FweDRBaW5VV0VTVm9TRngwU0ROU3Z2NW4xazdpU3NDSTRuVVZseFhzT0h0V0w3dG9KN05UUXc2"
    "OCtDQlBQL0VnV1dlT2FCeGlFOEdrbFVSVElVYWJOSUdOMmJIUkpNU1F3RjZyMlRIaTFta2NObTdY"
    "YXg3Q3VpMFM4WFU4cGdiRjJmeVl2NStvNW1tejhveVgvL1ZlLzBUUFA5N3ZKNm9oMndnMjJ0K09C"
    "Y2cyKzc1UmpwZDZ5YmxqbHovNFkydkFUbXA3QXVXM2RzMi9iV05hclJISDJCYnQzZmJuMTlOZk5o"
    "NjNzZitQSHg4RlZvY2xnZVNvVDRqcGZkYUFWWS9URWhlSHZQYnlqekhtQ05nVnJLdklyQ2ZXalVt"
    "dGllcUlwQ0NzMW16NS9CUFBjZVBTZTNBN0xBTS94SFVTWkFvaDRMSWlxZEJUK2hJdXV1Z2k3ci9r"
    "WVYwNk9DK2FCWFFvNEJVVHhwTmRqM2Vhby80NElSbm44Vk5WeElPK2lOejdPL2VqUjZKKzVKYyt5"
    "c3pVYkRMalo1R1ZlZ1dYQ1ZZRWZFUXJzRVNjS0ZtSUVEMG1zd3hEU2Q0cHlQSU8xY0JEcFd6TFo1"
    "bHpNeng5MXhQYytlZTMwcjkzT1NuNlBFU3ZWR0tiTEFRanVIbDZwRjBsQjIyd3JNR3JKNThwR1Bp"
    "UzZRdG45T0lyTG1haE9vSkV5R3hPMVI5Z2pHbm9WbXdLRGhLSFZwR1huM3N4T2ZTM3pwR3MxK2pG"
    "bys1OWF1VXREY2dVUnBFMXFDUDRGSmVWVmlXcDZXcUZ2TGVUc3ArejUrcWI5WE8vOXMvcDdiaVVB"
    "MHNlVzBESEZGZ2pXRmVCVkFRSktlZVdaaGhKYVlWeWxCMDl5eXZQUHNqZi90bC9aUDdIM3hPeUla"
    "a29vWTVIclpySHQyZXlLQWJKTXRRbnM2YXY2MloxRVRFdWNhOTVQMGlOYlBOR0EybkFMd3BMQm9K"
    "bDVaVW5XWkdjZzY2QUxGZE1BVGI1NllFd3UyTVhXWmJSNlhUU1M1OWx5WVhObUZIMDJhZzhxb1Nn"
    "Vk1PU3NpeXBxb3BEaHc0a0czSVlwb1Nib1lKUUM3RUdLc2hxVXVDRFFwN01Gc1NZbHJxYVVtT2tB"
    "U3drazJDckZUTU9zUWJWNm5XOVdDTXcxb1RFdWh3R0ZhZ3ZXVGo4a3R4MzE3ZjR6bTFmVDlFYzNX"
    "MksycVMxVFpXRzFxdG9GTTV2R0huTEMyczI3RVlWajVnMUU0Q1EvaHYvdm5IYlhxZjVib3c5WmhT"
    "ZytuRHM2MjIySFMvZitMYjEvSDY5MTNzZDlUbHF1N0Y5VHVUOHpjcS9jY0p2Z2NGbXdHSGNCTGNG"
    "c0RqaDdmSHFkN3p0OGVwL3d1MjdSZmthUUpYSThEVFZONFZLcHUxNCtkbmsrM2o1Mm5aL1BmMGs2"
    "dHJ4Rzg4elFKNmx6aHdsdmZjaE5NQXNBQlhpUU1PcVNMMks1RFZXUzJKb0Vob0pLTWx4WHBYR0l6"
    "U2xoNXQvY1ZubTk4L3I3dDI3V1M3bklhYlhXTWNpUWpOanFWWnI1dWEyY2RWTjcrQ0hEOTNGWUxp"
    "S3pYTk03Y2EwUVdtSjMzejVxU2J5emVZVDV3MmFSZndLM1BkZkhwU0RyeHpXWC95dFgyVDNXVHQ1"
    "N3NqejlMWlBzMVF0NHB3aEt4ekdDVnFtU0VPbkR1Y01NVXRaQm9wOGlzb0hWcGVIbkwzdEhHYVo0"
    "WVVmUGNkZi8rNWZzUGhvWHlpaFV4aUdWWVJvQ0czUytkTTl6U21nZ21pVEVZYVVUV1lRUytqQjFU"
    "ZGR5Y3l1YVE2dkhDU1hsQ2VxamVVT0poSkVNSkl6M1p0bDRlVWxYbnpxdVZIOG5JbHQ5VVlFSGtk"
    "WDl4VFgveTBOeU5vWHFlMFlDWWdGQ3VmQXdMRHlxSjJocktiWWR1bjc5S09mK1MxMm5uTVRMeTRN"
    "cUt4ais5UVV1dEtNS3hJSXNTWVlKWktpUzBSQXk0cmQyeHd2UDNrWDMvekwzMkgreDdjS3VrUVdJ"
    "aEpLaEhBVWo5YVpCTWFPWFJaTllBeElhWW5TR2tBYmxXTUlBV2NCRTlFNEhFVUVqWnhoVmNCMElO"
    "cEVwelpzMVU1WmNoUVR5OUw4NDR6VTgyNWNDNUcwbDRrWG8xSHN0OXNRYVJOeVl4MUVUd3FCYWpu"
    "NHRjRXhBV0xWVEl3MHFueEdnN1VCUXQyd2NwdjBzYzRRR3E5TTNVQVUvSHJhTk5GUHBIbXAxNFBh"
    "UTlWZm9lcjMwOGlOQTFzS3BXZk5FNzRwWjh0WjBhem9ta2ZCNWtCQmpnMU1OZ0swRGNlMUpxZTF5"
    "V0g5OXFRbTlCT1pZSThIT0Y0bndIemQ1NS9vZFZxQXNSbmcydUFEOWJxMnh3TnNKd3ZJVHJUK3h6"
    "MS9LMENtVFg4ZDIyL0d2Mi9TSDhabnFlTUJzdkg2YjlhUFlseWIrRGY3blRaclNmTWVqVG5RTnpv"
    "dHdDT1p4ZGtBSVZEVnpTaVZKUUxzNU1xVnRPWVNGTnVCY0FTZWUvdzV6cjMybkpTbk1nNHdtY0VZ"
    "aTQ4MW9nNW5NN1NLYUJhNTdLYkwrT0h0ZHlrUEk4RjY4dENGbUhJUHI5T1JhbXJyOFpId1dMSXh1"
    "OFU2LzhaZzBSSjZuWUsrRG5qaDJ5L0tuOWRmMGc5LzRjUHN1MklQQi9zSGNTNmpyQ3NxNCtuWWdz"
    "d2FmQWdZTEhsbVdQWXJTRGRqdFJ5aXE1SHQzWjNNNkRSUDMvTWszL3pqcjdQNFFGOGtRaEVoTEtW"
    "QU1wdDE4RWdhbDA5NW5PSHJrTkg0YVhBNEZLWElNMVpsQlJTeVM0eGU5WjRyV0EwckFCUlpoekNv"
    "eVV4QmJHaW82cENDRjdyWkZBODkrd2c4MytSOEdzUkUxOFNhZG16MDBKcFhBbG9TbUZNbmIyMUFO"
    "aWJTckc0RWo0OUtIU0lxSGRBcGRsMytRZjM4My8zWFRPMjZuQmNQQit6TVRpUlVWRDZ4dWlkL0hV"
    "UEFvbUp3THNjWlE2N0s3SFRHODQvZHdiZS8vTnNjZU9CYmdsc2hWMCtzaHpUWjE5WW11VE1JaUwx"
    "dUVXR1VBRnZYaGpWdE1xTUlUYVJZQk5zcWZVUWhERkkwb3JRczdla0ZTWnhaRm1OTlk5NXJmVU1V"
    "YlpUZDY0RUpKQWQxU1U3empjbERZL0k5U2EzY0RyS2FnRmZ6cHFnMGVJMVV6cEhEdEtUcFZEVXRt"
    "RlZwYUROT2REaGNrNDIrUnRyd2p3Mkc2NCt6RGtBSmRRbXJOU1B1ajlHTEd6ZmMzWENVSElXYXR0"
    "aS9WWGNiKzkzSUp0Y2ZrMUZ5KzJOZC8zajNqY2M1N2lTMmdyd2gxOVVHSExUWGx3MnIvZmIzZFhL"
    "TTY3eFI5VHZaNjUvUTloalM5cDkxNVJoNzN1UHRkcFE1dHozblJQdkw4ZnBSVE8wMXVvL1NqQ0hh"
    "YUo4WlJSNm5nVURJcktIMkhuemRCRmlrQ0hGdEZHbnB1RVRnS2tqaUFJc1FTczhURHozSjlUOTNQ"
    "Vk03cGxtbVJvMWlqS1VhZUhMSkVBOVdITU42eU53NVUxeHczYms4LzhSTHNCS0pJWTFuS1JlSkp2"
    "QXFRT3ZNL3pwbE04dExWRU5YZXBUREliMU9sNEVPZVBtN3I4clhWdjlHZi80M2ZwNXRGODh4MjV0"
    "bHZscWs3L3NwODRwMW1GeUpYaG1HbW1DRndtWEVvYktqdDRzOWJqYy8rZjVqZk9NUHY4cktZME9o"
    "Z3RsT2dhOVNQUndtQmFMRXNEWituMVpKOUQ4T1J5Q2dMV2pQNGVMckwyYm5CZHM1TkRpU0RCUmtC"
    "Tyt4bVUwMFNRcUlvMXZNTVZnYThOeFBub01LckUzY2REbEN2VFk1clFOa3BuWDE0ZFEyd1ZzYmtD"
    "a1lteEZEQUdxTUpEODhyd0drZ041ZTVzNS90MzdtMS85NzVzNitucVhLRWd5VVE1amRrWFA0NER3"
    "N096TkVZNG5rUkhGWVk4bHNzbjVaWFdML2M0OXoyOS8rTnEvZDl4WEJySkJKUmF3OHR2RkVUOUdQ"
    "cDlHR2ZqSWlyWFlxSHVWTGxhSWdoYXBPWkg4Q0RkbW5RWU9pUHNIUkZvQVlhWUJSVktLbTBISlZU"
    "MmpJVEVkUlY4M2dsRFNRaXJqa3hKOFNBK3RZMUYvU1ZHaE05S0hKUVZ5T0d1U2JYT3VqTTJ6ejRx"
    "aW14WDJlRzRKR0t0KzZseWlqVmQzclZMa2Y3UUF1NUVWT1hRVzAwVVNaNklqUjQwam03cFlvc1Qy"
    "L0xXM2lGa3Z3OGxpcGQwNVdZankyRnREYVk5LzhXTGtJZjVwazRhOVhZanoyQ3Z5blhnTzE1OG1H"
    "N1FuSXVvaS80N3o2eDJ2ZmNhZjV6Y1RaWTAvZWIvUWljTlIvdHFyRzJQNk5qMXM0MmdkdjdkZ1Rh"
    "M0R2NDlIWGJpNWxvSW1vQkI5akU5QWUxMDJTdnRHbVJTQ2dXSk9Uc21MVzFEVXBPWGdEOUViTCtp"
    "cUFnNVZubHVXbEoxN1FTejkwS2FXdVVsS21YSldxWkhsRzZIdXM1SGoxREl2QTVlKzVqT2NmZkVs"
    "NUNBbFZ3T0dPMHArMFM5YTBQOElKYUZqV3UwbU1nVE9CV29UTVRUTWNMcUlDblZtWXY2c3ZmN253"
    "SmYybGYvS0xiTDlzTDl1bTUrallMc013SkVURjJvem9QR1ZkNGZJT1dscG1wRWZlZHp6K28wZjR6"
    "cDk4bTVXSGgySWw5VzlmV1lMWXRFQVdJWVRFQXVDc1NaeGpwMUhNaUhRNnRlVFE5eUdIN0VxalY3"
    "em5jb1p1U0ZrUGNTWkRBeFN1U3d3ZWx6bXFHTEJTTUZQTThjS3pUL1BDRTgrbmV0V1E0TFNscGtw"
    "OXFRVmtZOTM0alJpMjM5cUFETWl0bzJ3NkNGbVRIU1BtTUhzT3MrZGNwNy8rVC85djFObTV6SHZM"
    "Y3Bsd1d1NWdjYkZpMTQ3dDFQMGFsWlF0VXRTbWw5TkhpQXRJZFlBLysvMy9tY1ZuN2hGMEFXdHJm"
    "SmtBaW5VWnBSOW5xSDhMaXNJNmxiT3VEUmplMCtxeENLM1ZQYmJVc3lQOUdYVkkvbHZKZDNsOE9k"
    "ejZUS1I4Z3lKanZuYXFoQkNUbGJMSmEwbWtBV3h0ZnJ6UW1ETVNsM3RVM2ZSbGNCUkFBbXF4OWMw"
    "aWpnYThza3JSUzRaa1BZbmpsOWx3elJOcXNuSEhXZ3pWTUdLeURwa1ZxanBSYUxRdEpIRzk3OEhZ"
    "QWl1QlVGM0xVckNWSEcvZU90bjVPQjQzMHZSRWJyRFZNU2YvYnBqaktCT09GNU94R2JIb3VJeTRo"
    "VGI1dmQyMzhSbHNSbEs2bGJ5K1NONmpKZnBqVDNnbmkzbFB0UDlzZGgrUm85dC80M0gxbHVVL3NS"
    "c2Y2L20zMmRYYU83Unpwb0VSc1MyTlZraEVxSDFvRElpQ28wREVveTBsaFJHeVdCQUphV3dTWUI1"
    "ZWVlcGxybmovNVRoYjBQZGxHeXhPWmgybEg1QzVESFhRWjRVTDMzays1MTF6RGk4KzlUSVN3QXdz"
    "U3Nrb3VYYWpXVW5nNytSTmZaSEFNQTdJYkk1MUdkWkh6RXBLUmRWL0F2bmovKzlmOGNWLy9xczZl"
    "OGxPdHUzZHdVSzlSTC91SXoyYi9NZFVrTExBVlpaWk04T3pEejdOMy83dWx3blBJSGxocWVZRGha"
    "dWlYM2tVMDZTUVN6NjdqclhGOEdtZEFUVmdHbk9sTTVZaGlYWDkvR3N1NE53cnptVytPb0ptSGpS"
    "RHZkTEx1cXdNVm5EZGpLcFVqSGQwWklwWG56a0FMNm9ZQzM1Skd6cXRjYkltMXBuSzE0SmhUMjFR"
    "dyt2WG5iN0pZb3paZWdVT2lYK0twTkVSMTRIWUFkbkd2aXMrckwvOEQvK3Y2T3pGOU8wTTg3WEg1"
    "NkNOaTFKaGNzcEJ3SFl5bHNzU202ZHJoUDZRSFQyaG5IK1czLzQzL3c4V2YzSzdNSHdWb1VJckhl"
    "WHA2bnQvM01uMFZNaDRaTk5tbjVNV1hmdHNOS1VwQmlVbFV3OWt6U2Nua09HYlQ4Q21JQWl4bTM4"
    "d29KSTBDUzIxZW52ZkNLTUV2STMvbUtvMEZCQVF0VEYxWW82NnJocEJaYTBja1p4SU1TcW5ZcHV5"
    "TnlaVTBqWEg2M3N5RDI4dHg1NGgxb0dxYnB4UnhnQnJ1cDBaM2Nwam1vK2p4dUhiOHJVenlTYWZq"
    "Y1U5cXZqSE9QZnQ4SWw2N0E5R2p2azVianNaU1ZxUFRUNkpNT3pNYnYvajlZOVQxWDgyTzdkZDNH"
    "emN0Kzc1dkFIUGYrMStoaEpEalNHTVBrM2svZGh4ZFloVVhwc3h3YUxOZTZocVJuT3BqNEdxNFg4"
    "VVpLUzhldmllUnpGOWcvVTV2V3dHbzRaZXI4Zkt5Z3BUVTExRUlLaG51VnJGWjU3clB2UXVPQXV0"
    "N1pBK3F3UUNJeDlYQWR1YVZFbityQ2M2bm04VzNhdnFJYXVvWlJWUGxjeHl3ZENMa0E4aHZBUi85"
    "TDk4U1o3ODN0UE1yTTZ5THorYkdaM0JEUjI1N3pJak01eHQ5M0NXN3ViUjd6ektsMy92eTRSbkVR"
    "Qy9tbnlCVTd0bElFSlFUeHpqeUR3VFBIUVVKZThtSUQzVVBqaklMc3YxeG8vY3lOQU04TWJUcjRa"
    "QXlsVzV1dHluY0FVeFFtNDY3T3J0Wkhob3lHUDNQQUpEaUNYa3dpaDlGYkRXSHpmSUd3R2V6bmdO"
    "MmJoS3Z3M0JidmRaQXo1RThzd3c4REU1bHNzMnpuM2ZaL1NYZnYxZnMySjJzZVE3OUZYdzFtT3RJ"
    "aVF1RnhzRVl5eURZV0J1UjVjd2hNekN2cjBkbm4zMERyNzJGLytXcFo5OFg5QjVSRXRjcTN4cGNq"
    "a21KeVpnM0FmbkxTZ2IrOWw0SjR1MC9pUHAyOUZITnVZTU5SdjJ4N0h0bU9OdnU3OXRyM2IvcVAz"
    "YTh6YnUyK1M2YmRqK09Obms2UGc0VmpmVFJOeWEwUlhHdWRWUC90SEZkWDhuRHZUWTNHSE5NS0dq"
    "YlF2YXhrVFArSFhSR1N4YlQyTEFDY3dhd2h0R0szRUN0Qk5uaEx5Rnk2OE5DRXZTdk5kamtaQnI0"
    "OHY0bUxSMjl2Z0FrTXlkYVk2eE5MRkYrNUg3dm51ZnZ1K1hQc0RMcTY5Z01vY1BGWmsxVkhVZm96"
    "bDFUS3o2aS8xRnRwK3pnM2Q5N0dwKy9EdVBRTStuYU9zUldnVkVSaFA5OFNoUmppc0NLVTlVVzRt"
    "VWVra1JiRlJNSFlrSDROWXZmVmRlZnVXUXZ1OFQ3K0g4cXk3QVp4WDljaEZUZ3owTUQ5eCtIM2Q4"
    "Nndmb2M2UjBJUUdpVjB6V0k5Wmo4MXg3SDFtcnp1bWUrNVJJV2ZlSlRpR1AwSUYzdnYrZHpPM2J4"
    "ckpmb000RFVRTGVlNXhrNUhtZU9CMWp3RWJMRkQwZWZ1QmhWbDZkVHhyTXhuc253emJrN1dQYXNR"
    "MFMzd0RLanpNZWtJMUxtNWV5WFMyRXhzRjg0Q04wdGtIZDQ1ejNmRTQvOTJ2L0VucVhFRVBCd0Fl"
    "OHJjRU1rdDlTRUVRTFJBc0lrSGN0dzc1bktqZk01WkVYbjdpZlc3LzhPeHo1OGJjRVBZSlE0eFFr"
    "Sm0xUndJQjRNQTBZT1kxQkpxZEt6QmdNaTJQQVJzYzc0NWJ6bm94ekdZN09YYnRHOCtOUkFLczll"
    "K1BKeCtyZ2NkMDJoYUQ3Smh5ZjlmZHBGVmlqbzgyRy84Zmgwazhwb3lpek1EYm9ydzM5NHdwdmJZ"
    "OXY3eTlqUDU3aWwvcG5TZVE0Z096b2hNT2JuTjhHWFd5eVhYTm1qNmQrZTZiSVc3YjhadjI0TkZy"
    "MGJSQTV1c3phRXJMcTJqRlJMWkdBSmZrUGhSaGdIdTYvN1g3ZSs3RVBNVnRzWjlrdklRU01FWUlH"
    "dkZhb2lSaE5LZnFLMll3YlAzb0REMzMvRWRVbldWUFIxcW04UVVPREVkdEY0M0VXRk1lU0RlckpT"
    "S1JHQUpzeTE2Z21XcU1EZlI3LytvL2toYWVlMC9NdTNjZjBqZzdSMUpnaEhIaHNQNjgrZlVqQ1lu"
    "UE56SUpOQnJ2bzYxRUpMUkcwc1FvSmhQSHg2elNETW85UENOcEI5OHFlWHZuZUt6QlRodFhWZnRK"
    "Q1JrT3RGYm5MeVp3bGhEVExGZVN3RlBqeDl4K0VWNUxweHNTa2NCSGNtamF3YmVPeFI2V2NlS1Rz"
    "NjVFekhwQ1pKbldIcXVJMzBCU29DTUZrcEd6ZkJWZCs3RmYwbHMvOUU3SnRGM0drbjdGY1Iyelhr"
    "dHZFREcrMVR0Rjc2a1kwVUNaR0hIMW04NHhYbnZzUlgvMlRmOGY4UTdjS25ZcU9NVlNyclJMTUVS"
    "dGI5WEZYNVc4cE9ScU1qZDR2MmJEZHVDaFdFRzFTTjQzSXJlTDY3U1ozRzErcldvVW9MZlVJR04z"
    "Q3lYM2pkWnY3cVdHTmhxTXRmQndyczdidlVudlhVN2l5VnhoRlQ0M3YwZzNyOEhYdEdCdGdaaGls"
    "dERwMUpmcVprMDI2Mk9zN2YxM0gyV3c3a1ROVjFpMFlnWFZ2M1RyTit5YlNMbzdheWRZa2N0Z1dM"
    "bGt4WkRGUTE3RHkzRUFldXZNUnZlR1ROMUxXUXlycnFjSUFheVg1Q0pvVW1abGxCUXVyQyt6ZXZa"
    "dVAvdG90M1BxL2Z3ZVdTTnhYTm1zQ2lwSzM2MW84MFVuT0ozRnR2WnhjYUpwZ0lVMDhqd3pxeE1z"
    "VGhnd2VXNVFuSGwrRUhtbm1YeUpabFFLSnIwMUpQRzdHSms2UTRFRVRVYmcwVng4dE5NK1FRY3Rr"
    "RUROU2VhYmczWjk4RDkzZFhSYjdDeGhuSVNyT1pXaWxlUFZvaEZoRFZuVG9TTUhManozUHk0ODhC"
    "Nk5vK2VRblhUY3pmVnBJYzFSZkdyUGxuRkk1NHdGWmpQR29TSjBzeXhBUnFobzBUb0diNDd3YlA2"
    "WTNmL3J2TTNmV2xSeGF0cmlPb2V0QURKaUdNQ29HSVRiUVB0b21ZMDlZWk85Mnk4dFAzOE0zLytM"
    "M0VzOFlDN2k2Sk1TNldYa0l5UitwN2Zaam5xUnYrWEU3YnJhbVBGckdPMlg3ZDZNdFR3cXFWcE93"
    "ZnJ1eGVZVDFubFpDT24vajltZzUrdnJySGZUSHRzSlI0NXpxNjZqclR5UGpBSENyd1dwZDJkYkEy"
    "SmxoL0hscnlxWk02R055dk5memVJRHVMZjk2djQwbEtXZmkrbkdwbGRGc3VzbHZZOGU0Wm55UEFG"
    "Wkp0T0NDVmNGR1N4MERMTU9kWDcyTGQ3enJLbVoyNytCUWY1Q2NFeVFpdWFYeU5abkpNZEd3WEMy"
    "ellPYTUvQU9YOHNBRDkrdjh0NWFFRW9pUmp1dFErWkpJWk9SS2RoSVdGbEZ3WWEyNlFTQzBKc3lS"
    "eDcxQ1dhME50Z29zTS9Mc21PMTBXRjBlRWlyQTJYUzhldkJyN1NwajFwSjErYUpQTnloTHFydFVs"
    "dzdzL2NCZXZmeTlsekZ3QS9yMWdLS2JVOWMxZWVZSXBpWm9TT1R4bWpQdENtUkZ1UGUydTJGL1RF"
    "d2tBNGdoK2Z4V0d4L01obldhTm4zbVZJOFBaendnQTBZNTVWcWJld2loQVdjOVlCc1h2UGV6K3Zs"
    "Zit5Mks3ZWN4UHhCTTE5RmZpbXpiWmhpdWdsVkJZb1lQaHFBV2RTa2NPV3FmWFRQdzdLTS80TmF2"
    "L0NHSEgveWVJQ3RrRW9oVlVsZW05N3B4NVJkb2t6V051eW04bFFmdGpSaHJKSnNOYnJMaHBHWjdM"
    "TnFHMW15NEZwZDVZdHNUcFlLUXlIbzNvZU1vT05aTUJhZjR1VzFXaGhNOC9rd3cvcnhWNWFSTmxp"
    "ZnJnamFSMHl1djk3MlRqVjhUOTFoc05kZVNxSk5jZEZnMU9NQ1hnY1hIRHNwRGR6K2lOMzc2V2pS"
    "QTFyRU13eEJqT3RSMVRiZm9NT3dQNlhSemhqckFPY3VIZitHRC9OV2pYMVdlUm1KSXZGMXRmNDI2"
    "YVhGZWw0enIrMGZ4L2hMQXJLRTBseGY0cWtMcXRjWlJJNG12R012eWN0VkVma0ptTXFJcVBsUzA4"
    "NTIwRkJ1TWpWUHJCdWszOWdVNVpxQ0RhT0ttTGNCZWduNzRNeDhpOWp6RFdKTHlESU1HTU00MHMz"
    "WWdxdExMdTJnd3ZQak1penh4MXhOQ3Y5RVFCb2hCTVdJSkdyRW01VEZ0RFRKSDNmOE5xTzliQnBE"
    "RkdMSFdFa0xLUlNnaXVPbnQ3THY4ay9xNUwveDNkSGVjUzE5elREZG5ZWGxJZHlwbjJLL0pvOEdw"
    "aGJxYkZnMEdQRXBsaG9nL3pETlBQc3kzLy9KM1dIcmtoNEt1a3BrSy9KQ2NqSWhKam4wQ21Kclc1"
    "MEFpWkUzWjJxaWV0NncwSFcxenBkUUc5bXRkYjcyTXBKZGlQSjNJMnRXYWw3VzU4Rm9icmRjSEhm"
    "M0NyWGU2VmRsRTNkV2VxOG0zejQ2ZHRhV2Ivb1l5bnJLSmR1TktmQk96cUl5ODJPSzZObFRhZHBu"
    "b3lINWEwWk5FVk5vNjlSL2ppRGRVemdUbitHUFcvemh5bXN0djJaeG9XY2NpblNHT05PUWphWVlW"
    "UzV2aWFNejJCeW5SdVdZVWtoUHFHdTE3N3J6dGJ1WXVuR2JISlZOVXBrK01IaDlMYkdZeElYM0VH"
    "WUt0T2R3L3lMbVhuc2Q3UC9WdWZ2dzNqekI0WWtqUXhOZm9Vd0ZQd1d1ZklpSFR5TkpBTXVQWERU"
    "QmhXT0tBdkJtRklwWVFVeFI2MUlhNE9zOHd2aVpVS1hkd1B0WkdOV1ArWXBKYW5HYmNUYmNZWlpN"
    "K1BTSmdkc01IUHZrK3pycDRMeThOWGlaMndZZ2wrb2dUQ3pINW5oc1h3UWpHV2hibkYvakJkMzhB"
    "aDRFNktRVWJvazFTWkh3YzBUNEJieG9IN21rZkRWTHVTZE4rR1hzcDBzVG1UTmI0S0dtS3NyUTV5"
    "QlRaeklYc3Z2QW0vYlYvOXErSnZUME1Zby9Wb1REb0szTXpIWXg2ckFTTVlWMW1IaU1SeXdEcmoy"
    "REsxL2liLy9wdldYcjhoeWtkVWg2SnZvK2dXSk0xVVJhdGc5SjZYNkhUcmExOTh5UTlHNkdORHJL"
    "WWhoUTNHWXdhQUtMalFHVHNEZDd3UERkZWQ0MFdZbnhyR29hTVRYVGp1bmEvMGIzSHlyVFduOFkv"
    "bThneEF4VitHdG44ZmpMNmJmejcrQjZ6MWo2VDdXbllObitQOWFzM2RRdHY3ZnFmenZKdktXYkRY"
    "MmJzMDhoSVF5Vkg3VXR1QjAyMG9tU1k0Q0RBOEVjSDVaRzdIbUdLSG5GVnNkSGh5eUc5YmtGZDEz"
    "U3lEcUZTeERoaVlWaUlpM3p3OCs5bjM3djJLcjFJNVFiRUxBRW1aeUVma2Y1cXM3QlYxRFNmeHBZ"
    "dUdDeHU5Qm1mSzF2YUpSMnZzNjdiaVRQcGw0QmlSbU5qVElUTEprdlhxYXJHK2hUcHVtSkVCTDZP"
    "WTI3ZFdHa1FUaW9jWVhUSjlsNmpIUUlwMVZ6NkdCcFNjRFAya2RRcVdLQUw1MTY3VjIvNitFMHN5"
    "aklEVStFbEVHUFMrRG1Ub2FyVUdna0NJZzRYTXZxdnJyTC96bGZiNWdBUG5helQ2QkJTeTJyMFI0"
    "T3drVW1wTVEyZlluSEg0N0o2STVtZ1U3T21sQldhVll4YzlpTVFMQlpITG9LbkpnSlZYWUdaQWRu"
    "SmprcytyYi84ai81NzZ0bHpLYjJqOGxEWUxMWHZDamdzYWd5eHNDeXVsTXpPRklnSHYzaUl2ZHN5"
    "WG5ueGFmN2tkLzhuL0hQM0NuRUZxS2xMbnpvaVVNZld5eStzMTljMlNObno1cXdMM3ZCMFRNZTgv"
    "RmhVMHVpdk1ONFU2ZGsxcTFTRmRjbXJZVnhCc1ZscmpVYy82ZnBqTmc0R0k2VmJXUGY3V0J6bk1h"
    "b1NqMVBQVXlHYjl3WWQrMzM4aVBXaCtodi9mdU8yS1FkblN2aWxiWkRFbTNEZk4yemI5cCt0SWlW"
    "SEkrNnh6bWZyN1pzcWIzNzd0VGxaQlRiZHZqNVY4cHRmL3Zhdk5YaVEwTWk0cVhyOEhkejRYT3R4"
    "blhyYlpaU1U3eFlncHJFdHQ5TlU1UXBQM3Y0SVY3N2pBczU5MTFuTWx3ZXBUWWt6Z2RwRUFnWW5I"
    "UWFESWZuc0RDdlZrQ05UODd6L045L05jbGpRZzdmTml3K2FMRFhla0xrTVQ1a3NmeTB5RVpMZHlv"
    "T1dTbzdEa05NT2doNVBvRTVXQ1JPcFFrMUtHaGpYeXQrT2x5VHpLNlMzd0JQR2Ftc2cxRWUxNVlv"
    "dlI3QjE1Q08xcnMxU0RycTFVZXVubndWTlUxVWxzWU9zQTJQQklrUkVJOFpDM2RRcnk1STJTNzBG"
    "OGV4NDc0eSs5OWZmejhMMEtrZnFaZXhzRncyUkxEcENHWWhhTWJkekd3c3JxMVREbW91Mm5ZdC9x"
    "ZVo3Zi9BOU9BQ1VwQ3d6Q3NQK0lOMWIxL2V6ZGYxanROM1lGMCtOSEd1WjhhWklaaHdSajI4UlRx"
    "UlJaWUdZaUE5OXBqcGRqQkV3WFRBN09PdmRuOUxQL2IxL1NaeStnTVhTMGErVnlrZENnRGpLUVMx"
    "RXRTejNLNmEyRlF3cVQ5QlZ6anQ3aXBlZXZKZHYvTW0veHovL2lCQlhNTEdQb1VhYTdwbytyU05q"
    "ODlsZ21scS9Pbms3U3p6cXM3RnRSdlEwRzdiSHYrNW0yMDNrbUpQbDBlVTUrdk5teXRabDBFMCtv"
    "eC9XZ1lzM2Rpc2J0bS8yL2Mrc0xXZkk5dlRWZjZ2M1Y4NzA4alAyTHNuNFoyMU1XRDh1ckpjV3Q4"
    "VDJYZEQxaHlsZ0pJWHdWU3ZETkZ1K3BITGZiZmZnRDN1bW1LWHJlcFJsaVk4MVB0WjB1MTBLbDdN"
    "eXYwUlJGQXlrVDc2djRDTmYvRERGOVU0QjdMVGdOUklqRkM0bmM3SmVBMVVEZ2NTbTMrd3lveEsz"
    "bG9IbXEwU1VzY216clVOVG43WmFyV3ZOV3B0NEdEK1B6WTRkazNXRDFoczV0cHBVTVduUmFjUUtG"
    "RmtDWTNVQVQwU25sTTZGMDN6czczeWNIWmZ1WUZYNjlPc2hvZmFZa0RoS1hXWnd1ZVBna2NQTVRX"
    "OG4weTZ5WXZuSjNVK3c4TkJoRVE4cHgzaHpUMTVQM2Q2WStwOVdRS1pFdkJzbW5ZdG13RFRvRlBn"
    "Y1lrM1FFbkd3VkEyb3pDekVuVno0N3MvcEwvM2RmMEcyZlMvcWNyVE95RUpPSmlDMlFrMlpybWtp"
    "YW9UcFhrNGN3blJ1Mk5tenZQamsvWHozcS8rVlF6KzZYYWptSVRiTyt4UHYzWWxNWkNJVCtabVRv"
    "eVpCaGVSQkZKTXZHVTA2TkxIZzRlVjdEc2dqOXo5S1I2YlEwS1dzRE4zWmFkUXBxNE1qRkNZeUpZ"
    "NnVkNWloa0x1Y2k2NjhsRTkvOGVleDd4RDFYaWwyRkZTeEp0YUtyVEpjSlNPdThYYWU5eElKMU5T"
    "VVZKVFUxSVFSR1RkdkRCNTZFeVVBdFFFL1VzbTU1TEFXYlVKS0pqMEZpUlpxeUl6QjlVajVSeThN"
    "ZXNzL3ZGblB2LzVDTkxlRXNtSmFjbVlscDFCUUtqd2x3Y1JrcGwyMW5EOXpQZ2VmT01RUHZ2dzlL"
    "RUhycmN2MlpzbkdUQTJuVjBNbVVIdE4yakRYd1pwT2VoZ2t6YVVLMks0am1BTENIQmU5K3hmMTUz"
    "LzV2NlhZZGhHTGxYSjRjWVZNRFIwTVRnQUMzdFI0OFVTcnRObFB1a2JaUFFWSFhucUVyLy81Yi9Q"
    "cXZkOFNUQi9qUEVKZ1k5TFdpVXhrSWhPWnlOdGROa3gvRzFSQ2tVakpBSXNsejNMaUlLUlQrbkRI"
    "MSsvaHdIT0htYzUzVVZlT0VCUEp1Sy83U0tqWjFaM0JEQUo1Y0pUOWtzWGhFbGUrNTJvKy9zVlB3"
    "bm5vTUpURUlwSWNjeklNTHBreG8wM2F1a2l5RGhvSTR2RlNFNlJrNUVTdkJxTFpVT2EzbUVpcVFo"
    "eFQrQmtzb29sb1NveGl4T0JqU2dydkZYd0F6b0ZyUDNjMTcvenNWUnp3UnppNGVCaWlzSzJZcGlz"
    "T0d3SStsdFJVVkRHUVpWMnlNc2N0NXR6MWxUdlJwNk5rQlJBYkxla1pOTytmZHBObDh4VFFHQWwx"
    "QlVReVkraDBEQ2FIZmo5Q3RvZUwzdjhyK3FsZitlZDA5MXpGL21WRFpYdEkwVTNSdVFGUXBkYWFL"
    "dFlFRTBFa2tlK1ZRN1pQdzh0UDNjUFh2L1R2T2ZEajI0UjRoQ3l1WXVwVkpEYkpaVGQ1S0tja1Yr"
    "UkVKaktSaVV6a2pCVFRlREluL2kzV21mcVNma1lSVVdMdElaSmNad0xvMDhnZFgvMGhyQmJNNUx0"
    "WlhSa0NrYmx0WGRBU0c1Uk96TW1pZ3loVVVuTWtMSERkeDY3anc3LytJZWlBRmtESDRreU9JY09T"
    "b2JWQmdoM1Boc1FvaHNwQ3EwWmJIN3kwdGJ6aHVaQlBsUWhBeEJCd2dORlUxVjdSSTZqZ0RWUWh3"
    "aFJjOTh2djFBLzhuZmZ3bW4yRlFWNFNqTkoxSGJKZzBINkpEUUUxa2RoRVZicVlzNDFkM1BYbGUz"
    "angyODhLQXZWU3lsM2RUdnRueXZ4LytnR1pBc2FSQ0VWS01oTVFwd3lHa2VnZHlFNHVlYzluOUxO"
    "Zi9PZmtPeTlsL3pLWVRvL1Z5bE4wOGxFaTZoQU5NVHJFNUZpWGt6bERiajI3NXh6UFBYbzdmL3Vu"
    "L3pzdjNmMjNnczZUdXhxSmc1RTEva3hDeUJPWnlFUW1NcEhUS0dNdVJZSTJyUG9SaXlQMk5YbWdX"
    "M2pwdHBma3ptL2V3NDdPTHZiTW5VVzVXbUlVckFqcUE1bHpoTm9uZGdBSHEzR1ZmamJraGsvY3hI"
    "dCs4MFpsTy9UOUtzdHhoVURTbHBubW56T2Q5ZVZweTlUNGpaa0drcDFCa09ya3BHbGptbVNhVnNH"
    "cW9Rb2V6WldLQ3ViZ3FsKytYTi83bVhjVDV5SkhxaU5JWVRFdXcxcEJRNDJnRkVXUjBpd0dNTUd4"
    "emUzZ2xVZGU1cTYvdWwwWWdPa0REVzdZc2ppbkNheWVYa0NtQm1KR0ZqT0VFcUVrNzFaVVlRaFN3"
    "UFRGWEhyejM5WFAvTnEvaHRuem1LOHN3UmxXcThEVTFBekx5ME9xbUNKSkFoWTFQYXlad2ttSExB"
    "WnN2Y0RMVDkzSk4vLzZQL0RhQTM4cmNBRExNdEdYVGRkdlV5Rk5aQ0lUbWNoRUpqSW1BbUlsNWJR"
    "RWNwc25NT1loMXd4S2VQUnY3cFJuSDNpR1dUUEx0SmxodUJvd0xrZHlTeTBCdFVMUWlQZWVicmZn"
    "OE5KQmREcnk4UzkraktzK2ZabmE4eUZrTmJVWllyb09RVEE0YkxCSWRHc08razE1MWhmdjlPdFRU"
    "a3JVZ0hjUUdqcFVvZUgrQ2trWnFJYktsNmlKc0FjdS9hWEw5T2EvK3hHeXMzSU96QjlrdWp1YkFr"
    "VXhZQTNSS0taak1FVmlwM1BTbyt1bm1IOStnZS8rK1czd1NzMlU2MkU4ZER0WkFtUjZlaFV5YlZy"
    "STluTmFuMmlLOWpWazBxUzNGcWhDQUJ4TW5jZmxOMzFHUC9kMy9zLzRZaC9hN1JBeVM3LzJkTHNX"
    "OGVBMHBiWW9nU3FTbUhrOUdPK2hYb0QreS96WkgvelBISHo0TmtFWEtRcFBtNGZVMnJ5Sk1YbUxk"
    "K3FKVEdRaUU1bklHeUkrZUFLZXpHVFV2c0ppS0d4T3RWQ0RGZGdQdC8vNXR6bnk1R0hPbmoyWHJw"
    "M0ZaVDFDN2xqMkE4eFVUbzBuZHdYbG9DTExMYXZWRXE4Tlh1YXovL2d6WFBteHk1V3pnQUw2Wm9V"
    "S1QyeTBaUmE3RnN3M2luQWMyNzdWdmZveFFKWUMralpnSWlYaXBVUjdDam1jZThzRitvbi81aFBJ"
    "RGppeWVvU3B6Z3l4cjNSaVJtRnliR2J3TmpBMG5tSDBhSFJzejNleDNlN2lSOTkra01QM3ZpeldP"
    "UHlneE9Db3loU1J1aG14OU9rMDVibzNHaDIyN1BxdGlNZ0lrUXBDMTFqcWVwWGNwU0NMc2paZ2R2"
    "S09kMzlXUC9mRmYwVmRuRU1WTTRaRDBCeTYxaERLR2hNZG1jMElEbGJMaW1tWFUyUlFydlRadmcy"
    "V0RqM0xILzMyLzV2K3MzY0xMR0t0aHhxc1Rhcktma2hVZVhxTVRqMHhaUjVmSm0zMDFwS2Y5ZWUx"
    "Y2JEOVdXK1B0MHY5ZjlwNnhNM0NGVGRRWHdEVVRUUyt4VUN0WkdUNDFSck5ZUFh1SS9MakN4L1VY"
    "ZHMreXM2ZFozSEV6N09peTlqWmd0VjZTQ2ZQaVdVZ2k0SWFReFVIaEx4aTBSM2hFLy93WXdSWDYy"
    "UGZla2IwdFFoWlJJTkZqTVY0Z3lWTDg2ZTJIdWhnakVHaUpQKzJoaUppcS9xUDV0clQxTy9sR0dX"
    "RE5TMmZhaUpmNjJTR0trUnFqZEFGTEx6cjc3OUwzL2NyNzRYdHltcGN4UmlIR1ZwNmZnYnhqanJV"
    "eEc2Z2NwNW9ESG5XbytzdDAyem43cS9leVpPM1BTUlVJTFZITVFpT0VKVVVWVEN1Z3FRcHkrbDdK"
    "OTV3OWRBNEdMUFdwczQwY2lwVXF0akhHY3ZRUXhrNmtKM041Ui8rZ3Y3Q3IvMHJGdjBzcXpHakg2"
    "SFNnQkt3SnBCWnlDS0loN3IydUR3amMxQVBQWHUyT1E0ODl5UCs4My80SCtrL2Y2L0FJaTRPY0Uz"
    "VUNtb0o0bEtBeXVaWnJDY3lrWWxNWkNKdmU5bkFKYldwRmlyeGxLMHQzQk5IdlVYSWdpRjNRQTMz"
    "L2VYOThzQzNIc0QyTzJTaFI2YzNSeFVWTDBwWjF5azgwSU9KS1VoZ3lJQUQ1V3NjME5mNDVELzRC"
    "TmQvNFJwbE45Q0RZRXRXL0RMT3BiUkl1ZTNRS2FZU2VOR0VJVlJBakNHaWIyRlFIZWwxdXlSYUVT"
    "R3pPY082WWRUZkFSUnd3MisrUzYvNDhHVmtleHhEQmxSVkJUVkltWkhWanN3TE9ZWit2MDl2ZGc3"
    "SmNtS3c3SjA1bCtmdWY0Rjd2MzQvdkpZNDlUcUZBeUplQW10NUFzNHNlVk55V2JZQWJCeWNRVnFk"
    "NURuMHE0RGsyMUUveTRVMy9aSis2dlAvZ3RnNUZ3MFp0VUF3RVdNOHppaVptc1NKSVVLSVlKekJa"
    "Y0xLNGdMbjdpaDQ5Wmw3K2FzLytqZVV6OTB0aEVOWTQ3RVJDQllsSTZna203U3BXTWVjTjVHSlRH"
    "UWlFL21aa1pZVXR2MTczUitiemdtUk9KWTJ5R0N3WHFscUJRL2YvNXM3Skp1ZDBtcy9mVDNJSXZP"
    "REpXYW5wOURnRThlVVFsMEZZaEV4bWFHaUloUTFSOHJEdlB2VE43RjkrM2E5OWZkdmgrY1JNcytn"
    "N3BObGVjcFFNMGp6cUJGRDFFaFFqN1B1Mko3cFo0QWNFeXhLWkhWNGlCVHJhakhHa2VlR1VvZm9O"
    "cmp1RjYvV2F6LzlManA3Q2lvcEdhNzBNZDVoYlliUlJLK2ZHVXVNeXZUTURQMUJSV1o3N0prNW14"
    "ZnVmb1h2LzhVUDBDZjdRZzI5ekJKOGFFaHZQV0RCbURNdUVmVWJEc2hhTUJZM2RCeVJwSElkUk1B"
    "VWFKamo4bzk4UVQvd2lYOUE1YzVpZnRWUU4yMW1SVEZFckNxbXlYU2FWZ2lSWGtkWVhUN0Fucm1N"
    "WngvL0FkLzQwbjlnK05RZGdsbWsyN1BVZmQrRXRtWUV6UkwrMGpyRnU3NXRRbFFtTXBHSlRHUWly"
    "MWZhREVsckFDeWx6aG5MUGpRRzNBd204ZnFQSWh6RFVMSEE5TndVaXkrczh1MC91NVhwWFhPY2Mr"
    "TSt6dXJ1cFY4dUU4b0tWUXVaUWV1STl4R1RHektYczFyMThjTmx6dXJtWFAzQkszRmtmUDl2N3RU"
    "K2p3ZWkwVlBaaG54TERhcUpkaU9aQVNQZVYwZlY1MHcxeVcvbWw2V2lqWTB1WXF3ajJJZ1BROHlG"
    "R2UvKzFSdjAyazlldzJxK1RPa0hoRlVsVmtvdjY1SkxUb2lCcUI0VXJFWml0T1F4WjF0M053dlBM"
    "bkRybjM2YnhSKytKR0RvMkl6b0sycXZLVkc2TkFrU3o4RDUvMDB2a29pUVpSa0FsUnBRQjI0WDU3"
    "MzdjL3Fwei84V3ZaMVg4dHBDZ0tKREZCQlRVVGpGbW9oUjBKRHM1MmhpOHpXbVQ4Y05lZlhwQi9u"
    "YWwzNlh3Uk4zQ0xJQWNRVWpTU2taMWFBVUtDNHhMMHZkZkRqakVQSkVKaktSTjA3TzFBbHJJcWRC"
    "V2hxSkVmSXlJNSttSmdYM1VUN0c2UlJwMDE1alJNa0t4NkFxb1dNSUV1bGUzdE5mK205L2lYZTg5"
    "ekplWEh5QlZiK0NpSkoxbW5tdktnbW1SaHpVVkhTN1V3d1grblMweHpuVDUvRHNneS93MVQvK0J2"
    "MzdCdEpTYkhTa3czQzVoS2c0NThBb3ZnNUhhZkxHKy9lNEl1UjA5dnYyM2h2TEVDVW0xdjB1S1hw"
    "VmdZdHovZVRmK3dTWGZQQWlGc3doU3ZwWUs5amFrR2xCMS9XSUNQMHd3SXJpUW1DcU04WHEwTE52"
    "ejBVc3ZiektuLy8yWC9IcWQ1OFdEb1B4aGh5RGo1NEF1TUpRaHpoR3FodlBLQXZabXdySXJMV2pU"
    "aEpqQkRNRlUrZnB1ZS8rT1g3dTgvOFkwejJIUmQ4RDEyVitlWlh0YzFOb1ZWRllvV01hNXo4QmpD"
    "RmF3ZWlRcmxuZzFhZnY1MHUvLzcvQmk0OEliZ1hLQlFyYjVMWVVVQ3hwSFpQeTNnc2VxN291N2Rk"
    "RUpqS1J0NzlNQU5sRVJ0SUNNbWhjVjFyYUNVWTdSNkJNMXA4bjJoREtZaWlLZ3VHd2o4MGp3U2xS"
    "WWM4TjIvU1dYL3M0RjczblFsYXlQb2Zyd3d6RGtOeGxTQlNraXJqTUpvNHRyWkx1clk3a21yT250"
    "NGVEVHgzbXJxL2R6Wk8zUGlzY1lpMi9wYldFT3FJb3hncDZISVhDNlhicWIrKzlrWWhXVllrbXBp"
    "azVCektZdTJHSDN2S0ZqN1AzNnJPWTF5TlVkb0F6U200RVYxc2tnakdPV2lQZVJvckNvY00rTS9r"
    "TXMyNHZpeS8xdWUwdmZzQlB2dnBqNFFoMFhFSG9WMlJpS2RVbmxpMHJFSktya3JGQzlHZlcrLytH"
    "QXpKanpBaWxaMW1LR0JtWkwzdG5jK0VIZmtNLythdi9ETzNNc1RBSUJEZk55cUNrMTVuQitFaFhN"
    "M0xTTXhNTFpCQUtHQktKNVVFR0w5M1BYL3orL3dvdlBDTEVKWXdPbWNxRnNpeHhyc1BBaDVRNzFI"
    "aWFKR1hZdUdhclRUUjBFNW5JUkg0V1pBTElKaklTR2Z0RVFCMFdPNGJSWW1Mcmw2TUJHUW9pQmcw"
    "WnhsaDZQY2ZxeWhMZEFyeEFwYkRyWFQzOTJHOStraDN2MnN2eXpDb0hsZytRdTV4cG1hSXpLT2k2"
    "Z29WcUhqZVY0VTFKV1pjNFk1bnB6TkR6VTJUOWdydS9mQytQM2Y0WVIzNjBLSGpvWkFYVnNDYkdp"
    "SE9HRUk3ZGY4ODBRTmFXUTFXSkV1ak13c0RBWlQ5M2dYNzQ3M3dNT2J2RDRYcUJDRWlJRkQ0eEsy"
    "ancrT2lKdWFCVzhjYlNMU3hPYTdMS0lrZG0rTVovdm8xbnYvYXNVQnBrSlRKakMyS01HR2Racmlz"
    "d0J0VVV5R0Z0ZW96ZXYybk5jRUp5U2dEWjJrVTJCbTFHeERSK2h3SXV5L0FoSWRUdXpIYTZlNjdV"
    "di84Ly9FZVczUjZrbTdQWUgxS3FVblNtOFNVNHpjaDhFMUVaSWJQZ09vcGtKU3ZWRWVxVkYvaVRm"
    "L2YvUWw5NlJLZ1dLTG9HdjdLQUJYTGJZUkE4SVMxbkdrQkdzam1QQUpuQkV5ZUFiQ0lUK1JtUkNT"
    "Q2J5RWlPMHBDWnhQM1ZHQ3hIR3JMTkFCbWs0NExGV0VzTUZSMW53ZGZKMjZ3RFE2RDdUcWVmL0Vl"
    "Zll1OU5aM09nT29qTkRCMlRJNnRDeHhZWUM1V1cxTWFqTGhKTW9LNENIY25aN25heVhiZnp4QStm"
    "NHM0djM4bExkNzBxRE1EYXhPWmY5ejFaTTVORmFVaEdKU1lyVWx6ZnIwZEFhRlRmVGZyOXVCL2Rw"
    "dTExZEFCQm0rSkoxN1hMK210S2sxVGFHSnEwaG94U0prNWY0UFFqdjNJTGwzMzRjcGFuQmh5U0JX"
    "cW4yR2h4bGFId2pxN05pRnJocFVZNkJtOFNMVVp1TER0TkQ3Tm8rZW9mZkpzbnYvSzhzQVFTREQz"
    "TjBOb1RDSWh4bERGaUc0V1FxcWRUUUZsdTNneW5VMDRha0RYdHl2cjhEcEFla1U5OVZrbk9YT0ln"
    "ZHNCMGdSNjMvUEkvMHhzKzkzOWlZTGF4c3JwTUhUeWQzaFJWZ0pVK3VMd2cxT25VWEtCcm9TdEw3"
    "Snp6UFAvazNmem4vL2cvRVY5OVJJajlsTG85ZW1TZER0ZXM5YkcyTStsNG1TY215NG1jbkJ5UFJQ"
    "RHRQdUgvck5kL0lpY25wNzMvbU1hL3FibU42SG93b3MyOGtZRE1CcEF6amtKVUc3K3lOVERuWFNJ"
    "MWRaZWluLzRIbitTcUQxL0RhOE5YcUZ4SmIvc1U4NGZuMlNZeldBd1ZnVW84SVpmRU5COGpvUXhz"
    "Nzh3eEZYb3NQNy9JUGQrNGg0ZS84WVR3V3JwdFVSZTRNdDJ6b2lLZ3VDS2pESjZHd240MDM0MUtM"
    "MmJETkIwMzBIMXNrUit6eVRYWnRoY1NJVUt1anFnMVhvQXNXYkcwTVVZUmt4WXh0Yk5CczlBb1I0"
    "Q3o0WnlyejlIUC9jYm44VE9CVUhnR3JESmtDRWF3MFdDQ29hQ2JyRnJXZ0ZFR2NZQjNrV0k2WjRk"
    "c1o5ditLZjc4MzM2Sm45ejZqTkRlZHdqT3BFVGxvVTU0NEsweXo1K3lLRXNaL2Q4K3pEQUdodHJk"
    "Rmt3RzVNalVEdDIxOTN4RUNvWlZ3QnBIbG1WVVpVVlZnYlBkRkF4aFlMVVB2VzFndGNUcEVvOC9j"
    "QmRmKzlKdkV3OCtKY1FWVEJ3Q29FY2xRdHFFNGEvNWM2SVZtOGhFSmpLUm4yMlJEYk8wYnFJRldq"
    "dHVJM2hVRUVWMGhEOHdEYitWSUVpb01hTDRKNUZ2L1A0M05WYVJxMis1a3BWaWhZTUxoK24wT2tn"
    "dEJCOFJNV1N1UUVOZ3VGUmlPa0p2cHN2aGhZT1VXWTlkRisva2xsLzlDRHUyNzlLN3Zua2Y1VTlL"
    "S2JXa0JMcW1pNUZFa0ZxV1pWTTJReWN2S0t2QmhqSnZxTittdEUrcEp1dVBhelJiVWRjcE4ycXR5"
    "YTNCT1dGWWgrVFRwdUNjZ0RFcDhNQ1F6RklHS0lCejBKcytjU01mK3R4SG1IZkwrRTRFQ1dndHVK"
    "aXlFMWdFTmNyS1lKa3NLekRCVWc5cnJIUHNtSjVCZ2xJZUdQSkgvK1lyUEgvdkM4S2d1WFlUZU9v"
    "REVNTm1sdWIxai9FTVEybW5CSkNOUHo1cDlyVFJLYkg5MGRPWURRTm9UV1lOMjNmTWtlY2RmQW1D"
    "eFFlbzFURTkxeVVDK3c4a3gvNmlxOVRMQyt6ZWJuamlnUi95bFQvOWQzRG9LY0hQMDBLcnlVcDhJ"
    "aE9aeUVRbThtWkxRNG1GTkR4bHBsVlBxRUhMQkVpcVo1R3YvZkczdGRhYWQzNzRXczZkbm1FbExG"
    "Tm5IdTg4NmhXajBIVTVVNjZncXZzTTlzOHpPelZGR05hc1ZFdk1idHZCZTM3dXZaeDN5U1hjOGUy"
    "NzlkbmJIaGRXWUZBT1FDRFBNcVJPSmluQm9GV05JMjg4NFNDcHJOWnJ4Q1J1aEY1eHczYnNsekVl"
    "a0JiWW1CeEtINUdTeHRpYjRiQm9KWGhDQWdSRnM4MWh4M3UyNlljKy9TRXVldWRGdU8wUXl4bzFB"
    "V3BGUEdUQnBlaExveWlSZk5aU0RnYzRrL3o3cHJSZ1o5akdLMCsveW5mKy9GWmUrdDdMUXNtYWxi"
    "blJrbG5ibFBjdEJndE9HcEJwNDZLVmNKY2VuWXBvSFJvTklBRmlJTlFEaHYxbDBFQW55eEFwRXBG"
    "K0dhanJpSEdHN2JNRjFsZjBYTVYwNGZuUkQ3L0Y3ZC80UXpqNGpCQVhJRmVrQ2lNd05nRmxFNW5J"
    "UkNZeWtUZExSajVaRzBDWmJjeEM2Z09kV2NmUWVPS3p5RGYvMC9md0E2UHYvZmo3Nk14TjhZcC9s"
    "WmdGYkdZUnI0Umh3RWVQUk9pWkFoMVVkUElPVVQzN0YxNWxwdGpPK1RlZFQzRldqMTJYN05GN3Zu"
    "SW5QT2VGRXFwUUp6TWlJR2dpVzhXZ0Ric0FNS0xmc3Nld0ZEZEpoVWJiVmpieTJnZUYwSkRlV3l1"
    "NFdHRFVOZ2lnQVFhdVNoZlpBNWQrNUZKOTM2ZmV6ZTRMZHRFUGZRNHVyQkM3UXZRUkU0VGtYcFpL"
    "N2RVVFRhU3VLenBUSFdJLzBwRU9lenE3ZWY2K0YvajJuMzJMUS9jY0Vpd0p4VFNteWhaK1dIRUU5"
    "VnNydzQ3aW56c3o1SlJveU5vNnRWQnN6SE1Ma1lSV2ZadXR3QWlFbWpCWWt1ZWUvb2xlY0VPTkNj"
    "SlNmNEF0Y2pyZGdwWFZJWDVRc21PbXkzRGhJSHQyRmp6MTBKM2MramUvRGE4K0xtWldpZjBCVkhX"
    "YnpXdFRNSGE4UEZvVG1jaEVKaktSaVp3U0dRTmxqT2d6TE9XU1QyaW1BRjZCMjM3dk96SjhyZGIz"
    "LytJSE9mdlNmYnc2ZUpuK3lnQXJLYWdnZWlXemhrNTNpbjUvaFJCcW5IUFlyakx2ajlBdlMvSnpa"
    "cmoyTTlleTg2d2RQUGlkKy9TMU8xNFNsa2phSzAyOFpZT3lHaVVJMHJVaXBsSTFPNDd5clpKTkFO"
    "bllBZVBhdEpIcmp3RFJFVld4V0RvMlo2aER2QXloZ0xrYlovUzZqNytMaTY2N21PNk9nb1BsQVdv"
    "OHZaa2UvWkE4NjBYQVpEWnhqV29ZdWJvNU5Td2RYbWJ2MUY3bTRody8rdVlEL1BBcmQ3SDAyTExR"
    "QitrS1dtdVRGakY5ckJIcTJvK3lLYVI2bnRrWkRWbzUrU2pMRWRKTXpvQU5QTUkwZWNMVWdCa0ha"
    "RkpBY0tBRmV5OS92MzcrSC8wL21UM25TbXJKV080UHlLZW15REpMS1B0a1ZFemJJVS85NkFmODlY"
    "Lzlqd3hmZmtUUUJkQlZpcDZsN05mSmZyOEY1cG9Bc29tODBYTGFuWkpQcy95czEzOGlKeWVudS84"
    "YzcvN0hsaldQK1hYRjFEWDNma2hndzJ0RUhKaGVoaC9XMElOclBuV2R2dStMTjlEWmwyRTdPY3Y5"
    "VllhaEl1dWtxTUxWMVNYbXBqdVVaVCtsVFNveVNvMTRCTTB5OHJyZzdNN1pISDdxQUEvOThFYzgr"
    "TDBIMEo4Z05Kem5Pb0NzMFpLbGtpUkhmN05XZWdJcFFoUEd0SDNyMnFmNUkxa1JSOUxxM0xKZXhu"
    "QllRMHlKMEFYRjQ2R0ljTGJoaWc5ZHB1LzY2RHZaZThVdWpsUkhXQjR1VTNRN0l3b3NzVzFJb0dD"
    "TVFRa2phaXpCTWpNMXgyQitTTll2ZVBhK1ovbnVIMzVIZUJHNk5pT1VrVXJEbWdsV2s3NG5qZ0k1"
    "MnlSWExjbHZXeW5XY01zWmh0Tk9EU0FURXZNdDBCcHpaYXlteGtJWWZUWGd1bEJieUhkeHdVMi9v"
    "RGQvK2d0Y2VkMk5MUFpMRnBhSGRIc2RjaE9vVncrejh0cFQvS2QvK3ovaFgzMUN4QTNSZWhFamtT"
    "aVE1MUNWYktsMm5BQ3lpYnpSY3JvbmxOTXRQK3YxbjhqSnllbnVQeWNIeUpKcEVCcC9KUm5mTDRn"
    "YUJHV21OODFnT0tTS25xTFRvZFpJOEVQSVljKzdwL1dEbjNzLzcvelFleG00bWhlWEQxRGFFc2tW"
    "SHdZNEFybUZJamY0RUZnWmxtaHVrYnhBS2tPMkxKd3pkdzVhQ1QrNTczSHUrczY5TER4d1dHamRx"
    "eXR3ZFRLRnRlQWtBVEVsaW1sb29XQWRNaG1GbkRMeXpVcTd6Sm9qV2VzbWhBR0ppSE5rdlp4cTJJ"
    "Y01kcjkzdDk3NHFSdTQ2dVlyV1dLZStlb0lGUlY1M29Fb3hESml4ZUNjUTBVVHg2aUxSQ0xSUjF3"
    "czZNZ1VkcGlURHp0OC82Kyt6ME4vL1VEU2l0WEFBRHFabzRxYUVxekh1RWF4b1FrTTV5Nm5hdEpM"
    "L1d3QXNuVUdXclBocDdXYXVnenFNUUsyb2p0SDJhK0FIcGh0OUM2NVZ0LzM0VTl3MmRYWFlyc3po"
    "QkJZUFB3YXJ6ejlLTi83MnAvQzBtdkM4Q0M1ODFoS2FnL1dRUldPelNNeUFXUVRlYVBsZEU4b3Ax"
    "dCsxdXMva1pPVDA5MS9UZ2FRalZJeGtnRE9LSUt2WllaUW9iQ08ydGVBSVhjZGhyNUtTYlE3QllP"
    "d0NBYW1MaEY5OTZjK3hEdHZ1WW44N0NrT0RBK3hFcGN3UmNEYVFEbFl3V3FrS0RJd0RoV29GVUlk"
    "bUdXS09BaG90TXpON0lTQjRiN3ZQOEJkWC9rQlBFbEt2VlNCcWR0QVJ5RmlDQmdRazJES2VLaXBi"
    "SERxYnpMa05FbWdtNy9IdHRaQ3J1QWpaTUM1Y08zSDNxVTNmT3c2ZHI5akZ5OHR2MFRJQTRPcVR4"
    "MHJuT1E0Y1RqTktMSUM3NU1YdnJxSWNXbStGbS9veVN5enNwM0JLeFZmL29Ndjg5THR6d3FycVM1"
    "T1V2QkRmMUExbm5GcjJNTVpTNGhobldtMUNTOWNIMkhaMm1UUHNPSHBEUUprY2V1cnQwZzdzWXNC"
    "V1dMUm05NmwyZlk5NU5NN0NDRXdYRGdDU3dlaFhoUjBGUmRYY2JFZXRaL25yY010TXBHSnZGWGxq"
    "WjR3VC9lRVBKR0ovTFFpZ0d0YzNSVUlFbFBDN0hHSDhhTnlXRGR6bnhIVUJGeW0rQmloQjVkLzhn"
    "cTk2ZWZlemJaTGR0RFArcXpLS2paVCt0VUs2bXZ5TE1Pb0lmcUFNWTVPWGlEQmd4cjZWVTNFTURl"
    "OWcwSUxYbnpzZVI2Lzl5YzgrYmRQQ1F2QWdLUXhxeUV6WGRDTU9nUkVJc3A2ellZNGwweVN3WU1S"
    "V2lveDFlYTRObEt6ZFZCelFBLzJmWENmdnZ0VE4zTCtOZWZncHp3cllZWFZhZ1hKVThoalhYdGlq"
    "RmliNFd5ZTZOQkVzSkt5K2FnUDlQSXA1ckx0REEvV0hIbHVtUy85SDMrQnZqeG9OSDdKNVY5Yi83"
    "Q1dkSDdNRmQ1c1VIbU4rNDV0eFZ4eU1uS3F4NjlUNjBQV1BxaXQ3akQ2YlkxOExqV3FKTjh5NlNi"
    "U1dOT3d5NFVobUJvYkJ6aEt6RmpFN2dTUVRXUWliN3hNQU5sRUpySzVDSWE4QVdTQjJBQXkxbXVj"
    "V3QyRWprOS9RckxSSlVTUjlUTHFNQUFIMjYrZDBZLyt5aTFjY1AwRjlOMkFWMVlPMEpucjRYS0w5"
    "eDRKa1k0NGJGQ3F1aVRZZ090bUdHZXBmT0k2S0Z4QkZuUHN3TEwveWRmNDdsL2Z6dndQRnBLMnpB"
    "ajBCZW9Nc1RucWgwMWQxdDVEWmMzektwa1VFMTFHa0poQUdhbm9aT2xUWE43Ukd6OXlQZS84ME5V"
    "VVp4VWNHaDZnSDFkd25ad3N5eG1zRFBCVklNOXpiT2FvWTAyTlIwVG9aRGxoR0NuSTZjUU8wOHhT"
    "VkIxK2RQdkRmT3NQdnk0c0FrczAwUU11MFhrMFprZ3JFT000a1czY29CbmJBTVpTUmRmTDJ4YVFq"
    "VXB3b2ljbTVha3pORTZQRU1sQjg5UlpEWWdvSnBSWUt0REUwNUlXSFVMRUVwR0U3czgwUS9CRUp2"
    "STJrUWtnbThoRU5wZHhRSmE0dm1KeXBXNjFaT05kTjY0N3NXRzhkeER6cE1pUVlUclBndDBOTjN6"
    "aUhYckRKOTdEekNWN09GQXVzUnFIMkR5NXpadktrMGNsNzFxV1pVQnRhcHdZUUttcUN1ODltUzNv"
    "RmJOSTZjaENsMWNlUDhCMy8vSjdMUC93b0ZDQ0tYcklVTEVhQ2JVbkJoMWwzQkdFREl1S1VHdUpT"
    "c1RtaHVoaW9ya0E2QURiNGJyUHZrc3ZmZmNsN0x0c0g2dHhtZVc0aEp1eVpDNm5IRlJRQzducjRN"
    "UlJlVThaQjFTbUl1UUJOUW9sRktIRFRyZVR2ZTRzNXA5YzRKdGZ1cFVudi9PWU1HVE1yTmpZZ2tN"
    "Y2NZMUpVOTQxRXJMTkduc3JTREtlcStlbmx6TVBrRzI4eXFiMzM4U2N5WnJHRTVKU0RDTkV6WWhO"
    "dUljUlJXT1ZvanNra1FVbnNhTTR6Z2tnbThoRTNqaVpBTEtKVEdSekVRd08yMFFjTmc3cFJ0Zk5o"
    "eUtNcHFkUlYyNzl6TVNCbTRJNlFCelM2U2l4Q2xRQ2JnZHN2NnlqSC9tMXo3RHo4blBKZDA1eGFQ"
    "a1E1WENWYmROZHBxeGhlYmlFempsVy9Tb21CanBGampGUTFoVmxIVUF0MW5Rd3ZtQXUydzRyaHAv"
    "Yy9oajNmUE9IREI1ZlNvREhBRFVqemxoaW0xa3BBYnlzazZIV1U1bEk5Q1JyNng2NC92MVg2aFh2"
    "dllKOU41elBTcjdDd1BmcHgxVzhlSXh6T0xHWWtORTFQYWlGVUtjVzhxNm1zaFVESFJCQ1lHZHZO"
    "eXdKYzJHVy9UOCt3SzEvZkNzTFA1NFhBRU9PR2tFc1JJMVExMk9tTVRNR3lKcjBWc1IxZEIzSEhq"
    "bmV6b0RzbUxJeE4xYnoxSnU3bS9UY1VWMGZWdHNlS1ExaTB6R2tuS0pYV242UmNEUVo3VVFtTXBG"
    "VEloTkFOcEdKYkM3alBtU0JaSzdjNkVQV0toeTBtZVBXT2Y1TGswdElCTlNUYTBWR29xRVl3TWhK"
    "L3NaUHZrK3YvOWg3bVQ1cmxsS1g4UXdnbGd6Q0NqS2RFeTFZalJBRFVYMHkxWWtRamFFLzlGZ2NP"
    "Vk4wNlRJVGVsVHpmWDc4L1FmNTRiZnZScDlCUmpvTkI4NElXaVZlTDdFR1QrTW5aTUdkajE3MHJu"
    "TzUvTHJMdWZTYVM5aHgvalplR3U1bldaY1RoWVVURUVFREdEVTRNZ3JUdzVjK0FUMW5LSDFKdjE3"
    "RjVJYVp6aHhGM1dYbHhXWHUvTnM3ZWZZYnp3aExrTnNNNnpOQ1ZSTU1SQnRTRkdYVHBxaGd4WkVZ"
    "TDhaVE5NYjFhR3hMUmRHNFZ1MXRCc2lPcXZPNFErTlJDY2ZiSDVxR0VMQ0ZTdy9USzFhYjhGeEpK"
    "dU9nRU5hZExzM3BnbXNhTlBIQlRRRFpSQ2J5UnNnRWtFMWtJbHVMSXdHb0JpZXNtLzlFQmRleXhk"
    "TEcrWm0xUE1wQzBqaW9nZ1FLbHh6V28wSVE2TTZsU0VLbVlkZjE1K3JObjd1WlMyNDRuem9mTU5B"
    "bHBCQldod05zNWlCRzZyb214QnFNRWpSU2hZcnBtVG5Lc29aYWNXUjBKV2NxNjZMRHlPQmduL3Ur"
    "Y1QvUFBmbzhTMCtVeWNlc0JXZVJOZHFMblhEeDllZnBOUis4aGt1dXY1RGVyaTVMZm9FRHl3ZlJY"
    "SERkREZXbEdsU2dobDVuQ3VjY29RNlVaYzFNYndaUnczQjFpSWd3M1pzbWVtVndhTWl6OTcvQUhW"
    "KzdBLy9ZTUFIREllUWlkRjJQd1dDQUlpZ1IzOW9vcGRIaUJOWlVqbHZrSDEwbjYvelgyKzNXYWFK"
    "T1ZNNW9RQVpqNUhMcm9pbkgxWVByQVJrbVN3RUJNV0pGeVZWUkFrM1dTOVN5OWlBZ29iUzRGbGZS"
    "RXZST1pDSVRPZlV5QVdRVG1jaldNb3BBaEtQQW1LZ1p6WDZDR1RGaHRaaEhVSElDYXFDS3pkeHBv"
    "RE0xVGZCQ1BSaVFkYnZVMVRMa1lDNFN2ZXBqVjNEVnpWY3lkWDRYYndPMkZpUUtIa1dkd1dVWldL"
    "anFrcksvaXNhSUJrOG5kempucU91S0tKR3N5T2t4eFRhL20yY2VmSTRIN3ZveHovN2tPZlJGVXFK"
    "dUJlYmcvS3N1MUN0dnVvSnIzbmNWblgwRkMvRUk4L0VRbFNzeG1hTVRDL3FMQXlRYXRzM01JU0lz"
    "THk5VEUraE9kWWhXc2RaU3JkYUVmbVRYMUI2bW1PYnhCNTdndnRzZTVKWGJuays1S0gycXV4UHdm"
    "WEFSdXRhZ3dSQXhLRUpFQ0VieFZJeG0vZkhoWVV0V0I0NENaTklBc2hZcS85VFAvNHdIWk91K0hV"
    "OURac0IxMGpFaFFLeHgrTkYxMVVxRGpCc2RaQVBjV2xXd01BRmtFNW5JR3lrVFFEYVJpUnhEeHIx"
    "eFJvNUxrdno2UjRETXRDeGxJNVdFTmhETk52cXlZQ0U2U1l3RDBVQzBpSFdvOStTRm9iS05oL3NV"
    "ZEc5d2V0T24zOFBWTjEzRnpQUVVnN3BpNkN1cUdLanhCSTJvMWhoUmN1Y0k5U0RaSmExU1UwRUc2"
    "aUFPRGJOK0I5dXpuUmpOZWVIcEY3bjc5bnQ0N3NubjJidm5iSzYrK21vdXUrb3lpdG1Na05jc2hR"
    "WDZaZ1Y2Q3IyQWhvZ2Q1blJNQjRMZ3l4cFZ4UlU1WW9WS2EwUVVpWmE1emphMjJSM01QNy9JL2Jj"
    "OXlMMjMzWTgrVlFwWTZHdHlFTGRyRFZTWVJMUmdtMXljMnRoNWZSTThnV2w0ejJyV0FNQ3hITWcy"
    "bUN6WHNQTmJ6R1I1OGpjMG0rd2I1eWxyUUp1MktVbVB3eHZTL0xCT0VYY2FaVEtoVEdRaVI3OEhr"
    "MzQva2JlRHZLN3hmUk1nc09aNHZ1RThhQ2hhazR4eVFrcWpKbXV1NDZ6Rit3b00ySTRoK0FSY3Vt"
    "Zm43SHZudWZxaFg3dVo0cXdPM2RrcDZsQ3hXdlVKNmxFVGlaSzg5YTBEMVpyYVYwUnFuRE1wd2pF"
    "WXJPWll6WEF1eDVxY3Nxd1pEaEo1YmJmYlN4cTE2RkdqR0JzUkV4c2FqQUFpNUhsQlZWV0VvQ01T"
    "V1I4RFZoeUZ5VEhCc2FkN0Z0a2c1K243bitIdXI5N0xjL2MyM0docUVxSHNadTNlMUw5TjBnNXJl"
    "aXh0NlVVWTR4TFo2RHZXV2pObDdTbHNKbWZhT1BVbUFMSzN0MHphWnlJVG1RQ3lpYnc5NWMwZTN6"
    "ZTduNm9pSW1SWjh0V3E2eHBqREhFMnd0bm85WjkvRHgrODVRTVUwd1VMZ3dXOHJTR0xWRnBTeGo1"
    "ZVBjWkdzc3lSR1lzUzFsSWhxUkEwWW94RHJNWEhRRlg1NU9QdkhQV3dSb3ppMUpJNVF5ZnIwc2tk"
    "R2lKbG5RQmdiM29Lc1pheUxJa1JPbGtIRXkyNkNudW56K0tWbjd6S0E3Yyt5Q08zUHl5OHJDQ09M"
    "ajJxZmtsb1F6eGZSM3RzYkp2WDI1NnY1L3czV3lhQTdDUmwwajRUbWNnRWtFM2s3U2xuQWlBVEVX"
    "SmNBeTNPdVpSeXlBSGJBSVdacStmME0xLzRlUzYvOFhMbS9XRU85QStnM1VqZXN3eDhueGdqeGho"
    "UVJhdUlNeG1kb2djSWRSMkkwZU9jUTBUdzNoTkM2d3drT0djUk1kUjFoVVRJc2d4ckxWNGowOXRt"
    "V0ZsWm9TNXJpcXhESVQyMGpOaWhvNnNkN3ZyMjNUejB3NGZvUDdRcW8wQ0JWU0JBa1hVbzYrSHJi"
    "bzl4bVFDeURYS21WZWpObGtuN1RHUWlFMEEya2Jlbm5HNUFwcHFjNG1PTW8zc1pZOGl5akVpZ0Ro"
    "Nks1dUJwT09mOVordUhQM2N6NTF4MURuM1RaeVVzVWNhU29CNXhGaWN1YWNjaWlGaXNLYWpyT2dF"
    "eVkxTG1uRkFUZ2gvZHoxcUxjVFlCUXlTbE84cHlqREdVWlVrbjYyS0N4WHJIdG53T1hZVWYzL0V3"
    "UC96V0hTdzhlR1F0ZXRNbW1oQ3RRbklaRTBPOWhjbHlxL2JZS0JOQXRrSE90QXE5MlRKcG40bE1a"
    "QUxJSnZMMmxETUJrRUVDWWNBNlRabEJ5Q1NsTnFwc1NLNVdPWEEyWFBQUnEvUzZEMS9Qekw0Wllo"
    "NG9xUmhXQTZKRThrNkJRYWpxZ0hXZHBBM1RnSkdBeElER3BERXpSTlFvZFIwUVl5aDZVMWlYNDJN"
    "a3ViSlpDdHVsMEl4cE80ME1EQzg4L0NKMzMzb3Z6OTcxdUhDSXh1bmVZS1h4RjJzb0t0YnhzcjJP"
    "OXRnb0UwQzJRYzYwQ3IzWk1tbWZpVXhrQXNnbTh2YVUwdzNJakRHTitURDlObTYrdEJnNjVBUkNZ"
    "bFh2Q0VPdDA2dytCWnlGdnYvblA4QUZWNTNIMlplZVE4Z0NLOVV5TlRWcUU4MUdiTUxvREpHb0ZS"
    "cHJOSGlRZ0NFMldqR0RpQUYxK0FCZzZQYW0yZGJkVHVaemJHbDQ2WW1YdWVQclArVDUyNThVamdB"
    "MUNBVkZMUEIxalNHU0c0dmF3TEF1aWRLMjMrdHJqNDB5QVdRYjVFeXIwSnN0ay9hWnlFUW1nR3dp"
    "YjA4NTNZRE0ycFJVZkxOanJCaE0xRkVTYlFYVUdLTFZCTkFjSUxEeit0MTYvUzNYYzhFMTV6Rjkx"
    "alRTVXlvcFdmVkRQSjRvVGRvbnJZaGFwd1RpNHRFUThkN1RLNlp4SmlOVWdpT2owNWttdDExeVgz"
    "RDRxY1A4NkFjLzRzZDNQQWd2Tnh4bUZWQVplbllhN3dNNUdSQ29HUklJR0tPNHdqS3NQREZ3VEpr"
    "QXNvMEh2TVVxOUdiTHBIMG1NcEVKSUp2STIxTk9OeUJySXl5ZGM4UVlSOXF5dFJPZ3lBeE9jdW9x"
    "RUJXazRleXFxYUhUc0hWT3dhNGJkK3Q3UDM0amw5OTRPVzdXc2x3dFU5b0tMd0VmSzJvOEtwNW9r"
    "c2t5aElDTkJpY1pVbGxjc095WTNrTkJ3Yk5QUE10ajl6L0pUNzczRXppSXNFUUtsalFHVXp1a1RP"
    "UzRHWGtER0NPWk1RVHhERU9KTm9UN0UwQzJYazZhR0hZaUUzazd5L0ZlNk9QSm1mYkNUK1JuUzk1"
    "cUU5SkVYb2VzVVhTQmdva1dpOFdraEUwcFVaTVRCanBJMVBjWnNBTjJYN1ZOMy9QaDkzRDFlNjlH"
    "ZW9ISzFReER5V3E1U29rSEozajFWTlgvdjcyNytYR2JDT000L3AyeHM2K1ZLaVRLMndYQmdRdGNF"
    "Q2NPL1FmNHk1RXFEcFVvcUVWYUNZUUFDUTVGS3ZzVzI4Tmh4b21iN1c3VTdlN2F5WDQvVmRPb2Rt"
    "SW5tMXEvUGpONXBxRk9rZjE0eUFNT2lLZUJsNysvNU1YVFgvanh5VlBPWDVUeHp1RnlTMzJMc3JZ"
    "YU5NVE5aOU10YnJ2cE5CSmQ0NjZ2L3dZeTZRb0dNbTB5QTlrV0N3eVdyQ2xMTmFXS1FCdzBuTTIv"
    "MHF5c04xaldNNi9mRHp6OCtEQTkvdTViSG4zMmlBOCsrWWkwRS9qMy9JU1Q1aFNxU0ZYTnFOT005"
    "dFdjZjQ3KzV2bVRaL3owL2M5NWVhVUdZazJ1aEhXNTgzMVhadW9ubG5QREZoK3ZSUUJiYlpJNzdY"
    "V29EV1RTaEJqSXRNa01aRnNzQUtGYWRxYnZ1OU12ZTlyblFCUnl4L3JaYnFSTktYZlZCOWdEZHVI"
    "REx3L1RWOTk4emFkZmZNN0JldzlKZGVUNC9JeXpzM1ArK1BWUGpwNGQ4ZHNQendOL0FYUFlpUlU3"
    "ODBEVGRsVE15cUU3V3RvOEZ5M2tCZGN2WFZjeDlhdnp3TEswTmswR01tbENER1RhWkFheWJSWnpJ"
    "T3NUV1dpV2F3NVIvbnF3NEhOSU1JdlZvcExHVHVJNG5jRStzQS8xZzRyWjRYNUtkZVQwNUJoZU5Z"
    "SC95SG5wUFA4T1RjMGVrUVAycUtrNTVxU1BZU1NhY3N0aW9mVFhoaVpYQXhtVUpSTU5aSXZqdmRQ"
    "UnBDMW5JTk1tTTVCdHMwaWdMdmNUS1paQXRscWQ2cWR0cGJ6UWVTRFA3K3JvcVBZNjVyUjBEY3Y1"
    "YUpFODN3eWdBWm9BYllBdXNrdE5YV2FINWMwdEhha0VzbmFSdVRwS0tCdXVMMG01UDF6Yk0wMDNq"
    "TUhkWC8vcjlidElrcVJweWRQa0FRZ2RZZGhvTmEzOFdZWXRBeFY5WmEydWFzNU9UeURBcko1QkNM"
    "UXAwVFVkekxzODdoaHpoQ09GTWl6WmtBakVNbE50VHNwOTBJcGhwdXVyWWwyNXZ6aTNNTzBRTmlZ"
    "clpOSVZySkJwazFraDIzSWxBZlVqbFNHRllmMnBOSGFGamtUcWQrcUhFaFBNWm51MDh6bGRrN2Zs"
    "b2xZZ0RMNyttS3RmK1hHaExzR3FYVDVIMmFrY1A1YjZXeDh1OGs2cFBFL2JQNWZmc253aksyU1NK"
    "RzJxa2hueWtDUU1JMWxLb1FTcXNyRmE3azhIODdOVDZDSjFYZWZsamRxT3RqUUh5OE9hN1d2SFNI"
    "MFE2NStyNzFrN0NHZHArSUNWalJGWTAzcnNYck5DdG9iL3c1VHV6clkxbU4zMjY4ZlVYOS9Veisr"
    "bVhYeTFzZlQrR213YzdqU2NiUC9HeHcrSEdpODUwTXJ3YUI4SWg1VzZibkM3WGUvNHpiSkNKa25T"
    "RnJnWWRycUxHNjlJUkZlR3BYVEovUXU3NVdOYUNYdDdCakpKbzltMmlwZ2tYZGRxMjF4SmtpVGRN"
    "UU9aSkVuU3lBeGtraVJKSTNNT21hVFJyTTRaYzA2WnBQdktDcGtrU2RMSWJyMFAyYWIzZ2RuMDg3"
    "L3Y3dnZQejlkL3U2OS83T2RmWitxdmIrckhsOTdGMjM1K3JaQkpraVNOekVBbVNaSTBNZ09aSkVu"
    "U3lQeVdwU1JKMGcxNzJ6bU9Wc2drU1pKR1ppQ1RKRWthbVlGTWtpUnBaR3ViM0V5cGMvYWJlbnBz"
    "ZXgrY0tiMy8xM0hYNzk5dHZWK2Ivbk80cmpIK3pXMlNxWDh1WW95TGM3ck91WTE5L1ZOMjI5ZTF5"
    "MWJNOFBwNXM5YTlEMWJJSkVtU1JtWWdreVJKR3RuL0ZLRGdVMUNBc0tNQUFBQUFTVVZPUks1Q1lJ"
    "ST0iIHdpZHRoPSI0OCIgaGVpZ2h0PSI0OCIgc3R5bGU9Im9iamVjdC1maXQ6Y29udGFpbiIgYWx0"
    "PSJNYWlsIEV2YWwgbG9nbyIvPgogICAgPC9kaXY+CiAgICBNYWlsIDxzcGFuPkV2YWw8L3NwYW4+"
    "CiAgPC9kaXY+CiAgPGRpdiBjbGFzcz0iaGRyLXJpZ2h0Ij4KICAgIDxkaXYgc3R5bGU9ImRpc3Bs"
    "YXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweCI+CiAgICAgIDxkaXYgY2xhc3M9ImFw"
    "aS1kb3QiIGlkPSJhcGktZG90Ij48L2Rpdj4KICAgICAgPHNwYW4gaWQ9ImFwaS1sYmwiPmNvbXBy"
    "b2JhbmRvLi4uPC9zcGFuPgogICAgPC9kaXY+CiAgICA8c3Bhbj52MS45PC9zcGFuPgogIDwvZGl2"
    "Pgo8L2hlYWRlcj4KCjxkaXYgY2xhc3M9IndyYXAiPgoKPCEtLSDilIDilIAgVXBsb2FkIOKUgOKU"
    "gCAtLT4KPGRpdiBpZD0idXBsb2FkLXNlY3Rpb24iPgogIDxkaXYgY2xhc3M9Imhlcm8iPgogICAg"
    "PGgxPkhlcnJhbWllbnRhIGRlIGFuw6FsaXNpcyBmb3JlbnNlIGRlIGVtYWlsPC9oMT4KCiAgPC9k"
    "aXY+CiAgPGRpdiBjbGFzcz0iZHJvcHpvbmUiIGlkPSJkcm9wWm9uZSI+CiAgICA8ZGl2IGNsYXNz"
    "PSJkcm9wLWljb24iPgogICAgICA8c3ZnIHdpZHRoPSIyNiIgaGVpZ2h0PSIyNiIgdmlld0JveD0i"
    "MCAwIDI2IDI2IiBmaWxsPSJub25lIj4KICAgICAgICA8cGF0aCBkPSJNMTMgM3YxM003IDlsNi02"
    "IDYgNiIgc3Ryb2tlPSJ2YXIoLS1hY2NlbnQpIiBzdHJva2Utd2lkdGg9IjEuNSIgc3Ryb2tlLWxp"
    "bmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIi8+CiAgICAgICAgPHBhdGggZD0i"
    "TTQgMTloMTh2NEg0eiIgc3Ryb2tlPSJ2YXIoLS10ZXh0MikiIHN0cm9rZS13aWR0aD0iMS4xIiBz"
    "dHJva2UtbGluZWpvaW49InJvdW5kIi8+CiAgICAgIDwvc3ZnPgogICAgPC9kaXY+CiAgICA8ZGl2"
    "IGNsYXNzPSJkcm9wLXRpdGxlIj5BcnJhc3RyYSB0dSBmaWNoZXJvIGFxdcOtPC9kaXY+CiAgICA8"
    "ZGl2IGNsYXNzPSJkcm9wLXN1YiI+UHJvY2VzYWRvIGVuIGJhY2tlbmQgbG9jYWwgwrcgU2luIGVu"
    "dsOtbyBleHRlcm5vPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJleHQtdGFncyI+PHNwYW4+LmVtbDwv"
    "c3Bhbj48c3Bhbj4ubXNnPC9zcGFuPjxzcGFuPi50eHQ8L3NwYW4+PC9kaXY+CiAgICA8aW5wdXQg"
    "dHlwZT0iZmlsZSIgaWQ9ImZpbGVJbnB1dCIgYWNjZXB0PSIuZW1sLC5tc2csLnR4dCIgc3R5bGU9"
    "ImRpc3BsYXk6bm9uZSI+CiAgPC9kaXY+CiAgPGRpdiBjbGFzcz0iYnRucm93Ij4KICAgIDxidXR0"
    "b24gY2xhc3M9ImJ0biBidG4tcHJpbWFyeSIgaWQ9ImJ0blNlbGVjdCI+U2VsZWNjaW9uYXIgZmlj"
    "aGVybzwvYnV0dG9uPgogIDwvZGl2PgogIDxkaXYgaWQ9InVwbG9hZC1lcnJvciI+PC9kaXY+Cjwv"
    "ZGl2PgoKPCEtLSDilIDilIAgTG9hZGluZyDilIDilIAgLS0+CjxkaXYgaWQ9ImxvYWRpbmciPgog"
    "IDxkaXYgY2xhc3M9ImxvYWRlci1yaW5nIj48L2Rpdj4KICA8ZGl2IHN0eWxlPSJjb2xvcjp2YXIo"
    "LS10ZXh0Mik7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEzcHg7bWFyZ2luLWJv"
    "dHRvbToxNnB4IiBpZD0ibG9hZGluZy1tc2ciPkFuYWxpemFuZG8uLi48L2Rpdj4KICA8ZGl2IGlk"
    "PSJsb2FkaW5nLXBoYXNlcyIgc3R5bGU9ImRpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1"
    "bW47Z2FwOjZweDthbGlnbi1pdGVtczpmbGV4LXN0YXJ0O3dpZHRoOjI2MHB4O21hcmdpbjowIGF1"
    "dG8iPgogICAgPGRpdiBjbGFzcz0icGhhc2UtaXRlbSIgaWQ9InBoYXNlLTAiPjxzcGFuIGNsYXNz"
    "PSJwaGFzZS1kb3QiPjwvc3Bhbj48c3BhbiBjbGFzcz0icGhhc2UtbGJsIj5MZXllbmRvIGNhYmVj"
    "ZXJhczwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InBoYXNlLWl0ZW0iIGlkPSJwaGFzZS0x"
    "Ij48c3BhbiBjbGFzcz0icGhhc2UtZG90Ij48L3NwYW4+PHNwYW4gY2xhc3M9InBoYXNlLWxibCI+"
    "QW5hbGl6YW5kbyBhdXRlbnRpY2FjacOzbjwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InBo"
    "YXNlLWl0ZW0iIGlkPSJwaGFzZS0yIj48c3BhbiBjbGFzcz0icGhhc2UtZG90Ij48L3NwYW4+PHNw"
    "YW4gY2xhc3M9InBoYXNlLWxibCI+VmVyaWZpY2FuZG8gRE5TIGVuIHZpdm88L3NwYW4+PC9kaXY+"
    "CiAgICA8ZGl2IGNsYXNzPSJwaGFzZS1pdGVtIiBpZD0icGhhc2UtMyI+PHNwYW4gY2xhc3M9InBo"
    "YXNlLWRvdCI+PC9zcGFuPjxzcGFuIGNsYXNzPSJwaGFzZS1sYmwiPkluc3BlY2Npb25hbmRvIGN1"
    "ZXJwbzwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InBoYXNlLWl0ZW0iIGlkPSJwaGFzZS00"
    "Ij48c3BhbiBjbGFzcz0icGhhc2UtZG90Ij48L3NwYW4+PHNwYW4gY2xhc3M9InBoYXNlLWxibCI+"
    "Q2FsY3VsYW5kbyBzY29yZSBkZSByaWVzZ288L3NwYW4+PC9kaXY+CiAgPC9kaXY+CjwvZGl2PgoK"
    "PCEtLSDilIDilIAgUmVzdWx0cyDilIDilIAgLS0+CjxkaXYgaWQ9InJlc3VsdHMiPgoKICA8ZGl2"
    "IGNsYXNzPSJmaWxlLWJhciI+CiAgICA8ZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmaWxlLW5hbWUi"
    "IGlkPSJyZXMtZmlsZW5hbWUiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmaWxlLW1ldGEiIGlk"
    "PSJyZXMtbWV0YSI+PC9kaXY+CiAgICA8L2Rpdj4KICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6Zmxl"
    "eDtnYXA6OHB4Ij4KICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zbSIgaWQ9ImJ0bkV4cG9y"
    "dCI+4qyHIEV4cG9ydGFyIGluZm9ybWU8L2J1dHRvbj4KICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRu"
    "IGJ0bi1zbSIgaWQ9ImJ0blJlc2V0Ij7ihpAgTnVldm8gYW7DoWxpc2lzPC9idXR0b24+CiAgICA8"
    "L2Rpdj4KICA8L2Rpdj4KCiAgPGRpdiBpZD0id2Fybi1ib3gtd3JhcCI+PC9kaXY+CgogIDxkaXYg"
    "Y2xhc3M9ImF1dGgtYmFubmVyIj4KICAgIDxkaXYgY2xhc3M9ImJhbm5lci1mcm9tIj4KICAgICAg"
    "PGRpdiBjbGFzcz0iYmFubmVyLWZyb20tbWFpbiIgaWQ9ImJhbm5lci1mcm9tIj48L2Rpdj4KICAg"
    "ICAgPGRpdiBjbGFzcz0iYmFubmVyLWZyb20tc3ViIiAgaWQ9ImJhbm5lci1zdWIiPjwvZGl2Pgog"
    "ICAgPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJiYW5uZXItYXV0aHMiIGlkPSJiYW5uZXItYXV0aHMi"
    "PjwvZGl2PgogIDwvZGl2PgoKICA8ZGl2IGNsYXNzPSJ0YWJzIiBpZD0idGFicy1yb3ciPgogICAg"
    "PGRpdiBjbGFzcz0idGFiIGFjdGl2ZSIgZGF0YS10YWI9InJpZXNnbyI+Umllc2dvIDxzcGFuIGNs"
    "YXNzPSJ0YyIgaWQ9InRjLXJpc2siPuKAlDwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InRh"
    "YiIgZGF0YS10YWI9ImlkZW50aWRhZCI+SWRlbnRpZGFkIDxzcGFuIGNsYXNzPSJ0YyIgaWQ9InRj"
    "LWlkIj4wPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0idGFiIiBkYXRhLXRhYj0iYXV0ZW50"
    "aWNhY2lvbiI+QXV0ZW50aWNhY2nDs248L2Rpdj4KICAgIDxkaXYgY2xhc3M9InRhYiIgZGF0YS10"
    "YWI9ImRucyI+RE5TIDxzcGFuIGNsYXNzPSJ0YyIgaWQ9InRjLWRucyI+4oCUPC9zcGFuPjwvZGl2"
    "PgogICAgPGRpdiBjbGFzcz0idGFiIiBkYXRhLXRhYj0icnV0YSI+UnV0YSA8c3BhbiBjbGFzcz0i"
    "dGMiIGlkPSJ0Yy1ydXRhIj4wPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0idGFiIiBkYXRh"
    "LXRhYj0iY29udGVuaWRvIj5Db250ZW5pZG8gPHNwYW4gY2xhc3M9InRjIiBpZD0idGMtY29udCI+"
    "MDwvc3Bhbj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9InRhYiIgZGF0YS10YWI9InhoZWFkZXJzIj5Y"
    "LUhlYWRlcnMgPHNwYW4gY2xhc3M9InRjIiBpZD0idGMteGgiPjA8L3NwYW4+PC9kaXY+CiAgICA8"
    "ZGl2IGNsYXNzPSJ0YWIiIGRhdGEtdGFiPSJpbnRlbGlnZW5jaWEiPkludGVsaWdlbmNpYSA8c3Bh"
    "biBjbGFzcz0idGMiIGlkPSJ0Yy1pbnRlbCI+4oCUPC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFz"
    "cz0idGFiIiBkYXRhLXRhYj0icmF3Ij5SYXc8L2Rpdj4KICA8L2Rpdj4KCiAgPGRpdiBpZD0idGFi"
    "LXJpZXNnbyI+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIj4KICAgICAgPGRpdiBjbGFzcz0ic2Vj"
    "LXRpdGxlIj5QdW50dWFjacOzbiBkZSByaWVzZ288L2Rpdj4KICAgICAgPGRpdiBpZD0icmlzay1z"
    "Y29yZS1iYW5uZXIiPjwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIiBz"
    "dHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij4KICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5IYWxs"
    "YXpnb3MgZGUgc2VndXJpZGFkPC9kaXY+CiAgICAgIDxkaXYgaWQ9InJpc2stZmluZGluZ3MiPjwv"
    "ZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIiBzdHlsZT0ibWFyZ2luLXRv"
    "cDoxNHB4Ij4KICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5BbsOhbGlzaXMgZGVsIGN1ZXJw"
    "bzwvZGl2PgogICAgICA8ZGl2IGlkPSJib2R5LWFuYWx5c2lzIj48L2Rpdj4KICAgIDwvZGl2Pgog"
    "IDwvZGl2PgoKICA8ZGl2IGlkPSJ0YWItaWRlbnRpZGFkIj4KICAgIDxkaXYgY2xhc3M9InNlY3Rp"
    "b24iPgogICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiPklkZW50aWZpY2FjacOzbiBkZWwgbWVu"
    "c2FqZTwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJjYXJkcy1ncmlkIiBpZD0iaWQtY2FyZHMiPjwv"
    "ZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJhbGVydC1yZXBseXRvIj48L2Rpdj4KICA8L2Rp"
    "dj4KCiAgPGRpdiBpZD0idGFiLWF1dGVudGljYWNpb24iIHN0eWxlPSJkaXNwbGF5Om5vbmUiPgog"
    "ICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+UmVz"
    "dWx0YWRvIGRlIGF1dGVudGljYWNpw7NuPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImF1dGgtZ3Jp"
    "ZCIgaWQ9ImF1dGgtZ3JpZCI+PC9kaXY+CiAgICA8L2Rpdj4KICAgIDxkaXYgY2xhc3M9InNlY3Rp"
    "b24iPgogICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiPkRldGFsbGU8L2Rpdj4KICAgICAgPHRh"
    "YmxlIGNsYXNzPSJkdGFibGUiIGlkPSJhdXRoLWRldGFpbCI+PC90YWJsZT4KICAgIDwvZGl2Pgog"
    "IDwvZGl2PgoKICA8ZGl2IGlkPSJ0YWItZG5zIiBzdHlsZT0iZGlzcGxheTpub25lIj4KICAgIDxk"
    "aXYgY2xhc3M9InNlY3Rpb24iPgogICAgICA8ZGl2IGNsYXNzPSJzZWMtdGl0bGUiPlZlcmlmaWNh"
    "Y2nDs24gRE5TIGVuIHZpdm8gZGVsIGRvbWluaW8gcmVtaXRlbnRlPC9kaXY+CiAgICAgIDxkaXYg"
    "aWQ9ImRucy1wYW5lbCI+PC9kaXY+CiAgICA8ZGl2IGlkPSJhdXRoLWFsaWdubWVudCI+PC9kaXY+"
    "CiAgICA8L2Rpdj4KICA8L2Rpdj4KCiAgPGRpdiBpZD0idGFiLXJ1dGEiIHN0eWxlPSJkaXNwbGF5"
    "Om5vbmUiPgogICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10"
    "aXRsZSI+U2FsdG9zIGRlIGVudHJlZ2EgKFJlY2VpdmVkKTwvZGl2PgogICAgICA8ZGl2IGlkPSJo"
    "b3BzLWxpc3QiPjwvZGl2PgogICAgPC9kaXY+CiAgPC9kaXY+CgogIDxkaXYgaWQ9InRhYi1jb250"
    "ZW5pZG8iIHN0eWxlPSJkaXNwbGF5Om5vbmUiPgogICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAg"
    "ICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+QWRqdW50b3M8L2Rpdj4KICAgICAgPGRpdiBpZD0i"
    "YXR0YWNoLWxpc3QiPjwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uIiBz"
    "dHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij4KICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5VUkxz"
    "IGV4dHJhw61kYXMgZGVsIGN1ZXJwbzwvZGl2PgogICAgICA8ZGl2IGlkPSJ1cmwtbGlzdCI+PC9k"
    "aXY+CiAgICA8L2Rpdj4KICA8L2Rpdj4KCiAgPGRpdiBpZD0idGFiLXhoZWFkZXJzIiBzdHlsZT0i"
    "ZGlzcGxheTpub25lIj4KICAgIDxkaXYgY2xhc3M9InNlY3Rpb24iPgogICAgICA8ZGl2IGNsYXNz"
    "PSJzZWMtdGl0bGUiPkNhYmVjZXJhcyBkZSBzZWd1cmlkYWQgcmVsZXZhbnRlczwvZGl2PgogICAg"
    "ICA8dGFibGUgY2xhc3M9ImR0YWJsZSIgaWQ9InhoLXRhYmxlIj48L3RhYmxlPgogICAgPC9kaXY+"
    "CiAgPC9kaXY+CgogIDxkaXYgaWQ9InRhYi1pbnRlbGlnZW5jaWEiIHN0eWxlPSJkaXNwbGF5Om5v"
    "bmUiPgogICAgPGRpdiBpZD0iaW50ZWwtbG9hZGluZyIgc3R5bGU9InRleHQtYWxpZ246Y2VudGVy"
    "O3BhZGRpbmc6NDBweCAwO2NvbG9yOnZhcigtLXRleHQyKTtkaXNwbGF5Om5vbmUiPgogICAgICA8"
    "ZGl2IGNsYXNzPSJsb2FkZXItcmluZyIgc3R5bGU9Im1hcmdpbjowIGF1dG8gMTJweCI+PC9kaXY+"
    "CiAgICAgIDxkaXYgc3R5bGU9ImZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxM3B4"
    "IiBpZD0iaW50ZWwtbG9hZGluZy1tc2ciPkNvbnN1bHRhbmRvIEFQSXMgZXh0ZXJuYXMuLi48L2Rp"
    "dj4KICAgIDwvZGl2PgogICAgPGRpdiBpZD0iaW50ZWwtbm8tY29uZmlnIiBzdHlsZT0iZGlzcGxh"
    "eTpub25lIj4KICAgICAgPGRpdiBjbGFzcz0id2Fybi1ib3giPgogICAgICAgIDxkaXYgY2xhc3M9"
    "Indhcm4taWNvbiI+4pqZPC9kaXY+CiAgICAgICAgPGRpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9"
    "Indhcm4tdGl0bGUiPkFQSXMgbm8gY29uZmlndXJhZGFzPC9kaXY+CiAgICAgICAgICA8ZGl2IGNs"
    "YXNzPSJ3YXJuLWJvZHkiPkNvbmZpZ3VyYSBhbCBtZW5vcyB1bmEgQVBJIGtleSBwYXJhIGFjdGl2"
    "YXIgZWwgYW7DoWxpc2lzIGRlIGludGVsaWdlbmNpYSBkZSBhbWVuYXphcy4gCiAgICAgICAgICBJ"
    "UEluZm8gZSBpbmZvcm1hY2nDs24gV0hPSVMgZXN0w6FuIGRpc3BvbmlibGVzIHNpbiBrZXkuPC9k"
    "aXY+CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJp"
    "bnRlbC1jb250ZW50IiBzdHlsZT0iZGlzcGxheTpub25lIj4KICAgICAgPGRpdiBjbGFzcz0ic2Vj"
    "dGlvbiI+CiAgICAgICAgPGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5JUHMgYW5hbGl6YWRhczwvZGl2"
    "PgogICAgICAgIDxkaXYgaWQ9ImludGVsLWlwcyI+PC9kaXY+CiAgICAgIDwvZGl2PgogICAgICA8"
    "ZGl2IGNsYXNzPSJzZWN0aW9uIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij4KICAgICAgICA8ZGl2"
    "IGNsYXNzPSJzZWMtdGl0bGUiPlVSTHMgYW5hbGl6YWRhczwvZGl2PgogICAgICAgIDxkaXYgaWQ9"
    "ImludGVsLXVybHMiPjwvZGl2PgogICAgICA8L2Rpdj4KICAgIDwvZGl2PgogICAgPGRpdiBpZD0i"
    "aW50ZWwtY29uZmlnLXBhbmVsIj4KICAgICAgPGRpdiBjbGFzcz0ic2VjdGlvbiI+CiAgICAgICAg"
    "PGRpdiBjbGFzcz0ic2VjLXRpdGxlIj5Db25maWd1cmFjacOzbiBkZSBBUElzPC9kaXY+CiAgICAg"
    "ICAgPGRpdiBzdHlsZT0iYmFja2dyb3VuZDp2YXIoLS1iZzIpO2JvcmRlcjoxcHggc29saWQgdmFy"
    "KC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoyMHB4IDIycHgiPgogICAgICAg"
    "ICAgPGRpdiBzdHlsZT0iZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZy"
    "O2dhcDoxNHB4IDIwcHgiPgogICAgICAgICAgICA8ZGl2PgogICAgICAgICAgICAgIDxkaXYgc3R5"
    "bGU9ImZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTttYXJnaW4tYm90dG9tOjVweCI+"
    "CiAgICAgICAgICAgICAgICBWaXJ1c1RvdGFsIEFQSSBLZXkKICAgICAgICAgICAgICAgIDxhIGhy"
    "ZWY9Imh0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL2d1aS9qb2luLXVzIiB0YXJnZXQ9Il9ibGFu"
    "ayIgCiAgICAgICAgICAgICAgICAgICBzdHlsZT0iY29sb3I6dmFyKC0tYWNjZW50KTtmb250LXNp"
    "emU6MTFweDttYXJnaW4tbGVmdDo2cHgiPm9idGVuZXIgZ3JhdGlzIOKGkjwvYT4KICAgICAgICAg"
    "ICAgICA8L2Rpdj4KICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0icGFzc3dvcmQiIGlkPSJjZmct"
    "dnQta2V5IiBwbGFjZWhvbGRlcj0iUGVnYSB0dSBBUEkga2V5IGFxdcOtIgogICAgICAgICAgICAg"
    "ICAgc3R5bGU9IndpZHRoOjEwMCU7YmFja2dyb3VuZDp2YXIoLS1iZzMpO2JvcmRlcjoxcHggc29s"
    "aWQgdmFyKC0tYm9yZGVyMik7CiAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyLXJhZGl1czo2"
    "cHg7cGFkZGluZzo4cHggMTJweDtjb2xvcjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTp2YXIoLS1t"
    "b25vKTsKICAgICAgICAgICAgICAgICAgICAgICBmb250LXNpemU6MTJweDtvdXRsaW5lOm5vbmUi"
    "PgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLXRl"
    "eHQzKTttYXJnaW4tdG9wOjRweCI+VVJMcyArIElQcyArIGhhc2hlcyDCtyA1MDAgcmVxL2TDrWEg"
    "ZnJlZTwvZGl2PgogICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgPGRpdj4KICAgICAgICAg"
    "ICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bWFyZ2lu"
    "LWJvdHRvbTo1cHgiPgogICAgICAgICAgICAgICAgQWJ1c2VJUERCIEFQSSBLZXkKICAgICAgICAg"
    "ICAgICAgIDxhIGhyZWY9Imh0dHBzOi8vd3d3LmFidXNlaXBkYi5jb20vcmVnaXN0ZXIiIHRhcmdl"
    "dD0iX2JsYW5rIgogICAgICAgICAgICAgICAgICAgc3R5bGU9ImNvbG9yOnZhcigtLWFjY2VudCk7"
    "Zm9udC1zaXplOjExcHg7bWFyZ2luLWxlZnQ6NnB4Ij5vYnRlbmVyIGdyYXRpcyDihpI8L2E+CiAg"
    "ICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgPGlucHV0IHR5cGU9InBhc3N3b3JkIiBp"
    "ZD0iY2ZnLWFidXNlLWtleSIgcGxhY2Vob2xkZXI9IlBlZ2EgdHUgQVBJIGtleSBhcXXDrSIKICAg"
    "ICAgICAgICAgICAgIHN0eWxlPSJ3aWR0aDoxMDAlO2JhY2tncm91bmQ6dmFyKC0tYmczKTtib3Jk"
    "ZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcjIpOwogICAgICAgICAgICAgICAgICAgICAgIGJvcmRl"
    "ci1yYWRpdXM6NnB4O3BhZGRpbmc6OHB4IDEycHg7Y29sb3I6dmFyKC0tdGV4dCk7Zm9udC1mYW1p"
    "bHk6dmFyKC0tbW9ubyk7CiAgICAgICAgICAgICAgICAgICAgICAgZm9udC1zaXplOjEycHg7b3V0"
    "bGluZTpub25lIj4KICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6MTFweDtjb2xv"
    "cjp2YXIoLS10ZXh0Myk7bWFyZ2luLXRvcDo0cHgiPlJlcHV0YWNpw7NuIElQcyDCtyAxMDAwIHJl"
    "cS9kw61hIGZyZWU8L2Rpdj4KICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDxkaXY+CiAg"
    "ICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDIp"
    "O21hcmdpbi1ib3R0b206NXB4Ij4KICAgICAgICAgICAgICAgIElQSW5mbyBUb2tlbgogICAgICAg"
    "ICAgICAgICAgPGEgaHJlZj0iaHR0cHM6Ly9pcGluZm8uaW8vc2lnbnVwIiB0YXJnZXQ9Il9ibGFu"
    "ayIKICAgICAgICAgICAgICAgICAgIHN0eWxlPSJjb2xvcjp2YXIoLS1hY2NlbnQpO2ZvbnQtc2l6"
    "ZToxMXB4O21hcmdpbi1sZWZ0OjZweCI+b2J0ZW5lciBncmF0aXMg4oaSPC9hPgogICAgICAgICAg"
    "ICAgIDwvZGl2PgogICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJwYXNzd29yZCIgaWQ9ImNmZy1p"
    "cGluZm8tdG9rZW4iIHBsYWNlaG9sZGVyPSJPcGNpb25hbCDigJQgNTBrIHJlcS9tZXMgc2luIHRv"
    "a2VuIgogICAgICAgICAgICAgICAgc3R5bGU9IndpZHRoOjEwMCU7YmFja2dyb3VuZDp2YXIoLS1i"
    "ZzMpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyMik7CiAgICAgICAgICAgICAgICAgICAg"
    "ICAgYm9yZGVyLXJhZGl1czo2cHg7cGFkZGluZzo4cHggMTJweDtjb2xvcjp2YXIoLS10ZXh0KTtm"
    "b250LWZhbWlseTp2YXIoLS1tb25vKTsKICAgICAgICAgICAgICAgICAgICAgICBmb250LXNpemU6"
    "MTJweDtvdXRsaW5lOm5vbmUiPgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTox"
    "MXB4O2NvbG9yOnZhcigtLXRleHQzKTttYXJnaW4tdG9wOjRweCI+R2VvbG9jYWxpemFjacOzbiBJ"
    "UHMgwrcgb3BjaW9uYWw8L2Rpdj4KICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDxkaXYg"
    "c3R5bGU9ImRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpmbGV4LWVuZDtwYWRkaW5nLWJvdHRvbTo0"
    "cHgiPgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9IndpZHRoOjEwMCUiPgogICAgICAgICAgICAg"
    "ICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDIpO21hcmdpbi1i"
    "b3R0b206NXB4Ij5TaW4ga2V5IG5lY2VzYXJpYTwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBz"
    "dHlsZT0iZm9udC1zaXplOjEycHg7Y29sb3I6dmFyKC0tdGV4dDMpO2xpbmUtaGVpZ2h0OjEuNyI+"
    "CiAgICAgICAgICAgICAgICAgIOKckyBJUEluZm8gKDUwayByZXEvbWVzKTxicj4KICAgICAgICAg"
    "ICAgICAgICAg4pyTIFdIT0lTIC8gUkRBUCAoaWxpbWl0YWRvKQogICAgICAgICAgICAgICAgPC9k"
    "aXY+CiAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgPC9k"
    "aXY+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJtYXJnaW4tdG9wOjE2cHg7ZGlzcGxheTpmbGV4O2dh"
    "cDoxMHB4O2FsaWduLWl0ZW1zOmNlbnRlciI+CiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0"
    "biBidG4tcHJpbWFyeSIgaWQ9ImJ0bi1zYXZlLWNmZyI+R3VhcmRhciBjb25maWd1cmFjacOzbjwv"
    "YnV0dG9uPgogICAgICAgICAgICA8c3BhbiBpZD0iY2ZnLXN0YXR1cyIgc3R5bGU9ImZvbnQtc2l6"
    "ZToxMnB4O2NvbG9yOnZhcigtLXRleHQzKSI+PC9zcGFuPgogICAgICAgICAgPC9kaXY+CiAgICAg"
    "ICAgICA8ZGl2IHN0eWxlPSJtYXJnaW4tdG9wOjEwcHg7cGFkZGluZzoxMHB4IDE0cHg7YmFja2dy"
    "b3VuZDpyZ2JhKDU5LDEzMCwyNDYsLjA2KTsKICAgICAgICAgICAgICAgICAgICAgIGJvcmRlcjox"
    "cHggc29saWQgcmdiYSg1OSwxMzAsMjQ2LC4xNSk7Ym9yZGVyLXJhZGl1czo2cHg7CiAgICAgICAg"
    "ICAgICAgICAgICAgICBmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bGluZS1oZWln"
    "aHQ6MS42Ij4KICAgICAgICAgICAgTGFzIGtleXMgc2UgZ3VhcmRhbiBlbiA8Y29kZSBzdHlsZT0i"
    "Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Y29sb3I6dmFyKC0tY3lhbikiPm1haWxldmFsLmNmZzwv"
    "Y29kZT4gCiAgICAgICAgICAgIGp1bnRvIGFsIHNjcmlwdC4gTm8gc2UgZW52w61hbiBhIG5pbmfD"
    "um4gc2Vydmlkb3IgZXh0ZXJubyBzYWx2byBhIGxhcyBBUElzIGNvbmZpZ3VyYWRhcy4KICAgICAg"
    "ICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2"
    "PgoKICAgIDxkaXYgaWQ9InRhYi1yYXciIHN0eWxlPSJkaXNwbGF5Om5vbmUiPgogICAgPGRpdiBj"
    "bGFzcz0ic2VjdGlvbiI+CiAgICAgIDxkaXYgY2xhc3M9InNlYy10aXRsZSI+Q2FiZWNlcmFzIGNv"
    "bXBsZXRhcyAocmF3KTwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJyYXctYm94IiBpZD0icmF3LWJv"
    "eCI+PC9kaXY+CiAgICA8L2Rpdj4KICA8L2Rpdj4KCjwvZGl2PjwhLS0gL3Jlc3VsdHMgLS0+Cjwv"
    "ZGl2PjwhLS0gL3dyYXAgLS0+Cgo8c2NyaXB0PgondXNlIHN0cmljdCc7CgovLyDilIDilIAgSGVs"
    "cGVycyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIAKZnVuY3Rpb24gZXNjKHMpIHsKICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDog"
    "cykKICAgIC5yZXBsYWNlKC8mL2csJyZhbXA7JykucmVwbGFjZSgvPC9nLCcmbHQ7JykucmVwbGFj"
    "ZSgvPi9nLCcmZ3Q7Jyk7Cn0KCmZ1bmN0aW9uIGVsKGlkKSB7CiAgY29uc3QgZSA9IGRvY3VtZW50"
    "LmdldEVsZW1lbnRCeUlkKGlkKTsKICBpZiAoIWUpIGNvbnNvbGUud2FybignZWxlbWVudG8gbm8g"
    "ZW5jb250cmFkbzonLCBpZCk7CiAgcmV0dXJuIGU7Cn0KCmZ1bmN0aW9uIGF1dGhCYWRnZShyZXN1"
    "bHQpIHsKICBjb25zdCByID0gKHJlc3VsdCB8fCAnbm9uZScpLnRvTG93ZXJDYXNlKCk7CiAgaWYg"
    "KHIgPT09ICdwYXNzJyB8fCByID09PSAnYmVzdGd1ZXNzcGFzcycpIHJldHVybiBgPHNwYW4gY2xh"
    "c3M9ImJhZGdlIGItcGFzcyI+UEFTUzwvc3Bhbj5gOwogIGlmIChyID09PSAncHJlc2VudF91bnZl"
    "cmlmaWVkJykgICAgICAgICAgICAgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi13YXJuIj5Q"
    "UkVTRU5URTwvc3Bhbj5gOwogIGlmIChyID09PSAnc29mdGZhaWwnIHx8IHIgPT09ICduZXV0cmFs"
    "JykgICAgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi13YXJuIj4ke3IudG9VcHBlckNhc2Uo"
    "KX08L3NwYW4+YDsKICBpZiAociA9PT0gJ25vbmUnKSAgICAgICAgICAgICAgICAgICAgICAgICAg"
    "IHJldHVybiBgPHNwYW4gY2xhc3M9ImJhZGdlIGItbm9uZSI+Tk9ORTwvc3Bhbj5gOwogIHJldHVy"
    "biBgPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+JHtyLnRvVXBwZXJDYXNlKCl9PC9zcGFuPmA7"
    "Cn0KCmZ1bmN0aW9uIGF1dGhDYXJkQ29sb3IocmVzdWx0KSB7CiAgY29uc3QgciA9IChyZXN1bHQg"
    "fHwgJ25vbmUnKS50b0xvd2VyQ2FzZSgpOwogIGlmIChyID09PSAncGFzcycgfHwgciA9PT0gJ2Jl"
    "c3RndWVzc3Bhc3MnKSAgcmV0dXJuICdyZ2JhKDM0LDE5Nyw5NCwuNCknOwogIGlmIChyID09PSAn"
    "c29mdGZhaWwnIHx8IHIgPT09ICduZXV0cmFsJyB8fCByID09PSAncHJlc2VudF91bnZlcmlmaWVk"
    "JykgcmV0dXJuICdyZ2JhKDI0NSwxNTgsMTEsLjM1KSc7CiAgaWYgKHIgPT09ICdub25lJykgICAg"
    "ICAgICAgICAgICAgICAgICAgICAgICByZXR1cm4gJ3ZhcigtLWJvcmRlciknOwogIHJldHVybiAn"
    "cmdiYSgyMzksNjgsNjgsLjQpJzsKfQoKZnVuY3Rpb24gYXV0aENhcmRDb2xvcjIocmVzdWx0KSB7"
    "CiAgY29uc3QgciA9IChyZXN1bHQgfHwgJ25vbmUnKS50b0xvd2VyQ2FzZSgpOwogIGlmIChyID09"
    "PSAncGFzcycgfHwgciA9PT0gJ2Jlc3RndWVzc3Bhc3MnKSAgcmV0dXJuICd2YXIoLS1ncmVlbikn"
    "OwogIGlmIChyID09PSAnc29mdGZhaWwnIHx8IHIgPT09ICduZXV0cmFsJyB8fCByID09PSAncHJl"
    "c2VudF91bnZlcmlmaWVkJykgcmV0dXJuICd2YXIoLS1hbWJlciknOwogIGlmIChyID09PSAnbm9u"
    "ZScpICAgICAgICAgICAgICAgICAgICAgICAgICAgcmV0dXJuICd2YXIoLS10ZXh0MyknOwogIHJl"
    "dHVybiAndmFyKC0tcmVkKSc7Cn0KCmZ1bmN0aW9uIGRlbGF5Rm10KHMpIHsKICBpZiAocyA9PSBu"
    "dWxsKSByZXR1cm4gJyc7CiAgaWYgKHMgPCAwKSAgICByZXR1cm4gYDxzcGFuIGNsYXNzPSJiYWRn"
    "ZSBiLWZhaWwiPuKaoCAke3N9czwvc3Bhbj5gOwogIGlmIChzIDwgNjApICAgcmV0dXJuIGA8c3Bh"
    "biBjbGFzcz0iYmFkZ2UgYi1ub25lIj4rJHtzfXM8L3NwYW4+YDsKICBpZiAocyA8IDM2MDApIHJl"
    "dHVybiBgPHNwYW4gY2xhc3M9ImJhZGdlIGItbm9uZSI+KyR7TWF0aC5yb3VuZChzLzYwKX1tPC9z"
    "cGFuPmA7CiAgcmV0dXJuIGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25lIj4rJHtNYXRoLnJvdW5k"
    "KHMvMzYwMCl9aDwvc3Bhbj5gOwp9CgovLyDilIDilIAgVGFiIHN3aXRjaGluZyDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQo"
    "J3RhYnMtcm93JykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBmdW5jdGlvbihlKSB7CiAgY29u"
    "c3QgdGFiID0gZS50YXJnZXQuY2xvc2VzdCgnW2RhdGEtdGFiXScpOwogIGlmICghdGFiKSByZXR1"
    "cm47CiAgY29uc3QgbmFtZSA9IHRhYi5kYXRhc2V0LnRhYjsKICBbJ3JpZXNnbycsJ2lkZW50aWRh"
    "ZCcsJ2F1dGVudGljYWNpb24nLCdkbnMnLCdydXRhJywnY29udGVuaWRvJywneGhlYWRlcnMnLCdp"
    "bnRlbGlnZW5jaWEnLCdyYXcnXS5mb3JFYWNoKHQgPT4gewogICAgY29uc3QgcGFuZWwgPSBkb2N1"
    "bWVudC5nZXRFbGVtZW50QnlJZCgndGFiLScgKyB0KTsKICAgIGlmIChwYW5lbCkgcGFuZWwuc3R5"
    "bGUuZGlzcGxheSA9IHQgPT09IG5hbWUgPyAnYmxvY2snIDogJ25vbmUnOwogIH0pOwogIGRvY3Vt"
    "ZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJy50YWInKS5mb3JFYWNoKHQgPT4gdC5jbGFzc0xpc3QudG9n"
    "Z2xlKCdhY3RpdmUnLCB0LmRhdGFzZXQudGFiID09PSBuYW1lKSk7Cn0pOwoKLy8g4pSA4pSAIEFQ"
    "SSBoZWFsdGgg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
    "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
    "4pSACihhc3luYyBmdW5jdGlvbiBjaGVja0FwaSgpIHsKICB0cnkgewogICAgY29uc3QgciA9IGF3"
    "YWl0IGZldGNoKCcvYXBpL2hlYWx0aCcsIHsgc2lnbmFsOiBBYm9ydFNpZ25hbC50aW1lb3V0KDMw"
    "MDApIH0pOwogICAgaWYgKHIub2spIHsKICAgICAgZWwoJ2FwaS1kb3QnKS5jbGFzc05hbWUgPSAn"
    "YXBpLWRvdCBvayc7CiAgICAgIGVsKCdhcGktbGJsJykudGV4dENvbnRlbnQgPSAnQVBJIGFjdGl2"
    "YSc7CiAgICB9IGVsc2UgeyB0aHJvdyBuZXcgRXJyb3IoKTsgfQogIH0gY2F0Y2ggewogICAgZWwo"
    "J2FwaS1kb3QnKS5jbGFzc05hbWUgPSAnYXBpLWRvdCBlcnInOwogICAgZWwoJ2FwaS1sYmwnKS50"
    "ZXh0Q29udGVudCA9ICdBUEkgbm8gZGlzcG9uaWJsZSc7CiAgfQp9KSgpOwoKLy8g4pSA4pSAIFVw"
    "bG9hZCBjb250cm9scyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKY29uc3Qg"
    "ZHogPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZHJvcFpvbmUnKTsKZHouYWRkRXZlbnRMaXN0"
    "ZW5lcignY2xpY2snLCAoKSA9PiBlbCgnZmlsZUlucHV0JykuY2xpY2soKSk7CmR6LmFkZEV2ZW50"
    "TGlzdGVuZXIoJ2RyYWdvdmVyJywgZSA9PiB7IGUucHJldmVudERlZmF1bHQoKTsgZHouY2xhc3NM"
    "aXN0LmFkZCgnZHJhZycpOyB9KTsKZHouYWRkRXZlbnRMaXN0ZW5lcignZHJhZ2xlYXZlJywgKCkg"
    "PT4gZHouY2xhc3NMaXN0LnJlbW92ZSgnZHJhZycpKTsKZHouYWRkRXZlbnRMaXN0ZW5lcignZHJv"
    "cCcsIGUgPT4gewogIGUucHJldmVudERlZmF1bHQoKTsgZHouY2xhc3NMaXN0LnJlbW92ZSgnZHJh"
    "ZycpOwogIGlmIChlLmRhdGFUcmFuc2Zlci5maWxlc1swXSkgdXBsb2FkKGUuZGF0YVRyYW5zZmVy"
    "LmZpbGVzWzBdKTsKfSk7CmRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmaWxlSW5wdXQnKS5hZGRF"
    "dmVudExpc3RlbmVyKCdjaGFuZ2UnLCBlID0+IHsKICBpZiAoZS50YXJnZXQuZmlsZXNbMF0pIHVw"
    "bG9hZChlLnRhcmdldC5maWxlc1swXSk7Cn0pOwpkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYnRu"
    "U2VsZWN0JykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCAoKSA9PiBlbCgnZmlsZUlucHV0Jyku"
    "Y2xpY2soKSk7CmRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdidG5SZXNldCcpLmFkZEV2ZW50TGlz"
    "dGVuZXIoJ2NsaWNrJywgcmVzZXRBcHApOwoKCmZ1bmN0aW9uIHJlc2V0QXBwKCkgewogIGVsKCd1"
    "cGxvYWQtc2VjdGlvbicpLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogIGVsKCdyZXN1bHRzJyku"
    "c3R5bGUuZGlzcGxheSA9ICdub25lJzsKICBlbCgnbG9hZGluZycpLnN0eWxlLmRpc3BsYXkgPSAn"
    "bm9uZSc7CiAgZWwoJ3VwbG9hZC1lcnJvcicpLmlubmVySFRNTCA9ICcnOwogIGVsKCdmaWxlSW5w"
    "dXQnKS52YWx1ZSA9ICcnOwogIF9yZXNldFBoYXNlcygpOwp9CgpmdW5jdGlvbiBfcnVuUGhhc2Vz"
    "KHRvdGFsTXMpIHsKICBjb25zdCBwaGFzZXMgPSBbMCwxLDIsMyw0XTsKICBjb25zdCBkZWxheXMg"
    "PSBbMCwgdG90YWxNcyowLjE1LCB0b3RhbE1zKjAuMzUsIHRvdGFsTXMqMC41NSwgdG90YWxNcyow"
    "LjgwXTsKICBwaGFzZXMuZm9yRWFjaCgoaSwgaWR4KSA9PiB7CiAgICBzZXRUaW1lb3V0KCgpID0+"
    "IHsKICAgICAgLy8gTWFyY2FyIGFudGVyaW9yIGNvbW8gZG9uZQogICAgICBpZiAoaWR4ID4gMCkg"
    "ewogICAgICAgIGNvbnN0IHByZXYgPSBlbCgncGhhc2UtJyArIHBoYXNlc1tpZHgtMV0pOwogICAg"
    "ICAgIGlmIChwcmV2KSB7IHByZXYuY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7IHByZXYuY2xh"
    "c3NMaXN0LmFkZCgnZG9uZScpOwogICAgICAgICAgcHJldi5xdWVyeVNlbGVjdG9yKCcucGhhc2Ut"
    "bGJsJykudGV4dENvbnRlbnQgPSAn4pyTICcgKyBwcmV2LnF1ZXJ5U2VsZWN0b3IoJy5waGFzZS1s"
    "YmwnKS50ZXh0Q29udGVudC5yZXBsYWNlKCfinJMgJywnJyk7IH0KICAgICAgfQogICAgICBjb25z"
    "dCBjdXIgPSBlbCgncGhhc2UtJyArIGkpOwogICAgICBpZiAoY3VyKSBjdXIuY2xhc3NMaXN0LmFk"
    "ZCgnYWN0aXZlJyk7CiAgICB9LCBkZWxheXNbaWR4XSk7CiAgfSk7Cn0KCmZ1bmN0aW9uIF9maW5p"
    "c2hQaGFzZXMoKSB7CiAgWzAsMSwyLDMsNF0uZm9yRWFjaChpID0+IHsKICAgIGNvbnN0IGVsMiA9"
    "IGVsKCdwaGFzZS0nICsgaSk7CiAgICBpZiAoZWwyKSB7IGVsMi5jbGFzc0xpc3QucmVtb3ZlKCdh"
    "Y3RpdmUnKTsgZWwyLmNsYXNzTGlzdC5hZGQoJ2RvbmUnKTsgfQogIH0pOwp9CgpmdW5jdGlvbiBf"
    "cmVzZXRQaGFzZXMoKSB7CiAgWzAsMSwyLDMsNF0uZm9yRWFjaChpID0+IHsKICAgIGNvbnN0IGVs"
    "MiA9IGVsKCdwaGFzZS0nICsgaSk7CiAgICBpZiAoZWwyKSB7IGVsMi5jbGFzc0xpc3QucmVtb3Zl"
    "KCdhY3RpdmUnLCdkb25lJyk7IH0KICB9KTsKfQoKYXN5bmMgZnVuY3Rpb24gdXBsb2FkKGZpbGUp"
    "IHsKICBlbCgndXBsb2FkLXNlY3Rpb24nKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogIGVsKCds"
    "b2FkaW5nJykuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgZWwoJ2xvYWRpbmctbXNnJykudGV4"
    "dENvbnRlbnQgPSAnQW5hbGl6YW5kbyAnICsgZmlsZS5uYW1lICsgJy4uLic7CiAgZWwoJ3Jlc3Vs"
    "dHMnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogIF9yZXNldFBoYXNlcygpOwogIF9ydW5QaGFz"
    "ZXMoNDAwMCk7IC8vIGVzdGltYWNpw7NuIGRlIDRzCgogIGNvbnN0IGZkID0gbmV3IEZvcm1EYXRh"
    "KCk7CiAgZmQuYXBwZW5kKCdmaWxlJywgZmlsZSk7CgogIGxldCBkYXRhOwogIHRyeSB7CiAgICBj"
    "b25zdCByZXMgPSBhd2FpdCBmZXRjaCgnL2FwaS9hbmFseXplJywgeyBtZXRob2Q6ICdQT1NUJywg"
    "Ym9keTogZmQgfSk7CiAgICBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKICAgIF9maW5pc2hQaGFz"
    "ZXMoKTsKICAgIGlmICghcmVzLm9rKSB0aHJvdyBuZXcgRXJyb3IoZGF0YS5kZXRhaWwgfHwgJ0Vy"
    "cm9yIEhUVFAgJyArIHJlcy5zdGF0dXMpOwogIH0gY2F0Y2goZSkgewogICAgZWwoJ2xvYWRpbmcn"
    "KS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogICAgZWwoJ3VwbG9hZC1zZWN0aW9uJykuc3R5bGUu"
    "ZGlzcGxheSA9ICdibG9jayc7CiAgICBfcmVzZXRQaGFzZXMoKTsKICAgIC8vIE1lbnNhamUgZGUg"
    "ZXJyb3IgYW1pZ2FibGUKICAgIGxldCBlcnJNc2cgPSBlLm1lc3NhZ2UgfHwgJ0Vycm9yIGRlc2Nv"
    "bm9jaWRvJzsKICAgIGxldCBlcnJIaW50ID0gJyc7CiAgICBpZiAoZXJyTXNnLmluY2x1ZGVzKCdm"
    "ZXRjaCcpIHx8IGVyck1zZy5pbmNsdWRlcygnRmFpbGVkJykpIHsKICAgICAgZXJyTXNnID0gJ05v"
    "IHNlIHB1ZG8gY29uZWN0YXIgY29uIGVsIHNlcnZpZG9yJzsKICAgICAgZXJySGludCA9ICdDb21w"
    "cnVlYmEgcXVlIG1haWxldmFsLnB5IGVzdMOhIGVuIGVqZWN1Y2nDs24gZW4gZWwgcHVlcnRvIGNv"
    "cnJlY3RvLic7CiAgICB9IGVsc2UgaWYgKGVyck1zZy5pbmNsdWRlcygnQ29udGVudC1MZW5ndGgn"
    "KSB8fCBlcnJNc2cuaW5jbHVkZXMoJ211bHRpcGFydCcpKSB7CiAgICAgIGVyck1zZyA9ICdFcnJv"
    "ciBhbCBlbnZpYXIgZWwgZmljaGVybyc7CiAgICAgIGVyckhpbnQgPSAnSW50w6ludGFsbyBkZSBu"
    "dWV2byBvIGNvbXBydWViYSBxdWUgZWwgZmljaGVybyBubyBlc3TDoSBkYcOxYWRvLic7CiAgICB9"
    "IGVsc2UgaWYgKGVyck1zZy50b0xvd2VyQ2FzZSgpLmluY2x1ZGVzKCdtc2cnKSB8fCBlcnJNc2cu"
    "aW5jbHVkZXMoJ2V4dHJhY3QnKSkgewogICAgICBlcnJNc2cgPSAnRXJyb3IgYWwgcHJvY2VzYXIg"
    "ZWwgZmljaGVybyAubXNnJzsKICAgICAgZXJySGludCA9ICdBc2Vnw7pyYXRlIGRlIHF1ZSBleHRy"
    "YWN0LW1zZyBlc3TDoSBpbnN0YWxhZG86IHBpcCBpbnN0YWxsIGV4dHJhY3QtbXNnJzsKICAgIH0K"
    "ICAgIGVsKCd1cGxvYWQtZXJyb3InKS5pbm5lckhUTUwgPQogICAgICAnPGRpdiBjbGFzcz0iZXJy"
    "b3ItYm94Ij4nICsKICAgICAgICAnPGRpdiBzdHlsZT0iZm9udC13ZWlnaHQ6NTAwO21hcmdpbi1i"
    "b3R0b206NHB4Ij7imqAgJyArIGVzYyhlcnJNc2cpICsgJzwvZGl2PicgKwogICAgICAgIChlcnJI"
    "aW50ID8gJzxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLXRleHQyKTttYXJn"
    "aW4tdG9wOjRweCI+JyArIGVzYyhlcnJIaW50KSArICc8L2Rpdj4nIDogJycpICsKICAgICAgICAn"
    "PGRpdiBzdHlsZT0iZm9udC1zaXplOjExcHg7Y29sb3I6dmFyKC0tdGV4dDMpO21hcmdpbi10b3A6"
    "NnB4O2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pIj4nICsgZXNjKGUubWVzc2FnZSkgKyAnPC9kaXY+"
    "JyArCiAgICAgICc8L2Rpdj4nOwogICAgcmV0dXJuOwogIH0KCiAgZWwoJ2xvYWRpbmcnKS5zdHls"
    "ZS5kaXNwbGF5ID0gJ25vbmUnOwogIGVsKCdyZXN1bHRzJykuc3R5bGUuZGlzcGxheSA9ICdibG9j"
    "ayc7CgogIHRyeSB7CiAgICByZW5kZXIoZGF0YSk7CiAgfSBjYXRjaChlKSB7CiAgICBjb25zb2xl"
    "LmVycm9yKCdFcnJvciBlbiByZW5kZXIoKTonLCBlKTsKICAgIGVsKCdyZXN1bHRzJykuaW5uZXJI"
    "VE1MID0gJzxkaXYgY2xhc3M9ImVycm9yLWJveCIgc3R5bGU9Im1hcmdpbi10b3A6MjBweCI+RXJy"
    "b3IgYWwgbW9zdHJhciByZXN1bHRhZG9zOiAnICsgZXNjKGUubWVzc2FnZSkgKyAnPGJyPjxzbWFs"
    "bD4nICsgZXNjKGUuc3RhY2spICsgJzwvc21hbGw+PC9kaXY+JzsKICB9Cn0KCi8vIOKUgOKUgCBN"
    "YWluIHJlbmRlciDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIAKZnVuY3Rpb24gcmVuZGVyKGQpIHsKCiAgLy8gRmlsZSBiYXIKICBlbCgncmVzLWZpbGVuYW1l"
    "JykudGV4dENvbnRlbnQgPSBkLmZpbGVuYW1lIHx8ICcnOwogIGVsKCdyZXMtbWV0YScpLnRleHRD"
    "b250ZW50ID0KICAgIChkLnRvdGFsX2hlYWRlcnMgfHwgMCkgKyAnIGNhYmVjZXJhcyDCtyAnICsK"
    "ICAgIChkLnRvdGFsX2hvcHMgfHwgMCkgKyAnIHNhbHRvKHMpIMK3ICcgKwogICAgbmV3IERhdGUo"
    "ZC5hbmFseXNpc190cykudG9Mb2NhbGVUaW1lU3RyaW5nKCk7CgogIC8vIFdhcm5pbmcgYm94CiAg"
    "Y29uc3Qgd2FybldyYXAgPSBlbCgnd2Fybi1ib3gtd3JhcCcpOwogIGlmIChkLnBhcnNlX3dhcm5p"
    "bmcpIHsKICAgIHdhcm5XcmFwLmlubmVySFRNTCA9CiAgICAgICc8ZGl2IGNsYXNzPSJ3YXJuLWJv"
    "eCI+JyArCiAgICAgICAgJzxkaXYgY2xhc3M9Indhcm4taWNvbiI+4pqgPC9kaXY+JyArCiAgICAg"
    "ICAgJzxkaXY+PGRpdiBjbGFzcz0id2Fybi10aXRsZSI+RmljaGVybyBzaW4gY2FiZWNlcmFzIGRl"
    "IHRyYW5zcG9ydGU8L2Rpdj4nICsKICAgICAgICAnPGRpdiBjbGFzcz0id2Fybi1ib2R5Ij4nICsg"
    "ZXNjKGQucGFyc2Vfd2FybmluZykgKyAnPC9kaXY+PC9kaXY+JyArCiAgICAgICc8L2Rpdj4nOwog"
    "IH0gZWxzZSB7CiAgICB3YXJuV3JhcC5pbm5lckhUTUwgPSAnJzsKICB9CgogIC8vIEF1dGggYmFu"
    "bmVyCiAgZWwoJ2Jhbm5lci1mcm9tJykudGV4dENvbnRlbnQgPSBkLmZyb21fcmF3IHx8ICcoc2lu"
    "IHJlbWl0ZW50ZSknOwogIGVsKCdiYW5uZXItc3ViJykudGV4dENvbnRlbnQgPQogICAgJ+KGkiAn"
    "ICsgKGQudG8gfHwgJ+KAlCcpICsgJyAgwrcgICcgKyAoZC5zdWJqZWN0IHx8ICcoc2luIGFzdW50"
    "byknKTsKCiAgY29uc3QgYXV0aCA9IGQuYXV0aCB8fCB7fTsKICBjb25zdCBzcGZSICA9IChhdXRo"
    "LnNwZiAgfHwge30pLnJlc3VsdCB8fCAnbm9uZSc7CiAgY29uc3QgZGtpbVIgPSAoYXV0aC5ka2lt"
    "IHx8IHt9KS5yZXN1bHQgfHwgJ25vbmUnOwogIGNvbnN0IGRtYXJjUj0gKGF1dGguZG1hcmN8fCB7"
    "fSkucmVzdWx0IHx8ICdub25lJzsKICBjb25zdCBhcmNSICA9IChhdXRoLmFyYyAgfHwge30pLnJl"
    "c3VsdCB8fCAnbm9uZSc7CgogIGxldCBiYW5uZXJIVE1MID0gJyc7CiAgW1snU1BGJyxzcGZSXSxb"
    "J0RLSU0nLGRraW1SXSxbJ0RNQVJDJyxkbWFyY1JdLFsnQVJDJyxhcmNSXV0uZm9yRWFjaCgoW2xi"
    "bCxyXSkgPT4gewogICAgYmFubmVySFRNTCArPQogICAgICAnPGRpdiBjbGFzcz0iYXV0aC1jaGlw"
    "Ij4nICsKICAgICAgICAnPGRpdiBjbGFzcz0iYXV0aC1jaGlwLWxibCI+JyArIGxibCArICc8L2Rp"
    "dj4nICsKICAgICAgICBhdXRoQmFkZ2UocikgKwogICAgICAnPC9kaXY+JzsKICB9KTsKICBpZiAo"
    "ZC5hdHRhY2htZW50cyAmJiBkLmF0dGFjaG1lbnRzLmxlbmd0aCkgewogICAgYmFubmVySFRNTCAr"
    "PSAnPGRpdiBjbGFzcz0iYXV0aC1jaGlwIj48ZGl2IGNsYXNzPSJhdXRoLWNoaXAtbGJsIj5BZGp1"
    "bnRvczwvZGl2PicgKwogICAgICAnPHNwYW4gY2xhc3M9ImJhZGdlIGItd2FybiI+JyArIGQuYXR0"
    "YWNobWVudHMubGVuZ3RoICsgJzwvc3Bhbj48L2Rpdj4nOwogIH0KICBpZiAoZC5zcGFtX2ZsYWcg"
    "PT09IHRydWUpIHsKICAgIGJhbm5lckhUTUwgKz0gJzxkaXYgY2xhc3M9ImF1dGgtY2hpcCI+PGRp"
    "diBjbGFzcz0iYXV0aC1jaGlwLWxibCI+U3BhbTwvZGl2PicgKwogICAgICAnPHNwYW4gY2xhc3M9"
    "ImJhZGdlIGItZmFpbCI+RkxBRzwvc3Bhbj48L2Rpdj4nOwogIH0gZWxzZSBpZiAoZC5zcGFtX3Nj"
    "b3JlICE9IG51bGwpIHsKICAgIGNvbnN0IGNscyA9IGQuc3BhbV9zY29yZSA+PSA1ID8gJ2Itd2Fy"
    "bicgOiAnYi1wYXNzJzsKICAgIGJhbm5lckhUTUwgKz0gJzxkaXYgY2xhc3M9ImF1dGgtY2hpcCI+"
    "PGRpdiBjbGFzcz0iYXV0aC1jaGlwLWxibCI+U3BhbSBzY29yZTwvZGl2PicgKwogICAgICAnPHNw"
    "YW4gY2xhc3M9ImJhZGdlICcgKyBjbHMgKyAnIj4nICsgZC5zcGFtX3Njb3JlICsgJzwvc3Bhbj48"
    "L2Rpdj4nOwogIH0KICBpZiAoZC5maXJzdF9wdWJsaWNfaXApIHsKICAgIGJhbm5lckhUTUwgKz0g"
    "JzxkaXYgY2xhc3M9ImF1dGgtY2hpcCI+PGRpdiBjbGFzcz0iYXV0aC1jaGlwLWxibCI+SVAgb3Jp"
    "Z2VuPC9kaXY+JyArCiAgICAgICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1jeWFuIiBzdHlsZT0iZm9u"
    "dC1zaXplOjEwcHgiPicgKyBlc2MoZC5maXJzdF9wdWJsaWNfaXApICsgJzwvc3Bhbj48L2Rpdj4n"
    "OwogIH0KICBlbCgnYmFubmVyLWF1dGhzJykuaW5uZXJIVE1MID0gYmFubmVySFRNTDsKCiAgLy8g"
    "Q291bnRlcnMKICAvLyBHdWFyZGFyIHJlc3VsdGFkbyBwYXJhIGV4cG9ydGFyIHkgZW5yaWNobWVu"
    "dAogIHdpbmRvdy5fbGFzdFJlc3VsdCA9IGQ7CiAgX2N1cnJlbnRBbmFseXNpcyA9IGQ7CiAgcmVz"
    "ZXRFbnJpY2htZW50KCk7CgogIC8vIFJlbmRlciByaXNrIHNjb3JlIChwcmltZXJhIHBlc3Rhw7Fh"
    "KQogIHJlbmRlclJpc2soZCk7CiAgcmVuZGVyRG5zKGQpOwoKICBlbCgndGMtaWQnKS50ZXh0Q29u"
    "dGVudCAgID0gZC50b3RhbF9oZWFkZXJzIHx8IDA7CiAgZWwoJ3RjLXJ1dGEnKS50ZXh0Q29udGVu"
    "dCA9IGQudG90YWxfaG9wcyB8fCAwOwogIGVsKCd0Yy1jb250JykudGV4dENvbnRlbnQgPSAoKGQu"
    "YXR0YWNobWVudHN8fFtdKS5sZW5ndGggKyAoZC51cmxzfHxbXSkubGVuZ3RoKTsKICBlbCgndGMt"
    "eGgnKS50ZXh0Q29udGVudCAgID0gT2JqZWN0LmtleXMoZC5zZWN1cml0eV9oZWFkZXJzfHx7fSku"
    "bGVuZ3RoOwoKICAvLyDilIDilIAgVGFiIElkZW50aWRhZCDilIDilIAKICBjb25zdCBjYXJkRGVm"
    "cyA9IFsKICAgIFsnRnJvbScsICAgICAgICAgICBkLmZyb21fcmF3XSwKICAgIFsnRnJvbSAocGFy"
    "c2VkKScsICBkLmZyb21fYWRkcl0sCiAgICBbJ1JlcGx5LVRvJywgICAgICAgZC5yZXBseV90b10s"
    "CiAgICBbJ1JldHVybi1QYXRoJywgICAgZC5yZXR1cm5fcGF0aF0sCiAgICBbJ0RlbGl2ZXJlZC1U"
    "bycsICAgZC5kZWxpdmVyZWRfdG9dLAogICAgWydFbnZlbG9wZS1UbycsICAgIGQuZW52ZWxvcGVf"
    "dG9dLAogICAgWydUbycsICAgICAgICAgICAgIGQudG9dLAogICAgWydDQycsICAgICAgICAgICAg"
    "IGQuY2NdLAogICAgWydCQ0MnLCAgICAgICAgICAgIGQuYmNjXSwKICAgIFsnU3ViamVjdCcsICAg"
    "ICAgICBkLnN1YmplY3RdLAogICAgWydEYXRlJywgICAgICAgICAgIGQuZGF0ZV0sCiAgICBbJ01l"
    "c3NhZ2UtSUQnLCAgICAgZC5tZXNzYWdlX2lkXSwKICAgIFsnWC1NYWlsZXIgLyBVQScsICBkLm1h"
    "aWxlcl0sCiAgICBbJ0NvbnRlbnQtVHlwZScsICAgZC5jb250ZW50X3R5cGVdLAogICAgWydNSU1F"
    "LVZlcnNpb24nLCAgIGQubWltZV92ZXJzaW9uXSwKICAgIFsnRW5jb2RpbmcnLCAgICAgICBkLmVu"
    "Y29kaW5nXSwKICAgIFsnUHJpb3JpdHknLCAgICAgICBkLnByaW9yaXR5XSwKICAgIFsnQnVsayAv"
    "IExpc3QnLCAgICBkLmlzX2J1bGsgPyAnU8OtIChQcmVjZWRlbmNlIGJ1bGsgbyBMaXN0LUlkIHBy"
    "ZXNlbnRlKScgOiAnJ10sCiAgICBbJ0lQIE9yaWdlbicsICAgICAgZC5maXJzdF9wdWJsaWNfaXBd"
    "LAogIF07CiAgZWwoJ2lkLWNhcmRzJykuaW5uZXJIVE1MID0gY2FyZERlZnMKICAgIC5maWx0ZXIo"
    "KFssdl0pID0+IHYpCiAgICAubWFwKChbayx2XSkgPT4KICAgICAgJzxkaXYgY2xhc3M9ImljYXJk"
    "Ij4nICsKICAgICAgICAnPGRpdiBjbGFzcz0iaWNhcmQtayI+JyArIGVzYyhrKSArICc8L2Rpdj4n"
    "ICsKICAgICAgICAnPGRpdiBjbGFzcz0iaWNhcmQtdiI+JyArIGVzYyh2KSArICc8L2Rpdj4nICsK"
    "ICAgICAgJzwvZGl2PicKICAgICkuam9pbignJyk7CgogIC8vIFJlcGx5LVRvIGFsZXJ0CiAgY29u"
    "c3QgcnRBbGVydCA9IGVsKCdhbGVydC1yZXBseXRvJyk7CiAgaWYgKGQucmVwbHlfdG9fZG9tYWlu"
    "ICYmIGQuZnJvbV9kb21haW4gJiYgZC5yZXBseV90b19kb21haW4gIT09IGQuZnJvbV9kb21haW4p"
    "IHsKICAgIHJ0QWxlcnQuaW5uZXJIVE1MID0KICAgICAgJzxkaXYgY2xhc3M9ImZpbmRpbmcgZi1j"
    "cml0IiBzdHlsZT0ibWFyZ2luLXRvcDoxMHB4Ij4nICsKICAgICAgICAnPGRpdiBjbGFzcz0iZmkt"
    "aWNvbiIgc3R5bGU9ImJhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsLjI1KTtjb2xvcjp2YXIoLS1y"
    "ZWQpIj7imqA8L2Rpdj4nICsKICAgICAgICAnPGRpdj48ZGl2IGNsYXNzPSJmaS10aXRsZSIgc3R5"
    "bGU9ImNvbG9yOnZhcigtLXJlZCkiPlJlcGx5LVRvIGFwdW50YSBhIGRvbWluaW8gZGlmZXJlbnRl"
    "IGFsIEZyb208L2Rpdj4nICsKICAgICAgICAnPGRpdiBjbGFzcz0iZmktZGV0YWlsIj5Gcm9tOiBA"
    "JyArIGVzYyhkLmZyb21fZG9tYWluKSArICcg4oaSIFJlcGx5LVRvOiBAJyArIGVzYyhkLnJlcGx5"
    "X3RvX2RvbWFpbikgKyAnPC9kaXY+JyArCiAgICAgICAgJzwvZGl2PjwvZGl2Pic7CiAgfSBlbHNl"
    "IHsKICAgIHJ0QWxlcnQuaW5uZXJIVE1MID0gJyc7CiAgfQoKICAvLyDilIDilIAgVGFiIEF1dGVu"
    "dGljYWNpw7NuIOKUgOKUgAogIGVsKCdhdXRoLWdyaWQnKS5pbm5lckhUTUwgPSBbWydzcGYnLHNw"
    "ZlJdLFsnZGtpbScsZGtpbVJdLFsnZG1hcmMnLGRtYXJjUl0sWydhcmMnLGFyY1JdXS5tYXAoKFtr"
    "LHJdKSA9PgogICAgJzxkaXYgY2xhc3M9ImF1dGgtY2FyZCIgc3R5bGU9ImJvcmRlci1jb2xvcjon"
    "ICsgYXV0aENhcmRDb2xvcihyKSArICciPicgKwogICAgICAnPGRpdiBjbGFzcz0iYXV0aC1jYXJk"
    "LW5hbWUiPicgKyBrLnRvVXBwZXJDYXNlKCkgKyAnPC9kaXY+JyArCiAgICAgICc8ZGl2IGNsYXNz"
    "PSJhdXRoLWNhcmQtdmFsIiBzdHlsZT0iY29sb3I6JyArIGF1dGhDYXJkQ29sb3IyKHIpICsgJyI+"
    "JyArIHIudG9VcHBlckNhc2UoKSArICc8L2Rpdj4nICsKICAgICc8L2Rpdj4nCiAgKS5qb2luKCcn"
    "KTsKCiAgY29uc3QgYXV0aFJvd3MgPSBbCiAgICBbJ0F1dGhlbnRpY2F0aW9uLVJlc3VsdHMnLCAg"
    "ICAgKGF1dGgucmF3X2hlYWRlcnx8JycpLnRyaW0oKV0sCiAgICBbJ1NQRiByZXN1bHRhZG8nLCAg"
    "ICAgICAgICAgICAgIChhdXRoLnNwZnx8e30pLnJhd192YWx1ZXx8JyddLAogICAgWydES0lNIHJl"
    "c3VsdGFkbycsICAgICAgICAgICAgICAoYXV0aC5ka2ltfHx7fSkucmF3X3ZhbHVlfHwnJ10sCiAg"
    "ICBbJ0RNQVJDIHJlc3VsdGFkbycsICAgICAgICAgICAgIChhdXRoLmRtYXJjfHx7fSkucmF3X3Zh"
    "bHVlfHwnJ10sCiAgICBbJ0FSQyByZXN1bHRhZG8nLCAgICAgICAgICAgICAgIChhdXRoLmFyY3x8"
    "e30pLnJhd192YWx1ZXx8JyddLAogICAgWydBUkMtQXV0aGVudGljYXRpb24tUmVzdWx0cycsIChh"
    "dXRoLmFyY19oZWFkZXJ8fCcnKS50cmltKCldLAogICAgWydSZWNlaXZlZC1TUEYnLCAgICAgICAg"
    "ICAgICAgIChhdXRoLnJlY2VpdmVkX3NwZnx8JycpLnRyaW0oKV0sCiAgICBbJ0RLSU0tU2lnbmF0"
    "dXJlJywgICAgICAgICAgICAgKGF1dGguZGtpbV9zaWduYXR1cmV8fCcnKS50cmltKCldLAogIF0u"
    "ZmlsdGVyKChbLHZdKSA9PiB2KTsKCiAgZWwoJ2F1dGgtZGV0YWlsJykuaW5uZXJIVE1MID0gYXV0"
    "aFJvd3MubGVuZ3RoCiAgICA/IGF1dGhSb3dzLm1hcCgoW2ssdl0pID0+CiAgICAgICAgJzx0cj48"
    "dGQgY2xhc3M9InRkLWsiPicgKyBlc2MoaykgKyAnPC90ZD48dGQgY2xhc3M9InRkLXYiPicgKyBl"
    "c2ModikgKyAnPC90ZD48L3RyPicKICAgICAgKS5qb2luKCcnKQogICAgOiAnPHRyPjx0ZCBjb2xz"
    "cGFuPSIyIiBjbGFzcz0iZW1wdHkiPlNpbiBkYXRvcyBkZSBhdXRlbnRpY2FjacOzbiBlbiBsYXMg"
    "Y2FiZWNlcmFzLjwvdGQ+PC90cj4nOwoKICAvLyDilIDilIAgVGFiIFJ1dGEg4pSA4pSACiAgY29u"
    "c3QgaG9wcyA9IGQuaG9wcyB8fCBbXTsKICBlbCgnaG9wcy1saXN0JykuaW5uZXJIVE1MID0gaG9w"
    "cy5sZW5ndGggPT09IDAKICAgID8gJzxkaXYgY2xhc3M9ImVtcHR5Ij5ObyBzZSBlbmNvbnRyYXJv"
    "biBjYWJlY2VyYXMgUmVjZWl2ZWQuPC9kaXY+JwogICAgOiBob3BzLm1hcChoID0+CiAgICAgICAg"
    "JzxkaXYgY2xhc3M9ImhvcCI+JyArCiAgICAgICAgICAnPGRpdiBjbGFzcz0iaG9wLWhlYWQiPicg"
    "KwogICAgICAgICAgICAnPGRpdiBjbGFzcz0iaG9wLW51bSI+JyArIGguaW5kZXggKyAnPC9kaXY+"
    "JyArCiAgICAgICAgICAgIChoLmlwID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLWN5YW4iPicgKyBl"
    "c2MoaC5pcCkgKyAnPC9zcGFuPicgOiAnJykgKwogICAgICAgICAgICAoaC5pcF90eXBlICYmIGgu"
    "aXAgPyAnPHNwYW4gY2xhc3M9ImJhZGdlIGItbm9uZSI+JyArIGVzYyhoLmlwX3R5cGUpICsgJzwv"
    "c3Bhbj4nIDogJycpICsKICAgICAgICAgICAgKGgud2l0aF9wcm90b2NvbCA/ICc8c3BhbiBjbGFz"
    "cz0iYmFkZ2UgYi1pbmZvIj4nICsgZXNjKGgud2l0aF9wcm90b2NvbCkgKyAnPC9zcGFuPicgOiAn"
    "JykgKwogICAgICAgICAgICBkZWxheUZtdChoLmRlbGF5X3NlY29uZHMpICsKICAgICAgICAgICAg"
    "JzxzcGFuIHN0eWxlPSJmb250LXNpemU6MTFweDtjb2xvcjp2YXIoLS10ZXh0Myk7bWFyZ2luLWxl"
    "ZnQ6YXV0bztmb250LWZhbWlseTp2YXIoLS1tb25vKSI+JyArIGVzYyhoLnRpbWVzdGFtcCkgKyAn"
    "PC9zcGFuPicgKwogICAgICAgICAgJzwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9Imhv"
    "cC1ib2R5Ij4nICsKICAgICAgICAgICAgKGguZnJvbV9ob3N0ID8gJzxkaXYgY2xhc3M9ImhvcC1m"
    "aWVsZCI+PHNwYW4+RGU8L3NwYW4+JyArIGVzYyhoLmZyb21faG9zdCkgKyAnPC9kaXY+JyA6ICcn"
    "KSArCiAgICAgICAgICAgIChoLmJ5X2hvc3QgICA/ICc8ZGl2IGNsYXNzPSJob3AtZmllbGQiPjxz"
    "cGFuPlBvcjwvc3Bhbj4nICsgZXNjKGguYnlfaG9zdCkgKyAnPC9kaXY+JyA6ICcnKSArCiAgICAg"
    "ICAgICAnPC9kaXY+JyArCiAgICAgICAgJzwvZGl2PicKICAgICAgKS5qb2luKCcnKTsKCiAgLy8g"
    "4pSA4pSAIFRhYiBDb250ZW5pZG8g4oCUIEFkanVudG9zIOKUgOKUgAogIGNvbnN0IGF0dGFjaG1l"
    "bnRzID0gZC5hdHRhY2htZW50cyB8fCBbXTsKICBlbCgnYXR0YWNoLWxpc3QnKS5pbm5lckhUTUwg"
    "PSBhdHRhY2htZW50cy5sZW5ndGggPT09IDAKICAgID8gJzxkaXYgY2xhc3M9ImVtcHR5Ij5ObyBz"
    "ZSBkZXRlY3Rhcm9uIGFkanVudG9zLjwvZGl2PicKICAgIDogYXR0YWNobWVudHMubWFwKGEgPT4g"
    "ewogICAgICAgIGNvbnN0IGNscyAgPSBhLmNhdGVnb3J5PT09J2Rhbmdlcm91cycgPyAnZi1jcml0"
    "JyA6IGEuY2F0ZWdvcnk9PT0nc3VzcGljaW91cycgPyAnZi1oaWdoJyA6ICdmLWxvdyc7CiAgICAg"
    "ICAgY29uc3QgaWMgICA9IGEuY2F0ZWdvcnk9PT0nZGFuZ2Vyb3VzJyA/ICdyZ2JhKDIzOSw2OCw2"
    "OCwuMjUpJyA6IGEuY2F0ZWdvcnk9PT0nc3VzcGljaW91cycgPyAncmdiYSgyNDUsMTU4LDExLC4y"
    "KScgOiAncmdiYSgxMjIsMTQ0LDE3NiwuMSknOwogICAgICAgIGNvbnN0IHRjICAgPSBhLmNhdGVn"
    "b3J5PT09J2Rhbmdlcm91cycgPyAndmFyKC0tcmVkKScgOiBhLmNhdGVnb3J5PT09J3N1c3BpY2lv"
    "dXMnID8gJ3ZhcigtLWFtYmVyKScgOiAndmFyKC0tdGV4dDIpJzsKICAgICAgICBjb25zdCBiZGdl"
    "ID0gYS5jYXRlZ29yeT09PSdkYW5nZXJvdXMnID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLWZhaWwi"
    "PlBFTElHUk9TTzwvc3Bhbj4nCiAgICAgICAgICAgICAgICAgICA6IGEuY2F0ZWdvcnk9PT0nc3Vz"
    "cGljaW91cycgPyAnPHNwYW4gY2xhc3M9ImJhZGdlIGItd2FybiI+U09TUEVDSE9TTzwvc3Bhbj4n"
    "CiAgICAgICAgICAgICAgICAgICA6ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25lIj5ub3JtYWw8"
    "L3NwYW4+JzsKICAgICAgICByZXR1cm4gJzxkaXYgY2xhc3M9ImZpbmRpbmcgJyArIGNscyArICci"
    "IHN0eWxlPSJtYXJnaW4tYm90dG9tOjZweCI+JyArCiAgICAgICAgICAnPGRpdiBjbGFzcz0iZmkt"
    "aWNvbiIgc3R5bGU9ImJhY2tncm91bmQ6JyArIGljICsgJztjb2xvcjonICsgdGMgKyAnIj7wn5OO"
    "PC9kaXY+JyArCiAgICAgICAgICAnPGRpdj48ZGl2IGNsYXNzPSJmaS10aXRsZSIgc3R5bGU9ImNv"
    "bG9yOiNmZmYiPicgKyBlc2MoYS5maWxlbmFtZSkgKyAnPC9kaXY+JyArCiAgICAgICAgICAnPGRp"
    "diBjbGFzcz0iZmktZGV0YWlsIj4nICsgYmRnZSArIChhLmNvbnRlbnRfdHlwZSA/ICcgJm5ic3A7"
    "JyArIGVzYyhhLmNvbnRlbnRfdHlwZSkgOiAnJykgKyAoYS5leHRlbnNpb24gPyAnIMK3IC4nICsg"
    "ZXNjKGEuZXh0ZW5zaW9uKSA6ICcnKSArICc8L2Rpdj4nICsKICAgICAgICAgICc8L2Rpdj48L2Rp"
    "dj4nOwogICAgICB9KS5qb2luKCcnKTsKCiAgLy8g4pSA4pSAIFRhYiBDb250ZW5pZG8g4oCUIFVS"
    "THMg4pSA4pSACiAgY29uc3QgdXJscyA9IGQudXJscyB8fCBbXTsKICBlbCgndXJsLWxpc3QnKS5p"
    "bm5lckhUTUwgPSB1cmxzLmxlbmd0aCA9PT0gMAogICAgPyAnPGRpdiBjbGFzcz0iZW1wdHkiPk5v"
    "IHNlIGRldGVjdGFyb24gVVJMcyBlbiBlbCBjdWVycG8gZGVsIG1lbnNhamUuPC9kaXY+JwogICAg"
    "OiAnPGRpdiBjbGFzcz0idXJsLXdyYXAiPicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJ1cmwtaGVh"
    "ZCI+JyArIHVybHMubGVuZ3RoICsgJyBVUkwocykgZXh0cmHDrWRhKHMpPC9kaXY+JyArCiAgICAg"
    "ICAgdXJscy5tYXAodSA9PgogICAgICAgICAgJzxkaXYgY2xhc3M9InVybC1pdGVtIj4nICsKICAg"
    "ICAgICAgICAgKHUuaXNfc2hvcnRlbmVyID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLWZhaWwiPmFj"
    "b3J0YWRhPC9zcGFuPicgOiAnPHNwYW4gY2xhc3M9ImJhZGdlIGItaW5mbyI+dXJsPC9zcGFuPicp"
    "ICsKICAgICAgICAgICAgJzxzcGFuPicgKyBlc2ModS51cmwpICsgJzwvc3Bhbj4nICsKICAgICAg"
    "ICAgICAgKHUuZG9tYWluID8gJzxzcGFuIHN0eWxlPSJjb2xvcjp2YXIoLS10ZXh0Myk7d2hpdGUt"
    "c3BhY2U6bm93cmFwO2ZvbnQtc2l6ZToxMHB4Ij4nICsgZXNjKHUuZG9tYWluKSArICc8L3NwYW4+"
    "JyA6ICcnKSArCiAgICAgICAgICAnPC9kaXY+JwogICAgICAgICkuam9pbignJykgKwogICAgICAn"
    "PC9kaXY+JzsKCiAgLy8g4pSA4pSAIFRhYiBYLUhlYWRlcnMg4pSA4pSACiAgY29uc3Qgc2ggPSBk"
    "LnNlY3VyaXR5X2hlYWRlcnMgfHwge307CiAgY29uc3Qgc2hFbnRyaWVzID0gT2JqZWN0LmVudHJp"
    "ZXMoc2gpOwogIGVsKCd4aC10YWJsZScpLmlubmVySFRNTCA9IHNoRW50cmllcy5sZW5ndGggPT09"
    "IDAKICAgID8gJzx0cj48dGQgY29sc3Bhbj0iMiIgY2xhc3M9ImVtcHR5Ij5TaW4gY2FiZWNlcmFz"
    "IGRlIHNlZ3VyaWRhZCBkZXRlY3RhZGFzLjwvdGQ+PC90cj4nCiAgICA6IHNoRW50cmllcy5tYXAo"
    "KFtrLHZdKSA9PgogICAgICAgICc8dHI+PHRkIGNsYXNzPSJ0ZC1rIj4nICsgZXNjKGspICsgJzwv"
    "dGQ+PHRkIGNsYXNzPSJ0ZC12Ij4nICsgZXNjKHYpICsgJzwvdGQ+PC90cj4nCiAgICAgICkuam9p"
    "bignJyk7CgogIC8vIOKUgOKUgCBUYWIgUmF3IOKUgOKUgAogIGVsKCdyYXctYm94JykudGV4dENv"
    "bnRlbnQgPSBkLmFsbF9oZWFkZXJzX3JhdyB8fCAnKHNpbiBkYXRvcyknOwoKICAvLyBBY3RpdmFy"
    "IHRhYiBpZGVudGlkYWQKICBbJ3JpZXNnbycsJ2lkZW50aWRhZCcsJ2F1dGVudGljYWNpb24nLCdk"
    "bnMnLCdydXRhJywnY29udGVuaWRvJywneGhlYWRlcnMnLCdpbnRlbGlnZW5jaWEnLCdyYXcnXS5m"
    "b3JFYWNoKHQgPT4gewogICAgY29uc3QgcCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0YWIt"
    "JyArIHQpOwogICAgaWYgKHApIHAuc3R5bGUuZGlzcGxheSA9IHQgPT09ICdyaWVzZ28nID8gJ2Js"
    "b2NrJyA6ICdub25lJzsKICB9KTsKICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGFiJyku"
    "Zm9yRWFjaCh0ID0+IHsKICAgIHQuY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgdC5kYXRhc2V0"
    "LnRhYiA9PT0gJ3JpZXNnbycpOwogIH0pOwp9CgovLyDilIDilIAgU2FtcGxlIGVtYWlscyDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKZnVuY3Rpb24gbG9hZFNhbXBs"
    "ZSh0eXBlKSB7CiAgY29uc3QgcGhpc2hpbmcgPQogICAgJ0Zyb206ICJTb3BvcnRlIEJhbmNhcmlv"
    "IiA8c29wb3J0ZUBiYW5jby1waGlzaHRlc3QuaW8+XHJcbicgKwogICAgJ1RvOiB2aWN0aW1hQGVt"
    "cHJlc2EuY29tXHJcbicgKwogICAgJ1JlcGx5LVRvOiBjb2Jyb3NAZG9taW5pby1tYWxpY2lvc28u"
    "cnVcclxuJyArCiAgICAnU3ViamVjdDogVXJnZW50ZTogVmVyaWZpcXVlIHN1IGN1ZW50YVxyXG4n"
    "ICsKICAgICdEYXRlOiBNb24sIDE0IEFwciAyMDI1IDA5OjIzOjExICswMDAwXHJcbicgKwogICAg"
    "J01lc3NhZ2UtSUQ6IDxmYWtlQHBoaXNodGVzdC5pbz5cclxuJyArCiAgICAnTUlNRS1WZXJzaW9u"
    "OiAxLjBcclxuJyArCiAgICAnQ29udGVudC1UeXBlOiBtdWx0aXBhcnQvbWl4ZWQ7IGJvdW5kYXJ5"
    "PSJiMSJcclxuJyArCiAgICAnWC1NYWlsZXI6IFBIUE1haWxlciA1LjIuMjJcclxuJyArCiAgICAn"
    "WC1TcGFtLVNjb3JlOiA5LjhcclxuJyArCiAgICAnWC1TcGFtLUZsYWc6IFlFU1xyXG4nICsKICAg"
    "ICdBdXRoZW50aWNhdGlvbi1SZXN1bHRzOiBteC5lbXByZXNhLmNvbTtcclxuJyArCiAgICAnICAg"
    "ICAgIHNwZj1mYWlsIHNtdHAubWFpbGZyb209YmFuY28tcGhpc2h0ZXN0LmlvO1xyXG4nICsKICAg"
    "ICcgICAgICAgZGtpbT1mYWlsIGhlYWRlci5kPWJhbmNvLXBoaXNodGVzdC5pbztcclxuJyArCiAg"
    "ICAnICAgICAgIGRtYXJjPWZhaWwgYWN0aW9uPXF1YXJhbnRpbmUgaGVhZGVyLmZyb209YmFuY28t"
    "cGhpc2h0ZXN0LmlvXHJcbicgKwogICAgJ1JlY2VpdmVkOiBmcm9tIG1haWwucGhpc2h0ZXN0Lmlv"
    "ICgxODUuMjIwLjEwMS40NSlcclxuJyArCiAgICAnICAgICAgIGJ5IG14LmVtcHJlc2EuY29tIHdp"
    "dGggRVNNVFBTOyBNb24sIDE0IEFwciAyMDI1IDA5OjIzOjQ1ICswMDAwXHJcbicgKwogICAgJ1xy"
    "XG4nICsKICAgICctLWIxXHJcbkNvbnRlbnQtVHlwZTogdGV4dC9odG1sXHJcblxyXG4nICsKICAg"
    "ICc8aHRtbD48Ym9keT48YSBocmVmPSJodHRwOi8vYml0Lmx5L2JhZDEyMyI+VmVyaWZpY2FyPC9h"
    "PjwvYm9keT48L2h0bWw+XHJcbicgKwogICAgJy0tYjFcclxuQ29udGVudC1UeXBlOiBhcHBsaWNh"
    "dGlvbi9vY3RldC1zdHJlYW1cclxuJyArCiAgICAnQ29udGVudC1EaXNwb3NpdGlvbjogYXR0YWNo"
    "bWVudDsgZmlsZW5hbWU9ImZhY3R1cmEuZXhlIlxyXG5cclxuWm1GclpRPT1cclxuLS1iMS0tXHJc"
    "bic7CgogIGNvbnN0IGxlZ2l0ID0KICAgICdEZWxpdmVyZWQtVG86IHVzZXJAZ21haWwuY29tXHJc"
    "bicgKwogICAgJ1JlY2VpdmVkOiBmcm9tIG1haWwuZ2l0aHViLmNvbSAoMTkyLjMwLjI1Mi4wKVxy"
    "XG4nICsKICAgICcgICAgICAgYnkgbXguZ29vZ2xlLmNvbSB3aXRoIEVTTVRQUzsgVHVlLCAxNSBB"
    "cHIgMjAyNSAxNDozMjoxMCArMDAwMFxyXG4nICsKICAgICdBdXRoZW50aWNhdGlvbi1SZXN1bHRz"
    "OiBteC5nb29nbGUuY29tO1xyXG4nICsKICAgICcgICAgICAgZGtpbT1wYXNzIGhlYWRlci5pPUBn"
    "aXRodWIuY29tIGhlYWRlci5zPXNlbGVjdG9yMTtcclxuJyArCiAgICAnICAgICAgIHNwZj1wYXNz"
    "IHNtdHAubWFpbGZyb209bm9yZXBseUBnaXRodWIuY29tO1xyXG4nICsKICAgICcgICAgICAgZG1h"
    "cmM9cGFzcyAocD1OT05FKSBoZWFkZXIuZnJvbT1naXRodWIuY29tXHJcbicgKwogICAgJ0RLSU0t"
    "U2lnbmF0dXJlOiB2PTE7IGE9cnNhLXNoYTI1NjsgZD1naXRodWIuY29tOyBzPXNlbGVjdG9yMTsg"
    "Yj1mYWtlc2lnPT1cclxuJyArCiAgICAnUmVjZWl2ZWQtU1BGOiBwYXNzIChnb29nbGUuY29tOiBk"
    "b21haW4gb2Ygbm9yZXBseUBnaXRodWIuY29tKSBjbGllbnQtaXA9MTkyLjMwLjI1Mi4wO1xyXG4n"
    "ICsKICAgICdGcm9tOiBHaXRIdWIgPG5vcmVwbHlAZ2l0aHViLmNvbT5cclxuJyArCiAgICAnVG86"
    "IGRldkBleGFtcGxlLmNvbVxyXG4nICsKICAgICdTdWJqZWN0OiBQUiBtZXJnZWRcclxuJyArCiAg"
    "ICAnRGF0ZTogVHVlLCAxNSBBcHIgMjAyNSAxNDozMjowNyArMDAwMFxyXG4nICsKICAgICdNZXNz"
    "YWdlLUlEOiA8YWJjMTIzQGdpdGh1Yi5jb20+XHJcbicgKwogICAgJ1gtU3BhbS1GbGFnOiBOT1xy"
    "XG4nICsKICAgICdYLVNwYW0tU2NvcmU6IDAuMVxyXG4nICsKICAgICdcclxuYm9keVxyXG4nOwoK"
    "ICBjb25zdCBjb250ZW50ID0gdHlwZSA9PT0gJ3BoaXNoaW5nJyA/IHBoaXNoaW5nIDogbGVnaXQ7"
    "CiAgY29uc3QgbmFtZSAgICA9IHR5cGUgPT09ICdwaGlzaGluZycgPyAnZWplbXBsby1waGlzaGlu"
    "Zy5lbWwnIDogJ2VqZW1wbG8tbGVnaXQuZW1sJzsKICB1cGxvYWQobmV3IEZpbGUoW2NvbnRlbnRd"
    "LCBuYW1lLCB7IHR5cGU6ICd0ZXh0L3BsYWluJyB9KSk7Cgp9CgovLyDilIDilIAgUmlzayBzY29y"
    "ZSByZW5kZXIg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
    "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACmZ1bmN0aW9uIHJlbmRlclJp"
    "c2soZCkgewogIGNvbnN0IHJpc2sgPSBkLnJpc2sgfHwge307CiAgY29uc3Qgc2NvcmUgPSByaXNr"
    "LnNjb3JlICE9IG51bGwgPyByaXNrLnNjb3JlIDogMTAwOwogIGNvbnN0IGxldmVsID0gcmlzay5s"
    "ZXZlbCB8fCAnc2FmZSc7CiAgY29uc3QgbGFiZWwgPSByaXNrLmxhYmVsIHx8ICcnOwogIGNvbnN0"
    "IGZpbmRpbmdzID0gcmlzay5maW5kaW5ncyB8fCBbXTsKICBjb25zdCBicmVha2Rvd24gPSByaXNr"
    "LmJyZWFrZG93biB8fCB7fTsKCiAgLy8gQ29udGFkb3IgZW4gZWwgdGFiCiAgZWwoJ3RjLXJpc2sn"
    "KS50ZXh0Q29udGVudCA9IHNjb3JlOwoKICAvLyBDb2xvciBzZWfDum4gbml2ZWwKICBjb25zdCBj"
    "b2wgPSB7CiAgICBzYWZlOiAnIzIyYzU1ZScsIGxvdzogJyM4NGNjMTYnLAogICAgbWVkaXVtOiAn"
    "I2Y1OWUwYicsIGhpZ2g6ICcjZjk3MzE2JywgY3JpdGljYWw6ICcjZWY0NDQ0JwogIH1bbGV2ZWxd"
    "IHx8ICcjN2E5MGIwJzsKCiAgLy8gR2F1Z2UgU1ZHIGNpcmN1bGFyCiAgY29uc3QgciA9IDM0LCBj"
    "aXJjID0gMiAqIE1hdGguUEkgKiByOwogIGNvbnN0IGRhc2ggPSAoc2NvcmUgLyAxMDApICogY2ly"
    "YzsKCiAgZWwoJ3Jpc2stc2NvcmUtYmFubmVyJykuaW5uZXJIVE1MID0KICAgICc8ZGl2IGNsYXNz"
    "PSJyaXNrLWJhbm5lciI+JyArCiAgICAgICc8ZGl2IGNsYXNzPSJyaXNrLWdhdWdlIj4nICsKICAg"
    "ICAgICAnPHN2ZyB3aWR0aD0iODAiIGhlaWdodD0iODAiIHZpZXdCb3g9IjAgMCA4MCA4MCI+JyAr"
    "CiAgICAgICAgICAnPGNpcmNsZSBjeD0iNDAiIGN5PSI0MCIgcj0iJyArIHIgKyAnIiBmaWxsPSJu"
    "b25lIiBzdHJva2U9InZhcigtLWJnNCkiIHN0cm9rZS13aWR0aD0iNyIvPicgKwogICAgICAgICAg"
    "JzxjaXJjbGUgY3g9IjQwIiBjeT0iNDAiIHI9IicgKyByICsgJyIgZmlsbD0ibm9uZSIgc3Ryb2tl"
    "PSInICsgY29sICsgJyIgc3Ryb2tlLXdpZHRoPSI3IicgKwogICAgICAgICAgJyAgc3Ryb2tlLWRh"
    "c2hhcnJheT0iJyArIGRhc2gudG9GaXhlZCgxKSArICcgJyArIGNpcmMudG9GaXhlZCgxKSArICci"
    "JyArCiAgICAgICAgICAnICBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0eWxlPSJ0cmFuc2l0aW9u"
    "OnN0cm9rZS1kYXNoYXJyYXkgLjhzIGVhc2UiLz4nICsKICAgICAgICAnPC9zdmc+JyArCiAgICAg"
    "ICAgJzxkaXYgY2xhc3M9InJpc2stZ2F1Z2UtbnVtIj4nICsKICAgICAgICAgICc8ZGl2IGNsYXNz"
    "PSJyaXNrLWdhdWdlLXZhbCIgc3R5bGU9ImNvbG9yOicgKyBjb2wgKyAnIj4nICsgc2NvcmUgKyAn"
    "PC9kaXY+JyArCiAgICAgICAgICAnPGRpdiBjbGFzcz0icmlzay1nYXVnZS1sYmwiPi8gMTAwPC9k"
    "aXY+JyArCiAgICAgICAgJzwvZGl2PicgKwogICAgICAnPC9kaXY+JyArCiAgICAgICc8ZGl2IGNs"
    "YXNzPSJyaXNrLWluZm8iPicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJyaXNrLWxldmVsIiBzdHls"
    "ZT0iY29sb3I6JyArIGNvbCArICciPicgKyByaXNrTGV2ZWxMYWJlbChsZXZlbCkgKyAnPC9kaXY+"
    "JyArCiAgICAgICAgJzxkaXYgY2xhc3M9InJpc2stbGFiZWwiPicgKyBlc2MobGFiZWwpICsgJzwv"
    "ZGl2PicgKwogICAgICAgICc8ZGl2IGNsYXNzPSJyaXNrLWJyZWFrZG93biI+JyArCiAgICAgICAg"
    "ICBPYmplY3QuZW50cmllcyhicmVha2Rvd24pLm1hcCgoW2ssIHZdKSA9PgogICAgICAgICAgICAn"
    "PGRpdiBjbGFzcz0icmItY2hpcCI+JyArCiAgICAgICAgICAgICAgJzxkaXYgY2xhc3M9InJiLWNo"
    "aXAtbGJsIj4nICsgayArICc8L2Rpdj4nICsKICAgICAgICAgICAgICAnPGRpdiBjbGFzcz0icmIt"
    "Y2hpcC12YWwiIHN0eWxlPSJjb2xvcjonICsgKHYgPCAtMTAgPyAndmFyKC0tcmVkKScgOiB2IDwg"
    "MCA/ICd2YXIoLS1hbWJlciknIDogJ3ZhcigtLXRleHQyKScpICsgJyI+JyArCiAgICAgICAgICAg"
    "ICAgKHYgPT09IDAgPyAn4oCUJyA6IHYpICsgJzwvZGl2PicgKwogICAgICAgICAgICAnPC9kaXY+"
    "JwogICAgICAgICAgKS5qb2luKCcnKSArCiAgICAgICAgJzwvZGl2PicgKwogICAgICAnPC9kaXY+"
    "JyArCiAgICAnPC9kaXY+JzsKCiAgLy8gRmluZGluZ3MKICBjb25zdCBTVFlMRVMgPSB7CiAgICBj"
    "cml0aWNhbDogeyBjbHM6J2YtY3JpdCcsIGljOidyZ2JhKDIzOSw2OCw2OCwuMjUpJywgdGM6JyNm"
    "ZjZiNmInLCBpY29uOifinJUnIH0sCiAgICBoaWdoOiAgICAgeyBjbHM6J2YtaGlnaCcsIGljOidy"
    "Z2JhKDIzOSw2OCw2OCwuMTgpJywgdGM6J3ZhcigtLXJlZCknLCBpY29uOifimqAnIH0sCiAgICBt"
    "ZWRpdW06ICAgeyBjbHM6J2YtbWVkJywgIGljOidyZ2JhKDI0NSwxNTgsMTEsLjIpJywgdGM6J3Zh"
    "cigtLWFtYmVyKScsIGljb246J+KaoCcgfSwKICAgIGxvdzogICAgICB7IGNsczonZi1sb3cnLCAg"
    "aWM6J3JnYmEoMTIyLDE0NCwxNzYsLjEpJywgdGM6J3ZhcigtLXRleHQyKScsIGljb246J8K3JyB9"
    "LAogICAgaW5mbzogICAgIHsgY2xzOidmLWluZm8nLCBpYzoncmdiYSg2LDE4MiwyMTIsLjIpJywg"
    "ICB0YzondmFyKC0tY3lhbiknLCBpY29uOidpJyB9LAogICAgb2s6ICAgICAgIHsgY2xzOidmLW9r"
    "JywgICBpYzoncmdiYSgzNCwxOTcsOTQsLjIpJywgICB0YzondmFyKC0tZ3JlZW4pJywgaWNvbjon"
    "4pyTJyB9LAogIH07CgogIGlmIChmaW5kaW5ncy5sZW5ndGggPT09IDApIHsKICAgIGVsKCdyaXNr"
    "LWZpbmRpbmdzJykuaW5uZXJIVE1MID0gJzxkaXYgY2xhc3M9ImVtcHR5Ij5TaW4gaGFsbGF6Z29z"
    "LjwvZGl2Pic7CiAgfSBlbHNlIHsKICAgIC8vIEFncnVwYXIgcG9yIHNldmVyaWRhZAogICAgY29u"
    "c3QgT1JERVIgPSBbJ2NyaXRpY2FsJywnaGlnaCcsJ21lZGl1bScsJ2xvdycsJ2luZm8nLCdvaydd"
    "OwogICAgY29uc3QgTEFCRUxTX0VTID0ge2NyaXRpY2FsOidDcsOtdGljbycsaGlnaDonQWx0bycs"
    "bWVkaXVtOidNZWRpbycsbG93OidCYWpvJyxpbmZvOidJbmZvJyxvazonQ29ycmVjdG8nfTsKICAg"
    "IGNvbnN0IGdyb3VwcyA9IHt9OwogICAgT1JERVIuZm9yRWFjaChsdmwgPT4geyBncm91cHNbbHZs"
    "XSA9IGZpbmRpbmdzLmZpbHRlcihmID0+IGYubGV2ZWwgPT09IGx2bCk7IH0pOwoKICAgIGxldCBv"
    "dXQgPSAnJzsKICAgIE9SREVSLmZvckVhY2gobHZsID0+IHsKICAgICAgY29uc3QgZ3JvdXAgPSBn"
    "cm91cHNbbHZsXTsKICAgICAgaWYgKCFncm91cC5sZW5ndGgpIHJldHVybjsKICAgICAgY29uc3Qg"
    "cyA9IFNUWUxFU1tsdmxdIHx8IFNUWUxFUy5pbmZvOwogICAgICBjb25zdCBuZWdhdGl2ZXMgPSBn"
    "cm91cC5maWx0ZXIoZiA9PiBmLmltcGFjdCA8IDApOwogICAgICBjb25zdCB0b3RhbEltcGFjdCA9"
    "IGdyb3VwLnJlZHVjZSgoYWNjLGYpID0+IGFjYyArIChmLmltcGFjdHx8MCksIDApOwogICAgICBj"
    "b25zdCBncm91cElkID0gJ2ZnLScgKyBsdmw7CgogICAgICAvLyBDYWJlY2VyYSBkZWwgZ3J1cG8g"
    "Y29sYXBzYWJsZQogICAgICBvdXQgKz0gJzxkaXYgY2xhc3M9ImZpbmRpbmctZ3JvdXAiIHN0eWxl"
    "PSJtYXJnaW4tYm90dG9tOjhweCI+JyArCiAgICAgICAgJzxkaXYgY2xhc3M9ImZnLWhlYWRlciIg"
    "b25jbGljaz0idG9nZ2xlR3JvdXAoXCcnICsgZ3JvdXBJZCArICdcJykiIHN0eWxlPSInICsKICAg"
    "ICAgICAgICdkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7cGFkZGluZzo3"
    "cHggMTJweDsnICsKICAgICAgICAgICdiYWNrZ3JvdW5kOnZhcigtLWJnMik7Ym9yZGVyOjFweCBz"
    "b2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6OHB4OycgKwogICAgICAgICAgJ2N1cnNv"
    "cjpwb2ludGVyO3VzZXItc2VsZWN0Om5vbmU7bWFyZ2luLWJvdHRvbTo0cHgiPicgKwogICAgICAg"
    "ICAgJzxkaXYgc3R5bGU9IndpZHRoOjhweDtoZWlnaHQ6OHB4O2JvcmRlci1yYWRpdXM6NTAlO2Jh"
    "Y2tncm91bmQ6JyArIHMudGMgKyAnO2ZsZXgtc2hyaW5rOjAiPjwvZGl2PicgKwogICAgICAgICAg"
    "JzxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjUwMDtjb2xvcjonICsgcy50"
    "YyArICc7ZmxleDoxIj4nICsgTEFCRUxTX0VTW2x2bF0gKyAnPC9kaXY+JyArCiAgICAgICAgICAn"
    "PGRpdiBzdHlsZT0iZm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjExcHg7YmFja2dy"
    "b3VuZDpyZ2JhKDI1NSwyNTUsMjU1LC4wNik7JyArCiAgICAgICAgICAgICdwYWRkaW5nOjJweCA4"
    "cHg7Ym9yZGVyLXJhZGl1czo0cHg7Y29sb3I6dmFyKC0tdGV4dDIpIj4nICsgZ3JvdXAubGVuZ3Ro"
    "ICsgJyBoYWxsYXpnbycgKyAoZ3JvdXAubGVuZ3RoPjE/J3MnOicnKSArICc8L2Rpdj4nICsKICAg"
    "ICAgICAgICh0b3RhbEltcGFjdCAhPT0gMCA/ICc8ZGl2IHN0eWxlPSJmb250LWZhbWlseTp2YXIo"
    "LS1tb25vKTtmb250LXNpemU6MTFweDtjb2xvcjonICsKICAgICAgICAgICAgKHRvdGFsSW1wYWN0"
    "IDwgMCA/ICd2YXIoLS1yZWQpJyA6ICd2YXIoLS1ncmVlbiknKSArICc7bWFyZ2luLWxlZnQ6NHB4"
    "Ij4nICsKICAgICAgICAgICAgKHRvdGFsSW1wYWN0ID4gMCA/ICcrJyA6ICcnKSArIHRvdGFsSW1w"
    "YWN0ICsgJzwvZGl2PicgOiAnJykgKwogICAgICAgICAgJzxkaXYgY2xhc3M9ImZnLWFycm93IiBp"
    "ZD0iJyArIGdyb3VwSWQgKyAnLWFycm93IiBzdHlsZT0iY29sb3I6dmFyKC0tdGV4dDMpO2ZvbnQt"
    "c2l6ZToxMXB4O21hcmdpbi1sZWZ0OjRweCI+4pa+PC9kaXY+JyArCiAgICAgICAgJzwvZGl2Picg"
    "KwogICAgICAgICc8ZGl2IGlkPSInICsgZ3JvdXBJZCArICciIGNsYXNzPSJmZy1ib2R5Ij4nICsK"
    "ICAgICAgICBncm91cC5tYXAoZiA9PiB7CiAgICAgICAgICByZXR1cm4gJzxkaXYgY2xhc3M9ImZp"
    "bmRpbmcgJyArIHMuY2xzICsgJyIgc3R5bGU9Im1hcmdpbi1ib3R0b206NHB4Ij4nICsKICAgICAg"
    "ICAgICAgJzxkaXYgY2xhc3M9ImZpLWljb24iIHN0eWxlPSJiYWNrZ3JvdW5kOicgKyBzLmljICsg"
    "Jztjb2xvcjonICsgcy50YyArICciPicgKyBzLmljb24gKyAnPC9kaXY+JyArCiAgICAgICAgICAg"
    "ICc8ZGl2IHN0eWxlPSJmbGV4OjEiPicgKwogICAgICAgICAgICAgICc8ZGl2IGNsYXNzPSJmaS10"
    "aXRsZSIgc3R5bGU9ImNvbG9yOicgKyBzLnRjICsgJyI+JyArIGVzYyhmLnRpdGxlKSArICc8L2Rp"
    "dj4nICsKICAgICAgICAgICAgICAnPGRpdiBjbGFzcz0iZmktZGV0YWlsIj4nICsgZXNjKGYuZGV0"
    "YWlsKSArICc8L2Rpdj4nICsKICAgICAgICAgICAgJzwvZGl2PicgKwogICAgICAgICAgICAnPGRp"
    "diBjbGFzcz0iZmktY2F0Ij4nICsgZXNjKGYuY2F0ZWdvcnkpICsgJzwvZGl2PicgKwogICAgICAg"
    "ICAgICAoZi5pbXBhY3QgIT09IDAgPyAnPGRpdiBzdHlsZT0iZm9udC1mYW1pbHk6dmFyKC0tbW9u"
    "byk7Zm9udC1zaXplOjEwcHg7Y29sb3I6JyArCiAgICAgICAgICAgICAgKGYuaW1wYWN0IDwgMCA/"
    "ICd2YXIoLS1yZWQpJyA6ICd2YXIoLS1ncmVlbiknKSArICc7ZmxleC1zaHJpbms6MDttYXJnaW4t"
    "bGVmdDo2cHgiPicgKwogICAgICAgICAgICAgIChmLmltcGFjdCA+IDAgPyAnKycgOiAnJykgKyBm"
    "LmltcGFjdCArICc8L2Rpdj4nIDogJycpICsKICAgICAgICAgICc8L2Rpdj4nOwogICAgICAgIH0p"
    "LmpvaW4oJycpICsKICAgICAgICAnPC9kaXY+PC9kaXY+JzsKICAgIH0pOwogICAgZWwoJ3Jpc2st"
    "ZmluZGluZ3MnKS5pbm5lckhUTUwgPSBvdXQ7CgogICAgLy8gQ29sYXBzYXIgZ3J1cG9zIGRlIGJh"
    "am8gcmllc2dvIHBvciBkZWZlY3RvIHNpIGhheSBjcsOtdGljb3MgbyBhbHRvcwogICAgY29uc3Qg"
    "aGFzQ3JpdGljYWxPckhpZ2ggPSAoZ3JvdXBzLmNyaXRpY2FsfHxbXSkubGVuZ3RoID4gMCB8fCAo"
    "Z3JvdXBzLmhpZ2h8fFtdKS5sZW5ndGggPiAwOwogICAgaWYgKGhhc0NyaXRpY2FsT3JIaWdoKSB7"
    "CiAgICAgIFsnbG93JywnaW5mbycsJ29rJ10uZm9yRWFjaChsdmwgPT4gewogICAgICAgIGlmICgo"
    "Z3JvdXBzW2x2bF18fFtdKS5sZW5ndGggPiAwKSBjb2xsYXBzZUdyb3VwKCdmZy0nICsgbHZsKTsK"
    "ICAgICAgfSk7CiAgICB9CiAgfQoKICAvLyBCb2R5IGFuYWx5c2lzCiAgY29uc3QgYmEgPSBkLmJv"
    "ZHlfYW5hbHlzaXMgfHwge307CiAgcmVuZGVyQm9keUFuYWx5c2lzKGJhKTsKfQoKZnVuY3Rpb24g"
    "cmVuZGVyQm9keUFuYWx5c2lzKGJhKSB7CiAgaWYgKCFiYSB8fCB0eXBlb2YgYmEgIT09ICdvYmpl"
    "Y3QnKSB7CiAgICBlbCgnYm9keS1hbmFseXNpcycpLmlubmVySFRNTCA9ICc8ZGl2IGNsYXNzPSJl"
    "bXB0eSI+U2luIGRhdG9zIGRlIGN1ZXJwby48L2Rpdj4nOwogICAgcmV0dXJuOwogIH0KCiAgbGV0"
    "IGh0bWwgPSAnPGRpdiBjbGFzcz0iYm9keS1ncmlkIj4nOwogIGh0bWwgKz0gc3RhdENhcmQoJ1Bh"
    "bGFicmFzJywgYmEud29yZF9jb3VudCB8fCAwKTsKICBodG1sICs9IHN0YXRDYXJkKCdFbmxhY2Vz"
    "JywgYmEubGlua19jb3VudCB8fCAwKTsKICBodG1sICs9IHN0YXRDYXJkKCdJbcOhZ2VuZXMnLCBi"
    "YS5pbWFnZV9jb3VudCB8fCAwKTsKICBodG1sICs9IHN0YXRDYXJkKCdTb2xvIGltYWdlbicsIGJh"
    "LmlzX2ltYWdlX29ubHkgPyAn4pqgIFPDrScgOiAnTm8nLAogICAgYmEuaXNfaW1hZ2Vfb25seSA/"
    "ICd2YXIoLS1hbWJlciknIDogbnVsbCk7CiAgaHRtbCArPSBzdGF0Q2FyZCgnT0NSJywgYmEub2Ny"
    "X3RleHQgPyAn4pyTIFRleHRvIGV4dHJhw61kbycgOiAoYmEuaXNfaW1hZ2Vfb25seSA/ICdTaW4g"
    "ZGVwcy4nIDogJ+KAlCcpLAogICAgYmEub2NyX3RleHQgPyAndmFyKC0tZ3JlZW4pJyA6IG51bGwp"
    "OwogIGh0bWwgKz0gc3RhdENhcmQoJ1RyYWNraW5nIHBpeGVscycsIChiYS50cmFja2luZ19waXhl"
    "bHN8fFtdKS5sZW5ndGgsIChiYS50cmFja2luZ19waXhlbHN8fFtdKS5sZW5ndGggPiAwID8gJ3Zh"
    "cigtLWFtYmVyKScgOiBudWxsKTsKICBodG1sICs9IHN0YXRDYXJkKCdGb3JtdWxhcmlvcycsIChi"
    "YS5mb3Jtc3x8W10pLmxlbmd0aCwgKGJhLmZvcm1zfHxbXSkubGVuZ3RoID4gMCA/ICd2YXIoLS1y"
    "ZWQpJyA6IG51bGwpOwogIGh0bWwgKz0gc3RhdENhcmQoJ0xpbmtzIGVuZ2HDsW9zb3MnLCAoYmEu"
    "bWlzbWF0Y2hlZF9saW5rc3x8W10pLmxlbmd0aCwgKGJhLm1pc21hdGNoZWRfbGlua3N8fFtdKS5s"
    "ZW5ndGggPiAwID8gJ3ZhcigtLXJlZCknIDogbnVsbCk7CiAgLy8gS2V5d29yZCBpbnRlbnQKICBj"
    "b25zdCBraSA9IGJhLmtleXdvcmRfaW50ZW50IHx8IHt9OwogIGNvbnN0IGRvbWluYW50ID0ga2ku"
    "ZG9taW5hbnQ7CiAgY29uc3QgaW50ZW50TGFiZWxzID0ge3VyZ2VuY2lhOidVcmdlbmNpYScsbWll"
    "ZG86J01pZWRvL2FtZW5hemEnLHJlY29tcGVuc2E6J1JlY29tcGVuc2EnLGltcGVyc29uYWNpb246"
    "J0ltcGVyc29uYWNpw7NuJ307CiAgaWYgKGRvbWluYW50KSB7CiAgICBodG1sICs9ICc8ZGl2IGNs"
    "YXNzPSJzZWMtdGl0bGUiIHN0eWxlPSJtYXJnaW4tdG9wOjE0cHgiPkFuw6FsaXNpcyBkZSBpbnRl"
    "bmNpw7NuPC9kaXY+JzsKICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9ImJvZHktZ3JpZCIgc3R5bGU9"
    "Im1hcmdpbi1ib3R0b206OHB4Ij4nOwogICAgT2JqZWN0LmVudHJpZXMoa2kuaW50ZW50c3x8e30p"
    "LmZvckVhY2goKFtpbnRlbnQsY291bnRdKSA9PiB7CiAgICAgIGNvbnN0IGNvbCA9IGludGVudD09"
    "PSdtaWVkbyc/J3ZhcigtLXJlZCknOmludGVudD09PSd1cmdlbmNpYSc/J3ZhcigtLWFtYmVyKSc6"
    "aW50ZW50PT09J2ltcGVyc29uYWNpb24nPyd2YXIoLS1yZWQpJzondmFyKC0tdGV4dDIpJzsKICAg"
    "ICAgaHRtbCArPSBzdGF0Q2FyZChpbnRlbnRMYWJlbHNbaW50ZW50XXx8aW50ZW50LCBjb3VudCAr"
    "ICcgY29pbmNpZGVuY2lhKHMpJywgY29sKTsKICAgIH0pOwogICAgaHRtbCArPSAnPC9kaXY+JzsK"
    "ICAgIGlmIChraS5tYXRjaGVzKSB7CiAgICAgIE9iamVjdC5lbnRyaWVzKGtpLm1hdGNoZXMpLmZv"
    "ckVhY2goKFtpbnRlbnQsIHdvcmRzXSkgPT4gewogICAgICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9"
    "ImZpbmRpbmcgZi0nICsgKGludGVudD09PSdtaWVkbyd8fGludGVudD09PSdpbXBlcnNvbmFjaW9u"
    "Jz8naGlnaCc6J21lZCcpICsgJyIgc3R5bGU9Im1hcmdpbi1ib3R0b206NHB4Ij4nICsKICAgICAg"
    "ICAgICc8ZGl2IGNsYXNzPSJmaS1pY29uIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDI0NSwxNTgs"
    "MTEsLjIpO2NvbG9yOnZhcigtLWFtYmVyKSI+4pqgPC9kaXY+JyArCiAgICAgICAgICAnPGRpdj48"
    "ZGl2IGNsYXNzPSJmaS10aXRsZSIgc3R5bGU9ImNvbG9yOnZhcigtLWFtYmVyKSI+JyArIGVzYyhp"
    "bnRlbnRMYWJlbHNbaW50ZW50XXx8aW50ZW50KSArICc8L2Rpdj4nICsKICAgICAgICAgICc8ZGl2"
    "IGNsYXNzPSJmaS1kZXRhaWwiPlTDqXJtaW5vczogJyArIHdvcmRzLm1hcCh3ID0+ICciJytlc2Mo"
    "dykrJyInKS5qb2luKCcsICcpICsgJzwvZGl2PjwvZGl2PjwvZGl2Pic7CiAgICAgIH0pOwogICAg"
    "fQogIH0KICBodG1sICs9IHN0YXRDYXJkKCdVUkxzIG9iZnVzY2FkYXMnLCAoYmEub2JmdXNjYXRl"
    "ZF91cmxzfHxbXSkubGVuZ3RoLCAoYmEub2JmdXNjYXRlZF91cmxzfHxbXSkubGVuZ3RoID4gMCA/"
    "ICd2YXIoLS1yZWQpJyA6IG51bGwpOwogIGh0bWwgKz0gc3RhdENhcmQoJ0N1ZXJwbyBIVE1MJywg"
    "YmEuaGFzX2h0bWwgPyAnU8OtJyA6ICdObycpOwogIGh0bWwgKz0gJzwvZGl2Pic7CgogIC8vIERl"
    "dGFsbGUgZGUgaGFsbGF6Z29zIGVuIGVsIGN1ZXJwbwogIGlmICgoYmEubWlzbWF0Y2hlZF9saW5r"
    "c3x8W10pLmxlbmd0aCA+IDApIHsKICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9InNlYy10aXRsZSIg"
    "c3R5bGU9Im1hcmdpbi10b3A6MTRweCI+TGlua3MgY29uIHRleHRvIOKJoCBkZXN0aW5vPC9kaXY+"
    "JzsKICAgIGh0bWwgKz0gJzx0YWJsZSBjbGFzcz0iZHRhYmxlIiBzdHlsZT0ibWFyZ2luLWJvdHRv"
    "bToxNHB4Ij4nICsKICAgICAgJzx0cj48dGQgY2xhc3M9InRkLWsiIHN0eWxlPSJ3aWR0aDo1MCUi"
    "PlRleHRvIHZpc2libGU8L3RkPjx0ZCBjbGFzcz0idGQtayI+RGVzdGlubyByZWFsPC90ZD48L3Ry"
    "PicgKwogICAgICAoYmEubWlzbWF0Y2hlZF9saW5rc3x8W10pLm1hcChsID0+CiAgICAgICAgJzx0"
    "cj48dGQgY2xhc3M9InRkLXYiPicgKyBlc2MobC52aXNpYmxlKSArICc8L3RkPicgKwogICAgICAg"
    "ICc8dGQgY2xhc3M9InRkLXYiIHN0eWxlPSJjb2xvcjp2YXIoLS1yZWQpIj4nICsgZXNjKGwuaHJl"
    "ZikgKyAnPC90ZD48L3RyPicKICAgICAgKS5qb2luKCcnKSArICc8L3RhYmxlPic7CiAgfQogIGlm"
    "ICgoYmEuZm9ybXN8fFtdKS5sZW5ndGggPiAwKSB7CiAgICBodG1sICs9ICc8ZGl2IGNsYXNzPSJz"
    "ZWMtdGl0bGUiIHN0eWxlPSJtYXJnaW4tdG9wOjE0cHgiPkZvcm11bGFyaW9zIGRldGVjdGFkb3M8"
    "L2Rpdj4nOwogICAgaHRtbCArPSAoYmEuZm9ybXN8fFtdKS5tYXAoZiA9PgogICAgICAnPGRpdiBj"
    "bGFzcz0iZmluZGluZyBmLWhpZ2giIHN0eWxlPSJtYXJnaW4tYm90dG9tOjVweCI+JyArCiAgICAg"
    "ICc8ZGl2IGNsYXNzPSJmaS1pY29uIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDIzOSw2OCw2OCwu"
    "MTgpO2NvbG9yOnZhcigtLXJlZCkiPuKaoDwvZGl2PicgKwogICAgICAnPGRpdiBjbGFzcz0iZmkt"
    "ZGV0YWlsIj4nICsgZXNjKGYpICsgJzwvZGl2PjwvZGl2PicKICAgICkuam9pbignJyk7CiAgfQog"
    "IGlmICgoYmEudHJhY2tpbmdfcGl4ZWxzfHxbXSkubGVuZ3RoID4gMCkgewogICAgaHRtbCArPSAn"
    "PGRpdiBjbGFzcz0ic2VjLXRpdGxlIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij5UcmFja2luZyBw"
    "aXhlbHM8L2Rpdj4nOwogICAgaHRtbCArPSAoYmEudHJhY2tpbmdfcGl4ZWxzfHxbXSkubWFwKHAg"
    "PT4KICAgICAgJzxkaXYgY2xhc3M9InVybC1pdGVtIiBzdHlsZT0iYmFja2dyb3VuZDp2YXIoLS1i"
    "ZzIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjZweDttYXJn"
    "aW4tYm90dG9tOjRweCI+JyArCiAgICAgICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi13YXJuIj5waXhl"
    "bDwvc3Bhbj48c3BhbiBzdHlsZT0iZm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEx"
    "cHgiPicgKyBlc2MocCkgKyAnPC9zcGFuPjwvZGl2PicKICAgICkuam9pbignJyk7CiAgfQogIC8v"
    "IFByZXZpZXcgY29uIGFzdW50byB5IGN1ZXJwbyBzZXBhcmFkb3MKICAvLyBUZXh0byBPQ1Igc2kg"
    "ZXN0w6EgZGlzcG9uaWJsZQogIGlmIChiYS5vY3JfdGV4dCkgewogICAgaHRtbCArPSAnPGRpdiBj"
    "bGFzcz0ic2VjLXRpdGxlIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij5UZXh0byBleHRyYcOtZG8g"
    "cG9yIE9DUjwvZGl2Pic7CiAgICBodG1sICs9ICc8ZGl2IHN0eWxlPSJiYWNrZ3JvdW5kOnJnYmEo"
    "NiwxODIsMjEyLC4wNik7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDYsMTgyLDIxMiwuMik7JyArCiAg"
    "ICAgICAgICAgICdib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjEycHggMTRweDtmb250LXNpemU6"
    "MTJweDtjb2xvcjp2YXIoLS10ZXh0Mik7bGluZS1oZWlnaHQ6MS42O21hcmdpbi1ib3R0b206OHB4"
    "Ij4nICsKICAgICAgICAgICAgJzxzcGFuIHN0eWxlPSJmb250LXNpemU6MTBweDtmb250LWZhbWls"
    "eTp2YXIoLS1tb25vKTtjb2xvcjp2YXIoLS1jeWFuKTtkaXNwbGF5OmJsb2NrO21hcmdpbi1ib3R0"
    "b206NXB4Ij5PQ1IgwrcgdGV4dG8gZGV0ZWN0YWRvIGVuIGltYWdlbjwvc3Bhbj4nICsKICAgICAg"
    "ICAgICAgZXNjKGJhLm9jcl90ZXh0KSArICc8L2Rpdj4nOwogICAgLy8gU2kgaGF5IGludGVudCBk"
    "ZWwgT0NSLCBtb3N0cmFybG8KICB9CiAgaWYgKGJhLnN1YmplY3RfbGluZSB8fCBiYS50ZXh0X3By"
    "ZXZpZXcpIHsKICAgIGh0bWwgKz0gJzxkaXYgY2xhc3M9InNlYy10aXRsZSIgc3R5bGU9Im1hcmdp"
    "bi10b3A6MTRweCI+UHJldmlldyBkZWwgY29udGVuaWRvPC9kaXY+JzsKICAgIGlmIChiYS5zdWJq"
    "ZWN0X2xpbmUpIHsKICAgICAgaHRtbCArPSAnPGRpdiBzdHlsZT0iYmFja2dyb3VuZDp2YXIoLS1i"
    "ZzIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOjhweCA4cHgg"
    "MCAwO3BhZGRpbmc6OXB4IDE0cHgiPicgKwogICAgICAgICAgICAgICc8c3BhbiBzdHlsZT0iZm9u"
    "dC1zaXplOjEwcHg7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Y29sb3I6dmFyKC0tdGV4dDMpO3Rl"
    "eHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtsZXR0ZXItc3BhY2luZzouMDhlbSI+QXN1bnRvPC9zcGFu"
    "PicgKwogICAgICAgICAgICAgICc8ZGl2IHN0eWxlPSJjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjUw"
    "MDttYXJnaW4tdG9wOjNweCI+JyArIGVzYyhiYS5zdWJqZWN0X2xpbmUpICsgJzwvZGl2PicgKwog"
    "ICAgICAgICAgICAgICc8L2Rpdj4nOwogICAgfQogICAgaWYgKGJhLnRleHRfcHJldmlldykgewog"
    "ICAgICBodG1sICs9ICc8ZGl2IGNsYXNzPSJ0ZXh0LXByZXZpZXciIHN0eWxlPSJib3JkZXItcmFk"
    "aXVzOicgKyAoYmEuc3ViamVjdF9saW5lID8gJzAgMCA4cHggOHB4JyA6ICc4cHgnKSArICc7bWFy"
    "Z2luLXRvcDowO2JvcmRlci10b3A6bm9uZSI+JyArCiAgICAgICAgICAgICAgJzxzcGFuIHN0eWxl"
    "PSJmb250LXNpemU6MTBweDtmb250LWZhbWlseTp2YXIoLS1tb25vKTtjb2xvcjp2YXIoLS10ZXh0"
    "Myk7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOi4wOGVtO2Rpc3BsYXk6"
    "YmxvY2s7bWFyZ2luLWJvdHRvbTo1cHgiPkN1ZXJwbzwvc3Bhbj4nICsKICAgICAgICAgICAgICBl"
    "c2MoYmEudGV4dF9wcmV2aWV3KSArICc8L2Rpdj4nOwogICAgfQogIH0KCiAgZWwoJ2JvZHktYW5h"
    "bHlzaXMnKS5pbm5lckhUTUwgPSBodG1sOwp9CgpmdW5jdGlvbiBzdGF0Q2FyZChsYWJlbCwgdmFs"
    "dWUsIGNvbG9yKSB7CiAgcmV0dXJuICc8ZGl2IGNsYXNzPSJib2R5LXN0YXQiPicgKwogICAgJzxk"
    "aXYgY2xhc3M9ImJvZHktc3RhdC1rIj4nICsgZXNjKGxhYmVsKSArICc8L2Rpdj4nICsKICAgICc8"
    "ZGl2IGNsYXNzPSJib2R5LXN0YXQtdiInICsgKGNvbG9yID8gJyBzdHlsZT0iY29sb3I6JyArIGNv"
    "bG9yICsgJyInIDogJycpICsgJz4nICsgZXNjKFN0cmluZyh2YWx1ZSkpICsgJzwvZGl2PicgKwog"
    "ICc8L2Rpdj4nOwp9CgpmdW5jdGlvbiB0b2dnbGVHcm91cChpZCkgewogIGNvbnN0IGJvZHkgID0g"
    "ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogIGNvbnN0IGFycm93ID0gZG9jdW1lbnQuZ2V0"
    "RWxlbWVudEJ5SWQoaWQgKyAnLWFycm93Jyk7CiAgaWYgKCFib2R5KSByZXR1cm47CiAgY29uc3Qg"
    "Y29sbGFwc2VkID0gYm9keS5zdHlsZS5kaXNwbGF5ID09PSAnbm9uZSc7CiAgYm9keS5zdHlsZS5k"
    "aXNwbGF5ID0gY29sbGFwc2VkID8gJ2Jsb2NrJyA6ICdub25lJzsKICBpZiAoYXJyb3cpIGFycm93"
    "LnRleHRDb250ZW50ID0gY29sbGFwc2VkID8gJ+KWvicgOiAn4pa4JzsKfQpmdW5jdGlvbiBjb2xs"
    "YXBzZUdyb3VwKGlkKSB7CiAgY29uc3QgYm9keSAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChp"
    "ZCk7CiAgY29uc3QgYXJyb3cgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCArICctYXJyb3cn"
    "KTsKICBpZiAoYm9keSkgIGJvZHkuc3R5bGUuZGlzcGxheSAgPSAnbm9uZSc7CiAgaWYgKGFycm93"
    "KSBhcnJvdy50ZXh0Q29udGVudCAgID0gJ+KWuCc7Cn0KCmZ1bmN0aW9uIHJpc2tMZXZlbExhYmVs"
    "KGxldmVsKSB7CiAgcmV0dXJuIHtzYWZlOidTaW4gcmllc2dvIHNpZ25pZmljYXRpdm8nLCBsb3c6"
    "J1JpZXNnbyBiYWpvJywgbWVkaXVtOidSaWVzZ28gbWVkaW8nLAogICAgICAgICAgaGlnaDonUmll"
    "c2dvIGFsdG8nLCBjcml0aWNhbDonUmllc2dvIGNyw610aWNvJ31bbGV2ZWxdIHx8IGxldmVsOwp9"
    "CgovLyDilIDilIAgRE5TIHJlbmRlciDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIAKZnVuY3Rpb24gcmVuZGVyRG5zKGQpIHsKICBjb25zdCBkbnMgPSBk"
    "LmRuc19jaGVjayB8fCB7fTsKICBjb25zdCBwYW5lbCA9IGVsKCdkbnMtcGFuZWwnKTsKCiAgLy8g"
    "Q29udGFkb3IgZW4gdGFiCiAgY29uc3Qgb2sgPSAoZG5zLnNwZl9vayA/IDEgOiAwKSArIChkbnMu"
    "ZG1hcmNfb2sgPyAxIDogMCk7CiAgaWYgKGRucy5jaGVja2VkKSB7CiAgICBlbCgndGMtZG5zJyku"
    "dGV4dENvbnRlbnQgPSAoZG5zLnNwZl9vayA/ICfinJMnIDogJ+KclycpICsgJyDCtyAnICsgKGRu"
    "cy5kbWFyY19vayA/ICfinJMnIDogJ+KclycpOwogIH0gZWxzZSB7CiAgICBlbCgndGMtZG5zJyku"
    "dGV4dENvbnRlbnQgPSAn4oCUJzsKICB9CgogIGlmICghZG5zLmNoZWNrZWQpIHsKICAgIHBhbmVs"
    "LmlubmVySFRNTCA9ICc8ZGl2IGNsYXNzPSJlbXB0eSI+JyArCiAgICAgIChkbnMuZXJyb3IgPyAn"
    "RXJyb3IgRE5TOiAnICsgZXNjKGRucy5lcnJvcikgOiAnVmVyaWZpY2FjacOzbiBETlMgbm8gZGlz"
    "cG9uaWJsZS4nKSArCiAgICAgICc8L2Rpdj4nOwogICAgcmV0dXJuOwogIH0KCiAgY29uc3Qgcm93"
    "cyA9IFsKICAgIFsnRG9taW5pbyBhbmFsaXphZG8nLCBkbnMuZG9tYWluLCBudWxsXSwKICAgIFsn"
    "U1BGIGVuIEROUycsIGRucy5zcGZfb2sKICAgICAgICA/ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1w"
    "YXNzIj5FTkNPTlRSQURPPC9zcGFuPicgKwogICAgICAgICAgKGRucy5zcGZfcG9saWN5ID8gJyZu"
    "YnNwOzxzcGFuIGNsYXNzPSJiYWRnZSBiLWluZm8iPicgKyBlc2MoZG5zLnNwZl9wb2xpY3kpICsg"
    "Jzwvc3Bhbj4nIDogJycpCiAgICAgICAgOiAnPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+Tk8g"
    "RU5DT05UUkFETzwvc3Bhbj4nLCBudWxsXSwKICAgIFsnUmVnaXN0cm8gU1BGJywgZG5zLnNwZl9y"
    "ZWNvcmQgfHwgJ+KAlCcsICdtb25vJ10sCiAgICBbJ0RNQVJDIGVuIEROUycsIGRucy5kbWFyY19v"
    "awogICAgICAgID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLXBhc3MiPkVOQ09OVFJBRE88L3NwYW4+"
    "JyArCiAgICAgICAgICAoZG5zLmRtYXJjX3BvbGljeSA/ICcmbmJzcDs8c3BhbiBjbGFzcz0iYmFk"
    "Z2UgYi1pbmZvIj5wPScgKyBlc2MoZG5zLmRtYXJjX3BvbGljeSkgKyAnPC9zcGFuPicgOiAnJykg"
    "KwogICAgICAgICAgKGRucy5kbWFyY19wY3QgIT09IDEwMCA/ICcmbmJzcDs8c3BhbiBjbGFzcz0i"
    "YmFkZ2UgYi13YXJuIj5wY3Q9JyArIGRucy5kbWFyY19wY3QgKyAnJTwvc3Bhbj4nIDogJycpCiAg"
    "ICAgICAgOiAnPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+Tk8gRU5DT05UUkFETzwvc3Bhbj4n"
    "LCBudWxsXSwKICAgIFsnUmVnaXN0cm8gRE1BUkMnLCBkbnMuZG1hcmNfcmVjb3JkIHx8ICfigJQn"
    "LCAnbW9ubyddLAogICAgWydNWCByZWNvcmRzJywgKGRucy5teF9yZWNvcmRzfHxbXSkuam9pbign"
    "IMK3ICcpIHx8ICfigJQnLCAnbW9ubyddLAogIF07CgogIGxldCBvdXQgPSAnPHRhYmxlIGNsYXNz"
    "PSJkdGFibGUiPic7CiAgcm93cy5mb3JFYWNoKChbaywgdiwgY2xzXSkgPT4gewogICAgb3V0ICs9"
    "ICc8dHI+PHRkIGNsYXNzPSJ0ZC1rIj4nICsgZXNjKGspICsgJzwvdGQ+JyArCiAgICAgICAgICAg"
    "Jzx0ZCBjbGFzcz0idGQtdicgKyAoY2xzID8gJyAnICsgY2xzIDogJycpICsgJyI+JyArIHYgKyAn"
    "PC90ZD48L3RyPic7CiAgfSk7CiAgb3V0ICs9ICc8L3RhYmxlPic7CgogIC8vIENvbXBhcmF0aXZh"
    "IGNvbiBsbyBkZWNsYXJhZG8gZW4gY2FiZWNlcmFzIHZzIEROUwogIGNvbnN0IGF1dGhTcGYgID0g"
    "KChkLmF1dGh8fHt9KS5zcGZ8fHt9KS5yZXN1bHQgfHwgJ25vbmUnOwogIGNvbnN0IGF1dGhEbWFy"
    "Yz0gKChkLmF1dGh8fHt9KS5kbWFyY3x8e30pLnJlc3VsdCB8fCAnbm9uZSc7CgogIG91dCArPSAn"
    "PGRpdiBjbGFzcz0ic2VjLXRpdGxlIiBzdHlsZT0ibWFyZ2luLXRvcDoxNHB4Ij5Db21wYXJhdGl2"
    "YSBjYWJlY2VyYXMgdnMgRE5TPC9kaXY+JzsKICBvdXQgKz0gJzx0YWJsZSBjbGFzcz0iZHRhYmxl"
    "Ij4nOwogIG91dCArPSAnPHRyPjx0ZCBjbGFzcz0idGQtayI+U1BGPC90ZD4nICsKICAgICc8dGQ+"
    "Q2FiZWNlcmFzOiAnICsgYXV0aEJhZGdlKGF1dGhTcGYpICsgJyZuYnNwOyZuYnNwO0ROUzogJyAr"
    "CiAgICAoZG5zLnNwZl9vayA/ICc8c3BhbiBjbGFzcz0iYmFkZ2UgYi1wYXNzIj5USUVORSBSRUdJ"
    "U1RSTzwvc3Bhbj4nIDogJzxzcGFuIGNsYXNzPSJiYWRnZSBiLWZhaWwiPlNJTiBSRUdJU1RSTzwv"
    "c3Bhbj4nKSArICc8L3RkPjwvdHI+JzsKICBvdXQgKz0gJzx0cj48dGQgY2xhc3M9InRkLWsiPkRN"
    "QVJDPC90ZD4nICsKICAgICc8dGQ+Q2FiZWNlcmFzOiAnICsgYXV0aEJhZGdlKGF1dGhEbWFyYykg"
    "KyAnJm5ic3A7Jm5ic3A7RE5TOiAnICsKICAgIChkbnMuZG1hcmNfb2sgPyAnPHNwYW4gY2xhc3M9"
    "ImJhZGdlIGItcGFzcyI+cD0nICsgZXNjKGRucy5kbWFyY19wb2xpY3kpICsgJzwvc3Bhbj4nIDog"
    "JzxzcGFuIGNsYXNzPSJiYWRnZSBiLWZhaWwiPlNJTiBQT0zDjVRJQ0E8L3NwYW4+JykgKyAnPC90"
    "ZD48L3RyPic7CiAgb3V0ICs9ICc8L3RhYmxlPic7CgogIHBhbmVsLmlubmVySFRNTCA9IG91dDsK"
    "fQoKLy8g4pSA4pSAIEV4cG9ydCDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
    "lIDilIDilIDilIDilIDilIDilIDilIAKZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2J0bkV4cG9y"
    "dCcpLmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgYXN5bmMgZnVuY3Rpb24oKSB7CiAgaWYgKCF3"
    "aW5kb3cuX2xhc3RSZXN1bHQpIHJldHVybjsKICB0cnkgewogICAgY29uc3QgcmVzID0gYXdhaXQg"
    "ZmV0Y2goJy9hcGkvcmVwb3J0JywgewogICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgaGVhZGVy"
    "czogeydDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24vanNvbid9LAogICAgICBib2R5OiBKU09O"
    "LnN0cmluZ2lmeSh3aW5kb3cuX2xhc3RSZXN1bHQpCiAgICB9KTsKICAgIGlmICghcmVzLm9rKSB0"
    "aHJvdyBuZXcgRXJyb3IoJ0Vycm9yIGdlbmVyYW5kbyBpbmZvcm1lJyk7CiAgICBjb25zdCBibG9i"
    "ID0gYXdhaXQgcmVzLmJsb2IoKTsKICAgIGNvbnN0IHVybCAgPSBVUkwuY3JlYXRlT2JqZWN0VVJM"
    "KGJsb2IpOwogICAgY29uc3QgYSAgICA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2EnKTsKICAg"
    "IGEuaHJlZiAgICAgPSB1cmw7CiAgICBjb25zdCBmbmFtZSA9ICh3aW5kb3cuX2xhc3RSZXN1bHQu"
    "ZmlsZW5hbWUgfHwgJ2VtYWlsJykucmVwbGFjZSgvXC5bXi5dKyQvLCAnJyk7CiAgICBhLmRvd25s"
    "b2FkID0gJ21haWxwcm9iZS0nICsgZm5hbWUgKyAnLmh0bWwnOwogICAgZG9jdW1lbnQuYm9keS5h"
    "cHBlbmRDaGlsZChhKTsKICAgIGEuY2xpY2soKTsKICAgIGRvY3VtZW50LmJvZHkucmVtb3ZlQ2hp"
    "bGQoYSk7CiAgICBVUkwucmV2b2tlT2JqZWN0VVJMKHVybCk7CiAgfSBjYXRjaChlKSB7CiAgICBh"
    "bGVydCgnRXJyb3IgYWwgZXhwb3J0YXI6ICcgKyBlLm1lc3NhZ2UpOwogIH0KfSk7CgovLyDilIDi"
    "lIAgSW50ZWxpZ2VuY2lhIGRlIGFtZW5hemFzIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
    "gOKUgOKUgOKUgOKUgOKUgAoKbGV0IF9jdXJyZW50QW5hbHlzaXMgPSBudWxsOyAgLy8gcmVzdWx0"
    "YWRvIGNvbXBsZXRvIGRlbCBhbsOhbGlzaXMgYWN0dWFsCgphc3luYyBmdW5jdGlvbiBsb2FkQ29u"
    "ZmlnKCkgewogIHRyeSB7CiAgICBjb25zdCByID0gYXdhaXQgZmV0Y2goJy9hcGkvY29uZmlnJyk7"
    "CiAgICBpZiAoIXIub2spIHJldHVybjsKICAgIGNvbnN0IGNmZyA9IGF3YWl0IHIuanNvbigpOwog"
    "ICAgaWYgKGNmZy52aXJ1c3RvdGFsX2tleSkgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjZmct"
    "dnQta2V5JykudmFsdWUgICAgICA9IGNmZy52aXJ1c3RvdGFsX2tleTsKICAgIGlmIChjZmcuYWJ1"
    "c2VpcGRiX2tleSkgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY2ZnLWFidXNlLWtleScpLnZh"
    "bHVlICAgID0gY2ZnLmFidXNlaXBkYl9rZXk7CiAgICBpZiAoY2ZnLmlwaW5mb190b2tlbikgICAg"
    "ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NmZy1pcGluZm8tdG9rZW4nKS52YWx1ZSAgPSBjZmcu"
    "aXBpbmZvX3Rva2VuOwogIH0gY2F0Y2goZSkge30KfQpsb2FkQ29uZmlnKCk7Cgpkb2N1bWVudC5n"
    "ZXRFbGVtZW50QnlJZCgnYnRuLXNhdmUtY2ZnJykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBh"
    "c3luYyBmdW5jdGlvbigpIHsKICBjb25zdCBib2R5ID0gewogICAgdmlydXN0b3RhbF9rZXk6IGRv"
    "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdjZmctdnQta2V5JykudmFsdWUudHJpbSgpLAogICAgYWJ1"
    "c2VpcGRiX2tleTogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjZmctYWJ1c2Uta2V5JykudmFs"
    "dWUudHJpbSgpLAogICAgaXBpbmZvX3Rva2VuOiAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdj"
    "ZmctaXBpbmZvLXRva2VuJykudmFsdWUudHJpbSgpLAogIH07CiAgdHJ5IHsKICAgIGNvbnN0IHIg"
    "PSBhd2FpdCBmZXRjaCgnL2FwaS9jb25maWcnLCB7CiAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAg"
    "ICBoZWFkZXJzOiB7J0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJ30sCiAgICAgIGJv"
    "ZHk6IEpTT04uc3RyaW5naWZ5KGJvZHkpCiAgICB9KTsKICAgIGNvbnN0IGQgPSBhd2FpdCByLmpz"
    "b24oKTsKICAgIGNvbnN0IHN0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NmZy1zdGF0dXMn"
    "KTsKICAgIGlmIChkLm9rKSB7CiAgICAgIHN0LnRleHRDb250ZW50ID0gJ+KckyBHdWFyZGFkbyBj"
    "b3JyZWN0YW1lbnRlJzsKICAgICAgc3Quc3R5bGUuY29sb3IgPSAndmFyKC0tZ3JlZW4pJzsKICAg"
    "IH0gZWxzZSB7CiAgICAgIHN0LnRleHRDb250ZW50ID0gJ+KclyBFcnJvciBhbCBndWFyZGFyJzsK"
    "ICAgICAgc3Quc3R5bGUuY29sb3IgPSAndmFyKC0tcmVkKSc7CiAgICB9CiAgICBzZXRUaW1lb3V0"
    "KCgpID0+IHsgc3QudGV4dENvbnRlbnQgPSAnJzsgfSwgMzAwMCk7CiAgfSBjYXRjaChlKSB7CiAg"
    "ICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY2ZnLXN0YXR1cycpLnRleHRDb250ZW50ID0gJ+Kc"
    "lyAnICsgZS5tZXNzYWdlOwogIH0KfSk7CgovLyBDdWFuZG8gc2UgaGFjZSBjbGljIGVuIGxhIHBl"
    "c3Rhw7FhIEludGVsaWdlbmNpYSwgbGFuemFyIGVucmlxdWVjaW1pZW50bwpkb2N1bWVudC5nZXRF"
    "bGVtZW50QnlJZCgndGFicy1yb3cnKS5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsIGZ1bmN0aW9u"
    "KGUpIHsKICBjb25zdCB0YWIgPSBlLnRhcmdldC5jbG9zZXN0KCdbZGF0YS10YWJdJyk7CiAgaWYg"
    "KHRhYiAmJiB0YWIuZGF0YXNldC50YWIgPT09ICdpbnRlbGlnZW5jaWEnICYmIF9jdXJyZW50QW5h"
    "bHlzaXMpIHsKICAgIHJ1bkVucmljaG1lbnQoX2N1cnJlbnRBbmFseXNpcyk7CiAgfQp9KTsKCmxl"
    "dCBfZW5yaWNobWVudERvbmUgPSBmYWxzZTsKbGV0IF9lbnJpY2htZW50UnVubmluZyA9IGZhbHNl"
    "OwoKZnVuY3Rpb24gcmVzZXRFbnJpY2htZW50KCkgewogIF9lbnJpY2htZW50RG9uZSA9IGZhbHNl"
    "OwogIF9lbnJpY2htZW50UnVubmluZyA9IGZhbHNlOwogIGVsKCd0Yy1pbnRlbCcpLnRleHRDb250"
    "ZW50ID0gJ+KAlCc7CiAgZWwoJ2ludGVsLWxvYWRpbmcnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUn"
    "OwogIGVsKCdpbnRlbC1jb250ZW50Jykuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICBlbCgnaW50"
    "ZWwtbm8tY29uZmlnJykuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICBlbCgnaW50ZWwtY29uZmln"
    "LXBhbmVsJykuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7Cn0KCmFzeW5jIGZ1bmN0aW9uIHJ1bkVu"
    "cmljaG1lbnQoYW5hbHlzaXMpIHsKICBpZiAoX2VucmljaG1lbnREb25lIHx8IF9lbnJpY2htZW50"
    "UnVubmluZykgcmV0dXJuOwogIF9lbnJpY2htZW50UnVubmluZyA9IHRydWU7CgogIGVsKCdpbnRl"
    "bC1jb25maWctcGFuZWwnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogIGVsKCdpbnRlbC1jb250"
    "ZW50Jykuc3R5bGUuZGlzcGxheSAgICAgPSAnbm9uZSc7CiAgZWwoJ2ludGVsLW5vLWNvbmZpZycp"
    "LnN0eWxlLmRpc3BsYXkgICA9ICdub25lJzsKICBlbCgnaW50ZWwtbG9hZGluZycpLnN0eWxlLmRp"
    "c3BsYXkgICAgID0gJ2Jsb2NrJzsKCiAgLy8gUmVjb3BpbGFyIElQcyB5IFVSTHMgZGVsIGFuw6Fs"
    "aXNpcwogIGNvbnN0IGlwcyAgPSBbLi4ubmV3IFNldCgKICAgIGFuYWx5c2lzLmhvcHMuZmlsdGVy"
    "KGggPT4gaC5pcCAmJiBoLmlwX3R5cGUgPT09ICdwdWJsaWMnKS5tYXAoaCA9PiBoLmlwKQogICAg"
    "LmNvbmNhdChhbmFseXNpcy5maXJzdF9wdWJsaWNfaXAgPyBbYW5hbHlzaXMuZmlyc3RfcHVibGlj"
    "X2lwXSA6IFtdKQogICldOwogIGNvbnN0IHVybHMgPSAoYW5hbHlzaXMudXJscyB8fCBbXSkubWFw"
    "KHUgPT4gdS51cmwpOwoKICBpZiAoaXBzLmxlbmd0aCA9PT0gMCAmJiB1cmxzLmxlbmd0aCA9PT0g"
    "MCkgewogICAgZWwoJ2ludGVsLWxvYWRpbmcnKS5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogICAg"
    "ZWwoJ2ludGVsLWNvbnRlbnQnKS5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgIGVsKCdpbnRl"
    "bC1pcHMnKS5pbm5lckhUTUwgID0gJzxkaXYgY2xhc3M9ImVtcHR5Ij5ObyBzZSBkZXRlY3Rhcm9u"
    "IElQcyBww7pibGljYXMgZW4gbGEgcnV0YS48L2Rpdj4nOwogICAgZWwoJ2ludGVsLXVybHMnKS5p"
    "bm5lckhUTUwgPSAnPGRpdiBjbGFzcz0iZW1wdHkiPk5vIHNlIGRldGVjdGFyb24gVVJMcyBlbiBl"
    "bCBjdWVycG8uPC9kaXY+JzsKICAgIF9lbnJpY2htZW50RG9uZSA9IHRydWU7IF9lbnJpY2htZW50"
    "UnVubmluZyA9IGZhbHNlOwogICAgcmV0dXJuOwogIH0KCiAgZWwoJ2ludGVsLWxvYWRpbmctbXNn"
    "JykudGV4dENvbnRlbnQgPQogICAgYENvbnN1bHRhbmRvICR7aXBzLmxlbmd0aH0gSVAocykgeSAk"
    "e3VybHMubGVuZ3RofSBVUkwocykuLi5gOwoKICB0cnkgewogICAgY29uc3QgciA9IGF3YWl0IGZl"
    "dGNoKCcvYXBpL2VucmljaCcsIHsKICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgIGhlYWRlcnM6"
    "IHsnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nfSwKICAgICAgYm9keTogSlNPTi5z"
    "dHJpbmdpZnkoeyBpcHMsIHVybHMgfSkKICAgIH0pOwogICAgY29uc3QgZGF0YSA9IGF3YWl0IHIu"
    "anNvbigpOwoKICAgIGlmIChkYXRhLmRldGFpbCkgewogICAgICBlbCgnaW50ZWwtbG9hZGluZycp"
    "LnN0eWxlLmRpc3BsYXkgICA9ICdub25lJzsKICAgICAgZWwoJ2ludGVsLW5vLWNvbmZpZycpLnN0"
    "eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICBlbCgnaW50ZWwtY29uZmlnLXBhbmVsJykuc3R5"
    "bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgIF9lbnJpY2htZW50RG9uZSA9IGZhbHNlOyBfZW5y"
    "aWNobWVudFJ1bm5pbmcgPSBmYWxzZTsKICAgICAgcmV0dXJuOwogICAgfQoKICAgIGVsKCdpbnRl"
    "bC1sb2FkaW5nJykuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgIGVsKCdpbnRlbC1jb250ZW50"
    "Jykuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICBlbCgnaW50ZWwtY29uZmlnLXBhbmVsJyku"
    "c3R5bGUuZGlzcGxheSA9ICdibG9jayc7CgogICAgcmVuZGVySW50ZWxJUHMoZGF0YS5pcHMgfHwg"
    "W10pOwogICAgcmVuZGVySW50ZWxVUkxzKGRhdGEudXJscyB8fCBbXSk7CgogICAgLy8gQ2FsY3Vs"
    "YXIgaW5kaWNhZG9yZXMgcGFyYSBlbCB0YWIgY291bnRlcgogICAgY29uc3QgdGhyZWF0cyA9IChk"
    "YXRhLmlwcyB8fCBbXSkuZmlsdGVyKGkgPT4gaS5hYnVzZV9zY29yZSA+IDIwIHx8IGkudnRfbWFs"
    "aWNpb3VzID4gMCkubGVuZ3RoCiAgICAgICAgICAgICAgICAgICsgKGRhdGEudXJscyB8fCBbXSku"
    "ZmlsdGVyKHUgPT4gdS52dF9tYWxpY2lvdXMgPiAwIHx8IHUuZG9tYWluX2ZyZXNoKS5sZW5ndGg7"
    "CiAgICBlbCgndGMtaW50ZWwnKS50ZXh0Q29udGVudCA9IHRocmVhdHMgPiAwID8gJ+KaoCcgKyB0"
    "aHJlYXRzIDogJ+Kckyc7CiAgICBlbCgndGMtaW50ZWwnKS5zdHlsZS5jb2xvciAgPSB0aHJlYXRz"
    "ID4gMCA/ICd2YXIoLS1yZWQpJyA6ICd2YXIoLS1ncmVlbiknOwoKICAgIF9lbnJpY2htZW50RG9u"
    "ZSA9IHRydWU7IF9lbnJpY2htZW50UnVubmluZyA9IGZhbHNlOwoKICB9IGNhdGNoKGUpIHsKICAg"
    "IGVsKCdpbnRlbC1sb2FkaW5nJykuc3R5bGUuZGlzcGxheSAgID0gJ25vbmUnOwogICAgZWwoJ2lu"
    "dGVsLWNvbmZpZy1wYW5lbCcpLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgZWwoJ2ludGVs"
    "LW5vLWNvbmZpZycpLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgZWwoJ2ludGVsLW5vLWNv"
    "bmZpZycpLnF1ZXJ5U2VsZWN0b3IoJy53YXJuLWJvZHknKS50ZXh0Q29udGVudCA9ICdFcnJvcjog"
    "JyArIGUubWVzc2FnZTsKICAgIF9lbnJpY2htZW50RG9uZSA9IGZhbHNlOyBfZW5yaWNobWVudFJ1"
    "bm5pbmcgPSBmYWxzZTsKICB9Cn0KCmZ1bmN0aW9uIHJlbmRlckludGVsSVBzKGlwcykgewogIGlm"
    "ICghaXBzLmxlbmd0aCkgewogICAgZWwoJ2ludGVsLWlwcycpLmlubmVySFRNTCA9ICc8ZGl2IGNs"
    "YXNzPSJlbXB0eSI+U2luIElQcyBww7pibGljYXMgcGFyYSBhbmFsaXphci48L2Rpdj4nOwogICAg"
    "cmV0dXJuOwogIH0KICBlbCgnaW50ZWwtaXBzJykuaW5uZXJIVE1MID0gaXBzLm1hcChpcCA9PiB7"
    "CiAgICBjb25zdCBhYnVzZUNvbG9yID0gaXAuYWJ1c2Vfc2NvcmUgPCAwID8gJ3ZhcigtLXRleHQz"
    "KScKICAgICAgICAgICAgICAgICAgICAgOiBpcC5hYnVzZV9zY29yZSA+PSA1MCA/ICd2YXIoLS1y"
    "ZWQpJwogICAgICAgICAgICAgICAgICAgICA6IGlwLmFidXNlX3Njb3JlID49IDIwID8gJ3Zhcigt"
    "LWFtYmVyKScgOiAndmFyKC0tZ3JlZW4pJzsKICAgIGNvbnN0IHZ0QmFkID0gaXAudnRfbWFsaWNp"
    "b3VzID4gMCB8fCBpcC52dF9zdXNwaWNpb3VzID4gMDsKICAgIHJldHVybiBgPGRpdiBjbGFzcz0i"
    "aWNhcmQiIHN0eWxlPSJtYXJnaW4tYm90dG9tOjhweDtib3JkZXItY29sb3I6JHtpcC5hYnVzZV9z"
    "Y29yZSA+PSA1MCB8fCB2dEJhZCA/ICdyZ2JhKDIzOSw2OCw2OCwuMzUpJyA6ICd2YXIoLS1ib3Jk"
    "ZXIpJ30iPgogICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OmZsZXg7Z2FwOjEwcHg7YWxpZ24taXRl"
    "bXM6Y2VudGVyO21hcmdpbi1ib3R0b206OHB4O2ZsZXgtd3JhcDp3cmFwIj4KICAgICAgICA8c3Bh"
    "biBzdHlsZT0iZm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEzcHg7Y29sb3I6I2Zm"
    "Zjtmb250LXdlaWdodDo1MDAiPiR7ZXNjKGlwLmlwKX08L3NwYW4+CiAgICAgICAgJHtpcC5jb3Vu"
    "dHJ5ID8gYDxzcGFuIGNsYXNzPSJiYWRnZSBiLWluZm8iPiR7ZXNjKGlwLmNvdW50cnlfY29kZSl9"
    "ICR7ZXNjKGlwLmNpdHkgfHwgaXAuY291bnRyeSl9PC9zcGFuPmAgOiAnJ30KICAgICAgICAke2lw"
    "LmFzbiA/IGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1ub25lIj4ke2VzYyhpcC5hc24pfTwvc3Bhbj5g"
    "IDogJyd9CiAgICAgICAgJHtpcC5pc190b3IgPyAnPHNwYW4gY2xhc3M9ImJhZGdlIGItZmFpbCI+"
    "VE9SPC9zcGFuPicgOiAnJ30KICAgICAgICAke2lwLnZ0X21hbGljaW91cyA+IDAgPyBgPHNwYW4g"
    "Y2xhc3M9ImJhZGdlIGItZmFpbCI+VlQ6ICR7aXAudnRfbWFsaWNpb3VzfSBtYWxpY2lvc28ocyk8"
    "L3NwYW4+YCA6ICcnfQogICAgICAgICR7aXAuYWJ1c2Vfc2NvcmUgPj0gMCA/IGA8c3BhbiBjbGFz"
    "cz0iYmFkZ2UiIHN0eWxlPSJiYWNrZ3JvdW5kOnJnYmEoMTI4LDEyOCwxMjgsLjEpO2JvcmRlcjox"
    "cHggc29saWQgdmFyKC0tYm9yZGVyKSI+CiAgICAgICAgICBBYnVzZTogPHNwYW4gc3R5bGU9ImNv"
    "bG9yOiR7YWJ1c2VDb2xvcn07Zm9udC13ZWlnaHQ6NTAwIj4ke2lwLmFidXNlX3Njb3JlfSU8L3Nw"
    "YW4+PC9zcGFuPmAgOiAnJ30KICAgICAgPC9kaXY+CiAgICAgIDx0YWJsZSBjbGFzcz0iZHRhYmxl"
    "IiBzdHlsZT0iZm9udC1zaXplOjEycHgiPgogICAgICAgICR7aXAub3JnID8gYDx0cj48dGQgY2xh"
    "c3M9InRkLWsiPk9yZ2FuaXphY2nDs248L3RkPjx0ZCBjbGFzcz0idGQtdiI+JHtlc2MoaXAub3Jn"
    "KX08L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7aXAuYWJ1c2Vfc2NvcmUgPj0gMCA/IGA8dHI+"
    "PHRkIGNsYXNzPSJ0ZC1rIj5BYnVzZUlQREI8L3RkPjx0ZCBjbGFzcz0idGQtdiI+CiAgICAgICAg"
    "ICBTY29yZTogPHNwYW4gc3R5bGU9ImNvbG9yOiR7YWJ1c2VDb2xvcn07Zm9udC13ZWlnaHQ6NTAw"
    "Ij4ke2lwLmFidXNlX3Njb3JlfSU8L3NwYW4+CiAgICAgICAgICDCtyAke2lwLmFidXNlX3JlcG9y"
    "dHN9IHJlcG9ydGUocykKICAgICAgICAgICR7aXAuYWJ1c2VfbGFzdCA/IGDCtyDDmmx0aW1vOiAk"
    "e2VzYyhpcC5hYnVzZV9sYXN0KX1gIDogJyd9CiAgICAgICAgPC90ZD48L3RyPmAgOiAnJ30KICAg"
    "ICAgICAke2lwLnZ0X21hbGljaW91cyA+PSAwID8gYDx0cj48dGQgY2xhc3M9InRkLWsiPlZpcnVz"
    "VG90YWw8L3RkPjx0ZCBjbGFzcz0idGQtdiI+CiAgICAgICAgICA8c3BhbiBzdHlsZT0iY29sb3I6"
    "JHtpcC52dF9tYWxpY2lvdXM+MD8ndmFyKC0tcmVkKSc6J3ZhcigtLWdyZWVuKSd9Ij7inJUgJHtp"
    "cC52dF9tYWxpY2lvdXN9PC9zcGFuPiBtYWxpY2lvc29zCiAgICAgICAgICDCtyA8c3BhbiBzdHls"
    "ZT0iY29sb3I6dmFyKC0tYW1iZXIpIj7imqAgJHtpcC52dF9zdXNwaWNpb3VzfTwvc3Bhbj4gc29z"
    "cGVjaG9zb3MKICAgICAgICAgIMK3IOKckyAke2lwLnZ0X2hhcm1sZXNzfSBsaW1waW9zCiAgICAg"
    "ICAgICAke2lwLnZ0X2xpbmsgPyBgwrcgPGEgaHJlZj0iJHtlc2MoaXAudnRfbGluayl9IiB0YXJn"
    "ZXQ9Il9ibGFuayIgc3R5bGU9ImNvbG9yOnZhcigtLWFjY2VudCk7Zm9udC1zaXplOjExcHgiPnZl"
    "ciBlbiBWVCDihpI8L2E+YCA6ICcnfQogICAgICAgIDwvdGQ+PC90cj5gIDogJyd9CiAgICAgICAg"
    "JHtpcC5zb3VyY2VzLmxlbmd0aCA/IGA8dHI+PHRkIGNsYXNzPSJ0ZC1rIj5GdWVudGVzPC90ZD48"
    "dGQgY2xhc3M9InRkLXYiIHN0eWxlPSJjb2xvcjp2YXIoLS10ZXh0Myk7Zm9udC1mYW1pbHk6dmFy"
    "KC0tbW9ubyk7Zm9udC1zaXplOjExcHgiPiR7aXAuc291cmNlcy5qb2luKCcgwrcgJyl9PC90ZD48"
    "L3RyPmAgOiAnJ30KICAgICAgICAke2lwLmVycm9yID8gYDx0cj48dGQgY2xhc3M9InRkLWsiIHN0"
    "eWxlPSJjb2xvcjp2YXIoLS1hbWJlcikiPkF2aXNvczwvdGQ+PHRkIGNsYXNzPSJ0ZC12IiBzdHls"
    "ZT0iY29sb3I6dmFyKC0tYW1iZXIpO2ZvbnQtc2l6ZToxMXB4Ij4ke2VzYyhpcC5lcnJvcil9PC90"
    "ZD48L3RyPmAgOiAnJ30KICAgICAgPC90YWJsZT4KICAgIDwvZGl2PmA7CiAgfSkuam9pbignJyk7"
    "Cn0KCmZ1bmN0aW9uIHJlbmRlckludGVsVVJMcyh1cmxzKSB7CiAgaWYgKCF1cmxzLmxlbmd0aCkg"
    "ewogICAgZWwoJ2ludGVsLXVybHMnKS5pbm5lckhUTUwgPSAnPGRpdiBjbGFzcz0iZW1wdHkiPlNp"
    "biBVUkxzIHBhcmEgYW5hbGl6YXIuPC9kaXY+JzsKICAgIHJldHVybjsKICB9CiAgZWwoJ2ludGVs"
    "LXVybHMnKS5pbm5lckhUTUwgPSB1cmxzLm1hcCh1ID0+IHsKICAgIGNvbnN0IHZ0QmFkID0gdS52"
    "dF9tYWxpY2lvdXMgPiAwIHx8IHUudnRfc3VzcGljaW91cyA+IDA7CiAgICBjb25zdCBmcmVzaCAg"
    "PSB1LmRvbWFpbl9mcmVzaDsKICAgIGNvbnN0IGJvcmRlckNvbCA9IHZ0QmFkID8gJ3JnYmEoMjM5"
    "LDY4LDY4LC4zNSknIDogZnJlc2ggPyAncmdiYSgyNDUsMTU4LDExLC4zKScgOiAndmFyKC0tYm9y"
    "ZGVyKSc7CiAgICByZXR1cm4gYDxkaXYgY2xhc3M9ImljYXJkIiBzdHlsZT0ibWFyZ2luLWJvdHRv"
    "bTo4cHg7Ym9yZGVyLWNvbG9yOiR7Ym9yZGVyQ29sfSI+CiAgICAgIDxkaXYgc3R5bGU9ImRpc3Bs"
    "YXk6ZmxleDtnYXA6OHB4O2FsaWduLWl0ZW1zOmNlbnRlcjttYXJnaW4tYm90dG9tOjhweDtmbGV4"
    "LXdyYXA6d3JhcCI+CiAgICAgICAgPHNwYW4gc3R5bGU9ImZvbnQtZmFtaWx5OnZhcigtLW1vbm8p"
    "O2ZvbnQtc2l6ZToxMnB4O2NvbG9yOiNmZmY7d29yZC1icmVhazpicmVhay1hbGwiPiR7ZXNjKHUu"
    "dXJsKX08L3NwYW4+CiAgICAgICAgJHt2dEJhZCA/IGA8c3BhbiBjbGFzcz0iYmFkZ2UgYi1mYWls"
    "Ij5WVDogJHt1LnZ0X21hbGljaW91c30gbWFsaWNpb3NvKHMpPC9zcGFuPmAgOiAnJ30KICAgICAg"
    "ICAke2ZyZXNoID8gJzxzcGFuIGNsYXNzPSJiYWRnZSBiLXdhcm4iPkRvbWluaW8gcmVjaWVudGU8"
    "L3NwYW4+JyA6ICcnfQogICAgICA8L2Rpdj4KICAgICAgPHRhYmxlIGNsYXNzPSJkdGFibGUiIHN0"
    "eWxlPSJmb250LXNpemU6MTJweCI+CiAgICAgICAgJHt1LmRvbWFpbl9hZ2VfZGF5cyA+PSAwID8g"
    "YDx0cj48dGQgY2xhc3M9InRkLWsiPkFudGlnw7xlZGFkIGRvbWluaW88L3RkPjx0ZCBjbGFzcz0i"
    "dGQtdiI+CiAgICAgICAgICA8c3BhbiBzdHlsZT0iY29sb3I6JHtmcmVzaD8ndmFyKC0tYW1iZXIp"
    "JzondmFyKC0tdGV4dCknfSI+CiAgICAgICAgICAgICR7ZnJlc2ggPyAn4pqgICcgOiAnJ30ke3Uu"
    "ZG9tYWluX2FnZV9kYXlzfSBkw61hcwogICAgICAgICAgICAke2ZyZXNoID8gJ+KAlCBkb21pbmlv"
    "IHJlZ2lzdHJhZG8gaGFjZSBtZW5vcyBkZSAzMCBkw61hcycgOiAnJ30KICAgICAgICAgIDwvc3Bh"
    "bj4KICAgICAgICA8L3RkPjwvdHI+YCA6ICcnfQogICAgICAgICR7dS53aG9pc19jcmVhdGVkID8g"
    "YDx0cj48dGQgY2xhc3M9InRkLWsiPkZlY2hhIHJlZ2lzdHJvPC90ZD48dGQgY2xhc3M9InRkLXYi"
    "PiR7ZXNjKHUud2hvaXNfY3JlYXRlZCl9PC90ZD48L3RyPmAgOiAnJ30KICAgICAgICAke3Uud2hv"
    "aXNfcmVnaXN0cmFyID8gYDx0cj48dGQgY2xhc3M9InRkLWsiPlJlZ2lzdHJhcjwvdGQ+PHRkIGNs"
    "YXNzPSJ0ZC12Ij4ke2VzYyh1Lndob2lzX3JlZ2lzdHJhcil9PC90ZD48L3RyPmAgOiAnJ30KICAg"
    "ICAgICAke3UudnRfbWFsaWNpb3VzID49IDAgPyBgPHRyPjx0ZCBjbGFzcz0idGQtayI+VmlydXNU"
    "b3RhbDwvdGQ+PHRkIGNsYXNzPSJ0ZC12Ij4KICAgICAgICAgIDxzcGFuIHN0eWxlPSJjb2xvcjok"
    "e3UudnRfbWFsaWNpb3VzPjA/J3ZhcigtLXJlZCknOid2YXIoLS1ncmVlbiknfSI+4pyVICR7dS52"
    "dF9tYWxpY2lvdXN9PC9zcGFuPiBtYWxpY2lvc29zCiAgICAgICAgICDCtyA8c3BhbiBzdHlsZT0i"
    "Y29sb3I6dmFyKC0tYW1iZXIpIj7imqAgJHt1LnZ0X3N1c3BpY2lvdXN9PC9zcGFuPiBzb3NwZWNo"
    "b3NvcwogICAgICAgICAgwrcg4pyTICR7dS52dF9oYXJtbGVzc30gbGltcGlvcwogICAgICAgICAg"
    "JHt1LnZ0X2xpbmsgPyBgwrcgPGEgaHJlZj0iJHtlc2ModS52dF9saW5rKX0iIHRhcmdldD0iX2Js"
    "YW5rIiBzdHlsZT0iY29sb3I6dmFyKC0tYWNjZW50KTtmb250LXNpemU6MTFweCI+dmVyIGVuIFZU"
    "IOKGkjwvYT5gIDogJyd9CiAgICAgICAgPC90ZD48L3RyPmAgOiAnJ30KICAgICAgICAke3Uuc291"
    "cmNlcy5sZW5ndGggPyBgPHRyPjx0ZCBjbGFzcz0idGQtayI+RnVlbnRlczwvdGQ+PHRkIGNsYXNz"
    "PSJ0ZC12IiBzdHlsZT0iY29sb3I6dmFyKC0tdGV4dDMpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8p"
    "O2ZvbnQtc2l6ZToxMXB4Ij4ke3Uuc291cmNlcy5qb2luKCcgwrcgJyl9PC90ZD48L3RyPmAgOiAn"
    "J30KICAgICAgICAke3UuZXJyb3IgPyBgPHRyPjx0ZCBjbGFzcz0idGQtayIgc3R5bGU9ImNvbG9y"
    "OnZhcigtLWFtYmVyKSI+QXZpc29zPC90ZD48dGQgY2xhc3M9InRkLXYiIHN0eWxlPSJjb2xvcjp2"
    "YXIoLS1hbWJlcik7Zm9udC1zaXplOjExcHgiPiR7ZXNjKHUuZXJyb3IpfTwvdGQ+PC90cj5gIDog"
    "Jyd9CiAgICAgIDwvdGFibGU+CiAgICA8L2Rpdj5gOwogIH0pLmpvaW4oJycpOwp9CgoKPC9zY3Jp"
    "cHQ+CjwvYm9keT4KPC9odG1sPgo="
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


# ═══════════════════════════════════════════════════════════════
# MÓDULO 6 — CAPACIDADES AVANZADAS
# ═══════════════════════════════════════════════════════════════

# ── M6.1: Extracción de IOCs estructurada ───────────────────

_IOC_IP_RE    = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
_IOC_HASH_MD5 = re.compile(r'\b[0-9a-fA-F]{32}\b')
_IOC_HASH_SHA1= re.compile(r'\b[0-9a-fA-F]{40}\b')
_IOC_HASH_SHA2= re.compile(r'\b[0-9a-fA-F]{64}\b')
_IOC_CVE_RE   = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
_IOC_DOMAIN_RE= re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|es|ru|cn|tk|ml|xyz|top|info|biz|online|site|web|app|dev|cloud|shop|store)\b')

_PRIVATE_NETS = [
    re.compile(r'^10\.'), re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'), re.compile(r'^0\.'),
]

def extract_iocs(text: str, subject: str = '', from_domain: str = '') -> dict:
    """
    Extrae IOCs (Indicators of Compromise) del cuerpo y cabeceras del email:
    IPs públicas, dominios sospechosos, hashes MD5/SHA1/SHA256 y CVEs.
    """
    combined = (text or '') + ' ' + (subject or '')

    # IPs — filtrar privadas y loopback
    raw_ips = _IOC_IP_RE.findall(combined)
    public_ips = []
    for ip in raw_ips:
        if not any(p.match(ip) for p in _PRIVATE_NETS):
            if ip not in public_ips:
                public_ips.append(ip)

    # Dominios — excluir el dominio remitente y subdominios conocidos
    raw_domains = _IOC_DOMAIN_RE.findall(combined)
    domains = []
    for d in raw_domains:
        d_low = d.lower()
        if from_domain and (d_low == from_domain or d_low.endswith('.'+from_domain)):
            continue
        # Excluir TLDs comunes de texto normal (e.g. "example.com" en firmas)
        if d_low not in domains and len(d_low) > 5:
            domains.append(d_low)

    # Hashes
    sha256 = list(set(_IOC_HASH_SHA2.findall(combined)))
    sha1   = list(set(_IOC_HASH_SHA1.findall(combined)))
    md5    = list(set(_IOC_HASH_MD5.findall(combined)))

    # CVEs
    cves = list(set(_IOC_CVE_RE.findall(combined)))

    return {
        'ips':     public_ips[:20],
        'domains': domains[:30],
        'hashes':  {'md5': md5[:10], 'sha1': sha1[:10], 'sha256': sha256[:10]},
        'cves':    cves[:20],
        'total':   len(public_ips) + len(domains) + len(cves) + len(md5) + len(sha1) + len(sha256),
    }


# ── M6.2: Detección de QR codes en imágenes ─────────────────

def _get_qr_decoder():
    """
    Devuelve una función decode(PIL.Image) -> list[str] usando la librería
    disponible en el sistema. Orden de preferencia:
    1. pyzbar  (requiere libzbar nativa — Linux/Mac)
    2. zxingcpp (wheel puro, funciona en Windows sin DLLs extra)
    3. opencv  (fallback adicional)
    Si ninguna está disponible devuelve None.
    """
    # 1. pyzbar
    try:
        from pyzbar.pyzbar import decode as _pyz_decode
        from PIL import Image as _PILImage
        import numpy as _np
        def _pyz(img):
            results = _pyz_decode(img)
            return [r.data.decode('utf-8', errors='replace') for r in results]
        # Test rápido — si falla la DLL lanzará OSError/ImportError aquí
        _pyz(_PILImage.new('RGB', (10, 10)))
        return _pyz
    except Exception:
        pass
    # 2. zxingcpp (pip install zxing-cpp)
    try:
        import zxingcpp as _zx
        import numpy as _np
        def _zxing(img):
            arr = _np.array(img.convert('RGB'))
            results = _zx.read_barcodes(arr)
            return [r.text for r in results if r.text]
        return _zxing
    except Exception:
        pass
    # 3. opencv
    try:
        import cv2 as _cv2
        import numpy as _np
        def _cv(img):
            arr = _np.array(img.convert('RGB'))
            bgr = _cv2.cvtColor(arr, _cv2.COLOR_RGB2BGR)
            det = _cv2.QRCodeDetector()
            data, _, _ = det.detectAndDecode(bgr)
            return [data] if data else []
        return _cv
    except Exception:
        pass
    return None

_QR_DECODER = None  # se inicializa lazy

def extract_qr_from_email(html_body: str, msg_obj=None) -> list:
    """
    Detecta y decodifica QR codes en imágenes del email.
    Usa pyzbar, zxing-cpp u opencv según disponibilidad.
    En Windows, pyzbar necesita libzbar.dll; si falla se usa zxing-cpp automáticamente.
    Devuelve lista de URLs/datos extraídos del QR.
    """
    global _QR_DECODER
    if _QR_DECODER is None:
        _QR_DECODER = _get_qr_decoder()
    if _QR_DECODER is None:
        return []  # ninguna librería disponible — degradación silenciosa

    results = []
    try:
        from PIL import Image
        import io, base64 as _b64
    except ImportError:
        return []

    images = []

    # 1. Imágenes base64 en HTML
    if html_body:
        for m in re.finditer(r'data:image/([a-zA-Z]+);base64,([A-Za-z0-9+/=]+)', html_body):
            try:
                images.append(_b64.b64decode(m.group(2)))
            except Exception:
                pass

    # 2. Partes MIME de imagen
    if msg_obj and hasattr(msg_obj, 'walk'):
        for part in msg_obj.walk():
            if part.get_content_maintype() == 'image':
                try:
                    data = part.get_payload(decode=True)
                    if data: images.append(data)
                except Exception:
                    pass

    # 3. Adjuntos .msg
    if msg_obj and hasattr(msg_obj, '_msg_obj'):
        inner = msg_obj._msg_obj
        if inner and hasattr(inner, 'attachments'):
            for att in (inner.attachments or []):
                name = (getattr(att,'longFilename','') or getattr(att,'shortFilename','')).lower()
                if any(name.endswith(e) for e in ['.png','.jpg','.jpeg','.gif','.bmp','.webp']):
                    try:
                        if att.data: images.append(att.data)
                    except Exception:
                        pass

    for img_data in images[:15]:
        try:
            img = Image.open(io.BytesIO(img_data)).convert('RGB')
            decoded = _QR_DECODER(img)
            for data_str in decoded:
                data_str = data_str.strip()
                if data_str and data_str not in results:
                    results.append(data_str)
        except Exception:
            continue

    return results[:10]


# ── M6.3: Seguimiento de redirecciones de URL ────────────────

def follow_url_redirects(url: str, max_hops: int = 8, timeout: int = 5) -> dict:
    """
    Sigue la cadena de redirecciones de una URL hasta el destino final.
    No ejecuta JavaScript — solo sigue HTTP 301/302/307/308.
    """
    import urllib.request as _ur
    import urllib.error  as _ue

    chain   = [url]
    current = url

    class _NoRedirect(_ur.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = _ur.build_opener(_NoRedirect)
    _ur.install_opener(opener)

    for _ in range(max_hops):
        try:
            req = _ur.Request(current, headers={
                'User-Agent': 'Mozilla/5.0 (compatible; MailEval/1.91)',
                'Accept': 'text/html,*/*',
            })
            try:
                with _ur.urlopen(req, timeout=timeout) as resp:
                    # No redirección — llegamos al final
                    final_url = resp.url or current
                    if final_url != current:
                        chain.append(final_url)
                    break
            except _ue.HTTPError as e:
                loc = e.headers.get('Location', '')
                if loc:
                    # URL relativa → absoluta
                    if loc.startswith('/'):
                        from urllib.parse import urlparse as _up
                        p = _up(current)
                        loc = f'{p.scheme}://{p.netloc}{loc}'
                    if loc == current:
                        break
                    chain.append(loc)
                    current = loc
                else:
                    break
        except Exception as e:
            break

    final = chain[-1]
    m = re.match(r'https?://([^/?#]+)', final)
    final_domain = m.group(1).lower().lstrip('www.') if m else ''

    orig_m = re.match(r'https?://([^/?#]+)', url)
    orig_domain = orig_m.group(1).lower().lstrip('www.') if orig_m else ''

    return {
        'original':     url,
        'final':        final,
        'chain':        chain,
        'hops':         len(chain) - 1,
        'domain_changed': final_domain != orig_domain,
        'final_domain': final_domain,
        'original_domain': orig_domain,
    }


def analyze_url_redirects(urls: list, max_urls: int = 5) -> list:
    """Analiza las redirecciones de las URLs más sospechosas del email."""
    results = []
    checked = 0
    for url_entry in urls:
        if checked >= max_urls:
            break
        url = url_entry.get('url', '') if isinstance(url_entry, dict) else str(url_entry)
        domain = url_entry.get('domain', '') if isinstance(url_entry, dict) else ''
        # Solo analizar URLs de acortadores o dominios sospechosos
        is_short = url_entry.get('is_shortener', False) if isinstance(url_entry, dict) else False
        is_susp  = any(url.lower().endswith(t) for t in ['.tk','.ml','.ga','.cf','.gq','.xyz','.top'])
        if not (is_short or is_susp):
            continue
        try:
            rd = follow_url_redirects(url)
            results.append(rd)
            checked += 1
        except Exception:
            continue
    return results


# ── M6.4: Análisis de macros en documentos Office ───────────

def analyze_office_macros(attachments: list) -> list:
    """
    Analiza adjuntos Office (docm, xlsm, pptm, dotm, xltm) en busca de macros VBA/XLM.
    Usa oletools (olevba) para extraer y clasificar el código de macro.
    """
    results = []
    MACRO_EXTS = {'docm','xlsm','pptm','dotm','xltm','ppam','xlam','doc','xls','ppt'}

    for att in attachments:
        fname = att.get('filename', '') if isinstance(att, dict) else getattr(att, 'filename', '')
        ext   = fname.rsplit('.', 1)[-1].lower() if '.' in fname else ''
        if ext not in MACRO_EXTS:
            continue
        data = att.get('_raw_data') if isinstance(att, dict) else getattr(att, '_raw_data', None)
        if not data:
            continue
        try:
            try:
                from oletools.olevba import VBA_Parser
            except ImportError:
                results.append({'filename': fname, 'has_macros': None,
                                 'error': 'oletools no disponible (opcional)'})
                continue
            import io as _io
            vba = VBA_Parser(fname, data=data)
            if not vba.detect_vba_macros():
                results.append({'filename': fname, 'has_macros': False})
                continue
            macros = []
            suspicious = []
            iocs_found = []
            for (vba_fname, vba_sname, vba_code) in vba.extract_macros():
                macros.append({'stream': vba_sname, 'code_preview': (vba_code or '')[:300]})
            for kw_type, kw_keyword, kw_desc, kw_suspicious in vba.analyze_macros():
                entry = {'type': kw_type, 'keyword': kw_keyword, 'description': kw_desc}
                if kw_suspicious:
                    suspicious.append(entry)
                if kw_type in ('AutoExec', 'Suspicious', 'IOC'):
                    iocs_found.append(kw_keyword)
            results.append({
                'filename':   fname,
                'has_macros': True,
                'macro_count': len(macros),
                'suspicious_keywords': suspicious[:20],
                'iocs': list(set(iocs_found))[:20],
                'risk': 'critical' if suspicious else 'medium',
            })
        except Exception as e:
            results.append({'filename': fname, 'has_macros': None, 'error': str(e)[:80]})

    return results


# ── M6.5: Mapa geográfico de hops (geolocalización) ─────────

def geolocate_hops(hops: list) -> list:
    """
    Geolocaliza las IPs públicas de los saltos SMTP usando ip-api.com (gratuito, sin key).
    Añade país, ciudad, ISP y coordenadas a cada hop.
    """
    import urllib.request as _ur
    import urllib.error   as _ue

    geo_hops = []
    for hop in hops:
        hop_dict = hop if isinstance(hop, dict) else {}
        ip   = hop_dict.get('ip', '')
        ip_type = hop_dict.get('ip_type', '')
        if not ip or ip_type != 'public':
            geo_hops.append({**hop_dict, 'geo': None})
            continue
        try:
            url = f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,lat,lon'
            req = _ur.Request(url, headers={'User-Agent': 'MailEval/1.91'})
            with _ur.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode('utf-8'))
            if data.get('status') == 'success':
                geo_hops.append({**hop_dict, 'geo': {
                    'country':      data.get('country', ''),
                    'country_code': data.get('countryCode', ''),
                    'city':         data.get('city', ''),
                    'isp':          data.get('isp', ''),
                    'org':          data.get('org', ''),
                    'lat':          data.get('lat'),
                    'lon':          data.get('lon'),
                }})
            else:
                geo_hops.append({**hop_dict, 'geo': None})
        except Exception:
            geo_hops.append({**hop_dict, 'geo': None})

    return geo_hops


# ── M6.6: Análisis por lotes ─────────────────────────────────

def analyze_batch(files: list) -> dict:
    """
    Procesa múltiples archivos de email y devuelve un resumen comparativo.
    Cada archivo es un dict con 'filename' y 'content' (bytes).
    """
    results  = []
    errors   = []
    scores   = []
    levels   = {'safe': 0, 'low': 0, 'medium': 0, 'high': 0, 'critical': 0}

    for item in files[:50]:  # Límite de 50 por lote
        fname   = item.get('filename', 'unknown')
        content = item.get('content', b'')
        if not content:
            errors.append({'filename': fname, 'error': 'sin contenido'})
            continue
        try:
            result = analyze(content, fname)
            score  = result.get('risk', {}).get('score', 100)
            level  = result.get('risk', {}).get('level', 'unknown')
            scores.append(score)
            levels[level] = levels.get(level, 0) + 1
            results.append({
                'filename':    fname,
                'score':       score,
                'level':       level,
                'label':       result.get('risk', {}).get('label', ''),
                'from_raw':    result.get('from_raw', ''),
                'from_domain': result.get('from_domain', ''),
                'subject':     result.get('subject', ''),
                'spf':         result.get('auth', {}).get('spf', {}).get('result', 'none'),
                'dkim':        result.get('auth', {}).get('dkim', {}).get('result', 'none'),
                'dmarc':       result.get('auth', {}).get('dmarc', {}).get('result', 'none'),
                'findings_count': len(result.get('risk', {}).get('findings', [])),
                'top_finding': next(
                    (f.get('title','') for f in result.get('risk',{}).get('findings',[])
                     if f.get('level') in ('critical','high')), ''
                ),
            })
        except Exception as e:
            errors.append({'filename': fname, 'error': str(e)[:120]})

    avg_score = round(sum(scores) / len(scores), 1) if scores else 0
    min_score = min(scores) if scores else 0

    return {
        'total':     len(files),
        'processed': len(results),
        'errors':    errors,
        'avg_score': avg_score,
        'min_score': min_score,
        'levels':    levels,
        'results':   sorted(results, key=lambda x: x['score']),  # más sospechosos primero
    }


class H(BaseHTTPRequestHandler):
    def log_message(self, f, *a):
        print("  "+self.address_string()+" "+(f%a), flush=True)

    def do_GET(self):
        try:
            p = urlparse(self.path).path
            if p in ("/","/index.html"):
                self._ok("text/html; charset=utf-8", HTML.encode("utf-8"))
            elif p == "/api/health":
                self._json({"status":"ok","version":"1.91","app":"Mail Eval"})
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
                # M6.1: IOCs
                _body_txt = (result.get('body_analysis',{}) or {}).get('text_preview','')
                result['iocs'] = extract_iocs(_body_txt, result.get('subject',''), from_domain)

                # M6.2: QR codes
                # M6.2: QR ya extraído en analyze()
                # M6.2: QR ya extraído en analyze()

                # M6.4: Macros Office (necesita datos raw en adjuntos)
                result['office_macros'] = analyze_office_macros(result.get('attachments', []))

                # M6.5: Geolocalización de hops
                result['hops_geo'] = geolocate_hops(result.get('hops', []))

                # M6.3: Redirecciones (solo URLs de acortadores/sospechosas)
                result['url_redirects'] = analyze_url_redirects(result.get('urls', []))

                print("  [ok] headers=%d spf=%s score=%d iocs=%d"%(result["total_headers"],
                    result["auth"]["spf"]["result"],result.get("risk",{}).get("score",0),
                    result.get("iocs",{}).get("total",0)),flush=True)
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
            elif p == "/api/batch":
                try:
                    import multipart as _mp
                    # Recibir múltiples ficheros como multipart
                    files_list = []
                    # Parsear multipart manualmente para múltiples ficheros
                    boundary = re.search(r'boundary=([^;\s]+)', ctype)
                    if boundary:
                        bnd = boundary.group(1).encode()
                        parts = raw.split(b'--' + bnd)
                        for part in parts[1:]:
                            if part.strip() in (b'', b'--'): continue
                            try:
                                header_end = part.find(b'\r\n\r\n')
                                if header_end < 0: continue
                                headers_raw = part[:header_end].decode('utf-8', errors='replace')
                                body_part   = part[header_end+4:]
                                if body_part.endswith(b'\r\n'): body_part = body_part[:-2]
                                fn_m = re.search(r'filename=["\'"]?([^"\'";\r\n]+)', headers_raw)
                                fname_part = fn_m.group(1).strip() if fn_m else 'file.eml'
                                files_list.append({'filename': fname_part, 'content': body_part})
                            except Exception:
                                continue
                    if not files_list:
                        self._json({"detail": "No se encontraron ficheros en el lote"}, 400)
                        return
                    print(f"  [batch] {len(files_list)} ficheros", flush=True)
                    batch_result = analyze_batch(files_list)
                    print(f"  [batch done] {batch_result['processed']}/{batch_result['total']}", flush=True)
                    self._json(batch_result)
                except Exception as e: traceback.print_exc(); self._json({"detail":str(e)},500)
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
    print("\n  Mail Eval v1.91  ->  http://localhost:%d\n"%port, flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: print("Detenido.")