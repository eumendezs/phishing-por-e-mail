import os, re, json, uuid, hashlib, datetime
from pathlib import Path
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse
import idna

URL_REGEX = re.compile(
    r"""(?ix)\b((?:https?://|mailto:)[^\s<>'"()]+)"""
)

HREF_REGEX = re.compile(
    r'(?is)<a[^>]+href=["\']?([^"\' >]+)["\']?[^>]*>(.*?)</a>'
)

DOMAIN_IN_TEXT_REGEX = re.compile(
    r'\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)\b',
    re.IGNORECASE
)

PUBLIC_SUFFIXES = {
    "com","org","net","edu","gov","mil","br","com.br","org.br","net.br","gov.br","edu.br","io","info","biz"
}

URGENCY_PATTERNS = [
    r'\burgente\b', r'\burgência\b', r'\bimediat[oa]\b', r'suspens[aã]o da conta',
    r'clique (agora|aqui)', r'\bverifique sua conta\b', r'\bconfirme seus dados\b',
    r'\bsenha expira\b', r'\bpagamento pendente\b'
]

def _sanitize_filename(name: str) -> str:
    name = name.strip().replace('\x00', '')
    return re.sub(r'[^a-zA-Z0-9._-]+', '_', name) or 'arquivo'

def _hashes(data: bytes):
    return {
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
    }

def _read_headers_raw(eml_bytes: bytes) -> str:
    split = eml_bytes.split(b'\r\n\r\n', 1)
    if len(split) == 1:
        split = eml_bytes.split(b'\n\n', 1)
    headers = split[0] if split else eml_bytes
    try:
        return headers.decode('utf-8', errors='replace')
    except Exception:
        return headers.decode('latin-1', errors='replace')

def _norm_domain(domain: str) -> str:
    domain = domain.strip().strip('.').lower()
    if not domain:
        return domain
    try:
        return idna.encode(domain).decode('ascii')
    except Exception:
        return domain.lower()

def _registrable_domain(domain: str) -> str:
    labels = domain.split('.')
    if len(labels) < 2:
        return domain
    last2 = '.'.join(labels[-2:])
    last3 = '.'.join(labels[-3:]) if len(labels) >= 3 else last2
    if last2 in PUBLIC_SUFFIXES and len(labels) >= 3:
        return '.'.join(labels[-3:])
    if last3 in PUBLIC_SUFFIXES and len(labels) >= 4:
        return '.'.join(labels[-4:])
    return last2

def _extract_domain_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ''
        return _norm_domain(host)
    except Exception:
        return ''

def _unique(seq):
    seen = set()
    for x in seq:
        if x and x not in seen:
            seen.add(x)
            yield x

def extract_urls_and_domains(text_content: str, html_content: str):
    urls = []
    domains = []

    if text_content:
        for m in URL_REGEX.finditer(text_content):
            urls.append(m.group(1))

    if html_content:
        for m in HREF_REGEX.finditer(html_content):
            href = m.group(1)
            urls.append(href)
            anchor_text = re.sub(r'<[^>]+>', '', m.group(2) or '')
            for d in DOMAIN_IN_TEXT_REGEX.findall(anchor_text):
                domains.append(_norm_domain(d))
        for m in URL_REGEX.finditer(html_content):
            urls.append(m.group(1))

    norm_urls = []
    for u in urls:
        u = u.strip()
        if u.startswith('mailto:') or u.startswith('http://') or u.startswith('https://'):
            norm_urls.append(u)
        elif u.startswith('www.'):
            norm_urls.append('http://' + u)
    norm_urls = list(_unique(norm_urls))

    for u in norm_urls:
        d = _extract_domain_from_url(u)
        if d:
            domains.append(d)

    norm_domains = []
    for d in domains:
        nd = _norm_domain(d)
        rd = _registrable_domain(nd) if nd else nd
        norm_domains.append(rd or nd)
    norm_domains = list(_unique(norm_domains))

    return norm_urls, norm_domains

def parse_eml(path: Path):
    with open(path, 'rb') as f:
        data = f.read()

    msg = BytesParser(policy=policy.default).parsebytes(data)

    headers_raw = _read_headers_raw(data)
    fields = {
        'from': msg.get('From'),
        'to': msg.get('To'),
        'subject': msg.get('Subject'),
        'date': msg.get('Date'),
        'received': msg.get_all('Received', []),
        'authentication_results': msg.get('Authentication-Results')
    }

    text_part = []
    html_part = []
    attachments = []

    idx = 0
    for part in msg.walk():
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename()

        if ctype == 'text/plain' and disp != 'attachment':
            try:
                text_part.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b''
                text_part.append(payload.decode('utf-8', errors='replace'))
        elif ctype == 'text/html' and disp != 'attachment':
            try:
                html_part.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b''
                html_part.append(payload.decode('utf-8', errors='replace'))
        elif disp == 'attachment' or filename:
            idx += 1
            payload = part.get_payload(decode=True) or b''
            safe_name = _sanitize_filename(filename or f'anexo_{idx}.bin')
            mime = ctype
            size = len(payload)
            dig = _hashes(payload)
            attachments.append({
                'index': idx,
                'filename': safe_name,
                'mime': mime,
                'size_bytes': size,
                **dig,
                'content_bytes': payload,
            })

    text_content = '\n'.join([t for t in text_part if t is not None])
    html_content = '\n'.join([h for h in html_part if h is not None])
    urls, domains = extract_urls_and_domains(text_content, html_content)

    return headers_raw, fields, text_content, html_content, attachments, urls, domains

def _auth_results_find_flags(auth_res: str):
    flags = []
    if not auth_res:
        flags.append('Authentication-Results ausente')
        return flags
    low = auth_res.lower()
    if 'spf=fail' in low or 'spf=softfail' in low or 'spf=none' in low:
        flags.append('SPF falhou ou ausente')
    if 'dkim=fail' in low or 'dkim=none' in low:
        flags.append('DKIM falhou ou ausente')
    if 'dmarc=fail' in low or 'dmarc=none' in low:
        flags.append('DMARC falhou ou ausente')
    return flags

def _find_domain_mismatch(html_content: str):
    reasons = []
    if not html_content:
        return reasons
    for m in HREF_REGEX.finditer(html_content):
        href = m.group(1)
        anchor = re.sub(r'<[^>]+>', '', m.group(2) or '').strip()
        href_dom = _extract_domain_from_url(href)
        dm = DOMAIN_IN_TEXT_REGEX.search(anchor)
        if dm:
            anchor_dom = _norm_domain(dm.group(1))
            if href_dom and anchor_dom and href_dom != anchor_dom:
                reasons.append(f'Disparidade de domínio no link: texto "{anchor_dom}" aponta para "{href_dom}"')
    return reasons

def _urgency_flags(text: str, html: str):
    flags = []
    hay = ' '.join([(text or ''), re.sub(r'<[^>]+>',' ', html or '')]).lower()
    for pat in URGENCY_PATTERNS:
        if re.search(pat, hay):
            flags.append('Linguagem de urgência/pressão detectada')
            break
    return flags

def heuristics(fields, text_content, html_content):
    reasons = []
    reasons += _auth_results_find_flags(fields.get('authentication_results'))
    reasons += _find_domain_mismatch(html_content)
    reasons += _urgency_flags(text_content, html_content)

    score = 0
    for r in reasons:
        if 'Disparidade de domínio' in r:
            score += 2
        elif 'urgência' in r:
            score += 1
        else:
            score += 1

    if score >= 3:
        level = 'alto'
    elif score == 2:
        level = 'medio'
    else:
        level = 'baixo'

    return level, reasons

def process_eml(eml_path: Path, operator: str, out_dir: Path, export_iocs: bool = False):
    out_dir.mkdir(parents=True, exist_ok=True)
    sample_id = uuid.uuid4().hex
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    sample_folder = out_dir / f"{ts}_{sample_id[:8]}"
    sample_folder.mkdir(parents=True, exist_ok=True)

    audit_log = sample_folder / "audit.log"
    def audit(event, details=""):
        line = f'{datetime.datetime.now().astimezone().isoformat()} | operator="{operator}" | sample_id="{sample_id}" | event="{event}" | details="{details}"\n'
        audit_log.write_text((audit_log.read_text() if audit_log.exists() else '') + line, encoding='utf-8')

    audit("init", f'file="{eml_path}"')

    headers_raw, fields, text_content, html_content, attachments, urls, domains = parse_eml(eml_path)

    (sample_folder/"headers.txt").write_text(headers_raw, encoding='utf-8', errors='replace')
    (sample_folder/"body.txt").write_text(text_content or '', encoding='utf-8', errors='replace')
    (sample_folder/"email.html").write_text(html_content or '', encoding='utf-8', errors='replace')

    attach_dir = sample_folder/"attachments"
    attach_dir.mkdir(exist_ok=True)
    attach_list = []
    for i, att in enumerate(attachments, start=1):
        filename = f"anexo_{i}_{att['filename']}"
        path = attach_dir/filename
        path.write_bytes(att['content_bytes'])
        meta = {
            "filename": att['filename'],
            "mime": att['mime'],
            "size_bytes": att['size_bytes'],
            "md5": att['md5'],
            "sha1": att['sha1'],
            "sha256": att['sha256'],
            "path": str(path)
        }
        (attach_dir/f"anexo_{i}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding='utf-8')
        attach_list.append(meta)

    risk_level, reasons = heuristics(fields, text_content, html_content)

    report = {
        "sample_id": sample_id,
        "operator": operator,
        "timestamp": datetime.datetime.now().astimezone().isoformat(),
        "file_path": str(eml_path),
        "headers_raw": str(sample_folder/"headers.txt"),
        "fields": {
            "from": fields.get('from'),
            "to": fields.get('to'),
            "subject": fields.get('subject'),
            "date": fields.get('date'),
            "received": fields.get('received', []),
            "authentication_results": fields.get('authentication_results')
        },
        "body": {
            "text_path": str(sample_folder/"body.txt"),
            "html_path": str(sample_folder/"email.html")
        },
        "urls": urls,
        "domains": domains,
        "attachments": attach_list,
        "heuristics": {
            "risk_level": risk_level,
            "reasons": reasons
        },
        "iocs_exported": {
            "domains": domains if export_iocs else [],
            "urls": urls if export_iocs else [],
            "hashes": [a["sha256"] for a in attach_list] if export_iocs else []
        },
        "audit_log_path": str(audit_log)
    }

    (sample_folder/"relatorio.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')

    if export_iocs:
        iocs = {
            "domains": domains,
            "urls": urls,
            "hashes": [a["sha256"] for a in attach_list]
        }
        (sample_folder/"iocs.json").write_text(json.dumps(iocs, ensure_ascii=False, indent=2), encoding='utf-8')
        (sample_folder/"iocs.txt").write_text("\n".join([*iocs["domains"], *iocs["urls"], *iocs["hashes"]]), encoding='utf-8')

    audit("completed", f'output="{sample_folder}"')
    return sample_folder, report
