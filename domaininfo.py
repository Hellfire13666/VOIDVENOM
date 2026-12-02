#!/usr/bin/env python3
import builtins
import argparse, json, re, sys, os, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

RESOLVERS={'Google':'https://dns.google/resolve','Cloudflare':'https://cloudflare-dns.com/dns-query'}
TYPES={'A':1,'AAAA':28,'MX':15,'NS':2,'SOA':6,'TXT':16,'DS':43,'CAA':257}
COLOR=sys.stdout.isatty() and 'NO_COLOR' not in os.environ

def tint(s, rgb, bold=False):
    if not COLOR: return s
    return '\033['+('1;' if bold else '')+'38;2;'+';'.join(map(str,rgb))+'m'+s+'\033[0m'

def print(*args, **kwargs):
    # Explicit foreground for plain output, independent of terminal defaults.
    if COLOR and kwargs.get('file', sys.stdout) is sys.stdout:
        args = tuple(tint(str(a), (128,255,0)) if '\033[' not in str(a) else str(a) for a in args)
    builtins.print(*args, **kwargs)

def heading(s):
    print('\n'+tint(s,(192,38,255),True))
def note(level,s):
    palette={'OK':(128,255,0),'REVIEW':(221,170,255),'UNKNOWN':(221,170,255),'INFO':(128,255,0)}
    print('  '+tint('['+level+']',palette.get(level,(128,255,0)),True)+' '+tint(s,(128,255,0)))
def get(url, accept="application/json"):
    req=urllib.request.Request(url,headers={'Accept':accept,'User-Agent':'DomainInfo/2.0'})
    with urllib.request.urlopen(req,timeout=12) as r: return json.load(r)
def dns(provider,name,kind):
    try:
        d=get(RESOLVERS[provider]+'?'+urllib.parse.urlencode({'name':name,'type':kind,'do':'true'}), accept='application/dns-json')
        status=d.get('Status')
        if status not in (0,3): return None,False,f'DNS status {status}',[]
        records=sorted(set(str(a['data']) for a in d.get('Answer',[]) if a.get('type')==TYPES[kind]))
        return records,bool(d.get('AD')),None,sorted(set(a['TTL'] for a in d.get('Answer',[]) if a.get('type')==TYPES[kind] and isinstance(a.get('TTL'),int)))
    except urllib.error.HTTPError as e: return None,False,f"HTTP {e.code}",[]
    except (OSError,ValueError,KeyError) as e: return None,False,type(e).__name__,[]
def txt(s):
    return ''.join(re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"',s)) if s.startswith('"') else s

def assess(spf,dmarc,ds,validated):
    heading('[MAIL AUTHENTICATION]')
    if spf is None: note('UNKNOWN','SPF lookup unavailable')
    else:
        policies=[txt(x) for x in spf if txt(x).lower().startswith('v=spf1')]
        if not policies: note('REVIEW','No SPF policy found; configure one if sending mail.')
        elif len(policies)>1: note('REVIEW','Multiple SPF policies; consolidate into one.')
        else:
            print('  SPF: '+policies[0]); note('REVIEW' if '+all' in policies[0].split() or 'all' in policies[0].split() else 'INFO','Review authorized mail senders and policy qualifiers.')
    if dmarc is None: note('UNKNOWN','DMARC lookup unavailable')
    else:
        policies=[txt(x) for x in dmarc if txt(x).lower().startswith('v=dmarc1')]
        if not policies: note('REVIEW','No DMARC policy returned by successful DNS lookup.')
        elif len(policies)>1: note('REVIEW','Multiple DMARC policies returned; consolidate into one.')
        else:
            print('  DMARC: '+policies[0]); tags=dict((k.strip().lower(),v.strip().lower()) for k,v in (x.split('=',1) for x in policies[0].split(';') if '=' in x)); p=tags.get('p'); note('INFO' if p in ('reject','quarantine') else 'REVIEW',f'Policy: {p or "missing"}. Confirm mail alignment before enforcing changes.')
    heading('[DNSSEC]')
    if ds is None: note('UNKNOWN','DS lookup unavailable')
    elif not ds: note('REVIEW','No DS record returned; review DNSSEC with registrar.')
    elif validated: note('OK','DS present and resolver reports authenticated DNS data.')
    else: note('REVIEW','DS present; validation not confirmed by this lookup.')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def website(domain):
    import ssl, socket, hashlib, time
    if domain != 'fukzum.com':
        note('INFO', 'Website review outside configured scope.')
        return
    ctx=ssl.create_default_context()
    heading('[SSL / TLS]')
    try:
        with socket.create_connection((domain,443),timeout=12) as raw:
            with ctx.wrap_socket(raw,server_hostname=domain) as conn:
                cert=conn.getpeercert()
                print('  SHA256: '+hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest())
                print('  SAN: '+', '.join(v for k,v in cert.get('subjectAltName',()) if k=='DNS'))
                print('  TLS: '+str(conn.version()))
                print('  Cipher: '+str(conn.cipher()[0]))
                for field in ('subject','issuer'):
                    print('  '+field.title()+': '+', '.join(k+'='+v for group in cert.get(field,()) for k,v in group))
                for field in ('notBefore','notAfter'):
                    print('  '+field+': '+str(cert.get(field,'unknown')))
                if cert.get('notAfter'):
                    days=int((ssl.cert_time_to_seconds(cert['notAfter'])-datetime.now(timezone.utc).timestamp())//86400)
                    note('REVIEW' if days<=30 else 'OK',f'{days} days until certificate expiration')
                note('OK','Certificate chain and hostname verified')
    except (OSError,ValueError) as e:
        note('UNKNOWN',str(e))
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    def request(path):
        req=urllib.request.Request('https://'+domain+path,headers={'User-Agent':'DomainInfo/2.1','Accept':'*/*'})
        try: return opener.open(req,timeout=12)
        except urllib.error.HTTPError as e: return e
    heading('[HTTPS RESPONSE HEADERS]')
    try:
        started=time.monotonic()
        with request('/') as r:
            print('  HTTP status: '+str(r.code))
            for k,v in r.headers.items():
                if k.lower() in ('set-cookie','authorization','proxy-authorization','www-authenticate'):
                    print('  '+k+': [redacted]')
                else: print('  '+k+': '+v)
            heading('[HOMEPAGE RESPONSE / REDIRECT]')
            note('INFO', 'Redirect reported, not followed.' if 300<=r.code<400 else 'No redirect returned by this HTTPS request.')
            if 200<=r.code<300:
                for name in ('Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options'):
                    note('OK' if r.headers.get(name) else 'REVIEW',name+(' present' if r.headers.get(name) else ' not returned'))
            if r.code==200 and 'text/html' in r.headers.get('Content-Type','').lower():
                body=r.read(2097153)
                page_review(body[:2097152],r.headers,time.monotonic()-started,len(body)>2097152,domain)
    except OSError as e: note('UNKNOWN',str(e))
    heading('[ROBOTS.TXT]')
    try:
        with request('/robots.txt') as r:
            print('  HTTP status: '+str(r.code))
            if r.code==200:
                data=r.read(262145)
                if 'text/html' in r.headers.get('Content-Type','').lower():
                    note('REVIEW','HTML returned instead of crawler directives')
                else:
                    print(''.join(c for c in data[:262144].decode('utf-8',errors='replace') if c.isprintable() or c in '\n\t'))
                    if len(data)>262144: note('INFO','Display truncated at 256 KiB')
            else: note('INFO','No robots.txt displayed; redirects are not followed.')
    except OSError as e: note('UNKNOWN',str(e))


    heading('[PUBLISHED SITEMAP / MANIFEST ONLY]')
    try:
        import xml.etree.ElementTree as ET
        with request('/sitemap.xml') as r:
            print('  HTTP status: '+str(r.code))
            if r.code==200:
                data=r.read(1048577)
                if len(data)>1048576 or b'<!DOCTYPE' in data.upper():
                    note('REVIEW','Manifest too large or contains a document type; not parsed.')
                else:
                    root=ET.fromstring(data)
                    kind=root.tag.rsplit('}',1)[-1]
                    if kind not in ('urlset','sitemapindex'):
                        note('REVIEW','Response is not a recognized sitemap.')
                    else:
                        print('  Manifest type: '+kind)
                        count=0
                        for loc in root.findall('.//{*}loc'):
                            value=(loc.text or '').strip()
                            u=urllib.parse.urlsplit(value)
                            if u.scheme in ('http','https') and u.hostname in (domain,'www.'+domain) and not u.username and not u.password:
                                count+=1
                                print('  '+''.join(c for c in urllib.parse.urlunsplit((u.scheme,u.netloc,u.path,'','')) if c.isprintable()))
                        print('  Same-site manifest entries: '+str(count))
                        note('INFO','Manifest entries only; no listed pages or child manifests fetched.')
            else: note('INFO','Published sitemap unavailable.')
    except (OSError,ValueError,ET.ParseError): note('UNKNOWN','Sitemap unavailable or invalid XML.')


    heading('[OWNER SELECTED SITEMAP / PAGE METADATA]')
    try:
        with request('/sitemap.website.xml') as r:
            print('  HTTP status: '+str(r.code))
            if r.code==200:
                data=r.read(1048577)
                if len(data)>1048576 or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
                    note('REVIEW','Manifest not parsed: size or XML declaration restriction.')
                else:
                    root=ET.fromstring(data)
                    if root.tag.rsplit('}',1)[-1]!='urlset':
                        note('INFO','Not a URL manifest; no further requests made.')
                    else:
                        count=0
                        for entry in root.findall('{*}url'):
                            value=entry.findtext('{*}loc','').strip()
                            u=urllib.parse.urlsplit(value)
                            if u.scheme not in ('http','https') or u.hostname not in (domain,'www.'+domain) or u.username or u.password: continue
                            count+=1
                            print('  '+''.join(c for c in urllib.parse.urlunsplit((u.scheme,u.netloc,u.path,'','')) if c.isprintable()))
                            for key in ('lastmod','changefreq','priority'):
                                v=entry.findtext('{*}'+key,'')
                                print('    '+key+': '+''.join(c for c in (v or '(not declared)') if c.isprintable())[:100])
                        print('  Published page entries: '+str(count))
            note('INFO','Manifest only; no listed pages visited.')
    except (OSError,ValueError,ET.ParseError): note('UNKNOWN','Selected sitemap unavailable or invalid XML.')


def page_review(body, headers, elapsed, truncated, domain):
    from html.parser import HTMLParser
    from collections import Counter
    class Reader(HTMLParser):
        def __init__(self):
            super().__init__(); self.title=[]; self.headings=[]; self.active=None; self.buffer=[]; self.links=[]; self.images=[]; self.meta={}; self.lang=''; self.canonical=''; self.styles=0; self.scripts=0; self.anchors=[]; self.anchor=None; self.resources=[]; self.blocks=[]; self.block=None; self.section=""; self.skip=None; self.anchor_sections={}; self.viewport=''; self.alternates=[]; self.video_count=0; self.form_count=0; self.label_count=0; self.structured=[]; self.jsonld=None; self.nav_depth=0
        def handle_starttag(self, tag, attrs):
            a=dict(attrs)
            if tag in ('nav','footer'): self.nav_depth+=1
            if tag=='script' and (a.get('type') or '').lower()=='application/ld+json': self.jsonld=[]
            if tag in ('script','style','template','noscript'): self.skip=tag
            if tag in ('video','iframe'): self.video_count+=1
            if tag=='form': self.form_count+=1
            if tag=='label': self.label_count+=1
            if tag in ('p','li','blockquote','figcaption') and not self.skip and not self.nav_depth and self.block is None: self.block=[tag,[]]
            if tag=='br' and self.block: self.block[1].append(' ')
            if tag=='html': self.lang=a.get('lang') or ''
            if tag in ('title','h1','h2','h3','h4','h5','h6'): self.active=tag; self.buffer=[]
            if tag=='a' and a.get('href'):
                self.links.append(a['href']); self.anchor=[a['href'],[],a.get('title') or a.get('aria-label') or '']; self.anchors.append(self.anchor); self.anchor_sections[id(self.anchor)]=self.section
            if tag=='img':
                self.images.append(a)
                if self.anchor and a.get('alt'): self.anchor[1].append(a['alt'])
            if tag=='script' and a.get('src'): self.scripts+=1; self.resources.append(('JavaScript',a['src']))
            if tag=='link':
                rel=(a.get('rel') or '').lower().split()
                if 'stylesheet' in rel: self.styles+=1; self.resources.append(('Stylesheet',a.get('href') or ''))
                elif 'preload' in rel and a.get('href'): self.resources.append(('Preload: '+(a.get('as') or 'resource'),a['href']))
                if 'canonical' in rel: self.canonical=a.get('href') or ''
                if 'alternate' in rel and a.get('hreflang'): self.alternates.append(a['hreflang'])
            if tag=='meta':
                key=(a.get('property') or a.get('name') or '').lower()
                if key=='viewport': self.viewport=a.get('content') or ''
                if key=='description' or key.startswith(('og:','twitter:')): self.meta[key]=a.get('content') or ''
        def handle_data(self,data):
            if self.jsonld is not None: self.jsonld.append(data)
            if self.skip: return
            if self.block: self.block[1].append(data)
            if self.active: self.buffer.append(data)
            if self.anchor: self.anchor[1].append(data)
        def handle_endtag(self,tag):
            if tag in ('nav','footer'): self.nav_depth=max(0,self.nav_depth-1)
            if tag==self.skip:
                if tag=='script' and self.jsonld is not None:
                    try: self.structured.append(json.loads(''.join(self.jsonld)))
                    except ValueError: self.structured.append(None)
                    self.jsonld=None
                self.skip=None; return
            if self.skip: return
            if self.block and tag==self.block[0]:
                value=' '.join(''.join(self.block[1]).split())
                if value: self.blocks.append(('text',value))
                self.block=None
            if tag=='a': self.anchor=None
            if tag==self.active:
                value=' '.join(' '.join(self.buffer).split())
                if tag=='title': self.title.append(value)
                else: self.headings.append((tag,value)); self.blocks.append((tag,value)); self.section=value
                self.active=None
    def clean(v): return ''.join(c for c in str(v) if c.isprintable())[:500]
    p=Reader(); p.feed(body.decode('utf-8',errors='replace')); p.close()
    heading('[PAGE READER]')
    print('  Title: '+clean(' / '.join(p.title)))
    seen_text=set()
    for tag,value in p.blocks:
        value=''.join(c for c in value if c.isprintable())
        if tag!='text':
            print('\n  '+tag.upper()+': '+value); seen_text.clear()
        elif value and value not in seen_text:
            seen_text.add(value); print('    '+value)
    if not any(tag=='text' for tag,_ in p.blocks): note('INFO','No paragraph/list text found in the received HTML; dynamic text may require a browser.')
    heading('[PAGE METADATA]')
    for key,value in sorted(p.meta.items()): print('  '+clean(key)+': '+clean(value))
    print('  Canonical: '+clean(p.canonical or '(not declared)'))
    heading('[ACCESSIBILITY]')
    print('  Document language: '+clean(p.lang or '(not declared)'))
    print('  Images missing alt attribute: '+str(sum('alt' not in a for a in p.images)))
    print('  Images with empty alt (may be decorative): '+str(sum(a.get('alt')=='' for a in p.images)))
    # Read only references already present in the public homepage HTML.
    from urllib.parse import urljoin, urlsplit, urlunsplit, parse_qsl, urlencode
    def public_url(raw):
        try:
            u=urlsplit(urljoin('https://'+domain+'/',raw))
            if u.scheme not in ('https','http') or not u.hostname or u.username or u.password: return None
            sensitive={'token','key','api_key','apikey','access_token','password','secret','session','sessionid','auth','signature','sig','code'}
            q=parse_qsl(u.query,keep_blank_values=True)
            query=urlencode([(k,'[redacted]' if k.lower() in sensitive or k.lower().startswith('x-amz-') else v) for k,v in q]) if any(k.lower() in sensitive or k.lower().startswith('x-amz-') for k,v in q) else u.query
            return urlunsplit((u.scheme,u.netloc,u.path,query,u.fragment))
        except ValueError: return None
    def printable(v): return ''.join(c for c in str(v) if c.isprintable())
    def label(v): return printable(' '.join(v.split()))
    links={}
    for anchor in p.anchors:
        raw,words,title=anchor
        if raw.startswith('#'): continue
        url=public_url(raw)
        if not url: continue
        labels=links.setdefault(url,[])
        descriptions=[d for d in (label(' '.join(words)),label(title)) if d and d.strip('# ') and d.lower() not in ('learn more','click here','read more')]
        if not descriptions:
            # Do not guess a description from an unrelated preceding heading.
            descriptions=[]
        for desc in descriptions:
            if desc not in labels: labels.append(desc)
    for internal in (True,False):
        heading('[LINK MATRIX / '+('INTERNAL' if internal else 'EXTERNAL')+']')
        group=[(u,labels) for u,labels in links.items() if (urlsplit(u).hostname in (domain,'www.'+domain))==internal]
        for i,(url,labels) in enumerate(group,1):
            print(f'  {i:03d} | '+printable(url))
            print('        '+(' | '.join(labels) if labels else '(No link description published)')+'\n')
        print(f'  Distinct HTTP(S) links: {len(group)}')
    heading('[MEDIA / PUBLISHED IMAGE REFERENCES]')
    seen=set()
    for a in p.images:
        url=public_url(a.get('src') or a.get('data-src') or '') if (a.get('src') or a.get('data-src')) else None
        if not url or url in seen: continue
        seen.add(url); print('  '+printable(url)); print('    Alt: '+(label(a.get('alt') or '') if a.get('alt') else '(empty or missing)')+'\n')
    heading('[RESOURCE REFERENCES / NOT FETCHED]')
    seen=set()
    for kind,raw in p.resources:
        url=public_url(raw) if raw else None
        if not url or (kind,url) in seen: continue
        seen.add((kind,url)); print('  '+printable(kind)+': '+printable(url))
    heading('[PUBLISHING / MOBILE PROFILE]')
    print('  Viewport: '+clean(p.viewport or '(not declared)'))
    print('  Alternate languages: '+clean(', '.join(sorted(set(p.alternates))) or '(none declared)'))
    print('  Description: '+clean(p.meta.get('description') or '(not declared)'))
    for key in ('og:title','og:description','og:image','twitter:card'):
        note('OK' if p.meta.get(key) else 'REVIEW',key+(' declared' if p.meta.get(key) else ' not declared'))
    heading('[STRUCTURED DATA / SCHEMA TYPES]')
    def schema_types(value):
        if isinstance(value,list):
            for item in value: yield from schema_types(item)
        elif isinstance(value,dict):
            t=value.get('@type',[])
            for item in (t if isinstance(t,list) else [t]):
                if isinstance(item,str): yield item
            if '@graph' in value: yield from schema_types(value['@graph'])
    types=sorted(set(t for obj in p.structured for t in schema_types(obj)))
    print('  JSON-LD blocks: '+str(len(p.structured)))
    print('  Schema types: '+clean(', '.join(types) or '(none declared)'))
    print('  Invalid JSON-LD blocks: '+str(sum(x is None for x in p.structured)))
    heading('[MEDIA / ACCESSIBILITY DETAIL]')
    print('  Video and iframe elements: '+str(p.video_count))
    print('  Images declaring both dimensions: '+str(sum(bool(a.get('width') and a.get('height')) for a in p.images)))
    print('  Images declaring lazy loading: '+str(sum(a.get('loading')=='lazy' for a in p.images)))
    print('  Images declaring responsive sources: '+str(sum(bool(a.get('srcset') or a.get('data-srcset')) for a in p.images)))
    print('  Form elements: '+str(p.form_count)+' | label elements: '+str(p.label_count))
    note('INFO','Element counts are not a full accessibility audit.')
    heading('[CONTENT SUMMARY]')
    print(f'  Link references: {len(p.links)} | distinct raw references: {len(set(p.links))}')
    print(f'  Images: {len(p.images)} | external stylesheet references: {p.styles} | script references: {p.scripts}')
    heading('[PERFORMANCE]')
    print(f'  Homepage bytes read: {len(body):,} | elapsed: {elapsed:.2f}s | encoding: '+clean(headers.get('Content-Encoding','identity')))
    if truncated: note('INFO','Homepage analysis limited to first 2 MiB')
    heading('[COOKIE REVIEW]')
    cookies=headers.get_all('Set-Cookie',[]) or []
    print(f'  Response cookies: {len(cookies)}')
    for i,cookie in enumerate(cookies,1):
        attrs={x.strip().split('=',1)[0].lower():x.strip().partition('=')[2] for x in cookie.split(';')[1:]}
        name=cookie.split(';',1)[0].partition('=')[0].strip()
        print(f'  Cookie {i} name: '+clean(name)+' | Value: [redacted]')
        for attr,default in (('domain','host only'),('path','default path'),('expires','not declared'),('max-age','not declared')):
            print('    '+attr.title()+': '+clean(attrs.get(attr,default)))
        same=attrs.get('samesite','not set').lower(); same=same if same in ('lax','strict','none') else 'not set or invalid'
        print(f"  Cookie {i}: Secure={'secure' in attrs}; HttpOnly={'httponly' in attrs}; SameSite={same}")
        print('    Partitioned: '+str('partitioned' in attrs))
        print('    Lifetime: '+('persistent attributes declared' if 'expires' in attrs or 'max-age' in attrs else 'session (no lifetime declared)'))
        prefix = '__Host-' if name.startswith('__Host-') else '__Secure-' if name.startswith('__Secure-') else 'none'
        print('    Name prefix: '+prefix)
        if prefix == '__Host-': note('OK' if 'secure' in attrs and 'domain' not in attrs and attrs.get('path')=='/' else 'REVIEW','Host-prefix attribute consistency')
        if prefix == '__Secure-': note('OK' if 'secure' in attrs else 'REVIEW','Secure-prefix attribute consistency')
    heading('[CONSENT / PRIVACY PRISM]')
    for tag,value in p.blocks:
        if tag=='text' and any(w in value.lower() for w in ('cookie','privacy policy','consent','tracking preferences')):
            print('  '+clean(value))
    note('INFO','Published text only; consent choices and browser behavior not tested.')
    heading('[BROWSER POLICY / COVERAGE]')
    for key in ('Cache-Control','Referrer-Policy','Permissions-Policy','Clear-Site-Data','Cross-Origin-Opener-Policy','Cross-Origin-Resource-Policy'):
        note('INFO',key+(' declared' if headers.get(key) else ' not returned'))
    note('INFO','Browser storage and JavaScript cookie behavior not inspected; no token or credential collection.')
    heading('[HEADER REVIEW]')
    for key in ('Referrer-Policy','Permissions-Policy','X-Content-Type-Options','Content-Security-Policy','Strict-Transport-Security'):
        note('INFO' if headers.get(key) else 'REVIEW',key+(' present' if headers.get(key) else ' not returned'))
    note('INFO','One homepage reviewed; no linked resources fetched or tested.')
    heading('[PUBLISHING / ADMINISTRATION SUMMARY]')
    for label, present in (('Canonical URL',bool(p.canonical)),('Document language',bool(p.lang)),('Viewport',bool(p.viewport)),('Meta description',bool(p.meta.get('description'))),('Structured data',any(x is not None for x in p.structured))):
        note('OK' if present else 'REVIEW',label+(' declared' if present else ' not declared'))
    print('  Image elements without alt: '+str(sum('alt' not in a for a in p.images)))
    note('INFO','Review missing publishing metadata in your website editor; absence alone is not a vulnerability.')
    note('INFO','Cookie coverage is limited to initial HTTP response; JavaScript cookies not inspected.')


def whois_fields(raw):
    allowed={'registrar','registrar whois server','registrar url','creation date','updated date','registry expiry date','registrar registration expiration date','domain status','name server','dnssec'}
    fields={}
    for line in raw.splitlines():
        key,sep,value=line.partition(':')
        key=key.strip().lower()
        if sep and key in allowed:
            value=''.join(c for c in value.strip() if c.isprintable())
            if value and value not in fields.setdefault(key,[]): fields[key].append(value)
    return fields

def registration_comparison(domain, rdap):
    import shutil, subprocess
    heading('[WHOIS / REGISTRATION COMPARISON]')
    exe=shutil.which('whois')
    if not exe:
        note('INFO','Optional system WHOIS client not installed; RDAP remains available.')
        return
    try:
        r=subprocess.run([exe,domain],capture_output=True,text=True,errors='replace',timeout=20)
        fields=whois_fields(r.stdout)
        if not fields:
            note('UNKNOWN','No supported public registration fields returned.'); return
        for key,values in fields.items():
            for value in values: print('  '+key.title()+': '+value)
        if rdap:
            dates={e.get('eventAction'):e.get('eventDate','') for e in rdap.get('events',[])}
            for key,event in [('creation date','registration'),('registry expiry date','expiration')]:
                if fields.get(key) and dates.get(event):
                    same=any(v[:10]==dates[event][:10] for v in fields[key])
                    note('OK' if same else 'REVIEW',key+' calendar date '+('agrees with RDAP' if same else 'differs or uses another format'))
    except (OSError,subprocess.TimeoutExpired): note('UNKNOWN','WHOIS unavailable or timed out.')

def hostname_inventory(domain, names):
    heading('[HOSTNAME INVENTORY / OWNER PROVIDED]')
    valid={domain}
    for name in names:
        name=name.strip().lower().rstrip('.')
        if name.endswith('.'+domain) and re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',name): valid.add(name)
    for name in sorted(valid): print('  '+name)
    print('  Inventory entries: '+str(len(valid)))
    note('INFO','Owner-supplied names only; no discovery or hostname probing.')

def main():
    p=argparse.ArgumentParser(description='Display-only domain administration checks');p.add_argument('domain');p.add_argument('--hostname',action='append',default=[],help='Owner-supplied hostname, inventory only');a=p.parse_args();domain=a.domain.lower().strip().rstrip('.')
    if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',domain):p.error('Enter a valid domain name')
    heading('DOMAININFO // PRIVACY PRISM'); print(tint('  GLITCHBYTE PUBLIC SIGNALS',(221,170,255))); print(tint('  '+domain.upper()+' | DISPLAY ONLY',(128,255,0),True))
    jobs=[(r,domain,k) for r in RESOLVERS for k in ('A','AAAA','MX','NS','SOA','DS','TXT','CAA')]+[(r,'_dmarc.'+domain,'TXT') for r in RESOLVERS]
    with ThreadPoolExecutor(max_workers=4) as pool: results=dict(zip(jobs,pool.map(lambda j:dns(*j),jobs)))
    def result(r,k,n=domain):return results[(r,n,k)]
    for k in ('A','AAAA','MX','NS','SOA','CAA'):
        heading('['+k+']'); x,_,e,gt=result('Google',k); y,_,f,ct=result('Cloudflare',k)
        for provider,ttls in (('Google',gt),('Cloudflare',ct)):
            if ttls: print('  '+provider+' remaining TTL (seconds): '+', '.join(map(str,ttls)))
        for v in x if x is not None else (y or []): print('  '+v)
        if e or f: note('UNKNOWN',f'Resolver comparison unavailable: Google={e or "OK"}; Cloudflare={f or "OK"}')
        elif x==y: note('OK','Both public resolvers agree'+(' (no records)' if not x else ''))
        else: note('REVIEW','Resolvers differ; caching, routing or recent changes may explain this.');print('  Cloudflare: '+('; '.join(y) or '(none)'))
    def best(k,n=domain):
        g=result('Google',k,n); c=result('Cloudflare',k,n)
        return g if g[2] is None else c
    ds,authenticated,_,_=best('DS')
    assess(best('TXT')[0],best('TXT','_dmarc.'+domain)[0],ds,authenticated)
    heading('[DNS ADMIN SUMMARY]')
    for k in ('A','AAAA','MX','NS','SOA','CAA'):
        g=result('Google',k); c=result('Cloudflare',k)
        print('  '+k+': '+('consistent' if g[2] is None and c[2] is None and g[0]==c[0] else 'review resolver results'))
    soa=best('SOA')[0] or []
    for record in soa:
        parts=record.split()
        if len(parts)==7: print('  SOA serial: '+parts[2]+' | refresh: '+parts[3]+'s | retry: '+parts[4]+'s | expire: '+parts[5]+'s | minimum: '+parts[6]+'s')
    heading('[REGISTRATION]')
    d=None
    try:
        d=get('https://rdap.org/domain/'+domain);print('  Status: '+', '.join(d.get('status',[])))
        for ev in d.get('events',[]):
            action=ev.get('eventAction');date=ev.get('eventDate','')
            if action in ('registration','expiration','last changed'):print(f'  {action}: {date}')
            if action=='expiration':
                try:
                    days=(datetime.fromisoformat(date.replace('Z','+00:00'))-datetime.now(timezone.utc)).days;note('REVIEW' if days<=30 else 'INFO',f'{days} days until listed expiration; confirm renewal with registrar.')
                except (ValueError,TypeError):note('UNKNOWN','Expiration date could not be interpreted.')
    except (OSError,ValueError):note('UNKNOWN','RDAP unavailable')
    registration_comparison(domain,d)
    hostname_inventory(domain,a.hostname)
    website(domain)
    print('\nChecks are advisory; no settings changed. No files saved.')
if __name__=='__main__':main()
