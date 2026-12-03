"""Bounded, best-effort redacted process log relay for Hex; not an audit log."""
import json, os, re, sys, time
from pathlib import Path

ALLOWED={'panel','node','nginx','boot','guard','hex','join'}
LIMIT=1024*1024
SCHEME=re.compile(r'(?i)\b(?:https?|wss?|vless|vmess|trojan|ss|socks5)://[^\s\"\'<>]+')
SUB=re.compile(r'(?i)(/sub/|/jinx-sub/)[^\s\"\'<>?#]+')
AUTH=re.compile(r'(?i)\b(bearer\s+)[^\s,;]+')
KEYVALUE=re.compile(r"""(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|uuid)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,}\]"']+)""")
UUID=re.compile(r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b')
JWT=re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')
TG=re.compile(r'\b\d{6,}:[A-Za-z0-9_-]{20,}\b')

def scrub(text):
    text=SCHEME.sub('[URL REDACTED]',text)
    text=SUB.sub(r'\1[REDACTED]',text)
    text=AUTH.sub(r'\1[REDACTED]',text)
    text=KEYVALUE.sub(r'\1[REDACTED]',text)
    text=JWT.sub('[TOKEN REDACTED]',text)
    text=UUID.sub('[UUID REDACTED]',text)
    return TG.sub('[TOKEN REDACTED]',text).strip()[:3500]

def level(text):
    if re.search(r'\b(error|critical|fatal|exception|traceback)\b|\[error\]',text,re.I):return 'error'
    if re.search(r'\b(warn|warning)\b|\[warn\]',text,re.I):return 'warn'
    return 'info'

def relay(name):
    if name not in ALLOWED:raise ValueError('Invalid log source')
    directory=Path(os.environ.get('JINX_RUN','/run/jinx'))/'hex-logs'
    os.umask(0o077)
    try:
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        path=directory/(name+'.jsonl')
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
    except OSError:fd=None
    while True:
        line=sys.stdin.buffer.readline(4097)
        if not line:break
        if len(line)>4096 and not line.endswith(b'\n'):
            while line and not line.endswith(b'\n'):line=sys.stdin.buffer.readline(4097)
            msg='[Overlong log line omitted]'
        else:msg=scrub(line.decode('utf-8',errors='replace'))
        if not msg:continue
        record={'ts':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'level':level(msg),'actor':name,'message':msg}
        try:
            print('[%s] %s' % (name,msg),flush=True)
        except (OSError,BrokenPipeError):pass
        if fd is not None:
            try:
                if os.fstat(fd).st_size>LIMIT:os.ftruncate(fd,0)
                os.write(fd,(json.dumps(record,ensure_ascii=False)+'\n').encode('utf-8'))
            except OSError:pass
    if fd is not None:os.close(fd)

if __name__=='__main__':relay(sys.argv[1])
