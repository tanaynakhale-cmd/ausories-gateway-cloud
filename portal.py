"""V042 single-instance staging cloud: owner admin, scoped client configuration, schema-1 telemetry."""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import remote_config as rc

STATE = Path(os.environ.get('STATE_DIR', '/tmp/ausories_v030'))
DEVICE = os.environ.get('DEVICE_ID', 'AUS-GW-001')
DEVICE_HASH = os.environ.get('DEVICE_TOKEN_SHA256', '')
ORIGIN = os.environ.get('PUBLIC_ORIGIN') or os.environ.get('RENDER_EXTERNAL_URL', 'https://iot.ausories.com')
LOCK = threading.RLock()
SESSIONS = {}
LOGIN_LIMIT = threading.BoundedSemaphore(2)
LOGIN_ATTEMPTS = defaultdict(deque)
GLOBAL_ATTEMPTS = deque()
MAX_USERS, MAX_DEVICES, MAX_SESSIONS = 200, 100, 256
ONLINE_SECONDS = 135
PERSISTENCE_CONFIRMED = bool(os.environ.get('STATE_DIR') and os.environ.get('STATE_PERSISTENCE_CONFIRMED') == '1')
USER_RE = re.compile(r'[a-z0-9_.@+-]{1,100}')
ID_RE = re.compile(r'[a-zA-Z0-9_-]{1,16}')
TOKEN_RE = re.compile(r'[a-zA-Z0-9_-]{24,64}')

@contextlib.contextmanager
def db():
    c = sqlite3.connect(STATE / 'portal.sqlite', timeout=5)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        with c: yield c
    finally: c.close()

def owner():
    return dict(user=os.environ['OWNER_USERNAME'], salt=os.environ['OWNER_SALT'], hash=os.environ['OWNER_HASH'])

def digest(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), bytes.fromhex(salt), 600000).hex()

def audit(c, actor, action, target):
    c.execute('INSERT INTO audit_v42(ts,actor,action,target) VALUES(?,?,?,?)', (time.time(), actor, action, target))

def init_db():
    STATE.mkdir(parents=True, exist_ok=True)
    with LOCK, db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS latest(id INTEGER PRIMARY KEY CHECK(id=1),received REAL NOT NULL,payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS devices_v42(id TEXT PRIMARY KEY,label TEXT NOT NULL,token_hash TEXT NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)),created REAL NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS assignments_v42(username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE, device TEXT NOT NULL REFERENCES devices_v42(id), PRIMARY KEY(username,device))')
        c.execute('CREATE TABLE IF NOT EXISTS latest_v42(device TEXT PRIMARY KEY REFERENCES devices_v42(id),received REAL NOT NULL,payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS audit_v42(id INTEGER PRIMARY KEY AUTOINCREMENT,ts REAL NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS migration_v42(id INTEGER PRIMARY KEY CHECK(id=1))')
        rc.init(c)
        # Existing owner identity remains in environment. Import legacy gateway and
        # operators once; old operators previously had access to exactly this device.
        c.execute('BEGIN IMMEDIATE')
        if not c.execute('SELECT 1 FROM migration_v42 WHERE id=1').fetchone():
            c.execute('INSERT INTO devices_v42 VALUES(?,?,?,?,?)', (DEVICE, DEVICE, DEVICE_HASH, 1, time.time()))
            c.execute('INSERT INTO assignments_v42 SELECT username,? FROM users', (DEVICE,))
            old = c.execute('SELECT received,payload FROM latest WHERE id=1').fetchone()
            if old:
                try:
                    p = json.loads(old['payload'])
                    if valid_payload(p) and p['device'] == DEVICE:
                        c.execute('INSERT INTO latest_v42 VALUES(?,?,?)', (DEVICE, old['received'], json.dumps(p)))
                except (TypeError, ValueError): pass
            c.execute('INSERT INTO migration_v42 VALUES(1)')
            audit(c, 'system', 'legacy import', DEVICE)

def validate_env():
    o = owner()
    if not USER_RE.fullmatch(o['user']) or not re.fullmatch(r'[0-9a-f]{32}',o['salt']) or not re.fullmatch(r'[0-9a-f]{64}',o['hash']) or not ID_RE.fullmatch(DEVICE) or not re.fullmatch(r'[0-9a-f]{64}',DEVICE_HASH):
        raise SystemExit('Invalid owner or bootstrap gateway environment')
    url = urlsplit(ORIGIN)
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
        raise SystemExit('PUBLIC_ORIGIN must be the exact HTTPS origin without trailing slash')

def normalize_user(value):
    if not isinstance(value,str): raise ValueError('Invalid email or username')
    user=value.strip().lower()
    if not USER_RE.fullmatch(user): raise ValueError('Invalid email or username')
    return user

def validate_password(pw):
    if not isinstance(pw,str) or not 12<=len(pw)<=256: raise ValueError('Password must be 12–256 characters')
    try: pw.encode('utf-8')
    except UnicodeError: raise ValueError('Invalid password encoding')

def revoke(user):
    for token,s in list(SESSIONS.items()):
        if s['user']==user: SESSIONS.pop(token,None)

def login(user,pw):
    if not isinstance(user,str) or not isinstance(pw,str) or not 1<=len(user)<=100 or not 1<=len(pw)<=256: return None,401
    user=user.strip().lower()
    if not USER_RE.fullmatch(user): return None,401
    now=time.monotonic()
    with LOCK:
        for k,q in list(LOGIN_ATTEMPTS.items()):
            while q and q[0]<now-300: q.popleft()
            if not q: del LOGIN_ATTEMPTS[k]
        while GLOBAL_ATTEMPTS and GLOBAL_ATTEMPTS[0]<now-300: GLOBAL_ATTEMPTS.popleft()
        if len(GLOBAL_ATTEMPTS)>=80 or len(LOGIN_ATTEMPTS.get(user,()))>=8: return None,429
        GLOBAL_ATTEMPTS.append(now); LOGIN_ATTEMPTS[user].append(now)
        o=owner(); role='owner' if user==o['user'] else 'operator'
        with db() as c: row=c.execute('SELECT salt,hash FROM users WHERE username=?',(user,)).fetchone()
        record=o if role=='owner' else dict(row) if row else None
    try: actual=digest(pw,record['salt'] if record else '00'*16)
    except UnicodeError: return None,401
    if not record or not hmac.compare_digest(actual,record['hash']): return None,401
    with LOCK:
        if role=='operator':
            with db() as c: row=c.execute('SELECT hash FROM users WHERE username=?',(user,)).fetchone()
            if not row or not hmac.compare_digest(row['hash'],record['hash']): return None,401
        now=time.time()
        for k,s in list(SESSIONS.items()):
            if s['expires']<=now: SESSIONS.pop(k,None)
        if len(SESSIONS)>=MAX_SESSIONS: return None,429
        token=secrets.token_urlsafe(32)
        SESSIONS[token]=dict(user=user,role=role,csrf=secrets.token_urlsafe(24),expires=now+8*3600)
        LOGIN_ATTEMPTS.pop(user,None)
        return token,200

def device_id(value):
    if not isinstance(value,str) or not ID_RE.fullmatch(value): raise ValueError('Gateway ID: 1–16 letters, digits, hyphens or underscores')
    return value

def label_text(value):
    if not isinstance(value,str) or not 1<=len(value.strip())<=80 or any(ord(ch)<32 or 0xD800<=ord(ch)<=0xDFFF for ch in value): raise ValueError('Gateway name: 1–80 printable characters')
    return value.strip()

def assigned_ids(c,user):
    return [r[0] for r in c.execute('SELECT device FROM assignments_v42 WHERE username=? ORDER BY device',(user,))]

def users(c):
    return [dict(user=r[0],devices=assigned_ids(c,r[0])) for r in c.execute('SELECT username FROM users ORDER BY username')]

def ids_checked(c,values):
    if not isinstance(values,list) or len(values)>MAX_DEVICES: raise ValueError('Invalid gateway selection')
    ids=sorted(set(device_id(x) for x in values))
    for i in ids:
        if not c.execute('SELECT 1 FROM devices_v42 WHERE id=?',(i,)).fetchone(): raise ValueError('Unknown gateway')
    return ids

def require_operator(c,user):
    if user==owner()['user'] or not c.execute('SELECT 1 FROM users WHERE username=?',(user,)).fetchone(): raise ValueError('Client account not found; owner is protected')

def set_assignments(c,user,ids):
    c.execute('DELETE FROM assignments_v42 WHERE username=?',(user,))
    c.executemany('INSERT INTO assignments_v42 VALUES(?,?)',[(user,i) for i in ids])

def create_user(c,actor,data,record):
    user=normalize_user(data.get('user'))
    if user==owner()['user'] or c.execute('SELECT 1 FROM users WHERE username=?',(user,)).fetchone(): raise ValueError('Login already exists')
    if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]>=MAX_USERS: raise ValueError('Client limit reached')
    ids=ids_checked(c,data.get('devices',[]))
    c.execute('INSERT INTO users VALUES(?,?,?)',(user,*record)); set_assignments(c,user,ids)
    audit(c,actor,'client created',user); audit(c,actor,'gateways assigned',user+': '+', '.join(ids))

def admin_mutation(c,s,path,d,record=None):
    actor=s['user']
    if path=='/api/users/add': create_user(c,actor,d,record); return {'ok':True}
    if path in ('/api/users/assign','/api/users/remove','/api/users/reset'):
        user=normalize_user(d.get('user')); require_operator(c,user)
        if path.endswith('/assign'):
            ids=ids_checked(c,d.get('devices')); set_assignments(c,user,ids); audit(c,actor,'gateways assigned',user+': '+', '.join(ids))
        elif path.endswith('/remove'):
            c.execute('DELETE FROM users WHERE username=?',(user,)); audit(c,actor,'client removed',user)
        else:
            c.execute('UPDATE users SET salt=?,hash=? WHERE username=?',(*record,user)); audit(c,actor,'client password reset',user)
        # Immediately revoke access, including existing sessions after assignment change.
        revoke(user); return {'ok':True}
    if path in ('/api/devices/add','/api/devices/rotate','/api/devices/active','/api/devices/rename'):
        i=device_id(d.get('device'))
        row=c.execute('SELECT * FROM devices_v42 WHERE id=?',(i,)).fetchone()
        if path.endswith('/add'):
            if row: raise ValueError('Gateway ID already registered')
            if c.execute('SELECT COUNT(*) FROM devices_v42').fetchone()[0]>=MAX_DEVICES: raise ValueError('Gateway limit reached')
            name=label_text(d.get('label')); token=secrets.token_urlsafe(32)
            c.execute('INSERT INTO devices_v42 VALUES(?,?,?,?,?)',(i,name,hashlib.sha256(token.encode()).hexdigest(),1,time.time()))
            audit(c,actor,'gateway registered',i); return {'ok':True,'profile':{'device':i,'token':token}}
        if not row: raise ValueError('Gateway not found')
        if i==DEVICE and not PERSISTENCE_CONFIRMED and (path.endswith('/rotate') or (path.endswith('/active') and d.get('active') is False)):
            raise ValueError('Bootstrap gateway: confirm persistent storage before disabling or rotating its token')
        if path.endswith('/rotate'):
            token=secrets.token_urlsafe(32)
            c.execute('UPDATE devices_v42 SET token_hash=? WHERE id=?',(hashlib.sha256(token.encode()).hexdigest(),i))
            c.execute('DELETE FROM latest_v42 WHERE device=?',(i,)); c.execute('DELETE FROM reported_v42 WHERE device=?',(i,)); c.execute('DELETE FROM desired_v42 WHERE device=?',(i,)); audit(c,actor,'gateway token rotated',i)
            return {'ok':True,'profile':{'device':i,'token':token}}
        if path.endswith('/active'):
            active=d.get('active')
            if type(active) is not bool: raise ValueError('Invalid status')
            c.execute('UPDATE devices_v42 SET active=? WHERE id=?',(int(active),i))
            if not active:
                c.execute('DELETE FROM latest_v42 WHERE device=?',(i,)); c.execute('DELETE FROM reported_v42 WHERE device=?',(i,)); c.execute('DELETE FROM desired_v42 WHERE device=?',(i,))
            audit(c,actor,'gateway enabled' if active else 'gateway disabled',i)
        else:
            c.execute('UPDATE devices_v42 SET label=? WHERE id=?',(label_text(d.get('label')),i)); audit(c,actor,'gateway renamed',i)
        return {'ok':True}
    raise ValueError('Unknown operation')

def valid_payload(p):
    keys={'schema','device','uptime_ms','valid','age_ms','csq','sms_submitted','values'}
    if not isinstance(p,dict) or set(p)!=keys or type(p['schema']) is not int or p['schema']!=1 or type(p['valid']) is not bool or not isinstance(p['device'],str) or not ID_RE.fullmatch(p['device']): return False
    if any(type(p[k]) is not int or not 0<=p[k]<=4294967295 for k in ('uptime_ms','age_ms','sms_submitted')): return False
    if type(p['csq']) is not int or not -1<=p['csq']<=99: return False
    v=p['values']
    if not isinstance(v,dict) or len(v)>8 or (not p['valid'] and v) or (p['valid'] and (not v or p['age_ms']>15000)): return False
    return all(re.fullmatch(r'[a-z][a-z0-9_]{0,15}',k) and isinstance(val,str) and len(val)<=64 for k,val in v.items())

def accept(p):
    if not isinstance(p,dict): return 400
    p=dict(p); token=p.pop('token',None); i=p.get('device')
    if not isinstance(token,str) or not TOKEN_RE.fullmatch(token): return 401
    if not isinstance(i,str) or not ID_RE.fullmatch(i): return 400
    # Device-scoped authentication and ingestion are atomic with revocation/rotation.
    with LOCK, db() as c:
        r=c.execute('SELECT token_hash,active FROM devices_v42 WHERE id=?',(i,)).fetchone()
        actual=hashlib.sha256(token.encode()).hexdigest()
        matching=hmac.compare_digest(actual,r['token_hash'] if r else '0'*64)
        if not r or not r['active'] or not matching: return 401
        if not valid_payload(p): return 400
        c.execute('INSERT OR REPLACE INTO latest_v42 VALUES(?,?,?)',(i,time.time(),json.dumps(p,ensure_ascii=True)))
    return 204

def visible_devices(c,s):
    cols='d.id,d.label,d.active,l.received'
    join=' FROM devices_v42 d LEFT JOIN latest_v42 l ON l.device=d.id'
    if s['role']=='owner': rows=c.execute('SELECT '+cols+join+' ORDER BY d.id')
    else: rows=c.execute('SELECT '+cols+join+' JOIN assignments_v42 a ON a.device=d.id WHERE a.username=? ORDER BY d.id',(s['user'],))
    now=time.time()
    return [dict(id=r['id'],label=r['label'],active=bool(r['active']),last_seen=r['received'],online=bool(r['active'] and r['received'] is not None and now-r['received']<ONLINE_SECONDS)) for r in rows]

def latest(c,s,i):
    if i not in {x['id'] for x in visible_devices(c,s)}: return None
    r=c.execute('SELECT d.active,l.received,l.payload FROM devices_v42 d LEFT JOIN latest_v42 l ON l.device=d.id WHERE d.id=?',(i,)).fetchone()
    if not r['active'] or r['received'] is None: return dict(device=i,active=bool(r['active']),online=False,reading=None)
    elapsed=max(0,time.time()-r['received']); p=json.loads(r['payload'])
    usable=elapsed<ONLINE_SECONDS and p['valid'] and elapsed*1000+p['age_ms']<=ONLINE_SECONDS*1000
    if not usable: p=dict(p,values={},valid=False)
    return dict(device=i,active=True,online=elapsed<ONLINE_SECONDS,last_seen=r['received'],age_seconds=int(elapsed),reading=p)

class Handler(BaseHTTPRequestHandler):
    timeout=15
    def log_message(self,*args): pass  # Never log request bodies, credentials, or query parameters.
    def send(self,data,code=200,cookie=None,mime='application/json'):
        raw=json.dumps(data,ensure_ascii=True).encode() if mime=='application/json' else data
        self.send_response(code)
        headers={'Content-Type':mime,'Content-Length':str(len(raw)),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Strict-Transport-Security':'max-age=31536000','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; connect-src 'self'"}
        for k,v in headers.items(): self.send_header(k,v)
        if cookie: self.send_header('Set-Cookie',cookie)
        self.end_headers(); self.wfile.write(raw)
    def auth(self):
        # Caller holds LOCK. Keep authorization and DB access in the same critical section.
        try: token=SimpleCookie(self.headers.get('Cookie',''))['aus_session'].value
        except (KeyError,ValueError,CookieError): return None,None
        s=SESSIONS.get(token)
        if not s or s['expires']<=time.time(): SESSIONS.pop(token,None); return None,None
        return token,s
    def do_GET(self):
        if self.path=='/healthz': return self.send({'ok':True})
        files={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8')}
        if self.path in files:
            name,mime=files[self.path]; return self.send(Path(__file__).with_name(name).read_bytes(),mime=mime)
        with LOCK, db() as c:
            _,s=self.auth()
            if not s: result,code={'error':'Sign in'},401
            elif self.path=='/api/session': result,code=dict(user=s['user'],role=s['role'],csrf=s['csrf'],version='V042 Full',storage='persistent path confirmed by owner' if PERSISTENCE_CONFIRMED else 'temporary staging'),200
            elif self.path=='/api/devices': result,code={'devices':visible_devices(c,s)},200
            elif self.path.startswith('/api/latest/'):
                data=latest(c,s,self.path.removeprefix('/api/latest/')); result,code=(data,200) if data is not None else ({'error':'Gateway not available'},404)
            elif self.path.startswith('/api/settings/'):
                i=self.path.removeprefix('/api/settings/')
                result,code=(rc.read(c,i),200) if i in {x['id'] for x in visible_devices(c,s)} else ({'error':'Gateway not available'},404)
            elif self.path=='/api/users' and s['role']=='owner': result,code={'users':users(c)},200
            elif self.path=='/api/audit' and s['role']=='owner': result,code={'events':[dict(r) for r in c.execute('SELECT ts,actor,action,target FROM audit_v42 ORDER BY id DESC LIMIT 150')]},200
            else: result,code={'error':'Not found or forbidden'},403
        return self.send(result,code)
    def do_POST(self):
        is_device=self.path in ('/api/device/telemetry','/api/device/sync')
        if (not is_device and self.headers.get('Origin')!=ORIGIN) or self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.send({'error':'Request origin or type refused'},403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if self.headers.get('Transfer-Encoding') or not 0<n<=8192: raise ValueError()
            d=json.loads(self.rfile.read(n))
            if not isinstance(d,dict): raise ValueError()
        except (ValueError,UnicodeError,TimeoutError,RecursionError): return self.send({'error':'Invalid request'},400)
        if self.path=='/api/device/sync':
            try: report=rc.report_checked(d.pop('report',None))
            except (ValueError,TypeError): return self.send({'error':'Settings report refused'},400)
            with LOCK:
                code=accept(d)
                if code==204:
                    with db() as c: result=rc.ingest(c,d['device'],report)
            if code!=204: return self.send({'error':'Telemetry refused'},code)
            return self.send(result,mime='text/plain; charset=ascii')
        if is_device:
            code=accept(d)
            if code==204:
                self.send_response(204); self.send_header('Content-Length','0'); self.end_headers(); return
            return self.send({'error':'Telemetry refused'},code)
        if self.path=='/api/login':
            if not LOGIN_LIMIT.acquire(False): return self.send({'error':'Wait before retrying'},429)
            try: token,code=login(d.get('user'),d.get('password'))
            finally: LOGIN_LIMIT.release()
            if not token: return self.send({'error':'Wait before retrying' if code==429 else 'Login failed'},code)
            return self.send({'ok':True},cookie=f'aus_session={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800')
        # Check again after costly password derivation, so removal/revocation cannot race a write.
        with LOCK:
            _,s=self.auth()
            allowed=bool(s and hmac.compare_digest(self.headers.get('X-CSRF','').encode(),s['csrf'].encode()))
            admin=bool(allowed and s['role']=='owner')
        if not allowed: return self.send({'error':'Session/CSRF refused'},403)
        if self.path!='/api/logout' and not self.path.startswith('/api/settings/') and not admin: return self.send({'error':'Owner only'},403)
        record=None
        if self.path in ('/api/users/add','/api/users/reset'):
            try: validate_password(d.get('password'))
            except ValueError as e: return self.send({'error':str(e)},400)
            if not LOGIN_LIMIT.acquire(False): return self.send({'error':'Wait before retrying'},429)
            try:
                salt=secrets.token_hex(16); record=(salt,digest(d['password'],salt))
            finally: LOGIN_LIMIT.release()
        try:
            with LOCK, db() as c:
                token,s=self.auth()
                if not s or not hmac.compare_digest(self.headers.get('X-CSRF','').encode(),s['csrf'].encode()): result,code,cookie={'error':'Session/CSRF refused'},403,None
                elif self.path=='/api/logout':
                    SESSIONS.pop(token,None); result,code,cookie={'ok':True},200,'aus_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0'
                elif self.path.startswith('/api/settings/'):
                    i=self.path.removeprefix('/api/settings/')
                    if i not in {x['id'] for x in visible_devices(c,s) if x['active']}:
                        result,code,cookie={'error':'Gateway not available'},404,None
                    else:
                        rev=rc.queue(c,i,s['user'],s['role']=='owner',d)
                        audit(c,s['user'],'settings queued',i+' '+rev)
                        result,code,cookie={'ok':True,'revision':rev},200,None
                elif s['role']!='owner': result,code,cookie={'error':'Owner only'},403,None
                else: result,code,cookie=admin_mutation(c,s,self.path,d,record),200,None
        except (ValueError,sqlite3.IntegrityError) as e: return self.send({'error':str(e) if isinstance(e,ValueError) else 'Database conflict'},400)
        return self.send(result,code,cookie=cookie)

if __name__=='__main__':
    validate_env(); init_db()
    print('Ausories V042 cloud ready. Single instance; versioned settings; no SMS send route.',flush=True)
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
