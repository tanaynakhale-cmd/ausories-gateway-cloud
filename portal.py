"""Single-device staging telemetry portal. Reverse-proxy HTTPS only; no gateway writes."""
import os, json, re, time, ssl, secrets, hashlib, hmac, threading, sqlite3
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
STATE=Path(os.environ.get("STATE_DIR","/tmp/ausories_v030"))
DEVICE=os.environ.get('DEVICE_ID','AUS-GW-001')
ORIGIN=os.environ.get('PUBLIC_ORIGIN') or os.environ.get('RENDER_EXTERNAL_URL','https://iot.ausories.com')
DEVICE_HASH=os.environ.get('DEVICE_TOKEN_SHA256','')
LOCK=threading.RLock()
SESSIONS={}
MAX_SESSIONS=128
def db():
    conn=sqlite3.connect(STATE/'portal.sqlite',timeout=5)
    conn.row_factory=sqlite3.Row
    return conn
def init_db():
    STATE.mkdir(parents=True,exist_ok=True)
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS latest(id INTEGER PRIMARY KEY CHECK(id=1),received REAL NOT NULL,payload TEXT NOT NULL)')
def digest(pw,salt):return hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(salt),600000).hex()
def owner():
    return {'user':os.environ['OWNER_USERNAME'],'salt':os.environ['OWNER_SALT'],'hash':os.environ['OWNER_HASH']}
def login(user,pw):
    if not isinstance(user,str) or not isinstance(pw,str) or not 1<=len(user)<=100 or not 1<=len(pw)<=256:return None
    user=user.strip().lower();o=owner()
    with db() as c:r=c.execute('SELECT salt,hash FROM users WHERE username=?',(user,)).fetchone()
    role='owner' if user==o['user'] else 'operator'
    record=o if role=='owner' else dict(r) if r else None
    actual=digest(pw,record['salt'] if record else '00'*16)
    if not record or not hmac.compare_digest(actual,record['hash']):return None
    with LOCK:
        # A removed/recreated login cannot race session creation.
        if role=='operator':
            with db() as c: current=c.execute('SELECT hash FROM users WHERE username=?',(user,)).fetchone()
            if not current or not hmac.compare_digest(current['hash'],record['hash']):return None
        now=time.time()
        for k in list(SESSIONS):
            if SESSIONS[k]['expires']<=now:SESSIONS.pop(k,None)
        if len(SESSIONS)>=MAX_SESSIONS:return None
        token=secrets.token_urlsafe(32)
        SESSIONS[token]={'user':user,'role':role,'csrf':secrets.token_urlsafe(24),'expires':now+8*3600}
        return token
def create_user(user,pw):
    if not isinstance(user,str) or not isinstance(pw,str):raise ValueError('Invalid input')
    user=user.strip().lower()
    if not re.fullmatch(r'[a-z0-9_.@+-]{1,100}',user) or user==owner()['user'] or not 12<=len(pw)<=256:raise ValueError('Invalid username or password (12+ characters)')
    salt=secrets.token_hex(16)
    with db() as c:
        try:c.execute('INSERT INTO users VALUES(?,?,?)',(user,salt,digest(pw,salt)))
        except sqlite3.IntegrityError:raise ValueError('Login already exists')
def remove_user(user):
    if not isinstance(user,str) or user==owner()['user']:raise ValueError('Cannot remove owner')
    with LOCK:
        with db() as c:c.execute('DELETE FROM users WHERE username=?',(user,))
        for token,v in list(SESSIONS.items()):
            if v['user']==user:SESSIONS.pop(token,None)
def accept(p):
    # Authenticated client POST; never persist or log the token.
    try:
        p=dict(p)
        token=p.pop('token',None)
        if not isinstance(token,str) or not 24<=len(token)<=64 or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(),DEVICE_HASH):return 401
        if not isinstance(p,dict) or type(p.get('schema')) is not int or p.get('schema')!=1 or p.get('device')!=DEVICE:return 400
        keys={'schema','device','uptime_ms','valid','age_ms','csq','sms_submitted','values'}
        if set(p)!=keys or type(p['valid']) is not bool:return 400
        for k in ('uptime_ms','age_ms','sms_submitted'):
            if type(p[k]) is not int or not 0<=p[k]<=4294967295:return 400
        if type(p['csq']) is not int or not -1<=p['csq']<=99:return 400
        v=p['values']
        if not isinstance(v,dict) or len(v)>8 or (not p['valid'] and v) or (p['valid'] and (not v or p['age_ms']>15000)):return 400
        if any(not re.fullmatch(r'[a-z][a-z0-9_]{0,15}',k) or not isinstance(val,str) or len(val)>64 for k,val in v.items()):return 400
        with db() as c:c.execute('INSERT OR REPLACE INTO latest VALUES(1,?,?)',(time.time(),json.dumps(p,ensure_ascii=True)))
        return 204
    except (ValueError,TypeError,UnicodeError):return 400
def latest():
    with db() as c:r=c.execute('SELECT * FROM latest WHERE id=1').fetchone()
    if not r:return {'online':False,'reading':None}
    elapsed=max(0,time.time()-r['received'])
    p=json.loads(r['payload'])
    return {'online':elapsed<135,'last_seen':r['received'],'age_seconds':int(elapsed),'reading':p}
class Handler(BaseHTTPRequestHandler):
    timeout=15
    def log_message(self,*args):pass
    def send(self,data,code=200,cookie=None,mime='application/json'):
        raw=json.dumps(data).encode() if mime=='application/json' else data
        self.send_response(code)
        for k,v in {'Content-Type':mime,'Content-Length':str(len(raw)),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"}.items():self.send_header(k,v)
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(raw)
    def auth(self):
        try:
            cookie=SimpleCookie(self.headers.get('Cookie',''));token=cookie['aus_session'].value
        except (KeyError,ValueError):return None,None
        with LOCK:
            s=SESSIONS.get(token)
            if not s or s['expires']<time.time():SESSIONS.pop(token,None);return None,None
            return token,dict(s)
    def do_GET(self):
        if self.path=='/healthz':return self.send({'ok':True})
        if self.path=='/':
            return self.send(Path(__file__).with_name('index.html').read_bytes(),mime='text/html; charset=utf-8')
        token,s=self.auth()
        if not s:return self.send({'error':'Sign in'},401)
        if self.path=='/api/session':return self.send({'user':s['user'],'role':s['role'],'csrf':s['csrf'],'device':DEVICE})
        if self.path=='/api/latest':return self.send(latest())
        if self.path=='/api/users' and s['role']=='owner':
            with db() as c:return self.send({'users':[r[0] for r in c.execute('SELECT username FROM users ORDER BY username')]})
        return self.send({'error':'Not found or forbidden'},403)
    def do_POST(self):
        is_device=self.path=='/api/device/telemetry'
        if (not is_device and self.headers.get('Origin')!=ORIGIN) or self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.send({'error':'Request origin or type refused'},403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=4096:raise ValueError()
            d=json.loads(self.rfile.read(n))
            if not isinstance(d,dict):raise ValueError()
        except (ValueError,UnicodeError):return self.send({'error':'Invalid request'},400)
        if is_device:
            code=accept(d)
            if code==204:
                self.send_response(204);self.send_header('Content-Length','0');self.end_headers();return
            return self.send({'error':'Telemetry refused'},code)
        if self.path=='/api/login':
            # Bound concurrent expensive password hashing. Reverse proxy should additionally rate-limit.
            if not LOGIN_LIMIT.acquire(False):return self.send({'error':'Wait before retrying'},429)
            try:token=login(d.get('user'),d.get('password'))
            finally:LOGIN_LIMIT.release()
            if not token:return self.send({'error':'Login failed'},401)
            return self.send({'ok':True},cookie=f'aus_session={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800')
        token,s=self.auth()
        if not s or not hmac.compare_digest(self.headers.get('X-CSRF','').encode(),s['csrf'].encode()):return self.send({'error':'Session/CSRF refused'},403)
        if self.path=='/api/logout':
            with LOCK:SESSIONS.pop(token,None)
            return self.send({'ok':True},cookie='aus_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0')
        if s['role']!='owner':return self.send({'error':'Owner only'},403)
        try:
            if self.path=='/api/users/add':create_user(d.get('user'),d.get('password'))
            elif self.path=='/api/users/remove':remove_user(d.get('user'))
            else:return self.send({'error':'Not found'},404)
        except ValueError as e:return self.send({'error':str(e)},400)
        return self.send({'ok':True})
LOGIN_LIMIT=threading.BoundedSemaphore(2)
if __name__=='__main__':
    o=owner()
    if not re.fullmatch(r'[a-z0-9_.@+-]{1,100}',o['user']) or not re.fullmatch(r'[0-9a-f]{32}',o['salt']) or not re.fullmatch(r'[0-9a-f]{64}',o['hash']) or not re.fullmatch(r'[0-9a-f]{64}',DEVICE_HASH):raise SystemExit('Invalid Render environment')
    init_db();ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
