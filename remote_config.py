"""V042 full: bounded canonical settings and device-scoped revision protocol."""
import re, json, time, secrets, hashlib
ID = re.compile(r'[0-9a-f]{16}')
KEY = re.compile(r'[a-z][a-z0-9_]{0,15}')
PHONE = re.compile(r'\+[1-9][0-9]{7,14}')
ORDER = ('ABCD','BADC','CDAB','DCBA')
SMS = set(" !\"#%&'()*+,-./:;<=>?_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
STATES = ('none','applied','deferred','rejected','fault')
def bounded(v,lo,hi):
    if type(v) is not int or not lo<=v<=hi: raise ValueError('Number out of range')
    return v
def num(s,lo,hi):
    if not re.fullmatch(r'[0-9]{1,10}',s): raise ValueError('Invalid numeric field')
    return bounded(int(s),lo,hi)
def phones_checked(v):
    if not isinstance(v,list) or len(v)!=5 or any(not isinstance(x,str) or (x and not PHONE.fullmatch(x)) for x in v): raise ValueError('Enter up to five international numbers, e.g. +91 followed by number')
    used=[x for x in v if x]
    if len(set(used))!=len(used): raise ValueError('Duplicate recipient')
    return v
def parse_cfg(v):
    if not isinstance(v,str) or len(v)>=384: raise ValueError('Invalid gateway configuration')
    p=v.split('|')
    if len(p)!=18 or p[0]!='1' or not re.fullmatch(r'[A-Za-z0-9_-]{1,16}',p[1]) or num(p[2],4800,115200) not in (4800,9600,19200,38400,57600,115200) or p[3] not in ('N','E','O') or num(p[4],1,2) not in (1,2) or p[6] not in ('3','4') or p[8] not in ('26','27') or p[9] not in ('WEIGH','LEGACY') or p[10] not in ('HI','LO') or p[11] not in ORDER: raise ValueError('Invalid gateway configuration')
    num(p[5],1,247); offset=num(p[7],0,65535); words=num(p[12],0,16)
    if offset+(12+words if p[9]=='WEIGH' else 6)>65536: raise ValueError('Bus window outside range')
    phones_checked(p[13:]); return p
def map_parse(v):
    if not isinstance(v,str) or len(v)>=1000: raise ValueError('Invalid register map')
    p=v.split('|')
    if len(p)<4 or p[0]!='1': raise ValueError('Invalid register map')
    enabled=num(p[1],0,1); event=num(p[2],0,65536); n=num(p[3],0,8)
    if len(p)!=4+n or (not enabled and (n or event!=65536)) or (enabled and not n): raise ValueError('Invalid map header')
    fields=[]; keys=set()
    for entry in p[4:]:
        f=entry.split(',')
        if len(f)!=9: raise ValueError('Invalid mapped field')
        k,label,addr,typ,w,order,dec,unit,req=f
        if not KEY.fullmatch(k) or k in ('product','device') or k in keys: raise ValueError('Unique field keys required')
        keys.add(k)
        if not 1<=len(label)<=24 or len(unit)>8 or any(c not in SMS or c in ',|=' for c in label+unit): raise ValueError('Invalid field label or unit')
        addr=num(addr,0,65535); typ=num(typ,0,5); w=num(w,1,32); dec=num(dec,0,3); req=num(req,0,1)
        if addr+w>65536: raise ValueError('Register range exceeds 65535')
        if typ==0: ok=dec==0 and order in ('HI','LO')
        elif typ in (1,2): ok=w==1 and dec==0 and order in ('HI','LO')
        else: ok=w==2 and (typ==5 or dec==0) and order in ORDER
        if not ok or any(addr<x['addr']+x['words'] and x['addr']<addr+w for x in fields): raise ValueError('Invalid type, byte order, or overlapping fields')
        fields.append(dict(key=k,label=label,addr=addr,type=typ,words=w,order=order,decimals=dec,unit=unit,required=req))
    if fields:
        lo=min(f['addr'] for f in fields); hi=max(f['addr']+f['words'] for f in fields)
        if hi-lo>125 or (event!=65536 and (event<hi or event+7>65536 or event+7-lo>125)): raise ValueError('Map and seven-word handshake must fit in one 125-register window')
    return dict(enabled=bool(enabled),event=event,fields=fields)
def event_address(cfg,m):
    return m['event'] if m['enabled'] else int(cfg[7])+12+int(cfg[12]) if cfg[9]=='WEIGH' and cfg[12]=='16' else 65536
def template_checked(t,m,cfg):
    if not isinstance(t,str) or not 1<=len(t)<=220: raise ValueError('Template must contain 1–220 source characters')
    keys={'product','device'}|({f['key'] for f in m['fields']} if m['enabled'] else {'vehicle','gross','tare','net','party'} if cfg[9]=='WEIGH' else set())
    rest=re.sub(r'\{([a-z][a-z0-9_]{0,15})\}',lambda a: '' if a[1] in keys else '\x00',t)
    if any(c!='\n' and c not in SMS for c in rest): raise ValueError('Unsupported text or unknown template token')
    if len(rest)>160: raise ValueError('Literal message exceeds 160 characters')
    return t
def report_checked(r):
    if not isinstance(r,dict) or set(r)!={'cfg','map','template','base','revision','result_id','result','ready'}: raise ValueError('Invalid report')
    cfg=parse_cfg(r['cfg']); m=map_parse(r['map'])
    # A misconfigured local template can be reported, but never submitted remotely.
    if not isinstance(r['template'],str) or not 1<=len(r['template'])<=220 or any(ord(x)>126 or (ord(x)<32 and x!='\n') for x in r['template']): raise ValueError('Invalid reported template')
    bounded(r['base'],0,4294967295)
    for k in ('revision','result_id'):
        if not isinstance(r[k],str) or (r[k] and not ID.fullmatch(r[k])): raise ValueError('Invalid revision')
    if r['result'] not in STATES or type(r['ready']) is not bool: raise ValueError('Invalid apply result')
    return r
def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS reported_v42(device TEXT PRIMARY KEY REFERENCES devices_v42(id),received REAL NOT NULL,payload TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS desired_v42(device TEXT PRIMARY KEY REFERENCES devices_v42(id),revision TEXT NOT NULL,base INTEGER NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,created REAL NOT NULL,actor TEXT NOT NULL)')
def read(c,i):
    r=c.execute('SELECT * FROM reported_v42 WHERE device=?',(i,)).fetchone(); d=c.execute('SELECT * FROM desired_v42 WHERE device=?',(i,)).fetchone()
    return dict(reported=json.loads(r['payload']) if r else None,received=r['received'] if r else None,desired=dict(revision=d['revision'],state=d['status'],created=d['created'],actor=d['actor']) if d else None)
def queue(c,i,actor,is_owner,data):
    cur=read(c,i)
    if not cur['reported'] or not cur['received'] or time.time()-cur['received']>135: raise ValueError('Wait for a recent V042 Full settings report')
    r=cur['reported']
    if not r['ready']: raise ValueError('Gateway not ready for remote settings; check local binding/storage')
    if cur['desired'] and cur['desired']['state'] in ('queued','deferred'): raise ValueError('A settings revision is still pending; wait for acknowledgement')
    if type(data.get('base')) is not int or data['base']!=r['base'] or data.get('revision')!=r['revision']: raise ValueError('Settings changed; refresh before saving')
    cfg=parse_cfg(r['cfg']); oldmap=map_parse(r['map'])
    phones=phones_checked(data.get('phones')); mtxt=data.get('map')
    if not is_owner and mtxt!=r['map']: raise ValueError('Register mapping is owner-only')
    m=map_parse(mtxt)
    ev=event_address(cfg,oldmap)
    if cfg[6]!='3' or ev==65536 or event_address(cfg,m)!=ev or ev+7>65536: raise ValueError('Preserve the installer-bound FC03 weighing handshake address')
    if not m['enabled'] and cfg[9]!='WEIGH': raise ValueError('Mapped or WEIGH profile required')
    if not any(phones): raise ValueError('At least one SMS recipient is required for the weighing event')
    t=template_checked(data.get('template'),m,cfg)
    revision=secrets.token_hex(8)
    payload=dict(phones=phones,map=mtxt,template=t)
    c.execute('INSERT OR REPLACE INTO desired_v42 VALUES(?,?,?,?,?,?,?)',(i,revision,r['base'],json.dumps(payload),'queued',time.time(),actor))
    return revision
def ingest(c,i,r):
    c.execute('INSERT OR REPLACE INTO reported_v42 VALUES(?,?,?)',(i,time.time(),json.dumps(r)))
    d=c.execute('SELECT * FROM desired_v42 WHERE device=?',(i,)).fetchone()
    if not d or d['status'] in ('applied','rejected','fault'): return b'NONE\n'
    payload=json.loads(d['payload'])
    if r['revision']==d['revision']:
        cfg=parse_cfg(r['cfg'])
        if not r['ready'] or cfg[13:]!=payload['phones'] or r['map']!=payload['map'] or r['template']!=payload['template']:
            # Persisted revision alone is not proof that journal/config are usable.
            state='fault'
        else: state='applied'
        c.execute('UPDATE desired_v42 SET status=? WHERE device=?',(state,i));return b'NONE\n'
    if r['result_id']==d['revision'] and r['result'] in ('rejected','fault'):
        c.execute('UPDATE desired_v42 SET status=? WHERE device=?',(r['result'],i));return b'NONE\n'
    if r['base']!=d['base']:
        c.execute("UPDATE desired_v42 SET status='rejected' WHERE device=?",(i,));return b'NONE\n'
    if not r['ready'] or (r['result_id']==d['revision'] and r['result']=='deferred'):
        c.execute("UPDATE desired_v42 SET status='deferred' WHERE device=?",(i,))
        if not r['ready']: return b'NONE\n'
    # Authenticated TLS response, no arbitrary commands or transport settings.
    # Hex allows pipes/newlines in the existing canonical representation.
    fields=[','.join(payload['phones']),payload['map'],payload['template']]
    return ('SET|'+d['revision']+'|'+str(d['base'])+'|'+'|'.join(x.encode('ascii').hex() for x in fields)+'\n').encode('ascii')
