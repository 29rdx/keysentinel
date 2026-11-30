"""End-to-end ASGI verification without network sockets; isolated disposable data."""
import sys,os,tempfile,asyncio,json,time,secrets,hashlib,base64,struct,hmac,shutil
from pathlib import Path
from http.cookies import SimpleCookie
TEMP=tempfile.mkdtemp(prefix='keysentinel-verify-')
os.environ['KEYSENTINEL_DATA']=TEMP
os.environ['APP_ENV']='development'
os.environ.pop('DATABASE_URL',None)
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import app
from backend.store import db
from backend.security import sign_request,totp_code,unseal,seal,CRYPTO_BACKEND,PASSWORD_ALGORITHM
from backend import services as service
checks=[]
def check(condition,label):
    if not condition:raise AssertionError(label)
    checks.append(label)
class Client:
    def __init__(self,ip='127.0.0.1'):self.cookies={};self.ip=ip;self.workspace=None
    async def call(self,path,body=None,headers=None,method=None):
        raw=b'' if body is None else json.dumps(body,separators=(',',':')).encode();messages=[];sent=False
        async def receive():
            nonlocal sent
            if sent:return {'type':'http.disconnect'}
            sent=True;return {'type':'http.request','body':raw,'more_body':False}
        async def send(m):messages.append(m)
        hdr={'host':'localhost:4173','cookie':'; '.join(k+'='+v for k,v in self.cookies.items()),'user-agent':'verification-client'}
        if body is not None:hdr['content-type']='application/json'
        if self.workspace:hdr['x-workspace-id']=self.workspace
        hdr.update({k.lower():v for k,v in (headers or {}).items()})
        scope={'type':'http','asgi':{'version':'3.0','spec_version':'2.4'},'http_version':'1.1','method':method or ('POST' if body is not None else 'GET'),'scheme':'http','path':path,'raw_path':path.encode(),'query_string':b'','root_path':'','headers':[(k.encode(),str(v).encode()) for k,v in hdr.items()],'client':(self.ip,5555),'server':('localhost',4173)}
        await app(scope,receive,send)
        head=next(x for x in messages if x['type']=='http.response.start')
        for k,v in head['headers']:
            if k==b'set-cookie':
                cookie=SimpleCookie();cookie.load(v.decode())
                for name,entry in cookie.items():
                    if entry['max-age']=='0':self.cookies.pop(name,None)
                    else:self.cookies[name]=entry.value
        raw=b''.join(x.get('body',b'') for x in messages if x['type']=='http.response.body')
        try:data=json.loads(raw)
        except:data=raw[:100].decode(errors='replace')
        return head['status'],data,head['headers']
    async def signed(self,key,path='/protected/read',nonce=None,timestamp=None,signature=None,device='test-device'):
        timestamp=timestamp or str(int(time.time()));nonce=nonce or secrets.token_hex(16)
        headers={'X-API-Key':key,'X-Request-Timestamp':timestamp,'X-Request-Nonce':nonce,'X-Request-Signature':signature or sign_request(key,'GET',path,timestamp,nonce),'X-Device-ID':device}
        return await self.call(path,headers=headers)
async def signup(c,email,password):
    status,r,h=await c.call('/api/register',{'email':email,'password':password});check(status==200,'Registration creates account and challenge')
    status,messages,_=await c.call('/api/dev-inbox');check(status==200 and len(messages)==1,'Development inbox scoped to current challenge')
    code=messages[0]['code'];check((await c.call('/api/verify',{'email':email,'code':code}))[0]==200,'Valid email code creates session')
    return (await c.call('/api/me'))[1]
async def main():
    c=Client();password='A-long-test-password-2026';email='owner@example.test'
    check((await c.call('/api/dashboard'))[0]==401,'Unauthenticated dashboard rejected')
    check((await c.call('/api/backend'))[0]==401,'Backend database counts require authentication')
    check((await c.call('/api/health'))[1]['service']=='keysentinel-backend','Health response identifies actual Python backend')
    check((await c.call('/api/dev-inbox'))[1]==[],'Unscoped development inbox reveals nothing')
    user=await signup(c,email,password);uid=user['id']
    check((await c.call('/api/dev-inbox'))[1]==[],'Consumed verification code disappears')
    check((await c.call('/api/profile',{'display_name':'Rupraj','company':'Bennett University'}))[0]==200,'Profile update persists')
    _,key,_=await c.call('/api/keys',{'name':'Production service','scopes':['read'],'days':30})
    check('secret' in key,'API key secret issued once')
    live=(await c.call('/api/backend'))[1]
    check(live['persistent'] and next(t['workspace_records'] for t in live['tables'] if t['table']=='api_keys')==1,'Backend inspection reads actual persistent key count')
    check((await c.signed(key['secret']))[0]==200,'Signed authorized request allowed')
    check((await c.call('/protected/read',headers={'X-API-Key':key['secret'],'X-Device-ID':'test-device'}))[0]==401,'Unsigned request rejected by default')
    _,rotated,_=await c.call('/api/keys/'+key['id']+'/rotate',{})
    check((await c.signed(key['secret']))[0]==403,'Rotation immediately invalidates previous secret')
    check((await c.signed(rotated['secret']))[0]==200,'Replacement key works')
    check((await c.signed(rotated['secret'],'/protected/admin'))[0]==403,'Scope violation denied server-side')
    _,replaykey,_=await c.call('/api/keys',{'name':'Replay test'})
    nonce=secrets.token_hex(16)
    check((await c.signed(replaykey['secret'],nonce=nonce))[0]==200,'First nonce accepted')
    check((await c.signed(replaykey['secret'],nonce=nonce))[0]==409,'Nonce replay denied')
    _,stale,_=await c.call('/api/keys',{'name':'Stale timestamp'})
    check((await c.signed(stale['secret'],timestamp=str(int(time.time())-120)))[0]==401,'Old signed timestamp rejected')
    _,expired,_=await c.call('/api/keys',{'name':'Expiry test'})
    with db(write=True) as conn:conn.execute('UPDATE api_keys SET expires=? WHERE id=?',(time.time()-1,expired['id']))
    check((await c.signed(expired['secret']))[0]==403,'Expired key denied')
    check((await c.call('/api/keys',{'name':'Bad scope','scopes':['root']}))[0]==422,'Unrecognized scope rejected by schema validation')
    check((await c.call('/api/policy',{'threshold':10,'limit_count':0}))[0]==422,'Invalid enforcement policy rejected')
    check((await c.call('/api/keys',{'name':'Cross origin'},headers={'Origin':'https://evil.invalid'}))[0]==403,'Cross-origin write rejected')
    scenario_results=[]
    for scenario in ('normal','scope','honey','replay','ip','device','timing','brute','burst'):
        status,r,_=await c.call('/api/lab',{'scenario':scenario});check(status==200,'Lab scenario executes: '+scenario)
        last=r['results'][-1]
        expected={'normal':200,'scope':403,'honey':403,'replay':409,'ip':200,'device':200,'timing':200,'brute':403,'burst':429}
        check(last['status']==expected[scenario],f'Lab expected response: {scenario} ({last["status"]})')
        if scenario not in ('normal',):check(last['risk']>0,'Lab detects signal: '+scenario)
        scenario_results.append({'scenario':scenario,'status':last['status'],'risk':last['risk'],'duration_ms':r['duration_ms']})
    # Owner isolation and real role enforcement.
    outsider=Client('127.0.0.2');outsider_user=await signup(outsider,'viewer@example.test',password)
    check((await outsider.call('/api/dashboard'))[1]['keys']==[],'Another user cannot read owner credentials')
    check((await outsider.call('/api/keys/'+rotated['id']+'/revoke',{}))[0]==404,'Another user cannot revoke owner credential')
    _,inv,_=await c.call('/api/team/invite',{'email':'viewer@example.test','role':'viewer'})
    status,accepted,_=await outsider.call('/api/team/accept',{'token':inv['token']});check(status==200,'Matching confirmed user accepts invite')
    outsider.workspace=accepted['workspace_id']
    check(len((await outsider.call('/api/dashboard'))[1]['keys'])>0,'Invited viewer can read shared workspace')
    check((await outsider.call('/api/keys',{'name':'Forbidden viewer write'}))[0]==403,'Viewer cannot issue credentials')
    incident=(await c.call('/api/dashboard'))[1]['incidents'][0]
    check((await outsider.call('/api/incidents/'+incident['id']+'/resolve',{}))[0]==403,'Viewer cannot resolve incident')
    _,inv,_=await c.call('/api/team/invite',{'email':'viewer@example.test','role':'analyst'})
    outsider.workspace=None;await outsider.call('/api/team/accept',{'token':inv['token']});outsider.workspace=uid
    check((await outsider.call('/api/incidents/'+incident['id']+'/resolve',{}))[0]==200,'Analyst can resolve incident')
    check((await outsider.call('/api/policy',{'threshold':80,'limit_count':30}))[0]==403,'Analyst cannot change enforcement policy')
    # MFA encrypted at rest and mandatory at next sign-in.
    status,enroll,_=await c.call('/api/mfa',{});check(status==200,'MFA enrollment begins')
    secret=enroll['totp']['secret']
    check((await c.call('/api/mfa',{'factor_id':enroll['id'],'code':totp_code(secret)}))[0]==200,'MFA enrollment verifies real TOTP')
    with db() as conn:stored=conn.one('SELECT totp FROM users WHERE id=?',(uid,))['totp']
    check(stored!=secret and unseal(stored)==secret,'TOTP secret AES-GCM encrypted at rest')
    await c.call('/api/logout',{})
    check((await c.call('/api/login',{'email':email,'password':password}))[0]==401,'MFA-required login rejects missing TOTP')
    status,r,headers=await c.call('/api/login',{'email':email,'password':password,'code':totp_code(secret)})
    check(status==200,'Login with password and authenticator succeeds')
    check(any(k==b'set-cookie' and b'HttpOnly' in v and b'SameSite=strict' in v for k,v in headers),'Session cookie has HttpOnly and SameSite flags')
    with db(write=True) as conn:conn.execute('UPDATE sessions SET elevated=0 WHERE user_id=?',(uid,))
    check((await c.call('/api/keys',{'name':'Sensitive action'}))[0]==428,'Sensitive action requires recent authentication')
    check((await c.call('/api/auth/step-up',{'password':password,'code':totp_code(secret)}))[0]==200,'Sensitive-action reauthentication succeeds')
    _,approvalkey,_=await c.call('/api/keys',{'name':'Step-up key'})
    status,r,_=await c.call('/api/keys/'+approvalkey['id']+'/step-up/approve',{'password':password,'code':totp_code(secret)})
    check(status==200 and r['expires_in']==300,'MFA-authorized key step-up grant works')
    _,challengekey,_=await c.call('/api/keys',{'name':'Risk-based challenge'})
    await c.signed(challengekey['secret'])
    c.ip='127.0.0.4'
    check((await c.signed(challengekey['secret'],device='unknown-device'))[0]==428,'Combined IP/device anomaly requires step-up')
    check((await c.call('/api/keys/'+challengekey['id']+'/step-up/approve',{'password':password,'code':totp_code(secret)}))[0]==200,'Risk challenge approved with MFA')
    check((await c.signed(challengekey['secret'],device='unknown-device'))[0]==200,'Valid step-up grant permits contextual access')
    with db(write=True) as conn:conn.execute('UPDATE api_keys SET stepup_until=0 WHERE id=?',(challengekey['id'],))
    check((await c.signed(challengekey['secret'],device='unknown-device'))[0]==428,'Expired approval challenges again; anomalous traffic cannot poison baseline')
    # 100 simultaneously active keys; no raw secret in the primary database.
    for i in range(100):
        status,k,_=await c.call('/api/keys',{'name':f'Capacity check {i:03}'})
        check(status==200,f'Capacity credential {i+1}/100')
    with db() as conn:
        count=conn.one("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND status='active'",(uid,))['n']
        fingerprint=conn.one('SELECT fingerprint FROM api_keys WHERE id=?',(approvalkey['id'],))['fingerprint']
    check(count>=100 and fingerprint!=approvalkey['secret'],'At least 100 active keys; only fingerprints stored')
    check((await c.call('/api/audit/verify'))[1]['valid'],'Full audit chain validates')
    check((await c.call('/api/report'))[1]['integrity']['valid'],'Server-generated report includes integrity result')
    with db(write=True) as conn:
        row=conn.one('SELECT id,detail FROM audit WHERE user_id=? ORDER BY at LIMIT 1',(uid,))
        conn.execute('UPDATE audit SET detail=? WHERE id=?',('tampered',row['id']))
    check(not (await c.call('/api/audit/verify'))[1]['valid'],'Audit modification detected')
    with db(write=True) as conn:conn.execute('UPDATE audit SET detail=? WHERE id=?',(row['detail'],row['id']))
    # Reset retains MFA and revokes sessions.
    c.ip='127.0.0.3'
    status,r,_=await c.call('/api/auth/recover',{'email':email});check(status==200,'Password recovery challenge created')
    code=(await c.call('/api/dev-inbox'))[1][0]['code']
    newpassword='Replacement-password-2026'
    check((await c.call('/api/auth/reset',{'email':email,'code':code,'password':newpassword}))[0]==200,'Recovery code resets password')
    check((await c.call('/api/dashboard'))[0]==401,'Password reset revokes previous sessions')
    check((await c.call('/api/login',{'email':email,'password':newpassword,'code':totp_code(secret)}))[0]==200,'Recovered account retains authenticator requirement')
    check((await c.call('/api/profile',{'display_name':'x'*70000}))[0]==413,'Streaming request body bounded to 64 KiB')
    status,invalid,_=await c.call('/api/register',{'email':'bad','password':'short-secret'})
    check(status==422 and 'short-secret' not in json.dumps(invalid),'Validation errors do not echo submitted passwords')
    forged=Client('127.0.0.12');forged.cookies=dict(c.cookies);forged.workspace=outsider_user['id']
    check((await forged.call('/api/dashboard'))[0]==403,'Forged workspace header rejected without membership')
    check((await c.call('/api/team/'+outsider_user['id']+'/remove',{}))[0]==200,'Admin removes workspace membership')
    check((await outsider.call('/api/dashboard'))[0]==403,'Removed member immediately loses workspace access')
    # Persistent throttling and attempt ceilings.
    attacker=Client('127.0.0.8')
    for i in range(12):await attacker.call('/api/login',{'email':email,'password':'incorrect-password'})
    check((await attacker.call('/api/login',{'email':email,'password':'incorrect-password'}))[0]==429,'Persistent login throttle blocks excess attempts')
    throttled=Client('127.0.0.9');await throttled.call('/api/register',{'email':'tries@example.test','password':password})
    real_code=(await throttled.call('/api/dev-inbox'))[1][0]['code'];bad='000000' if real_code!='000000' else '111111'
    for i in range(5):await throttled.call('/api/verify',{'email':'tries@example.test','code':bad})
    check((await throttled.call('/api/verify',{'email':'tries@example.test','code':real_code}))[0]==400,'Verification attempts capped even for later correct code')
    encrypted=seal('round-trip')
    check(unseal(encrypted)=='round-trip','AES-GCM round trip')
    try:unseal(encrypted[:-4]+'AAAA');tamper=False
    except ValueError:tamper=True
    check(tamper,'AES-GCM authentication rejects changed ciphertext')
    output={'passed':len(checks),'failed':0,'database':'SQLite','password_algorithm':PASSWORD_ALGORITHM,'crypto':CRYPTO_BACKEND,'scenarios':scenario_results,'checks':checks,'scope':'In-process ASGI integration; no browser, network, or PostgreSQL execution claimed.'}
    Path(__file__).resolve().parents[1].joinpath('docs/verification.json').write_text(json.dumps(output,indent=2))
    print(json.dumps({k:v for k,v in output.items() if k!='checks'},indent=2))
try:asyncio.run(main())
finally:shutil.rmtree(TEMP,ignore_errors=True)
