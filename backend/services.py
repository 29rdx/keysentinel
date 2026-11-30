import json, time, secrets, os, smtplib
from email.message import EmailMessage
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from .store import db
from .security import digest, seal, unseal, password_verify, totp_valid
from .config import SMTP, ENV, SECURE

def now():
    return time.time()

def ident():
    return secrets.token_hex(16)

def audit(c, uid, action, detail):
    prev = c.one('SELECT hash FROM audit WHERE user_id=? ORDER BY at DESC,id DESC LIMIT 1', (uid,))
    previous = prev['hash'] if prev else '0' * 64
    at = now()
    value = json.dumps([uid, at, action, detail, previous], separators=(',', ':'))
    c.execute('INSERT INTO audit(id,user_id,at,action,detail,previous,hash) VALUES(?,?,?,?,?,?,?)', (ident(), uid, at, action, detail, previous, digest(value, 'audit')))

def throttle(bucket, count=12, seconds=60):
    with db(write=True) as c:
        c.execute('DELETE FROM limits WHERE at<?', (now() - 3600,))
        n = c.one('SELECT COUNT(*) n FROM limits WHERE bucket=? AND at>?', (digest(bucket, 'limits'), now() - seconds))['n']
        if n >= count:
            raise HTTPException(429, 'Rate limit reached. Try again shortly.')
        c.execute('INSERT INTO limits(bucket,at) VALUES(?,?)', (digest(bucket, 'limits'), now()))

def actor(request):
    with db() as c:
        u = c.one('SELECT u.*,s.elevated FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token=? AND s.expires>?', (digest(request.cookies.get('ks_session', ''), 'session'), now()))
    if not u:
        raise HTTPException(401, 'Sign in to continue')
    if not u['verified']:
        raise HTTPException(403, 'Email verification required')
    return u

def owner(request, permission='read'):
    u = actor(request)
    workspace = request.headers.get('x-workspace-id') or u['id']
    role = 'admin'
    if workspace != u['id']:
        with db() as c:
            m = c.one('SELECT role FROM memberships WHERE user_id=? AND owner_id=?', (u['id'], workspace))
        if not m:
            raise HTTPException(403, 'Workspace access denied')
        role = m['role']
    if permission == 'admin' and role != 'admin' or (permission == 'investigate' and role == 'viewer'):
        raise HTTPException(403, 'Your role does not permit this action')
    return {**u, 'actor_id': u['id'], 'id': workspace, 'role': role}

def require_elevated(request, u):
    if u['elevated'] < now():
        raise HTTPException(428, 'Confirm your password and authenticator in Security settings first')

def session(uid):
    raw = secrets.token_urlsafe(40)
    with db(write=True) as c:
        c.execute('DELETE FROM sessions WHERE expires<?', (now(),))
        c.execute('INSERT INTO sessions(token,user_id,expires,elevated) VALUES(?,?,?,?)', (digest(raw, 'session'), uid, now() + 43200, now() + 900))
    r = JSONResponse({'ok': True})
    r.set_cookie('ks_session', raw, httponly=True, samesite='strict', secure=SECURE, max_age=43200)
    return r

def challenge(uid, email, purpose):
    raw = secrets.token_urlsafe(32)
    code = str(secrets.randbelow(900000) + 100000)
    ticket = digest(raw, 'challenge')
    with db(write=True) as c:
        old = c.all('SELECT ticket FROM challenges WHERE user_id=? AND purpose=?', (uid, purpose))
        for x in old:
            c.execute('DELETE FROM outbox WHERE ticket=?', (x['ticket'],))
        c.execute('DELETE FROM challenges WHERE user_id=? AND purpose=?', (uid, purpose))
        c.execute('INSERT INTO challenges(ticket,user_id,purpose,hash,expires,tries,delivery) VALUES(?,?,?,?,?,0,?)', (ticket, uid, purpose, digest(code, 'otp'), now() + 600, 'smtp' if SMTP else 'local'))
        if not SMTP:
            c.execute('INSERT INTO outbox VALUES(?,?,?)', (ticket, seal(code), now()))
    if SMTP:
        msg = EmailMessage()
        msg['From'] = os.environ['SMTP_FROM']
        msg['To'] = email
        msg['Subject'] = 'KeySentinel ' + ('password reset' if purpose == 'reset' else 'email confirmation')
        msg.set_content('Your code is ' + code + '. It expires in 10 minutes.')
        try:
            with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.getenv('SMTP_PORT', '587')), timeout=15) as s:
                s.starttls()
                if os.getenv('SMTP_USER'):
                    s.login(os.environ['SMTP_USER'], os.environ['SMTP_PASSWORD'])
                s.send_message(msg)
        except (OSError, smtplib.SMTPException):
            raise HTTPException(503, 'Email delivery failed. Check SMTP configuration and resend.')
    r = JSONResponse({'ok': True, 'delivery': 'smtp' if SMTP else 'local'})
    r.set_cookie('ks_challenge', raw, httponly=True, samesite='strict', secure=SECURE, max_age=600)
    return r

def consume_challenge(request, email, code, purpose):
    ticket = digest(request.cookies.get('ks_challenge', ''), 'challenge')
    valid = False
    user = None
    with db(write=True) as c:
        row = c.one('SELECT ch.*,u.email FROM challenges ch JOIN users u ON u.id=ch.user_id WHERE ch.ticket=?', (ticket,))
        if row and row['purpose'] == purpose and (row['expires'] > now()) and (row['tries'] < 5):
            c.execute('UPDATE challenges SET tries=tries+1 WHERE ticket=?', (ticket,))
            valid = hmac_equal(row['hash'], digest(code, 'otp')) and row['email'] == email.strip().lower()
            if valid:
                user = row['user_id']
                c.execute('DELETE FROM challenges WHERE ticket=?', (ticket,))
                c.execute('DELETE FROM outbox WHERE ticket=?', (ticket,))
    if not valid:
        raise HTTPException(400, 'Invalid, expired, or exhausted confirmation code')
    return user

def hmac_equal(a, b):
    import hmac
    return hmac.compare_digest(a, b)

def newkey(c, uid, b):
    raw = 'ks_live_' + secrets.token_urlsafe(32)
    kid = ident()
    t = now()
    c.execute('INSERT INTO api_keys(id,user_id,name,prefix,fingerprint,scopes,status,honey,created,expires,risk,require_signature,stepup_until) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', (kid, uid, b.name, raw[:16], digest(raw), json.dumps(b.scopes), 'active', int(b.honey), t, t + b.days * 86400, 0, int(b.require_signature), 0))
    c.execute('INSERT INTO profiles(key_id) VALUES(?)', (kid,))
    audit(c, uid, 'key.created', b.name)
    return {'id': kid, 'secret': raw, 'name': b.name, 'require_signature': b.require_signature}

def verify_audit(c, uid):
    prev = '0' * 64
    rows = c.all('SELECT * FROM audit WHERE user_id=? ORDER BY at,id', (uid,))
    for row in rows:
        value = json.dumps([uid, row['at'], row['action'], row['detail'], row['previous']], separators=(',', ':'))
        if row['previous'] != prev or not hmac_equal(row['hash'], digest(value, 'audit')):
            return {'valid': False, 'failed_at': row['id']}
        prev = row['hash']
    return {'valid': True, 'entries': len(rows), 'head': prev}
