"""Credential-aware risk scoring with transactional containment and evidence."""
import time, json, hmac
from .store import db
from .security import digest, sign_request
from .services import now, ident, audit

def evaluate(raw, path, ip, device, method='GET', timestamp='', nonce='', signature='', body=b'', lab=False, at=None):
    start = time.perf_counter()
    t = now() if at is None else at
    with db(write=True) as c:
        k = c.one('SELECT * FROM api_keys WHERE fingerprint=?', (digest(raw),))
        if not k:
            bucket = digest('api-invalid:' + ip, 'limits')
            c.execute('DELETE FROM limits WHERE at<?', (now() - 3600,))
            c.execute('INSERT INTO limits VALUES(?,?)', (bucket, t))
            n = c.one('SELECT COUNT(*) n FROM limits WHERE bucket=? AND at>?', (bucket, t - 60))['n']
            return ({'detail': 'Source temporarily rate limited' if n >= 8 else 'Invalid API key', 'risk': 95 if n >= 8 else 0, 'reasons': ['API key brute-force attempts'] if n >= 8 else []}, 429 if n >= 8 else 401)
        uid = k['user_id']
        kid = k['id']
        risk = 0
        reasons = []
        status = 200
        action = 'logged'
        p = c.one('SELECT * FROM policies WHERE user_id=?', (uid,)) or {'threshold': 80, 'limit_count': 30}
        prior = c.all('SELECT ip,device,path,at FROM events WHERE key_id=? AND status=200 AND risk<20 ORDER BY at DESC LIMIT 1000', (kid,))
        count = c.one('SELECT COUNT(*) n FROM events WHERE key_id=? AND at>?', (kid, t - 60))['n']
        profile = c.one('SELECT * FROM profiles WHERE key_id=?', (kid,))
        invalid = c.one('SELECT COUNT(*) n FROM limits WHERE bucket=? AND at>?', (digest('api-invalid:' + ip, 'limits'), t - 60))['n']
        if invalid >= 8:
            risk += 95
            status = 429
            reasons.append('API key brute-force source blocked')
        if k['honey']:
            risk += 100
            status = 403
            reasons.append('Honey credential activated')
        if count >= p['limit_count']:
            risk += 50
            status = 429
            reasons.append(f"Request frequency {count + 1}/60s exceeds limit {p['limit_count']}")
        if prior and ip not in {x['ip'] for x in prior}:
            risk += 25
            reasons.append('Unfamiliar source IP')
        device = digest(device[:300], 'device')[:20]
        if prior and device not in {x['device'] for x in prior}:
            risk += 25
            reasons.append('Unfamiliar device fingerprint')
        if prior and path not in {x['path'] for x in prior}:
            risk += 15
            reasons.append('New endpoint access pattern')
        if profile and profile['samples'] >= 10:
            hours = json.loads(profile['hours'])
            if time.gmtime(t).tm_hour not in hours:
                risk += 20
                reasons.append('Unusual access hour against key baseline')
            interval = max(0, t - profile['last_seen'])
            if profile['samples'] >= 20 and profile['mean_interval'] > 2 and (interval < profile['mean_interval'] / 8):
                risk += 25
                reasons.append('Request cadence deviates from behavioral baseline')
        scope = {'/protected/read': 'read', '/protected/write': 'write', '/protected/admin': 'admin'}.get(path)
        if scope not in json.loads(k['scopes']):
            risk += 45
            status = 403
            reasons.append('Scope authorization violation')
        signed = bool(timestamp and nonce and signature)
        if k['require_signature'] or signed or nonce:
            valid = False
            try:
                fresh = abs(t - float(timestamp)) <= 60
                valid = fresh and 8 <= len(nonce) <= 128 and hmac.compare_digest(sign_request(raw, method, path, timestamp, nonce, body), signature)
            except (ValueError, TypeError):
                pass
            if not valid:
                risk += 60
                status = 401
                reasons.append('Missing, stale, or invalid request signature')
            else:
                c.execute('DELETE FROM nonces WHERE expires<?', (t,))
                exists = c.one('SELECT value FROM nonces WHERE key_id=? AND value=?', (kid, nonce))
                if exists:
                    risk += 60
                    status = 409
                    reasons.append('Request nonce replay')
                else:
                    c.execute('INSERT INTO nonces VALUES(?,?,?)', (kid, nonce, t + 120))
        if k['status'] != 'active' or k['expires'] <= t:
            status = 403
            reasons.append('Credential ' + ('expired' if k['expires'] <= t else k['status']))
        risk = min(100, risk)
        if risk >= p['threshold'] and k['status'] == 'active' and (k['expires'] > t):
            c.execute("UPDATE api_keys SET status='suspended' WHERE id=?", (kid,))
            status = 403
            action = 'key suspended'
        elif risk >= 40 and status == 200 and (k['stepup_until'] <= t):
            status = 428
            action = 'step-up required'
        elif status != 200:
            action = 'request denied'
        elif risk > 0:
            action = 'alert raised'
        c.execute('UPDATE api_keys SET risk=CASE WHEN risk>? THEN risk ELSE ? END WHERE id=?', (risk, risk, kid))
        elapsed = round((time.perf_counter() - start) * 1000, 3)
        c.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (ident(), uid, kid, t, ip, device, path, status, risk, json.dumps(reasons), int(lab), elapsed))
        if status == 200 and risk < 20:
            n = profile['samples'] if profile else 0
            mean = profile['mean_interval'] if profile else 0
            variance = profile['variance'] if profile else 0
            interval = max(0, t - profile['last_seen']) if n else 0
            delta = interval - mean
            newmean = mean + delta / (n + 1)
            newvar = variance + delta * (interval - newmean)
            hours = set(json.loads(profile['hours'])) if profile else set()
            hours.add(time.gmtime(t).tm_hour)
            c.execute('UPDATE profiles SET samples=?,mean_interval=?,variance=?,last_seen=?,hours=? WHERE key_id=?', (n + 1, newmean, newvar, t, json.dumps(sorted(hours)), kid))
        if risk >= 40:
            title = ' · '.join(reasons)
            recent = c.one('SELECT id FROM incidents WHERE key_id=? AND title=? AND resolved=0 AND at>?', (kid, title, t - 60))
            if not recent:
                c.execute('INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?)', (ident(), uid, kid, t, 'critical' if risk >= 80 else 'high' if risk >= 60 else 'medium', title, action, 0))
            audit(c, uid, 'threat.detected', json.dumps({'key_id': kid, 'risk': risk, 'response': action, 'signals': reasons}))
        return ({'allowed': status == 200, 'risk': risk, 'reasons': reasons, 'action': action, 'request_id': ident(), 'duration_ms': elapsed, 'data': {'message': 'Protected resource accessed'} if status == 200 else None}, status)
