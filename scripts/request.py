"""A dependency-free signed request client. Avoid secrets in shell history.
Usage: python scripts/request.py http://localhost:4173/protected/read
"""
import sys, secrets, time, hmac, hashlib, urllib.request, urllib.parse, getpass
url = sys.argv[1] if len(sys.argv) > 1 else 'http://localhost:4173/protected/read'
secret = getpass.getpass('API secret (hidden): ')
path = urllib.parse.urlsplit(url).path
timestamp = str(int(time.time()))
nonce = secrets.token_hex(16)
canonical = '\n'.join(['GET', path, timestamp, nonce, hashlib.sha256(b'').hexdigest()])
signature = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
headers = {'X-API-Key': secret, 'X-Request-Timestamp': timestamp, 'X-Request-Nonce': nonce, 'X-Request-Signature': signature, 'X-Device-ID': 'developer-client'}
try:
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15) as response:
        print(response.status, response.read().decode())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
    sys.exit(1)
