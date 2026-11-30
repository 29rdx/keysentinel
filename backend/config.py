import os, secrets
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.getenv('KEYSENTINEL_DATA', str(ROOT / 'data/standalone')))
DATA.mkdir(parents=True, exist_ok=True)
ENV = os.getenv('APP_ENV', 'development')
DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///' + str(DATA / 'keysentinel.db'))
APP_URL = os.getenv('APP_URL', 'http://localhost:4173').rstrip('/')
SECURE = APP_URL.startswith('https://')
if ENV == 'production' and (not SECURE):
    raise RuntimeError('Production APP_URL must use HTTPS')
keyfile = DATA / 'master.key'
if not keyfile.exists():
    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 384)
    with os.fdopen(fd, 'wb') as f:
        f.write(secrets.token_bytes(32))
MASTER = keyfile.read_bytes()
if len(MASTER) != 32:
    raise RuntimeError('Invalid master key')
SMTP = bool(os.getenv('SMTP_HOST'))
if ENV == 'production' and (not SMTP):
    raise RuntimeError('Production requires SMTP delivery')
SUPABASE_URL = os.getenv('SUPABASE_URL', '').rstrip('/')
SUPABASE_ANON_KEY = os.getenv('SUPABASE_ANON_KEY', '')
GOOGLE_CLIENT_ID = os.getenv('GOOGLE_CLIENT_ID', '')

