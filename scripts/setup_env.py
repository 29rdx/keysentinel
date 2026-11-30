"""Create private Docker development configuration without printing passwords."""
from pathlib import Path
import secrets, os
root = Path(__file__).resolve().parents[1]
path = root / '.env'
if path.exists():
    raise SystemExit('.env already exists; nothing overwritten')
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 384)
with os.fdopen(fd, 'w') as f:
    f.write('POSTGRES_PASSWORD=' + secrets.token_urlsafe(32) + '\nPOSTGRES_ADMIN_PASSWORD=' + secrets.token_urlsafe(32) + '\n')
print('Private Docker environment created. Run: docker compose up --build')
