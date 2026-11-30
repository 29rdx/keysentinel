"""Package the server application, excluding offline mockups and runtime secrets."""
from pathlib import Path
import json, zipfile

root = Path(__file__).resolve().parents[1]
report = json.loads((root / 'docs/verification.json').read_text())
top = [
    'app.py', 'launch.py', 'BACKEND-START-HERE.md', 'README.md', 'LICENSE',
    'requirements.txt', 'start.sh', 'Start KeySentinel.command', 'start.bat',
    'Dockerfile', 'docker-compose.yml', '.gitignore', '.dockerignore', 'Makefile', 'Keysentinel.html'
]
files = [root / x for x in top if (root / x).exists()]
for folder in ['backend', 'static', 'scripts', 'docs', 'deploy', 'tests']:
    files.extend(p for p in (root / folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts and not p.name.endswith('.pyc'))

archive = root / 'KeySentinel.zip'
with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
    for p in files:
        z.write(p, Path('KeySentinel') / p.relative_to(root))

with zipfile.ZipFile(archive) as z:
    assert not any('/data/' in n or '/.venv/' in n or 'master.key' in n or n.endswith('/.env') or 'Preview.html' in n for n in z.namelist())
    assert z.testzip() is None

print(json.dumps({'archive': str(archive), 'server_application': True, 'checks_passed': report['passed'], 'files': len(files), 'bytes': archive.stat().st_size}))

