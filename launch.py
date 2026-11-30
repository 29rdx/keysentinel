"""Run the real FastAPI service and open it after database readiness succeeds."""
import json,os,sys,threading,time,urllib.request,urllib.error,webbrowser
from pathlib import Path
os.chdir(Path(__file__).resolve().parent)
port=int(os.getenv('PORT','4173'))
url=f'http://localhost:{port}'
os.environ.setdefault('APP_URL',url)
def is_ready():
    try:
        with urllib.request.urlopen(url+'/api/health',timeout=1) as response:
            result=json.load(response)
            return result.get('service')=='keysentinel-backend' and result.get('status')=='healthy'
    except (OSError,ValueError,urllib.error.URLError):return False
if is_ready():
    print('Existing KeySentinel backend is ready:',url)
    webbrowser.open(url)
    raise SystemExit(0)
def open_when_ready():
    for _ in range(120):
        if is_ready():
            print('\nDatabase and API ready. Opening '+url+'\n')
            webbrowser.open(url)
            return
        time.sleep(.5)
threading.Thread(target=open_when_ready,daemon=True).start()
print(f'\nKeySentinel Python backend\nDashboard: {url}\nAPI health: {url}/api/health\nKeep this Terminal window open. Press Ctrl+C to stop.\n')
import uvicorn
uvicorn.run('app:app',host='127.0.0.1',port=port)
