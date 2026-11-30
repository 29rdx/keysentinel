#!/usr/bin/env python3
"""Sync updated static/app.js handlers into Keysentinel.html and static/Keysentinel.html."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
app_js = (root / 'static/app.js').read_text(encoding='utf-8')

# Extract bind() function from app.js
bind_idx = app_js.find('function bind(){')
go_idx = app_js.find('function go(p){', bind_idx)
new_bind = app_js[bind_idx:go_idx]

for target_name in ['Keysentinel.html', 'static/Keysentinel.html']:
    target = root / target_name
    text = target.read_text(encoding='utf-8')
    t_bind_idx = text.find('function bind(){')
    t_go_idx = text.find('function go(p){', t_bind_idx)
    if t_bind_idx != -1 and t_go_idx != -1:
        updated = text[:t_bind_idx] + new_bind + text[t_go_idx:]
        target.write_text(updated, encoding='utf-8')
        print(f"Successfully synced bind() into {target_name}")
    else:
        print(f"Failed to find markers in {target_name}")
