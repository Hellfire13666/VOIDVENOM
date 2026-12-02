#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
for cmd in python3 chafa; do
  command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd. See README.md."; exit 1; }
done
python3 -c 'from PIL import Image' || { echo "Install python3-pil first."; exit 1; }
python3 - <<'PY'
from pathlib import Path
import os, shutil, tempfile
root=Path.home()/'.local/share/voidvenom'
app=root/'app'
launcher=Path.home()/'.local/bin/voidvenom'
if app.exists() or launcher.exists() or launcher.is_symlink():
    raise SystemExit("Existing installation detected. No files changed.")
source=Path('voidvenom.py').read_text(encoding='utf-8')
old="__import__('pathlib').Path.home()/'Downloads/DOMAININFO-PURPLE-VENOM/domaininfo.py'"
new="__import__('pathlib').Path(__file__).resolve().with_name('domaininfo.py')"
auto="    if interactive and browser: subprocess.Popen([browser,path.resolve().as_uri()])"
if source.count(old)!=1 or source.count(auto)!=1:
    raise SystemExit("Unexpected source version; installation stopped.")
source=source.replace(old,new).replace(auto,"    print('  Open the reader manually in your browser.')")
engine=Path('domaininfo.py').read_text(encoding='utf-8')
compile(source,'voidvenom.py','exec')
compile(engine,'domaininfo.py','exec')
root.mkdir(parents=True,exist_ok=True)
launcher.parent.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(dir=root) as tmp:
    stage=Path(tmp)/'app'
    stage.mkdir()
    (stage/'voidvenom.py').write_text(source,encoding='utf-8')
    (stage/'domaininfo.py').write_text(engine,encoding='utf-8')
    stage.rename(app)
try:
    with launcher.open('x',encoding='utf-8') as f:
        f.write('#!/bin/sh\nexec python3 "$HOME/.local/share/voidvenom/app/voidvenom.py" "$@"\n')
    launcher.chmod(0o755)
except OSError:
    shutil.rmtree(app)
    raise
print("Installed. Start with voidvenom.")
if str(launcher.parent) not in os.environ.get('PATH','').split(os.pathsep):
    print('Add $HOME/.local/bin to your shell PATH as described in README.md.')
PY
