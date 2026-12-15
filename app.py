import json
import os
import shlex
import shutil
import subprocess
import time
import uuid

from flask import Flask, jsonify, request, render_template_string

from device import get_device, kernel_family, scan_catalog, sha256_of

app = Flask(__name__)

ROOT = os.path.dirname(os.path.abspath(__file__))
DRIVER_DIR = os.path.join(ROOT, "drivers")
MANIFEST_PATH = os.path.join(ROOT, "drivers.json")
STAGE_DIR = os.path.join(ROOT, ".stage")
os.makedirs(STAGE_DIR, exist_ok=True)

TMP_DIR = "/data/local/tmp"
STAGED_SCRIPT = os.path.join(TMP_DIR, "xm_driver.sh")
TELEGRAM_URL = "https://t.me/luxesunited"


def load_manifest():
    try:
        with open(MANIFEST_PATH, "r") as f:
            raw = json.load(f).get("drivers", [])
    except Exception:
        return {}
    out = {}
    for d in raw:
        fp = d.get("file", "")
        if fp:
            out[fp] = {
                "purpose": d.get("purpose", ""),
                "kernel": d.get("kernel", "Unknown"),
                "sha256": d.get("sha256", ""),
                "version": d.get("version", ""),
            }
    return out


def find_su():
    for c in ("su", "/system/xbin/su", "/system/bin/su",
              "/sbin/su", "/su/bin/su", "/debug_ramdisk/su"):
        if "/" in c:
            if os.path.exists(c):
                return c
        else:
            p = shutil.which(c)
            if p:
                return p
    return None


def save_audit(record):
    with open(os.path.join(STAGE_DIR, record["id"] + ".json"), "w") as f:
        json.dump(record, f, indent=2)


def interpret_failure(text):
    t = (text or "").lower()
    if "file exists" in t or "eexist" in t:
        return ("Module is already loaded in the kernel. "
                "In Termux run: su -c rmmod <module_name>  —  or reboot, then retry.")
    if "operation not permitted" in t or "permission denied" in t or "access denied" in t:
        return "Root was denied. Approve the su prompt in Magisk/KernelSU for Termux."
    if "invalid module format" in t or "exec format error" in t:
        return "Kernel rejected the module — this driver doesn't match this kernel build."
    if "no such file or directory" in t or "not found" in t:
        return "A required file or command is missing."
    if "no space left" in t:
        return "Device storage is full."
    return ""


@app.route("/")
def home():
    return render_template_string(HTML)


@app.route("/api/scan")
def api_scan():
    device = get_device()
    kernel = device.get("kernel", "")
    family = kernel_family(kernel)
    groups = scan_catalog(DRIVER_DIR, family, load_manifest())
    return jsonify({"device": device, "kernel": kernel,
                    "family": family, "groups": groups})


@app.route("/api/load", methods=["POST"])
def api_load():
    data = request.get_json(silent=True) or {}
    path = str(data.get("path", ""))
    claimed_sha = str(data.get("sha256", ""))

    if not path or ".." in path or path.startswith("/"):
        return jsonify({"success": False, "message": "Invalid path."}), 400

    full = os.path.realpath(os.path.join(DRIVER_DIR, path))
    if not full.startswith(os.path.realpath(DRIVER_DIR) + os.sep):
        return jsonify({"success": False, "message": "Path escapes driver directory."}), 400
    if not os.path.isfile(full):
        return jsonify({"success": False, "message": "File not found."}), 404

    actual_sha = sha256_of(full)
    if claimed_sha and actual_sha != claimed_sha:
        return jsonify({"success": False, "message": "File changed since scan. Re-scan."}), 409

    su = find_su()
    if not su:
        return jsonify({
            "success": False,
            "message": "su binary not found. Root access is required (Magisk/KernelSU).",
        }), 403

    record_id = uuid.uuid4().hex[:12]
    record = {
        "id": record_id,
        "path": path,
        "sha256": actual_sha,
        "staged_at": time.time(),
        "staged_path": STAGED_SCRIPT,
        "status": "executing",
    }
    save_audit(record)

    q_src = shlex.quote(full)
    q_dst = shlex.quote(STAGED_SCRIPT)
    # Fixed destination — delete old, copy new, chmod, run.
    command = (f"rm -f {q_dst} && cp {q_src} {q_dst} && "
               f"chmod 700 {q_dst} && sh {q_dst}")

    try:
        proc = subprocess.run(
            [su, "-c", command],
            capture_output=True, text=True,
            timeout=180,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        record["status"] = "timeout"
        save_audit(record)
        return jsonify({
            "success": False,
            "message": "Execution timed out after 180 seconds.",
            "hint": "Driver is likely stuck waiting for input.",
            "record": record,
        }), 504
    except Exception as e:
        record["status"] = "error"
        record["error"] = str(e)
        save_audit(record)
        return jsonify({"success": False, "message": str(e), "record": record}), 500

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    hint = interpret_failure(combined) if proc.returncode != 0 else ""

    record["status"] = "completed" if proc.returncode == 0 else "failed"
    record["returncode"] = proc.returncode
    record["stdout"] = proc.stdout[-16000:]
    record["stderr"] = proc.stderr[-16000:]
    record["hint"] = hint
    save_audit(record)

    return jsonify({
        "success": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "staged_path": STAGED_SCRIPT,
        "hint": hint,
        "message": "Loaded successfully." if proc.returncode == 0
                   else f"Exited with code {proc.returncode}.",
        "record": record,
    })


HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>XM Driver Loader</title>
<style>
:root{
  --bg:#050210; --card:rgba(20,12,36,.85);
  --line:rgba(147,51,234,.22); --p:#c084fc;
  --g:linear-gradient(95deg,#7e22ce,#9333ea 55%,#f472b6);
  --mut:#a79bbd; --ok:#10b981; --bad:#ef4444;
}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{background:var(--bg);color:#fff;overflow-x:hidden}
body{font:15px/1.55 system-ui,-apple-system,sans-serif;min-height:100vh;padding-bottom:30px}

#stars{position:fixed;inset:0;z-index:0;pointer-events:none}
.bg-glow{position:fixed;inset:0;z-index:-1;pointer-events:none}
.bg-glow i{position:absolute;border-radius:50%;filter:blur(70px);opacity:.4}
.bg-glow i:nth-child(1){width:70vmax;height:70vmax;background:#7e22ce;top:-35vmax;left:-25vmax}
.bg-glow i:nth-child(2){width:60vmax;height:60vmax;background:#db2777;bottom:-30vmax;right:-20vmax}

header{
  position:relative;z-index:2;
  display:flex;align-items:center;gap:12px;
  padding:14px 16px;
  border-bottom:1px solid var(--line);
  background:rgba(6,3,13,.6);
  backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);
}
.logo{width:48px;height:48px;flex:none;filter:drop-shadow(0 0 10px rgba(147,51,234,.55))}
header h1{font-size:16px;font-weight:900;letter-spacing:.4px;line-height:1.2}
header small{display:block;color:var(--mut);font-size:11px;margin-top:1px}

main{position:relative;z-index:2;max-width:600px;margin:0 auto;padding:14px 14px 40px}
.card{
  background:var(--card);border:1px solid var(--line);
  border-radius:18px;padding:14px 16px;margin-bottom:12px;
  backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);
  animation:in .22s ease-out both;
}
@keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.card h2{
  font-size:11.5px;font-weight:800;letter-spacing:.9px;text-transform:uppercase;
  color:var(--p);margin-bottom:10px;
  display:flex;justify-content:space-between;align-items:center;gap:8px;
}

.kv{display:flex;justify-content:space-between;font-size:13.5px;padding:6px 0;
  border-top:1px solid rgba(255,255,255,.06)}
.kv:first-child{border-top:0;padding-top:0}
.kv span:first-child{color:var(--mut)}
.kv span:last-child{font-weight:600}

.familybig{
  font-size:28px;font-weight:900;line-height:1.1;
  background:linear-gradient(90deg,#fff,#e9d5ff 60%,#f0abfc);
  -webkit-background-clip:text;background-clip:text;color:transparent;
  margin:2px 0 6px;letter-spacing:-.5px;
}

.group-label{
  font-size:11px;font-weight:800;letter-spacing:1px;text-transform:uppercase;
  color:var(--mut);margin:12px 0 6px;padding-left:2px;
}
.group-label:first-child{margin-top:0}
.empty{color:var(--mut);font-size:13px;padding:10px 0}

.driver-item{
  display:flex;justify-content:space-between;align-items:center;gap:12px;
  padding:12px 14px;background:rgba(255,255,255,.03);
  border:1px solid rgba(255,255,255,.08);border-radius:12px;
  margin-top:6px;
  transition:border-color .18s;
}
.driver-item.sel{border-color:var(--p);box-shadow:0 0 0 1px var(--p) inset}
.driver-item.sel .driver-name{color:var(--p)}
.driver-name{font-weight:700;font-size:14px;word-break:break-all;transition:color .18s}

button{
  font:700 13px system-ui,sans-serif;border:0;color:#fff;
  cursor:pointer;flex:none;letter-spacing:.2px;
  transition:transform .15s ease,background .15s,opacity .15s;
}
button:active:not(:disabled){transform:scale(.94)}
button:disabled{opacity:.5;cursor:wait}

.load-btn{
  background:var(--g);padding:9px 15px;border-radius:10px;
  box-shadow:0 3px 12px rgba(147,51,234,.35);
  white-space:nowrap;
}

#output{min-height:60px;display:flex;flex-direction:column;justify-content:center}
.output-empty{color:var(--mut);font-size:13px;text-align:center;padding:12px 0}

.result{display:flex;align-items:center;gap:12px;padding:4px 0}
.result-icon{width:44px;height:44px;flex:none}
.result-icon svg{width:100%;height:100%}
.result-text{min-width:0;flex:1}
.result-title{font-size:16px;font-weight:900;letter-spacing:.3px;line-height:1.2}
.result.success .result-title{color:#34d399}
.result.fail .result-title{color:#f87171}
.result-reason{
  font-size:12.5px;color:#fecaca;margin-top:5px;line-height:1.45;
  background:rgba(239,68,68,.1);border-left:3px solid var(--bad);
  padding:7px 9px;border-radius:5px;
}
.result-sub{font-size:11px;color:var(--mut);margin-top:4px;
  font-family:ui-monospace,monospace;word-break:break-all}

.modal-bg{
  position:fixed;inset:0;z-index:1000;padding:24px;
  display:flex;align-items:center;justify-content:center;
  background:rgba(6,3,13,.8);
  backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);
  opacity:0;pointer-events:none;transition:opacity .16s ease;
}
.modal-bg.show{opacity:1;pointer-events:auto}
.modal{
  background:linear-gradient(155deg,#1c1030,#0f0420);
  border:1px solid rgba(147,51,234,.35);
  border-radius:18px;padding:22px 20px 18px;
  max-width:320px;width:100%;text-align:center;
  transform:scale(.9);transition:transform .22s cubic-bezier(.34,1.56,.64,1);
  box-shadow:0 20px 50px rgba(0,0,0,.65);
}
.modal-bg.show .modal{transform:scale(1)}
.modal-title{font-size:16px;font-weight:900;letter-spacing:.3px;margin-bottom:6px}
.modal-msg{font-size:13px;color:#d4d4d8;line-height:1.5;margin-bottom:16px;white-space:pre-line}
.modal-actions{display:flex;gap:8px}
.modal-actions button{flex:1;padding:11px 14px;border-radius:11px;font-size:13.5px}
.btn-cancel{background:rgba(255,255,255,.07);color:#fff}
.btn-confirm{background:var(--g);color:#fff;box-shadow:0 5px 18px rgba(147,51,234,.4)}

footer{
  position:relative;z-index:2;
  text-align:center;padding:8px 16px 30px;
}
.tg-link{
  display:inline-flex;align-items:center;gap:8px;
  padding:10px 18px;border-radius:12px;
  background:rgba(147,51,234,.14);
  color:var(--p);font-size:12.5px;font-weight:800;letter-spacing:.3px;
  text-decoration:none;
  border:1px solid rgba(147,51,234,.32);
  transition:transform .15s ease,background .15s;
}
.tg-link:active{transform:scale(.94);background:rgba(147,51,234,.24)}
.tg-link svg{width:18px;height:18px;flex:none}

@media (prefers-reduced-motion:reduce){
  *{animation:none!important;transition:none!important}
}
</style>
</head>
<body>

<canvas id="stars"></canvas>
<div class="bg-glow"><i></i><i></i></div>

<header>
  <svg class="logo" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#c084fc"/>
        <stop offset="50%" stop-color="#9333ea"/>
        <stop offset="100%" stop-color="#f472b6"/>
      </linearGradient>
    </defs>
    <circle cx="32" cy="32" r="28" fill="none" stroke="url(#lg)" stroke-width="2.4"/>
    <path d="M18 24 L26 40 M26 24 L18 40" fill="none" stroke="url(#lg)"
          stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M28 40 L28 24 L34 32 L40 24 L40 40" fill="none" stroke="url(#lg)"
          stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>
  <div>
    <h1>XM DRIVER LOADER</h1>
    <small>Kernel-matched &middot; root via su</small>
  </div>
</header>

<main>
  <div class="card">
    <h2>Device</h2>
    <div id="deviceInfo"><div class="output-empty">Loading&hellip;</div></div>
  </div>

  <div class="card">
    <h2>Kernel</h2>
    <div class="familybig" id="familyBig">&hellip;</div>
    <div class="kv"><span>Reported</span><span id="kernelFull">&ndash;</span></div>
  </div>

  <div class="card">
    <h2>Drivers</h2>
    <div id="drivers"><div class="output-empty">Scanning&hellip;</div></div>
  </div>

  <div class="card">
    <h2>Result</h2>
    <div id="output"><div class="output-empty">No driver loaded yet.</div></div>
  </div>
</main>

<footer>
  <a href="https://t.me/luxesunited" target="_blank" rel="noopener" class="tg-link">
    <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path fill="currentColor" d="M12 0C5.37 0 0 5.37 0 12s5.37 12 12 12 12-5.37 12-12S18.63 0 12 0zm5.56 8.18-1.86 8.76c-.14.62-.51.77-1.03.48l-2.85-2.1-1.38 1.33c-.15.15-.28.28-.57.28l.2-2.9 5.27-4.76c.23-.2-.05-.32-.36-.12L8.48 13.6l-2.83-.88c-.61-.19-.62-.61.13-.9l11.05-4.26c.51-.19.96.12.79.62z"/>
    </svg>
    Join XM United
  </a>
</footer>

<div class="modal-bg" id="modalBg">
  <div class="modal">
    <h3 class="modal-title">Confirm</h3>
    <p class="modal-msg"></p>
    <div class="modal-actions">
      <button class="btn-cancel">Cancel</button>
      <button class="btn-confirm">Confirm</button>
    </div>
  </div>
</div>

<script>
/* ===== Lightweight falling particles ===== */
(function(){
  const canvas = document.getElementById('stars');
  const ctx = canvas.getContext('2d');
  let W, H;
  const P = [];
  const COUNT = 25;

  function resize(){
    W = canvas.width = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }
  function seed(){
    P.length = 0;
    for (let i = 0; i < COUNT; i++){
      P.push({
        x: Math.random() * W,
        y: Math.random() * H,
        r: Math.random() * 1.4 + 0.4,
        vy: Math.random() * 0.7 + 0.3,
        vx: (Math.random() - 0.5) * 0.15,
        op: Math.random() * 0.4 + 0.25,
        col: Math.random() > 0.55 ? '200,130,250' : '244,114,182'
      });
    }
  }
  function tick(){
    ctx.clearRect(0, 0, W, H);
    for (let i = 0; i < P.length; i++){
      const p = P[i];
      p.y += p.vy; p.x += p.vx;
      if (p.y > H + 6) { p.y = -6; p.x = Math.random() * W; }
      if (p.x > W + 6) p.x = -6;
      if (p.x < -6) p.x = W + 6;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, 6.283);
      ctx.fillStyle = 'rgba(' + p.col + ',' + p.op + ')';
      ctx.fill();
    }
    requestAnimationFrame(tick);
  }
  resize(); seed(); tick();

  let t;
  window.addEventListener('resize', () => {
    clearTimeout(t);
    t = setTimeout(() => { resize(); seed(); }, 300);
  });
})();

function esc(s){
  return String(s).replace(/[&<>"']/g, c => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}

function confirmDialog(title, msg, confirmText){
  return new Promise(resolve => {
    const bg = document.getElementById('modalBg');
    bg.querySelector('.modal-title').textContent = title;
    bg.querySelector('.modal-msg').textContent = msg;
    bg.querySelector('.btn-confirm').textContent = confirmText || 'Confirm';
    bg.classList.add('show');

    const done = v => {
      bg.classList.remove('show');
      setTimeout(() => {
        bg.querySelector('.btn-confirm').onclick = null;
        bg.querySelector('.btn-cancel').onclick = null;
        bg.onclick = null;
      }, 220);
      resolve(v);
    };
    bg.querySelector('.btn-confirm').onclick = () => done(true);
    bg.querySelector('.btn-cancel').onclick  = () => done(false);
    bg.onclick = e => { if (e.target === bg) done(false); };
  });
}

function renderResult(r){
  const out = document.getElementById('output');
  if (r.success){
    out.innerHTML =
      '<div class="result success">' +
        '<div class="result-icon">' +
          '<svg viewBox="0 0 24 24">' +
            '<circle cx="12" cy="12" r="10" fill="none" stroke="#10b981" stroke-width="2.2"/>' +
            '<path d="M7 12.5 L10.5 16 L17 9" fill="none" stroke="#10b981" ' +
              'stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>' +
          '</svg>' +
        '</div>' +
        '<div class="result-text">' +
          '<div class="result-title">Loaded successfully</div>' +
          (r.staged_path ? '<div class="result-sub">' + esc(r.staged_path) + '</div>' : '') +
        '</div>' +
      '</div>';
    return;
  }
  const reason = r.hint || r.message || 'Unknown error';
  out.innerHTML =
    '<div class="result fail">' +
      '<div class="result-icon">' +
        '<svg viewBox="0 0 24 24">' +
          '<circle cx="12" cy="12" r="10" fill="none" stroke="#ef4444" stroke-width="2.2"/>' +
          '<path d="M9 9 L15 15 M15 9 L9 15" fill="none" stroke="#ef4444" ' +
            'stroke-width="2.8" stroke-linecap="round"/>' +
        '</svg>' +
      '</div>' +
      '<div class="result-text">' +
        '<div class="result-title">Failed</div>' +
        '<div class="result-reason">' + esc(reason) + '</div>' +
      '</div>' +
    '</div>';
}

async function loadDriver(file, card, btn){
  const ok = await confirmDialog(
    'Run as root?',
    'Execute "' + file.name + '" as root?\n\n' +
    'Will overwrite /data/local/tmp/xm_driver.sh and run it with su.\n' +
    'Only continue if you trust this script.',
    'Load & Run'
  );
  if (!ok) return;

  document.querySelectorAll('.driver-item').forEach(x => x.classList.remove('sel'));
  card.classList.add('sel');

  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Running…';

  document.getElementById('output').innerHTML =
    '<div class="output-empty">Running&hellip; approve the root prompt if shown.</div>';

  try {
    const r = await (await fetch('/api/load', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path: file.path, sha256: file.sha256})
    })).json();

    renderResult(r);
  } catch(e){
    renderResult({success: false, message: 'Network error: ' + e});
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

async function init(){
  const d = await (await fetch('/api/scan')).json();

  document.getElementById('deviceInfo').innerHTML = [
    ['Model', d.device.model],
    ['Manufacturer', d.device.manufacturer],
    ['Android', d.device.android + ' (SDK ' + d.device.sdk + ')'],
    ['Architecture', d.device.architecture],
    ['Root present', d.device.root_binary_present ? 'Yes' : 'No'],
  ].map(x => '<div class="kv"><span>'+esc(x[0])+'</span><span>'+esc(x[1])+'</span></div>').join('');

  document.getElementById('familyBig').textContent = d.family || 'Unrecognized';
  document.getElementById('kernelFull').textContent = d.kernel || 'Unknown';

  const box = document.getElementById('drivers');
  box.innerHTML = '';

  for (const group of d.groups){
    if (!group.matches.length) continue;

    const h = document.createElement('div');
    h.className = 'group-label';
    h.textContent = group.name;
    box.appendChild(h);

    for (const file of group.matches){
      const item = document.createElement('div');
      item.className = 'driver-item';
      item.innerHTML =
        '<div class="driver-name">' + esc(file.name) + '</div>' +
        '<button class="load-btn">Load &amp; Run</button>';

      const btn = item.querySelector('.load-btn');
      btn.onclick = () => loadDriver(file, item, btn);

      box.appendChild(item);
    }
  }

  if (!box.children.length){
    box.innerHTML = '<div class="empty">No matching drivers found for this kernel.</div>';
  }
}

init().catch(() =>
  document.getElementById('drivers').innerHTML =
    '<div class="empty">Backend connection error.</div>'
);
</script>
</body>
</html>
"""

if __name__ == "__main__":
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app.run(host="127.0.0.1", port=8080, debug=False, use_reloader=False)