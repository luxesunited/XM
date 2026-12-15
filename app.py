import json
import os
import shlex
import shutil
import subprocess
import time
import uuid

from flask import Flask, jsonify, request, send_from_directory, render_template_string

from device import get_device, kernel_family, scan_catalog, sha256_of

app = Flask(__name__)

ROOT = os.path.dirname(os.path.abspath(__file__))
DRIVER_DIR = os.path.join(ROOT, "drivers")
MANIFEST_PATH = os.path.join(ROOT, "drivers.json")
STAGE_DIR = os.path.join(ROOT, ".stage")
os.makedirs(STAGE_DIR, exist_ok=True)

TMP_DIR = "/data/local/tmp"


def load_manifest():
    try:
        with open(MANIFEST_PATH, "r") as f:
            raw = json.load(f).get("drivers", [])
    except Exception:
        return {}
    out = {}
    for d in raw:
        file_path = d.get("file", "")
        if file_path:
            out[file_path] = {
                "purpose": d.get("purpose", "Not documented in drivers.json - inspect before use."),
                "kernel": d.get("kernel", "Unknown"),
                "sha256": d.get("sha256", ""),
                "version": d.get("version", ""),
            }
    return out


def find_su():
    for candidate in ("su", "/system/xbin/su", "/system/bin/su",
                      "/sbin/su", "/su/bin/su", "/debug_ramdisk/su"):
        if "/" in candidate:
            if os.path.exists(candidate):
                return candidate
        else:
            p = shutil.which(candidate)
            if p:
                return p
    return None


def save_audit(record):
    with open(os.path.join(STAGE_DIR, record["id"] + ".json"), "w") as f:
        json.dump(record, f, indent=2)


@app.route("/")
def home():
    return render_template_string(HTML)


@app.route("/assets/logo.png")
def logo():
    return send_from_directory(ROOT, "logo.png")


@app.route("/api/scan")
def api_scan():
    device = get_device()
    kernel = device.get("kernel", "")
    family = kernel_family(kernel)
    manifest = load_manifest()
    groups = scan_catalog(DRIVER_DIR, family, manifest)
    return jsonify({
        "device": device,
        "kernel": kernel,
        "family": family,
        "groups": groups,
    })


@app.route("/api/stage", methods=["POST"])
def api_stage():
    """Audit-only record: highlights a selection. Does not execute anything."""
    data = request.get_json(silent=True) or {}
    path = str(data.get("path", ""))
    sha256 = str(data.get("sha256", ""))
    if not path or ".." in path or path.startswith("/"):
        return jsonify({"success": False, "message": "Invalid path."}), 400

    full = os.path.join(DRIVER_DIR, path)
    if not os.path.isfile(full):
        return jsonify({"success": False, "message": "File not found."}), 404

    record_id = uuid.uuid4().hex[:12]
    record = {
        "id": record_id,
        "path": path,
        "claimed_sha256": sha256,
        "staged_at": time.time(),
        "status": "selected_for_review",
        "note": "Selection recorded. No copy or execution performed by this endpoint.",
    }
    save_audit(record)
    return jsonify({"success": True, "record": record})


@app.route("/api/load", methods=["POST"])
def api_load():
    """
    Copy the selected driver to /data/local/tmp/ and execute it as root.
    Returns stdout/stderr and an audit record.
    """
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
        return jsonify({
            "success": False,
            "message": "Integrity check failed: file changed since scan. Re-scan first.",
        }), 409

    su = find_su()
    if not su:
        return jsonify({
            "success": False,
            "message": "su binary not found. Root access is required (Magisk/KernelSU).",
        }), 403

    record_id = uuid.uuid4().hex[:12]
    staged_name = f"xm_driver_{record_id}.sh"
    staged_path = os.path.join(TMP_DIR, staged_name)

    record = {
        "id": record_id,
        "path": path,
        "sha256": actual_sha,
        "staged_at": time.time(),
        "staged_path": staged_path,
        "status": "executing",
    }
    save_audit(record)

    q_src = shlex.quote(full)
    q_dst = shlex.quote(staged_path)
    # One su invocation: copy, chmod, run. stdin closed so drivers can't hang on input.
    command = f"cp {q_src} {q_dst} && chmod 700 {q_dst} && sh {q_dst}"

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
            "message": "Driver execution timed out after 180s.",
            "record": record,
        }), 504
    except Exception as e:
        record["status"] = "error"
        record["error"] = str(e)
        save_audit(record)
        return jsonify({"success": False, "message": str(e), "record": record}), 500

    record["status"] = "completed" if proc.returncode == 0 else "failed"
    record["returncode"] = proc.returncode
    record["stdout"] = proc.stdout[-16000:]
    record["stderr"] = proc.stderr[-16000:]
    save_audit(record)

    return jsonify({
        "success": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "staged_path": staged_path,
        "record": record,
        "message": ("Driver executed successfully." if proc.returncode == 0
                    else f"Driver exited with code {proc.returncode}."),
    })


HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>XM Driver Loader</title>
<style>
:root{--bg:#06030d;--card:rgba(20,12,36,.92);--line:rgba(147,51,234,.25);--p:#c084fc;--g:linear-gradient(95deg,#7e22ce,#9333ea 55%,#f472b6);--mut:#a79bbd;--ok:#10b981;--warn:#f59e0b;--bad:#ef4444;--spring:cubic-bezier(.175,.885,.32,1.1)}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{background:var(--bg);color:#fff;font:15px/1.6 system-ui,sans-serif;overflow-x:hidden;padding-bottom:30px}
.bg{position:fixed;inset:0;z-index:-1;overflow:hidden}
.bg i{position:absolute;border-radius:50%;filter:blur(70px);opacity:.35;animation:drift 24s ease-in-out infinite alternate}
.bg i:nth-child(1){width:70vmax;height:70vmax;background:#7e22ce;top:-30vmax;left:-20vmax}
.bg i:nth-child(2){width:60vmax;height:60vmax;background:#db2777;bottom:-28vmax;right:-18vmax;animation-delay:-8s}
@keyframes drift{to{transform:translate3d(10vmax,8vmax,0) scale(1.15)}}
header{display:flex;align-items:center;gap:12px;padding:18px 16px;border-bottom:1px solid var(--line)}
header img{width:42px;height:42px;border-radius:50%;box-shadow:0 0 0 2px rgba(192,132,252,.7),0 0 16px rgba(147,51,234,.6);animation:glow 3s ease-in-out infinite alternate}
@keyframes glow{to{box-shadow:0 0 0 2px rgba(244,114,182,.9),0 0 26px rgba(147,51,234,.9)}}
header h1{font-size:18px;font-weight:800;letter-spacing:.3px}
header small{display:block;color:var(--mut);font-size:11.5px}
main{max-width:640px;margin:0 auto;padding:18px 16px 60px}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:18px;margin-bottom:14px;backdrop-filter:blur(10px)}
.rv{opacity:0;transform:translate3d(0,16px,0);animation:rise .55s var(--spring) forwards}
@keyframes rise{to{opacity:1;transform:none}}
.card h2{font-size:13px;font-weight:800;letter-spacing:.8px;text-transform:uppercase;color:var(--p);margin-bottom:10px}
.kv{display:flex;justify-content:space-between;font-size:13.5px;padding:6px 0;border-top:1px solid rgba(255,255,255,.06)}
.kv:first-child{border-top:0}
.kv span:first-child{color:var(--mut)}
.familybig{font-size:30px;font-weight:900;background:linear-gradient(90deg,#fff,#e9d5ff);-webkit-background-clip:text;background-clip:text;color:transparent;margin:4px 0}
.pulse{display:inline-flex;align-items:center;gap:7px;font-size:12px;font-weight:700;color:var(--ok)}
.pulse i{width:8px;height:8px;border-radius:50%;background:var(--ok);animation:pulse 1.6s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(16,185,129,.6)}100%{box-shadow:0 0 0 9px rgba(16,185,129,0)}}
.skel{height:70px;border-radius:14px;background:rgba(255,255,255,.05);position:relative;overflow:hidden;margin-top:10px}
.skel::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,.08),transparent);transform:translateX(-100%);animation:shim 1.2s ease-in-out infinite}
@keyframes shim{to{transform:translateX(100%)}}
.groupname{font-size:13px;font-weight:800;margin:14px 0 8px;color:#fff;display:flex;align-items:center;gap:6px}
.empty{color:var(--mut);font-size:13px;padding:8px 0}
.item{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:13px;margin-top:4px;transition:border-color .25s;opacity:0;transform:translateY(10px);animation:rise .5s var(--spring) forwards}
.item.sel{border-color:var(--p);box-shadow:0 0 0 1px var(--p) inset}
.irow{display:flex;justify-content:space-between;align-items:center;gap:10px}
.iname{font-weight:700;font-size:14px;word-break:break-all}
.ihash{font:11px monospace;color:var(--mut);margin-top:6px;word-break:break-all}
.badge{display:inline-flex;align-items:center;gap:4px;font-size:10.5px;font-weight:800;padding:3px 8px;border-radius:99px;margin-top:8px}
.badge.ok{background:rgba(16,185,129,.15);color:#34d399}
.badge.warn{background:rgba(245,158,11,.15);color:#fbbf24}
button{font:700 13px system-ui,sans-serif;border:0;border-radius:10px;padding:9px 14px;color:#fff;background:var(--g);cursor:pointer;transition:transform .2s;flex:none}
button:active{transform:scale(.95)}
button.ghost{background:rgba(147,51,234,.16);color:var(--p)}
button:disabled{opacity:.55;cursor:wait}
.ibtn{font:700 11.5px system-ui,sans-serif;border:0;border-radius:9px;padding:8px 11px;color:#fff;background:var(--g);cursor:pointer;flex:none}
.ibtn.ghost{background:rgba(147,51,234,.16);color:var(--p)}
.ibtn:active{transform:scale(.95)}
.ibtn:disabled{opacity:.55;cursor:wait}
.ibrow{display:flex;gap:6px;flex:none}
.purpose{font-size:12px;color:var(--mut);margin-top:8px;line-height:1.5}
.logline{display:flex;gap:8px;font-size:12.5px;color:#d4d4d8;padding:4px 0;opacity:0;animation:rise .4s var(--spring) forwards}
.logline .t{color:var(--mut);flex:none;font:11px monospace}
.selbox{display:flex;justify-content:space-between;align-items:center;gap:10px}
.notice{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.35);color:#fde68a;font-size:12.5px;border-radius:14px;padding:12px 14px;margin-top:10px}
.danger{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.4);color:#fecaca;font-size:12.5px;border-radius:14px;padding:12px 14px;margin-top:10px}
.terminal{background:#0a0612;border:1px solid var(--line);border-radius:12px;padding:12px;font:11.5px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;color:#d4d4d8;white-space:pre-wrap;word-break:break-all;max-height:340px;overflow:auto;min-height:80px}
.terminal .ok{color:#34d399}
.terminal .err{color:#f87171}
.terminal .cmd{color:#c084fc}
.terminal .mut{color:#a79bbd}
@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important}}
</style>
</head>
<body>
<div class="bg"><i></i><i></i></div>
<header>
  <img src="/assets/logo.png" alt="XM">
  <div><h1>XM DRIVER LOADER</h1><small>Kernel-matched driver runner &middot; root via su</small></div>
</header>
<main>
  <div class="card rv" style="animation-delay:.05s">
    <h2>Device Information</h2>
    <div id="deviceInfo"><div class="skel"></div></div>
  </div>

  <div class="card rv" style="animation-delay:.12s">
    <h2>Kernel Family</h2>
    <div class="familybig" id="familyBig">Detecting&hellip;</div>
    <div class="kv"><span>Reported kernel</span><span id="kernelFull">&ndash;</span></div>
  </div>

  <div class="card rv" style="animation-delay:.2s">
    <h2>Compatible Driver Files</h2>
    <div id="driverGroups"><div class="skel"></div><div class="skel"></div></div>
  </div>

  <div class="card rv" style="animation-delay:.28s">
    <h2>Execution Output</h2>
    <div id="terminal" class="terminal"><span class="mut">No driver executed yet.</span></div>
  </div>

  <div class="card rv" style="animation-delay:.36s">
    <h2>Selected File</h2>
    <div class="selbox">
      <span id="selectionText" style="color:var(--mut);font-size:13.5px">No file selected</span>
      <span class="pulse" id="selPulse" style="display:none"><i></i>Loaded</span>
    </div>
    <div class="danger">
      "Load &amp; Run" copies the driver to <code>/data/local/tmp/</code> and executes it as
      <strong>root</strong> via <code>su -c</code>. The first run may trigger a Magisk /
      KernelSU root prompt — approve it for Termux.
    </div>
  </div>

  <div class="card rv" style="animation-delay:.44s">
    <h2>System Log</h2>
    <div id="log"></div>
  </div>
</main>

<script>
let selected = null;

function log(msg){
  const el=document.getElementById('log');
  const row=document.createElement('div'); row.className='logline';
  row.innerHTML='<span class="t">'+new Date().toLocaleTimeString()+'</span><span>'+msg+'</span>';
  el.appendChild(row);
  el.scrollTop = el.scrollHeight;
}

function badge(file){
  const b=document.createElement('span');
  b.className='badge '+(file.hash_matches_manifest?'ok':'warn');
  b.textContent=file.hash_matches_manifest?'Matches manifest hash':'No manifest hash on file - verify manually';
  return b.outerHTML;
}

function setTerminal(parts){
  const term = document.getElementById('terminal');
  term.textContent = '';
  for (const p of parts) {
    const span = document.createElement('span');
    if (p.cls) span.className = p.cls;
    span.textContent = p.text;
    term.appendChild(span);
  }
  term.scrollTop = term.scrollHeight;
}

async function selectDriver(group, file, card){
  document.querySelectorAll('.item').forEach(x => x.classList.remove('sel'));
  card.classList.add('sel');
  selected = group + '/' + file.name;
  document.getElementById('selectionText').textContent = selected;
  document.getElementById('selPulse').style.display = 'none';
  log('File selected: ' + selected);
  try {
    const r = await (await fetch('/api/stage', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path: file.path, sha256: file.sha256})
    })).json();
    if (r.success) log('Selection recorded (id ' + r.record.id + ').');
  } catch(e) { log('Stage record failed: ' + e); }
}

async function loadDriver(group, file, card, btn){
  if (!confirm('Execute "' + file.name + '" as ROOT?\n\n' +
               'It will be copied to /data/local/tmp/ and run with su.\n' +
               'Only continue if you trust this script.')) return;

  document.querySelectorAll('.item').forEach(x => x.classList.remove('sel'));
  card.classList.add('sel');
  selected = group + '/' + file.name;
  document.getElementById('selectionText').textContent = selected;
  document.getElementById('selPulse').style.display = 'none';

  const original = btn.textContent;
  btn.disabled = true; btn.textContent = 'Running...';
  log('Copying to /data/local/tmp/ and executing with root: ' + selected);
  setTerminal([
    {text:'$ su -c "cp ... /data/local/tmp/ && chmod 700 ... && sh ..."\n\n', cls:'cmd'},
    {text:'Waiting for root prompt (approve in Magisk/KernelSU if shown)...\n', cls:'mut'},
  ]);

  try {
    const r = await (await fetch('/api/load', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path: file.path, sha256: file.sha256})
    })).json();

    const out = [];
    out.push({text:'$ su -c "sh ' + (r.staged_path || '/data/local/tmp/xm_driver_*.sh') + '"\n\n', cls:'cmd'});
    if (r.stdout) out.push({text:r.stdout + (r.stdout.endsWith('\n')?'':'\n')});
    if (r.stderr) out.push({text:r.stderr + (r.stderr.endsWith('\n')?'':'\n'), cls:'err'});
    out.push({text:'\n' + (r.message || ''), cls: r.success ? 'ok' : 'err'});
    if (r.record && r.record.id) out.push({text:'\nAudit record: ' + r.record.id, cls:'mut'});
    setTerminal(out);

    if (r.success) {
      document.getElementById('selPulse').style.display = 'inline-flex';
      log('Driver executed successfully: ' + selected);
    } else {
      log('Driver failed: ' + (r.message || 'unknown error'));
    }
  } catch(e) {
    setTerminal([{text:'Network error: ' + e, cls:'err'}]);
    log('Network error during load: ' + e);
  } finally {
    btn.disabled = false; btn.textContent = original;
  }
}

async function init(){
  log('Starting device scan...');
  const d = await (await fetch('/api/scan')).json();

  document.getElementById('deviceInfo').innerHTML = [
    ['Model', d.device.model],
    ['Manufacturer', d.device.manufacturer],
    ['Android', d.device.android + ' (SDK ' + d.device.sdk + ')'],
    ['Architecture', d.device.architecture],
    ['Root binary present', d.device.root_binary_present ? 'Yes' : 'No'],
  ].map(x => '<div class="kv"><span>'+x[0]+'</span><span>'+x[1]+'</span></div>').join('');

  document.getElementById('familyBig').textContent = d.family || 'Unrecognized';
  document.getElementById('kernelFull').textContent = d.kernel || 'Unknown';
  log('Kernel family resolved: ' + (d.family || 'unrecognized'));

  if (!d.device.root_binary_present) {
    log('WARNING: no su binary detected — Load & Run will fail.');
  }

  const box = document.getElementById('driverGroups');
  box.innerHTML = '';
  let delay = 0;
  for (const group of d.groups) {
    const h = document.createElement('div'); h.className = 'groupname'; h.textContent = group.name;
    box.appendChild(h);
    if (!group.matches.length) {
      const e = document.createElement('div'); e.className = 'empty'; e.textContent = 'No matching files found for this kernel family.';
      box.appendChild(e);
      continue;
    }
    for (const file of group.matches) {
      const card = document.createElement('div');
      card.className = 'item';
      card.style.animationDelay = (delay += 60) + 'ms';
      card.innerHTML =
        '<div class="irow">' +
          '<span class="iname">' + file.name + '</span>' +
          '<div class="ibrow">' +
            '<button class="ibtn ghost" data-act="sel">Select</button>' +
            '<button class="ibtn" data-act="load">Load &amp; Run</button>' +
          '</div>' +
        '</div>' +
        '<div class="ihash">SHA-256: ' + file.sha256 + '</div>' +
        badge(file) +
        '<div class="purpose">' + file.documented_purpose +
          ' &middot; documented kernel: ' + file.documented_kernel + '</div>';

      const selBtn  = card.querySelector('[data-act="sel"]');
      const loadBtn = card.querySelector('[data-act="load"]');
      selBtn.onclick  = () => selectDriver(group.name, file, card);
      loadBtn.onclick = () => loadDriver(group.name, file, card, loadBtn);

      box.appendChild(card);
    }
  }
  log('Catalogue scan complete.');
}
init().catch(() => log('Backend connection error.'));
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)