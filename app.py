import json
import os
import time
import uuid

from flask import Flask, jsonify, request, send_from_directory, render_template_string

from device import get_device, kernel_family, scan_catalog

app = Flask(__name__)

ROOT = os.path.dirname(os.path.abspath(__file__))
DRIVER_DIR = os.path.join(ROOT, "drivers")
MANIFEST_PATH = os.path.join(ROOT, "drivers.json")
STAGE_DIR = os.path.join(ROOT, ".stage")  # audit-only staging records, never executed from here
os.makedirs(STAGE_DIR, exist_ok=True)


def load_manifest():
    """Keys the manifest by relative path (e.g. 'RT/driver.sh') so device.scan_catalog can look items up."""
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
    """
    Records that the user reviewed and selected a file. This is bookkeeping only:
    it copies nothing, runs nothing, and grants no permissions. It exists so a
    person auditing this device later can see exactly what was selected and when.
    """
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
        "status": "staged_for_review",
        "note": "No privileged operation was performed. Root authorization and execution are not implemented in this build.",
    }
    with open(os.path.join(STAGE_DIR, record_id + ".json"), "w") as f:
        json.dump(record, f, indent=2)

    return jsonify({"success": True, "record": record})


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
.item{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:13px;margin-top:4px;transition:border-color .25s,transform .25s;opacity:0;transform:translateY(10px);animation:rise .5s var(--spring) forwards}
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
.purpose{font-size:12px;color:var(--mut);margin-top:8px;line-height:1.5}
.logline{display:flex;gap:8px;font-size:12.5px;color:#d4d4d8;padding:4px 0;opacity:0;animation:rise .4s var(--spring) forwards}
.logline .t{color:var(--mut);flex:none;font:11px monospace}
.selbox{display:flex;justify-content:space-between;align-items:center;gap:10px}
.notice{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.35);color:#fde68a;font-size:12.5px;border-radius:14px;padding:12px 14px;margin-top:10px}
@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important}}
</style>
</head>
<body>
<div class="bg"><i></i><i></i></div>
<header>
  <img src="/assets/logo.png" alt="XM">
  <div><h1>XM DRIVER LOADER</h1><small>Catalogue &amp; integrity audit - review only</small></div>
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
    <h2>Selected File</h2>
    <div class="selbox">
      <span id="selectionText" style="color:var(--mut);font-size:13.5px">No file selected</span>
      <span class="pulse" id="selPulse" style="display:none"><i></i>Staged</span>
    </div>
    <div class="notice">This panel only records a review selection. It does not request root, copy files to a staging path, or execute anything. No execution step exists in this build.</div>
  </div>

  <div class="card rv" style="animation-delay:.36s">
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
}
function badge(group,i){
  const b=document.createElement('span');
  b.className='badge '+(i.hash_matches_manifest?'ok':'warn');
  b.textContent=i.hash_matches_manifest?'Matches manifest hash':'No manifest hash on file - verify manually';
  return b.outerHTML;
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
        '<div class="irow"><span class="iname">' + file.name + '</span>' +
        '<button data-group="'+group.name+'" data-path="'+file.path+'" data-sha="'+file.sha256+'">Select</button></div>' +
        '<div class="ihash">SHA-256: ' + file.sha256 + '</div>' +
        badge(group.name, file) +
        '<div class="purpose">' + file.documented_purpose + ' &middot; documented kernel: ' + file.documented_kernel + '</div>';
      card.querySelector('button').onclick = async (e) => {
        document.querySelectorAll('.item').forEach(x => x.classList.remove('sel'));
        card.classList.add('sel');
        const path = e.target.dataset.path, sha = e.target.dataset.sha;
        selected = group.name + '/' + file.name;
        document.getElementById('selectionText').textContent = selected;
        document.getElementById('selPulse').style.display = 'none';
        log('File selected for review: ' + selected);
        const r = await (await fetch('/api/stage', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({path, sha256: sha})})).json();
        if (r.success) {
          document.getElementById('selPulse').style.display = 'inline-flex';
          log('Review record saved (id ' + r.record.id + '). ' + r.record.note);
        } else {
          log('Could not save review record: ' + r.message);
        }
      };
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
