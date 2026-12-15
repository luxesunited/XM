import json
import os
import re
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


def list_modules():
    mods = []
    try:
        with open("/proc/modules", "r") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3:
                    mods.append({
                        "name": p[0], "size": p[1],
                        "refcount": int(p[2]) if p[2].isdigit() else 0,
                    })
        if mods:
            return mods
    except Exception:
        pass
    su = find_su()
    if su:
        try:
            out = subprocess.run([su, "-c", "lsmod"], capture_output=True,
                                 text=True, timeout=10,
                                 stdin=subprocess.DEVNULL).stdout
            for line in out.splitlines()[1:]:
                p = line.split()
                if len(p) >= 3:
                    mods.append({
                        "name": p[0], "size": p[1],
                        "refcount": int(p[2]) if p[2].isdigit() else 0,
                    })
        except Exception:
            pass
    return mods


def interpret_failure(text):
    t = (text or "").lower()
    if "file exists" in t or "eexist" in t:
        return ("Module is already loaded. Unload it below, or reboot the device, then retry.")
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


@app.route("/api/modules")
def api_modules():
    return jsonify({"modules": list_modules()})


@app.route("/api/unload", methods=["POST"])
def api_unload():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    if not name or not re.match(r"^[A-Za-z0-9_\-]+$", name):
        return jsonify({"success": False, "message": "Invalid module name."}), 400

    su = find_su()
    if not su:
        return jsonify({"success": False, "message": "su not found."}), 403
    try:
        proc = subprocess.run([su, "-c", f"rmmod {shlex.quote(name)}"],
                              capture_output=True, text=True, timeout=30,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "rmmod timed out."}), 504
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

    out = (proc.stdout + proc.stderr).strip()
    return jsonify({
        "success": proc.returncode == 0,
        "output": out,
        "message": ("Module unloaded." if proc.returncode == 0
                    else (out or f"rmmod exited {proc.returncode}.")),
    })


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
    staged_path = os.path.join(TMP_DIR, f"xm_driver_{record_id}.sh")

    record = {"id": record_id, "path": path, "sha256": actual_sha,
              "staged_at": time.time(), "staged_path": staged_path,
              "status": "executing"}
    save_audit(record)

    q_src = shlex.quote(full)
    q_dst = shlex.quote(staged_path)
    command = f"cp {q_src} {q_dst} && chmod 700 {q_dst} && sh {q_dst}"

    try:
        proc = subprocess.run([su, "-c", command], capture_output=True,
                              text=True, timeout=180,
                              stdin=subprocess.DEVNULL)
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
        "staged_path": staged_path,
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
  --mut:#a79bbd; --ok:#10b981; --warn:#f59e0b; --bad:#ef4444;
  --spring:cubic-bezier(.34,1.56,.64,1);
  --smooth:cubic-bezier(.16,1,.3,1);
}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{background:var(--bg);color:#fff;overflow-x:hidden}
body{font:15px/1.6 system-ui,-apple-system,sans-serif;min-height:100vh;padding-bottom:40px}

/* ==== BACKGROUND: infinite falling particles ==== */
#stars{position:fixed;inset:0;z-index:0;pointer-events:none}
.bg-glow{position:fixed;inset:0;z-index:-1;overflow:hidden;pointer-events:none}
.bg-glow i{position:absolute;border-radius:50%;filter:blur(80px);opacity:.45}
.bg-glow i:nth-child(1){width:70vmax;height:70vmax;background:#7e22ce;top:-35vmax;left:-25vmax}
.bg-glow i:nth-child(2){width:60vmax;height:60vmax;background:#db2777;bottom:-30vmax;right:-20vmax}

/* ==== HEADER ==== */
header{
  position:relative;z-index:2;
  display:flex;align-items:center;gap:14px;
  padding:18px 16px;
  border-bottom:1px solid var(--line);
  background:rgba(6,3,13,.55);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
}
.logo{width:56px;height:56px;flex:none;filter:drop-shadow(0 0 14px rgba(147,51,234,.6))}
.logo-core{transform-origin:32px 32px;animation:logoPulse 2.6s ease-in-out infinite}
@keyframes logoPulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.16);opacity:.82}}
.logo-spin{transform-origin:32px 32px;animation:logoSpin 3.4s linear infinite}
@keyframes logoSpin{to{transform:rotate(360deg)}}
.logo-xm path{stroke-dasharray:60;stroke-dashoffset:60;animation:drawXm .8s var(--smooth) .2s forwards}
@keyframes drawXm{to{stroke-dashoffset:0}}
header h1{font-size:17px;font-weight:900;letter-spacing:.4px;line-height:1.2}
header small{display:block;color:var(--mut);font-size:11px;margin-top:2px}

/* ==== MAIN ==== */
main{position:relative;z-index:2;max-width:620px;margin:0 auto;padding:18px 16px 60px}
.card{
  background:var(--card);border:1px solid var(--line);
  border-radius:20px;padding:16px 18px;margin-bottom:14px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  opacity:0;transform:translateY(20px);
  animation:cardIn .55s var(--spring) forwards;
  animation-delay:calc(var(--i,0) * 70ms + 100ms);
}
@keyframes cardIn{to{opacity:1;transform:none}}
.card h2{
  font-size:12px;font-weight:800;letter-spacing:.9px;text-transform:uppercase;
  color:var(--p);margin-bottom:12px;
  display:flex;justify-content:space-between;align-items:center;gap:8px;
}

.kv{display:flex;justify-content:space-between;font-size:13.5px;padding:7px 0;
  border-top:1px solid rgba(255,255,255,.06)}
.kv:first-child{border-top:0;padding-top:0}
.kv span:first-child{color:var(--mut)}
.kv span:last-child{font-weight:600}

.familybig{
  font-size:32px;font-weight:900;line-height:1.1;
  background:linear-gradient(90deg,#fff,#e9d5ff 60%,#f0abfc);
  -webkit-background-clip:text;background-clip:text;color:transparent;
  margin:2px 0 8px;letter-spacing:-.5px;
}

.skel{height:64px;border-radius:14px;background:rgba(255,255,255,.05);
  position:relative;overflow:hidden;margin-top:10px}
.skel::after{content:"";position:absolute;inset:0;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.08),transparent);
  transform:translateX(-100%);animation:shim 1.2s ease-in-out infinite}
@keyframes shim{to{transform:translateX(100%)}}

/* ==== DRIVERS ==== */
.group-label{
  font-size:11px;font-weight:800;letter-spacing:1px;text-transform:uppercase;
  color:var(--mut);margin:14px 0 6px;padding-left:2px;
}
.group-label:first-child{margin-top:0}
.empty{color:var(--mut);font-size:13px;padding:10px 0}

.driver-item{
  display:flex;justify-content:space-between;align-items:center;gap:12px;
  padding:14px;background:rgba(255,255,255,.03);
  border:1px solid rgba(255,255,255,.08);border-radius:14px;
  margin-top:6px;
  opacity:0;transform:translateY(10px);
  animation:slideUp .5s var(--spring) forwards;
  animation-delay:calc(var(--d,0) * 60ms + 260ms);
}
@keyframes slideUp{to{opacity:1;transform:none}}
.driver-item.sel{border-color:var(--p);box-shadow:0 0 0 1px var(--p) inset}
.driver-item.sel .driver-name{color:var(--p)}
.driver-text{min-width:0;flex:1}
.driver-name{font-weight:700;font-size:14px;word-break:break-all;transition:color .25s}

/* ==== BUTTONS with bounce ==== */
button{
  font:700 13px system-ui,sans-serif;border:0;color:#fff;
  cursor:pointer;flex:none;letter-spacing:.2px;
  transition:transform .32s var(--spring),background .2s,opacity .2s;
}
button:active:not(:disabled){transform:scale(.92);transition-duration:.08s}
button:disabled{opacity:.5;cursor:wait}

.load-btn{
  background:var(--g);padding:10px 16px;border-radius:11px;
  box-shadow:0 4px 14px rgba(147,51,234,.35);
  white-space:nowrap;
}
.load-btn:active:not(:disabled){transform:scale(.92) translateY(1px)}

.mini-btn{
  background:rgba(147,51,234,.16);color:var(--p);
  padding:5px 10px;border-radius:8px;font-size:11px;font-weight:800;
}

/* ==== OUTPUT RESULT ==== */
#output{min-height:70px;display:flex;flex-direction:column;justify-content:center}
.output-empty{color:var(--mut);font-size:13px;text-align:center;padding:14px 0}

.result{display:flex;align-items:center;gap:14px;padding:6px 0;
  opacity:0;animation:fadeIn .35s var(--smooth) forwards}
@keyframes fadeIn{to{opacity:1}}
.result-icon{width:52px;height:52px;flex:none}
.result-icon svg{width:100%;height:100%;overflow:visible}
.result-text{min-width:0;flex:1}
.result-title{font-size:17px;font-weight:900;letter-spacing:.3px;line-height:1.2}
.result.success .result-title{color:#34d399}
.result.fail .result-title{color:#f87171}
.result-reason{
  font-size:13px;color:#fecaca;margin-top:6px;line-height:1.5;
  background:rgba(239,68,68,.1);border-left:3px solid var(--bad);
  padding:8px 10px;border-radius:6px;
}
.result-sub{font-size:11.5px;color:var(--mut);margin-top:5px;font-family:ui-monospace,monospace;
  word-break:break-all}

.draw-circle{stroke-dasharray:63;stroke-dashoffset:63;
  animation:draw .55s var(--smooth) forwards}
.draw-check,.draw-x{stroke-dasharray:22;stroke-dashoffset:22;
  animation:draw .45s var(--smooth) .35s forwards}
@keyframes draw{to{stroke-dashoffset:0}}

/* ==== MODULES ==== */
.modrow{display:flex;justify-content:space-between;align-items:center;gap:10px;
  padding:9px 0;border-top:1px solid rgba(255,255,255,.06);font-size:12.5px}
.modrow:first-child{border-top:0}
.modname{font-family:ui-monospace,monospace;font-weight:700;color:#fff;
  word-break:break-all}
.modmeta{color:var(--mut);font-size:10.5px;margin-top:2px}
.modref0{color:#34d399;font-weight:800}
.modrefn{color:#fbbf24;font-weight:800}
.unload-btn{background:rgba(239,68,68,.16);color:#fca5a5;
  padding:7px 12px;border-radius:9px;font-size:11.5px;font-weight:800}
.unload-btn:active:not(:disabled){transform:scale(.92)}

/* ==== MODAL ==== */
.modal-bg{
  position:fixed;inset:0;z-index:1000;padding:24px;
  display:flex;align-items:center;justify-content:center;
  background:rgba(6,3,13,.8);
  backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);
  opacity:0;pointer-events:none;transition:opacity .28s ease;
}
.modal-bg.show{opacity:1;pointer-events:auto}
.modal{
  background:linear-gradient(155deg,#1c1030,#0f0420);
  border:1px solid rgba(147,51,234,.35);
  border-radius:22px;padding:28px 24px 22px;
  max-width:340px;width:100%;text-align:center;
  transform:scale(.82) translateY(24px);
  transition:transform .42s var(--spring);
  box-shadow:0 28px 70px rgba(0,0,0,.7),
             0 0 0 1px rgba(255,255,255,.04) inset;
}
.modal-bg.show .modal{transform:scale(1) translateY(0)}
.modal-icon{width:52px;height:52px;margin:0 auto 14px;
  filter:drop-shadow(0 0 12px rgba(245,158,11,.5));
  animation:iconPulse 2s ease-in-out infinite}
@keyframes iconPulse{0%,100%{transform:scale(1)}50%{transform:scale(1.06)}}
.modal-title{font-size:17px;font-weight:900;letter-spacing:.3px;margin-bottom:8px}
.modal-msg{font-size:13.5px;color:#d4d4d8;line-height:1.55;margin-bottom:20px}
.modal-actions{display:flex;gap:10px}
.modal-actions button{
  flex:1;padding:12px 16px;border-radius:13px;font-size:13.5px;
  transition:transform .3s var(--spring),background .2s;
}
.btn-cancel{background:rgba(255,255,255,.07);color:#fff}
.btn-cancel:active{transform:scale(.93);transition-duration:.08s}
.btn-confirm{background:var(--g);color:#fff;
  box-shadow:0 6px 20px rgba(147,51,234,.4)}
.btn-confirm:active{transform:scale(.93) translateY(1px);transition-duration:.08s}

@media (prefers-reduced-motion:reduce){
  *{animation-duration:.01ms!important;transition-duration:.01ms!important}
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
      <radialGradient id="core">
        <stop offset="0%" stop-color="#c084fc" stop-opacity="0.45"/>
        <stop offset="100%" stop-color="#9333ea" stop-opacity="0"/>
      </radialGradient>
    </defs>
    <circle cx="32" cy="32" r="26" fill="url(#core)" class="logo-core"/>
    <circle cx="32" cy="32" r="28" fill="none" stroke="url(#lg)" stroke-width="2"
            stroke-dasharray="40 136" stroke-linecap="round" class="logo-spin"/>
    <circle cx="32" cy="32" r="22" fill="none" stroke="url(#lg)" stroke-width="0.8" opacity="0.35"/>
    <g class="logo-xm">
      <path d="M18 24 L26 40 M26 24 L18 40" fill="none" stroke="url(#lg)"
            stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M28 40 L28 24 L34 32 L40 24 L40 40" fill="none" stroke="url(#lg)"
            stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
  </svg>
  <div>
    <h1>XM DRIVER LOADER</h1>
    <small>Kernel-matched &middot; root via su</small>
  </div>
</header>

<main>
  <div class="card" style="--i:0">
    <h2>Device</h2>
    <div id="deviceInfo"><div class="skel"></div></div>
  </div>

  <div class="card" style="--i:1">
    <h2>Kernel</h2>
    <div class="familybig" id="familyBig">Detecting&hellip;</div>
    <div class="kv"><span>Reported</span><span id="kernelFull">&ndash;</span></div>
  </div>

  <div class="card" style="--i:2">
    <h2>Drivers</h2>
    <div id="drivers"><div class="skel"></div></div>
  </div>

  <div class="card" style="--i:3">
    <h2>Result</h2>
    <div id="output"><div class="output-empty">No driver loaded yet.</div></div>
  </div>

  <div class="card" style="--i:4">
    <h2>Loaded Modules <button class="mini-btn" id="refreshModules">Refresh</button></h2>
    <div id="modules"><div class="output-empty">Loading&hellip;</div></div>
  </div>
</main>

<div class="modal-bg" id="modalBg">
  <div class="modal">
    <svg viewBox="0 0 24 24" class="modal-icon">
      <path d="M12 2 L22 20 L2 20 Z" fill="none" stroke="#f59e0b"
            stroke-width="2" stroke-linejoin="round"/>
      <path d="M12 9 L12 14" stroke="#f59e0b" stroke-width="2.5" stroke-linecap="round"/>
      <circle cx="12" cy="17" r="1.2" fill="#f59e0b"/>
    </svg>
    <h3 class="modal-title">Confirm</h3>
    <p class="modal-msg"></p>
    <div class="modal-actions">
      <button class="btn-cancel">Cancel</button>
      <button class="btn-confirm">Confirm</button>
    </div>
  </div>
</div>

<script>
/* ===== Background: infinite falling particles ===== */
(function(){
  const canvas = document.getElementById('stars');
  const ctx = canvas.getContext('2d', { alpha: true });
  let W = 0, H = 0;
  const particles = [];
  const COUNT = 70;

  function resize(){
    W = canvas.width = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  function seed(){
    particles.length = 0;
    for (let i = 0; i < COUNT; i++){
      particles.push({
        x: Math.random() * W,
        y: Math.random() * H,
        r: Math.random() * 1.6 + 0.4,
        vy: Math.random() * 0.9 + 0.35,
        vx: (Math.random() - 0.5) * 0.18,
        op: Math.random() * 0.5 + 0.25,
        col: Math.random() > 0.55 ? '200,130,250' : '244,114,182'
      });
    }
  }

  function tick(){
    ctx.clearRect(0, 0, W, H);
    for (let i = 0; i < particles.length; i++){
      const p = particles[i];
      p.y += p.vy;
      p.x += p.vx;
      if (p.y > H + 6) { p.y = -6; p.x = Math.random() * W; }
      if (p.x > W + 6) p.x = -6;
      if (p.x < -6) p.x = W + 6;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(' + p.col + ',' + p.op + ')';
      ctx.fill();
    }
    requestAnimationFrame(tick);
  }

  resize();
  seed();
  tick();

  let t;
  window.addEventListener('resize', () => {
    clearTimeout(t);
    t = setTimeout(() => { resize(); seed(); }, 200);
  });
})();

/* ===== Utilities ===== */
function esc(s){
  return String(s).replace(/[&<>"']/g, c => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}

/* ===== Custom animated confirm modal ===== */
function confirmDialog(title, msg, confirmText){
  return new Promise(resolve => {
    const bg = document.getElementById('modalBg');
    bg.querySelector('.modal-title').textContent = title;
    bg.querySelector('.modal-msg').textContent = msg;
    bg.querySelector('.btn-confirm').textContent = confirmText || 'Confirm';

    bg.classList.add('show');

    const done = (val) => {
      bg.classList.remove('show');
      setTimeout(() => {
        bg.querySelector('.btn-confirm').onclick = null;
        bg.querySelector('.btn-cancel').onclick = null;
        bg.onclick = null;
      }, 420);
      resolve(val);
    };
    bg.querySelector('.btn-confirm').onclick = () => done(true);
    bg.querySelector('.btn-cancel').onclick  = () => done(false);
    bg.onclick = (e) => { if (e.target === bg) done(false); };
  });
}

/* ===== Render result ===== */
function renderResult(r){
  const out = document.getElementById('output');

  if (r.success){
    out.innerHTML =
      '<div class="result success">' +
        '<div class="result-icon">' +
          '<svg viewBox="0 0 24 24">' +
            '<circle cx="12" cy="12" r="10" fill="none" stroke="#10b981" ' +
              'stroke-width="2.2" class="draw-circle"/>' +
            '<path d="M7 12.5 L10.5 16 L17 9" fill="none" stroke="#10b981" ' +
              'stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round" ' +
              'class="draw-check"/>' +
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
          '<circle cx="12" cy="12" r="10" fill="none" stroke="#ef4444" ' +
            'stroke-width="2.2" class="draw-circle"/>' +
          '<path d="M9 9 L15 15 M15 9 L9 15" fill="none" stroke="#ef4444" ' +
            'stroke-width="2.8" stroke-linecap="round" class="draw-x"/>' +
        '</svg>' +
      '</div>' +
      '<div class="result-text">' +
        '<div class="result-title">Failed</div>' +
        '<div class="result-reason">' + esc(reason) + '</div>' +
      '</div>' +
    '</div>';
}

/* ===== Modules ===== */
async function refreshModules(){
  const el = document.getElementById('modules');
  try {
    const r = await (await fetch('/api/modules')).json();
    if (!r.modules.length){
      el.innerHTML = '<div class="output-empty">No loadable modules reported.</div>';
      return;
    }
    el.innerHTML = '';
    for (const m of r.modules){
      const row = document.createElement('div');
      row.className = 'modrow';
      const refCls = m.refcount === 0 ? 'modref0' : 'modrefn';
      row.innerHTML =
        '<div>' +
          '<div class="modname">' + esc(m.name) + '</div>' +
          '<div class="modmeta">' + esc(m.size) + ' B &middot; refs: ' +
            '<span class="' + refCls + '">' + m.refcount + '</span></div>' +
        '</div>';
      const btn = document.createElement('button');
      btn.className = 'unload-btn';
      btn.textContent = 'Unload';
      if (m.refcount > 0){
        btn.disabled = true;
        btn.title = 'Module in use — cannot unload while refcount > 0';
      }
      btn.onclick = async () => {
        const ok = await confirmDialog(
          'Unload module?',
          'rmmod "' + m.name + '"\n\nOnly continue if you know this module is safe to remove.',
          'Unload'
        );
        if (!ok) return;
        btn.disabled = true; btn.textContent = '...';
        try {
          const u = await (await fetch('/api/unload', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({name: m.name})
          })).json();
          if (!u.success) {
            await confirmDialog('Unload failed', u.message || 'rmmod failed', 'OK');
          }
        } catch(e){}
        await refreshModules();
      };
      row.appendChild(btn);
      el.appendChild(row);
    }
  } catch(e){
    el.innerHTML = '<div class="output-empty">Could not load modules.</div>';
  }
}

/* ===== Load driver ===== */
async function loadDriver(file, card, btn){
  const ok = await confirmDialog(
    'Run as root?',
    'Execute "' + file.name + '" as root?\n\n' +
    'Copied to /data/local/tmp/ and run with su.\n' +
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
    await refreshModules();
  } catch(e){
    renderResult({success: false, message: 'Network error: ' + e});
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

/* ===== Init ===== */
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

  let counter = 0;
  for (const group of d.groups){
    if (!group.matches.length) continue;

    const h = document.createElement('div');
    h.className = 'group-label';
    h.textContent = group.name;
    box.appendChild(h);

    for (const file of group.matches){
      const item = document.createElement('div');
      item.className = 'driver-item';
      item.style.setProperty('--d', counter++);

      item.innerHTML =
        '<div class="driver-text">' +
          '<div class="driver-name">' + esc(file.name) + '</div>' +
        '</div>' +
        '<button class="load-btn">Load &amp; Run</button>';

      const btn = item.querySelector('.load-btn');
      btn.onclick = () => loadDriver(file, item, btn);

      box.appendChild(item);
    }
  }

  if (!box.children.length){
    box.innerHTML = '<div class="empty">No matching drivers found for this kernel.</div>';
  }

  await refreshModules();
}

document.getElementById('refreshModules').onclick = refreshModules;

init().catch(() =>
  document.getElementById('drivers').innerHTML =
    '<div class="empty">Backend connection error.</div>'
);
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)