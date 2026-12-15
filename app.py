from flask import Flask, jsonify, render_template_string
from device import get_device
import json
import hashlib
import os

app = Flask(__name__)

ROOT = os.path.dirname(os.path.abspath(__file__))
CATALOGUE = os.path.join(ROOT, "drivers.json")
DRIVER_DIR = os.path.join(ROOT, "drivers")

HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>XM DRIVER'S</title>
<style>
body {
    margin:0;
    padding:20px;
    font-family:Arial;
    background:#f4f5f7;
    color:#171717;
}
h2 {font-size:21px}
.card {
    background:white;
    padding:17px;
    border-radius:16px;
    margin:12px 0;
    box-shadow:0 3px 15px #0000000b;
}
small {color:#777}
button {
    border:0;
    background:#111;
    color:white;
    padding:12px 18px;
    border-radius:10px;
}
.status {color:#16864b}
</style>
</head>
<body>
<h2>XM DRIVER'S</h2>

<div class="card">
<b>DEVICE INFORMATION</b>
<p id="device">Detecting...</p>
</div>

<div class="card">
<b>ROOT STATUS</b>
<p id="root">Checking...</p>
</div>

<div class="card">
<b>AVAILABLE DRIVERS</b>
<div id="drivers">Loading...</div>
</div>

<div class="card">
<b>DIAGNOSTICS</b>
<p id="logs">XM SYSTEM READY</p>
</div>

<script>
async function initialize() {
    const d = await fetch('/api/device').then(r=>r.json());

    document.getElementById('device').innerHTML =
        `${d.model}<br>Android ${d.android} / SDK ${d.sdk}
        <br>Kernel ${d.kernel}<br>${d.architecture}`;

    document.getElementById('root').innerHTML =
        d.root ? 'ROOT DETECTED' : 'ROOT NOT DETECTED';

    const data = await fetch('/api/drivers').then(r=>r.json());
    const container = document.getElementById('drivers');
    container.innerHTML = '';

    data.drivers.forEach(driver => {
        const card = document.createElement('div');
        card.className = 'card';

        const name = document.createElement('b');
        name.textContent = driver.name;

        const info = document.createElement('p');
        info.textContent = 'Version: ' + driver.version;

        const status = document.createElement('small');
        status.textContent = driver.verification;

        card.append(name, info, status);
        container.appendChild(card);
    });

    document.getElementById('logs').textContent =
        'Catalogue loaded. Verification checks complete.';
}

initialize().catch(() => {
    document.getElementById('logs').textContent =
        'ERROR: Backend unavailable';
});
</script>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML)

@app.route("/api/device")
def device():
    return jsonify(get_device())

@app.route("/api/drivers")
def drivers():
    with open(CATALOGUE) as f:
        data = json.load(f)

    for item in data["drivers"]:
        path = os.path.realpath(
            os.path.join(DRIVER_DIR, item["file"])
        )

        if not path.startswith(os.path.realpath(DRIVER_DIR) + os.sep):
            item["verification"] = "INVALID PATH"
            continue

        if not os.path.isfile(path):
            item["verification"] = "FILE NOT FOUND"
            continue

        digest = hashlib.sha256()

        with open(path, "rb") as file:
            for chunk in iter(lambda: file.read(65536), b""):
                digest.update(chunk)

        expected = item.get("sha256", "").lower()
        item["verification"] = (
            "VERIFIED" if expected and digest.hexdigest() == expected
            else "HASH MISMATCH / NOT CONFIGURED"
        )

    return jsonify(data)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)