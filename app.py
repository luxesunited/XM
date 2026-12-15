
from flask import Flask, jsonify, render_template_string
from device import get_device
import os
import re
import hashlib

app = Flask(__name__)

ROOT = os.path.dirname(os.path.abspath(__file__))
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
    padding:22px;
    font-family:Arial,sans-serif;
    background:#f3f4f6;
    color:#171717;
}
h2 {margin-bottom:25px}
.card {
    background:white;
    padding:18px;
    border-radius:18px;
    margin-bottom:15px;
}
.item {
    background:#fafafa;
    border-radius:12px;
    padding:14px;
    margin-top:12px;
}
button {
    border:0;
    padding:11px 16px;
    border-radius:10px;
    background:#171717;
    color:white;
}
button:active {opacity:.7}
small {color:#777;word-break:break-all}
.selected {border:1px solid #16864b}
</style>
</head>
<body>

<h2>XM DRIVER'S</h2>

<div class="card">
<b>DEVICE INFORMATION</b>
<p id="device">Detecting...</p>
</div>

<div class="card">
<b>KERNEL FAMILY</b>
<h2 id="family">Detecting...</h2>
<small id="kernel"></small>
</div>

<div class="card">
<b>COMPATIBLE DRIVER FILES</b>
<div id="drivers">Scanning...</div>
</div>

<div class="card">
<b>SELECTED FILE</b>
<p id="selection">No file selected</p>
</div>

<div class="card">
<b>SYSTEM LOG</b>
<p id="log">XM INITIALIZING...</p>
</div>

<script>
let selected = null;

async function initialize() {
    const response = await fetch('/api/drivers');
    const data = await response.json();

    document.getElementById('device').textContent =
        data.device.model + ' | Android ' +
        data.device.android + ' | SDK ' +
        data.device.sdk;

    document.getElementById('family').textContent =
        data.family || 'Unknown';

    document.getElementById('kernel').textContent =
        data.kernel;

    const container = document.getElementById('drivers');
    container.innerHTML = '';

    for (const group of data.groups) {
        const heading = document.createElement('h3');
        heading.textContent = group.name;
        container.appendChild(heading);

        if (!group.matches.length) {
            const empty = document.createElement('p');
            empty.textContent = 'No matching files found';
            container.appendChild(empty);
            continue;
        }

        for (const file of group.matches) {
            const card = document.createElement('div');
            card.className = 'item';

            const name = document.createElement('b');
            name.textContent = file.name;

            const hash = document.createElement('p');
            hash.innerHTML = '<small>SHA-256: ' +
                file.sha256 + '</small>';

            const button = document.createElement('button');
            button.textContent = 'Select';

            button.onclick = () => {
                document.querySelectorAll('.item')
                    .forEach(x => x.classList.remove('selected'));

                card.classList.add('selected');
                selected = group.name + '/' + file.name;

                document.getElementById('selection').textContent =
                    selected;

                document.getElementById('log').textContent =
                    'File selected for review. No execution performed.';
            };

            card.append(name, hash, button);
            container.appendChild(card);
        }
    }

    document.getElementById('log').textContent =
        'Catalogue scan completed.';
}

initialize().catch(() => {
    document.getElementById('log').textContent =
        'Backend connection error.';
});
</script>
</body>
</html>
"""

def kernel_family(kernel):
    match = re.match(r"^(\d+\.\d+)", kernel)
    return match.group(1) if match else None

def calculate_hash(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()

def scan_drivers(family):
    groups = []

    for category in ["RT", "Paradise", "Bing"]:
        folder = os.path.join(DRIVER_DIR, category)
        matches = []

        if os.path.isdir(folder):
            for filename in sorted(os.listdir(folder)):
                if not filename.endswith(".sh"):
                    continue

                stem = filename
                if stem.endswith(".ko.sh"):
                    stem = stem[:-6]
                else:
                    stem = stem[:-3]

                if not family or not (
                    stem == family or stem.startswith(family + ".")
                ):
                    continue

                path = os.path.join(folder, filename)

                if not os.path.isfile(path):
                    continue

                matches.append({
                    "name": filename,
                    "sha256": calculate_hash(path)
                })

        groups.append({
            "name": category,
            "matches": matches
        })

    return groups

@app.route("/")
def home():
    return render_template_string(HTML)

@app.route("/api/drivers")
def drivers():
    device = get_device()
    kernel = device.get("kernel", "")
    family = kernel_family(kernel)

    return jsonify({
        "device": device,
        "kernel": kernel,
        "family": family,
        "groups": scan_drivers(family)
    })

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
