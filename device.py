import subprocess
import platform
import os
import re
import hashlib


def cmd(command):
    try:
        return subprocess.check_output(
            command, shell=True, text=True,
            stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return "Unknown"


def get_device():
    su_paths = ["/system/xbin/su", "/system/bin/su", "/sbin/su"]
    return {
        "model": cmd("getprop ro.product.model"),
        "manufacturer": cmd("getprop ro.product.manufacturer"),
        "android": cmd("getprop ro.build.version.release"),
        "sdk": cmd("getprop ro.build.version.sdk"),
        "kernel": cmd("uname -r"),
        "architecture": platform.machine(),
        "root_binary_present": any(os.path.exists(p) for p in su_paths),
    }


def kernel_family(kernel):
    """'6.12.30-something' -> '6.12'. Returns None if the string doesn't look like a kernel version."""
    match = re.match(r"^(\d+\.\d+)", kernel or "")
    return match.group(1) if match else None


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def strip_known_suffix(filename):
    """Preserves Paradise's '.ko.sh' naming convention; otherwise just strips '.sh'."""
    if filename.endswith(".ko.sh"):
        return filename[:-6]
    if filename.endswith(".sh"):
        return filename[:-3]
    return filename


def scan_catalog(driver_dir, family, manifest):
    """
    Builds the list of files to show the user. This function only reads files and
    computes hashes - it never opens, executes, or moves anything.
    manifest: the parsed drivers.json (name/version/documented-purpose metadata), keyed by relative file path.
    """
    groups = []
    for category in ["RT", "Paradise", "Bing"]:
        folder = os.path.join(driver_dir, category)
        matches = []
        if os.path.isdir(folder):
            for filename in sorted(os.listdir(folder)):
                if not filename.endswith(".sh"):
                    continue
                stem = strip_known_suffix(filename)
                if not family or not (stem == family or stem.startswith(family + ".")):
                    continue
                path = os.path.join(folder, filename)
                if not os.path.isfile(path):
                    continue
                rel = f"{category}/{filename}"
                meta = manifest.get(rel, {})
                matches.append({
                    "name": filename,
                    "path": rel,
                    "sha256": sha256_of(path),
                    "size": os.path.getsize(path),
                    "documented_purpose": meta.get("purpose", "Not documented - inspect before use."),
                    "documented_kernel": meta.get("kernel", "Unknown"),
                    "manifest_sha256": meta.get("sha256", ""),
                    "hash_matches_manifest": bool(meta.get("sha256")) and meta.get("sha256") == sha256_of(path),
                })
        groups.append({"name": category, "matches": matches})
    return groups
