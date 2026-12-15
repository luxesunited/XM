import subprocess
import platform
import os

def cmd(command):
    try:
        return subprocess.check_output(
            command, shell=True, text=True,
            stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return "Unknown"

def get_device():
    return {
        "model": cmd("getprop ro.product.model"),
        "manufacturer": cmd("getprop ro.product.manufacturer"),
        "android": cmd("getprop ro.build.version.release"),
        "sdk": cmd("getprop ro.build.version.sdk"),
        "kernel": cmd("uname -r"),
        "architecture": platform.machine(),
        "root": os.path.exists("/system/xbin/su")
                or os.path.exists("/system/bin/su")
                or cmd("su -c id").startswith("uid=0")
    }