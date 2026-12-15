#!/data/data/com.termux/files/usr/bin/bash

cd "$(dirname "$0")" || exit 1

echo "Starting XM DRIVER'S..."

python -m pip install -r requirements.txt

python app.py &
SERVER_PID=$!

sleep 2

if kill -0 "$SERVER_PID" 2>/dev/null; then
    termux-open-url http://127.0.0.1:8080
    wait "$SERVER_PID"
else
    echo "XM backend failed to start."
    exit 1
fi