#!/data/data/com.termux/files/usr/bin/bash

cd "$(dirname "$0")" || exit 1

# ANSI colors
E=$'\033'
RESET="${E}[0m"
BOLD="${E}[1m"
DIM="${E}[2m"
M="${E}[35m"
C="${E}[36m"
G="${E}[32m"
Y="${E}[33m"
R="${E}[31m"
W="${E}[1;37m"

# Clear terminal
clear

# ── Banner ─────────────────────────────────────────
echo ""
echo -e "  ${M}╔═══════════════════════════════════════════╗${RESET}"
echo -e "  ${M}║${RESET}                                           ${M}║${RESET}"
echo -e "  ${M}║${RESET}    ${W}██╗  ██╗███╗   ███╗${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}    ${W}╚██╗██╔╝████╗ ████║${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}     ${W}╚███╔╝ ██╔████╔██║${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}     ${W}██╔██╗ ██║╚██╔╝██║${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}    ${W}██╔╝ ██╗██║ ╚═╝ ██║${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}    ${W}╚═╝  ╚═╝╚═╝     ╚═╝${RESET}                   ${M}║${RESET}"
echo -e "  ${M}║${RESET}                                           ${M}║${RESET}"
echo -e "  ${M}║${RESET}      ${C}D R I V E R   L O A D E R${RESET}            ${M}║${RESET}"
echo -e "  ${M}║${RESET}                                           ${M}║${RESET}"
echo -e "  ${M}╚═══════════════════════════════════════════╝${RESET}"
echo ""
echo -e "    ${DIM}kernel-matched · root via su${RESET}"
echo ""
sleep 0.4

frames=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")

# ── Step 1: dependencies ───────────────────────────
echo -e "  ${DIM}▸${RESET}  Installing packages"
python -m pip install -q --disable-pip-version-check -r requirements.txt >/dev/null 2>&1 &
PID=$!
i=0
while kill -0 $PID 2>/dev/null; do
    printf "\r      ${M}${frames[$i]}${RESET}  ${DIM}please wait${RESET}    "
    i=$(( (i + 1) % 10 ))
    sleep 0.08
done
wait $PID
RC=$?
printf "\r\033[K"

if [ $RC -eq 0 ]; then
    echo -e "  ${G}✓${RESET}  Packages ready"
else
    echo -e "  ${R}✗${RESET}  Install failed"
    exit 1
fi

# ── Step 2: server ─────────────────────────────────
echo -e "  ${DIM}▸${RESET}  Booting server"
python app.py > .xm.log 2>&1 &
SERVER_PID=$!

READY=0
for i in $(seq 1 50); do
    if (echo > /dev/tcp/127.0.0.1/8080) 2>/dev/null; then
        READY=1
        break
    fi
    if ! kill -0 $SERVER_PID 2>/dev/null; then
        break
    fi
    idx=$(( i % 10 ))
    printf "\r      ${M}${frames[$idx]}${RESET}  ${DIM}waiting${RESET}    "
    sleep 0.12
done
printf "\r\033[K"

if [ $READY -eq 0 ]; then
    echo -e "  ${R}✗${RESET}  Server failed to start"
    echo -e "      ${DIM}Last log lines:${RESET}"
    tail -15 .xm.log 2>/dev/null | sed 's/^/      /'
    exit 1
fi

echo -e "  ${G}✓${RESET}  Server ${BOLD}online${RESET}  ${C}http://127.0.0.1:8080${RESET}"
echo ""
sleep 0.5

# ── Step 3: launch browser ─────────────────────────
echo -e "  ${C}▸${RESET}  Launching browser"
sleep 0.4
termux-open-url http://127.0.0.1:8080 2>/dev/null

echo ""
echo -e "  ${DIM}Server running in background (PID $SERVER_PID)${RESET}"
echo -e "  ${DIM}Logs: tail -f .xm.log${RESET}"
echo -e "  ${DIM}Press Ctrl+C to stop${RESET}"
echo ""

trap 'echo ""; echo -e "  ${Y}▸${RESET}  Shutting down..."; kill $SERVER_PID 2>/dev/null; wait $SERVER_PID 2>/dev/null; echo -e "  ${G}✓${RESET}  Stopped"; exit 0' INT TERM

wait $SERVER_PID