#!/usr/bin/env bash
# CyberShield - starts the dashboard and the monitor with one command.
#   ./scripts/run.sh              dashboard + monitor + read-only protection (recommended)
#   ./scripts/run.sh --no-gui     monitor only
#   ./scripts/run.sh -s           additionally scan trusted storage with ClamAV
# Any other option is passed to the monitor (see ./build/cybershield -h).
cd "$(dirname "$0")/.." || exit 1
make -s || exit 1

GUI=1
ARGS=(-r)
for a in "$@"; do
    case "$a" in
        --no-gui) GUI=0 ;;
        --gui)    GUI=1 ;;           # accepted for compatibility
        *)        ARGS+=("$a") ;;
    esac
done

# Stop every monitor and dashboard still running from an earlier session or an
# older copy of the project, so that only this version publishes and displays
# events. The pipe is recreated so that no stale event can be shown.
sudo pkill -x cybershield 2>/dev/null
pkill -x cybershield-gui 2>/dev/null
pkill -f "gui/dashboard.py" 2>/dev/null
sleep 1
sudo rm -f /tmp/cybershield.pid /tmp/cybershield.fifo

if [ "$GUI" = 1 ] && [ -x build/cybershield-gui ]; then
    ./build/cybershield-gui &                            # runs without root privileges
    sleep 1
fi

sudo ./build/cybershield "${ARGS[@]}"
