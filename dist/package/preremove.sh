#!/bin/sh
set -e
case "$1" in
    remove|purge|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now sovrain >/dev/null 2>&1 || true
        fi
        ;;
esac
