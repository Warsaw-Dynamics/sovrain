#!/bin/sh
set -e
if ! getent group sovrain >/dev/null; then
    groupadd --system sovrain
fi
if ! getent passwd sovrain >/dev/null; then
    useradd --system --gid sovrain --home-dir /var/lib/sovrain --no-create-home --shell /usr/sbin/nologin sovrain
fi
