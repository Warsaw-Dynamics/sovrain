#!/bin/sh
set -e
chown sovrain:sovrain /var/lib/sovrain
chmod 750 /var/lib/sovrain
env_file=/etc/sovrain/sovrain.env
if [ ! -e "$env_file" ]; then
    umask 077
    cat > "$env_file" <<ENV
SPRING_PROFILES_ACTIVE=selfhost
IDP_DATABASE_DIRECTORY=/var/lib/sovrain
IDP_BASE_URL=https://auth.example.com
IDP_MEK=$(head -c 32 /dev/urandom | base64)
IDP_CSRF_SECRET=$(head -c 32 /dev/urandom | base64)
IDP_SMTP_HOST=smtp.example.com
IDP_SMTP_USERNAME=sovrain@example.com
IDP_SMTP_PASSWORD=change-me
ENV
    echo "Created $env_file with a new master key (IDP_MEK). Set IDP_BASE_URL and IDP_SMTP_* in it, then run: systemctl enable --now sovrain"
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if systemctl is-active --quiet sovrain; then
        systemctl restart sovrain
    fi
fi
