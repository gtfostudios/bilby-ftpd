#!/bin/sh
set -e

PKG_USER="bilby-ftpd"
PKG_GROUP="bilby-ftpd"
STATE_DIR="/var/lib/bilby-ftpd"
CONFIG_DIR="/etc/bilby-ftpd"
CONFIG_FILE="/etc/bilby-ftpd/bilby-ftpd.toml"

# 1. Pick nologin shell path across Debian/Ubuntu and RHEL/Fedora
if [ -x /usr/sbin/nologin ]; then
  NOLOGIN="/usr/sbin/nologin"
elif [ -x /sbin/nologin ]; then
  NOLOGIN="/sbin/nologin"
else
  NOLOGIN="/bin/false"
fi

# 2. Idempotently create system group and user
if ! getent group "$PKG_GROUP" >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system "$PKG_GROUP"
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup --system "$PKG_GROUP"
  fi
fi

if ! id -u "$PKG_USER" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --gid "$PKG_GROUP" --shell "$NOLOGIN" "$PKG_USER"
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --no-create-home --ingroup "$PKG_GROUP" --shell "$NOLOGIN" "$PKG_USER"
  fi
fi

# 3. Ensure state and config directory permissions after user exists without
# clobbering custom operator ownership on pre-existing installations.
if [ ! -d "$STATE_DIR" ]; then
  install -d -m 0750 -o "$PKG_USER" -g "$PKG_GROUP" "$STATE_DIR"
fi
if [ ! -d "$CONFIG_DIR" ]; then
  install -d -m 0750 -o root -g "$PKG_GROUP" "$CONFIG_DIR"
fi
if [ -f "$CONFIG_FILE" ] && [ "$(stat -c '%U:%G' "$CONFIG_FILE" 2>/dev/null || echo '')" = "root:root" ]; then
  chown "root:${PKG_GROUP}" "$CONFIG_FILE"
  chmod 0640 "$CONFIG_FILE"
fi

# 4. Reload systemd and restart only if already active (container-safe)
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl try-restart bilby-ftpd.service || true
fi
