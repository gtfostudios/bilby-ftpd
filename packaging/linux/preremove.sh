#!/bin/sh
set -e

# Stop and disable only on full removal: Debian passes "remove", RPM passes "0".
if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl stop bilby-ftpd.service || true
    systemctl disable bilby-ftpd.service || true
  fi
fi
