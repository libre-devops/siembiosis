#!/bin/sh
# Install Microsoft Defender for Endpoint from Microsoft's repository, and onboard this server with
# the mdatp_onboard.json in the storage account's defender container.
set -eu

/usr/local/sbin/siembiosis defender

if ! command -v mdatp > /dev/null; then
  curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
    | gpg --dearmor --yes --output /usr/share/keyrings/microsoft-prod.gpg
  curl -fsSL "https://packages.microsoft.com/config/ubuntu/$(lsb_release -rs)/prod.list" \
    --output /etc/apt/sources.list.d/microsoft-prod.list
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -q -y mdatp
fi

install -D -m 0600 /opt/siembiosis/defender/mdatp_onboard.json /etc/opt/microsoft/mdatp/mdatp_onboard.json

# It takes a few minutes to download its definitions and report healthy.
tries=0
until [ "$(mdatp health --field healthy 2> /dev/null)" = "true" ]; do
  tries=$((tries + 1))
  if [ "$tries" -ge 40 ]; then
    echo "Defender is installed but not healthy after ten minutes: run mdatp health on the VM." >&2
    exit 1
  fi
  sleep 15
done
echo "Defender is onboarded and healthy."
