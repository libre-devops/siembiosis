#!/bin/sh
# Make the certificate Splunk's add-ons sign in to Microsoft with, once, on this server. The private
# key never leaves it: only siembiosis.crt.pem goes to Microsoft Entra ID.
set -eu
umask 077

cd /etc/siembiosis
[ -f siembiosis.bundle.pem ] && exit 0
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 180 -subj "/CN=siembiosis $(hostname)" \
  -keyout siembiosis.key.pem -out siembiosis.crt.pem
# The add-on takes the certificate and its key as one text.
cat siembiosis.crt.pem siembiosis.key.pem > siembiosis.bundle.pem
