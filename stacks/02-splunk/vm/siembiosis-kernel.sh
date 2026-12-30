#!/usr/bin/env bash
# Puts the server on Ubuntu 24.04's long-term kernel, 6.8, and takes every newer kernel off, so that
# the next start uses it.
#
# Splunk keeps the add-ons' checkpoints in its key value store, which is MongoDB 8.0, and that MongoDB
# will not start on Linux 6.19 or later. A container runs on the server's kernel, and Ubuntu 24.04 on
# Azure now follows the newest one, 7.0 at the time of writing.
#
# It changes nothing on a server that is already there, and it does not restart the server. It prints
# `ready` when the running kernel is a long-term one and `restart` when the server has to restart to
# get there, which is for whoever called it to do.
set -euo pipefail

# Also what lets the running kernel go without a question: see linux-check-removal.
export DEBIAN_FRONTEND=noninteractive

# The first is what Ubuntu's image follows. The second is what this server follows instead.
rolling=(linux-azure linux-image-azure linux-headers-azure linux-tools-azure linux-cloud-tools-azure)
long_term=linux-azure-lts-24.04

installed() {
  dpkg-query --show --showformat '${db:Status-Abbrev}${Package}\n' "$@" 2> /dev/null | sed -n 's/^ii //p'
}

if [ -z "$(installed "$long_term")" ]; then
  apt-get install --yes --quiet "$long_term" > /dev/null
fi

# 6.8, from the kernel the long-term package asks for, such as linux-image-6.8.0-1078-azure.
series=$(dpkg-query --show --showformat '${Depends}' "linux-image-${long_term#linux-}" |
  sed -n 's/.*linux-image-\([0-9]*\.[0-9]*\)\..*/\1/p')
[ -n "$series" ] || { echo "$long_term names no kernel" >&2; exit 1; }

mapfile -t others < <(
  installed "${rolling[@]}"
  installed 'linux-image-[0-9]*' 'linux-modules-[0-9]*' 'linux-modules-extra-[0-9]*' |
    grep --invert-match --extended-regexp -- "^linux-(image|modules|modules-extra)-${series//./\\.}\\." || true
)

if [ "${#others[@]}" -gt 0 ]; then
  apt-get purge --yes --quiet "${others[@]}" > /dev/null
  apt-get autoremove --purge --yes --quiet > /dev/null
fi

case "$(uname -r)" in
  "$series".*) echo ready ;;
  *) echo restart ;;
esac
