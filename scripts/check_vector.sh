#!/usr/bin/env bash
# Vector's own check and tests of the configuration in 04-to-sentinel, in a container with no network.
# tests/vector/siembiosis.json stands in for the settings, so nothing signs in to anything.
set -euo pipefail

# renovate: datasource=docker depName=docker.io/timberio/vector
image="docker.io/timberio/vector:0.64.0-alpine@sha256:27d3b143120b514d456d5bb0efbce544971321cbefe158c57995506fe45608c7"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
"${CONTAINER_ENGINE:-podman}" run --rm --network none \
  --volume "$PWD/stacks/04-to-sentinel/splunk-server/vector.yaml:/etc/vector/vector.yaml:ro,Z" \
  --volume "$PWD/tests/vector/siembiosis.json:/etc/vector/siembiosis.json:ro,Z" \
  --volume "$PWD/tests/vector/events.yaml:/etc/vector/events.yaml:ro,Z" \
  --entrypoint /bin/sh "$image" -c '
    vector validate --no-environment /etc/vector/vector.yaml &&
    vector test /etc/vector/vector.yaml /etc/vector/events.yaml'
