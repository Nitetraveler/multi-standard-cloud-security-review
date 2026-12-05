#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:?Image required}"
NODE="${2:-cloudsec-control-plane}"

ARCHIVE=$(mktemp /tmp/cloudsec-image.XXXXXX.tar)

trap 'rm -f -- "$ARCHIVE"' EXIT

echo "Downloading image on Ubuntu host: $IMAGE"

docker pull --platform linux/amd64 "$IMAGE"

echo "Exporting Linux AMD64 image"

docker image save \
    --platform linux/amd64 \
    -o "$ARCHIVE" \
    "$IMAGE"

test -s "$ARCHIVE"

ls -lh "$ARCHIVE"

echo "Importing image into node: $NODE"

docker exec -i "$NODE" \
    ctr --namespace k8s.io images import \
    --platform linux/amd64 \
    --snapshotter overlayfs \
    - < "$ARCHIVE"

echo "Verifying imported image"

docker exec "$NODE" crictl inspecti "$IMAGE" \
    >/dev/null

echo "PASS: $IMAGE available inside $NODE"
