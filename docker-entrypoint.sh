#!/bin/sh
set -eu

if [ -n "${FIREBASE_SERVICE_ACCOUNT_FILE:-}" ]; then
    if [ ! -r "$FIREBASE_SERVICE_ACCOUNT_FILE" ]; then
        echo "Firebase service account secret is not readable" >&2
        exit 1
    fi
    install -d -o appuser -g appuser -m 0700 /run/netverse-secrets
    install -o appuser -g appuser -m 0400 \
        "$FIREBASE_SERVICE_ACCOUNT_FILE" \
        /run/netverse-secrets/firebase_service_account.json
    export FIREBASE_SERVICE_ACCOUNT_FILE=/run/netverse-secrets/firebase_service_account.json
fi

exec gosu appuser "$@"
