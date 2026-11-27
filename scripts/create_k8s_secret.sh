#!/usr/bin/env bash
# Create the database Secret without committing any value to git.
# The password is generated locally and only lives in the cluster Secret.
set -euo pipefail

NAMESPACE="${NAMESPACE:-helpdesk}"
PASSWORD="$(openssl rand -hex 24)"

kubectl -n "$NAMESPACE" create secret generic helpdesk-db \
  --from-literal=POSTGRES_USER=helpdesk \
  --from-literal=POSTGRES_DB=helpdesk \
  --from-literal=POSTGRES_PASSWORD="$PASSWORD" \
  --from-literal=DATABASE_URL="postgresql://helpdesk:${PASSWORD}@helpdesk-db:5432/helpdesk" \
  --dry-run=client -o yaml | kubectl apply -f -

# Session signing key, generated locally and never committed.
kubectl -n "$NAMESPACE" create secret generic helpdesk-app-secret \
  --from-literal=SECRET_KEY="$(openssl rand -base64 48 | tr -d '\n')" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "Secrets helpdesk-db and helpdesk-app-secret created/updated in namespace $NAMESPACE."
echo "The generated password and session key were not written to disk."
