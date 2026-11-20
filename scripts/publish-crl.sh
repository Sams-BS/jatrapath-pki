#!/usr/bin/env bash
# Publishes fresh revocation lists (CRLs) and reloads the web server (R7).
# Run it: (1) right after any revoke, (2) at least once a week, because the
# issuing CRL is valid for 7 days and the upload service fails closed without it.
# Usage (from ~/jatrapath-pki):   ./scripts/publish-crl.sh
cd "$(dirname "$0")/.." || exit 1
echo "1/3 Issuing CA list - type the ISSUING passphrase:"
openssl ca -config ca/openssl-ca.cnf -name issuing -gencrl -out ca/issuing/issuing.crl || exit 1
echo "2/3 Root CA list - type the ROOT passphrase:"
openssl ca -config ca/openssl-ca.cnf -name root -gencrl -out ca/root/root.crl || exit 1
cat ca/issuing/issuing.crl ca/root/root.crl > certs/server/crl-bundle.crl
echo "3/3 Restarting the web server so it loads the new list..."
docker compose restart server >/dev/null 2>&1 && sleep 2
echo "DONE. Issuing CRL is valid until: $(openssl crl -in ca/issuing/issuing.crl -noout -nextupdate | cut -d= -f2)"