#!/usr/bin/env bash
# Prints the details of every certificate (never keys) for the report (R1, R4).
# Usage (from ~/jatrapath-pki):   ./scripts/cert-details.sh
cd "$(dirname "$0")/.." || exit 1
mkdir -p evidence
OUT=evidence/cert-details.txt
{
echo "Jatrapath lab certificates - $(date '+%Y-%m-%d %H:%M')"
for c in ca/root/root.crt ca/issuing/issuing.crt certs/server/server.crt certs/hubs/*.crt certs/signers/*.crt certs/rogue/*.crt; do
  echo
  echo "== $c"
  openssl x509 -in "$c" -noout -subject -issuer -serial -startdate -enddate
  openssl x509 -in "$c" -noout -text | grep -A1 -E "Public Key Algorithm|ASN1 OID|Basic Constraints|Key Usage|Subject Alternative Name" | grep -v -- "--" | sed 's/^ */  /'
  openssl x509 -in "$c" -noout -fingerprint -sha256
done
} > "$OUT"
echo "Saved to $OUT ($(grep -c '^==' "$OUT") certificates). It holds no private keys."