#!/usr/bin/env bash
# The ONLY way staff should issue or revoke a certificate (R4, R13).
# It refuses any request that lacks two different approvers or breaks the policy,
# and writes every attempt to logs/issuance.log. Refusals print an ALERT.
# Usage (from ~/jatrapath-pki):   ./scripts/ca-request.sh approvals/REQ-001.txt

cd "$(dirname "$0")/.." || exit 1
mkdir -p logs
REQ="$1"
LOGFILE=logs/issuance.log

log()    { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$LOGFILE"; }
refuse() { echo "REFUSED: $1"; echo "ALERT: refused CA request $REQ - $1 - tell both IT officers"; log "REFUSED req=$REQ reason=\"$1\""; exit 1; }
field()  { grep -i "^$1:" "$REQ" | cut -d: -f2- | sed 's/^ *//;s/ *$//'; }

[ -f "$REQ" ] || refuse "no approval form found"
ACTION=$(field action); TARGET=$(field target); TYPE=$(field type); HASH=$(field sha256)
APPROVERS=$(field approved_by | sort -u)
COUNT=$(printf '%s\n' "$APPROVERS" | grep -c .)

[ -f "$TARGET" ] || refuse "target file $TARGET not found"
[ "$COUNT" -ge 2 ] || refuse "needs 2 different approvers, found $COUNT"
[ "$(sha256sum "$TARGET" | cut -d' ' -f1)" = "$HASH" ] || refuse "file changed after approval (hash mismatch)"

case "$ACTION" in
  issue)
    case "$TYPE" in hub_client|doc_signing) ;; *) refuse "certificate type '$TYPE' not allowed by policy";; esac
    CN=$(openssl req -in "$TARGET" -noout -subject | sed 's/.*CN *= *//')
    case "$TYPE:$CN" in
      hub_client:*.jatrapath.test) ;;
      doc_signing:*"(Finance Officer)") ;;
      *) refuse "name '$CN' not allowed for $TYPE by policy";;
    esac
    OUT="${TARGET%.csr}.crt"
    DAYS=365; [ "$TYPE" = doc_signing ] && DAYS=730
    openssl ca -config ca/openssl-ca.cnf -name issuing -extensions "$TYPE" -days "$DAYS" \
      -in "$TARGET" -out "$OUT" -batch -notext || refuse "openssl ca failed"
    SERIAL=$(openssl x509 -in "$OUT" -noout -serial | cut -d= -f2)
    echo "ISSUED: $OUT (serial $SERIAL)"
    log "ISSUED req=$REQ type=$TYPE cn=\"$CN\" serial=$SERIAL approvers=\"$(echo $APPROVERS)\"" ;;
  revoke)
    openssl ca -config ca/openssl-ca.cnf -name issuing -revoke "$TARGET" -crl_reason keyCompromise || refuse "revoke failed"
    echo "REVOKED: $TARGET - now run Step 25 to publish the new CRL"
    log "REVOKED req=$REQ target=$TARGET approvers=\"$(echo $APPROVERS)\"" ;;
  *) refuse "unknown action '$ACTION'";;
esac