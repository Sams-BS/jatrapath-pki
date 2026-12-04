#!/usr/bin/env bash
# Runs every Jatrapath lab test and prints PASS or FAIL for each.
# Usage (from ~/jatrapath-pki):   ./scripts/run-all-tests.sh
# Add --scan to also run the testssl.sh scan (takes about 1 minute).
# The website (Security tests page) shows the newest result file from evidence/.

cd "$(dirname "$0")/.." || exit 1
PASS=0; FAIL=0
LOG="evidence/test-run-$(date +%Y%m%d-%H%M).txt"
mkdir -p evidence

result() {  # result ID "description" "text to look for" "actual output"
  if grep -qiE -- "$3" <<<"$4"; then
    echo "PASS  $1  $2"; PASS=$((PASS+1))
  else
    echo "FAIL  $1  $2"; echo "      expected: $3"; echo "      got: $(head -c 200 <<<"$4")"; FAIL=$((FAIL+1))
  fi
}

run()   { docker compose exec -T client sh -c "$1" 2>&1; }
code_of() { run "curl -s -o /dev/null -w '%{http_code}' --cacert /lab/root.crt $1 https://upload.jatrapath.test/upload"; }
tls()   { run "openssl s_client -connect portal.jatrapath.test:443 -servername portal.jatrapath.test $1 </dev/null"; }

{
echo "Jatrapath lab test run - $(date '+%Y-%m-%d %H:%M')"
echo "Starting the lab..."
docker compose up -d >/dev/null 2>&1; sleep 3
echo

echo "--- Chain and trust (R4) ---"
result E-01 "Issuing CA chains to the root"            "issuing.crt: OK" \
  "$(openssl verify -CAfile ca/root/root.crt ca/issuing/issuing.crt 2>&1)"
result E-02 "Server certificate valid for portal"      "server.crt: OK" \
  "$(openssl verify -purpose sslserver -verify_hostname portal.jatrapath.test -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt certs/server/server.crt 2>&1)"
result E-06 "Untrusted chain is refused"               "unable to get local issuer" \
  "$(run 'curl -sS https://portal.jatrapath.test')"
result E-26 "Hostname mismatch is refused"             "subject name|does not match|no alternative" \
  "$(run 'curl -sS --cacert /lab/root.crt --connect-to wrong.jatrapath.test:443:portal.jatrapath.test:443 https://wrong.jatrapath.test')"

result E-33 "Hub (client) cert refused as a server cert" "unsuitable certificate purpose" \
  "$(openssl verify -purpose sslserver -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt certs/hubs/hub-ctg.crt 2>&1)"

echo "--- HTTPS portal (R5) ---"
result E-03 "Portal page loads over HTTPS"             "Jatrapath Courier - Customer Portal" \
  "$(run 'curl -sS --cacert /lab/root.crt https://portal.jatrapath.test')"
result E-04 "TLS 1.3 is used"                          "SSL connection using TLSv1.3" \
  "$(run 'curl -sv --cacert /lab/root.crt https://portal.jatrapath.test -o /dev/null')"
result E-05a "HTTP redirects to HTTPS"                 "301" \
  "$(run 'curl -sI http://portal.jatrapath.test')"
result E-05b "HSTS header is sent"                     "Strict-Transport-Security" \
  "$(run 'curl -sI --cacert /lab/root.crt https://portal.jatrapath.test')"
if run 'which tcpdump' | grep -q tcpdump; then
  result E-34 "Sniffer sees no readable page text in HTTPS" "ENCRYPTED" \
    "$(run "timeout 6 tcpdump -i any -A -s0 -c 40 tcp port 443 2>/dev/null > /tmp/cap.txt & sleep 2; curl -s --cacert /lab/root.crt https://portal.jatrapath.test >/dev/null; sleep 2; if ! grep -q 'IP' /tmp/cap.txt; then echo NOTHING-CAPTURED; elif grep -q 'Track a parcel' /tmp/cap.txt; then echo READABLE; else echo ENCRYPTED; fi")"
else
  echo "SKIP  E-34  (rebuild the client first: docker compose build client)"
fi

echo "--- Hub uploads with mutual TLS (R6, R7) ---"
result E-07 "Hub certificate valid for client use"     "hub-ctg.crt: OK" \
  "$(openssl verify -purpose sslclient -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt certs/hubs/hub-ctg.crt 2>&1)"
result E-08 "Valid hub certificate: accepted"          "^200$" "$(code_of '--cert /lab/hubs/hub-ctg.crt --key /lab/hubs/private/hub-ctg.key')"
result E-09 "No certificate: refused"                  "^403$" "$(code_of '')"
result E-10 "Rogue CA certificate: refused"            "^400$" "$(code_of '--cert /lab/rogue/rogue-hub.crt --key /lab/rogue/private/rogue-hub.key')"
result E-11 "Wrong type (server cert): refused"        "^400$" "$(code_of '--cert /lab/server/server.crt --key /lab/server/private/server.key')"
result E-13 "Expired certificate: refused"             "^400$" "$(code_of '--cert /lab/hubs/hub-old.crt --key /lab/hubs/private/hub-old.key')"
result E-14 "Revoked certificate: refused"             "^400$" "$(code_of '--cert /lab/hubs/hub-khl.crt --key /lab/hubs/private/hub-khl.key')"
result E-15 "Refusals logged with reasons"             "certificate revoked" "$(tail -20 logs/upload.log 2>&1)"
result E-16 "Expiry warning is raised"                 "WARNING" "$(./scripts/check-expiry.sh 2>&1)"

echo "--- Signed PDF statements (R8) ---"
if [ -x .venv/bin/pyhanko ]; then
  python3 -m http.server 8080 --bind 127.0.0.1 --directory ca/issuing >/dev/null 2>&1 &
  CRLSRV=$!; sleep 1
  V=".venv/bin/pyhanko sign validate --trust ca/root/root.crt --trust-replace --other-certs ca/issuing/issuing.crt"
  result E-17 "Genuine statement verifies"             "INTACT:TRUSTED" "$($V statements/JC-2026-0001-signed.pdf 2>&1)"
  result E-18 "Forged statement fails"                 "INVALID" "$($V statements/JC-2026-0001-forged.pdf 2>&1)"
  result E-19 "Revoked signer is flagged"              "REVOKED" "$($V statements/JC-2026-0002-karim.pdf 2>&1)"
  kill $CRLSRV 2>/dev/null
else
  echo "SKIP  E-17..E-19  (.venv not found - run Step 30 first)"
fi

echo "--- Website: document checker, uploads, keys (R6, R8, R9) ---"
check_doc() { run "curl -s --cacert /lab/root.crt -F document=@/lab/statements/$1 https://portal.jatrapath.test/verify"; }
result E-38 "Website: genuine statement shows GENUINE"   "GENUINE - signed by Jatrapath"   "$(check_doc JC-2026-0001-signed.pdf)"
result E-39 "Website: forged statement shows FORGED"     "FORGED / EDITED"                 "$(check_doc JC-2026-0001-forged.pdf)"
result E-40 "Website: revoked signer is flagged"         "SIGNER REVOKED"                  "$(check_doc JC-2026-0002-karim.pdf)"
result E-41 "Website container sees no private key"      "^0$" \
  "$(docker compose exec -T web sh -c 'find /lab /app -type f \( -name "*.key" -o -path "*/private/*" \) | wc -l' 2>&1)"
upload() { run "echo 'parcel,status' > /tmp/day.csv; curl -s --cacert /lab/root.crt --cert /lab/hubs/$1.crt --key /lab/hubs/private/$1.key -F file=@/tmp/day.csv https://upload.jatrapath.test/upload"; }
BEFORE=$(find hub-inbox -type f 2>/dev/null | wc -l); upload hub-khl >/dev/null; AFTER=$(find hub-inbox -type f 2>/dev/null | wc -l)
result E-42 "Refused upload (revoked hub) stores nothing" "NOTHING-STORED" "$([ "$BEFORE" = "$AFTER" ] && echo NOTHING-STORED || echo "STORED $BEFORE -> $AFTER")"
OUT=$(upload hub-ctg); AFTER2=$(find hub-inbox -type f 2>/dev/null | wc -l)
result E-43 "Accepted upload (valid hub) is stored"     "ACCEPTED: stored" "$OUT (files: $AFTER -> $AFTER2)"
PAGES="/ /merchant /verify /hubs /certificates /tests /how-it-works /portals /portal/hub /diagrams /evidence /test-table /report"
CODES=$(run "for p in $PAGES; do curl -s -o /dev/null -w '%{http_code} ' --cacert /lab/root.crt https://portal.jatrapath.test\$p; done")
NOT_OK=$(echo "$CODES" | tr ' ' '\n' | grep -v '^200$' | grep -c . || true)
result E-44 "Every website page opens (13 pages)"       "pages not OK: 0" "pages not OK: $NOT_OK (codes: $CODES)"

echo "--- Downgrade (R5) ---"
result E-20 "TLS 1.0 refused"                          "alert protocol version" "$(tls '-tls1 -cipher DEFAULT:@SECLEVEL=0')"
result E-21 "TLS 1.1 refused"                          "alert protocol version" "$(tls '-tls1_1 -cipher DEFAULT:@SECLEVEL=0')"
result E-22 "Cipher without forward secrecy refused"  "handshake failure" "$(tls '-tls1_2 -cipher AES128-SHA')"
result E-23 "Old CBC cipher refused"                   "handshake failure" "$(tls '-tls1_2 -cipher ECDHE-ECDSA-AES128-SHA')"
result E-24 "Strong TLS 1.2 still works"               "Verify return code: 0" "$(tls '-tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -CAfile /lab/root.crt')"

echo "--- Issuance control and AI-driven threat (R4, R13) ---"
result E-27 "Issuance with one approver: refused"     "REFUSED: needs 2 different approvers" "$(./scripts/ca-request.sh approvals/REQ-001-one-approver.txt 2>&1)"
result E-28 "Out-of-policy name: refused"             "REFUSED: name .* not allowed"          "$(./scripts/ca-request.sh approvals/REQ-002-out-of-policy.txt 2>&1)"
result E-29 "Urgent unverified revoke (AI call): refused" "ALERT: refused CA request"      "$(./scripts/ca-request.sh approvals/REQ-003-urgent-call.txt 2>&1)"
result E-29b "Hub certificate still valid after it"   "hub-ctg.crt: OK" \
  "$(openssl verify -purpose sslclient -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt certs/hubs/hub-ctg.crt 2>&1)"

echo "--- Key protection (R9) ---"
if git rev-parse --git-dir >/dev/null 2>&1; then
  # Fails if Git tracks a file NAMED like a key, or a file CONTAINING a private key
  FOUND=$( { git ls-files | grep -E '\.(key|p12)$|(^|/)private/'; git grep -lE -- '-----BEGIN [A-Z ]*PRIVATE KEY-----'; } 2>/dev/null | sort -u | head -3)
  result E-37 "No private key is tracked by Git" "NO-KEYS-IN-GIT" "${FOUND:+KEY FOUND: $FOUND}${FOUND:-NO-KEYS-IN-GIT}"
else
  echo "SKIP  E-37  (this folder is not a Git repository)"
fi

if [ "$1" = "--scan" ]; then
  echo "--- TLS scan (R5) ---"
  NET=$(docker network ls --format '{{.Name}}' | grep labnet | head -1)
  SCAN=$(docker run --rm --network "$NET" drwetter/testssl.sh:3.2 --quiet --color 0 -p https://portal.jatrapath.test 2>&1)
  echo "$SCAN" > evidence/testssl-portal.txt
  result E-25 "Scan: TLS 1.0 not offered"              "TLS 1 +not offered" "$SCAN"
fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
} | tee "$LOG"
echo "(Saved to $LOG)"
