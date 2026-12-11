#!/usr/bin/env bash
# Demo video helper. Shows each step with its test ID, runs it, then waits.
# Press Enter to go to the next step.
# Run from ~/jatrapath-pki:   ./scripts/demo.sh        (all parts)
#                             ./scripts/demo.sh 5      (start at part 5)
# It never prints a private key or a passphrase.

cd "$(dirname "$0")/.." || exit 1
T=$'\e[1;36m'; C=$'\e[0;33m'; N=$'\e[0m'
PH=".venv/bin/pyhanko sign validate --trust ca/root/root.crt --trust-replace --other-certs ca/issuing/issuing.crt"

part() { clear; echo "${T}==================  PART $1: $2  ==================${N}"; }
step() {  # step "ID - what it shows" 'command'
  local D=${2//\$PH/pyhanko sign validate --trust ca/root/root.crt --other-certs ca/issuing/issuing.crt}
  if [[ $2 =~ ^up\ \"(.*)\"$ ]]; then
    D="docker compose exec -T client curl -s --cacert /lab/root.crt ${BASH_REMATCH[1]} https://upload.jatrapath.test/upload"
  fi
  echo; echo "${T}>>> $1${N}"; echo "${C}\$ $D${N}"
  eval "$2"
  echo; read -rs _
}
browser() { echo; echo "${T}>>> NOW SWITCH TO THE LAB BROWSER: $1${N}"; read -rs _; }

p1() { part 1 "The lab and how it is isolated"
  step "Lab - all containers running on one laptop" 'docker compose ps --format "table {{.Service}}\t{{.Status}}"'
  step "Lab - our networks are internal (no internet)" 'for n in $(docker network ls --format "{{.Name}}" | grep -E "labnet|appnet"); do docker network inspect "$n" --format "{{.Name}}   internal={{.Internal}}"; done'
  step "Lab - the hub PC cannot reach the internet" 'docker compose exec -T client curl -sS -m 5 https://example.com'
  browser "Diagrams page, click D3 Lab setup"
}
p2() { part 2 "Certificate chain, root CA offline"
  step "E-01 - Issuing CA is signed by our Root CA" 'openssl verify -CAfile ca/root/root.crt ca/issuing/issuing.crt'
  step "E-01 - who is who in the chain" 'openssl x509 -in ca/issuing/issuing.crt -noout -subject -issuer'
  step "E-02 - portal certificate is valid for portal.jatrapath.test" 'openssl verify -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt -purpose sslserver -verify_hostname portal.jatrapath.test certs/server/server.crt'
  step "Root offline - web server holds only its own key, no CA key" 'docker compose exec -T server ls /etc/nginx/certs'
  step "E-41 - website container sees zero private keys" "docker compose exec -T web sh -c 'find /lab /app -type f -name \"*.key\" | wc -l'"
  browser "Certificates page"
}
p3() { part 3 "Portal over HTTPS"
  step "E-04 - TLS 1.3 and the certificate the portal shows" 'docker compose exec -T client curl -sv --cacert /lab/root.crt https://portal.jatrapath.test -o /dev/null 2>&1 | grep -E "SSL connection|subject:|issuer:|expire date|verify ok"'
  step "E-05a / E-05b - HTTP goes to HTTPS, HSTS is sent" 'docker compose exec -T client curl -sI http://portal.jatrapath.test | grep -iE "^HTTP|^location"; docker compose exec -T client curl -sI --cacert /lab/root.crt https://portal.jatrapath.test | grep -iE "^HTTP|strict"'
  step "E-06 - a client that does not trust our root gets an error" 'docker compose exec -T client curl -sS https://portal.jatrapath.test'
  browser "Home page (TLS box), then the padlock"
}
p4() { part 4 "Old versions and weak ciphers refused"
  step "E-20 - TLS 1.0 refused" 'docker compose exec -T client openssl s_client -connect portal.jatrapath.test:443 -servername portal.jatrapath.test -tls1 -cipher DEFAULT:@SECLEVEL=0 </dev/null 2>&1 | grep -iE "alert|Cipher is" | head -3'
  step "E-21 - TLS 1.1 refused" 'docker compose exec -T client openssl s_client -connect portal.jatrapath.test:443 -servername portal.jatrapath.test -tls1_1 -cipher DEFAULT:@SECLEVEL=0 </dev/null 2>&1 | grep -iE "alert|Cipher is" | head -3'
  step "E-22 - cipher without forward secrecy refused" 'docker compose exec -T client openssl s_client -connect portal.jatrapath.test:443 -servername portal.jatrapath.test -tls1_2 -cipher AES128-SHA </dev/null 2>&1 | grep -iE "alert|failure|Cipher is" | head -3'
  step "E-25 - testssl.sh scan result" 'grep -E "SSLv|TLS 1" evidence/testssl-portal.txt'
}
up() { docker compose exec -T client curl -s --cacert /lab/root.crt $1 https://upload.jatrapath.test/upload | grep -iE "title|ACCEPTED|REFUSED"; }
p5() { part 5 "Hub uploads with client certificates"
  step "E-08 - Chattogram hub, valid certificate: ACCEPTED" 'up "--cert /lab/hubs/hub-ctg.crt --key /lab/hubs/private/hub-ctg.key"'
  step "E-09 - no certificate: REFUSED" 'up ""'
  step "E-10 - certificate from a fake CA: REFUSED" 'up "--cert /lab/rogue/rogue-hub.crt --key /lab/rogue/private/rogue-hub.key"'
  step "E-13 - expired certificate: REFUSED" 'up "--cert /lab/hubs/hub-old.crt --key /lab/hubs/private/hub-old.key"'
  step "E-14 - revoked certificate (Khulna): REFUSED" 'up "--cert /lab/hubs/hub-khl.crt --key /lab/hubs/private/hub-khl.key"'
  step "E-15 - every refusal is logged with the reason" 'tail -5 logs/upload.log | sed -E "s/ issuer=.*//"'
  browser "Hub uploads page"
}
p6() { part 6 "Revoking a certificate"
  step "E-35 - the revoke request, signed off by two IT officers" 'cat approvals/REQ-005-revoke-raj.txt'
  step "E-35 - the CA tool logged the revoke" 'grep -i raj logs/issuance.log'
  step "E-35 - Rajshahi hub serial number" 'openssl x509 -in certs/hubs/hub-raj.crt -noout -serial'
  step "E-35 - that serial is now in the revocation list (CRL)" 'openssl crl -in ca/issuing/issuing.crl -noout -text | grep -A1 "Serial Number"'
  step "E-35 - Rajshahi hub tries to upload: REFUSED" 'up "--cert /lab/hubs/hub-raj.crt --key /lab/hubs/private/hub-raj.key"'
}
p7() { part 7 "Expiry warning"
  if openssl x509 -in certs/hubs/hub-syl.crt -noout -checkend 0 >/dev/null; then
    step "E-16 - expiry check (Sylhet hub warns)" './scripts/check-expiry.sh'
  else
    step "E-16 - expiry check with a 90-day warning window" './scripts/check-expiry.sh 90'
  fi
}
p8() { part 8 "Signed payment statements"
  python3 -m http.server 8080 --bind 127.0.0.1 --directory ca/issuing >/dev/null 2>&1 &
  CRLSRV=$!; sleep 1
  step "E-17 - genuine statement: INTACT:TRUSTED" '$PH statements/JC-2026-0001-signed.pdf'
  step "E-18 - edited (forged) statement: INVALID" '$PH statements/JC-2026-0001-forged.pdf'
  step "E-19 - statement signed by Karim (revoked): REVOKED" '$PH statements/JC-2026-0002-karim.pdf'
  kill $CRLSRV 2>/dev/null
  browser "Merchants page, click Check on the 3 PDFs (E-38, E-39, E-40)"
}
p9() { part 9 "AI-driven threat: fake urgent call from the MD"
  step "E-29 - the request: urgent, only one approver" 'cat approvals/REQ-003-urgent-call.txt'
  step "E-29 - CA tool refuses it with an ALERT" './scripts/ca-request.sh approvals/REQ-003-urgent-call.txt'
  step "E-29b - the hub certificate is still fine" 'openssl verify -CAfile ca/root/root.crt -untrusted ca/issuing/issuing.crt -purpose sslclient certs/hubs/hub-ctg.crt'
}
p10() { part 10 "All tests and remaining risks"
  step "E-32 - latest full test run" 'F=$(ls -t evidence/test-run-*.txt | head -1); head -1 "$F"; tail -1 "$F"'
  browser "Security tests page"
  echo; echo "${T}Remaining risks:${N} unsigned approval forms | no hardware key storage | no timestamps"
  echo "                 CRL must be renewed weekly | old Sylhet PC (TLS 1.0) still needs a fix"
  echo; echo "${T}END OF DEMO${N}"
}

START=${1:-1}
for i in $(seq "$START" 10); do "p$i"; done
