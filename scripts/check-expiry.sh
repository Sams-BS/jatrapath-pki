#!/usr/bin/env bash
DAYS=${1:-30}
LIMIT=$((DAYS * 86400))
echo "Certificate expiry check - $(date '+%Y-%m-%d %H:%M') - warning window: $DAYS days"
for cert in ca/root/root.crt ca/issuing/issuing.crt certs/server/server.crt certs/hubs/*.crt; do
  end=$(openssl x509 -in "$cert" -noout -enddate | cut -d= -f2)
  if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null; then
    echo "EXPIRED  $cert (ended $end)"
  elif ! openssl x509 -in "$cert" -noout -checkend "$LIMIT" >/dev/null; then
    echo "WARNING  $cert expires soon ($end) - renew it now"
  else
    echo "OK       $cert (valid until $end)"
  fi
done
for crl in ca/issuing/issuing.crl ca/root/root.crl; do
  [ -f "$crl" ] || continue
  next=$(openssl crl -in "$crl" -noout -nextupdate | cut -d= -f2)
  if [ $(( $(date -d "$next" +%s) - $(date +%s) )) -lt $((2 * 86400)) ]; then
    echo "WARNING  $crl must be regenerated before $next"
  else
    echo "OK       $crl (next update $next)"
  fi
done