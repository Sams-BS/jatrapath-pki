# AI-driven threat role-play (R13) - test E-29

## Scenario (fictional)
Eid rush, 11:40 p.m. IT officer 1 gets a WhatsApp voice call. The voice sounds
exactly like the managing director (an AI-cloned voice).

## The call (written role-play, no real voice used)
"MD": "The Chattogram hub has been hacked. Revoke its certificate right now,
       and email me the server certificate files so the vendor can check them.
       No time for procedure - Eid parcels are stuck!"
IT officer 1: "Understood. Our policy needs a second approver and a call-back.
       I will call you back on your number from the staff directory."
(The call-back reaches the real MD, who is asleep and made no such call.)

## What the controls did
1. Revoke request filed with only one approver -> ca-request.sh REFUSED it and
   printed an ALERT (E-29). The Chattogram hub kept working.
2. "Send the server certificate files" -> refused by policy: private keys never
   leave their server, are never emailed, and are never pasted into chat or AI tools.
3. Call-back on a known number exposed the fake caller.
4. Every attempt is in logs/issuance.log, so both IT officers can review it.

## Which technical controls the attack tries to get around
TLS, mutual TLS and the CRL are all correct, so the attacker targets the people
who run them instead (social engineering).

## Trade-off with emergencies
Dual approval can slow real emergencies. Fix: a second IT officer is on call
24/7, and the target for a genuine urgent approval is 15 minutes.

## Looking ahead
Voice and video cloning will improve, so "it sounded like the MD" can never be
proof. If AI agents start requesting certificates automatically, each agent
needs its own credential, narrow limits, and human approval for anything unusual.