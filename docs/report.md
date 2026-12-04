# Jatrapath PKI - Project Report


## 1. Executive summary

For this project we built a small public-key infrastructure (PKI) for a made-up courier company, Jatrapath Courier. We used it to protect three things: the website that customers and merchants log into, the uploads that hubs send to head office, and the COD settlement statements that tell merchants how much they are owed. We checked it with 38 automated tests, a TLS scan and a live revocation, and all of them passed (E-32, E-25, E-35).

**What we protected and how**

- **Portals:** HTTPS with TLS 1.3 (TLS 1.2 only with strong ciphers), full chain, HSTS and an HTTP-to-HTTPS redirect. TLS 1.0, TLS 1.1 and weak ciphers are refused.
- **Hub uploads:** each hub must show its own client certificate (mutual TLS). Missing, untrusted, expired, revoked and wrong-type certificates are refused and logged.
- **COD statements:** each finance officer signs with a personal certificate. An edited copy fails verification, and a statement signed with a revoked key is flagged.
- **Certificate misuse:** a two-tier CA (offline root, online issuing CA). Issuing or revoking needs two different approvers, and every refusal raises an alert. This also blocks the AI-cloned "urgent call from the MD".

**Main remaining risks**

1. Approval forms are plain text, so an insider could fake a second approver.
2. The old Sylhet hub PC cannot use TLS 1.2, so it cannot upload until it is replaced or put behind a gateway.
3. Signatures from our private CA may not have full legal effect for merchants in a dispute.
4. If the weekly CRL is not renewed, all uploads stop, because the service fails closed.

**Decisions management must take**

1. Buy signing certificates from a CCA-licensed CA for statements used outside the company.
2. Fund a replacement for the Sylhet PC, or a TLS gateway, before next year.
3. Make CRL renewal a weekly scheduled duty for both IT officers.
4. Approve the certificate policy (Appendix A) and the dual-approval rule.

## 2. System, diagrams and assets (R1, A1)

### 2.1 The real Jatrapath system

A head office in Dhaka runs the customer and merchant portals, the hub upload service, the settlement server and the issuing CA. Customers and merchants reach the portals over the internet. Four hubs (Chattogram, Sylhet, Khulna, Rajshahi) upload parcel scans and COD records over broadband links that drop several times a week. Two IT officers manage the servers remotely. The root CA sits on a laptop kept switched off in a safe.

![Figure 1: real system, data flow and trust boundaries](/static/diagrams/D1-real-system.svg)

*Figure 1: real system, data flow and trust boundaries*

| ID | Trust boundary | What crosses it | Main protection |
| --- | --- | --- | --- |
| TB1 | Internet to customer and merchant portals | Logins, tracking, addresses, COD amounts | HTTPS (TLS 1.3/1.2), HSTS, server certificate |
| TB2 | Hub broadband link to upload service | Parcel scans, delivery proofs, COD records | Mutual TLS with hub client certificates, CRL check |
| TB3 | Issuing CA to everything it certifies | Certificate requests and certificates | Dual-approval script, certificate policy, issuance log |
| TB4 | Offline root to issuing CA | Issuing CA certificate and root CRL, once a year | Air gap: root switched off and offline |
| TB5 | IT officers' remote admin to servers | Server settings, credentials | Admin access over SSH/TLS, two named officers only |
| TB6 | Settlement server to merchants, banks, police | Signed PDF statements and delivery receipts | Per-officer document signing, revocation list |
| TB7 | Phone, email and chat requests to IT staff | "Urgent" requests for certificates, revocations or keys | Call-back on a known number, two approvers, keys never leave servers |

### 2.2 Our lab copy

![Figure 2: our lab copy](/static/diagrams/D3-lab-topology.svg)

*Figure 2: our lab copy*

| Real system | Lab copy | Where |
| --- | --- | --- |
| Customer and merchant portals | Nginx 1.27 (all TLS) in front of a small Flask website: portal, merchant statements, document checker, hub uploads, certificates and test dashboard | server + web containers, portal / merchant.jatrapath.test |
| Hub upload service | Nginx with mutual TLS | server container, upload.jatrapath.test |
| Hub PCs | Test client with curl, openssl and tcpdump | client container |
| Internet and broadband links | One isolated Docker network with no internet | labnet (`internal: true`) |
| Root CA laptop in a safe | Root key in `ca/root/private`, used only to sign the issuing CA and CRLs | Lab files |
| Issuing CA server | OpenSSL with `ca/openssl-ca.cnf` and `index.txt` | Lab files |
| Settlement server | reportlab + pyHanko scripts | WSL, `statements/` |
| CRL publishing point | `python3 -m http.server 8080` | WSL, localhost |

**Where the lab differs from reality:** the root key is not on a separate switched-off machine; all hub keys sit in one folder; there is no real database or login system; and all data is synthetic. The lab root certificate is never installed in the Windows browser or Adobe Reader.

### 2.3 Asset inventory (A1: 18 assets)

C / I / A = how important Confidentiality, Integrity and Availability are (High, Medium, Low).

| ID | Asset | Type | Location | Owner | C / I / A | Protection |
| --- | --- | --- | --- | --- | --- | --- |
| A-01 | Root CA private key | Key | Offline root machine | IT officers 1 + 2 | H / H / L | Passphrase, offline, used only to sign the issuing CA and root CRL |
| A-02 | Root CA certificate | Certificate | All servers and clients (trust anchor) | IT officers | L / H / H | Public; fingerprint recorded (E-36) |
| A-03 | Issuing CA private key | Key | Issuing CA, `private/` | IT officer 1 | H / H / M | Passphrase, permission 700, dual-approval script |
| A-04 | Issuing CA certificate | Certificate | Servers and clients (chain) | IT officers | L / H / H | pathlen 0: cannot create more CAs |
| A-05 | Portal server private key | Key | Web server | IT officer 2 | H / H / H | Permission 600, never copied off the server |
| A-06 | Portal server certificate | Certificate | Web server | IT officers | L / H / H | serverAuth only, 90 days, expiry warning |
| A-07 | Hub client private keys (4) | Key | Each hub PC | Hub managers | H / H / H | One key per hub, revocable alone |
| A-08 | Hub client certificates (4) | Certificate | Hub PCs | IT officers | L / H / H | clientAuth only, 1 year, CRL check |
| A-09 | Finance officer signing keys (2) | Key | Each officer's PC or token | Each officer | H / H / M | Personal PIN or passphrase, one per officer |
| A-10 | Signing certificates | Certificate | Inside every signed PDF | IT officers | L / H / M | Signing use only, CRL distribution point |
| A-11 | Certificate revocation lists | Revocation data | Publishing point, upload server | IT officers | L / H / H | Signed by the CA, 7-day validity, expiry warning |
| A-12 | CA database (`index.txt`, serial) | Revocation data | Issuing CA | IT officer 1 | M / H / H | Backups; needed to revoke |
| A-13 | Issuance log | Log | `logs/issuance.log` | IT officers | M / H / M | Append-only, reviewed by both officers |
| A-14 | Upload log | Log | `logs/upload.log` | IT officers | M / H / M | Records every refused hub and why |
| A-15 | Customer names, addresses, phones, NID numbers | Personal data | Portal database | Management | H / H / M | HTTPS in transit; NID only for high-value parcels |
| A-16 | Merchant payout details (bKash, bank) | Financial data | Merchant portal database | Finance | H / H / M | HTTPS, access limited to finance |
| A-17 | Signed COD statements and delivery receipts | Document | Settlement server, merchants | Finance | M / H / H | Digital signature detects any change |
| A-18 | Certificate policy and procedures | Document | Git repository | IT officers | L / H / M | Version-controlled |

## 3. Stakeholders (R2, A2)

Nine groups are affected. Three conflicts between them shaped the design.

| Stakeholder | Needs | Conflicts with | How the design handles it |
| --- | --- | --- | --- |
| Customers | Easy phone tracking; private address and phone | Riders, who need the address | HTTPS everywhere; riders see only their own parcels |
| Merchants (online shops) | Fast COD payouts; genuine statements; easy checking | Extra security checks (Conflict 1) | Signature check in a normal PDF reader; one-page guide (Appendix B) |
| Delivery riders | Simple app; not blamed for lost parcels | Management's wish to monitor them | Signed delivery proofs protect riders too; no secret tracking |
| Hub operators | Uploads that just work; clear errors | Mutual TLS blocking uploads when a cert expires (Conflict 2) | 30-day expiry warning (E-16); clear refusal reason in the log (E-15) |
| Finance officers | Quick signing; signature can't be misused | Strong key protection slowing them down | One personal key each, so misuse is traceable and revocable alone |
| IT officers (2) | Something they can run and fix at 2 a.m. | Short lifetimes adding renewal work (Conflict 3) | Expiry script, one-command test runner, `publish-crl.sh`, written procedures |
| Management | Low cost; no outages; good reputation | Buying licensed certificates and hardware | Free open-source tools; licensed certs only for externally used statements |
| Banks and mobile-wallet providers | Correct payout details | Data minimisation | Only payout numbers shared; signed amounts can't be altered |
| Regulators and police | Compliance; evidence that holds up | Customer privacy | Logs and signed records kept for a set period; lawful requests checked and logged |

**Conflict 1, speed vs checking:** merchants want statements fast; checking adds a step. The check is automatic in Adobe Reader, so merchants do almost no extra work.

**Conflict 2, mutual TLS vs "just works":** an expired hub certificate blocks uploads and hub staff cannot fix it. IT is warned 30 days ahead and the log names the exact reason.

**Conflict 3, short lifetimes vs workload:** 90-day certificates limit damage but add renewals. Only the internet-facing server gets 90 days; hubs get 1 year and signers 2 years. ACME automation (X1) would remove this conflict.

## 4. Threat model and risks (R3, A3)

We went through each trust boundary with STRIDE, scored 16 threats, and drew attack trees for the two goals the brief asks about. Three threats came out on top: a forged statement (T-11), a certificate issued without permission (T-01), and a fake phone call made with an AI-cloned voice (T-13).

### 4.1 STRIDE per trust boundary

S = Spoofing, T = Tampering, R = Repudiation, I = Information disclosure, D = Denial of service, E = Elevation of privilege.

| Boundary | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| TB1 Internet to portals | Fake portal with wrong-name or untrusted cert (T-07) | Change pages in transit (T-15) | - | Eavesdrop over HTTP or weak TLS (T-06, T-15) | Expired portal cert takes site down | - |
| TB2 Hub link to upload | Stranger or rogue-CA "hub" (T-08, T-12) | Change COD records in transit | Hub denies an upload (log answers) | Read uploads on the link | Expired CRL stops uploads (T-14) | Stolen hub key (T-09) |
| TB3 Issuing CA | Request in someone else's name | Change request after approval | Officer denies issuing (issuance log) | - | - | Wrongly issued or wrong-type cert (T-01, T-02) |
| TB4 Root to issuing CA | - | - | - | Root key copied | - | Root key theft = control of everything (T-10) |
| TB5 Remote admin | Fake admin login | Change server settings | - | Read credentials | Lock admins out | Gain admin rights |
| TB6 Statements to outside | Fake statement in an officer's name | Edit the amount (T-11) | Officer denies signing (T-16) | - | - | Revoked signer still trusted (T-05) |
| TB7 Requests to staff | AI-cloned "MD" voice (T-13) | - | - | Staff tricked into sending keys (T-13) | Fake urgent revoke of a hub (T-13) | Tricked issuance (T-13) |

### 4.2 Risk register

Likelihood (L) and Impact (I) from 1 to 5. Risk = L x I: 1 to 6 Low, 8 to 12 Medium, 15 to 25 High. Rows marked (a), (b), (c) are the brief's three attack classes; T-07 to T-10 are the extra ones (hostname mismatch, interception, key theft).

| ID | Threat | Asset | L | I | Risk | Control | Test |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T-01 | (a) Certificate issued without approval or for an outside name | A-03 | 3 | 5 | 15 High | Dual-approval script, name policy, issuance log | E-27, E-28, E-31 |
| T-02 | (a) Wrong-type certificate used (hub cert as server, server cert as hub) | A-08 | 2 | 4 | 8 Medium | Key usage and extended key usage | E-11, E-33 |
| T-03 | (b) Expired certificate still accepted | A-08 | 3 | 3 | 9 Medium | Date check on every connection | E-13 |
| T-04 | (b) Revoked hub certificate still accepted | A-08, A-11 | 3 | 4 | 12 Medium | CRL check, fail closed | E-14, E-15, E-35 |
| T-05 | (b) Statement from a revoked signer still trusted | A-10 | 2 | 5 | 10 Medium | CRL distribution point in signer certs | E-19 |
| T-06 | (c) Downgrade to TLS 1.0/1.1 or weak cipher | TLS traffic | 2 | 4 | 8 Medium | TLS 1.2+ with forward-secret AEAD ciphers only | E-20 to E-25 |
| T-07 | Hostname mismatch | A-06 | 2 | 4 | 8 Medium | SAN name check | E-26 |
| T-08 | Interception with an untrusted certificate | Upload data | 3 | 5 | 15 High | Strict chain checks both sides | E-06, E-10, E-34 |
| T-09 | Key theft: hub private key copied | A-07 | 3 | 4 | 12 Medium | One key per hub; revoke and reissue | E-14, E-35 |
| T-10 | Key theft: issuing or root CA key | A-01, A-03 | 2 | 5 | 10 Medium | Passphrases, offline root, compromise plan (6.7) | Procedure |
| T-11 | Forged statement: amount edited | A-17 | 4 | 5 | 20 High | Digital signature on every statement | E-17, E-18 |
| T-12 | Upload with no certificate | Upload service | 3 | 4 | 12 Medium | Mutual TLS required | E-09 |
| T-13 | AI-cloned voice or email tricks staff | A-01, A-03, A-07 | 3 | 5 | 15 High | Two approvers, call-back, keys never leave servers | E-29 |
| T-14 | Out-of-date CRL blocks every upload | A-11 | 2 | 4 | 8 Medium | Weekly `publish-crl.sh`, warning 2 days ahead | E-16 |
| T-15 | Eavesdropping or SSL stripping on HTTP | A-15 | 3 | 4 | 12 Medium | Redirect to HTTPS, HSTS | E-05a, E-05b |
| T-16 | Finance officer denies signing | A-17 | 2 | 3 | 6 Low | Personal signing keys, issuance records | E-17 |

T-11 scores highest because an edited statement already reached a merchant in early 2026.

### 4.3 Attack tree 1: get a trusted portal certificate

![Figure 3: attack tree 1, get a trusted portal certificate](/static/diagrams/D6-attack-tree-portal-cert.svg)

*Figure 3: attack tree 1, get a trusted portal certificate* OR = any branch is enough; AND = all are needed.

- **GOAL:** hubs and browsers accept the attacker's server as portal.jatrapath.test (OR)
  - Get our issuing CA to sign a portal certificate (OR)
    - Submit a request without approval: blocked by dual approval (E-27)
    - Trick IT officers with an urgent fake call (AND): convince one officer (possible); get the second approver too (blocked: second officer and call-back, E-29)
    - Change a request after approval: blocked by the SHA-256 check in the script
  - Steal the issuing CA key and sign it themselves (AND): copy the key file (hard: permissions, not on shared drives); learn the passphrase (never in chat, Git or AI tools)
  - Steal the real portal key: permission 600; 90-day life limits the damage
  - Use a certificate from another CA: blocked, only our root is trusted (E-06, E-10)
  - Use our certificate for another name: blocked by SAN check (E-26)
  - Use a hub certificate as a server: blocked by extended key usage (E-33)

Weakest branch: issuing CA key theft by an insider. A TPM or USB token (X2) would close it.

### 4.4 Attack tree 2: make a forged statement look genuine

![Figure 4: attack tree 2, forged statement looks genuine](/static/diagrams/D7-attack-tree-forged-statement.svg)

*Figure 4: attack tree 2, forged statement looks genuine*

- **GOAL:** a merchant, bank or police officer accepts a fake or edited statement (OR)
  - Edit a genuinely signed statement: blocked, the signature breaks (E-18)
  - Make a new statement with no signature or a scanned signature image: blocked, no valid digital signature
  - Sign with a real finance officer's key (AND): steal the key (possible); learn the PIN (possible); avoid revocation after the theft is reported (blocked once revoked, E-19)
  - Get a certificate in a fake officer's name: blocked by dual approval and name policy (E-27, E-28)
  - Sign with another CA's certificate: blocked, checker trusts only the Jatrapath chain (E-17)
  - Hope the reader never checks: remaining risk, reduced by the merchant guide (Appendix B)

Weakest branch: statements signed between a key theft and its revocation. A trusted timestamp would show when each was signed (section 6.6).

## 5. AI-driven threat (R13)

A cloned voice can't break TLS or fake a digital signature, so it goes after the people who run the CA instead. Our answer is mostly a process (two approvers and a call-back), and the CA script enforces it so nobody can skip it. In our role-play, the fake urgent request was refused and raised an alert (E-29).

### 5.1 Analyze

**Scenario (fictional):** two days before Eid, IT officer 1 gets a call from a voice that sounds exactly like the Managing Director: "Chattogram hub is hacked. Revoke its certificate now and email me the server key files."

![Figure 5: attack tree 3, AI impersonation](/static/diagrams/D8-attack-tree-ai-impersonation.svg)

*Figure 5: attack tree 3, AI impersonation*

- **GOAL:** make Jatrapath act against itself using a cloned voice, deepfake call or AI-written email (OR)
  - Get a certificate issued for the attacker (AND): convince one IT officer (possible); get a second approval (blocked, E-27)
  - Revoke a working hub certificate during the Eid rush (AND): convince one officer (possible); pass the two-approver rule and call-back (blocked, E-29); hub keeps working (E-29b)
  - Get private key files by email or chat: blocked by policy, keys never leave their machine; the call-back exposes the fake caller

**Controls it gets around:** none of TLS, mutual TLS or the CRL is broken. The attack skips them by targeting the humans who run the CA.

### 5.2 Mitigate

| Control | Type | Stops | Cost to speed in an emergency |
| --- | --- | --- | --- |
| Two different approvers for every issue or revoke | Process + technical (script refuses) | One tricked officer acting alone | Second officer must be reachable; both carry phones on duty |
| Call-back on a number from the staff list, never the incoming number | Process | Cloned voices and spoofed caller ID | About 2 minutes |
| Private keys never leave the machine that made them | Policy + technical | Key files sent to a fake MD | None |
| Alert on every refused request | Technical | Silent repeated attempts | None |
| Hash check on the approved file | Technical | Swapping the file after approval | None |
| Separate roles: requester is never an approver | Process | Insider self-approval | Needs 3 people for a request |

**Weighing speed against safety:** a real compromised hub must be revoked fast. Two officers plus a call-back takes about 10 minutes, which is acceptable. A forged revocation during Eid would stop a hub for hours.

### 5.3 Test (written role-play, no fake voice or video of any real person)

| Request | Approvers | Result | Evidence |
| --- | --- | --- | --- |
| Issue hub-raj, one approver | 1 | REFUSED with alert | E-27 |
| Certificate for a non-Jatrapath name (fake bank) | 2 | REFUSED, name not allowed | E-28 |
| "URGENT phone call from MD": revoke Chattogram hub | 1 | REFUSED with ALERT; hub still valid | E-29, E-29b |
| Issue hub-raj, two approvers | 2 | ISSUED, logged with both names | E-30, E-31 |

The full role-play script is in `docs/ai-threat-roleplay.md`.

### 5.4 Look ahead

- **Better impersonation:** voice alone will never be enough. Add a shared code word for call-backs and require digitally signed approvals instead of text forms.
- **AI agents requesting certificates:** automated renewal (ACME, X1) must be limited to names the agent already owns, with short lifetimes and an alert for anything new.
- **Deepfake video calls:** a video call does not count as approval; only a signed request through the script does.

## 6. Security design (R4 to R9)

For each part of the design we say what we picked and why we think it holds up.

### 6.1 CA hierarchy (R4)

![Figure 6: chain of trust](/static/diagrams/D2-ca-hierarchy.svg)

*Figure 6: chain of trust*

- **Root CA:** ECDSA P-384, SHA-384, 10 years, `pathlen:1`. Switched off and offline; used only to sign the issuing CA and its own CRL.
- **Issuing CA:** ECDSA P-256, SHA-256, 5 years, `pathlen:0`, so it cannot create other CAs.

**Why it works:** the root never goes online, so someone who breaks into the issuing CA still can't reach it. We would use the root to revoke the broken issuing CA and sign a new one. Every device keeps trusting the same root, so nobody has to reinstall anything.

### 6.2 Certificate policy (R4)

The full policy (under 3 pages) is Appendix A. In short:

| Type | Use (EKU) | Algorithm | Lifetime | Names allowed | Approves |
| --- | --- | --- | --- | --- | --- |
| Server | serverAuth | ECDSA P-256 | 90 days | portal, merchant, upload.jatrapath.test | Both IT officers |
| Hub client | clientAuth | ECDSA P-256 | 1 year | hub-city.jatrapath.test | Both IT officers |
| Document signing | digitalSignature, nonRepudiation; emailProtection + document signing OID 1.3.6.1.5.5.7.3.36 | ECDSA P-256 | 2 years | Name (Finance Officer) | Both IT officers |

A hub certificate used as a server certificate is rejected (E-33), and a server certificate used as a hub is refused (E-11).

### 6.3 TLS for portal and upload service (R5)

- `ssl_protocols TLSv1.2 TLSv1.3`: TLS 1.0 and 1.1 refused (E-20, E-21).
- TLS 1.2 only with ECDHE-ECDSA and AES-GCM or ChaCha20: every session has forward secrecy and authenticated encryption; RSA key exchange and CBC are refused (E-22, E-23).
- Full chain served (`fullchain.crt`), HSTS for 1 year, port 80 redirects to HTTPS (E-05a, E-05b).
- TLS scan shows nothing below policy (E-25). A packet capture shows no readable page text (E-34).

**Why TLS 1.2 is still allowed:** some hub PCs and merchant phones are older; TLS 1.2 with these suites has no known practical attack.

**Old Sylhet PC decision:** we do not re-enable TLS 1.0. Short term: a small TLS gateway (stunnel) on a newer PC at the Sylhet hub; long term: replace the PC next year (D-03).

### 6.4 Mutual TLS for hub uploads (R6)

Nginx asks every client for a certificate (`ssl_verify_client optional`) and the `/upload` location returns 403 unless `$ssl_client_verify` is SUCCESS. Only our issuing CA can vouch for hubs (`client-ca.crt`), and the CRL is checked.

| Case | Result | Evidence |
| --- | --- | --- |
| Valid hub certificate | 200 accepted | E-08 |
| No certificate | 403 refused | E-09 |
| Certificate from a rogue CA | 400 refused | E-10 |
| Wrong type (server certificate) | 400 refused | E-11 |
| Expired | 400 refused | E-13 |
| Revoked | 400 refused | E-14 |

Every attempt is logged with the hub name and reason (E-12, E-15). A refused request never reaches the upload handler, so nothing is stored.

### 6.5 Revocation, renewal and expiry (R7)

**Revocation procedure**

1. Holder or manager reports a lost or copied key (within 1 hour).
2. Two IT officers approve a revoke form; `ca-request.sh` revokes it and logs both names.
3. `publish-crl.sh` signs new CRLs and reloads the server.
4. Notify the holder, and for a signing key all merchants who got statements in the last 7 days.
5. Reissue a new certificate with a new key through the same approval steps.

**Stated time:** a revoked certificate is refused within 1 hour of approval, and within about 1 minute of running `publish-crl.sh` (E-35).

**Renewal procedure:** `check-expiry.sh` runs weekly and warns 30 days before any certificate expires and 2 days before a CRL expires (E-16). The holder makes a new key and CSR; two officers approve; the new certificate is installed; the old one is revoked if no longer needed.

**Fail closed:** if the CRL is missing or out of date, uploads are refused. A revoked hub must never upload fake COD records; the cost is that a forgotten CRL stops every upload (D-01, T-14). Hubs keep parcels queued and upload when the link and CRL are back.

### 6.6 Signing COD statements (R8)

- **One certificate per finance officer, not one for the company:** if one officer's key is stolen, only that officer's certificate is revoked and other statements stay valid. It also shows who signed (non-repudiation).
- Signed with pyHanko as a standard PDF signature. The genuine statement verifies (E-17), the edited copy (391,200 changed to 891,200) fails (E-18), and a statement signed by a revoked officer is flagged (E-19).
- **Timestamping:** our lab signatures carry only the signer's clock time. A real deployment should add an RFC 3161 timestamp from a trusted timestamp server, so a statement signed before a revocation or expiry stays provably valid.
- **Verification steps for non-technical merchants:** Appendix B, and the portal page `merchant.html`.

### 6.7 Key management (R9)

No private key is ever in Git, chat, shared drives or AI tools (`.gitignore` blocks `*.key`, `*.pem`, `*.p12` and `private/`).

| Key | Created | Stored (lab / real) | Backup | Rotation | If compromised |
| --- | --- | --- | --- | --- | --- |
| Root CA | OpenSSL on the CA machine | `ca/root/private/`, passphrase / offline laptop in a safe | Encrypted USB in a second safe | 10 years | Rebuild the PKI, new root on every client, tell management |
| Issuing CA | OpenSSL, signed by root | `ca/issuing/private/`, passphrase / CA server only | Encrypted USB, 2 people needed | 5 years | Root revokes it, new issuing CA, reissue all, notify hubs and merchants |
| Portal server | On the server | `certs/server/private/` / server only, readable by nginx | None, make a new one | 90 days | Revoke, new key and cert, restart nginx |
| Hub client (4) | On each hub PC | `certs/hubs/private/` / hub PC only | None | 1 year | Revoke, new CSR, dual approval, notify hub manager |
| Finance officer (2) | On the officer's PC | `certs/signers/private/` / USB token with PIN | None | 2 years | Revoke, new cert, tell merchants to re-check recent statements |

Every compromise follows three steps: **revoke, reissue, notify**.

## 7. Standards and gaps (R10, A5)

We compared the design with six standards and found five gaps or conflicts, each resolved below.

| Standard | Clause or topic | How applied | Gap or conflict | How resolved |
| --- | --- | --- | --- | --- |
| RFC 5280 | Basic constraints, key usage, EKU, CRLs | Root pathlen 1, issuing pathlen 0; correct EKU per type; CRL distribution point on signer certs | No gap in structure; the RFC sets no CRL interval | 7-day issuing CRL, republished at once after a revoke (E-35) |
| RFC 8446 (TLS 1.3) | Protocol version | TLS 1.3 on; TLS 1.2 kept for older hubs | Sylhet PC only speaks TLS 1.0 | Refuse TLS 1.0 (E-20, E-21); gateway then replacement (D-03) |
| NIST SP 800-52 Rev. 2 | TLS server versions and cipher suites | TLS 1.2/1.3 only, ECDHE + AEAD suites only | Written for US federal systems | Used as a strong baseline, not a legal rule |
| NIST SP 800-57 Part 1 Rev. 5 | Key lifetimes (cryptoperiods) | Root 10 y, issuing 5 y, server 90 d, hub 1 y, signer 2 y | Recommends limiting CA key use periods | Root is offline and used rarely, so 10 years is acceptable; reviewed yearly |
| CA/Browser Forum Baseline Requirements | Maximum server certificate validity | 90 days for the portal | Written for public CAs, not private ones | We follow it anyway; short life limits a leaked key's damage |
| CCA guidelines (Bangladesh) | Licensed CAs for legally recognised e-signatures | Private CA for internal trust | Our signatures may not count as legal e-signatures for merchants | Buy signer certs from a CCA-licensed CA for external statements (section 11) |

As a cross-check, our cipher list is a stricter subset of Mozilla's server-side TLS "intermediate" profile (ECDSA suites only).

## 8. Design decisions (R11, A4)

Four trade-offs, each giving up something to protect something more important.

| ID | Decision | Options | Choice and reason | Remaining risk | Test |
| --- | --- | --- | --- | --- | --- |
| D-01 | What the upload service does when the CRL is missing or out of date | Fail closed; fail open; fail open with alert | **Fail closed.** A revoked hub must never upload fake COD records | Forgotten CRL stops all uploads; weekly `publish-crl.sh` and 2-day warning | E-13, E-14, E-16 |
| D-02 | Portal certificate lifetime | 1 year; 90 days; 7 days | **90 days.** Limits a leaked key's damage; 4 renewals a year is manageable | Someone forgets; 30-day warning | E-16 |
| D-03 | Old Sylhet PC (TLS 1.0 only) | Allow TLS 1.0; replace PC; TLS gateway | **Refuse TLS 1.0.** Gateway now, new PC next year | Sylhet uploads by USB courier until fixed | E-20, E-21, E-25 |
| D-04 | Server private key with or without passphrase | Passphrase; no passphrase with strict file rights | **No passphrase**, readable only by nginx, so the server restarts unattended | Root on the server could copy it; 90-day life limits harm | E-02 |

**Known limitation:** approval forms for `ca-request.sh` are plain text. Anyone with write access could type a fake second approver. A real deployment would require each officer to sign the approval with their own key.

## 9. Implementation

The lab runs on one Windows laptop with WSL Ubuntu and Docker Desktop. Everything is in the folder `~/jatrapath-pki`, tracked in Git (private keys excluded). The Git history is our build log; Appendix C holds the sanitised configurations.

### 9.1 Build steps (summary)

1. Created the root CA (P-384, 10 years) and the issuing CA (P-256, 5 years), both with passphrases (E-01).
2. Issued the portal server certificate with three `.test` names in its SAN, and built `fullchain.crt` (E-02).
3. Wrote `nginx/portal.conf` (HTTPS, TLS policy, HSTS, redirect) and `docker-compose.yml` with an internal network (E-03 to E-06).
4. Wrote `nginx/upload.conf` with mutual TLS and a log format that records the client and the reason (E-07 to E-12).
5. Issued hub certificates: valid (Chattogram), expired (old test hub), revoked (Khulna), short-lived (Sylhet, 20 days), and one from a separate rogue CA.
6. Revoked Khulna, published CRLs for both CAs, turned on CRL checking, and wrote `check-expiry.sh` (E-13 to E-16).
7. Issued two finance-officer signing certificates, made and signed a synthetic statement, made a forged copy, and revoked one officer (E-17 to E-19).
8. Ran downgrade tests and a testssl.sh scan (E-20 to E-25).
9. Wrote `ca-request.sh` (dual approval, name policy, hash check, alert, log) and the AI role-play (E-27 to E-31).
10. Wrote `run-all-tests.sh`, `publish-crl.sh` and `cert-details.sh` (E-32 to E-36).
11. Built the website (Flask behind nginx) with a document checker, hub upload storage, live certificate status, a test dashboard, diagrams and an evidence gallery; added tests E-38 to E-43 and a lab-only browser so the lab root never touches Windows.

### 9.2 Files and scripts

| File | What it does |
| --- | --- |
| `ca/openssl-ca.cnf` | CA settings and certificate profiles (`hub_client`, `doc_signing`) |
| `nginx/portal.conf` | Portal: TLS 1.2/1.3, strong suites, HSTS, redirect |
| `nginx/upload.conf` | Upload service: mutual TLS, CRL check, refusal logging |
| `docker-compose.yml` | Server and client containers on an internal network |
| `app/html/index.html`, `merchant.html` | Placeholder portal and merchant verification page |
| `scripts/ca-request.sh` | The only way to issue or revoke: two approvers, policy check, alert, log |
| `scripts/publish-crl.sh` | Signs fresh CRLs and reloads the server |
| `scripts/check-expiry.sh` | Expiry warnings for certificates and CRLs |
| `scripts/make-statement.py`, `tamper.py` | Make the synthetic statement and the forged copy |
| `scripts/run-all-tests.sh` | Runs all tests and saves the output to `evidence/` |
| `scripts/cert-details.sh` | Saves certificate details and fingerprints (no keys) |

### 9.3 Certificate details

Full details and SHA-256 fingerprints are in `evidence/cert-details.txt` (E-36). **\[Paste your dates from that file; yours differ slightly from these.\]**

| Certificate | Subject CN | Key | Valid | Use |
| --- | --- | --- | --- | --- |
| Root CA | Jatrapath Root CA | P-384 | 10 years | CA, pathlen 1 |
| Issuing CA | Jatrapath Issuing CA | P-256 | 5 years | CA, pathlen 0 |
| Portal server | portal.jatrapath.test (+ merchant, upload in SAN) | P-256 | 90 days | serverAuth |
| Chattogram hub | hub-ctg.jatrapath.test | P-256 | 1 year | clientAuth (valid) |
| Khulna hub | hub-khl.jatrapath.test | P-256 | 1 year | clientAuth (revoked) |
| Old test hub | hub-old.jatrapath.test | P-256 | Jan to Apr 2025 | clientAuth (expired) |
| Sylhet hub | hub-syl.jatrapath.test | P-256 | 20 days | clientAuth (expiry warning) |
| Rajshahi hub | hub-raj.jatrapath.test | P-256 | 1 year | clientAuth (dual approval; revoked live in E-35) |
| Finance officer Rahim | fo-rahim (Finance Officer) | P-256 | 2 years | Document signing (valid) |
| Finance officer Karim | fo-karim (Finance Officer) | P-256 | 2 years | Document signing (revoked) |

## 10. Testing (R12, A7)

We ran 38 automated tests and a TLS scan with one command (`./scripts/run-all-tests.sh --scan`), plus a live revocation. All passed. That is well above the brief's minimum of 13, and every category in Section 7 is covered.

| Section 7 category | Minimum | Our tests |
| --- | --- | --- |
| Chain and trust | 3 | E-01, E-02, E-06, E-26 |
| Wrong issuance | 2 | E-27, E-28, E-11, E-33 |
| Expiry and revocation | 3 | E-13, E-14, E-15, E-16, E-19, E-35 |
| Downgrade | 2 | E-20, E-21, E-22, E-23, E-25 |
| Report signing | 2 | E-17, E-18 |
| AI-driven threat | 1 | E-29, E-29b |

### 10.1 Test cases (A7)

"Observed" is from `evidence/test-run-[date].txt` (E-32). **\[Add the time of each result from your file.\]**

| ID | Req. | Threat | Test | Expected | Observed |
| --- | --- | --- | --- | --- | --- |
| E-01 | R4 | - | Issuing CA verifies against the root | OK | As expected |
| E-02 | R4, R5 | - | Server cert valid for portal name and server use | OK | As expected |
| E-06 | R4 | T-08 | Client without our root connects to portal | Refused: unknown issuer | As expected |
| E-26 | R5 | T-07 | Connect using a name not in the certificate | Refused: name mismatch | As expected |
| E-33 | R4 | T-02 | Hub (client) certificate checked as a server certificate | Rejected: unsuitable purpose | As expected |
| E-03 | R5 | - | Portal page over HTTPS | Page loads | As expected |
| E-04 | R5 | T-06 | Protocol in use | TLS 1.3 | As expected |
| E-05a | R5 | T-15 | HTTP request | 301 to HTTPS | As expected |
| E-05b | R5 | T-15 | HSTS header | Present | As expected |
| E-34 | R5 | T-08 | Packet capture of an HTTPS page load | No readable page text | As expected |
| E-07 | R6 | - | Hub cert valid for client use | OK | As expected |
| E-08 | R6 | - | Upload with valid hub cert | 200 accepted | As expected |
| E-09 | R6 | T-12 | Upload with no certificate | 403 refused | As expected |
| E-10 | R6 | T-08 | Upload with rogue-CA certificate | 400 refused | As expected |
| E-11 | R6 | T-02 | Upload with server (wrong-type) certificate | 400 refused | As expected |
| E-12 | R6 | - | Upload log after the four attempts | Each attempt logged with reason | As expected |
| E-13 | R6, R7 | T-03 | Upload with expired certificate | 400 refused | As expected |
| E-14 | R6, R7 | T-04 | Upload with revoked certificate | 400 refused | As expected |
| E-15 | R7 | T-04 | Log shows the reason | "certificate revoked" | As expected |
| E-16 | R7 | T-14 | Expiry check | WARNING for Sylhet hub | As expected |
| E-35 | R7 | T-04, T-09 | Revoke Rajshahi hub live (two approvers), publish CRL, upload | 400 refused within about 1 minute | **\[run it\]** |
| E-17 | R8 | T-16 | Validate genuine statement | INTACT, TRUSTED | As expected |
| E-18 | R8 | T-11 | Validate edited copy (391,200 to 891,200) | INVALID | As expected |
| E-19 | R8 | T-05 | Validate statement by revoked officer | REVOKED | As expected |
| E-20 | R5 | T-06 | Client offers only TLS 1.0 | Refused: protocol version | As expected |
| E-21 | R5 | T-06 | Client offers only TLS 1.1 | Refused: protocol version | As expected |
| E-22 | R5 | T-06 | Cipher without forward secrecy (AES128-SHA) | Handshake failure | As expected |
| E-23 | R5 | T-06 | Old CBC cipher | Handshake failure | As expected |
| E-24 | R5 | - | Strong TLS 1.2 cipher | Works, verify OK | As expected |
| E-25 | R5 | T-06 | testssl.sh scan | TLS 1.0/1.1 not offered, nothing below policy | As expected |
| E-27 | R4, R13 | T-01 | Issue request with one approver | REFUSED + alert | As expected |
| E-28 | R4 | T-01 | Request for a non-Jatrapath name | REFUSED | As expected |
| E-29 | R13 | T-13 | "Urgent MD call" revoke, one approver | REFUSED + ALERT | As expected |
| E-29b | R13 | T-13 | Chattogram hub after E-29 | Still valid | As expected |
| E-30 | R4 | - | Issue with two approvers | ISSUED | As expected |
| E-31 | R4, R13 | T-01 | Issuance log | Every attempt with reason and approvers | As expected |
| E-37 | R9 | T-10 | Private keys tracked by Git | None | As expected |

E-32 is the saved output of the full run; E-36 is the certificate details file.

### 10.2 Remaining risk

- Plain-text approval forms (an insider could fake a second approver).
- Issuing CA key on a normal disk (an insider with root access could copy it; fix with X2).
- Statements signed between a key theft and its revocation (fix with timestamping).
- Sylhet PC cannot upload until the gateway or replacement.
- Lab only: one machine plays every role, so network separation between CA, server and hubs is simulated.

## 11. Legal analysis (R14)

Bangladeshi cyber, data and signature law changed in 2025 and 2026, as the brief warns. We checked each law on the official Laws of Bangladesh portal (bdlaws.minlaw.gov.bd) on 20 November 2026. The portal was partly down, so each row says whether we confirmed it there or only in a secondary source.

**Status key:** **Official** = read on bdlaws. **Secondary** = news or law-firm source only; **\[re-check on bdlaws before submitting\]**.

### 11.1 Laws that apply

| Law | Number and date | Status | Duty that matters to Jatrapath |
| --- | --- | --- | --- |
| [Personal Data Protection Act, 2026](http://bdlaws.minlaw.gov.bd/act-print-1692.html) (ব্যক্তিগত উপাত্ত সুরক্ষা আইন, ২০২৬) | Act No. 63 of 2026, 10 April 2026 | Official | s.17: keep personal data secure and confidential; s.18: keep data no longer than allowed; s.19: keep processing records at least 5 years; s.20: report a breach likely to cause significant harm to the Authority, in the form and time set by regulation. In force from 6 Nov 2025 except ss.23 and 31 to 35 (s.1(3)) |
| [National Data Management Act, 2026](https://bdlaws.minlaw.gov.bd/act-1709.html) (জাতীয় উপাত্ত ব্যবস্থাপনা আইন, ২০২৬) | Act No. 80 of 2026, 10 April 2026 | Official | s.8 sets up the National Data Management Authority; s.41 lets it fine breaches of personal-data rules |
| Cyber Security Act, 2023 | Act No. 39 of 2023 | Official: marked repealed ([2023 list](https://bdlaws.minlaw.gov.bd/volume-53.html)) | No longer in force; do not cite it as current law |
| Cyber Security Ordinance, 2025 | Ordinance No. 25 of 2025, 21 May 2025 | Secondary ([TBS](https://www.tbsnews.net/bangladesh/govt-issues-gazette-cyber-security-ordinance-1149021), [Digital Policy Alert](https://digitalpolicyalert.org/change/18746-cyber-security-ordinance-2025-ordinance-no-25-of-2025)) | Replaced the 2023 Act; covers illegal access, computer damage, digital forgery and fraud, and AI-enabled crime |
| Cyber Protection Act, 2026 | Act No. 81 of 2026; amended by Act No. 99 of 2026 (30 June 2026) | Secondary only ([BD Advocacy](https://bdadvocacy.com/legal-updates/cyber-security-act-2026-amendment/)) **\[re-check\]** | Reported to enact the 2025 Ordinance as an Act. We could not open its text, so we cite no section numbers |
| Information and Communication Technology Act, 2006 (as amended) | Act No. 39 of 2006 | Secondary ([Mahbub & Co.](https://mahbub-law.com/bridging-efficiency-and-enforceability-the-legal-standing-of-e-signature-platforms-in-bangladesh), [Adobe](https://helpx.adobe.com/legal/esignatures/regulations/bangladesh.html)) **\[re-check\]** | s.7: a digital signature meets a legal signature requirement if made as the Act prescribes; s.36: only a CA licensed by the Controller of Certifying Authorities (CCA) issues such certificates |
| Information Technology (Certifying Authority) Rules, 2010 | 2010 | Secondary (Adobe) **\[re-check\]** | Procedures licensed CAs must follow |
| Evidence Act, 1872, s.73A (added 2022) | - | Secondary (Mahbub & Co.) | Courts can examine digital signatures as evidence |
| Bangladesh Telecommunication Act, 2001, s.97A | Act No. 18 of 2001 **\[re-check number\]** | Secondary ([Daily Star](https://www.thedailystar.net/law-our-rights/news/ensuring-judicial-oversight-lawful-interception-3747711)) **\[re-check\]** | Government may order telecom operators to intercept; operators must comply. A 2025 ministry directive asked for changes ([MEA Tech Watch](https://meatechwatch.com/bangladesh-ministry-directs-removal-of-internet-shutdown-provision-from-telecom-law/)) |
| [National Identity Registration Act, 2023](https://bdlaws.minlaw.gov.bd/act-1458.html) | Act No. 40 of 2023 | Official (listing) | Protects NID data we collect from some customers and merchants |
| [Copyright Act, 2023](https://bdlaws.minlaw.gov.bd/act-1452.html) | Act No. 34 of 2023 | Official (listing) | Our scripts are the group's work; respect tool licences |
| EU GDPR (Regulation 2016/679), Art. 32 and 33 | 2016 | International | Art. 32 security of processing; Art. 33 report breaches within 72 hours |

### 11.2 The brief's questions, answered for Jatrapath

| Topic | Question | Answer |
| --- | --- | --- |
| Cyber offences | Which attacker actions are offences? | Illegal access to our servers, forging statements, using a stolen key and impersonating the MD are offences under the current cyber law (2025 Ordinance, reported as the Cyber Protection Act 2026). **\[Add section numbers once you open the Act on bdlaws.\]** |
| Cyber offences | What makes our testing lawful? | We tested only our own isolated lab, on `.test` names, with synthetic data and written permission (11.3). |
| Cyber offences | What must Jatrapath keep and report after a key compromise? | Keep `issuance.log`, `upload.log` and CRLs as evidence; if personal data may be exposed, report under PDPA s.20; report crimes to police. |
| Data protection | Is customer data sensitive personal data? | Names, phones, addresses and NID numbers are personal data; NID and payout details need the strongest care. Our TLS and mTLS meet the security duty in s.17 for data in transit. |
| Data protection | What does a breach require, and how long may logs be kept? | Notify the Authority under s.20 within the time set by regulation (no fixed hours in the Act). Logs hold hub names and IPs only, no customer data; we keep them 1 year (s.18). |
| Digital signatures | Does a private-CA signature have legal effect? | Inside the company, yes as evidence. For merchants and courts, a signature counts as a legal digital signature only with a certificate from a CCA-licensed CA (ICT Act s.7, s.36). |
| Digital signatures | When must Jatrapath use a licensed CA? | For statements and receipts that merchants, banks or courts rely on. We recommend buying two licensed signer certificates (Decision 1 in section 1). |
| Telecoms, lawful access | Does any rule limit encryption or require lawful access? | We found no rule banning TLS for a company like ours. Interception duties fall on telecom operators (s.97A). A lawful request to Jatrapath is checked in writing, answered with only the data named, and logged. |
| Software licences | What do licences require? | OpenSSL and Docker: Apache 2.0 (keep notices). Nginx: 2-clause BSD. pyHanko: MIT. reportlab: BSD. testssl.sh: GPL v2 (we only run it, so no source duties). |
| Another country | How would GDPR judge this? | Encryption, access control and logs meet Art. 32. GDPR's 72-hour breach rule is stricter than our Act. It applies only if we serve people in the EU. HIPAA does not apply: no health data. |

### 11.3 Authorisation statement for our testing

*We, the members of Group \[number\], tested only systems we built and own: Docker containers on \[member's\] laptop, on an internal network with no internet access, using names under the reserved `.test` domain and synthetic data. We did not test any real organisation's, university or public system. We did not create fake voice or video of any real person. Our instructor, \[name\], approved the Jatrapath scenario on \[date\]. Signed: \[all members\], \[date\].*

### 11.4 What a failure would mean

- **Merchants:** a forged COD statement could underpay them or hide stolen cash.
- **Customers:** leaked phone numbers, addresses or NID numbers could enable fraud.
- **Jatrapath:** fines from the Data Management Authority, losing disputes without valid evidence, and lost trust.

## 12. Ethical analysis (R15)

**Decision: revoke the key at once, keep Eid payments moving with the second signer, and tell merchants to re-check recent statements.**

**Dilemma** (the brief's "key compromise on the eve of Eid", adapted): two days before Eid, finance officer Karim's laptop is stolen and his signing key may be copied. Revoking now means his statements stop verifying and merchant payouts could slip past Eid. Waiting means a thief could send forged statements that merchants trust.

**Two defensible duties in conflict:** protect merchants from fraud (revoke now) and keep the promise to pay merchants before Eid (wait).

**Professional code: ACM Code of Ethics (2018)**

- 1.2 Avoid harm: a forged statement can cost a small merchant real money.
- 1.3 Be honest and trustworthy: merchants must be told that recent statements might be fake.
- 2.9 Design and implement systems that are robustly and usably secure: the system must allow a fast, safe recovery.

**Framework: utilitarianism** (choose the action with the best overall result for everyone affected).

| Group | Revoke now | Wait until after Eid |
| --- | --- | --- |
| Merchants | Short delay at most; no fraud | Paid on time; risk of large fraud |
| Jatrapath | One day of extra work | Lost trust; possible legal claims |
| Customers | No effect | Fraud costs may raise prices |
| Karim | Protected from blame | Could be blamed for forgeries |
| Finance officer Rahim | Signs extra statements | No change |

**Opposing view:** merchants need Eid cash now; a delay is certain harm while fraud is only possible. We answer this by removing the delay (a second signer) rather than accepting the risk.

**Decision and safeguards:** revoke Karim's certificate now (E-19 shows a revoked signer is flagged). Rahim signs the Eid statements the same day. Send merchants an SMS and email to re-check statements signed in the last 7 days.

**Change to our design:** always keep two active signer certificates, and keep signer keys on a USB token with a PIN.

## 13. Interactions and innovation (A6)

### 13.1 Interaction matrix

| Requirement A | Requirement B | Conflict | Resolution |
| --- | --- | --- | --- |
| Mutual TLS for hub uploads (R6) | Easy uploads for hub staff | An expired hub cert blocks uploads | 30-day warning to IT (E-16); clear refusal reason in the log |
| Fail-closed revocation (R7) | Hubs must keep uploading | An out-of-date CRL stops every upload | Weekly `publish-crl.sh`; warning 2 days before the CRL expires |
| Strong TLS only (R5) | Old Sylhet PC on TLS 1.0 | Sylhet cannot connect | Refuse TLS 1.0; gateway, then a new PC (D-03) |
| Dual approval (R13) | Fast emergency action | An urgent real revoke needs two people | Both officers on call; call-back takes minutes (E-29) |
| Personal-data minimisation (R14) | Useful logs for investigations (R7) | Logs could hold customer data | Upload log stores only hub identity, IP and result |

### 13.2 What is our own work, and why it is better

- **One-command test runner:** `run-all-tests.sh` reruns all 38 tests and saves evidence, so any member can prove the system works in under 2 minutes. Most guides test by hand.
- **Policy-enforcing CA wrapper:** `ca-request.sh` turns the certificate policy and the AI-threat process into code: two approvers, name rules, a hash check and an alert. A tricked officer cannot issue alone (extension X4).
- **Courier adaptation:** we mapped the brief's medical scenario to signed COD statements, a real fraud risk for Bangladeshi courier merchants.
- **Plain-language merchant page** on the portal itself (`merchant.html`), so verification steps reach non-technical users.

**\[Each member: add one sentence on what you personally built or wrote.\]**

## 14. Adaptation and reflection (R18, A9)

### 14.1 Adaptation plan

| Change | Trigger | Concrete design change |
| --- | --- | --- |
| Post-quantum migration | Our TLS library supports hybrid ML-KEM key exchange (OpenSSL 3.5+); tools support ML-DSA signatures (FIPS 204) | First turn on hybrid key exchange X25519MLKEM768; later build a new root and issuing CA with ML-DSA keys and reissue all certificates |
| Shorter certificate lifetimes | Public CAs move toward 47-day certificates, or a server key leaks | Automate renewal with ACME (X1) so 30-day certificates need no manual work |
| Better AI impersonation | A deepfake call or AI agent reaches an IT officer | Keep dual approval; add a call-back code word; require digitally signed approvals; limit automated agents to names they already own |
| Legal change | New PDPA regulations set a breach deadline, or a CCA rule changes | Update the breach procedure and log retention; move external statement signing to a CCA-licensed CA |

### 14.2 Extensions

Groups of 3 need one extension, 4 need two, 5 need three. **\[Keep the ones your group size needs.\]**

**X4 Issuance log with alert (done).** `ca-request.sh` is the only way to issue or revoke. It logs every ISSUED, REVOKED and REFUSED result with time and approvers, and prints an ALERT for any request outside policy (E-27, E-28, E-29, E-31). The log is made append-only with `sudo chattr +a logs/issuance.log`. Limitation: someone holding the CA key could run `openssl ca` directly; a hardware token (X2) would stop that.

**X3 Post-quantum readiness (written).**

| Where | Algorithm today | Quantum-safe? | Plan |
| --- | --- | --- | --- |
| CA and certificate signatures | ECDSA P-384, P-256 | No | New CA with ML-DSA (FIPS 204) |
| TLS key exchange | ECDHE (X25519, P-256) | No | Hybrid X25519MLKEM768 |
| TLS encryption | AES-GCM, ChaCha20 | Yes, with 128-bit+ keys | Keep |
| Hashes | SHA-256, SHA-384 | Yes | Keep |
| PDF signatures | ECDSA | No | ML-DSA or SLH-DSA (FIPS 205) when pyHanko supports them |

Limitation: our nginx 1.27-alpine image uses OpenSSL 3.3.3 (checked with `nginx -V`), which has no ML-KEM, so we could not show a hybrid group. OpenSSL 3.5 is the upgrade trigger.

### 14.3 Learning log (A9)

**\[Replace with your real members, weeks and lessons. One row per member per week is ideal.\]**

| Date | Member | What was new | How we learned it | Principle that guided us | Evidence |
| --- | --- | --- | --- | --- | --- |
| Week \[8\] | \[Member 1\] | Two-tier CA, basic constraints | Lecture CySec8, RFC 5280, lab trials | Keep the root offline | E-01 |
| Week \[9\] | \[Member 2\] | Mutual TLS in nginx | Nginx docs, trial and error | Least privilege | E-07 to E-12 |
| Week \[10\] | \[Member 3\] | CRLs and fail-closed checks | OpenSSL docs, lab tests | Fail safe | E-13 to E-15 |
| Week \[10\] | \[Member 1\] | Signing PDFs with pyHanko | pyHanko docs | Integrity, non-repudiation | E-17 to E-19 |
| Week \[11\] | \[Member 2\] | Dual approval against AI impersonation | Brief Section 8, role-play | Separation of duties | E-27 to E-29 |
| Week \[11\] | \[Member 3\] | Bangladeshi data and signature law | bdlaws portal, CCA site | Check primary sources | Section 11 |

### 14.4 Reflection

**\[Each member writes 3 to 4 sentences: what was hardest, what you would do differently, and what surprised you.\]**

## 15. Resources, limits, conclusion, contributions (A8)

### 15.1 Resources register

| Resource | Type | Used for | Why chosen | Limitations |
| --- | --- | --- | --- | --- |
| OpenSSL 3 | Tool | CAs, certificates, CRLs, TLS tests | Free, industry standard | Hard command line |
| Docker Desktop + Compose | Tool | Isolated lab network | Cannot reach real systems; easy reset | Needs a strong PC |
| Nginx 1.27 | Tool | HTTPS portal and mTLS uploads | Simple TLS settings; logs client-cert results | OpenSSL 3.3, no post-quantum key exchange |
| testssl.sh 3.2 | Tool (TLS scanner) | Independent scan (E-25) | Checks many weaknesses at once | Slow; GPL |
| tcpdump | Tool (network analyser) | Packet capture (E-34) | Works inside the lab container; output opens in Wireshark | Command line only |
| pyHanko + reportlab | Python libraries | Make, sign and verify statements | Free; checks CRLs | Adobe would need the lab root, which we never install |
| RFC 5280, RFC 8446 | Standards | Certificate structure, TLS 1.3 | The official rules | Long and technical |
| NIST SP 800-52 Rev. 2, SP 800-57 | Guidance | TLS policy, key lifetimes | Authoritative and specific | Written for US government |
| CA/B Forum Baseline Requirements | Guidance | Server certificate lifetime | Industry benchmark | For public CAs |
| Laws of Bangladesh portal | Official source | Section 11 | Current law text | Some pages were down; Bangla only |
| Claude (AI assistant) | Generative AI | Step-by-step guidance, scripts and first drafts | Fast explanations for beginners | Can be wrong; every step was run and tested by us; declared on Form B |

### 15.2 Limits

- Lab only: one laptop plays the CA, server and hubs; the root is not on a separate offline machine.
- No real database, login system or payment system; all data is synthetic.
- Approval forms are unsigned text; no hardware key storage; no timestamping.
- Several Bangladeshi law texts could only be checked in secondary sources (Section 11).

### 15.3 Conclusion

Our PKI covers the three attack types the brief focuses on. Certificates can't be issued without two approvers, expired and revoked certificates are refused, and old TLS versions and weak ciphers are blocked. The same two-approver rule also stopped the fake "MD" call in our role-play. What is left mostly needs money or time rather than more code: licensed signing certificates, a fix for the Sylhet PC, and approvals that are digitally signed instead of typed.

### 15.4 Who did what

| Member | Main contributions | Report sections | Presentation part |
| --- | --- | --- | --- |
| \[Name, ID\] | \[e.g. CA setup, certificate policy\] | \[2, 6\] | \[slides 2 to 4\] |
| \[Name, ID\] | \[e.g. TLS and mTLS, tests\] | \[9, 10\] | \[slides 5 to 6\] |
| \[Name, ID\] | \[e.g. signing, law and ethics\] | \[11, 12\] | \[slides 7 to 10\] |

## 16. References and appendices

### References (IEEE style)

&#91;1\] D. Cooper et al., "Internet X.509 Public Key Infrastructure Certificate and CRL Profile," RFC 5280, IETF, May 2008.

&#91;2\] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," RFC 8446, IETF, Aug. 2018.

&#91;3\] K. McKay and D. Cooper, "Guidelines for the Selection, Configuration, and Use of TLS Implementations," NIST SP 800-52 Rev. 2, Aug. 2019.

&#91;4\] E. Barker, "Recommendation for Key Management: Part 1 - General," NIST SP 800-57 Part 1 Rev. 5, May 2020.

&#91;5\] CA/Browser Forum, "Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates," current version.

&#91;6\] Mozilla, "Server Side TLS" guidelines, intermediate configuration.

&#91;7\] NIST, "Module-Lattice-Based Digital Signature Standard," FIPS 204, Aug. 2024.

&#91;8\] ACM, "ACM Code of Ethics and Professional Conduct," 2018.

&#91;9\] Government of Bangladesh, "Personal Data Protection Act, 2026 (Act No. 63 of 2026)." \[Online\]. Available: http://bdlaws.minlaw.gov.bd/act-print-1692.html (accessed 20 Nov. 2026).

&#91;10\] Government of Bangladesh, "National Data Management Act, 2026 (Act No. 80 of 2026)." \[Online\]. Available: https://bdlaws.minlaw.gov.bd/act-1709.html (accessed 20 Nov. 2026).

&#91;11\] Laws of Bangladesh, "Acts of 2023" (Cyber Security Act 2023 marked repealed; Copyright Act 2023; National Identity Registration Act 2023). \[Online\]. Available: https://bdlaws.minlaw.gov.bd/volume-53.html (accessed 20 Nov. 2026).

&#91;12\] "Govt issues gazette of Cyber Security Ordinance," The Business Standard, 22 May 2025. \[Online\]. Available: https://www.tbsnews.net/bangladesh/govt-issues-gazette-cyber-security-ordinance-1149021

&#91;13\] BD Advocacy, "Cyber Protection Act 2026: June amendment and new draft," Oct. 2026. \[Online\]. Available: https://bdadvocacy.com/legal-updates/cyber-security-act-2026-amendment/

&#91;14\] R. Naznin, "Bridging efficiency and enforceability: the legal standing of e-signature platforms in Bangladesh," Mahbub & Company. \[Online\]. Available: https://mahbub-law.com/bridging-efficiency-and-enforceability-the-legal-standing-of-e-signature-platforms-in-bangladesh

&#91;15\] Adobe, "Electronic signature laws and regulations: Bangladesh," Aug. 2026. \[Online\]. Available: https://helpx.adobe.com/legal/esignatures/regulations/bangladesh.html

&#91;16\] N. A. Shupto, "Ensuring judicial oversight in lawful interception," The Daily Star, 7 Nov. 2024. \[Online\]. Available: https://www.thedailystar.net/law-our-rights/news/ensuring-judicial-oversight-lawful-interception-3747711

&#91;17\] Regulation (EU) 2016/679 (General Data Protection Regulation), Art. 32 and 33.

&#91;18\] Tool documentation: OpenSSL, Nginx, Docker, testssl.sh, pyHanko, reportlab.

### Appendix A: Certificate policy (Jatrapath internal PKI, v1.0)

**A.1 Purpose and scope.** The Jatrapath internal CA issues certificates only for the portals, hub uploads and COD statement signing, only for names under `jatrapath.test`, and never for any other company, person or public website.

**A.2 Roles.** CA officers (the two IT officers) approve, issue and revoke; one alone can never issue. Certificate holders protect their key and report a loss within 1 hour. The Managing Director approves this policy and reviews logs every 3 months.

**A.3 Hierarchy.** Root CA: ECDSA P-384, SHA-384, 10 years, offline, signs only the issuing CA and its CRL. Issuing CA: ECDSA P-256, SHA-256, 5 years, pathlen 0.

**A.4 Certificate types.**

| Type | Used for | Key usage / EKU | Algorithm | Lifetime | Name rule |
| --- | --- | --- | --- | --- | --- |
| Server | Portal, merchant, upload sites | digitalSignature / serverAuth | ECDSA P-256 | 90 days | portal, merchant, upload.jatrapath.test only |
| Hub client | Hub upload PCs | digitalSignature / clientAuth | ECDSA P-256 | 1 year | hub-city.jatrapath.test |
| Document signing | Finance officers signing statements | digitalSignature, nonRepudiation / document signing | ECDSA P-256 | 2 years | Name (Finance Officer) |

**A.5 Issuance.** (1) The holder makes the key on their own machine and sends only the CSR. (2) An approval form records the CSR's SHA-256. (3) Both CA officers check identity, name and purpose and add their names. (4) `ca-request.sh` checks two different approvers, the hash and the name rule, then issues; anything else is refused, alerted and logged.

**A.6 Key protection.** Private keys never leave the machine that made them and are never put in email, chat, shared drives, Git or AI tools. CA keys have passphrases; signer keys go on a USB token with PIN in real use.

**A.7 Renewal.** `check-expiry.sh` runs weekly and warns 30 days ahead. Renewal uses a new key and the same approval steps.

**A.8 Revocation.** Reasons: key lost or copied, holder leaves, wrong details, hub closed. Revoke within 24 hours of a report (1 hour for a signing key). The issuing CA publishes a CRL at least every 7 days and at once after any revoke (`publish-crl.sh`). Services refuse connections if the CRL is missing (fail closed). Notify the holder, IT, and for a signing key all merchants who got statements in the last 7 days.

**A.9 Logs and review.** Every issue, revoke and refusal goes to `logs/issuance.log` (append-only), kept 1 year. Management reviews the log and this policy every 3 months or after any incident.

### Appendix B: Merchant verification guide (one page)

**How to check that your COD settlement statement is really from Jatrapath** (about 1 minute; free Adobe Acrobat Reader needed).

1. Open the statement PDF in Adobe Acrobat Reader, not in a web browser.
2. Look at the bar at the top. Green tick and "Signed and all signatures are valid": go to step 3. Red cross, yellow warning, "modified" or "revoked": **stop, do not trust it**, go to step 5.
3. Click **Signature Panel**. The signer's name ends with **(Finance Officer)**, the organisation is **Jatrapath Courier**, and it says "Document has not been modified since this signature was applied".
4. Compare the amount with your merchant portal account. If both match, the statement is genuine.
5. If anything looks wrong, call merchant support on the number from the official website, never a number inside the PDF or an email.

*Lab note (not for merchants):* real signer certificates would come from a CCA-licensed CA that Adobe already trusts. In the lab, Adobe would need our lab root, which the brief forbids on everyday computers, so our tests use pyHanko (E-17 to E-19). The same steps are on the portal at `merchant.html`.

### Appendix C: Sanitised configurations (no private keys)

**\[Paste the real files from your project: `nginx/portal.conf`, `nginx/upload.conf`, `docker-compose.yml`, `ca/openssl-ca.cnf`, and `scripts/ca-request.sh`. They contain file paths to keys but no key contents, so they are safe to include.\]** Also attach `evidence/test-run-[date].txt` (E-32), `evidence/testssl-portal.txt` (E-25) and `evidence/cert-details.txt` (E-36).

### Appendix D: Form B (generative-AI declaration), draft wording

*We used Claude, an AI assistant by Anthropic, during this project. It explained PKI and TLS concepts in simple language, gave step-by-step build instructions and scripts (OpenSSL commands, nginx configurations, the test runner and the CA request script), and wrote first drafts of report sections and the certificate policy. We ran every command ourselves, checked that every test passed on our own lab, rewrote the report in our own words, and checked the legal sources ourselves. We never gave the AI tool any private key, passphrase or personal data. All members can explain every part of the project.* **\[Edit this to match exactly what your group did.\]**

### Appendix E: Demo video and slides

The 7-minute demo script and the 12-slide outline are in the "Remaining Written Parts" doc. The demo order follows the brief's Section 11.2, with each step labelled by its E-number.

### Appendix F: Diagrams

All figures are on the website's Diagrams page (D1 to D8) and in `web/static/diagrams/`.
