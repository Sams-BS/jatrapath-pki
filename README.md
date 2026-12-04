# Jatrapath Courier: a small two-tier PKI lab

This is our CSE487 (Cyber Security, Ethics and Law) mini project, Track 2: PKI and Secure Communication.

Jatrapath Courier Ltd is a **made-up** courier company. Everything here is a lab on one PC. The domain `jatrapath.test` is not real, and the certificates are not trusted anywhere outside this lab.

## What we built

- **Two-tier CA**: an offline Root CA signs an Issuing CA, and the Issuing CA signs all other certificates.
- **HTTPS portal**: customer and merchant pages on nginx, TLS 1.2 and 1.3 only.
- **Hub uploads with mutual TLS**: hub PCs must show their own certificate to upload files.
- **Revocation**: a CRL, so a stolen or old hub certificate is refused.
- **Signed PDF statements**: finance officers sign payment statements, and forged or changed PDFs are caught.
- **Approval rule**: a certificate is only issued when two IT officers approve the request.
- **Website**: a small Flask site that explains the project and checks a certificate or a PDF.

## Folders

| Folder | What is inside |
|---|---|
| `ca/` | Root CA and Issuing CA certificates, CRLs and the OpenSSL config |
| `certs/` | Server, hub, finance officer and "rogue" (attacker) test certificates |
| `nginx/` | nginx settings for the portal and the upload service |
| `web/` | The Flask website |
| `scripts/` | Test runner, CA request script, CRL and helper scripts |
| `approvals/` | Example approval forms used in the tests |
| `statements/` | Example signed, unsigned and forged PDF statements |
| `evidence/` | Test results and screenshots (E-xx and W-xx) |
| `docs/` | Report text and the AI threat role-play |

## Private keys are NOT in this repo

All private keys and passphrases are kept only on our own PC and were never uploaded. Test E-37 checks this. Because of that, you cannot run the lab straight from this repo; you would need to make your own CA and keys first.

## How we run it (on our PC)

```bash
docker compose up -d --build        # start the lab
./scripts/run-all-tests.sh --scan   # run all tests
docker compose down                 # stop the lab
```

Lab browser: open http://localhost:5800 on the same PC.

## Tools used

Docker Compose, OpenSSL, nginx, Python (Flask, pyHanko, ReportLab), testssl.sh.

## Note on AI use

We used an AI assistant (Claude) for explanations, first drafts of scripts and writing help. We ran and checked everything ourselves. Details are in our Prompt Sheet.
