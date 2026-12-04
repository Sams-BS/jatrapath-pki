"""The checks behind the website (no web code in here).

Every check uses ONLY our own lab files: the root certificate (the one thing
we trust), the issuing CA certificate, and the two revocation lists (CRLs).
Nothing is downloaded from the internet.
"""
import asyncio
import datetime as dt
import glob
import io
import logging
import os
import re

from asn1crypto import crl as asn1_crl, pem, x509 as asn1_x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import CertificateValidator, ValidationContext
from pyhanko_certvalidator.errors import (PathBuildingError, PathValidationError,
                                          RevokedError, InvalidCertificateError)

logging.disable(logging.CRITICAL)          # keep pyHanko's long tracebacks out of the logs

LAB = os.environ.get("LAB_DIR", "/lab")
ROOT_CRT = f"{LAB}/root.crt"
ISSUING_CRT = f"{LAB}/issuing.crt"
ISSUING_CRL = f"{LAB}/issuing.crl"
ROOT_CRL = f"{LAB}/root.crl"
DOC_SIGNING_EKU = "1.3.6.1.5.5.7.3.36"     # "document signing" purpose


def now():
    return dt.datetime.now(dt.timezone.utc)


def _der(data: bytes) -> bytes:
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    return data


def load_cert(data: bytes) -> asn1_x509.Certificate:
    return asn1_x509.Certificate.load(_der(data))


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _crls():
    out = []
    for p in (ISSUING_CRL, ROOT_CRL):
        if os.path.exists(p):
            out.append(asn1_crl.CertificateList.load(_der(_read(p))))
    return out


def context():
    """A fresh 'who do we trust' context, built from the lab files each time,
    so a new revocation list is used as soon as publish-crl.sh writes it."""
    return ValidationContext(
        trust_roots=[load_cert(_read(ROOT_CRT))],
        other_certs=[load_cert(_read(ISSUING_CRT))],
        crls=_crls(),
        allow_fetching=False,
        revocation_mode="hard-fail",   # fail closed: no fresh list = not trusted
    )


# ---------------------------------------------------------------- helpers
def name_of(cert):
    n = cert.subject.native
    return n.get("common_name", "(no name)")


def org_of(cert):
    n = cert.subject.native
    return ", ".join(x for x in (n.get("organization_name"), n.get("organizational_unit_name")) if x) or "-"


def fingerprint(cert):
    return ":".join(f"{b:02X}" for b in cert.sha256)[:47] + "..."


def kind_of(cert):
    """Plain-language certificate type, from its 'allowed uses'."""
    bc = cert.basic_constraints_value
    if bc is not None and bc["ca"].native:
        return "Certificate authority (CA)"
    eku = cert.extended_key_usage_value
    uses = set(eku.native) if eku is not None else set()
    if "server_auth" in uses:
        return "Website (server) certificate"
    if "client_auth" in uses:
        return "Hub device (client) certificate"
    if DOC_SIGNING_EKU in uses or "1.3.6.1.5.5.7.3.36" in [u.dotted for u in (eku or [])]:
        return "Document-signing certificate"
    return "Other / unknown type"


def days_left(cert):
    return (cert.not_valid_after - now()).days


def revoked_entry(cert):
    """Look the certificate's serial number up in our own revocation lists.
    (Hub certificates carry no 'where is the CRL' link, so we check directly.)"""
    for c in _crls():
        tbs = c["tbs_cert_list"]
        if tbs["issuer"] != cert.issuer:
            continue
        for item in tbs["revoked_certificates"] or []:
            if item["user_certificate"].native == cert.serial_number:
                reason = None
                for ext in item["crl_entry_extensions"] or []:
                    if ext["extn_id"].native == "crl_reason":
                        reason = ext["extn_value"].native
                return dict(date=item["revocation_date"].native, reason=(reason or "unspecified").replace("_", " "))
    return None


def crl_status():
    """Is each revocation list still fresh? (R7: they expire and must be re-published.)"""
    rows = []
    for label, p in (("Issuing CA list", ISSUING_CRL), ("Root CA list", ROOT_CRL)):
        if not os.path.exists(p):
            rows.append(dict(label=label, ok=False, next=None, revoked=0,
                             text="Missing - run ./scripts/publish-crl.sh"))
            continue
        c = asn1_crl.CertificateList.load(_der(_read(p)))
        nxt = c["tbs_cert_list"]["next_update"].native
        revoked = len(c["tbs_cert_list"]["revoked_certificates"] or [])
        hours = (nxt - now()).total_seconds() / 3600
        if hours < 0:
            rows.append(dict(label=label, ok=False, next=nxt, revoked=revoked,
                             text=f"EXPIRED on {nxt:%d %b %Y}. Run ./scripts/publish-crl.sh"))
        elif hours < 48:
            rows.append(dict(label=label, ok=None, next=nxt, revoked=revoked,
                             text=f"Expires {nxt:%d %b %Y %H:%M} UTC - re-publish soon"))
        else:
            rows.append(dict(label=label, ok=True, next=nxt, revoked=revoked,
                             text=f"Fresh until {nxt:%d %b %Y}"))
    return rows


def crl_fresh_for(cert):
    """Is the revocation list from THIS certificate's issuer still in date?"""
    for c in _crls():
        if c["tbs_cert_list"]["issuer"] == cert.issuer:
            return c["tbs_cert_list"]["next_update"].native > now()
    return False


def crls_fresh():
    return all(r["ok"] is not False for r in crl_status())


# ---------------------------------------------------------------- certificate check
def check_certificate(data: bytes, filename="certificate"):
    try:
        cert = load_cert(data)
    except Exception:
        return dict(verdict="bad", headline="This is not a certificate file we can read",
                    explain="Upload a .crt or .pem certificate, or a signed PDF.", steps=[], details=[])

    steps = []   # each: (ok True/False/None, title, plain explanation)
    verdict, headline, explain = "good", "Genuine Jatrapath certificate", ""
    validator = CertificateValidator(cert, validation_context=context())
    try:
        rev = revoked_entry(cert)
        if rev:
            raise _Revoked(f"revoked on {rev['date']:%d %b %Y %H:%M} UTC, reason: {rev['reason']}")
        if cert.self_signed in ("yes", "maybe") and cert.sha256 != load_cert(_read(ROOT_CRT)).sha256:
            raise _Untrusted("self-signed, not our root")
        asyncio.run(validator.async_validate_usage(set()))
        steps.append((True, "Issued by our CA chain", "It leads up to the Jatrapath Root CA through the Issuing CA."))
        steps.append((True, "In date", f"Valid until {cert.not_valid_after:%d %b %Y} ({days_left(cert)} days left)."))
        is_root = cert.sha256 == load_cert(_read(ROOT_CRT)).sha256
        if not is_root and not crl_fresh_for(cert):
            steps.append((None, "Revocation could not be confirmed", "Our revocation list has expired, so we fail closed."))
            verdict, headline = "warn", "Cannot confirm - revocation list is out of date"
            explain = "Run ./scripts/publish-crl.sh, then check again (fail-closed, R7)."
        else:
            steps.append((True, "Not revoked", "It is not on our revocation list (CRL)."))
        left = days_left(cert)
        if verdict == "good" and left <= 30:
            level = "CRITICAL" if left <= 7 else ("WARNING" if left <= 14 else "NOTICE")
            verdict, headline = "warn", f"Genuine, but expires in {left} days ({level})"
            explain = "Renew it now so the hub or service does not stop working (expiry warning, R7)."
    except (RevokedError, _Revoked) as e:
        steps.append((True, "Issued by our CA chain", "It leads up to the Jatrapath Root CA."))
        steps.append((False, "Revoked", "Our revocation list says this certificate was cancelled: " + _clean(e)))
        verdict, headline = "bad", "REVOKED - do not trust this certificate"
        explain = "It was cancelled (for example its key was stolen). The upload service refuses it."
    except (PathBuildingError, _Untrusted):
        steps.append((False, "Not issued by our CA",
                      f"It was signed by \"{cert.issuer.native.get('common_name', '?')}\", which is not in our chain of trust."))
        verdict, headline = "bad", "UNTRUSTED - not issued by Jatrapath's CA"
        explain = "Anyone can make a certificate with any name. Only ones signed by our CA count."
    except (PathValidationError, InvalidCertificateError) as e:
        msg = _clean(e)
        if "expired" in msg.lower() or cert.not_valid_after < now():
            steps.append((True, "Issued by our CA chain", "It leads up to the Jatrapath Root CA."))
            steps.append((False, "Expired", f"It stopped being valid on {cert.not_valid_after:%d %b %Y}."))
            verdict, headline = "bad", "EXPIRED - no longer valid"
            explain = "An expired certificate is refused, even though our CA issued it."
        elif "revocation" in msg.lower() or "crl" in msg.lower():
            steps.append((None, "Revocation could not be confirmed", msg))
            verdict, headline = "warn", "Cannot confirm - revocation list is out of date"
            explain = "We fail closed: without a fresh CRL nothing is fully trusted. Run ./scripts/publish-crl.sh."
        else:
            steps.append((False, "Chain check failed", msg))
            verdict, headline = "bad", "NOT VALID"
    details = [
        ("Name", name_of(cert)), ("Organisation", org_of(cert)), ("Type", kind_of(cert)),
        ("Issued by", cert.issuer.native.get("common_name", "?")),
        ("Valid from", f"{cert.not_valid_before:%d %b %Y}"), ("Valid until", f"{cert.not_valid_after:%d %b %Y}"),
        ("Serial number", format(cert.serial_number, "X")), ("SHA-256 fingerprint", fingerprint(cert)),
    ]
    return dict(verdict=verdict, headline=headline, explain=explain, steps=steps, details=details,
                what="certificate", filename=filename)


# ---------------------------------------------------------------- signed PDF check
def check_pdf(data: bytes, filename="document.pdf"):
    try:
        reader = PdfFileReader(io.BytesIO(data), strict=False)
        sigs = reader.embedded_signatures
    except Exception:
        return dict(verdict="bad", headline="This PDF could not be read", explain="The file is damaged or not a PDF.",
                    steps=[], details=[], what="pdf", filename=filename)
    if not sigs:
        return dict(verdict="bad", headline="NOT SIGNED - no digital signature found",
                    explain="A genuine Jatrapath statement always carries a finance officer's digital signature. "
                            "A scanned signature image does not count.",
                    steps=[(False, "Digital signature", "None found in this file.")], details=[], what="pdf",
                    filename=filename)

    sig = sigs[0]
    st = validate_pdf_signature(sig, context())
    cert = st.signing_cert
    eku = cert.extended_key_usage_value
    eku_dotted = {u.dotted for u in eku} if eku is not None else set()
    right_type = DOC_SIGNING_EKU in eku_dotted
    officer = name_of(cert).endswith("(Finance Officer)")

    steps = [(True, "Digital signature found", f"Signed by {name_of(cert)}.")]
    if st.intact and st.valid:
        steps.append((True, "Not changed since signing", "Every byte still matches what the officer signed."))
    else:
        steps.append((False, "CHANGED after signing", "The content no longer matches the signature. Someone edited it."))
    if st.coverage is not None and st.coverage.name != "ENTIRE_FILE":
        steps.append((None, "Extra changes were added after signing", "Part of the file is not covered by the signature."))

    trust_note = str(getattr(st, "trust_problem_indic", "") or "")
    if not st.revoked and revoked_entry(cert):
        st_revoked = True
    else:
        st_revoked = bool(st.revoked)
    if st_revoked:
        steps.append((True, "Issued by our CA chain", "The officer's certificate comes from the Jatrapath CA."))
        steps.append((False, "Signer's certificate is REVOKED", "Our revocation list says this officer's key was cancelled."))
    elif st.trusted:
        steps.append((True, "Issued by our CA chain", "The officer's certificate leads up to the Jatrapath Root CA."))
        steps.append((True, "Signer not revoked", "Checked against our current revocation list."))
    elif not crl_fresh_for(cert):
        steps.append((None, "Revocation could not be confirmed", "Our revocation list has expired, so we fail closed."))
    else:
        steps.append((False, "Not issued by our CA", "The signer's certificate is not part of the Jatrapath chain of trust."))
    steps.append((right_type and officer, "Right kind of signer",
                  "A document-signing certificate for a Finance Officer." if right_type and officer
                  else "This certificate is not a Jatrapath finance officer's document-signing certificate."))

    if not (st.intact and st.valid):
        verdict, headline = "bad", "FORGED / EDITED - do not trust this statement"
        explain = "The PDF was changed after the finance officer signed it (for example the amount)."
    elif st_revoked:
        verdict, headline = "bad", "SIGNER REVOKED - do not trust this statement"
        explain = "It was signed with a key that has been reported stolen or cancelled."
    elif not st.trusted and not crl_fresh_for(cert):
        verdict, headline = "warn", "Cannot confirm - revocation list is out of date"
        explain = "Run ./scripts/publish-crl.sh, then check again (fail-closed, R7)."
    elif not st.trusted:
        verdict, headline = "bad", "UNTRUSTED SIGNER - not signed by Jatrapath"
        explain = "The signature is real, but by someone outside our chain of trust."
    elif not (right_type and officer):
        verdict, headline = "bad", "WRONG SIGNER TYPE - not a finance officer's signature"
        explain = "Only document-signing certificates of finance officers may sign statements."
    else:
        verdict, headline = "good", "GENUINE - signed by Jatrapath and unchanged"
        explain = "This statement was signed by a Jatrapath finance officer and has not been edited."

    when = st.signer_reported_dt
    details = [
        ("Signed by", name_of(cert)), ("Organisation", org_of(cert)),
        ("Certificate issued by", cert.issuer.native.get("common_name", "?")),
        ("Signed at (signer's clock)", f"{when:%d %b %Y %H:%M} UTC" if when else "-"),
        ("Certificate valid until", f"{cert.not_valid_after:%d %b %Y}"),
        ("SHA-256 fingerprint", fingerprint(cert)),
        ("pyHanko summary", st.summary()),
    ]
    return dict(verdict=verdict, headline=headline, explain=explain, steps=steps, details=details,
                what="pdf", filename=filename)


def check_file(data: bytes, filename: str):
    if data[:5] == b"%PDF-" or filename.lower().endswith(".pdf"):
        return check_pdf(data, filename)
    return check_certificate(data, filename)


class _Revoked(Exception):
    pass


class _Untrusted(Exception):
    pass


def _clean(e):
    return re.sub(r"\s+", " ", str(e)).strip()[:300]


# ---------------------------------------------------------------- lab overview
def lab_certificates():
    """Every public certificate in the lab (never keys), checked right now."""
    rows = []
    paths = [f"{LAB}/root.crt", f"{LAB}/issuing.crt", f"{LAB}/certs/server/server.crt"]
    for d in ("hubs", "signers", "rogue"):
        paths += sorted(glob.glob(f"{LAB}/certs/{d}/*.crt"))
    for p in paths:
        if not os.path.exists(p):
            continue
        r = check_certificate(_read(p), os.path.basename(p))
        r["path"] = p.replace(f"{LAB}/", "")
        r["name"] = dict(r["details"]).get("Name", "?") if r["details"] else "?"
        r["type"] = dict(r["details"]).get("Type", "?") if r["details"] else "?"
        r["until"] = dict(r["details"]).get("Valid until", "?") if r["details"] else "?"
        try:
            r["days"] = days_left(load_cert(_read(p)))
        except Exception:
            r["days"] = None
        rows.append(r)
    return rows


def chain():
    out = []
    for p in (ROOT_CRT, ISSUING_CRT, f"{LAB}/certs/server/server.crt"):
        if os.path.exists(p):
            c = load_cert(_read(p))
            out.append(dict(name=name_of(c), issuer=c.issuer.native.get("common_name"), type=kind_of(c),
                            until=f"{c.not_valid_after:%d %b %Y}", algo=c.public_key.algorithm.upper() + " " +
                            str(c.public_key.curve[1] if c.public_key.algorithm == "ec" else c.public_key.bit_size),
                            fp=fingerprint(c)))
    return out
