"""Jatrapath Courier lab website (Flask).

nginx (the 'server' container) does all the TLS work and passes requests here.
This app only shows pages and runs the checks in checks.py.
All data is fake. University lab system.
"""
import datetime as dt
import glob
import os
import re

from flask import Flask, abort, redirect, render_template, request

import checks

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024   # 10 MB upload limit

LAB = checks.LAB
INBOX = os.environ.get("INBOX_DIR", "/data/inbox")

# What each test proves, in plain words, and which teacher category it counts for
TESTS = {
    "E-01": ("Chain and trust", "R4", "The Issuing CA really was signed by our Root CA"),
    "E-02": ("Chain and trust", "R4", "The website certificate is valid for portal.jatrapath.test"),
    "E-06": ("Chain and trust", "R4", "A visitor that does not trust our root gets an error (untrusted chain)"),
    "E-26": ("Chain and trust", "R3", "Connecting with the wrong host name is refused"),
    "E-10": ("Chain and trust", "R6", "A hub certificate from a fake (rogue) CA is refused"),
    "E-27": ("Wrong issuance", "R4", "A certificate request with only one approver is refused"),
    "E-28": ("Wrong issuance", "R4", "A certificate request for a name outside our policy is refused"),
    "E-33": ("Wrong issuance", "R4", "A hub (client) certificate cannot be used as a website certificate"),
    "E-11": ("Wrong issuance", "R6", "A website certificate cannot be used to upload as a hub (wrong type)"),
    "E-13": ("Expiry and revocation", "R6", "An expired hub certificate is refused"),
    "E-14": ("Expiry and revocation", "R7", "A revoked hub certificate is refused"),
    "E-15": ("Expiry and revocation", "R6", "Every refusal is written to the log with its reason"),
    "E-16": ("Expiry and revocation", "R7", "An expiry warning is raised before a certificate runs out"),
    "E-35": ("Expiry and revocation", "R7", "Live revoke: a working hub is revoked, then refused"),
    "E-20": ("Downgrade", "R5", "Old TLS 1.0 is refused"),
    "E-21": ("Downgrade", "R5", "Old TLS 1.1 is refused"),
    "E-22": ("Downgrade", "R5", "A cipher without forward secrecy is refused"),
    "E-23": ("Downgrade", "R5", "An old CBC cipher is refused"),
    "E-24": ("Downgrade", "R5", "Strong TLS 1.2 still works (for older devices)"),
    "E-25": ("Downgrade", "R5", "A TLS scanner finds nothing below our policy"),
    "E-17": ("Report signing", "R8", "A genuine signed statement verifies"),
    "E-18": ("Report signing", "R8", "An edited (forged) statement fails"),
    "E-19": ("Report signing", "R8", "A statement signed with a revoked key is flagged"),
    "E-38": ("Report signing", "R8", "The website says GENUINE for the real statement"),
    "E-39": ("Report signing", "R8", "The website says FORGED for the edited statement"),
    "E-40": ("Report signing", "R8", "The website flags the revoked signer"),
    "E-29": ("AI-driven threat", "R13", "An urgent 'MD on the phone' request without a 2nd approver is refused with an ALERT"),
    "E-29b": ("AI-driven threat", "R13", "The hub certificate is still valid afterwards (attack failed)"),
    "E-03": ("HTTPS website", "R5", "The portal loads over HTTPS"),
    "E-04": ("HTTPS website", "R5", "TLS 1.3 is used"),
    "E-05a": ("HTTPS website", "R5", "Plain HTTP is redirected to HTTPS"),
    "E-05b": ("HTTPS website", "R5", "HSTS header is sent"),
    "E-34": ("HTTPS website", "R5", "A network sniffer sees only encrypted data"),
    "E-07": ("Hub uploads", "R6", "The hub certificate is valid for client use"),
    "E-08": ("Hub uploads", "R6", "A hub with a valid certificate is accepted"),
    "E-09": ("Hub uploads", "R6", "An upload with no certificate is refused"),
    "E-42": ("Hub uploads", "R6", "A refused upload stores nothing"),
    "E-43": ("Hub uploads", "R6", "An accepted upload is stored"),
    "E-37": ("Key protection", "R9", "No private key is saved in Git"),
    "E-41": ("Key protection", "R9", "The website container cannot see any private key"),
}
CATEGORY_MINIMUM = {"Chain and trust": 3, "Wrong issuance": 2, "Expiry and revocation": 3,
                    "Downgrade": 2, "Report signing": 2, "AI-driven threat": 1}
CATEGORY_ORDER = list(CATEGORY_MINIMUM) + ["HTTPS website", "Hub uploads", "Key protection", "Other"]


@app.context_processor
def everywhere():
    return dict(crl_rows=checks.crl_status(), crl_ok=checks.crls_fresh(), nav=request.path)


def tls_info():
    return dict(protocol=request.headers.get("X-TLS-Protocol", "unknown"),
                cipher=request.headers.get("X-TLS-Cipher", "unknown"),
                group=request.headers.get("X-TLS-Group", "unknown"))


# ------------------------------------------------------------------ pages
@app.route("/")
def home():
    return render_template("home.html", tls=tls_info())


@app.route("/how-it-works")
def how():
    return render_template("how.html", chain=checks.chain(), tls=tls_info())


@app.route("/merchant.html")
def old_merchant():
    return redirect("/merchant", 301)


def statement_files():
    return sorted(os.path.basename(p) for p in glob.glob(f"{LAB}/statements/*.pdf"))


@app.route("/merchant")
def merchant():
    files = statement_files()
    result = None
    name = request.args.get("check")
    if name:
        if name not in files:
            abort(404)
        with open(f"{LAB}/statements/{name}", "rb") as f:
            result = checks.check_pdf(f.read(), name)
    return render_template("merchant.html", files=files, result=result)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    result = None
    if request.method == "POST":
        f = request.files.get("document")
        if not f or not f.filename:
            result = dict(verdict="bad", headline="No file chosen", explain="Pick a PDF or certificate first.",
                          steps=[], details=[])
        else:
            result = checks.check_file(f.read(), os.path.basename(f.filename))
    return render_template("verify.html", result=result)


@app.route("/certificates")
def certificates():
    return render_template("certificates.html", rows=checks.lab_certificates(), chain=checks.chain())


# ------------------------------------------------------------------ hub uploads
LOG_RE = re.compile(r'^(\S+) ip=(\S+) "(\S+) (\S+)[^"]*" status=(\d+) verify=(.*?) client="([^"]*)"')


def plain_reason(verify):
    v = verify.lower()
    if v == "success":
        return "Valid hub certificate"
    if v == "none":
        return "No certificate shown"
    if "crl has expired" in v or "crl is not yet valid" in v or "unable to get certificate crl" in v:
        return "Revocation list expired - refused until it is re-published"
    if "revoked" in v:
        return "Revoked certificate"
    if "expired" in v:
        return "Expired certificate"
    if "purpose" in v:
        return "Wrong certificate type"
    if "issuer" in v or "self" in v or "unable" in v:
        return "Untrusted CA (not ours)"
    return verify.replace("FAILED:", "")


def upload_log(limit=15):
    path = f"{LAB}/logs/upload.log"
    rows = []
    if os.path.exists(path):
        with open(path, errors="replace") as f:
            lines = f.readlines()[-200:]
        for line in reversed(lines):
            m = LOG_RE.match(line)
            if not m:
                continue
            when, ip, method, url, status, verify, client = m.groups()
            cn = re.search(r"CN=([^,]+)", client)
            rows.append(dict(when=when.replace("T", " ")[:19], method=method, status=status,
                             accepted=verify == "SUCCESS" and status.startswith("2"),
                             who=cn.group(1) if cn else "(none)",
                             reason=plain_reason(verify) if not (verify == "SUCCESS" and not status.startswith("2"))
                             else f"Valid certificate, but the server had an error (status {status})"))
            if len(rows) >= limit:
                break
    return rows


def inbox_files():
    out = []
    for p in sorted(glob.glob(f"{INBOX}/*/*"), key=os.path.getmtime, reverse=True)[:20]:
        out.append(dict(hub=os.path.basename(os.path.dirname(p)), name=os.path.basename(p),
                        size=os.path.getsize(p),
                        when=dt.datetime.fromtimestamp(os.path.getmtime(p)).strftime("%Y-%m-%d %H:%M:%S")))
    return out


@app.route("/hubs")
def hubs():
    return render_template("hubs.html", log=upload_log(), inbox=inbox_files())


@app.route("/hub-upload", methods=["GET", "POST"])
def hub_upload():
    # Only the upload gateway (nginx, upload.jatrapath.test) may call this, and
    # only after it has checked the hub's certificate (mutual TLS).
    if request.headers.get("X-Upload-Gateway") != "mtls" or request.headers.get("X-Client-Verify") != "SUCCESS":
        abort(403)
    dn = request.headers.get("X-Client-DN", "")
    m = re.search(r"CN=([A-Za-z0-9.-]+)", dn)
    hub = m.group(1) if m else "unknown-hub"
    if request.method == "GET":
        return f"ACCEPTED: upload from {dn}\n", 200, {"Content-Type": "text/plain"}
    f = request.files.get("file")
    if not f or not f.filename:
        return "ERROR: send the file as -F file=@yourfile\n", 400, {"Content-Type": "text/plain"}
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(f.filename))[:80] or "upload.bin"
    os.makedirs(f"{INBOX}/{hub}", exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = f"{INBOX}/{hub}/{stamp}-{safe}"
    try:
        f.save(path)
    except PermissionError:
        return ("ERROR: the website cannot write to the hub-inbox folder. "
                "Fix: sudo chown -R 1000:1000 hub-inbox\n"), 500, {"Content-Type": "text/plain"}
    return f"ACCEPTED: stored {os.path.basename(path)} for {hub}\n", 200, {"Content-Type": "text/plain"}


# ------------------------------------------------------------------ test dashboard
def latest_test_run():
    runs = sorted(glob.glob(f"{LAB}/evidence/test-run-*.txt"))
    if not runs:
        return None, []
    path = runs[-1]
    rows = []
    with open(path, errors="replace") as f:
        for line in f:
            m = re.match(r"^(PASS|FAIL|SKIP)\s+(E-\w+)\s+(.*)$", line.rstrip())
            if m:
                res, tid, desc = m.groups()
                cat, req, plain = TESTS.get(tid, ("Other", "", desc))
                rows.append(dict(result=res, id=tid, desc=desc.strip(), category=cat, req=req, plain=plain))
    return os.path.basename(path), rows


def issuance_log(limit=8):
    path = f"{LAB}/logs/issuance.log"
    rows = []
    if os.path.exists(path):
        with open(path, errors="replace") as f:
            for line in f.readlines()[-limit:][::-1]:
                parts = line.strip().split(" ", 2)
                if len(parts) == 3:
                    rows.append(dict(when=parts[0].replace("T", " ").rstrip("Z"), action=parts[1], rest=parts[2]))
    return rows


@app.route("/tests")
def tests():
    run_name, rows = latest_test_run()
    groups = []
    for cat in CATEGORY_ORDER:
        items = [r for r in rows if r["category"] == cat]
        if items:
            passed = sum(1 for r in items if r["result"] == "PASS")
            groups.append(dict(name=cat, rows=items, passed=passed, minimum=CATEGORY_MINIMUM.get(cat)))
    total_pass = sum(1 for r in rows if r["result"] == "PASS")
    total_fail = sum(1 for r in rows if r["result"] == "FAIL")
    return render_template("tests.html", run_name=run_name, groups=groups, total_pass=total_pass,
                           total_fail=total_fail, certs=checks.lab_certificates(), issuance=issuance_log(),
                           uploads=upload_log(6))


@app.route("/health")
def health():
    return "ok\n"


@app.errorhandler(413)
def too_big(_):
    return render_template("verify.html", result=dict(verdict="bad", headline="File too large",
                           explain="The limit is 10 MB.", steps=[], details=[])), 413
