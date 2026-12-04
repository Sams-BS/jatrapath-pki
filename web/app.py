"""Jatrapath Courier lab website (Flask).

nginx (the 'server' container) does all the TLS work and passes requests here.
This app only shows pages and runs the checks in checks.py.
All data is fake. University lab system.
"""
import datetime as dt
import glob
import html as _html
import os
import re

from flask import Flask, abort, redirect, render_template, request, send_from_directory
import markdown as md

import checks

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024   # 10 MB upload limit

LAB = checks.LAB
INBOX = os.environ.get("INBOX_DIR", "/data/inbox")

import evidence

TESTS = {k: (v["category"], v["req"], v["plain"]) for k, v in evidence.BY_ID.items()}
CATEGORY_MINIMUM = evidence.CATEGORY_MINIMUM
CATEGORY_ORDER = evidence.CATEGORY_ORDER
SHOTS = f"{LAB}/evidence/screenshots"
DOCS = f"{LAB}/docs"


@app.context_processor
def everywhere():
    return dict(crl_rows=checks.crl_status(), crl_ok=checks.crls_fresh(), nav=request.path,
                tls_now=request.headers.get("X-TLS-Protocol", ""))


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
    return render_template("hubs.html", log=upload_log(), inbox=inbox_files(), network=hub_network())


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


# ------------------------------------------------------------------ extra pages
def screenshot_for(eid):
    for ext in ("png", "jpg", "jpeg"):
        name = f"{eid}.{ext}"
        if os.path.exists(f"{SHOTS}/{name}"):
            return name
    return None


@app.route("/evidence/img/<name>")
def evidence_img(name):
    if not re.fullmatch(r"[EW]-\w+\.(png|jpe?g)", name):
        abort(404)
    return send_from_directory(SHOTS, name)


def run_results():
    run_name, rows = latest_test_run()
    return run_name, {r["id"]: r["result"] for r in rows}


@app.route("/evidence")
def evidence_gallery():
    run_name, results = run_results()
    cat = request.args.get("cat")
    items = []
    for i in evidence.ITEMS:
        e = dict(evidence.BY_ID[i[0]])
        if cat and e["category"] != cat:
            continue
        e["shot"] = screenshot_for(e["id"])
        e["result"] = results.get(e["id"])
        items.append(e)
    web = [dict(id=w[0], title=w[1], page=w[2], shot=screenshot_for(w[0])) for w in evidence.WEB_SHOTS]
    have = sum(1 for e in items if e["shot"]) + sum(1 for w in web if w["shot"])
    cats = [c for c in evidence.CATEGORY_ORDER if any(x[1] == c for x in evidence.ITEMS)]
    return render_template("evidence.html", items=items, web=web, cats=cats, cat=cat, have=have,
                           run_name=run_name, threats=evidence.THREATS)


@app.route("/test-table")
def test_table():
    run_name, results = run_results()
    rows = []
    for i in evidence.ITEMS:
        e = dict(evidence.BY_ID[i[0]])
        e["result"] = results.get(e["id"], "not run")
        e["shot"] = screenshot_for(e["id"])
        e["threat_name"] = evidence.THREATS.get(e["threat"], "")
        rows.append(e)
    return render_template("test_table.html", rows=rows, run_name=run_name)


@app.route("/diagrams")
def diagrams():
    return render_template("diagrams.html")


@app.route("/report")
def report():
    path = f"{DOCS}/report.md"
    if not os.path.exists(path):
        return render_template("report.html", sections=[], missing=True)
    with open(path, encoding="utf-8") as f:
        text = f.read()
    parts = re.split(r"(?m)^## ", text)
    sections = []
    for p in parts[1:]:
        title, _, body = p.partition("\n")
        sid = "s" + (re.match(r"(\d+)", title).group(1) if re.match(r"(\d+)", title) else str(len(sections) + 1))
        body_html = md.markdown(body, extensions=["tables"])
        sections.append(dict(id=sid, title=title.strip(), html=body_html))
    return render_template("report.html", sections=sections, missing=False)


ROLES = {
    "customer": dict(name="Customer", who="Tanvir (synthetic)", icon="&#128100;",
                     does="Tracks parcels on the portal.", cert="None needed. Trusts the portal's server certificate.",
                     protects="HTTPS with TLS 1.3, HSTS, no old TLS (R5).",
                     links=[("Home: track a parcel", "/"), ("How it works", "/how-it-works")], certfile="certs/server/server.crt"),
    "merchant": dict(name="Merchant", who="Rangdhonu Fashion House (synthetic)", icon="&#128717;",
                     does="Receives signed COD settlement statements and checks them.",
                     cert="None needed. Checks the finance officer's signature.",
                     protects="Digital signatures on statements (R8).",
                     links=[("My statements", "/merchant"), ("Check a document", "/verify")], certfile="certs/signers/fo-rahim.crt"),
    "hub": dict(name="Hub staff", who="Chattogram hub PC", icon="&#128666;",
                does="Uploads the day's delivery files to head office.",
                cert="hub-ctg.crt (hub client certificate, 1 year).",
                protects="Mutual TLS: no valid certificate, no upload (R6, R7).",
                links=[("Hub uploads", "/hubs"), ("Diagram D4", "/diagrams#d4")], certfile="certs/hubs/hub-ctg.crt"),
    "finance": dict(name="Finance officer", who="fo-rahim (Finance Officer)", icon="&#9997;",
                    does="Signs COD statements with a personal document-signing key (pyHanko, on the officer's own machine).",
                    cert="fo-rahim.crt (document signing, 730 days). The key never goes on this website.",
                    protects="Signatures that break on any edit; revocation if a key is stolen (R8, R9).",
                    links=[("Statements", "/merchant"), ("Diagram D5", "/diagrams#d5")], certfile="certs/signers/fo-rahim.crt"),
    "admin": dict(name="IT / PKI officer", who="it-officer-1 and it-officer-2", icon="&#128273;",
                  does="Issues and revokes certificates (two approvers), publishes CRLs, watches expiry and logs.",
                  cert="Uses the Issuing CA through scripts/ca-request.sh. The root stays offline.",
                  protects="Dual approval, alerts, offline root, fail-closed CRL (R4, R7, R13).",
                  links=[("Certificates", "/certificates"), ("Security tests", "/tests"), ("Evidence", "/evidence")],
                  certfile="ca/issuing/issuing.crt"),
}


@app.route("/portals")
def portals():
    return render_template("portals.html", roles=ROLES)


@app.route("/portal/<role>")
def portal(role):
    r = ROLES.get(role) or abort(404)
    path = r["certfile"].replace("ca/issuing/", "")     # the Issuing CA cert is mounted as /lab/issuing.crt
    full = f"{LAB}/{path}"
    cert = checks.check_certificate(open(full, "rb").read(), os.path.basename(full)) if os.path.exists(full) else None
    return render_template("portal.html", r=r, role=role, cert=cert)


@app.route("/statements/<name>")
def statement_file(name):
    if name not in statement_files():
        abort(404)
    return send_from_directory(f"{LAB}/statements", name, as_attachment=True)


def hub_network():
    cities = {"hub-ctg": "Chattogram", "hub-khl": "Khulna", "hub-syl": "Sylhet", "hub-raj": "Rajshahi", "hub-old": "Old test hub"}
    rows = []
    for c in checks.lab_certificates():
        if c["path"].startswith("certs/hubs/"):
            key = os.path.basename(c["path"]).replace(".crt", "")
            rows.append(dict(city=cities.get(key, key), name=c["name"], verdict=c["verdict"], headline=c["headline"], until=c["until"]))
    return rows


@app.route("/health")
def health():
    return "ok\n"


@app.errorhandler(413)
def too_big(_):
    return render_template("verify.html", result=dict(verdict="bad", headline="File too large",
                           explain="The limit is 10 MB.", steps=[], details=[])), 413
