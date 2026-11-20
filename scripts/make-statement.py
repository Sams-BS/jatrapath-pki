import sys
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

out = sys.argv[1]
c = canvas.Canvas(out, pagesize=A4, pageCompression=0)
c.setFont("Helvetica-Bold", 16)
c.drawString(60, 790, "Jatrapath Courier Ltd. (LAB - FICTIONAL)")
c.setFont("Helvetica", 12)
c.drawString(60, 765, "COD Settlement Statement No. JC-2026-0001")
lines = [
    "Merchant: Rangdhonu Fashion House (synthetic)",
    "Period: 01-15 November 2026",
    "Parcels delivered: 214",
    "Cash collected (COD): BDT 412,600",
    "Delivery charges: BDT 21,400",
    "Amount paid to merchant: BDT 391,200",
    "Paid to: bKash 01XXXXXXXXX (synthetic)",
]
y = 730
for line in lines:
    c.drawString(60, y, line)
    y -= 22
c.drawString(60, y - 20, "Digitally signed by a Jatrapath finance officer.")
c.drawString(60, y - 40, "Check the signature in Adobe Acrobat Reader (see the guide).")
c.save()
print("Created", out)