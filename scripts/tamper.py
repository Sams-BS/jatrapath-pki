import sys
data = open(sys.argv[1], "rb").read()
forged = data.replace(b"391,200", b"891,200")
if forged == data:
    sys.exit("Amount not found - nothing changed")
open(sys.argv[2], "wb").write(forged)
print("Forged copy written to", sys.argv[2])