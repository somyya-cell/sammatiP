"""A stand-in for a Consent Manager: sends one signed `consent.granted` event to a running `sammati serve`.

    sammati init ./work && sammati serve ./work &
    python examples/consent-manager-sender.py ./work

The wire format is Sammati's own design (see docs/LIMITATIONS.md); it is not an official standard.
"""
import hashlib
import hmac
import http.client
import json
import os
import sys
import time

work = sys.argv[1] if len(sys.argv) > 1 else "./work"
with open(os.path.join(work, "keys", "webhook.secret"), "rb") as fh:
    secret = fh.read()
body = json.dumps({"event_id": f"evt-{int(time.time())}-demo", "type": "consent.granted", "purpose": "newsletter", "purpose_version": 1,
                   "principal": {"email": "reader@example.com"}, "consent_manager": "cm-demo", "artefact_id": "a-1", "language": "en"}).encode()
ts = int(time.time())
sig = "v1=" + hmac.new(secret, str(ts).encode() + b"." + body, hashlib.sha256).hexdigest()
c = http.client.HTTPConnection("127.0.0.1", 8480, timeout=10)
c.request("POST", "/v1/webhooks/consent-manager", body=body, headers={"Content-Type": "application/json", "X-Sammati-Timestamp": str(ts), "X-Sammati-Signature": sig})
r = c.getresponse()
print(r.status, r.read().decode())
