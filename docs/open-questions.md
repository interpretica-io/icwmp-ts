# Open questions

| ID | Question | Affects | What the suite does |
|---|---|---|---|
| OQ-1 | Does a deployment use an HTTPS ACS URL by default, and with which CA bundle? | excluded TLS rows | tests the HTTP ACS of the test config |
| OQ-2 | What answer time to a Connection Request do the maintainers accept, and will they change the single CR thread (I-3)? | REQ-CR-3 | 20 s bound; cr_slow FAILED on both builds |
| OQ-3 | What memory may one SOAP request cost on a gateway? | REQ-SOAP-2 | 256 MB bound |
| OQ-4 | What stall may a download have before icwmp gives up? | REQ-XFER-1 | 90 s bound; the fix branch uses 60 s |
