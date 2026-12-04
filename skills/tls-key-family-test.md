---
name: tls-key-family-test
description: Crypto compliance of a TLS endpoint. Load when asked whether a host supports RSA, ECDSA, X25519, ML-KEM or hybrid post-quantum TLS, about PQC readiness, or why a handshake fails.
max_steps: 8
---
## TLS key family test
Run tls_check with the URL or host:port the user gave (default port 443). Only hosts the user named in
this chat can be tested. It performs read-only handshakes for RSA and ECDSA certificates, X25519,
P-256 and P-384, ML-KEM-512/768/1024, the three hybrid groups, and the default preference.

## Report
- Verdict first: certificate state and PQC key-exchange readiness.
- Certificate warnings, hostname mismatches and expiry are findings; never ignore them.
- "Accepted" means the handshake completed. It does not prove production security.
- "Not tested" means the local OpenSSL lacks the option. It is unknown, not rejected.
- Hybrid X25519MLKEM768 accepted: classical clients keep working and capable clients get PQC.
- Only pure classical groups accepted: recommend enabling X25519MLKEM768 on the TLS terminator
  (needs a library such as OpenSSL 3.5 or newer), keeping X25519 as fallback.
- ML-DSA and SLH-DSA certificates are not tested; say so if asked about PQC signatures.
- Recommend changes only. Never claim to have changed anything.

## Compare or diagnose
To compare endpoints, run tls_check once per host. To diagnose a failure, quote the Detail column of
the rejected test.
