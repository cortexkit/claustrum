# Paired desktop RSA approval samples

This set complements v1's P-256 samples. `cases.json` records actual route replies;
the Callosum rosters are scripted inputs. The desktop has a `fed-app:` bind and
the phone has a production-attested `fed-phone:` bind. Federation member mapping
and paired approver route mapping are both enabled.
The recorded cases run in order against one vault. The wrong-exponent and phone
cases run before the valid registration, as does the proof over the inner RSA
key. The correct proof is SHA-256 over the full decoded SubjectPublicKeyInfo.

The successful `secret.approve` and `access.approve` cases use the fixed
statements in this sample. The test signs the unchanged canonical envelopes
using a synthetic RSA 2048 key and PKCS#1 v1.5 with SHA-256. A P-256 answer over
the same secret envelope is refused before a valid RSA answer consumes it.

Regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module
--features credentials-core/test-support app_approval_samples_rsa_v2_regenerate_byte_for_byte`.
Without the environment variable, the same test checks `cases.json` and
`SHA256SUMS` byte for byte.

A future Windows Hello capture can be added as a separate pinned case with
its public SPKI, canonical envelope and signature. This synthetic recording
does not attest to Hello behavior and contains no Windows private key.
