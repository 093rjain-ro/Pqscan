# pqscan — Post-Quantum Cryptography Inventory Scanner

Scans a codebase for recognizable cryptography patterns and generates a
**Cryptographic Bill of Materials (CBOM)** with file locations, severity, and
migration priorities. Its transition context is based on
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).

## Why this exists

Long-lived sensitive data encrypted with public-key algorithms such as RSA and
elliptic-curve Diffie–Hellman may be exposed to future quantum attacks. NIST's
transition guidance makes cryptographic inventory an important planning activity.
pqscan helps teams find likely usage so they can validate it with code owners.

## Quick start

python PQSCAN.py scan C:\path\to\project                  # console summary
python PQSCAN.py scan . --format json --out cbom.json     # machine-readable CBOM
python PQSCAN.py scan . --format html --out report.html   # shareable report

## What it detects

| Layer | Examples |
| --- | --- |
| Python | PyCryptodome, cryptography (RSA/EC/Ed25519/ECDH), ssl configs |
| JS/TS | node:crypto, jsonwebtoken (RS256/ES256/EdDSA), elliptic, tweetnacl |
| Java | KeyPairGenerator/KeyAgreement/Signature (RSA, EC, ECDH, EdDSA) |
| Go | rsa/ecdsa/ed25519/x509, crypto/ecdh |
| C/C++ | OpenSSL EVP_PKEY_RSA / EVP_PKEY_EC / ECDH |
| C# | RSA, ECDSA, ECDH, and DSA APIs |
| Config | nginx/openssl TLS settings, cipher suites, certificates |
| Files | PEM/key/crt/p12/jks/ppk key material |
| Dependencies | requirements.txt, package.json, pom.xml, go.mod |

## Scope and limitations

pqscan is a local, pattern-based inventory aid, not a complete cryptographic
analysis or compliance assessment. It can miss indirect use, aliases, generated
code, and patterns it does not recognize; matches need human review. It skips
common generated/vendor directories and files larger than 2 MiB. Binary and
network scanning are not implemented.

## Output

- Severity: **VULNERABLE** (quantum-vulnerable public-key use) / **TRANSITION** (selected TLS settings) / **SAFE** (recognized PQC and symmetric patterns)
- Migration priority: LOW / MEDIUM / HIGH / CRITICAL
- Recommended PQC replacements per finding class (FIPS 203/204/205)

## Launch articles

- [Your Codebase Has a 2030 Cryptography Milestone](blog/01-2030-cryptography-milestone.md)
- [Inventory Before You Migrate](blog/02-inventory-before-migration.md)
- [From Inventory to CI Guardrails](blog/03-inventory-to-ci-guardrails.md)

## Tests

Run the focused regression suite with:

```powershell
python -m unittest discover -s tests -v
```

## Roadmap

- [ ] Binary scanning (compiled artifacts, Docker images)
- [ ] GitHub Action + pre-commit hook (CI crypto guardrail)
- [ ] CycloneDX CBOM export for enterprise compliance tools
- [ ] Network scan mode (live TLS/X.509 inspection)
- [ ] Auto-generated migration plan per finding

## License

MIT — built as an open-source PQC migration tool.