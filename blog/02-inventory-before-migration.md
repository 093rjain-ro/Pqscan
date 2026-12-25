# Inventory Before You Migrate

*A cryptographic bill of materials is a starting point, not a migration plan.*

When a team hears “move to post-quantum cryptography,” the instinct is to look for
a replacement library. That is usually too early. First find where public-key
cryptography is used and what each use is doing.

An inventory should cover more than source-code calls. Check dependency manifests,
TLS and SSH configuration, certificates, private-key files, signing workflows,
and code that creates or verifies tokens. A single algorithm name can serve very
different purposes: key establishment, a digital signature, or a stored
certificate may have different owners and migration constraints.

## Make the first pass actionable

Run pqscan locally and save a report for review:

```powershell
python PQSCAN.py scan . --format json --out cbom.json
```

For each finding, ask:

1. Is this executable code, a test, documentation, or an unused dependency?
2. Is the algorithm actually active, and what system owns it?
3. Does it protect data in transit, stored data, or a signature that must remain
   verifiable?
4. How long must that data or signature remain trustworthy?
5. What approved library and migration approach fit the system?

NIST's [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) standardizes ML-KEM
for key establishment. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
standardizes ML-DSA, and
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) standardizes SLH-DSA for
digital signatures. Those standards are useful references, not a reason to swap
algorithms without checking product support, protocol compatibility, and your
organization's requirements.

pqscan looks for recognizable source and configuration patterns. It does not
resolve every alias, inspect binaries, prove that a dependency is reachable, or
decide whether a match is operationally important. Review findings with service
owners, record exclusions with a reason, and keep the resulting inventory under
version control. That turns a scanner report into a migration backlog.

