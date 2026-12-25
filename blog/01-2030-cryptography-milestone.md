# Your Codebase Has a 2030 Cryptography Milestone

*A practical reason to inventory cryptography before choosing replacements.*

The cryptography that matters most is often not in a team’s main application code.
It may sit in a signing service, a certificate, a dependency, an old client, or a
deployment setting that nobody has reviewed in years.

That matters because a sufficiently capable quantum computer could undermine
widely deployed public-key algorithms such as RSA and elliptic-curve cryptography.
An attacker may also collect encrypted traffic today and keep it for decryption
later. The risk is greatest when information must remain confidential for a long
time; a migration decision should account for the data’s useful lifetime, not just
the date of the next software release.

NIST's [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) describes a transition
from quantum-vulnerable algorithms to post-quantum standards. Its milestones are
planning inputs, not a universal legal deadline for every private system. Teams
should check which laws, contracts, and sector rules apply to them. The practical
point is simpler: migration planning starts with knowing where cryptography is
used.

## Start with an inventory

Search application code, libraries, certificates, key stores, TLS settings, and
build manifests. Record the algorithm, purpose, system owner, and how long the
protected information must remain secure. Then prioritize systems that handle
long-lived sensitive data or are difficult to update.

[pqscan](../PQSCAN.py) is a small local scanner for this first pass:

```powershell
python PQSCAN.py scan . --format html --out cbom.html
```

It reports recognizable patterns and file locations. It is not a proof that a
repository is safe: static patterns miss indirect calls and can produce matches
that need human review. Treat the report as a work queue for engineers, not as a
compliance certificate.

The useful output is not just a count. It is a list of owners to contact, systems
to assess, and assumptions to verify before selecting a migration path. Inventory
first; make replacement decisions with the people who operate the systems.

