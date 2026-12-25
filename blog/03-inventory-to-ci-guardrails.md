# From Inventory to CI Guardrails

*Build a useful baseline before making cryptography a build-breaking rule.*

Cryptographic checks in CI can prevent new usage from quietly spreading. But a
guardrail without a reviewed baseline often creates noise: it can flag tests,
examples, compatibility code, or legacy systems that cannot be migrated in one
change.

Start by scanning a representative codebase and reviewing the findings with
service owners. Separate confirmed production use from test fixtures and false
positives. For each accepted exception, capture an owner and a review date. Then
decide which new patterns should require a security review and which changes
should block a release.

You can run pqscan as a reporting step today:

```powershell
python PQSCAN.py scan . --format json --out cbom.json
```

The current scanner reports findings but does not return a failing exit status
when it finds them. It also does not yet ship a GitHub Action or pre-commit hook,
so the command above is not a CI enforcement policy. A future integration should
compare results against an approved baseline, explain each new finding, and offer
a narrow exception process instead of failing every existing use at once.

The same discipline applies to the detection itself. pqscan uses patterns, not
compiler-level data flow; a match is evidence to review, and no match is not proof
that a system is quantum-safe. Keep the inventory visible, improve coverage from
real repositories, and add enforcement only when teams can understand and act on
the result.

That sequence—inventory, validation, ownership, then guardrails—makes CI useful
without pretending that a pattern match is a complete security assessment.

