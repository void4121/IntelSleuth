# ADR 0022: URLs are scope-checked, and keep the case of their path

Date: 2026-12-30 · Status: accepted

## Context
A review of the whole code base found two places where `url` entities were treated wrongly:
- The scope check knew only domain, host, ip and netblock. `vuln_tools` also accepts `url`, so its active scans ran
  on any URL whatever the case scope said (golden rule 3).
- URLs were lower-cased completely. Paths and queries are case-sensitive, so stored links could point elsewhere.

## Decision
- `graph.in_scope` checks a `url` by its host. A URL that is not http(s), has no readable host, or contains a
  backslash or white space (programs disagree about which host that names) is out of scope. An empty scope still
  means "unrestricted".
- `graph.normalize` lower-cases only the scheme and host of a URL.
- Merging two entities keeps the subject flag, the higher criticality, exploitation records, and the rating and note
  of a duplicate link.
- Attack surface and reports ignore ruled-out links; the confirmed-only report also limits the attack surface and
  exploitation records to confirmed items (records tied to no entity are kept, like case notes).
- `run_process` skips an output line over 1 MiB and keeps reading. Before, it stopped reading and the program hung.
- The route that serves the compiled UI is no longer in the OpenAPI schema: it is not part of the API, and its
  presence depended on whether the UI had been built.

## Consequences
- Active scans of URLs outside the scope now get a 403, like other entity types.
- URLs stored before this change stay lower-case. Finding such a URL again adds a second entity with the right case;
  the old one can be merged into it.
