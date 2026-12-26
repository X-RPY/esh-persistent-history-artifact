# Bounded literature audit

This directory records a reproducible scoping audit for the revision.  It is
evidence for the related-work discussion, not a claim that every prior work was
found or that any result is novel by exclusion.

## Retrieval record

- The files `literature-systematic-20261222-raw.json` and `ranked-rerun-20261223.json` are historical workspace snapshots whose embedded retrieval timestamps are 2026-12-22/23 UTC. They are retained for provenance and are not presented as a search performed for the current manuscript review date.
- Metadata sources: OpenAlex and arXiv for the broad scoping pass, and Crossref
  for the DOI/title cross-check in `../../../literature-crossref-20261222.json`.
- OpenAlex queries were exact full-text search strings for `proactive secret
  sharing persistent history`, `cryptographic erasure persistent storage`, and
  `rollback integrity confidential cloud storage`.  The first page (25 records)
  from each query was retained.  OpenAlex's returned `meta.count` is recorded
  in the raw JSON and is not treated as a screened population.
- arXiv queries were the exact phrases `proactive secret sharing` and
  `cryptographic erasure`, with the API's returned feed retained verbatim.
- The earlier Crossref/OpenAlex title search used four queries and retained the
  first six records per query and index.  DOI keys were deduplicated with a
  case-folded title fallback.  Its query URLs and ranked records are in
  `search.py` and `ranked.json`.
- The archived rerun is retained as `ranked-rerun-20261223.json`.
  It returned 42 records (36 DOI/title keys).  One Crossref query received an
  HTTP 429 response, which is preserved in the file instead of being silently
  retried or counted as zero hits.
- A fresh bounded rerun is retained as `ranked-rerun-20261226-current.json`.
  It returned the same 42 records and 36 DOI/title keys.  One Crossref query
  again returned HTTP 429, and that response remains recorded in the JSON.
  The embedded retrieval timestamp is 2026-12-26 UTC from the execution
  environment.  This is a refreshed scoping record, not an exhaustive review.

The raw retrieval contains 25 OpenAlex records for each of the three broad
queries, 2 arXiv entries for the PSS phrase, and 1 arXiv entry for the erasure
phrase.  These counts describe API pages, not the number of relevant papers.
The Crossref title/metadata cross-check contains 16 DOI records selected for
manual mapping.  Records were not included in the manuscript solely because a
search rank was high.

## Screening rule

For the manuscript's comparison table, a work was retained when its title,
abstract, or publisher metadata directly addressed at least one of the
following interfaces: (i) proactive, dynamic, or asynchronous secret-sharing
refresh; (ii) cryptographic or assured deletion and key evolution; (iii) state
continuity, rollback, or confidential cloud storage; or (iv) authenticated
handoff, broadcast, and verifiable sharing.  General uses of the word “secret”,
unrelated storage papers, duplicates, and records without enough metadata to
identify the mechanism were discovery-only records.

The retained set was then mapped by *mechanism and security interface*, not by
publication venue.  A paper can therefore appear in more than one discovery
query while receiving one comparison row.  Full-text claims were only made for
the works already cited in the manuscript or otherwise checked from a legitimate
author/publisher record.  Metadata-only entries remain labelled as leads.

## Mapping to ESH

| Line of work | What it supplies | ESH's distinct question |
|---|---|---|
| Proactive/dynamic PSS (Herzberg et al., APSS, MPSS, CHURP, COBRA, and related work) | Refresh, committee changes, asynchronous or active-share interfaces | Given an authenticated commit, which *persistent records and keys* make a completed epoch reconstructable when snapshots and delayed key access are combined? |
| Assured/cryptographic deletion and forward security | Key evolution, deletion, storage sanitisation, or certified deletion primitives | Join ciphertexts by node and epoch and apply the PSS `t+1` same-epoch threshold, including the PREPARE--ERASE overlap. |
| State continuity and rollback protection | Freshness roots, rollback/fork detection, or confidential-storage integrity | Use freshness as a deployment interface while separately accounting for cross-node historical exposure. |
| Verifiable sharing and authenticated handoff | Commitments, complaints, proofs, and common-set agreement | Require the lower layer to expose a complete certified view and bind the ESH record to the accepted epoch and sender set. |

This mapping narrows the claim to an exposure-accounting and persistence layer
for PSS.  It does not claim that epoch-key rotation, cryptographic erasure,
state continuity, or any listed PSS protocol was invented by ESH.  Applying the
composition theorem to a concrete protocol still requires the protocol-specific
joint-view, retry, certificate, and retirement-interface mapping described in
the paper.

## Reproduction

Run `python -B search.py <new-output.json>` from this directory to repeat the
bounded Crossref/OpenAlex title search. The existing raw and rerun files preserve their
original API responses and timestamps. API ranking and result counts can change over
time, so a new run must record its own UTC timestamp and must not overwrite the
archived files. The current rerun adds a dated refresh but remains a bounded
discovery search. This package does not claim that any archived snapshot is a
systematic or exhaustive search for the current submission.
