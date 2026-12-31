# Deployment validation protocol

This document turns the deployment assumptions in the manuscript into a
reviewable integration checklist. It does not claim that the local artifact
has performed these measurements. A deployment report should attach the
listed records, use the stated sampling unit, and bind each record to the
configuration and source revision under test.

## 1. Lower-layer active-PSS joint view

For one concrete PSS implementation, export a redacted transcript for every
refresh attempt. The transcript must include the session, epoch, committee,
certificate, retry number, delivered-message outcomes, corruption/read events,
and the exact view exposed to ESH. Provide a simulator that consumes the same
view schema without the challenge bit. The refinement check must compare both
candidate worlds, preserve rejected and retry prefixes, and report the two
simulation distances `eta_0` and `eta_1`. A wrapper pass over a supplied view
does not count as this refinement.

Required evidence:

* canonical encodings and hashes for every transcript field;
* a replay that produces the same accepted or aborted certificate from the
  exported transcript;
* a view-diff report for both challenge worlds, including stops and retries;
* the lower-layer security theorem or an explicit bound for the simulator gap.

The local controls in `tests/check_active_pss_wrapper.py` and
`tests/check_barriered_active_pss.py` exercise the schema and a restricted
Shamir instance. They do not fill this production refinement requirement.

## 2. Pedersen handoff

Run the handoff with two disjoint committees and record the authenticated
private-channel transcript and the common-broadcast transcript. Include one
aborted attempt followed by a successful retry. The accepted certificate must
bind the session, parent epoch, both rosters, ordered commitment headers,
READY/complaint decisions, and attempt number. The first ESH seal input must be
traceable to the verified opening delivered in the successful attempt.

Required evidence:

* channel authentication, confidentiality, ordering, omission, and replay
  tests from the deployed transport;
* a consistent-broadcast or reliable-broadcast refinement argument;
* the complete retry trace with the retained abort prefix and the successful
  seal input;
* binding-group parameter generation and the discrete-log assumption used by
  the commitments.

The local Pedersen fixture checks commitment arithmetic, aborts, retries and
negative controls. It takes delivery results as inputs and is not a network
implementation.

## 3. BAPSS and the commit register

Record the trusted refresh authority's update generation, per-recipient
encryption and acknowledgement keys, participant acknowledgements, the common
barrier decision, and the append-only register entry. A crash or dropped
message must leave no committed successor. A retry must use a fresh attempt
identifier and must not reuse a stale certificate or key.

Required evidence:

* authority provisioning and key-separation records;
* register durability, anti-rollback and restart tests;
* a packet or RPC replay showing that all nodes make the same commit/abort
  decision;
* the register's recovery behavior after torn writes and complete-snapshot
  restoration.

The local BAPSS instance and register harness provide executable contract
checks. They do not establish that a production authority, channel stack or
register refines the ideal interface.

## 4. Monitor and retired-key availability

Define the declared fault domain before testing. Enumerate every key export,
replica, backup generation, escrow, recovery credential, debug dump and
derived copy. At each retirement deadline, reconcile this inventory with the
provider audit log and attempt recovery through every permitted recovery path.
The semantic predicate is that no recoverable key or plaintext share remains
in the declared domain. A signed deletion acknowledgement alone is not enough.

Required evidence:

* inventory snapshots before retirement and after the retention window;
* provider audit events for deletion, replication and restore;
* negative recovery attempts from each backup and recovery role;
* the monitor's false-acceptance and false-rejection counts, with denominators
  and a predeclared sampling plan.

The local retirement monitor rejects residual copies supplied to the harness.
It does not measure provider semantics or physical media sanitisation.

## 5. Cloud backup and managed key services

For the target cloud, test snapshot, backup, restore and cross-region copy
policies with a fixed catalog of node--epoch records. Record which generations
are visible to each restore role and whether key-service replicas are included.
For KMS/HSM, use provider-supported deletion and recovery APIs, retain the
provider audit record, and document replication, escrow and retention rules.
Report logical recovery and key-unavailability results separately.

For repeated exports, map all credentials of each recipient group to a
stable ID. Reconcile its previous reservations with direct restores, key
exports and copies. Check the ledger before and after each call, including
a refusal, a duplicate, an over-limit outside inventory and a crash before
delivery. Exercise concurrent requests and verify that an earlier snapshot
of the ledger cannot replace its authoritative state. Record the recipient,
session, epoch, key and record IDs, external inventory and decision for each
request. The local SQLite test covers process restart and serialization.
Trusted inventory and a rollback-resistant history remain platform inputs.

## 6. Physical fault domains

For every endpoint, record provider, account, region, zone, host or rack
placement, and the provider's failure-domain attestation. Repeat the relay
experiment after excluding colocated endpoints. A count of software processes
or VM labels without placement evidence cannot establish independent physical
domains.

## 7. Historical network archive

For each attempt, archive the packet or RPC capture, configuration, source
revision, state snapshots, certificate, exit status, and audit output. Store a
manifest with SHA-256 digests and a replay command. A supervisor summary or
endpoint status table is an aggregate record, not a per-run replay package.

## 8. Anonymous mirror and related work

Retrieve the frozen reviewer ZIP without login. Run the strict manifest
check on a clean extraction and compare every file, including the manifest,
to the release by SHA-256. Check the actual anonymous distribution separately
from the source host. For related work, freeze the
database set, query strings, date, screening rules and full-text decisions.
Until those fields are recorded, describe the search as bounded discovery
rather than a current systematic review.
