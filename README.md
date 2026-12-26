# ESH local research replay

This package contains the locally runnable subset described in the research
revision. The manuscript and proofs are included for technical review. The primary PDF and its buildable TeX are in paper/. The vector figure sources and PDFs are in paper/figures/. Compile from that directory with the adjacent proof/ directory present. The supplementary proof PDF is proof/ESH_proofs.pdf. From proof/, run latexmk -pdf ESH_proofs.tex to rebuild it.
The package does not contain a deployed distributed communication service, a
cloud snapshot campaign, or the full historical network archive. The
cryptographic-channel and consistent-broadcast functionalities used by the
Pedersen theorem remain ideal assumptions.

## Run

Tested environment: Windows 11, CPython 3.14.7, cryptography 50.0.0,
NumPy 2.5.4. Install `requirements.txt` in an isolated environment, then:

```powershell
python -B verify_manifest.py --strict
python -B run_checks.py --output ../my-run
```

The output directory must not already exist. The runner executes twenty-seven steps
and records commands, actual environment, elapsed times and source hashes.
It stops at the first failed step. Inspect both `summary.json` and the
individual semantic checker logs. Installation is not performed by the runner.

## Contents and expected results

- `artifact/code/core/keyvault.py`: single-writer epoch vault. Candidate
  persistence precedes publication; retirement exceptions are flagged. Existing
  node keys cause initialization to refuse overwrite. No startup recovery,
  cross-process locking, power-loss guarantee or medium-level erasure is supplied.
- `tests/test_keyvault_failures.py`: nine regression tests; expected 9/9 pass.
- `artifact/code/core/recoverable_vault.py`: separate local recovery component
  using a held OS file lock and versioned active manifest. Validates selected
  key before cleanup, retries pending retirements, discards uncommitted future
  candidates and preserves explicit retentions. Not integrated with PSS commits.
- `tests/check_recoverable_vault.py`: 26 cases including 18 real process exits,
  two clean reopenings per exit, writer exclusion, fail-closed corrupt states,
  retained keys and a complete-snapshot rollback negative control.
- `artifact/code/core/persistent_pss.py`: local, single-writer storage for an
  already-certified share. It stores the encrypted share, epoch key, commit slot
  and manifest-selected receipt state and resumes pending old-key cleanup.
  Certificate verification is supplied by a caller callback. The component
  does not implement a PSS protocol, cryptographic agreement, anti-rollback
  freshness or power-loss semantics.
- `tests/check_persistent_pss.py`: 18 real process exits across six commit
  boundaries, plus certificate rejection, writer exclusion, idempotent retry,
  stale-epoch rejection and conflicting-retry rejection.
- `tests/check_lifecycle_comparison.py`: key-only and ESH accounting views use
  identical keys, certificates, ciphertexts, commit/recovery component,
  snapshots and key-availability trace. The control checks matching decrypted
  node sets, threshold-crossing epochs and persistent byte counts. It is a
  paired accounting control, not a comparison of independent implementations,
  network performance or deployment security.
- `event_view.py` and `tests/check_event_view.py`: authenticates actual local
  AEAD observations before generating linear rows. Seven-event trace, eight
  rejection controls and one event/record namespace control. The trace's
  declared delta permits reconstruction, as expected. It cannot discover
  observations or key copies omitted by the caller.
- `tests/check_adaptive_linear.py`: ideal mediating linear-read service with
  row-span pre-output guard; three adaptive query strategies, 375 exhaustive
  assignments, exact full-transcript distribution equality including stops.
  This is not adaptive AEAD/key-opening simulation or deployment evidence.
- `tests/check_adaptive_aead_boundary.py`: deterministic consistency control
  showing why the current creation-time replacement hybrid cannot later reveal
  the real key for a previously replaced ciphertext. This is a counterexample
  to that proof strategy, not an impossibility result for all adaptive designs.
- `tests/check_security_model_semantics.py`: deterministic regression check
  separating the attack epoch when compromise is discovered from the lowest
  target epoch already at threshold at that first discovery. The security matrix reports both
  because they can differ under delayed corruption and residual-key exposure.
- `artifact/code/core/interface_harness.py` and
  `tests/check_concrete_interfaces.py`: local concrete interface fixtures for
  authenticated ordered private delivery, a monotonic append-only commit
  register, managed key retirement, and hooks into the BAPSS and Pedersen
  reference components. The checks reject packet replay, wrong context,
  tampering, nonce reuse, register gaps or duplicate epochs, and supplied
  residual key copies. They are executable local contracts and do not establish
  network refinement, cloud backup governance, hardware key deletion, or
  physical erasure.
- `artifact/code/core/active_pss_wrapper.py` and
  `tests/check_active_pss_wrapper.py`: explicit ESH-side simulator over a
  supplied selective active-PSS joint view. The test checks permitted share
  openings, identical out-of-envelope dummy ciphertexts, fixed malicious
  transcript/complaint preservation, and certificate rejection. It validates
  the wrapper given such a view, not that COBRA or another concrete PSS protocol
  supplies the required simulator.
- `artifact/code/core/barriered_active_pss.py`: a named, restricted Shamir PSS
  instance with a trusted refresh authority, authenticated private channels,
  and an all-node epoch barrier. The active network adversary may reorder,
  drop, replay, or tamper with packets; mobile read-only corruption is allowed
  at completed-epoch boundaries up to `t` nodes. This is not a
  Byzantine-shareholder protocol or decentralized agreement implementation.
- `tests/check_barriered_active_pss.py`: eight refresh epochs, all ten
  threshold subsets per epoch, valid reordering, fail-closed network attacks,
  local encrypted-share persistence, and exact adaptive small-field view
  counts. The proof is in `proof/barriered-active-pss.tex`. Its ideal-channel
  theorem is exact, while the AES-GCM/Ed25519 code run is functional evidence
  and does not prove channel-stack refinement or transient-memory erasure.
  A real refinement must also bind canonical update/certificate encodings and
  account for collision resistance of the published SHA-256 update digest as
  public post-processing of the ciphertext view.
- `artifact/code/core/pedersen_handoff.py` and
  `tests/check_pedersen_handoff.py`: small-field executable reference for
  disjoint-committee Shamir/Pedersen resharing. It checks accepted honest
  openings, every 3-of-7 reconstruction subset, abort on a tampered private
  opening, public complaint abort, fail-closed missing sender and wrong-anchor
  cases, and one omitted delivery for each of the seven possible single
  corrupted receivers. A known-discrete-log negative control changes the
  accepted constant, illustrating why the theorem requires binding. It does
  not implement reliable broadcast/private networking or prove the production
  discrete-log assumption.
- `proof/pedersen-handoff.tex`: protocol definition, correctness reduction,
  prefix-selected committee coupling, and a fixed-envelope ESH history corollary.
- The primary manuscript is paper/ESH_USENIX2027.pdf. From paper/, run
  latexmk -pdf ESH_USENIX2027_submission.tex to compile the accompanying source.
  Historical measurement units and denominators are in evidence/archived-measurements.md.
- `proof/active-pss-interface.tex`: standalone statement and proof of the
  active-PSS interface composition theorem included in the research manuscript.
  It assumes a selective lower-layer active simulator and explicit monitor/key
  access conditions. It does not claim a concrete COBRA or other protocol
  instance.
- `tests/check_exposure_bounds.py`: exact rational checks of the dependence free
  threshold bound and its attainability, plus the two-world monitor coupling
  cost. It demonstrates why an independent binomial tail needs independence.
- `tests/check_passive_instance.py`: exact single/two-epoch distributions over
  F7, a public-delta attack control, and 1,000-epoch algebraic correctness.
- `linear_exposure.py`: exact fixed-linear-view rank diagnostic, with checked
  reconstruction witness. It receives rows, not a running service transcript.
- `tests/check_linear_exposure.py`: eight exhaustive cases (134,456 assignments)
  and invalid-input guards; expected all pass.
- `tests/check_same_contract.py`: 25,200 paired AES-GCM records across four
  sizes. Expected ciphertext/serialization equality, valid-key decryption and
  wrong-key rejection in every pair. This is an equivalence sanity control,
  not a lifecycle or network performance benchmark. Keys/nonces are generated
  fresh, so ciphertext digests differ between reruns; sizes and counts match.
- `tests/check_backup_scope.py`: 30 paired SQLite Online Backup jobs and 60 restores over a declared logical catalog; the post-retirement catalog must expose 0 shares and the retained catalog must reconstruct in 30/30 jobs. This is not cloud or physical-media evidence.
- `tests/check_backup_generation_matrix.py`: enumerates all 32 subsets of pre-retirement key generations for one fixed 3-of-5 ciphertext catalog. It checks threshold recovery, the export gate, and wrong-key or modified-ciphertext authentication failures. This is a logical backup-scope control, not cloud backup or physical-erasure evidence.
- `evidence/deployment-contract-matrix.json`: maps each external deployment claim to the local check that exercises its interface and records the evidence still required from a deployed platform. The entries distinguish executable local contracts from cloud, managed-key-service, physical-media, fault-domain, historical-network, and anonymous-publication evidence.
- `evidence/deployment-validation-protocol.md`: gives a concrete acceptance protocol for each external premise, including the transcript fields, inventory records, replay artifacts, provider evidence, and sampling units required to upgrade a local contract to a deployment result. `tests/check_external_contracts.py` verifies that every matrix row has an external acceptance criterion and that the protocol covers active-PSS, handoff, BAPSS, retirement, cloud/KMS/HSM, physical domains, network archives, anonymous mirroring, and related-work search scope.
- `artifact/code/core/deployment_contracts.py` and
  `tests/check_declared_key_inventory.py`: require every claimed key scope to
  be registered and removed before a declared retirement can close. The
  negative controls reject a residual copy and an undeclared scope. This is a
  local inventory-adapter contract and cannot discover omitted provider or
  physical-media copies.
- `artifact/code/experiments/profile_s_prototype.py`: real local AEAD/file
  snapshot paths. Each of 3 layouts makes 4 file-tree copies at epochs 0 through 3. Available shares recover 4, 0 and 4 epochs. The 80 available three-node subset answers are checked against the harness secret.
- `artifact/code/experiments/security_model.py`: the 40-row matrix expands as
  five node/threshold pairs times three control policies evaluated once plus
  independent epoch-key rotation at five deletion-failure inputs. Each row has
  10,000 trials with seed 20260819, full exposure, and transition accounting.
  Schema 4 counts surviving keys on every later visit. Results separate first
  compromise discovery time from the lowest compromised target at first
  discovery. The checker validates source/config hashes and every CSV cell
  against `artifact/security-model/reference/`.
- `tests/check_campaign_probability.py`: exhaustive rational check for a two-node, four-epoch paired-observation example. It enumerates all 1,024 assignments and verifies a 3/8 reconstruction probability. This small instance does not claim to independently reproduce the 70-epoch campaign.
- `evidence/fault-matrix/r6-summary.json`: sanitized R6 campaign counts and
  source-reported digests. Of 110 target slots, 108 have a formal execution
  with exit code 0. Baseline repetition 1 is marked passed after retrospective
  independent re-audit. Baseline repetition 2 remains formally unsuccessful
  after five exit-code-1 attempts. Its separate final-state reevaluation was
  accepted, but it was not a protocol execution and did not change the slot's
  formal verdict. The ledger contains no host addresses or local paths, and
  per-run historical bundles are not included.
- `evidence/`: selected non-secret results of the recorded local run, not
  manually edited or fabricated historical network logs. Paired-record digests
  bind that local run but are not cryptographic provenance attestations.
- `SHA256SUMS.txt`: integrity inventory; `verify_manifest.py` checks it.

The shared lifecycle trace decodes the stored share bytes before interpolation and checks the fixture secret at epochs 0 and 4. The SQLite fixture compares all five ciphertext byte strings across the paired backup generations. The marginal-risk checker verifies the attained crossing probability and each individual marginal in 308 rational examples.

All field examples use the reconstruction convention t+1. Private refresh
increments are hidden in the proved passive instance; revealed increments are
an intentional attack control. Neither result establishes unrestricted
adaptive or Byzantine composition.

Install the dependencies listed in requirements.txt. The paper directory includes the USENIX LaTeX style with its original notices.

## Backup and channel checks

The backup-scope step validates both restore and export decisions. In the
single-epoch fixture, the gate exports the post-retirement logical catalog and
refuses the two-generation catalog. The threshold control invokes the stateless
export gate separately for the two-node catalog and the third-node catalog,
then refuses a single request containing their three-node union. The gate stores
no approval history across requests or restarts, so the result establishes
cumulative accounting over a supplied catalog union, not persistent
cross-request control. The retained pre-retirement database is readable
independently. SQL-level results concern visible rows only.
The BAPSS implementation samples separate encryption and acknowledgment keys
for each update. The replay checks rejection under either wrong role.

The concrete-interface step exercises an authenticated ordered channel, an
append-only commit register, a managed-retirement monitor, and the BAPSS-to-ESH
and Pedersen reference hooks. It is a local contract test. It does not turn an
ideal channel or a supplied retirement monitor into a deployed network,
cloud-backup, KMS/HSM, or physical-erasure measurement.


## Literature discovery

The ranked records and rerunnable query script in evidence/literature-search/
document a bounded title/metadata search. The included raw and rerun files are
historical workspace snapshots with embedded retrieval timestamps of
2026-12-22/23 UTC. They are retained for provenance, but are not presented as a
current systematic search or as proof of exhaustive coverage. The directory
records the exact query families, screening rule and mechanism-level mapping
used in the related-work section. Results depend on index date and ranking.

`evidence/external-validation-status.md` records which checks are executable
locally and which require deployment infrastructure, packet captures, or a
no-login mirror. It is included to keep the evidence boundary machine-readable
without changing the manuscript's conditional theorem.

`evidence/deployment-contract-matrix.json` provides the same distinction in
machine-readable form for each interface and deployment claim.

## Proof and replay revisions

The compact manuscript and proof/ contain the current theorem statements.
The historical measurement note identifies the storage and crash campaigns used in the paper.
The active-wrapper Python fixture receives a completed lower-layer view.
The paper gives the causal argument for the private sealing-time share input.
The BAPSS step enumerates 343 secret/coefficient assignments over F7 for an
additional within-epoch adaptive read policy and compares transcript counts
including early stops and rereads.

## Paired model revision and handoff trace

The model-revision step runs the archived and corrected evaluators on each of the same 400,000 trial inputs. It checks the sampled target and residue arrays by digest, verifies both archived success columns, and applies both evaluators to the four-visit example. Counts and stream hashes are in evidence/model-revision/paired.json. The archived evaluator is provided solely to reproduce the first-visit result. The pedersen-handoff step also exercises a complaint followed by a successful retry at the same parent. Its board and private delivery inputs use the in-memory communication model. The archived timing CSV supplies the published local component medians.
