# ESH local research replay

This package contains the locally runnable subset described in the research
revision. The manuscript and proofs are included for technical review. The
reviewer-accessible anonymous artifact is available at
https://anonymous.4open.science/r/esh-persistent-history-artifact-F988/.
The package does not contain a deployed distributed communication service, a
cloud snapshot campaign, or the full historical network archive. The
cryptographic-channel and consistent-broadcast functionalities used by the
Pedersen theorem remain ideal assumptions.

## Run

Tested environment: Windows 11, CPython 3.14.7, cryptography 50.0.0,
NumPy 2.5.4. Install `requirements.txt` in an isolated environment, then:

```powershell
python -B run_checks.py --output results/my-run
```

The output directory must not already exist. The runner executes eighteen steps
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
  adaptive selective-view coupling, and conditional ESH composition theorem.
- `paper/ESH_USENIX2027.pdf` and the adjacent `usenix-source/` and
  `research-source/` directories: current 31-page USENIX-style research draft,
  editable TeX sources and included proof appendices. The PDF is a research
  build, not a submitted or accepted version. The reviewer-accessible anonymous
  artifact is available at
  https://anonymous.4open.science/r/esh-persistent-history-artifact-F988/.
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
- `artifact/code/experiments/profile_s_prototype.py`: real local AEAD/file
  snapshot paths; expected retired-epoch reconstruction counts 4/0/4.
- `artifact/code/experiments/security_model.py`: 40 configurations, 10,000
  simulated trials per configuration, fixed seed 20260819 with full exposure
  and transition accounting. Checker validates source/config hashes and every
  CSV cell against `artifact/security-model/reference/`.
- `evidence/`: selected non-secret results of the recorded local run, not
  manually edited or fabricated historical network logs. Paired-record digests
  bind that local run but are not cryptographic provenance attestations.
- `SHA256SUMS.txt`: integrity inventory; `verify_manifest.py` checks it.

All field examples use the reconstruction convention t+1. Private refresh
increments are hidden in the proved passive instance; revealed increments are
an intentional attack control. Neither result establishes unrestricted
adaptive or Byzantine composition.

Dependencies are installed externally; no third-party implementation is
vendored by this packaging step. Existing project-source notices are preserved.
The archive contains only project-authored source and generated synthetic
results selected for artifact evaluation. Third-party runtime dependencies are
installed externally and are not redistributed. This README is an execution
guide, not submission approval.

## Workflow reference

The local manuscript and replay preparation used claim-to-evidence tracking and
separate reporting of measured, simulated, and assumed results. A procedural
reference for this research-agent workflow is T. Kassis, V. Agarwal, Y. He,
D. Patel, and A. M. Brueckner, “Scientific Agent Skills: A Library of
Procedural Knowledge for Research Agents,” arXiv:2609.00065 (2026),
https://doi.org/10.48550/arXiv.2609.00065. This citation describes workflow
guidance and is not evidence for the ESH security claims.


