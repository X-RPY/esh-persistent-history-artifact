# Active-PSS proof status

## Result completed in this revision

`manuscript/active-pss-interface.tex` states and proves Theorem
`active-pss-esh`. Given a malicious, selective active-PSS lower layer with a
challenge-independent joint-view simulator for the fixed public schedule, the
proof constructs the ESH-side simulator. It passes through the complete active
transcript and permitted shares, encrypts permitted shares consistently,
reuses equal-length dummy ciphertexts outside the predeclared exposure
envelopes, preserves certificates and restart outcomes, and simulates monitor
replies from the declared leakage. Two multi-user AEAD hybrids, one lower-layer
whole-view switch, and separate bad-event couplings for both challenge worlds
give the stated bound.

The executable counterpart is `artifact/code/core/active_pss_wrapper.py`.
`tests/check_active_pss_wrapper.py` checks the wrapper with two synthetic
lower-layer views, including malicious messages, a complaint/restart outcome,
three permitted share records, seven out-of-envelope records, repeated
certificate context, and invalid-certificate rejection. This test validates
the wrapper simulator given its input interface. It does not prove that any PSS
protocol supplies that interface.

## Concrete-protocol status

The named distributed instance is synchronous Pedersen Shamir handoff,
specified in `manuscript/pedersen-handoff.tex` and modeled in
`artifact/code/core/pedersen_handoff.py`. It permits arbitrary Byzantine
messages and complaints, commits only when the whole committee accepts a
common validated transcript, and proves a secret-independent selective
whole-view simulator. The active composition theorem therefore has a concrete
PSS-layer instance with no trusted refresh authority. Authenticated private
links and consistent broadcast are ideal functionalities in the theorem; the
local reference does not implement their distributed realization. Corruption
sets are selected at epoch boundaries from the already visible public prefix,
and a Byzantine party may veto progress. Its direct ESH corollary is still
selective: the per-epoch exposure envelopes must be fixed before the history
challenge, and key retirement, metadata, monitor and nonce conditions remain
explicit premises.

The separate named instance is `BAPSS`, specified in
`manuscript/barriered-active-pss.tex` and implemented as a reference protocol
in `artifact/code/core/barriered_active_pss.py`. It combines a trusted refresh
authority, ideal authenticated-private-channel semantics, an all-node commit
barrier, active network scheduling, and adaptive read-only node-share
corruptions only at completed-epoch boundaries. The section proves the
share-polynomial invariant and gives an online challenge-independent simulator
whose ideal-view distributions are identical for any two secrets. The
end-to-end BAPSS--ESH corollary then applies the active wrapper theorem.

The Pedersen instance gives a concrete Byzantine-message PSS safety and view
privacy theorem with no trusted refresh authority, while allowing denial of
progress by abort. BAPSS gives a separate end-to-end theorem under a trusted
authority and completed-epoch read-only corruption. Both rely on ideal
communication components in their theorems. Refining those components to a
distributed cryptographic channel/broadcast service remains open; local
AES-GCM/Ed25519 tests are functional controls, not that proof.

The paper's COBRA mapping remains conditional. It identifies unsatisfied or
partially mapped obligations around retry participant sets, authenticated
binding of commits to the ESH session/epoch/common-set/digest, ESH metadata
simulation, and the pre-output retirement monitor. The local prototype is not
a Byzantine-secure distributed PSS implementation. The paper therefore claims
a complete generic composition proof under an explicit active-PSS interface,
a direct selective ESH theorem for the ideal-network Pedersen handoff, and a
complete end-to-end proof for the restricted named BAPSS model. It does not
claim that COBRA has been fully instantiated or that either ideal network
service has been implemented and cryptographically refined.

## Latest verification, 2026-12-12

The full local runner was executed in `results/run-research-complete-20261212-activepss1/`
on Windows 11 with Python 3.14.7, `cryptography` 50.0.0 and NumPy 2.5.4. All
18 runner steps exited successfully, including the fixed-seed 10,000-trial
security matrix and its result checker. The focused Pedersen check was rerun
after adding missing-sender, wrong-anchor, and one-by-one corrupted-receiver
omission cases. It checked all 35 threshold subsets for `(n,t)=(7,2)`, seven
receiver-omission cases, tampered-opening and complaint aborts, and a known-
discrete-log negative control. The negative control confirms that the toy
implementation accepts a changed constant when Pedersen binding is absent; it
does not measure production security.

The USENIX-format source was regenerated from the research manuscript and
compiled into a new 31-page PDF at
`results/build-usenix-20261212-activepss1/ESH_USENIX2027.pdf`. The previous
duplicate appendix inclusion and unresolved `app:bapss` reference were removed.
The current build has no undefined or multiply-defined references. It retains
font-shape substitutions and underfull-box warnings, which need visual page
review before treating the PDF as a finished submission artifact.

No anonymous repository was published. The anonymous hosting API returned
HTTP 401 without an authenticated account, and a local GitHub CLI identity is
not an anonymous artifact credential. No repository URL has been added to the
paper. The new run and generated PDF are build/research records, not evidence
that a deployed distributed broadcast or private-link layer was implemented.

The theorem is selective: exposure envelopes are fixed before challenge
observations. The separate delayed-key control shows that the current
creation-time AEAD replacement hybrid fails on one ciphertext-first, legal-key-
later transcript. It is not a general impossibility result for adaptive ESH.

## Main bound

For lower-layer selective active-view advantage `Adv_Pi,A^act`, the wrapper
theorem proves

```text
Adv_Hist <= Adv_Pi,A^act
          + 2 Adv_AEAD^MU-MM(q, lambda)
          + Pr[Bad_0] + Pr[Bad_1].
```

If the lower protocol gives real/ideal gaps `eta_0` and `eta_1` to one common
ideal view, the lower-layer term is at most `eta_0 + eta_1`. Any monitor,
retirement, certificate, nonce-collision, or forgery loss not already included
in the bad events or lower-layer term must be added at its corresponding
interface.
