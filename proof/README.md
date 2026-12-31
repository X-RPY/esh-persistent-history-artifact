# Security arguments

Open ESH_proofs.pdf for the combined proof supplement. ESH_proofs.tex includes the three sources below. The main paper uses the same active-pss-interface.tex.

| File | Interface and result |
|---|---|
| active-pss-interface.tex | Selective composition under a fixed schedule, privately available sealing-time shares, simulatable public outputs and a pre-output key policy. The proof uses two multi-user AEAD hybrids and one joint-view switch. |
| barriered-active-pss.tex | Shamir refresh with a trusted authority and ideal private channels. The proof handles the next boundary read conditional on the prefix, including an abort and a repeated read. |
| pedersen-handoff.tex | Synchronous handoff between disjoint committees, with a genesis dealer, authenticated private links and consistent broadcast. The receiving corruption set is chosen before the first handoff message and stays fixed on retries. Byzantine veto can halt progress. |

The local wrapper checker receives sample joint views. BAPSS checks role-separated keys, protocol state and exact small-field distributions. The Pedersen reference checks the sharing equations and the binding boundary. Run these through the package runner at the root. The proofs state the communication, erasure and retirement premises needed by each instance.
