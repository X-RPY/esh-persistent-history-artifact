# External validation status

This note separates checks that the local artifact can execute from deployment
measurements that require infrastructure outside the artifact.  It prevents a
local fixture result from being presented as a cloud, hardware, or physical
media observation.

| Requested evidence | Completed in this package | Required external input |
|---|---|---|
| Lower-layer active-PSS interface | The wrapper, barriered Shamir instance, Pedersen handoff, replay and failure controls execute locally under the interfaces stated in the paper. | A concrete production protocol must map its full joint view, retries, certificates, monitor and channel refinement to those interfaces. |
| Backup scope and retirement | 30 paired SQLite jobs, 32 logical backup-generation subsets, file-tree profile-S layouts, and known-answer recovery execute locally. | Cloud snapshot/backup policy, key-service replication and recovery privileges must be measured in the target deployment. |
| KMS/HSM retirement | The artifact checks a managed-retirement interface and rejects residual local copies supplied to the harness. | A real KMS/HSM run with provider audit records and documented deletion semantics. |
| Physical erasure | No local result is interpreted as physical-media sanitisation. | A platform-specific sanitisation experiment and its provider evidence, such as the applicable NIST 800-88 procedure. |
| Network replay | Supervisor summaries and endpoint attempt records are included. | A packet-level capture or complete per-run raw network bundle. The current package has no such capture. |
| Anonymous mirror | Verified without login at commit `df081ce6845df36a8d276fc605e89596ab004ba4`. The remote PDF, TeX source, `SHA256SUMS.txt`, deployment protocol, status file and contract matrix all match the local publish directory byte for byte. The PDF SHA-256 is `2c2dcaf6347562017e8c0123dffddcb00a2792fd848d0b823bbf7f4518d6d6c9`. | Re-run the same no-login retrieval after any later publication or force-push. |

The package therefore reports the first column as executable evidence and keeps
the second column as an integration requirement.  No value in the local result
files estimates a production deletion rate or proves an independent physical
failure domain. The mirror check above establishes publication consistency for
this commit only. It does not establish any of the external deployment claims.

