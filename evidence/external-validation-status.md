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
| Repeated exports | SQLite checked all 1,024 ordered pairs, two worker exits and 20 concurrent races. A fixed envelope admitted 4 of 32 single catalogs. | Stable recipient groups, authenticated catalog IDs, complete external inventory and a rollback-protected ledger. |
| Anonymous mirror | The manifest supports an exact comparison after download. A previous source-host check compared six files at an earlier revision. | Retrieve the actual reviewer archive without login and compare the complete file set and SHA-256 values for the intended release. |

No local result estimates a production deletion rate or establishes physical
failure-domain independence. Publication checks are recorded outside the
artifact to avoid referencing the digest of a file containing its own digest.
