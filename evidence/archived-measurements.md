# Archived measurement units

The storage measurements cover 15 nodes and 20 epochs. Values count application record bytes across the nodes. The recorded mean bytes per epoch were 480 for plaintext, 900 for long-term-key encryption and 2,787.5 for ESH. The ESH to plaintext ratio was 5.8073. With local durability off and on, median append times were 2.01 and 3.84 ms. These are archived component measurements.

The historical implementation-level crash campaign recorded 24 terminal-consistency paths at eight process-exit points across three nodes. The current persistent-share replay uses six boundaries and three repetitions, giving 18 process exits. Its outcomes are in persistent-pss.json. The separate vault-recovery step covers a different component.

The 20-endpoint relay evidence covers 30 epochs. The Guomi batch recorded 20 Ready, EraseAck and post-commit statuses per epoch. Its controller deliberately staggered startup by about 20 seconds. The R6 ledger in fault-matrix/ gives attempt and slot outcomes, including five failed baseline attempts. The per-attempt network bundles are outside the distributed archive.

The local fixed-seed security matrix, SQLite backup jobs and the frozen historical measurements use separate inputs. The package runner regenerates the first two. The paired backup output has 60 observations in 30 jobs. An additional threshold control verifies that two-node and third-node catalogs pass separately, while their cumulative three-node union is refused. This is a logical catalog check and not a deployment failure-rate estimate.


The threshold-aware export control additionally approves the two-node and third-node catalogs individually, then refuses their cumulative three-node union. This is a logical catalog check, not a deployment failure-rate estimate.

The backup-generation matrix enumerates all 32 subsets of the five pre-retirement key generations against one fixed post-retirement ciphertext catalog. Sixteen subsets with at least three usable keys reconstruct the known answer and are refused by the logical export gate; sixteen subsets below threshold remain exportable. A wrong-key and modified-ciphertext control produces one readable node, rejects authentication for two nodes, and does not reconstruct. This matrix is a local catalog experiment and does not measure cloud backup governance, managed key services, or physical erasure.
