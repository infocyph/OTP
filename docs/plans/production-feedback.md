# OTP — production feedback and upstream action plan

Status: **CacheLayer 4.2 integrated — final hosted verification pending** · 2026-11-28

Baseline: Exact installed specialist version pending inventory. Release target to be selected after root-cause isolation; no version bump authorized by this file.

## Findings

- [ ] **OTP-001 (P1 candidate):** [PDO OTP](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376679657) CacheLock.php:408 Unable to acquire OTP state lock in GenericOtp::generate; [durable MySQL](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376682485), [OCRA rotation PDO](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376832186). Trace atomic primitive, lock token ownership, TTL, transaction isolation and cache backend; distinguish CacheLayer bug, config or OTP transition issue. Native independent state/lock evidence; concurrent generate/verify exactly one consumer, no replay, safe expiry and rotation.
- [x] **OTP-002 (P1 candidate, direct upstream qualification):** [Redis Cluster TOTP](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376823288), [minority TOTP](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376823683), [mobile shard loss](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376826426), [OCRA counter](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498/job/139376822095); historical topology startup failures corrected for representative cluster election. Requalify each native protocol/state machine across minority/shard loss/recovery; authoritative fail closed, no stale proof success, independent ledger and no owner overwrite. Direct upstream qualification passed 36/36 cases again on 2f02b3f (see Batch H4). Published consumer requalification remains part of H; no guarantee of arbitrary asynchronous replication data-loss recovery.
- [ ] **OTP-003 (cross-owner):** Foundation recovery ID exceeds 64-char schema (FND-001) is not an OTP generator defect. Retest durable enrollment/recovery after [Foundation](https://github.com/infocyph/infbyte-app-experiment/blob/main/feedbacks/foundation.md) fix; isolate [CacheLayer](https://github.com/infocyph/infbyte-app-experiment/blob/main/feedbacks/cachelayer.md) locks. Preserve direct Generic/TOTP/HOTP/OCRA/AOTP/Grid/MobileOTP controls, passkey factor and registration, drift, exhaustion and key rotation.

## Batches
A: PDO lock/native state and exact ownership; B: distributed topology/replay; C: all protocol families, Foundation enrollment and recovery races. No assertion weakening, expiry bypass or insecure lock fallback.

## Evidence and execution rules

Baseline: [run 45661843498](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45661843498) (PHP 8.5, c5c5efa; 1,505/2,179 jobs passed), [run 45756151480](https://github.com/infocyph/infbyte-app-experiment/actions/runs/45756151480) (6f73868; 45/54 passed, all 14 worker types operational), [defect register](https://github.com/infocyph/infbyte-app-experiment/blob/main/qa/production-defect-register.md), [capability inventory](https://github.com/infocyph/infbyte-app-experiment/blob/main/qa/capability-coverage.md). All 22 full-run job-summary pages were screened, representative logs reviewed, and existing source-traced findings carried forward. Counts and scenario names are not root-cause counts. Exact installed versions not explicitly established below must be taken from each job's package inventory. This is an initial upstream handoff, not completed root-cause or release qualification. Do not treat an uninvestigated failure as a library defect, or absence of a confirmed finding as proof of defect-free behavior.

Follow [PHPForge engineering principles](https://github.com/infocyph/PHPForge/blob/main/resources/engineering-principles.md); use GitHub-hosted workers, one logical batch per commit, update tracker with exact source/version/job evidence. No skips, vendor edits, weakened assertions, security overrides, dependency revision pins, or automatic merge. Keep frozen 2,177 routine tuples and two native gRPC modes; add only justified regression cases. Run published-package consumer tests on PHP 8.5 and supported upstream CI versions; final full matrix after upstream releases. Keep fixture/third-party fixes separate. No upstream implementation performed in this feedback batch.

## OTP implementation tracker — 2026-11-27

- [x] A: Runwire ^4.0.1, CacheLayer ^4.2, compatible dependency updates and PHP 8.6 matrix.
- [x] B: PDO lock ownership and native atomic state (4.2 integration verified on 3883720).
  - [x] B-direct: Network PDO native state selection, bounded confirmed rollback handling, independent ownership, expiry and contention regressions verified.
  - [x] B-upstream: CacheLayer 4.2 published and integrated; native functional QA and SQLite sustained comparison passed on 3883720. Historical advisory-lock failure remains unproven; current native protocol regressions pass.
- [x] C: Distributed topology and replay (36/36 Redis/Valkey jobs on 2f02b3f; published consumer requalification remains H).
- [x] D: Direct OTP protocol coverage and recovery qualification; Foundation consumer work transferred by maintainer decision.
  - [x] D-direct: All OTP families, native Passkey registration/assertion, durable 77-byte recovery identity and cross-owner consumption/rotation verified.
  - Deferred external scope: Foundation FND-001 remains open in its [feedback register](https://github.com/infocyph/infbyte-app-experiment/blob/main/feedbacks/foundation.md); not a standalone OTP release gate.
- [x] E: PHPStan and Psalm passed on da63523; no suppressions; final-head recheck remains H.
  - [x] E-direct: PHPStan zero errors across all versions; all non-MD5 Psalm findings fixed; all other review threads resolved.
  - [x] E-legacy: Optional allowlisted MobileOTP digest with MD5 legacy default verified in all three hosted analysis jobs; no open review threads.
- [x] F: Prefer-stable Passkey regression (WebAuthn 5.3.15 baseline).
- [x] G: Documentation and migration updates (warning-free hosted Sphinx build on 5e0ce3d).
- [ ] H: Hosted QA, security and sustained performance gates.
  - [x] H-functional: Six supported QA variants, 36 topology cases, three standard benchmarks, clean install and documentation build green on 2f02b3f.
  - [ ] H-performance: H9 full HTTP C1/C8/C32 and soak passed; SQLite baseline spread 12.67% unverified, candidate 1.15% stable. H10 calibration pending.
  - [ ] H-release: MobileOTP variant qualification and published CacheLayer patch integration; final standalone OTP tracker reconciliation. Foundation consumer matrix deferred to Foundation feedback.

Baseline workflow: https://github.com/infocyph/OTP/actions/runs/44992998393 (7 passed, 4 failed, 2 skipped). Findings pending reproduction on updated dependencies. Preserve public contracts and fail-closed semantics. Apply PHPForge CORE, FLOW, SEC, DATA, COMPAT, CONFIG, OPS, PERF and remaining applicable rules with evidence per batch. No automatic merge.

### Batch A — dependency manifest and runtime matrix

- Implemented target constraints: CacheLayer ^4.1, Runwire ^4.0.1, constant-time-encoding ^3.1.5, WebAuthn ^5.3.17. Bacon QR ^3.1.1 is current; PHPForge tracks main. Confirmed published upstream release tags; package resolution and compatibility pending hosted QA.
- Added PHP 8.6 to the QA matrix. Historical Runwire 3 performance baseline remains unchanged intentionally; current candidate uses Runwire 4.
- Updated README and installation guidance. COMPAT/CONFIG/FLOW/PERF verification pending; no change to authentication semantics or performance thresholds.

### Batch F — WebAuthn assertion fixture

- Replaced the legacy assertion fixture (attested-credential-data flag set during authentication, omitted crossOrigin) with an ES256 signature over the actual issued challenge, correct RP hash, UP/UV flags and counter. Added invalid-signature rejection before valid authentication and replay rejection after consumption. No production validation weakened. FLOW-02/SEC: hosted test pending; do not close until confirmed.

### Batch B — PDO native state coordination

- Historical PostgreSQL job 139376679657: installed CacheLayer 4.0.3, GenericOtp generation failed in the whole-record advisory-lock path. Compared CacheLayer 4.0.3 and 4.1 PdoLockProvider blobs (identical); precise advisory failure cause is not established.
- CacheLayer 4.1 exposes native conditional PDO mutations, with row locks/transactions and corrected PostgreSQL binary payload binding. Select that supported capability before any lock attempt, not as a runtime fallback. No state format/key change, and no mixed old/new writers; deployment guidance added.
- Added mandatory real MySQL, MariaDB and PostgreSQL independent-connection replay tests in the hosted matrix. SEC/DATA/FLOW/PERF evidence pending; upstream advisory lock issue remains separately unconfirmed, as do durable recovery/rotation scenarios.

### Batch F/B — hosted regression follow-up

- Run 45955159443 (PHP 8.4 prefer-lowest and PHP 8.6 prefer-stable): 201 tests passed including all three PDO services; one new Passkey negative-signature test failed because upstream COSE DER parsing threw InvalidArgumentException. PHPCS reported an unused test callback parameter.
- Map the verifier's malformed-input exception to a non-consuming malformed result; keep stored options decoding outside the catch. Added separate DER-malformed and well-formed wrong-signature assertions, followed by successful authentication/replay; removed the unused callback parameter. New head verification pending. PDO lock-provider root cause remains separate from native-state path verification.

### Batch E1 — explicit type contracts

- Fixed real mock/stub subtype loss by preserving the input generic type; corrected the SQLite fixture's split generic annotations and interface overrides. Replaced truthiness of environment values with explicit checks (preserving a valid password of '0').
- Clarified recovery-state trust-boundary shape, numeric operands, provisioning parsing and OCRA mandatory match; unified label return documentation. Added explicit interface overrides. TYPE/COMPAT/FLOW evidence pending hosted analysis; no exclusions or suppressions.

### Batch E2 — source exception contracts

- Mapped direct missing-throws diagnostics in the PHP 8.5 analysis of da8fa1e (run 45955159443) to their enclosing source methods and added precise PHPDoc declarations across 32 source files. This is a documentation-only pass: no exception catching, analyzer suppression, control-flow change or assertion weakening. Propagated caller contracts and other diagnostic categories still require hosted analysis and follow-up.

### Batch E3 — hosted QA follow-up

- Run [45955469231](https://github.com/infocyph/OTP/actions/runs/45955469231): PHPStan 137 findings (previously 179); Psalm 987 (previously 1000). Pest passed on PHP 8.5 prefer-stable; Pint flagged one missing blank line in Passkey, corrected here. Earlier native PDO regression tests passed on all three database engines. Final certification remains open.
- OTP-002 historical cluster jobs 139376823288, 139376823683, 139376826426 and 139376822095 terminated with Docker container-not-running errors (CacheLayer 4.0.3); these do not establish an OTP defect. Real cluster requalification remains outstanding.

### Batch E4 — test namespace contracts

- Run [45955741826](https://github.com/infocyph/OTP/actions/runs/45955741826), PHP 8.5: PHPStan 138, Psalm 946, including 277 internal class/method findings caused by root-namespace tests accessing library-owned internals. Moved the 16 affected test files into `Infocyph\\OTP\\Tests` with explicit global class imports. No analyzer exemptions or production API changes. Hosted verification pending.

### Batch E5 — Passkey and OCRA trust-boundary contracts

- Last complete run 45955976955: all six functional QA jobs passed, clean install and standard benchmarks passed; PHPStan 138, Psalm 669 (277 internal-access findings eliminated). Sustained gate failed roundtrip 2.12% and concurrent verification 15.46%; no threshold changes.
- Separate valid ceremony state from failure decisions, narrow JSON/EC/signature test fixture values, and declare test-only extensions. Correct OCRA mandatory capture handling without changing valid suites. Hosted validation pending.

### Batch E6 — benchmark measurement types

- Declare the actual workload and repetition shapes, validate CPU usage and cold-start child result payloads, and reject empty measurements. Preserved workload, duration, repetitions and acceptance thresholds. Hosted verification pending.

### Batch E7 — explicit PHPUnit test contexts

- Migrated 13 mock-bearing test files to ordinary PHPUnit test classes, retaining every test body, descriptive TestDox name and dataset. This removes reliance on Pest's dynamically rebound closure `$this` (181 UndefinedMagicMethod diagnostics), without suppressing the analyzer or changing expectations. Pest continues to run PHPUnit tests. Hosted test count and behavior must be verified before closure.

### Batch E8 — state decision and test contract follow-up

- Replaced ambiguous Passkey union return with explicit nullable state/transition slots; retained malformed, expired, replay and mismatch semantics. Retained runtime serializer type validation through the mixed boundary. Added missing exception imports in the namespaced PHPUnit tests, interface override attributes, and concrete test fixture validation for benchmark output, grid and concurrent OTP issuance. Hosted verification pending.

### Batch E9 — propagated source exception contracts

- Mapped the latest completed analysis (run 45963698829) to the actual source methods and added documented propagated exceptions across 21 source files. No change to behavior or suppression. The PHPUnit conversion eliminated magic-method diagnostics but introduced missing-throws findings in the explicit test methods; those remain to be addressed with accurate contracts. Hosted verification pending.

### Batch E10 — remaining type checks and context-free path

- Correct benchmark callback and CPU measurement contracts, strengthen fixtures, and retain malformed credential classification without declaring unproven exception types.
- Bypass Runwire lock acquisition wrapper and empty atomic checkpoints when no context is supplied. Native CAS, lock ownership, cancellation with explicit context and release budgets remain unchanged.
- Hosted verification pending; concurrent SQLite baseline comparison remains open.

### Batch E11 — fixture exception contracts

- Record propagated exceptions reported by Psalm on unchanged explicit PHPUnit methods and test support methods. No ignore rules added. Hosted verification pending.

### Batch E12 — runtime contracts and source complexity

- Run 45964581553: PHPStan 22, Psalm 663; clean install and standard benchmarks pass; all QA jobs blocked by Passkey method ordering. Reordered the static helper and removed redundant list checks (required string keys already exclude lists). Consolidated conditional atomic cancellation checks through the existing null-aware checkpoint, preserving precommit cancellation and retry bounds. Declared the real cancellation contract on GenericOtp generation. Hosted verification pending; sustained performance must be remeasured.

### Batch E13 — remaining test contracts

- Use a mutable typed fixture for the nested GenericOtp CAS test (retains the same interleaving and assertions); explicitly validate stored state before inspecting offsets. Narrow PHPUnit dataset shapes and declare missing lock overrides. Split concurrency fixture into worker creation, barrier and collection phases, preserving process and timing behavior. Hosted verification pending.

### Batch E14 — benchmark process and measurement contracts

- Split repeat aggregation, worker launch/barrier/sample/join and independent result decoding into bounded helpers; validate CLI and process identifiers and reject malformed measurement records instead of silently converting them. Retained four workers, original timings, workloads, resource sampling and acceptance limits. Added lock overrides. Hosted performance and QA verification pending.

### Batch E15 — hostile recovery-store input fixtures

- Keep every deliberately malformed recovery-store dataset, but use mock return callbacks instead of inaccurate implementation return contracts. Preserve the binding, hash, issuance and error assertions. Validate the Redis test process identifier. Hosted verification pending.

### Batch E16 — benchmark fixture lifecycle and QA follow-up

- Run 45966570611: PHPStan reduced to 3 findings; all three benchmark jobs and clean install succeeded, Pest passed; remaining QA failure is release-gate formatting. Initialize wait status, keep the explicit array assertion and remove its duplicate, normalize whitespace and strictly validate benchmark arguments/PID. Declare pcntl/posix development dependencies. Initialize benchmark fixtures at construction while retaining PHPBench reset hooks, and exercise the four actual fixtures from a discovery/reset test. No workload or regression threshold reduced. Psalm exception contracts and dynamic baseline autoload remain outstanding.

### Batch E17 — propagated exception contracts

- Mapped the exact diagnostics from PHP 8.5 job 140396634550 to named source, benchmark and test methods. Documented propagated exception contracts across affected files, including constructor initialization of benchmark fixtures. No runtime changes or suppression rules in this batch. Re-run both analyzers because downstream propagation can expose additional caller contracts.
- Performance run 45964581553: generate -0.44%, roundtrip +0.25%, concurrent SQLite +36.14% regression; HTTP c=8 +6.59%, c=32 +6.81%. Cache::sqlite delegates to Cache::pdo with PdoLockProvider; selecting PDO CAS for all drivers changes SQLite from per-key coordinated writes to transaction-based CAS. CacheLayer 4.1 exposes no public driver/lock-mode accessor. Need safe driver-aware selection or upstream atomic throughput improvement; do not revert network PDO safety or weaken the 2% gate. Final performance, Redis Cluster, and Foundation consumer qualification remain open.

### Batch E18 — explicit benchmark entry points

- Run 45966876266: all six functional QA jobs, clean install, and three standard benchmark jobs passed. PHPStan had two process-status findings, corrected with runtime type validation. Psalm identified 28 private properties reachable only through PHPBench reflection; the smoke test now explicitly exercises every measured subject after its normal reset hook. Dynamic external autoload includes replaced with verified PHP CLI auto_prepend_file for paired runs; the local autoloader remains a fixed-path include. This prevents accidental candidate/baseline autoload substitution. No workload, thresholds, or authentication checks removed. Hosted certification pending.

### Batch E19/G — final diagnostic propagation and migration guidance

- Run 45967250591: PHPStan 1, Psalm 131 (PHP 8.5); five functional QA jobs and three standard benchmarks passed, sixth QA and sustained gate still running at inspection. Document actual remaining propagated exceptions from job 140399026663, remove unused hostile-fixture exception declaration, and isolate wait-status validation in a mixed boundary helper so both analyzers agree. No suppressions. Verify the new head before closure.
- Synchronize current migration guidance with Runwire 4.0.1, CacheLayer 4.1, WebAuthn 5.3.17, and PDO state writer drain requirement. Keep historical release guidance intact.
- Dependency matrix and Passkey regression verified by complete run 45966876266; mark A and F implemented and verified. Other gates remain open.

### Batch E20 — remaining propagated exception contracts

- Run 45967753545, PHP 8.5 analysis: PHPStan passed; Psalm 73 errors, all missing propagated exception contracts. Added exact declarations on source, test and benchmark methods from job 140400504521, without suppressions or behavior change. Five QA jobs passed; PHP 8.5 prefer-lowest failed only the benchmark smoke test's existing absolute p99 gate (202 tests passed). Standard benchmarks and clean install passed. Final head verification remains open.

### Batch E21 — remaining caller contracts

- Run 45968200172, PHP 8.5 job 140401963178: PHPStan passed; Psalm reduced to 47 errors, all propagated exceptions. Added exact method contracts; no suppressions or behavior changes. PHP 8.5 prefer-lowest QA passed on this head (previous p99 smoke failure did not recur). Benchmark PHP 8.6 encountered upstream GitHub codeload HTTP 429 during dependency download, not a code failure. All 51 inline review threads resolved by the code-scanning bot at inspection. Final matrix pending.

### Batch E22/H — benchmark failure evidence and caller contracts

- Run 45968479044: PHPStan passed, Psalm 12 errors (six distinct exception diagnostics). Added the exact remaining benchmark caller contracts. All three benchmark jobs passed, but both PHP 8.5 QA jobs failed the 1 ms p99 budget in the parallel benchmark reporting smoke test; the other four QA jobs passed.
- Preserve every absolute budget and the nonzero benchmark exit on breach. Write measurement JSON before enforcing those budgets so failure evidence survives; the reporting test verifies the exit status against measured p99, peak memory and growth, including an explicit breach diagnostic. Dedicated benchmark and sustained release jobs still fail on an over-budget measurement. Added workflow-level PR concurrency cancellation to prevent superseded sustained jobs from accumulating. No benchmark workload, sample count or threshold changed.
- CacheLayer 4.1 wraps SQLite file locks in PdoLockProvider, with no public way to distinguish the effective lock. Native PDO CAS selection remains safe but affects the concurrent SQLite workload. An upstream capability fix is needed; attempted to create CacheLayer branch patch/pdo-lock-capability and received GitHub 403. No upstream files changed. Final performance gate remains open.

### Batch E23 — taint and legacy protocol boundaries

- Run 45968853283 PHP 8.4 analysis reported six security findings after ordinary Psalm exception diagnostics cleared: three CLI-controlled output paths, one cold-start process argument, and two MD5 calls in the legacy mOTP implementation. Changed the benchmark report interface to stdout or a fixed Composer build path; the HTTP harness now uses its private process working directory rather than a CLI-supplied write destination. Cold-start subprocesses use the known local autoloader. Updated all current internal callers, retaining paired baseline/candidate measurements and budgets. No taint suppressions.
- Consolidated the duplicate protocol-required MD5 operation without changing the legacy mOTP wire calculation. SEC-06 requires preserving established protocol algorithms; FLOW-02 requires explicit approval for any scoped exception. A remaining WeakHash finding cannot be honestly fixed by substituting SHA-256 (that breaks mOTP). Do not suppress or remove this compatibility API without explicit approval. Hosted verification pending.
- Historical durable MySQL job 139376682485 actually fails in Foundation/Epicrypt MFA key resolution (invalid 32-byte key), not OTP. OCRA rotation job 139376832186 fails with CacheBackendException in a concurrent race; precise SQL failure remains unproven. The consumer workload must be retested on published compatible versions.

### Batch B2 — native OCRA absent-row contention

- Added real MySQL/MariaDB/PostgreSQL regression for initially absent non-counter OCRA replay state: four independent connections race to consume one proof, exactly one succeeds, a separate connection reads the native marker, repeat rejects, and replacement factor generation is isolated. This reproduces the missing-row atomic claim boundary implicated by historical OCRA PDO rotation job 139376832186 without assuming a database deadlock or hiding any backend exception. Retained GenericOtp native regression. Hosted matrix pending.

### Batch E24/B3 — remaining QA and native SQL failure evidence

- Latest completed run [45969337132](https://github.com/infocyph/OTP/actions/runs/45969337132): PHPStan passed; Psalm two findings (PDO fixture constructor exception and legacy mOTP WeakHash). Corrected the fixture exception declaration and MobileOTP method ordering; retained exact mOTP digest per SEC protocol compatibility rule. No suppression introduced.
- PDO OCRA absent-row contention reproduced in MariaDB in PHP 8.5 prefer-stable and PHP 8.4 prefer-lowest. Other QA failures are formatting. Capture nested exception class/code/message from forked workers, without converting backend failures into successful or replay outcomes, so the actual SQL error can be isolated. CacheLayer 4.1 transaction code uses SELECT FOR UPDATE then INSERT IGNORE on MySQL-family drivers; missing-row gap-lock deadlock is a hypothesis, not yet verified. CacheLayer branch creation again denied (403).
- Sustained RPM: generate +1.42%, roundtrip +1.72%, concurrent +0.10% (all within 2% budget); HTTP throughput improved at all concurrency levels, but concurrency 1 failed the 2.5% variance criterion. No threshold changes. Final certification open.

### Batch B4 — confirmed database transaction rollback handling

- Run [46018693825](https://github.com/infocyph/OTP/actions/runs/46018693825), jobs 140572528240/257/311/366/475: native absent-row OCRA regression reported CacheBackendException -> PDOException SQLSTATE 40001, native error 1213 (InnoDB deadlock and full transaction rollback). The failure is now source-traced, not inferred from a generic backend exception. CacheLayer write access remains denied.
- OTP-side containment: retry only native set-if-absent operations on an authenticated PDO backend where the immediate PDO exception identifies SQLSTATE 40001 and error 1213. Re-read authoritative state in the existing eight-attempt loop; do not retry unknown commit outcomes, arbitrary SQL failures, or CAS via a lock. Added explicit winner, exhaustion, and unknown-outcome tests. All existing native database assertions remain intact. Longer-term CacheLayer should avoid absent-row gap-lock deadlocks and preserve original failures on rollback. DATA/SEC/FLOW verification pending hosted CI.
- Psalm on prior head is down to the single protocol-required WeakHash diagnostic; PHPStan passed. No suppression introduced. All standard benchmark jobs passed. Final qualification remains open.

### Batch E25 — remaining nonblocking review diagnostics

- Run [46019160850](https://github.com/infocyph/OTP/actions/runs/46019160850) on 105a08b: all six QA jobs passed (PHP 8.4/8.5/8.6 × lowest/stable), clean install and all three benchmark jobs passed. The native PDO OCRA race and explicit rollback/unknown-outcome regressions are green. PHPStan passed across all versions; Psalm has only the protocol-required WeakHash finding. Sustained gate still running at inspection.
- Narrowed benchmark decoded fields before returning their typed records, constrained mock state assignments to actual array values and removed mixed intermediate results without changing expected behavior. These changes target the 13 open nonblocking mixed-value code-scanning review findings. No analyzer exemptions or thresholds changed. Final hosted recheck pending.

### Batch H2 — stabilize paired HTTP measurement

- Prior HTTP result run 45969337132: candidate single-connection trials 137443/145284/149931 RPM; baseline 121004/123330/122392 RPM. Candidate improved throughput but its single-connection variation violated the 2.5% CV gate. The startup warmup used eight connections and each subsequent measured connection received only one warmup request.
- Prime the actual trial connections concurrently for the already configured warmup interval before starting the measured clock, symmetrically for baseline and candidate at concurrency 1/8/32. Validate each warmup response, handle connection close/reconnect, clean up on failure; keep the same measured duration, repetitions, request workload, soak and 2% regression/2.5% CV limits. Correct the report label to distinguish Runwire 3.x baseline and 4.x candidate. PERF evidence pending; do not claim stable certification before a full hosted pass.

### Batch B5/G — independent native state and deployment guidance

- Run [46019674136](https://github.com/infocyph/OTP/actions/runs/46019674136) on 52d3fa4: six QA jobs, three standard benchmarks, clean install and matrix preparation passed; all three PHPStan analyses passed; Psalm retains only legacy MobileOTP WeakHash at src/MobileOTP.php:241. 68 of 69 inline review threads resolved. Sustained certification in progress at inspection.
- Added independent-connection native PDO tests for concurrent failed-attempt accounting, unchanged absolute expiry, exhaustion, expired live backend record and explicit deletion on MySQL/MariaDB/PostgreSQL. DATA/SEC/FLOW verification pending on new head; no production behavior changed.
- Updated CacheLayer 4.1 storage references and documented that asynchronous Redis replication cannot guarantee replay-marker preservation; operational reconciliation/rotation is required when preservation cannot be established. COMPAT/OPS documentation updated, final cross-library qualification open.
- CORE-01/FLOW-02/SEC-06: no explicit approval for a scoped WeakHash exception or incompatible mOTP removal has been supplied. Preserve the legacy calculation and keep the security gate open. C and D remain unclosed pending real cluster and published Foundation consumer evidence. No thresholds weakened.

### Batch C1 — distributed topology qualification

- Run [46020741402](https://github.com/infocyph/OTP/actions/runs/46020741402) on 3a31425: all six functional QA jobs, three benchmarks and clean install passed, including B5 native PDO expiry/exhaustion/deletion. PHPStan passed; Psalm WeakHash remains. Removed the new mixed-assignment review diagnostic without changing the assertion.
- Added independent GitHub-hosted Redis/Valkey six-node cluster matrix (promotion, minority, shard loss × GenericOtp, TOTP, HOTP, MobileOTP, counter OCRA, challenge OCRA). The isolated fixture verifies a real native record and replication offset, independently confirms unavailable topology and rejected native writes, checks unchanged persisted replay state after recovery, and races four independent clients with owner isolation. A returned success or mismatch during unavailable state is not accepted as an infrastructure failure.
- DATA/SEC/OPS/FLOW: fixture uses only synthetic data, fixed loopback seeds, mandatory assertions and bounded startup/fault deadlines. No production code, public contract, security exception, baseline or performance budget changed. Redis asynchronous failover is only tested after a confirmed replication barrier, not guaranteed under arbitrary data loss. C remains open until hosted evidence is collected. AOTP/Grid/Passkey and published Foundation integration remain D scope.

### Batch D1 — native protocol and ceremony coverage

- Cluster qualification run [46021410013](https://github.com/infocyph/OTP/actions/runs/46021410013) on 3a747ed at inspection: {"success":36} across 36 jobs. Do not close C before a complete green matrix on the final head.
- Reused the existing isolated network PDO fixture through CacheLayerState::pdoFactory. Added nine mandatory hosted AOTP, GridOTP and Passkey registration cases (each of MySQL, MariaDB, PostgreSQL), with independent backend reads, cross-owner rejection, four-client valid-proof races, one winner, persisted terminal state and replay rejection. Grid/Passkey assert the original absolute expiry survives successful consumption. Passkey uses the existing accepted WebAuthn registration fixture and verifies the binding before consumption. No production behavior or existing assertion changed. DATA/SEC/TYPE/FLOW hosted verification pending.
- Rechecked latest published Foundation [4.0.1](https://github.com/infocyph/Foundation/releases/tag/4.0.1): OtpRecoveryCodeStore::factorId returns the 13-byte prefix otp-recovery- plus a 64-byte digest (77 bytes); AuthSchema::createFactorsAndPasskeys still defines the MFA factor ID as 64 characters. Published consumer recovery qualification is blocked by FND-001. Foundation must release the schema/ownership fix; do not shorten IDs, weaken consumer assertions or pin an unreleased dependency to mark D complete. OTP's own recovery replacement/consumption race remains covered by the existing SQLite contract test.

### Batch G1 — current documentation and topology evidence

- [46021410013](https://github.com/infocyph/OTP/actions/runs/46021410013) on 3a747ed and [46021674953](https://github.com/infocyph/OTP/actions/runs/46021674953) on 2351362 each passed all 36 Redis/Valkey topology scenarios. C and the direct upstream OTP-002 qualification are closed with that evidence. Final-head and published consumer qualification remain separate; all tested promotion scenarios required a confirmed replication barrier.
- Current README, installation, replay, security, legacy MobileOTP, API and storage guidance now use the CacheLayer 4.1 floor and distinguish confirmed PDO insert rollback retry from unknown commit outcomes. Historical 7.0/CacheLayer 4.0 migration documentation remains unchanged. Export-ignore the new qa fixtures to keep them out of Composer distribution archives. COMPAT/CONFIG/OPS reviewed; hosted docs build not verified. G content audit completed; final QA/documentation check pending.
- D1 native protocol checks and sustained gate were still running on 2351362 at inspection. Only open inline review finding was the legacy MobileOTP WeakHash; the previous PDO mixed-assignment thread is resolved. E/H remain open. Foundation 4.0.1 consumer defect and CacheLayer upstream advisory-lock investigation remain explicit external blockers, not silently closed.

### Batch E26/D2 — hosted fixture corrections

- [46021675575](https://github.com/infocyph/OTP/actions/runs/46021675575) on 2351362: PHPStan passed; all three standard benchmarks passed; native AOTP/Grid/Passkey tests passed across the six supported QA variants. Five Pest suites passed; PHP 8.6 prefer-lowest had 220 passed and one failure in the pre-existing one-second GenericOtp lock-acquisition test (job 140582932558). Pint and PHPCS reported multiline argument spacing, union spacing and forbidden echo in qa/redis-cluster.php across all six variants.
- Corrected the probe to comply with the configured formatting and checked stdout writes. Replaced the flaky delayed-issuance test's indirect immediate-verification assertion with an exact stored-deadline assertion at the mocked cache write boundary: acquired time must advance, the one-second TTL is preserved, and the stored expiry is at least one second after acquisition and no more than one second after current time. This tests the intended issuance clock directly without weakening the expiration policy. Existing successful verification/replay/expiry tests remain unchanged. FLOW-02/TYPE/SEC: no production change, no skip or gate changes; new head verification pending.

### Batch E27 — qualification namespace boundary

- [46022042778](https://github.com/infocyph/OTP/actions/runs/46022042778) on b21dd0c passed all 36 cluster scenarios again. GitHub security review threads 5294–5297 report use of package-internal Concurrency from the global namespace in the new probe (two calls, class and method diagnostic each). Namespace the qualification script under Infocyph\\OTP\\QA and explicitly import global exception types. No detector exclusions, assertions or behavior changed. Final hosted verification pending.

### Batch D3 — native monotonic protocol completion

- Added 12 mandatory network-PDO scenarios (TOTP/HOTP/MobileOTP/counter OCRA × MySQL/MariaDB/PostgreSQL). Initially absent scalar state is claimed by four independent clients with exactly one winner; a separate factor generation races adjacent values, requires the higher value to win, reads the native monotonic record, rejects both older/equal credentials and verifies the first generation's record is unchanged. This qualifies the same native insert rollback and CAS ownership path used by all monotonic protocols, without altering production code or existing tests. DATA/SEC/FLOW verification pending.
- Direct protocol coverage now includes all OTP families and Passkey, with recovery-store replacement/consumption already covered by its existing durable SQLite race. Foundation published consumer qualification remains externally blocked. No new skip directives, policy changes or performance exceptions.

### Batch E28 — monotonic fixture branch cleanup

- [46022457808](https://github.com/infocyph/OTP/actions/runs/46022457808) on 9bb263a: all 36 Redis/Valkey topology jobs passed (full paginated job list). [46022458177](https://github.com/infocyph/OTP/actions/runs/46022458177): all six QA variants, three standard benchmarks, clean install and preparation passed. D3 native monotonic regression passed across all supported matrix variants. PHPStan found one redundant exhaustive match arm; Psalm reported the same unreachable default plus legacy WeakHash. Sustained gate was still running at inspection.
- Keep the initial protocol match's explicit rejection of unknown names; use its already validated remaining OCRA branch as the final default in the second match. This resolves PHPStan match.alwaysTrue and Psalm TypeDoesNotContainType without changing any dataset, proof, expected result or production behavior. FLOW-02/TYPE verification pending on new head.
- Direct native protocol implementation and regression evidence is complete on 9bb263a, but D remains open for published Foundation recovery/enrollment and B for upstream historical advisory lock root cause. E remains open for the legacy protocol security decision. No exemptions added.

### Batch G2 — enforce the documentation build

- Added a GitHub-hosted Sphinx HTML build using the existing Read the Docs Python 3.13 and docs/requirements.txt configuration, with warnings treated as failures. No duplicate documentation source or dependency manifest. COMPAT/CONFIG/FLOW evidence pending; close G only after the hosted build succeeds.
- Latest published CacheLayer is 4.1 and Foundation is still 4.0.1; no published Foundation recovery schema fix to qualify yet. Prior sustained run 46022458177 had passed benchmark result validation but failed the 2% RPM comparison step; complete HTTP/soak evidence was unavailable at inspection (job log download returned 404). H remains open; do not infer a particular workload regression without the comparison output or weaken thresholds.

### Batch D4/H3 — native assertion ownership and precise performance blocker

- [46023583134](https://github.com/infocyph/OTP/actions/runs/46023583134) on 5e0ce3d: all 36 cluster cases passed again. [Documentation job 140589232973](https://github.com/infocyph/OTP/actions/runs/46023585127/job/140589232973) passed the strict Sphinx build; G closed. Other jobs remained active at inspection.
- Expanded the existing real ES256 assertion fixture to MySQL, MariaDB and PostgreSQL while retaining the original memory case and malformed/wrong-signature tests. Native cases use separate connections, reject another binding without changing state, race four valid signed submissions, require exactly one winner with credential counter 101 and explicit replay for every loser, and preserve the original expiry in the terminal state. Application-owned credential persistence remains outside the OTP contract. DATA/SEC/TYPE/FLOW hosted recheck pending.
- Recovered [46022458177 sustained job 140585429569](https://github.com/infocyph/OTP/actions/runs/46022458177/job/140585429569) logs: generate 1,475,345.51 to 1,474,251.75 RPM (0.07% regression); roundtrip 960,271.15 to 945,281.36 (1.56%); SQLite concurrent verify 413,103.47 to 332,495.98 (19.51%, FAIL). HTTP/soak cancelled before completion. Latest CacheLayer main and 4.1 still wrap SQLite file locks in PdoLockProvider with no public effective-lock accessor; choosing native PDO CAS for all PDO drivers changes SQLite concurrency. Retried CacheLayer branch creation and received HTTP 403 Resource not accessible by integration. Correct fix belongs in the upstream capability boundary (expose actual effective lock provider or native driver capability; qualify both SQLite and network PDO), then remeasure default configuration with a published package. No reflection, runtime lock fallback, benchmark-only configuration change, threshold or workload change. H remains open.

### Batch D5 — durable full-length recovery identity and final-head evidence

- [46023940169](https://github.com/infocyph/OTP/actions/runs/46023940169) on 7c6e1eb: all 36 Redis/Valkey topology jobs passed (complete paginated list). [46023940813](https://github.com/infocyph/OTP/actions/runs/46023940813): six QA variants, three standard benchmarks, clean install, matrix preparation and strict Sphinx build passed; native Passkey assertion race is green. PHPStan passed and Psalm PHP 8.5 log confirms one legacy WeakHash error; the same unresolved review thread remains. Sustained certification was active at inspection; not treated as passed.
- Added a standalone durable SQLite recovery regression using the exact 77-byte Foundation-shaped factor identifiers: cross-owner proof rejection, four independent consumers with exactly one winner, native remaining count, rotation and independent other-owner consumption. DATA/SEC-07/TYPE/FLOW: no production contract change or schema workaround. This proves OTP-side identity capacity only, not Foundation's own migration. Hosted verification pending.
- Rechecked published CacheLayer 4.1 and Foundation 4.0.1; neither upstream fix is available as a published dependency. CacheLayer branch creation retried and again returned HTTP 403 Resource not accessible by integration despite repository metadata reporting push access. B/D/H remain open for external evidence. No legacy mOTP suppression or incompatible removal authorized. No gate changes.

### Batch H4 — verified direct closure and exact release handoff

- [46024793348](https://github.com/infocyph/OTP/actions/runs/46024793348) on 2f02b3f: all 36 native Redis/Valkey topology jobs passed. [46024794058](https://github.com/infocyph/OTP/actions/runs/46024794058): 12 successful jobs, four failures (three analysis jobs and sustained performance), two intentional release/security-report skips. Six QA variants passed including D5, all three standard benchmarks passed, clean install and strict Sphinx build passed. All three PHPStan analyses green; each Psalm log has the same single WeakHash at MobileOTP.php:241. Only that inline review remains open. B-direct, D-direct, E-direct and H-functional verified, without closing their unresolved parent gates.
- [Sustained job 140593416754](https://github.com/infocyph/OTP/actions/runs/46024794058/job/140593416754): generate 1,909,317.96 -> 1,896,801.37 RPM (0.66% regression, pass); roundtrip 1,236,050.72 -> 1,223,740.34 (1.00%, pass); concurrent verify 549,753.09 -> 471,595.63 (baseline spread 8.79%, candidate 0.21%; unstable baseline prevents a valid certified comparison). Prior stable comparison recorded 19.51% concurrent regression. HTTP all trials stable: concurrency 1 improves 15.10%, concurrency 8 regresses 1.70% (pass), concurrency 32 regresses 3.49% (fail). Five-minute soak ran; combined HTTP acceptance failed. Do not represent an unstable baseline or failed HTTP gate as a pass.
- Required upstream actions: CacheLayer 4.1 still lacks an instance-level effective PDO lock capability. Expose the effective lock or native-driver capability and qualify both default SQLite and network PDO; trace historical PostgreSQL lock failure and reproduce the MySQL/MariaDB absent-row full-rollback contention. Foundation 4.0.1 still needs FND-001 dialect-safe schema widening and durable owner/rotation tests. Published releases checked again. Attempted CacheLayer branch creation and dedicated upstream issues in CacheLayer and Foundation; all writes denied HTTP 403 Resource not accessible by integration. No upstream issue/branch was created.
- Remaining product decision: legacy mOTP uses the established MD5 digest; replacing it breaks interop. Retain protocol behavior unless explicit authorization to remove the legacy protocol or narrowly accept the specific security finding is provided. No security gate or detector was weakened. Remaining performance work must retain the original workload, baseline and acceptance budgets. This evidence-only commit does not change application, test or workflow code; final-head checks will be newly scheduled. PR must remain unmerged until all release blockers are closed.

### Batch B6 — recheck absolute expiry after state access

- Latest head aaa6d26: [46028252531](https://github.com/infocyph/OTP/actions/runs/46028252531) passed 36/36 native topology cases; [46028253347](https://github.com/infocyph/OTP/actions/runs/46028253347) passed six functional QA variants, three standard benchmarks, docs, clean install and preparation. Three analysis jobs remain blocked by the legacy MD5 finding; sustained job active at inspection. Published CacheLayer and Foundation remain 4.1 and 4.0.1.
- Source inspection identified stale wall-clock sampling in GenericOtp::verify: a delayed authoritative read or a failed CAS followed by a retry could evaluate a still-present record with the timestamp captured before coordination, admitting an expired proof or calculating its remaining TTL from an obsolete time. Sample time inside the transition callback on each read/retry. Preserve HMAC, public signature, state format, terminal marker, retry budget and fail-closed policy. Added deterministic delayed-read and CAS-contention expiry regressions, plus corrected the GenericOtp guide to describe atomic/lock capability selection and fresh deadline checks. SEC/DATA/FLOW verification pending on new head. No changes to detectors, benchmark workloads or acceptance limits.

### Batch B7 — equivalent implicit expiry semantics for GridOTP and Passkey

- Preceding sustained job [140605128835](https://github.com/infocyph/OTP/actions/runs/46028253347/job/140605128835) confirmed generate 0.67% and roundtrip 1.36% regression (pass), stable concurrent SQLite 303,651.48 -> 199,138.47 RPM (34.42% regression, fail); the HTTP/soak stage was cancelled by B6. Upstream capability blocker persists. B6 hosted checks initiated ([46029199472](https://github.com/infocyph/OTP/actions/runs/46029199472), [46029199166](https://github.com/infocyph/OTP/actions/runs/46029199166)); no final result at inspection.
- Apply the B6 fresh implicit clock rule to GridOTP verification and Passkey registration/authentication completion. Explicit caller timestamps retain their existing semantics; only the default wall clock moves into the transition callback. Added delayed-read regressions using an authentic GridOTP challenge and both Passkey ceremony types, preserving original expiry, terminal deletion policy and existing successful-proof tests. Updated protocol guides. SEC/DATA/COMPAT/FLOW: hosted verification pending; no detector/benchmark changes. Final B6/B7 proof requires green functional checks on the combined head. No claim of full release certification.

### Batch E29 — expiry-regression quality checks

- [46029375449](https://github.com/infocyph/OTP/actions/runs/46029375449) on 48ecf51 completed successfully. [46029375730](https://github.com/infocyph/OTP/actions/runs/46029375730) failed QA PHPCS on four new sleep() calls (GenericOtpTest, AtomicTerminalStateTest, PasskeyTest); Pest passed in the inspected PHP 8.5 lowest job. PHPStan reports Passkey class cognitive complexity 82 (limit 80), and Psalm reports the unchanged legacy MobileOTP WeakHash. Documentation, standard benchmarks, preparation and clean install green at inspection; sustained gate active.
- Use the existing test-only usleep(1_100_000) fixture convention, preserving a delay exceeding one wall-clock second and all expiry/race assertions. Consolidate duplicated Passkey timestamp validation in one private method, explicitly mapping null to zero only for the non-negative validation; implicit clock still sampled after each state read and explicit timestamps unchanged. STRUCT/TYPE/FLOW: no public API, production behavior, security detector or threshold changes. New head hosted verification pending. B6/B7 and E-direct revalidation pending; historical passing evidence remains valid only for its recorded revisions.

### Batch B8 — AOTP signed expiry at consumption

- [46029836697](https://github.com/infocyph/OTP/actions/runs/46029836697) on c80e6b7: 36/36 cluster jobs passed. [46029837301](https://github.com/infocyph/OTP/actions/runs/46029837301): all six QA variants, three standard benchmarks, documentation, preparation and clean install passed, including B6/B7 expiry regressions. PHPStan clean; three Psalm jobs retain the same single legacy MD5 diagnostic. Sustained 2% comparison failed; HTTP stage still running at inspection.
- AOTP previously captured implicit verification time before reservation reads, signature validation and CAS retries; a delayed backend could extend the marker or accept a signed challenge beyond its absolute deadline. Refresh implicit time after signature validation and immediately before the atomic or coordinated mutation. Preserve deterministic explicit timestamps, signed payload, scalar reservation format, failure propagation and retry budget. Added delayed authoritative read regression and documentation. SEC/DATA/COMPAT/FLOW verification pending. No scanner or gate changes.
- CacheLayer 4.1 and Foundation 4.0.1 remain latest published releases, no open upstream PRs at inspection. Prior 403 writes and unresolved capability/schema blockers remain recorded.

### Batch E30 — AOTP reservation-state boundary

- [46031644246](https://github.com/infocyph/OTP/actions/runs/46031644246) on bd71bc3 completed successfully. [46031644802](https://github.com/infocyph/OTP/actions/runs/46031644802): all six functional QA jobs, three standard benchmarks, documentation, clean install and preparation passed, including B8. PHPStan flags AOTP::verifyWithResult cognitive complexity 15 (maximum 12); Psalm retains legacy WeakHash. Sustained gate active at inspection.
- Consolidate the untrusted reservation read and strict validation into one private typed boundary returning only null/0/1. The strict match preserves the previous rejection of booleans, strings and all other invalid values; verification ordering, signed expiry refresh, atomic retry budget and public behavior remain unchanged. STRUCT-01/02, TYPE, SEC and FLOW-02: no detector suppression, gate changes or new classes. Hosted verification pending.

### Batch E31 — AOTP boundary quality corrections

- [46032198358](https://github.com/infocyph/OTP/actions/runs/46032198358) on 07ab432 completed successfully. [46032198714](https://github.com/infocyph/OTP/actions/runs/46032198714): all six QA jobs failed Pint ordered_class_elements and Comment Policy PHPDoc Signature Mismatch at AOTP::reservationState; PHPStan clean and Psalm still flags legacy WeakHash. Documentation, preparation, clean install and standard benchmarks passed. Two AOTP review findings (5301 and 5302) are LessSpecificReturnType and MixedAssignment. Sustained gate still active at inspection.
- Match the untrusted cache result directly and return the exact validated null/0/1 literals. Retain native nullable integer return contract, remove the redundant mismatched PHPDoc, and order private methods alphabetically. Strict rejection of any other value, signed-expiry handling, verification ordering and persistence behavior remain unchanged. TYPE/STRUCT/FLOW-02: no detector or test weakening; hosted verification pending.

### Batch B9 — bounded synchronous Runwire lock acquisition

- [46033284573](https://github.com/infocyph/OTP/actions/runs/46033284573) on ec45da5: 36/36 cluster scenarios passed. [46033284984](https://github.com/infocyph/OTP/actions/runs/46033284984): all six QA variants, all three standard benchmarks, documentation, clean install and preparation passed. E31 AOTP formatting and comment findings resolved; PHPStan clean and Psalm still reports legacy MobileOTP WeakHash; only that inline review remains. Sustained certification running at inspection.
- The synchronous/no-coroutine Runwire lock path previously forwarded the complete OTP wait budget even when the request had a shorter deadline. Apply the existing remaining-deadline calculation before either context-aware acquisition path; preserve the context-free fast path, cooperative zero-wait retries and pre-mutation cancellation/cleanup semantics. Add a bounded-wait regression with a real Runwire request deadline and a recording lock provider. DATA-03/OPS/FLOW: hosted verification pending; underlying I/O still depends on the provider honoring its wait contract.
- CacheLayer 4.1 and Foundation 4.0.1 remain latest; CacheLayer branch creation again returned HTTP 403. No dependency, protocol, quality detector or performance threshold change. Release gates remain open.

### Batch E32 — close B9 fixture diagnostics

- [46033856686](https://github.com/infocyph/OTP/actions/runs/46033856686) passed native cluster qualification on 2d5a1b9. [46033857052](https://github.com/infocyph/OTP/actions/runs/46033857052) passed standard benchmarks, clean install, documentation and preparation. Pest passed in inspected PHP 8.5 QA; all six QA jobs fail PHPCS unused callback parameters and all three analysis jobs fail on the B9 redundant assertion/unused callback parameters plus legacy MobileOTP WeakHash. Sustained RPM comparison failed; HTTP stage active at inspection.
- Replace the constant-true callback assertion with explicit identity assertions on the acquired lock provider and handle. Retain real bounded wait, lease, single acquire/release expectations; no production change, suppression or test weakening. Addresses review findings 5303–5305. FLOW-02/TYPE: new head hosted verification pending. Freeze scope to remaining known release blockers; no speculative new feature or regression batches.

### Batch E33 — explicit MobileOTP algorithm configuration and upstream handoff

- [46035410714](https://github.com/infocyph/OTP/actions/runs/46035410714) cluster qualification green; [46035410983](https://github.com/infocyph/OTP/actions/runs/46035410983) all six functional QA jobs, documentation, three standard benchmarks, preparation and clean install passed on 2807ac3. Analysis and sustained performance remain failed. E32 fixture QA resolved.
- Maintainer authorized optional MobileOTP digest configuration with default MD5 for compatibility. Restrict algorithm to md5/sha256/sha384/sha512, fixed at construction; no dynamic request-selected fallback, no noncryptographic hashes. Existing legacy vectors and replay domains remain unchanged, six-character output and secret bounds unchanged. Document limitations, enrollment and rotation, add SHA-2 generation/verification/replay and invalid algorithm regressions. This is an actual optional protocol variant, not a claim that MD5 is now secure; no analyzer suppression added. SEC-06/COMPAT/FLOW: hosted QA and scanner outcome pending.
- Foundation deferred by maintainer: [feedback update b1f78b1](https://github.com/infocyph/infbyte-app-experiment/commit/b1f78b177674f92b496b6c3b5e027a0cc85c5400) records exact migration and qualification requirements. D direct work complete; FND-001 remains open externally. No Foundation source change.
- CacheLayer write restored; [PR #37](https://github.com/infocyph/CacheLayer/pull/37), branch patch/pdo-lock-capability from main, commit 31626d7 exposes effective coordination provider and contains confirmed native insert rollback. Hosted qualification and maintainer patch publication required. Do not pin unreleased commit or use reflection. OTP dependency and production selection remain unchanged until the published patch is available. No auto-merge or release.

### Batch B10/H5 — published CacheLayer 4.2 integration

- [CacheLayer 4.2](https://github.com/infocyph/CacheLayer/releases/tag/4.2) published. Source confirms effectiveLockProvider() and bounded native transaction retries (definitive PostgreSQL serialization/deadlock, InnoDB rollback/timeout and SQLite busy errors; options must disable objects and closures). Adopt ^4.2. Classify the effective configured provider before whole-record mutation: native PDO remains atomic, default SQLite file coordination restored, wrapped lease-based providers require atomics. No runtime fallback after failures; original cache lock wrapper retains acquisition/ownership semantics. Remove duplicated OTP database exception retries; conditional misses remain bounded by existing OTP transition budget. TYPE/DATA/SEC/PERF/COMPAT/FLOW pending hosted verification. Added SQLite selection regression and changed retry regression to assert exhausted backend exceptions propagate immediately; retain actual independent network PDO tests and existing contention tests. Documentation and mixed-writer migration guidance updated.
- Prior head da63523: [46104308288](https://github.com/infocyph/OTP/actions/runs/46104308288) cluster workflow passed; [46104308520](https://github.com/infocyph/OTP/actions/runs/46104308520) all three analysis jobs, six functional QA jobs, three benchmarks, docs, preparation and clean installation passed. No unresolved review threads. Sustained comparison and HTTP acceptance failed. Final H remains pending on new dependency; no benchmark baseline or threshold change. Foundation FND-001 remains deferred externally.

### Batch E34 — native retry regression contract

- [46110542945](https://github.com/infocyph/OTP/actions/runs/46110542945) on f4117d0: six functional QA variants, three standard benchmarks, docs, clean install and preparation passed. PHPStan passed; all three Psalm jobs report only four MissingThrowsDocblock diagnostics in testNativeConditionalMissObservesWinner (5306–5309). Cluster and sustained certification active at inspection.
- Document the four propagated exceptions already declared by AtomicState::claim. Preserve the conditional-miss winner, fail-closed behavior and assertions. TYPE/FLOW-02/EXEC: no suppression, runtime change, test removal or gate adjustment. New head verification pending.

### Batch H6 — eliminate redundant locked issuance read

- [46110856121](https://github.com/infocyph/OTP/actions/runs/46110856121) on 3883720: 15 successful jobs, 1 failure (HTTP acceptance), 2 intentional skips. All three analyzers, all six QA variants, documentation, clean install, preparation and all standard benchmarks passed. [46110855967](https://github.com/infocyph/OTP/actions/runs/46110855967) cluster workflow passed. Sustained generate 907540.41 -> 902840.04 RPM (+0.52% regression), roundtrip 564623.30 -> 560820.74 (+0.67%), SQLite concurrent 301639.85 -> 301309.78 (+0.11%): original comparison gate passed. HTTP stable C1 +2.94% (fail), C8 +0.52%, C32 +1.76% (pass); soak executed. H remains open.
- GenericOtp issuance unconditionally replaces the previous record, yet the lock-coordinated transition performed an unused authoritative read before writing. Skip that read only for unconditional issuance under the existing coordinated lock; native CAS still reads authoritative state and retries conditional misses. Expiry is still sampled after lock acquisition, ownership refresh and pre-mutation cancellation retained, write failure still aborts, no format or key change. Strengthen the existing delayed-lock issuance regression to require zero state reads. Existing concurrent replacement, replay, failure and native PDO tests remain. PERF-01/DATA/FLOW-02: candidate optimization, performance improvement not established until hosted comparison passes; no workload, threshold or baseline changes.

### Batch H7 — PHPForge 13-section source sweep and measurement calibration

- Rechecked [engineering principles](https://github.com/infocyph/PHPForge/blob/main/resources/engineering-principles.md) blob c1f68be02b22a4d3377b7be91f563b12e7f68955. Inventoried and structurally screened all 39 production PHP files; all declare strict types. Focused semantic review of OCRA message construction, URI parsing, generic OTP/atomic/lock and Runwire paths, crypto, lifecycle and HTTP measurement. This is a first-pass cross-section audit, not an exhaustive proof of every method/contract.
- [46112596345](https://github.com/infocyph/OTP/actions/runs/46112596345) second attempt on 768d122: generate +27.96% throughput, roundtrip +3.70%, SQLite concurrent +5.33%; HTTP C1 +14.73% and C32 +0.66% median but unstable, C8 +3.04% stable/pass. First attempt also faster but unstable C1. All other 15 applicable jobs and cluster workflow green; no open review threads. No valid stable HTTP certification yet.
- CORE/COMPAT/TYPE/SEC-09: preserve public names, algorithms, exact RFC bytes and existing key domains. Fix URI escape validation across key/value boundaries (a malformed key ending in percent or incomplete escape could consume hex digits from the value). Validate raw parameter including separator and add malformed plus valid encoded-percent regressions. OCRA successful verification previously rebuilt the authenticated binary message; build once and use those exact bytes for HMAC and replay identity. Native 64-bit conversion for up to 18 digits, arbitrary-precision path retained for larger values. Independent BigInt byte vectors and RFC tests required.
- PERF-03/PERF-06/REQUEST/MEM/OPS-11: fixed symmetric worker CPU affinity, prefer distinct physical cores when exposed, record topology; 4 balanced alternating trials of 30 seconds with 10 seconds of priming, retain every trial, no retries within the gate and no outlier deletion. Full-response 5s timeout and structured cancellation on client/monitor failure. Same workload, 2 workers, baseline SHA, concurrency, 300s soak, 2% regression and 2.5% CV thresholds. No host-wide configuration writes. No claim that affinity is the proven root cause; hosted result pending.
- STRUCT: no new production classes; review trigger (39 files) not proof of over-fragmentation; public value types, protocol classes and storage contract retained. DATA: CacheLayer 4.2 native transaction ownership and effective lock coordination remain unchanged. OBS: keep benchmark diagnostics redacted, log topology and exact revision. CONFIG: published dependency floors, no runtime dependency addition; Composer remains loader. FLOW/EXEC: all changes in one commit, existing gates and RFC/replay tests retained, hosted validation pending. Broader detailed review of non-hot protocol and durable boundaries not certified by this screening; release H remains open.

### Batch H8 — controlled attribution of the remaining concurrent HTTP regression

- [46116138658](https://github.com/infocyph/OTP/actions/runs/46116138658) on 11c1aad: 15 applicable QA/security/docs/benchmark jobs passed; only sustained HTTP gate failed. [46116138309](https://github.com/infocyph/OTP/actions/runs/46116138309) 36/36 topology cases passed; zero unresolved review threads. Component generation +31.78%, roundtrip +3.17%, SQLite concurrent +2.99% throughput. All HTTP trials stable: C1 +0.23% throughput, C8 2.48% regression, C32 6.29% regression. Soak executed. Stable regression is real at the integrated-stack level, not attributed to any specific library.
- PERF-03/REQUEST/DATA/OPS: separate hosted attribution job runs five modes against the same baseline/candidate dependency sets, same runner/affinity and balanced trials at C8/32. Full control, no-context (only optional OTP context omitted), memory and memory-no-context (worker-local fixture state only), transport-only (distinct validated body, no authentication claim). Logs installed package versions, retains each trial, CPU/RSS/FD/latency and stability. Mode contrasts are attribution evidence, not exact additive cost decomposition; baseline OTP predates context integration. No production code or security checks removed. Full release certification retains the existing thresholds, baseline, 30s trials, warmup and 300s soak; diagnostic comparisons never substitute for it. Diagnostic invalid response, timeout or resource failure still fails the job. Pending hosted evidence; no root-cause conclusion yet.

### Batch H9 — direct Runwire checkpoint dispatch

- [46118467815](https://github.com/infocyph/OTP/actions/runs/46118467815) on 9510085: 16 passed, 1 failed (sustained), 2 skipped; [46118467555](https://github.com/infocyph/OTP/actions/runs/46118467555) 36/36 cluster passed; no open review threads. C8 attribution stable: full 116582→115594 RPM, no-context 117221→118616, memory 314395→313671, memory-no-context 313881→329319, transport 1051517→1050240. Within-candidate mode differences suggest 2.55% SQLite and 4.75% memory context overhead, not exact additive costs. All C32 mode comparisons unstable. Release run C8 stable +2.56% regression, C1/C32 unstable, SQLite concurrent baseline unverified despite improved median. Upstream costs are not ruled out.
- PERF-02/PERF-06/REQUEST-01/SEC-02: consolidate validation and cancellation into one direct checkpoint implementation; hot callers use RunwireState directly, reuse local runtime/request, skip process syscall only for explicit PID 0 (existing unbound sentinel). Existing internal CacheLock checkpoint entry point remains as compatibility delegate. Preserve all pre-discovery, pre-read/acquire, post-acquire, pre-mutation, retry and deadline boundaries; no memoization of mutable request state or PID across requests/forks. Preserve exception order and types, both cancellation tokens, existing wait calculation and commit outcome semantics. New regressions reject a rebound request before cache access and cancellation during capability discovery before the atomic read. No thresholds, workloads, dependencies, replay rules or security gates changed. Hosted comparison required before claiming performance improvement; H remains open.

### Batch H10 — freeze source and calibrate concurrent SQLite certification

- [46121015063](https://github.com/infocyph/OTP/actions/runs/46121015063) on 665d1f6: 16 applicable jobs passed, 1 failed (only component comparison), 2 skipped; [46121014663](https://github.com/infocyph/OTP/actions/runs/46121014663) 36/36 cluster green. Zero unresolved reviews. Generate +75.19%, roundtrip +5.45%, HTTP C1 +0.91%, C8 +1.52%, C32 +7.16%; all HTTP comparisons stable, soak passed. Concurrent SQLite 537236.60→547268.54 RPM, baseline spread 12.67% unverified vs candidate 1.15% stable. No measured source regression established on this head. C32 attribution remained unstable.
- PERF-03/FLOW-02/OPS-11: freeze production source. Add a separate raw-trial mode and paired SQLite orchestrator using original four-worker generate/verify workload, same dependencies per arm, same baseline SHA and common topology-selected CPU set (group affinity; not individual CPU pinning). Keep 256 initial warmup operations per worker plus 5 seconds of shared contention warmup; common 30s deadline; four trials per arm, ABBAABBA A/A then A/B. All raw samples, latency distributions, worker successful/failed counts, CPU and WAL size diagnostics retained. A/A requires the original 5% spread and 2% comparison in both directions; A/B retains same gates. No outlier removal, automatic retries, source edits, host-wide system changes, workload reductions or threshold relaxation. PHPForge validates all aggregates and comparisons; full HTTP gate and soak unchanged. Hosted calibration and exact-head certification pending; H remains open.

### Batch H11 — SQLite harness analysis correction

- [46124855688](https://github.com/infocyph/OTP/actions/runs/46124855688) on 4dca55a: PHPStan reports the same single cognitive complexity finding (13, limit 12) in `runConcurrentVerificationWorker()` on PHP 8.4/8.5/8.6; Psalm passes on all three. At inspection 12 other jobs passed, two performance jobs still running and two intentionally skipped; [46124855407](https://github.com/infocyph/OTP/actions/runs/46124855407) cluster qualification 36/36 passed. No unresolved review threads.
- Extract the readiness signal, bounded barrier wait and timestamp validation into `awaitConcurrentStart()` in the existing benchmark file. Keep behavior, deadlines, all samples, A/A and A/B comparisons, baseline, thresholds and production source unchanged. No analyzer suppression or configuration changes. Final-head hosted verification pending; H remains open.

### Batch H12 — benchmark formatting correction

- [46125216773](https://github.com/infocyph/OTP/actions/runs/46125216773) on 3b5bba4: all three PHPStan/Psalm analysis jobs passed. All six QA variants stopped at the same Pint `blank_line_before_statement` finding in `benchmarks/release-gate.php`; no functional assertion failure reported. Add the required blank line before `awaitConcurrentStart()` returns its validated timestamp, matching PHPForge `pint.json`. No behavioral, production, threshold or analyzer configuration changes. [46125216582](https://github.com/infocyph/OTP/actions/runs/46125216582) cluster qualification passed 36/36 after a targeted rerun of the one Docker image download connection-reset failure. Both performance jobs were still in progress at inspection. Final-head hosted verification remains open.

### Batch H13 — separate SQLite measured results from comparison settings

- [46125700263](https://github.com/infocyph/OTP/actions/runs/46125700263) on 967f5a7: 16 passed, only sustained gate failed, 2 skipped; [46125699991](https://github.com/infocyph/OTP/actions/runs/46125699991) 36/36 cluster passed, no unresolved reviews. SQLite A/A 0.51% difference, spreads 1.96%/1.51%; A/B +4.17% candidate throughput, spreads 0.61%/1.10%. Numerical limits satisfied but PHPForge rejected all three comparisons because trial RPM arrays were stored in workload metadata. `BenchmarkResult::sameWorkload()` removes only `result` before strict identity comparison. Move the measured RPM array into `result` (allowed by schema) and assert paired non-result workload settings match before reporting. Preserve every raw trial, thresholds, baseline, and A/A bidirectional gate. No production changes.
- Generation +40.30%, roundtrip +2.70%, HTTP C1 +2.84% and C8 +2.81% stable/pass; C32 +8.36% median but unstable, soak executed. Separate C32 full attribution stable at 0.69% regression, within budget. No demonstrated source regression; C32 release certification remains unverified. Keep HTTP gate unchanged and collect exact-head evidence. H remains open.
