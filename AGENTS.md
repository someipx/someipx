# Project Development Rules (Required Reading for All Agents)

This document applies across the entire repository and to every agent picking up tasks, executing subtasks, or reviewing code.

## Understand Requirements and Design by Task

- **Respect product positioning and scope boundaries**: `someipx` is a pure SOME/IP protocol stack designed to run standalone or as a communication binding beneath an upper framework (such as AUTOSAR AP `ara::com`), not a full AUTOSAR AP framework. Check [doc/en/requirements.md](doc/en/requirements.md#15-product-positioning-and-scope-boundaries) before proposing, reviewing, or implementing features so upper-platform responsibilities (ARXML ingestion, C++ Proxy/Skeleton stubs, SHM zero-copy data planes, NM state machines, IAM PDPs) are not pulled into the stack.
- Document entry points and ownership are defined under "Fixed Structure and Single Source of Truth" below; build, test, and repository layout live in `README.md`. Identify the task goal and blast radius first, then read the relevant requirement, design section, interfaces, and callers.
- Do not mechanically reread all requirements and design before every edit. Typo fixes or non-behavioral local edits only need local context; feature changes consult the relevant section; cross-module, protocol-state, or architecture changes widen the reading scope. Avoid rereading unchanged material already in context.
- When documentation and implementation disagree, verify against product goals, applicable specifications, and the user's latest decisions rather than treating current code as the specification. Decide implementation details autonomously; ask the user only when a key product-behavior decision is missing and cannot be inferred from available sources.
- Follow sound project conventions without copying obvious bugs. Keep changes scoped to the task and avoid drive-by refactors or whole-repo reformatting; when expanding scope is genuinely needed, explain why and update all affected callers in sync.

## Code Readability

- Prefer direct, easy-to-follow implementations. Choose accurate domain/protocol names and avoid inventing cryptic abbreviations.
- Keep function and module responsibilities crisp; introduce abstractions only when they reduce real complexity or remove meaningful duplication, never speculatively for hypothetical future requirements.
- Make error propagation, resource ownership/release, and state transitions explicit; never silently swallow errors or hide important side effects.
- For concurrency, callbacks, timeouts, and cancellation, make shared-state synchronization, operation lifecycles, and outcome delivery clear. Both normal and fault paths in protocol/state-machine code should be straightforward to trace.
- Write comments to explain *why*, constraints, and design trade-offs rather than paraphrasing lines. Update comments when behavior changes; cite exact AUTOSAR clause numbers and explain how they relate to current behavior.

## Development Phase: Zero Legacy Compatibility Debt

This project prioritizes clean, correct, maintainable design and implementation and **does not preserve backward compatibility for historical APIs, ABIs, config formats, or internal implementations**.

- When a design changes, update the canonical implementation directly and migrate all callers, bindings, examples, tests, scripts, and docs in the same change.
- Delete deprecated APIs, functions, types, parameters, exports, files, and branches rather than leaving them behind with deprecation attributes or hidden docs.
- Never add or retain compatibility wrappers, bridge functions, forwarding aliases, old/new dual entry points, fallback branches, or duplicate implementations just to keep old tests or callers working.
- Names or markers like `#[doc(hidden)]`, `legacy`, `compat`, `deprecated`, or `old` do not justify keeping dead code; making a dead function private is not cleanup.
- Never exclude workspace members, skip checks, weaken assertions, or disable tests to mask unmigrated callers.
- "Preserve existing edits" protects ongoing work, not obsolete design; complete the migration and cleanup on top of existing work.

## Do Not Create Version Baggage

- Never create or retain `v1`/`v2`, `x.x`, parallel old/new APIs, compatibility directories, or versioned design copies for staged refactors.
- Never bump SDK/ABI version numbers or announce breaking upgrades instead of converging and cleaning up directly.
- Maintain one canonical public API, one current design, and one official implementation; examples, tests, builds, and docs follow it.
- Mandatory toolchain metadata and protocol-mandated version fields exist for their real purposes and must never justify legacy compatibility branches (this rule does not relax SOME/IP wire interoperability requirements).

## Implementation and Verification

- Understand the design and current code before picking a fix; surface and fix design contradictions directly rather than layering compatibility shims around them.
- Tests must verify the current contract. Migrate or delete obsolete tests instead of keeping old implementations alive for them.
- Before finishing, search for replaced symbols and old entry points, remove dangling references, and delete unused helpers, exports, dependencies, and docs.
- Check Rust/C bindings, platform backends, examples, scripts, and packaging manifests together—never only the single crate you edited.
- Passing builds and tests is necessary but not sufficient: **deprecated entries removed, all callers migrated, duplicate code cleaned up, and docs synced with code** are also completion criteria.
- Continue cleaning up any unfinished temporary shims; if genuinely blocked externally, report clearly rather than claiming a refactor is complete.

### Scope-Based Verification

- Add or update tests whenever adding or changing behavior, covering error, boundary, and interleaving paths. Add regression tests for bug fixes where feasible. For concurrent or cross-process assertions, allow every protocol-legal outcome so overly brittle assertions do not fail late in regression.
- After completing a feature or related change set, check behavior against the relevant requirements, protocol rules, and design.
- **Minimize full-suite runs during iteration**: validate fast-to-slow, local-to-global. Run `sh scripts/test.sh --fast` (formatting, API/vocabulary checks, `clippy`, doc checks), then affected crate unit tests and directly relevant integration scripts; use `sh scripts/test.sh --no-release` for full debug regression without slow LTO Release builds.
- **Do not restart full regression from scratch on a local failure**: after fixing a failure mid-run, rerun the failed step, checks impacted by the new edit, and remaining unexecuted steps only.
- **Cross-compile for embedded Linux targets (never compile whole workspace on target boards)**: When testing on constrained embedded Linux hosts (e.g., `aarch64` boards), cross-compile binaries, examples, and test executables (`cargo zigbuild --target aarch64-unknown-linux-gnu.2.31 --features someipx-daemon/vendored-openssl` or `sh scripts/package.sh --zigbuild --vendored-openssl --target ...`) on the development host and sync only the compiled artifacts and test scripts to the target for execution. Never run `cargo clippy`, full `cargo build --workspace`, `sh scripts/test.sh`, or `cargo-fuzz` natively on an embedded Linux board; run formatting, lints, and OS-independent `cargo-fuzz` targets on the fast development host. Only when a check must dynamically link a target-only system module (such as system OpenSSL `pkcs11-provider`) without a local sysroot may you run a minimal single-crate build on the target.
- **When to run full regression**: run `sh scripts/test.sh` once on the final converged tree before committing/merging or when the user explicitly requests whole-repo validation (tune parallelism via `SOMEIPX_TEST_JOBS`). Do not rerun on an already-verified tree; for docs/script-only changes, run only matching checks (`python3 scripts/check-docs.py`, `sh -n`, `sh scripts/package.sh --fast`) without triggering full code regressions or cold Release package builds.
- Widen validation promptly whenever a change impacts cross-module behavior, protocol semantics, or build scope.
- Report concisely what changed, which checks actually ran and their results, and what was not verified and why. Never present type checks, local tests, or short runs as target-ECU, interop, or long-duration soak validation.

## Handoff and Collaboration

- Inspect existing workspace changes before editing; assign clear file/module ownership for parallel work. Never overwrite, revert, or commit another task's unfinished changes.
- Pass all rules in this file when handing off or delegating subtasks—never relax them in the name of "lowering risk" or "temporary compatibility".
- When reviewing another agent's output, check for leftover deprecated APIs, shims, version branches, or dead code.
- Explicit subsequent user instructions take precedence over this file; otherwise converge directly without asking whether to keep historical compatibility.

## Documentation Structure and Writing Rules

Organize docs by reader and purpose: the user manual explains how to use the SDK; requirements, design, and progress explain what the product must do, how it works, and what remains; validation docs explain how testing works and what was actually measured. Every document is written for human readers first and traceability second.

### Fixed Structure and Single Source of Truth

Maintain only the following documents without creating parallel directories, status pages, or trackers:

- `README.md` / `README.zh-CN.md`: Project entry points (English default and Simplified Chinese) covering overview, capabilities, build/test commands, and navigation.
- `doc/requirements.md` (English: `doc/en/requirements.md`): Product requirements—single source of truth for behavioral specifications and acceptance criteria.
- `doc/design.md` (English: `doc/en/design.md`): System design—single source of truth for architecture, key mechanisms, and design trade-offs.
- `doc/progress.md` (English: `doc/en/progress.md`): Implementation progress—single source of truth for per-requirement status, remaining work, and known limits.
- `doc/standards.md` (English: `doc/en/standards.md`): Standards conformance—single source of truth for protocol baseline, reviewed clauses, and intentional deviations.
- `doc/user/` (English: `doc/en/user/`): SDK user manual (installation, configuration, APIs, CLI, and troubleshooting only).
- `doc/validation/` (English: `doc/en/validation/`): Maintainer and tester validation guides and measurement reports (separate from `doc/user/`).
- `doc/diagrams/` (English: `doc/en/diagrams/`): Editable vector architecture diagrams (`.drawio.svg`, both standard SVGs and draw.io editable files).

Write each fact in one place and link to it via relative Markdown links:

- Define requirement IDs only in `requirements.md`; track status by ID in `progress.md` without duplicating requirement text.
- `design.md` covers architecture and trade-offs without duplicating requirements; `requirements.md` specifies behavior without prescribing implementation.
- Record progress, remaining work, and known limits only in `progress.md`.
- Record standards reviews and deviations only in `standards.md`, grouped by topic without per-clause spreadsheets or copied normative text.

### Placing Content by Audience

Before adding or editing a section, ask: "Who reads this, when, and what action do they take?" Split mixed-audience content into their respective documents and cross-link.

- **Integration, runtime usage, and troubleshooting** go in the user manual; **test topology, fault injection, and measurements** go in validation docs; **internal mechanisms** go in design.
- **Requirements vs. current status**: passing a test updates validation docs and `progress.md`, never rewrites product requirements.
- **Performance numbers**: full topologies, workloads, commands, and caveats belong in validation docs; cite concise conditioned conclusions in the user manual only when helpful for config/sizing.

### Clear, Reader-Focused Language

Write in clear, direct prose for application developers, system integrators, and test/platform engineers rather than internal jargon. Define domain/protocol terms briefly on first use and keep terminology consistent across both Chinese and English docs as well as `.drawio.svg` diagrams. Never sacrifice technical precision for vagueness.

- **Automotive ECU middleware perspective (no IT/cloud-ops framing)**: `someipx` is an automotive communication middleware stack, not a web backend or cloud service. Do not use IT-operations framing (`运维`, `operations.md`, `operators`, `自动化巡检`, `symptom playbooks`, `集中式日志收集`), cloud/backend terms (`微服务`/`microservices`, `数据库 I/O`/`DB I/O`, `容量限流`, `系统级可观测性`, `热重载`/`hot-reload`), or server/PC hardware phrasing in guides (`整机`/`host-wide`, `单机`/`双机` config templates, `生产部署`/`production deployments`). Use ECU/node-level equivalents instead (`本节点`/`node-wide`, `跨 ECU`, `目标 ECU 部署`, `在线更新`, `运行诊断与日志`, `系统集成与测试工程师`, `ara::exec`/`ara::sm`).
- **Accurate AUTOSAR SOME/IP protocol terminology**: use `Method` / `Request-Response (RR)` / `Fire-and-Forget (FF)` (not `RPC`), `周期续订`/`TTL 续订` (not `心跳续订`—SOME/IP-SD has no heartbeat), `服务可用`/`不可用` and `停止提供服务`/`StopOffer` (not `服务上线`/`下线`, `停服`), `TCP 字节流成帧与跨包重组` (not `黏包`/`分包`), `允许列表`/`allowlist` (not `白名单`/`whitelist`), and `运行状态与就绪` (avoid implying AUTOSAR `PHM`).
- **Plain, concrete engineering prose (no AI buzzwords or test slang)**: describe concretely what a command, flag, or check actually does instead of stacking abstract nouns (avoid vague phrases such as `受权控制`, `受权管理写操作`, `只读观察者通道`, `紧急管理命令`). Avoid colloquial test shorthand (`长跑`, `长稳`, `压测`, `短压`, `强制杀死`, `强行 kill`, `实战技巧`, `排错`) and raw test-file names (`探针`/`probe`) in user-facing docs. In English docs, write `applications` / `application logic` / `application payloads` rather than `business applications` / `business code` (keep actual config/code identifiers such as `business_workers` verbatim). Do not name personal lab boards, desktop distros, or host bridge interfaces (such as Raspberry Pi, Fedora, or `br-home`) in repository docs; refer to test nodes by architecture and objective hardware/kernel specs (e.g., `Linux ARM64 (4-core Cortex-A72, Kernel 6.18)` and `Linux x86_64 (6-core, Kernel 7.2)`).

### Formatting and Consistency

- Do not use internal ticket codes (`G01`, `V03`, `D02`, `R61-07`), emojis, checkboxes, status badges, or sign-off blocks. When citing AUTOSAR clauses, state what the clause requires.
- Avoid audit jargon ("evidence", "frozen", "manifest", "reviewer", "sign-off"); state concretely what was tested, in what environment, and what was not tested.
- Use tables for structured comparisons only, not prose dumps.
- Keep all file paths, symbols, and commands accurate and link documents with relative Markdown links.
- Delete or rewrite obsolete docs directly rather than archiving duplicates (Git history is history).

### When to Update

- Requirement change → update `requirements.md` and `progress.md` (both ZH and EN).
- Design change → update `design.md` (and check `progress.md`).
- Implementation, test, or platform change → update `progress.md`.
- Standards review or deviation change → update `standards.md`.
- User-visible change → update `doc/user/` and `doc/en/user/`.
- Test method or measurement change → update `doc/validation/` and `doc/en/validation/` (and `progress.md` if status changes).

Record validation outcomes honestly; update docs in the same change as code.

### Scope of the Documentation Check Script

`scripts/check-docs.py` verifies objective basics: relative Markdown links resolve, requirement IDs match 1:1 between `requirements.md` and `progress.md`, referenced repository paths exist, and user/repo docs and diagrams do not reintroduce disallowed IT-ops, web-backend, or colloquial terms. Correctness comes from builds, unit tests, and integration tests, and prose clarity and tone still require human review.
