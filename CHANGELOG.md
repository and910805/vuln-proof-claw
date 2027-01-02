# Changelog

[繁體中文](CHANGELOG.zh-TW.md) | **English**

Notable changes are documented here. The format follows Keep a Changelog concepts and semantic versioning once versioned releases begin.

## Unreleased

### Added

- Added a persistent autonomous research agent (Phase 1 of `docs/AUTONOMOUS_AGENT_ARCHITECTURE.md`):
  `Mission`, `MissionRun`, `AgentCycle`, and `Lead` domain models with a crash-recoverable
  `MissionController` loop that observes, detects surface change, ranks leads, plans, and
  submits every proposed action to the existing policy engine.
- Added a research knowledge base (`Asset`, `Endpoint`, `Observation`, `Candidate`,
  `SurfaceSnapshot`, `ChangeEvent`) and a `ResearchMemory` recall layer that answers what
  was already tried, what failed, and whether new evidence justifies a retry.
- Added deterministic per-domain rate limits plus hourly, daily, total request, and LLM
  token budgets backed by a `budget_ledger` table.
- Added cadence-driven scheduling with capped exponential lead cooldowns; no interval is
  hardcoded in the controller.
- Added wildcard engagement scope (`*.example.com`) for allow and deny rules, matching
  strict subdomains only and refusing public-suffix bases.
- Added operator-authored `engagement.yaml` definitions, an example at
  `examples/engagement.yaml`, and `vuln-proof-claw mission` commands (`validate`, `create`,
  `status`, `pause`, `resume`, `stop`).
- Added `HttpCaptureExecutor`, wiring the autonomous loop to the existing evidence-capture
  path so a cycle produces hash-chained evidence and a recorded observation.
- Added Alembic revision `0010_autonomous_missions`.
- Added `mission hunt`: a language model explores the target through the existing scope,
  policy, approval, budget, and evidence controls, and an independent verifier tests each
  claim with its own requests. Claims are checked by code before they are stored, and a
  run that was cut short is never reported as clean. It can act as supplied test accounts
  and send `POST` under a separate approval type, `api_post_request`; the credentials are
  never shown to the model or stored. It can add request headers and, with `--browser`,
  open pages in Chromium that can read but not write. Needs `vuln-proof-claw[ai]`. See
  `docs/HUNTER.md`.
- `mission hunt` can send `PATCH` under its own approval type, `api_patch_request`, which no
  existing preset covers, and can send 2 to 10 requests at the same moment to test limits. A
  claim can name the requests it depends on. Before a hunt may end, code lists what the target
  showed and the model never requested, and the report keeps what is left. `--no-source`
  refuses requests that read the application's own files.
- `mission hunt` now runs fixed checks written as code at every endpoint a hunt has seen,
  before the model is called and again when it says it is finished: files a deployment left
  behind, secrets in public pages, published source maps, foreign origins, open redirects,
  forged administrator tokens, and guessable session values. What they see is handed to the
  model as observations to judge and complete, never as findings, and appears in the report
  under `observations`; a check that could not be run is named in `checks_not_run`. Turn them
  off with `--no-fixed-checks`.
- `mission hunt` can upload a harmless file (`file_upload`), create an account whose password
  it never sees (`account_signup`), and compare a failed login for a supplied account with one
  for an address that belongs to nobody (`password_test`, the `try_login` tool). Each needs its
  own approval type. A file whose name holds an extension the server might run, in any
  position, or whose contents start a script, is never uploaded; no password the model chose is
  ever sent; and failed logins are capped and each followed by a correct login, so they cannot
  lock an account. `log_in_again` takes a fresh session, for comparing what an old session can
  still do after an account changes.
- An identity may name `stands_in_for`, an account with the same rights kept back for the
  verifier, so that a claim about something limited can be tested again. Only the verifier is
  told about it and may use it.
- `mission hunt` notices when the target itself stops working. It stops testing, waits up to
  `--recovery-wait` seconds, and otherwise ends the run without spending money on claims that
  could not be decided. `outages` in the report names the last writes sent before it. Claims are
  now tested in groups while the hunt goes on instead of all at the end, and every observation of
  the fixed checks needs an answer or is listed under `observations_unanswered`.
- `mission hunt` can look for addresses that no page mentions. The model names what it expects,
  code asks for each one, and only those that exist come back. `--address-guesses` limits the
  number, and `0` turns it off.
- `mission hunt` refuses an address inside a request whose host is outside the scope. Before, a
  request to the target could make the target itself contact a host that nobody had authorised.
- `mission hunt` refuses a request that gives every object a property which is itself an object or
  a list. One such request made every database query of a practice application fail until it was
  restarted.
- `mission hunt` keeps track of requests that may have given a test account more rights, tells the
  hunter to undo them, and has the verifier of a later claim show what the account may do before it
  can confirm that the account does what it should not. Before, a claim was confirmed that held only
  because the account had become an administrator earlier in the run.

### Fixed

- A claim that cannot be repeated because the test used up what it needs is marked `used_up`
  and listed with the recorded requests, instead of looking like one that was not reproduced.
- A page visit no longer fails when a network interface of the machine comes or goes while
  the browser is being checked, before the target is contacted. The check is tried again, and
  a browser that cannot be checked is reported as such instead of as a transport failure.

### Security

- `mission run --browser` now holds every browser HTTP(S) request to the full engagement
  scope, including subresources, popups, workers, and each redirect hop. Previously only host
  names and ports were compared, and redirect targets and WebSockets were not checked at all,
  so denied hosts, denied or unlisted paths, disallowed schemes, and an expired window were not
  enforced. WebSocket connections are now refused, speculation-rule preloading is disabled and
  verified before each run, and the browser ignores any system proxy.
- Endpoint discovery, with or without `--browser`, now follows the engagement's per-minute
  request limit (or a lower `--rate`) instead of a fixed two-second gap or no pacing.
- Passive HTTP findings and OpenAPI follow-up probes now use a reconstructed, integrity-checked
  stored capture bound to a successful Action, exact request parameters, and applicable approval.
  Error responses do not produce passive findings or seed discovery; cookie sensitivity inferred
  only from its name remains a candidate for review.
- Unattended execution is capped at L1 by the `Mission` domain model; the ceiling cannot be
  raised by configuration, and an engagement definition declaring L2 or above is refused.
- A plan is re-derived before it reaches the policy engine: a mismatched risk level, a
  permanently denied action type, or a non-normalized target is rejected rather than
  corrected, so a dishonest planner fails loudly.
- A lead that has already failed is not retried until new evidence arrives, where "new
  evidence" means stored observations or change events, never the agent's own assertion.
- A lead's attempt is counted when investigation begins rather than when it completes, so a
  crash loop cannot drive unbounded retries against a target.
- Only a `VerificationOutcome` carrying evidence may promote a lead to a finding; a result
  that would need destructive testing to prove becomes `requires_manual_review` instead.

## [0.7.1] - 2026-08-17

### Added

- Added an opt-in `assessment.allow_private_targets` setting that lets the bounded assessment transport reach private, loopback, or otherwise non-global targets for authorized local testing.
- Added a per-step execution trail to engagement reports (JSON, Markdown, and HTML): each action is listed with its target, state, captured evidence digest, and the findings that evidence backs.

### Security

- The setting defaults to disabled, so the SSRF guard keeps rejecting non-global resolved addresses (`resolved_address_not_public`) unless an operator explicitly enables it.
- Enabling it relaxes only the public-address requirement; scope, DNS pinning, denied networks, redirect rejection, and byte limits are unchanged.
- The local Docker Compose profile enables it because it is loopback-bound and intended for local targets; production and library defaults remain fail-closed.

## [0.7.0] - 2026-08-03

### Added

- Added a 23-entry capability registry with explicit cataloged, contract-ready, and
  Worker-ready integration states plus local executable discovery.
- Added strict, digest-bound contracts for exact-argv Shell commands, isolated Python,
  typed Nmap connect scans, rate-limited password tests using secret references, and
  artifact-pinned exploit/PoC validation.
- Added tool catalog and tool-plan REST endpoints plus three MCP tools for catalog discovery,
  policy-bound tool planning, and autonomous next-step decisions.
- Added a deterministic Planner/Operator/Verifier controller with step, tool-call, duration,
  and consecutive-failure budgets.
- Added engagement-level `auto_execute_l1` policy and Alembic revision
  `0009_engagement_l1_autonomy`.

- `mission hunt` divides the work among several testers that run at the same time
  (`--testers`, 4 by default; `1` keeps one conversation from beginning to end). One
  conversation maps the target and splits it into parts; the testers take one part each,
  pass facts to one another, and have their claims tested beside them. Only the wait for the
  model overlaps, so every request, approval and piece of evidence is still handled one after
  another, and money committed to calls that are still running counts against the limit.
  Code hands out whatever nobody looked at as further parts. Claims are announced to the
  other testers, and one that resembles theirs is sent back once for comparison.
- `mission hunt` can write down up to 300 requests at once with `run_requests`: steps
  repeated over a list or a range, patterns that keep part of an answer for a later step,
  and encoding, hashing and signing of values. Nothing is executed and nothing bypasses the
  gateway: each request is classified, approved, budgeted and stored as a single one would
  be. How long the target took is reported and can be quoted as evidence.
- `mission hunt` can log in with an account nobody supplied, under the new approval type
  `found_login`, which no existing preset covers. The credentials must appear in a response
  of the same run, or be one of a short list of vendor defaults held in code. A login with
  credentials that cannot exist is sent first, so success is decided by the difference
  between the two answers. The account becomes another identity, with its session
  hidden from the model.

### Changed

- Advanced package, Web, Compose, User-Agent, and release metadata to `0.7.0`.
- Clarified that authorized tests may legitimately trigger defensive alerts.

### Security

- Shell requests are exact argv and never parsed as shell expressions; executables require a
  Worker allowlist. Nmap exposes a typed connect-scan profile without raw evasion flags.
- Password plans contain secret references rather than raw passwords and enforce rate and total
  attempt ceilings. PoC plans bind an exact artifact SHA-256 and success signal.
- High-risk agents cannot approve their own actions; pending approvals take precedence in the
  autonomous controller. The project does not bypass or disable EDR or organizational controls.

## [0.6.0] - 2026-08-03

### Added

- Added a one-click metadata-only disclosure ZIP containing JSON, Markdown, escaped HTML,
  SARIF, a README, workflow summary, and a versioned SHA-256 manifest.
- Added the offline `vuln-proof-claw verify-bundle` command with human and stable JSON output.
- Added Web-console bundle downloads for current results and persisted assessment history.

### Changed

- Added bundle URLs to assessment contracts and advanced package, Web, Compose, and
  assessment User-Agent metadata to `0.6.0`.

### Security

- Bundles exclude raw Evidence, credentials, cookies, browser storage, provider secrets, and
  environment configuration.
- Verification rejects unsafe paths, duplicate or encrypted members, undeclared files, ZIP
  bombs, excessive sizes, broken Evidence-chain links, and digest mismatches.

## [0.5.0] - 2026-08-03

### Added

- Added disposable Playwright Chromium sessions with in-memory login secrets, per-run browser
  contexts, download/service-worker blocking, outbound host filtering, and guaranteed cleanup.
- Added digest-bound, operator-reviewed query/header/path mutation plans using only benign marker,
  empty, boundary, and type-mismatch strategies.
- Added deterministic CORS, authentication, authorization, and input-validation comparisons.
- Added engagement-scoped Approval Presets authored by an approver and applied by an operator;
  each application still creates an exact, expiring, single-execution Approval.
- Added Planner/Operator/Verifier automation plan and verification endpoints with audit events.
- Added a dependency-light stdio MCP server with six tools for Codex, Claude Code, and compatible
  clients.

### Changed

- Added Alembic revision `0008_approval_presets` and advanced release metadata to `0.5.0`.
- The isolated Worker image now installs Playwright and its Chromium runtime dependencies.

### Security

- Browser credentials remain in memory and are excluded from results; browser contexts and
  processes are destroyed after each run.
- Mutation plans are reviewable and digest-bound. Sensitive header mutation and unreviewed
  input-validation execution are rejected.
- MCP never receives model-provider credentials and cannot bypass scope, policy, or approvals.

## [0.4.0] - 2026-08-02

### Added

- Added an authenticated operator Finding review endpoint with explicit review statuses,
  evidence-required verification, optimistic version checks, and immutable `finding.reviewed`
  audit events.
- Added SARIF 2.1.0 direct engagement reports and idempotent immutable SARIF report exports.
- Added Web console SARIF downloads for current and persisted assessment results.
- Added bilingual Finding review and SARIF reporting documentation.

### Changed

- Added Alembic revision `0007_sarif_exports` and expanded the report export format contract.
- Advanced Python, Web, User-Agent, and release metadata versions to `0.4.0`.

### Security

- Finding review changes control-plane metadata only; it does not authorize new target-facing
  actions or widen scope.
- SARIF contains metadata and locations, never raw HTTP bodies. Immutable downloads still
  require the evidence-reader role and pass SHA-256 verification.

## [0.3.1] - 2026-08-02

### Changed

- Expanded both README files with a version-by-version major update table covering v0.1.0 through v0.3.1.
- Corrected Quick Start and current-capability wording to describe the v0.3 safe automated mode accurately.
- Synchronized release metadata, package versions, and the default assessment User-Agent to `0.3.1`.

This is a documentation and release-metadata patch; target-facing behavior remains the same as v0.3.0.

## [0.3.0] - 2026-08-02

### Added

- Added semantic OpenAPI 3.x and Swagger 2.0 operation inventory with bounded document and operation limits.
- Added an explicit `active-safe` assessment mode that automatically verifies only parameterless GET/HEAD operations and never sends documented write methods.
- Added evidence-backed CWE-306 candidate detection when an operation declares authentication but accepts an anonymous request with a successful response.
- Added API operation and active-probe summaries to JSON, Markdown, HTML, and Web console results.

### Changed

- Safe automated testing is now the Web console default; discovery-only mode remains one selection away.
- Assessment results expose active-probe counts and independent discovery/active budget truncation status.
- Advanced the Python and Web package versions to `0.3.0`.

### Security

- Every semantic probe remains same-origin or explicitly scoped, is rechecked immediately before DNS-pinned execution, and is bounded to ten operations and 45 seconds.
- Path/query/header/cookie parameters, templated paths, POST/PUT/PATCH/DELETE and all unknown methods are inventory-only and never automatically executed.
- Authentication findings remain candidates with medium confidence because an HTTP 2xx alone cannot prove unauthorized data exposure.

## [0.2.0] - 2026-08-02

### Added

- Added bounded same-origin crawling with Safe (5), Fast (15), and Deep (30) page/request presets and hard time budgets.
- Added deterministic discovery from HTML links, assets and forms, robots and sitemap references, JavaScript API paths, and conventional security/OpenAPI/GraphQL locations.
- Added Finding severity, confidence, and actionable remediation fields with an Alembic migration.
- Added discovery summaries and a standalone escaped HTML report protected by a restrictive Content Security Policy.
- Added a provider-neutral AI driver architecture for future Codex, Claude Code, and other MCP clients.

### Changed

- Assessment results and history now aggregate every captured discovery page into one Engagement report and evidence chain.
- The Web console now offers discovery presets, pages-scanned status, severity badges, remediation guidance, and HTML preview.
- Advanced the Python and Web package versions to `0.2.0`.

### Security

- Every discovered URL must remain same-origin, match the persisted Engagement scope, pass DNS/private-address policy again, and stay inside fixed page, request, time, response-size, and timeout budgets.
- Crawling remains credential-free, GET-only, redirect-disabled, and form-submission-disabled.
- AI agents remain outside the security boundary and cannot grant authorization or widen scope.

## [0.1.0] - 2026-08-02

### Added

- Delivered the first user-completable workflow: start the local Compose stack, enter one authorized public URL, run a bounded assessment, review Finding details and Evidence integrity, and download JSON or Markdown reports.
- Added automatic first-run Project setup, a remembered browser authorization acknowledgement, visible three-stage progress, inline failure recovery, and optional advanced Project organization.
- Added a product-outcome roadmap that requires every milestone to finish a usable vertical workflow before expanding infrastructure.

### Changed

- The loopback-only local Compose profile now enables the bounded passive assessment path by default; the application-level and non-local default remains disabled.
- The dashboard primary action now starts an assessment instead of requiring users to understand or create internal Project and Engagement records first.
- Advanced Scope, persistence, DNS pinning, limits, and evidence-chain controls remain enforced behind the simplified interface.
- Advanced the Python and Web package versions to `0.1.0` and moved the project status from pre-alpha to alpha.

### Security

- The simple path still performs only one credential-free GET against the exact hostname, scheme, port, and path derived from the submitted URL.
- DNS candidates, private-address policy, proxies, redirects, response size, timeout, report metadata, and Evidence-chain integrity remain independently enforced.
- Shared or production deployments still require explicit enablement and authentication; crawling, forms, login, active payloads, exploitation, and arbitrary tools remain unavailable.

## [0.0.21] - 2026-08-02

### Added

- Added a narrow Worker executor for scope-bound, credential-free `public_page_read` L0 GET/HEAD requests using the existing DNS-pinned HTTP transport.
- Added a protected HTTP action request contract with capability, parameter-digest, timeout, header, method, and decoded-response-size validation before network I/O.
- Added a real explicitly scoped loopback transport test and an end-to-end Worker capture-to-Evidence integration test covering Action completion and hash-chain verification.

### Changed

- Advanced the project and Web package version to `0.0.21` and documented the executor boundary in English and Traditional Chinese.
- Unsupported Worker actions now fail with a stable `worker_action_not_supported` policy result instead of the earlier implementation placeholder.

### Security

- The executor disables proxies, validates every resolved address, rejects mixed public/private answers, pins a validated IP while preserving TLS hostname checks, refuses redirects, and bounds timeout and response bytes.
- Authorization, cookies, request bodies, POST, login sessions, JavaScript, crawling, browser automation, and arbitrary tools remain outside the contract; unknown transport details are not reflected.
- The official Docker Worker network remains internal and public egress remains disabled pending a separately reviewed controlled-egress design and startup integration.

## [0.0.20] - 2026-08-02

### Added

- Added a strict inline `http-v1` Worker capture contract for one GET/HEAD response with canonical targets, allowlisted request headers, bounded headers and body, body digest, capture time, and duration.
- Added trusted control-plane capture ingestion that reconstructs the existing HTTP evidence contract, rechecks Action parameters and Engagement scope, allocates the Evidence ID, and appends canonical content to the transactional hash chain.
- Added focused protocol, Worker manager, lifecycle, persistence, parameter-drift, expired-scope, target-binding, duration, base64, digest, redirect, HEAD-body, and decoded-size tests.

### Changed

- Successful Worker responses may contain either persisted Evidence IDs or one inline HTTP capture, never both; accepted inline content is replaced with a control-plane Evidence ID before the lifecycle response is returned.
- Advanced the project and Web package version to `0.0.20` and added bilingual Worker capture-ingestion documentation.

### Security

- Workers cannot choose Evidence IDs or write directly to evidence storage. Inline bodies are excluded from representations and never copied into audit payloads.
- The control plane independently checks target and duration binding, protected parameter digests, persisted time-aware scope, redirect rejection, HEAD semantics, decoded byte size, and body SHA-256 before persistence.
- Rejected captures close the Action with a stable safe code and no evidence; the bundled Worker remains network-disabled, so this boundary does not claim target execution.

## [0.0.19] - 2026-08-02

### Added

- Added a bounded Worker stdin entry point that strictly validates one real v1 request and emits a request-bound terminal response without contacting the target or inventing evidence.
- Added source-bound container image identity records containing the commit, image ID, platform, Dockerfile hash, and any available repository digest alongside existing SBOM artifacts.
- Added an explicitly enabled Linux/Docker end-to-end test that exercises the production Engine adapter and complete hardened Worker lifecycle with a digest-pinned image.

### Changed

- Advanced the project and Web package version to `0.0.19` and documented the distinction between protocol verification, local image identity, registry publication, and target-facing execution.

### Security

- Invalid, malformed, empty, and oversized Worker input now produces one fixed non-reflective error; valid input produces a strict `policy_denied` response bound to the original request, engagement, action, and exit code.
- Worker protocol verification performs no target network request and returns no evidence or artifact identifiers, so an infrastructure milestone cannot be mistaken for a successful assessment.
- CI images carry an OCI source-revision label that must match the identity record; local image IDs are explicitly kept distinct from registry publication digests.

## [0.0.18] - 2026-08-02

### Added

- Added an explicitly enabled Docker Engine API v1.44 backend over one configured local Unix socket, injected only into the separate Engine process.
- Added independent allowlisting for one digest-pinned Worker image and one dedicated internal network, plus Linux, API-version, seccomp, image, and network readiness checks.
- Added fixed-field create, stdin-only request attachment, start, bounded wait/log decoding, stop, ownership-filtered inventory, and idempotent forced removal operations.
- Added focused mocked-Engine tests for full lifecycle behavior, exact Docker request hardening, ownership enforcement, attach cleanup, response bounds, raw-stream framing, safe status mapping, readiness failures, process injection, and configuration gates.

### Changed

- Engine application lifespan now closes backend transport resources, and the process entry point injects the Docker adapter only when its separate policy is complete.
- Advanced the project and Web package version to `0.0.18` and added bilingual Docker backend documentation and runtime status updates.

### Security

- Docker create requests have no caller-controlled command, entrypoint, environment, bind mount, device, published port, namespace, privilege, added capability, daemon URL, or proxy field.
- Every post-create operation re-inspects the immutable owner label and hardened image, network, root-filesystem, capability, privilege, and security-option state before touching the container.
- Docker JSON, declared and streamed bytes, attach headers, multiplexed log framing, and Worker output are bounded; daemon messages, socket paths, payloads, and opaque IDs remain out of public failures.
- Failed stdin attachment force-removes the newly created container and anonymous volumes; create conflicts are idempotent only for the exact same owned request.

## [0.0.17] - 2026-08-02

### Added

- Added an explicitly enabled, separately launched FastAPI Engine gateway server for the existing readiness, create, start, wait, stop, forced removal, and ownership inventory contract.
- Added a narrow injectable privileged-backend protocol, safe backend error categories, and a disabled backend that keeps readiness fail-closed until the reviewed Engine adapter exists.
- Added server settings for loopback binding, a secret Bearer token, request-size limits, concurrent-operation limits, and bounded queue admission.
- Added focused server tests plus a real in-memory `HttpDockerEngineGateway` client-to-server lifecycle test.

### Changed

- Added the `vuln-proof-claw-engine` process entry point and documented the separate trust boundary and environment configuration in English and Traditional Chinese.
- Advanced the project and Web package version to `0.0.17` and updated runtime status documentation to distinguish the completed gateway service boundary from the pending privileged Engine adapter.

### Security

- Authentication now runs before body parsing and privileged admission. Both declared and streamed request sizes are bounded before strict schema validation.
- Concurrent privileged operations are semaphore-limited with a short queue timeout, and Worker output is checked again at the server boundary.
- Backend errors are reduced to stable public codes; unexpected exception messages, Engine details, opaque references, payloads, and secrets are not exposed through responses or representations.

## [0.0.16] - 2026-08-02

### Added

- Added an authenticated, bounded HTTP `RestrictedDockerEngine` client covering readiness, create, start, wait, stop, forced removal, and ownership-filtered inventory.
- Added strict gateway wire models that independently revalidate the Worker protocol payload, digest-pinned image, Worker/name/request labels, non-root user, hard resource ceilings, immutable privilege flags, and required tmpfs storage.
- Added fail-closed Engine gateway settings for HTTPS or explicit loopback IP origins, distinct 32–4096 character Bearer secrets, optional private CA bundles, timeouts, and response ceilings.
- Added 24 focused gateway tests for authentication, lifecycle integration, HTTPS and loopback policy, bounded streaming and decoding, status classification, malformed responses, direct schema bypass attempts, and secret-safe failures.

### Changed

- Engine references now travel only as opaque JSON values rather than URL path components, redirects and ambient proxy discovery are disabled, and no mutating operation is blindly retried.
- Advanced the project and Web package version to `0.0.16` and updated the bilingual runtime roadmap and security documentation.

### Security

- Both declared `Content-Length` and actual streamed response bytes are bounded before strict JSON parsing; decoded Worker output is checked against its separate limit.
- Gateway response bodies and HTTP details never enter safe exceptions. Authentication, conflict, rejection, invalid-response, limit, and availability failures use stable codes.
- Enabling the runtime requires complete gateway credentials in every environment; production additionally requires API authentication readiness, and the Engine token must differ from API role tokens.

## [0.0.15] - 2026-08-02

### Added

- Added a complete restricted `DockerWorkerRuntime` lifecycle over a narrow privileged Engine interface, including create, start, bounded wait, stop, idempotent removal, and labeled inventory.
- Added immutable policy-derived runtime identities, digest-pinned image validation, dedicated-network validation, capability allowlists, and configurable CPU, memory, PID, timeout, request, output, tmpfs, and stop ceilings.
- Added 32 focused runtime tests covering hardened container specs, lifecycle integration, protocol and exit-code validation, inventory ownership, unsafe configuration, metadata injection, oversized I/O, and safe Engine failures.
- Added bilingual restricted-runtime boundary documentation and explicit fail-closed environment settings.

### Changed

- Worker requests now enter containers only as bounded strict-protocol stdin; the Engine request has no arbitrary command, entrypoint, environment, host mount, device, privileged, host-network, or added-capability fields.
- Runtime inventory labels now bind owner, Worker ID, request ID, creation time, and exact policy identity.
- Advanced the project and Web package version to `0.0.15`.

### Security

- Every emitted container spec requires non-root execution, a read-only root filesystem, `cap_drop=ALL`, `no-new-privileges`, init, and `noexec,nosuid,nodev` tmpfs storage.
- Runtime enablement is explicit, digest-pinned policy creation fails closed, production enablement requires API authentication readiness, and raw Engine details, output, and references stay out of safe exceptions and representations.

## [0.0.14] - 2026-08-02

### Added

- Added a runtime-neutral inventory contract with immutable Worker/request ownership labels and opaque privileged references.
- Added a serialized orphan-resource janitor that preserves in-flight work, applies a bounded grace period to unregistered resources, and removes terminal, stale, or mismatched resources.
- Added ordered restart recovery that first marks abandoned Worker executions and Actions lost, then cleans their runtime resources.
- Added focused coverage for live-resource preservation, restart cleanup, binding and runtime-identity mismatches, duplicate inventory entries, cleanup retries, safe errors, and optimistic update conflicts.

### Changed

- Worker IDs are now allocated before runtime creation and passed into the adapter so ownership labels cannot be attached after the fact.
- Advanced the project and Web package version to `0.0.14` and documented the runtime cleanup contract in English and Traditional Chinese.

### Security

- Runtime references remain process-local and are excluded from durable rows, audit payloads, result representations, and safe exceptions.
- Inventory failures and cleanup exceptions are reduced to stable error codes; resources with non-terminal durable bindings are never destroyed by the janitor.

## [0.0.13] - 2026-08-02

### Added

- Added a newest-first, paginated passive-assessment history API with optional project filtering, normalized targets, terminal timestamps, Evidence/Finding counts, safe failure codes, and report links.
- Added a persistent Web assessment-history workspace with project filtering, localized timestamps, explicit state labels, result counts, error visibility, and authenticated JSON/Markdown report downloads.
- Added API integration coverage for successful, failed, empty, and project-filtered assessment histories, plus frontend URL-contract coverage.

### Changed

- Assessment-history count aggregation now uses correlated database queries and one bounded audit lookup per page instead of per-row relationship loading.
- Responsive history rows collapse to touch-friendly cards on small screens while preserving visible status text and keyboard-operable report actions.

### Security

- Listing assessment history is read-only and never initiates target traffic. Existing API authentication still protects normalized targets and report references.
- Failure history exposes only the existing stable error code from the audit trail; transport exceptions and sensitive raw Evidence remain unavailable through this endpoint.

## [0.0.12] - 2026-08-01

### Added

- Added a bilingual Web assessment workspace that creates a narrow 24-hour L0 Engagement from an explicitly authorized URL and starts the passive assessment pipeline.
- Added tab-scoped operator Bearer-token support for authenticated deployments, persisted only in `sessionStorage` with explicit clear controls.
- Added assessment result state, Evidence/Finding counts, authenticated JSON/Markdown report downloads, and stable `#assessments` deep linking.
- Added frontend unit coverage for URL/scope preparation, IP-literal rejection, credential rejection, API authentication headers, stable API errors, idempotency keys, and navigation restoration.

### Changed

- The Web CI job now runs frontend unit tests before TypeScript checking and production asset verification.
- Improved keyboard navigation, visible focus, touch target sizing, reduced-motion handling, responsive assessment layout, and authorization/loading feedback.

### Security

- The UI removes query strings and fragments before assessment, rejects embedded URL credentials, unsupported schemes, and IP literals, and requires an explicit authorization confirmation. Private and IP-literal targets require manually reviewed API scope.
- UI visibility remains non-authoritative: the server continues to enforce authentication, role, scope, policy, DNS, transport, and response limits.

## [0.0.11] - 2026-08-01

### Added

- Added an opt-in passive URL assessment API that creates a policy-checked Action, captures evidence, derives deterministic findings, and exposes report links.
- Added a proxy-free HTTP(S) transport with DNS pinning, TLS hostname verification, redirect rejection, streaming response limits, and explicit private-CIDR opt-in.
- Added response analysis for transport security, browser hardening headers, version disclosure, and sensitive-cookie flags.
- Added idempotent replay, persisted result lookup, truthful execution readiness, bilingual operating documentation, and end-to-end negative-path tests.

### Security

- Target traffic remains disabled by default and production enablement requires API authentication readiness.
- Mixed public/private DNS answers, denied networks, unexpected private addresses, invalid content lengths, oversized bodies, and target changes fail closed.
- The preview sends only GET requests with fixed `Accept` and configured `User-Agent` headers; credentials, cookies, redirects, arbitrary methods, and exploit payloads remain unavailable.

## [0.0.10] - 2026-08-01

### Added

- Added a separately configured `evidence_reader` Bearer role for sensitive content access.
- Added audited, engagement-bound raw-evidence downloads that verify the full evidence chain.
- Added idempotent, immutable JSON and Markdown report exports with Alembic revision `0005_report_exports`.
- Added report export listing and integrity-checked download APIs.

### Security

- Operators and approvers cannot retrieve raw evidence or report snapshot content.
- Raw evidence access fails closed when the reader credential is absent or the evidence chain is invalid.
- Report downloads recompute content size and SHA-256 before returning bytes.
- Successful sensitive-content reads append actor-bound audit events without logging payloads.

## [0.0.9] - 2026-08-01

### Added

- Added a durable Worker execution registry with one-to-one Action and request bindings.
- Added Alembic revision `0004_worker_executions` and optimistic lifecycle updates.
- Added restart reconciliation for abandoned `starting` and `running` Worker records.

### Security

- Persists only safe lifecycle metadata; privileged runtime references remain outside the database.
- Converts unrecoverable in-flight Workers and their Actions to explicit `lost` / `worker_lost` terminal states.
- Records startup reconciliation in the immutable engagement audit trail.
- Keeps concrete runtime attachment and target-facing execution disabled by default.

## [0.0.8] - 2026-08-01

### Added

- Added an injected-runtime disposable Worker manager with create, start, collect, timeout, cancellation, and mandatory cleanup states.
- Added durable Action-to-Worker orchestration and lifecycle audit events.
- Added process-safe request replay checks and concurrent collect/cancel handling.

### Security

- Rechecks persisted Action, Scope, policy, and Approval state before a Worker starts.
- Consumes a bound Approval only when the Action moves to `running`.
- Rejects mismatched Worker responses and successful results without same-Action persisted Evidence.
- Keeps the concrete runtime and all target-facing execution disabled by default.

## [0.0.7] - 2026-08-01

### Added

- Added optional API-wide Bearer authentication with distinct operator and approver roles.
- Added authenticated single-Action approval and denial decisions with bounded expiry.
- Added operator cancellation and actor-attributed approval, denial, and cancellation audit events.
- Added approval lookup and execution-time single-use consumption.

### Security

- Approval mutations remain disabled when authentication readiness is false.
- Approval identity is derived from deployment configuration rather than client input.
- Expired, missing, changed, exhausted, or mismatched approvals fail before transport.
- Health probes remain public while authenticated mode protects every other v1 API route.

## [0.0.6] - 2026-08-01

### Added

- Added paginated Flow, Task, Action, and engagement audit-event API contracts.
- Added transactional HTTP action proposals with deterministic risk and scope policy outcomes.
- Added immutable audit events for flow, task, action-proposal, and policy-decision changes.
- Added engagement-scoped idempotency replay and protected-parameter conflict detection.

### Security

- Kept allowed actions queued without exposing target-facing execution.
- Rejected unsafe HTTP methods and credential-bearing headers before action persistence.
- Derived risk and policy results on the server from persisted engagement scope.

## [0.0.5] - 2026-08-01

### Added

- Added an internal, transport-independent coordinator for structured `GET`/`HEAD` capture.
- Bound requests to queued Actions through canonical parameter digests and persisted Scope policy.
- Added bounded canonical HTTP evidence envelopes and explicit transport-failure outcomes.

### Security

- Rejected credentials, cookies, redirects, target changes, oversized bodies, and unsafe methods.
- Kept the concrete network transport disabled until disposable Worker DNS and egress enforcement exists.

## [0.0.4] - 2026-08-01

### Added

- Added transactional raw evidence persistence with canonical metadata and per-engagement chain indexes.
- Added a 10 MiB default payload limit and strict Action-to-Engagement binding.
- Added database-backed evidence-chain recomputation and integrity status in engagement reports.
- Added Alembic revision `0003_evidence_payloads`.

### Security

- Raw evidence remains internal and is not exposed through the unauthenticated pre-alpha API.
- Database verification detects modified content, broken links, missing indexes, and size mismatches.

## [0.0.3] - 2026-08-01

### Added

- Persisted normalized allow/deny scope policies for time-bounded engagements.
- Added engagement create, list, detail, and offline scope-evaluation API contracts.
- Added metadata-only JSON and Markdown engagement reports.
- Added Alembic revision `0002_engagement_scopes` and Evidence Core preview documentation.

### Security

- Scope evaluation remains offline and flags hostname decisions for execution-time DNS rechecks.
- Reports exclude raw evidence and target execution remains fail-closed.

## [0.0.2] - 2026-08-01

### Added

- Added a root `VERSION` marker and consistency coverage for Python and Web package versions.
- Displayed the running API version in the Web console.

### Changed

- Updated local setup instructions to install a security-supported `pip` before auditing dependencies.
- Normalized generated Web asset line endings for reproducible Windows builds.

## [0.0.1] - 2026-07-30

### Added

- Independently designed bilingual platform specification.
- Bilingual Phase 0 implementation plan.
- Python package and initial CLI bootstrap.
- Initial bilingual open-source governance documents.
- Bundled bilingual React/TypeScript Web console with live readiness, dashboard counts, and project creation.
- Versioned dashboard and project REST API contracts.

### Security

- Documented an alert-aware, no-evasion development policy for EDR and organizational controls.
- Defined authorized-use, private-reporting, scope, approval, worker-isolation, and evidence-integrity expectations.
- Kept unavailable target execution visibly locked and enforced all authority on the server side.
