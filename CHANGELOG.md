# Changelog

All notable changes to `@atlasent/mcp-server` are documented here. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file is a short, customer-facing summary. [`RELEASE_NOTES.md`](./RELEASE_NOTES.md)
carries the longer per-release detail. For the exact tool set of an installed
version, ask the server with MCP `tools/list`.

Companion packages in this repository (`@atlasent/mcp-gate`, the
`atlasent-guard` Claude Code plugin) are listed at the end.


## [Unreleased]

### Added

- `atlasent-openshell activation-check --manifest <file>` (#279): reports whether an OpenShell path may move from watch-only to blocking. It requires a released OpenShell with a recorded probe pass, the AtlaSent workload guard registered and inspecting requests (response-only is refused), attached to the AtlaSent host with `fail_closed`, and proof from the running supervisor's current policy generation that the binding holds and that a guard outage is refused. It never turns blocking on; today no manifest is eligible.

- `atlasent-exposure-scan --gate-action <uses>` (repeatable): declare your own gate wrapper, or `./` inside atlasent-action, as the MCP tools' `gate_actions` already allowed. The report's advice for an unrecognized gate now names both.

### Fixed

- An OpenShell `403 middleware_failed` (the guard down, timed out or answering invalidly) was reported as an API key scope problem. It is now worded as a middleware failure. It is still a DENY, with no permit and nothing executed.

- Exposure Review no longer ranks an environment named `non-prod` (or `non_prod`, `Non Prod`, `pre_prod`) as production. A name that also says plain `prod` still ranks as production.

## [2.21.0] - 2026-10-25

### Added

- Exposure Review ranks what to fix. Every step now reports the environment it changes (and what in the file said so), what starts it, the secret names it can read, and a 0–100 priority with its reasons. Gaps behind the same weak gate are grouped into one cause with one fix, and the review opens with "Fix these first".
- `atlasent-exposure-scan` also writes `atlasent-exposure-review.csv`: one row per step, ungated first in rank order, safe to open in a spreadsheet.
- `evidence_gap.v1` gains `environment`, `trigger`, `secrets`, `priority` and `cause` on each finding, a top-level `causes` list, and environment and cause counts in `summary`. Additive; no field changed.
- `npm run demo:refund`: a refund agent that asks before each refund; a person approves in the console, and the refund is issued once (the payment processor is always simulated). Runbook: `docs/REFUND_AGENT_DEMO.md`.

### Fixed

- Exposure Review and `atlasent-exposure-scan` no longer stop with INCOMPLETE SCAN when a workflow puts a value on the line after its key (`platform:` then `[ubuntu-24.04, ...]`, or `github-token:` then `${{ secrets.X }}`). Seen on vercel/turborepo, grafana/k6, hashicorp/terraform-provider-aws and supabase/cli; all four now scan in full.
- The HTML report folded two statuses into one card, so its counts disagreed with the Markdown. Both now show all five statuses from one source.
- Exposure Review ranking no longer errs in the reassuring direction in five cases: a step `environment` input chosen at run time is unknown (not the job's name); a negated `workflow_dispatch` check is not "started by hand only"; every event-driven trigger, listed or not, ranks as automatic; `secrets['NAME']` references count; and a gate weak in two ways gets a one-time fix naming both.
- The headline no longer calls staging steps "production-changing": it counts production gaps, and says when the environment could not be determined.

## [2.20.0] - 2026-10-20

### Added

- `atlasent-change-sample <owner>/<repo>`: what a SOX change-management sample
  would find in one repository's merged pull requests. Each change gets one
  verdict (approved by someone else on the merged code; no human approval;
  approved only by its author; approved on an earlier commit; checks failed;
  or unknown), with a link to the pull request. It reads GitHub with your own
  token and sends nothing to AtlaSent. Unreadable data is unknown, never a
  failure, and makes the scan INCOMPLETE (exit 3).

### Changed

- Tools the hosted AtlaSent API does not serve are no longer listed when the
  server targets it. 26 tools still call slash-form `/v1/*` paths that
  `api.atlasent.io` answers with 404 (single-policy CRUD, permit get/check/
  revoke/issue, v1 permit verify, get decision, record execution evaluation,
  webhook create/delete, SCIM, SIEM, evidence-export list/create, VQP reports).
  They are registered when `ATLASENT_BASE_URL` points at a self-hosted runtime,
  or with `ATLASENT_MCP_ENABLE_GATEWAY_TOOLS=1`. `evaluate`, `verify_permit`
  and the other authorization tools are unchanged. Agent guidance now names
  `verify_permit` as the verifier. See README "Hosted vs self-hosted tools".

### Fixed

- Workflows written with inline YAML collections are analyzed instead of
  misread. A step written as `- { name: Publish, run: npm publish }` was not
  recognized at all, so its file could read as clean; inline `with:` maps did
  not count as a gate; and `permissions: { id-token: write }` was reported as
  missing. Inline maps and lists (nested, quoted, `${{ }}` expressions, spanning
  lines) are now parsed, and a malformed one makes the file unreadable rather
  than silently skipped.
  A trailing comma (`{ a: b, }`, `[a, b, ]`) is accepted as YAML allows; an
  empty list item (`[a, , b]`) is refused.
- `atlasent-exposure-scan` and the evidence-gap report see through shell
  indirection (`bash -c`, `sh -lc`, `env … bash -c`, `eval`, `echo … | sh`,
  split quotes, line continuations). A command chosen at run time (`$CMD`,
  `eval "$x"`, `bash -c "$VAR"`, `${{ inputs.cmd }}`) is reported as an
  `unknown` finding instead of being passed (#261).
- `atlasent-exposure-scan` no longer stops at 200 workflow files. A file it
  cannot read, or that is too large or malformed, no longer disappears into a
  "skipped" list: every other finding is kept, the report says INCOMPLETE SCAN
  in the HTML, Markdown and JSON (`scan.complete: false`, with the file names),
  and the command exits 3 (#261).

## [2.19.2] - 2026-10-14

### Fixed

- `atlasent_evaluate` now seals source provenance for `agent.*` actions, the
  same way the gated tools do. Before, the runtime refused every `agent.*`
  action sent through `atlasent_evaluate` with an agent-bound key. The response
  now includes `bound_payload_hash` and `bound_actor_id`; pass them to
  `verify_permit` as `payload_hash` and `actor_id`. When `actor_id` is omitted,
  the key's own agent is sent and returned. Non-`agent.*` requests are
  unchanged.

## [2.19.1] - 2026-10-13

### Fixed

- `atlasent-exposure-scan` did nothing when started through npm or npx: it
  exited 0 with no output and no report. npm starts a bin through a link, and
  the command compared the link's path with its own without resolving it.
  2.19.0 is affected; upgrade.

## [2.19.0] - 2026-10-13

### Added

- `atlasent-exposure-scan`: the free Authorization Exposure Review as one
  command against a repository checkout
  (`npx -y -p @atlasent/mcp-server atlasent-exposure-scan path/to/repo`). It
  writes a self-contained HTML report you can forward, plus Markdown and JSON.
  Offline, no API key; `--fail-on-gaps` for CI.

### Fixed

- The review's fix line no longer reads `if: if: ...`.
- Install instructions printed with `echo` or `printf` (for example in a job
  summary) are no longer reported as deploys.

### Changed

- Verifying a permit for `production.deploy`, `infrastructure.change`,
  `production.rollback`, `secret.configuration.change` or any `agent.*` action
  now presents the agent's own verified actor identity, the same one minted at
  evaluate. AtlaSent can then require a verified actor at the moment of
  execution without denying this server. Other actions are unchanged. If no
  identity can be minted, the verification still goes out and the result
  carries a note.

## [2.18.0] - 2026-10-08

2.17.5 was never published to npm, so this is the first release to carry its
fixes, including the `npx` repair listed under 2.17.5 below.

### Added

- `atlasent_exposure_review`, the free Authorization Exposure Review: the
  evidence-gap analysis written as a readable review, with the fix for each
  gap, what it cannot see, and optional links to request help from an
  independent implementation advisor. Offline: no API key, no network call.

## [2.17.5] - 2026-10-07 (not published; shipped in 2.18.0)

### Fixed

- `npx -y @atlasent/mcp-server` works again. 2.17.0 through 2.17.4 failed
  with "could not determine executable to run", because the package gained a
  second executable (`atlasent-openshell`) and npx could not choose. This
  broke every npx-based install: Claude Code (`claude mcp add`), Claude
  Desktop, the MCP Registry entry and the README examples. The package now has
  a `mcp-server` executable, which is the one npx runs. A test fails if this
  regresses.

### Added

- `packages/openshell-workload-guard`: OpenShell supervisor middleware that
  stops an agent in one sandbox from claiming to be another (CROSS-066).
  It is a separate package, not published, and not part of this server's npm
  package.

### Fixed

- OpenShell guide: OpenShell's Docker driver does not put
  `OPENSHELL_SANDBOX_ID` in the workload environment. On that driver,
  `atlasent-openshell` needs `ATLASENT_OPENSHELL_SANDBOX_CONTEXT_FILE`. The
  guide previously said every workload inherits the variable.

### Changed

- The Canon snapshot behind `atlasent_lookup_action` is re-synced from the
  atlasent Canon. Clinical-trial actions now cite ICH E6(R3) (Annex 1 §2.11
  for unblinding) instead of ICH E6(R2) §4.8.2, which is about informed
  consent. They also state that two approvers for unblinding is AtlaSent's
  control, not an ICH requirement, and emergency unblinding is
  requester-authorized.

## [2.17.4] - 2026-10-06

### Fixed

- `examples/openshell/atlasent-provider.yaml` now passes `openshell profile
  lint` on OpenShell 0.1.3-pre.4. It used `category: security`, which OpenShell
  does not accept, and its bearer credential did not name its header. A unit
  test now checks both.

### Changed

- OpenShell adapter: the live startup test passed on OpenShell 0.1.3-pre.4
  (3 of 3 runs), and the same test failed on 0.1.2, which has the startup bug.
  `atlasent-openshell check --version 0.1.3-pre.4` now reports `probe_passed`.
  0.1.2 and 0.1.3-pre.1 to pre.3 are still `known_affected`, and any other
  version is still `unverified`.

## [2.17.3] - 2026-10-06

### Changed

- OpenShell adapter: OpenShell 0.1.3-pre.4 is now reported as containing the
  fix for its startup bug (NVIDIA/OpenShell#3994). It is still "unverified"
  until the live startup test passes on it.
- Documented where the sandbox ID comes from: OpenShell sets
  `OPENSHELL_SANDBOX_ID` in the workload's environment, which is what
  `atlasent-openshell` reads. `OPENSHELL_SANDBOX` is never read, because
  OpenShell sets it to `"1"` inside a workload. The docs also state the
  remaining limit: an agent can still set a different ID for a process it
  starts.

## [2.17.2] - 2026-10-05

### Changed

- The official MCP Registry name is now `io.github.AtlaSent/mcp-server`
  (`server.json` `name` and `package.json` `mcpName`), matching the GitHub
  organization's casing. The registry only lets an organization publish under
  its exact casing, so 2.17.1 was refused under the old
  `io.github.Atlasent/mcp-server`; that entry stays at 2.16.0 and is no longer
  updated. Repository links across the package use `AtlaSent`. Same code as
  2.17.1.

## [2.17.1] - 2026-10-05

### Fixed

- Packaging only: the repository URL in `package.json`, `server.json` and the
  MCPB manifest now uses the GitHub organization's current casing
  (`AtlaSent`). npm checks it against the build's provenance, so 2.17.0 was
  refused at upload and never reached npm. 2.17.1 ships the same code as
  2.17.0.

## [2.17.0] - 2026-10-05 (not published to npm)

### Added

- NVIDIA OpenShell adapter (experimental). A new `atlasent-openshell`
  executable runs one command inside an OpenShell sandbox only after AtlaSent
  authorizes it: `atlasent-openshell run --envelope <file|-> -- <command>`
  evaluates, optionally waits on an approval hold, verifies the permit, then
  runs the command exactly once. Authority binds to the sandbox's durable
  `sandbox_id`; sandbox and workspace names are display labels only. An
  OpenShell Policy Advisor approval never satisfies an AtlaSent hold, and a
  change in OpenShell's policy generation means a fresh evaluation. A command
  killed or timed out after its permit was spent trips the circuit breaker and
  is reported to the runtime. Guide: `docs/OPENSHELL_AUTHORITY_ADAPTER.md`.
  OpenShell 0.1.2 and 0.1.3-pre.1 to pre.3 are flagged as affected by an
  upstream startup bug (NVIDIA/OpenShell#3994); no OpenShell release yet
  contains the fix.
- Verify now presents the workload a permit was evaluated for
  (`workload: { kind, id }`). The runtime requires it for permits bound to an
  OpenShell sandbox.
- `atlasent_evidence_gap_report`, a read-only tool that reads your CI workflow
  files and lists every deploy, publish, migration and infrastructure-apply
  step with whether an AtlaSent gate stands in front of it (`bound`, `gated`,
  `gated_upstream`, `weak` or `ungoverned`), plus the exact fix for each gap.
  Runs offline in local mode.
- MCP prompts: `gate-action`, `explain-decision` and `find-action-type` walk an
  agent through lookup, evaluate, allow-only and verify. They are guidance, not
  enforcement.
- AI Action Protection (opt-in, CROSS-064): `atlasent_governed_file_change`
  makes one GitHub contents write only on a permit verified at the boundary for
  exactly that change, then re-reads the effect. A circuit breaker stops the
  agent when an outcome is unknown or an effect cannot be established, and the
  trip is recorded in the runtime. Registered only when
  `ATLASENT_AI_ACTION_GITHUB_{REPO,BRANCH,TOKEN}` are all set. Guide:
  `docs/AI_ACTION_PROTECTION.md`.
- An MCPB bundle (`npm run bundle`) for Claude Desktop and Smithery stdio
  installs. Blank `ATLASENT_*` values from form-filled hosts now count as unset.
- Every call to the AtlaSent runtime now pins the edge-function region with an
  `x-region` header. The hosted runtime defaults to `us-west-1`, the region of
  its database. Supabase otherwise runs the function nearest the caller; on
  staging, with the same request shape, evaluate went from a p50 of 4.70 s to
  1.42 s once pinned. Set `ATLASENT_FUNCTION_REGION` to override the region,
  or to `auto` to turn pinning off. A self-hosted `ATLASENT_BASE_URL` is
  unpinned unless the variable is set. A malformed value makes the call fail
  closed (deny), and no request is sent.
- The `agent.tool.invoke` gate now presents what the runtime requires for an
  agent tool call (ADR CROSS-063):
  - It sends the agent's own verified identity, minted for exactly
    `agent.tool.invoke` in the request's environment.
  - It sends sealed source provenance, sealed for the same `request_id`,
    context and target that are evaluated.
  - It verifies the permit against the sealed action hash and the agent the
    runtime issued it to.

  If either the identity or the seal cannot be obtained, the evaluate still
  goes out and the runtime refuses it. Nothing is allowed locally. This needs
  an agent-bound AtlaSent API key.

- `deploy_service` sends one attempt id as `request_id` on both of its
  evaluations: the bare `<uuid>` for the `agent.tool.invoke` gate and
  `mcp-<uuid>.action` for the `production.deploy` it guards. The runtime stores
  `request_id` on every evaluation row, including early refusals, so the
  AtlaSent console can tie the gate to the deploy and show the agent's deploy
  attempt without picking up its other traffic. A linked re-request after a
  plan change gets a new id under the same attempt, because reusing the held
  request's id would make the runtime replay that hold.

### Fixed

- `atlasent_await_approval` could never claim an approved action. It polled
  and claimed at `/v1/approvals/{id}`, which no deployed host serves (404).
  It now uses the `v1-approvals` function under `/functions/v1`.
- `evaluate`, `verify_permit` and `atlasent_evaluate` now check `action_type`
  against the runtime's own pattern (lowercase dot-notation). The old pattern
  let through `/`, uppercase and undotted values the runtime then rejected,
  and `atlasent_evaluate` had no check at all.
- `atlasent_evaluate_many` and `atlasent_evaluate_stream` now check each item's
  `action` against the runtime's action-type pattern (lowercase dot-notation,
  for example `production.deploy`), the same check `evaluate`,
  `verify_permit` and `atlasent_evaluate` gained in #229. The batch and stream
  endpoints run every item through the single-evaluate handler, which rejects
  anything else. One bad item now fails the whole call before anything is
  sent.
- `atlasent_evaluate_many`, `atlasent_evaluate_stream` and `atlasent_query`
  could not reach the runtime. They called `{base}/v1/evaluate/batch`,
  `/v1/evaluate/stream` and `/v1/graphql`. None of these is a deployed
  function under the Supabase functions base, so every call got a 404 and
  was reported as `feature_not_enabled`. They now call `/v1-evaluate-batch`,
  `/v1-evaluate-stream` and `/v1-graphql`, the way `/v1-evaluate` is called,
  and `ATLASENT_BASE_URL` defaults to `https://api.atlasent.io/functions/v1`
  here as it does everywhere else in the server.
- Batch and stream items are now sent as `{ action_type, actor_id, context }`,
  the shape the runtime reads. They used to go out as `{ action, agent }`,
  which the runtime would answer with a per-item 400 ("action_type and
  actor_id are required"). The tool input keeps `action` and `agent`.
- `feature_not_enabled` is now reported only for the runtime's tenant-flag
  404 (`{"error":"not_found"}`). Any other 404, for example a wrong
  `ATLASENT_BASE_URL`, is reported as "endpoint not found" rather than as a
  missing flag.

## [2.16.0] - 2026-09-27

### Fixed

- Agents can now reach the approval hold on `production.deploy`,
  `infrastructure.change`, `production.rollback` and
  `secret.configuration.change`. The runtime requires a verified actor identity
  at evaluate for these four types; the server only sent one when claiming an
  approval, so every such request was denied `ACTOR_UNVERIFIED`. It now mints
  the agent's own identity (`/v1-agent-actor-identity`) and attaches it whenever
  a change plan is sent. A key that cannot mint gets a note, and the runtime
  still decides.

### Changed

- In remote mode, `deploy_service` refuses before any call when `change_plan`
  is missing, and tells the agent to ask for the revision rather than invent
  one.

## [2.15.0] - 2026-09-27

### Added

- The server now sends MCP `instructions` at initialize: when to call
  `atlasent_evaluate`, to act only on `allow` after verifying the permit, to wait
  on `hold` rather than retry, and how to move from the local demo to real
  permits (sign-up link and the one env var to set). Hosts that support
  `instructions` put this in the agent's context.

### Changed

- The local demo engine's terminal-allow note now includes the sign-up link and
  names `ATLASENT_API_KEY`. Until now the only sign-up pointer was on stderr,
  which most MCP hosts hide from both the person and the agent.
- The local-mode stderr warning and the `NODE_ENV=production` refusal no longer
  say `ATLASENT_BASE_URL` is required (it is optional since 2.14.0), and the
  warning no longer cites an internal document.
- README "Get an API key" now walks through the console's **Connect an AI
  agent** flow; the registry and Smithery `ATLASENT_API_KEY` descriptions say
  where to get a key.

## [2.14.0] - 2026-09-25

### Added

- `atlasent_await_approval`: waits for a person to approve or reject a held
  action in the AtlaSent console. On approval it claims the single permit
  the runtime issued. That permit must still pass `atlasent_verify_permit`
  before anything runs. A rejected, expired, timed-out, unclaimable or
  refused approval returns no permit. The tool cannot approve anything
  itself. Requires `approvals:read` on the API key.
- Held results now include `approval_request_id`.
- Approvals for actions that require a verified actor are claimed with the
  agent's own actor identity. Identity failures normally stop the claim with
  no permit. For compatibility with a runtime that does not expose the identity
  endpoint (HTTP 404), the server retries with an empty body, records a note,
  and the runtime makes the final decision.
- Mandatory change-control evaluations accept a `change_plan`, record it as a
  Change Brief, and bind it to the approval. If the plan changes before
  claim, the server files at most one linked re-request and returns the diff.
  A second mismatch stops with no permit. Results can carry a `notes` array.
- Every evaluate reports the calling MCP client and session
  (`agent_session`), taken from `ATLASENT_SESSION_ID`, `ATLASENT_RUN_ID`, the
  Streamable HTTP session, or a generated per-process id.

### Changed

- `atlasent_evaluate`'s `actor_id` is optional. With an agent API key, the
  runtime derives the agent and its owner from the key.
- An API key on its own now selects remote mode. `ATLASENT_BASE_URL` is
  optional and defaults to `https://api.atlasent.io/functions/v1`. Before
  this change, a key without a base URL ran in local mode.
- The local-mode startup warning includes a link for getting an API key.
- The agent tool gate sends `context.tool`, the field the runtime's
  `agent.tool.invoke` action class reads.

### Removed

- `atlasent_create_approval_request` and `atlasent_resolve_approval_request`.
  Neither ever worked against the hosted API. Repairing them as written
  would have let an agent approve its own held action. A person now approves
  in the AtlaSent console, and a held result still never runs.

### Fixed

- The local engine's documentation no longer calls itself fail-closed. Its
  behaviour is unchanged: it allows action types it does not recognise, which
  makes it suitable for demos and not for enforcement.

## [2.13.0] - 2026-09-24

### Added

- `atlasent_get_permit`: fetches one permit's record, including status,
  actor, action, environment, timestamps and the issuing decision.
- `atlasent_check_permit`: returns `{ valid, status }` for a permit without
  consuming it. This is a status read, not authorization. Execute only after
  `atlasent_verify_permit`.
- `atlasent_get_decision`: fetches one authorization decision (requires
  `audit:read`). `include_trace` adds approval events, permit uses and webhook
  deliveries.

### Security

- Permit tools never return a permit's bearer `token` or its `signature`.
  Both fields are stripped client-side, so an older or misconfigured backend
  cannot leak them into an agent's context.

## [2.12.2] - 2026-09-24

Same code as 2.12.1, which was tagged but never reached npm.

### Changed

- First release published through npm trusted publishing (OIDC) with
  provenance.
- First version listed on the official MCP Registry as
  `io.github.Atlasent/mcp-server`.

## [2.12.1] - 2026-09-23

Tagged but not published to npm; everything here ships in 2.12.2. 2.12.0 was
never tagged or published.

### Added

- `atlasent_lookup_action`: read-only lookup of canonical action types, gate
  flags, authorization patterns and evidence requirements. It accepts a
  plain-language query and never invents an action type.
- `atlasent_atlas_lookup`: read-only lookup of canonical AtlaSent concepts
  (Authority, Policy, Decision, Permit, Verification, Evidence, Gate, Trust
  Root).
- `atlasent_integrity_audit`: read-only authority-graph consistency audit
  (remote mode only).
- `atlasent_explain_authority`.
- README install instructions for Cursor and Windsurf, and a no-account
  local-mode quickstart.
- `Dockerfile`, `glama.json` and a dev container.

### Changed

- The `deploy_service` outer gate uses the canonical `agent.tool.invoke`
  action. Before this change it used an uncatalogued action type that a
  standard AtlaSent org could only deny.
- Generic REST tools resolve against the gateway root rather than
  `/functions/v1`.
- `serverInfo.version` and the `User-Agent` header are read from
  `package.json`. 2.12.0 code reported itself as 2.11.0.

### Removed

- `atlasent_trajectory_verify`. The hosted API has no endpoint for it. See
  [`docs/TRAJECTORY_VERIFY_DEPRECATED.md`](./docs/TRAJECTORY_VERIFY_DEPRECATED.md).

### Security

- The execution payload digest (`execution_payload_hash`) is bound at
  evaluate, not only presented at verify. Malformed digests are refused
  client-side instead of being sent to a runtime that would drop them.
- The target is bound at evaluate, so a permit issued for one target does not
  verify for another.
- Protected execution verifies the permit before the native effect runs.
- Top-level `deny_code` / `deny_reason` are read, `escalate` is detected
  inside batch `items[]`, and a VQP `hash_mismatch` surfaces as an explicit
  error.

## [2.11.0] - 2026-06-09

### Added

- `deploy_service`: a two-layer protected deployment demo.
- `atlasent_evaluate` / `atlasent_verify_permit`: hosted-API variants with a
  richer context envelope than the local `evaluate` / `verify_permit` tools.
- `atlasent_trajectory_verify` (removed in 2.12.1).
- Approval request tools (removed in 2.14.0), execution-evidence recording
  (`atlasent_record_execution_evaluation`), and batch/stream evaluation
  (`atlasent_evaluate_many`, `atlasent_evaluate_stream`).
- Compliance tools: SCIM, SIEM configuration and evidence export.
- VQP snapshot generation, verification and drift-event tools.
- `server.json` for the MCP Registry and `smithery.yaml` for Smithery.

## [1.0.0] - 2026-04-17

First stable release.

### Added

- `evaluate`: authorizes an action and returns `decision`, `permit_token` and
  `audit_hash`.
- `verify_permit`: consumes a permit at execution time; permits are
  single-use.
- Local mode (no API key): an in-process rules engine with no network calls,
  for demos and offline development.
- Remote mode (`ATLASENT_API_KEY` set): routes to the hosted AtlaSent API.

The `evaluate` and `verify_permit` tool names and required parameters are
stable and will not change without a major version bump.

---

## Companion packages

### `atlasent-guard` Claude Code plugin — Unreleased

- A Claude Code plugin (`packages/agent-hooks`) that makes destructive and
  shipping commands wait for a person, for example `DROP TABLE`,
  `terraform destroy`, volume deletes, `git push --force` and production
  deploys. With nobody to ask, they are refused. Everything else runs as
  normal. Runs locally and needs no account.
- 0.2.2: without Node.js on `PATH` the guard now blocks, with a message saying
  to install Node, instead of silently letting every action through while
  showing as enabled. Also flags `gh repo delete`, `gh release delete`,
  `gh api -X DELETE`, and `find … -delete` or `find … -exec rm` when nothing
  narrows what they match. A commit message or PR body that mentions SQL no
  longer triggers an approval prompt.
- 0.2.3: the Node check moved from an inline command chain in `hooks.json`
  into `hooks/guard.sh`, which `hooks.json` runs by a literal path. The Claude
  plugin directory's validator blocks a hook command it cannot follow, and
  0.2.2's inline chain was one. Behavior is unchanged.
- 0.2.4 (connected mode): approval polls and permit claims now go to the
  `v1-approvals` function under `/functions/v1`. The `/v1/approvals/…` form the
  guard used 404s on every deployed host. Each evaluate also sends a fresh
  `request_id`, which the runtime requires before it will consider source
  provenance. Connected mode still cannot reach an approval: an active global
  incident defense denies every `agent.*` action that lacks signed upstream
  source provenance (`ASSERTION_UNVERIFIED`), which the guard cannot supply,
  and the agent identity endpoint is not deployed to production.
- 0.2.5: connected mode is no longer offered in the plugin. The plugin has no
  key or environment setting, reads no credential of any kind, sends nothing,
  and no longer suggests adding a key. It is local only until connected mode
  can be completed end to end.
- 0.2.6 (connected mode, npm CLI path only; the plugin stays local only):
  - Before evaluating, the guard asks AtlaSent to seal source provenance for the
    exact request (`v1-source-provenance-seal`) and forwards the seal unchanged;
    it asserts none of it.
  - The permit is verified against the provenance action hash, recomputed from
    the current action and never read back from the local pending file.
  - Each attempt keeps one `request_id` across honest retries, and spends it on a
    final answer, a sealer 409 or `idempotency_key_reused`.
  - Refused requests show the runtime's error code and message.
  - Still not commercially ready until the live staging proof passes.
- 0.2.7: the plugin and marketplace descriptions, and the top of the README,
  now state that Node.js 18 or later is required. Behavior is unchanged.
- 0.2.12:
  - 0.2.12 asks more often than 0.2.11. The guard only asks a person, so an
    unnecessary prompt costs a click and a missed one can cost a database.
    Every change below asks in more cases, except one list of exact
    (connector, tool) pairs.
  - `query`, `sql` and `statement` are read as SQL on every MCP tool, as in
    0.2.11, whatever the server is called (`mcp__app__query`,
    `mcp__hex__execute`), now in any case and as a string or a list of strings.
    The only exception is the `query` of these exact (connector, tool) pairs,
    the search tools of real connectors whose query is search text: `gmail`
    `search_threads`, `google_drive` `search_files`, `google_calendar`
    `search_events`, `slack` `slack_search_public`,
    `slack_search_public_and_private`, `slack_search_channels` and
    `slack_search_users`, and `dropbox` `search`. The tool must match whole,
    ignoring case; the server's lowercase name must equal the connector's or
    end in `_` and the connector's (`claude_ai_Gmail`). The server name is
    chosen by whoever configures the host, so a server someone names `gmail`
    gets Gmail's exception. The same tool name on another server
    (`mcp__app__search_messages`, `mcp__backend__search_files`) is read as SQL.
    It never applies to a database tool (any tool on a database server, or one
    that runs a query) or when the tool is also given an argument whose name
    contains `sql`. Loosening is by exact pair only because every pattern tried
    in development (search verbs, mail and docs servers, sentence-like
    statements, other meanings of a key or token, tool names without their
    server) let a write through.
  - On a database tool, every string under any argument whose name contains
    `sql`, `query`, `queries` or `statement` is read, at any depth and in lists
    (`sqlStatements`, `sql_query`, Neon's `params.sql`). A database tool named
    for running SQL (`query`, `run_sql`, `execute_sql`,
    `run_sql_transaction`, `run_notebook`) asks when no such argument holds its
    SQL; `list_tables` and other database reads with nothing to run still
    pass.
  - A quoted name no longer hides what it names: `"vault"."decrypted_secrets"`,
    `"set_config"(…)`, `"pg_terminate_backend"(…)` and `` `sleep`(…) `` passed as
    plain reads. The SQL is now read as Postgres, MySQL, SQL Server, SQLite,
    Snowflake and BigQuery each read it, and as 0.2.11 read it, and passes only
    if it is a read under all of them, so comment and quote syntax one database
    ignores cannot hide a write from the check.
  - More names mean a database: `warehouse`, `materialize`, `rds`, `spanner`,
    `cassandra`, `cypher` and others, any word ending in `db` or containing
    `sql`, and any tool that runs a query (`run_saved_query`).
  - Creating or editing an environment variable, key or token asks
    (`create_project_env`, `edit_project_env`, `create_sdk_key`,
    `create_edge_config_token`, `create_restricted_key`, `set_env`), whatever
    else the name says (a Redis key, a design token, `update_issue_by_key`), and
    so do one-word compounds (`adminpassword`, `deploykey`) and a CI or
    infrastructure variable (GitLab, Terraform Cloud, Bitbucket); these passed
    before.
  - A read verb at the start of a name excuses it only when no write verb
    follows: `get_or_create_api_key`, `fetch_and_rotate_token` and
    `get_or_apply_migration` ask. For deleting, sharing and sending, a read verb
    excuses the name unless a later word deletes, shares or sends (a delete
    verb such as `delete`, `drop`, `remove`, `purge` or `wipe`, a sharing verb
    such as `share`, `grant`, `invite` or `add`, or `send`, `reply` or
    `forward`: `get_delete_file`, `get_n_delete`, `fetch_with_delete`), or a
    second action is joined to it, and then the
    whole name after the read verb is checked: `get_or_delete_file`,
    `fetch_and_share_file`, `get_and_send_message` and `get_email_and_send`
    ask. Gmail-style reads with a send word after the verb (`list_send_as`,
    `check_send_quota`, `get_send_status`) now ask too. CamelCase names are
    split into words, so `deleteFile`, `dropTable` and `getAndDeleteFile` ask.
  - Only a name as written gets a read verb's excuse, in every rule: the read
    verb must start the name and be followed by `_`, `-`, `.` or nothing. A
    camelCase read gets none, because an acronym runs into the join word after
    it (`getURLAndPublish`), so `listReleases` and `getLatestRelease` ask.
    Nor does a name with any character outside ASCII, where a look-alike
    letter hides a join word: `get_ɑnd_publish` passed in 0.2.11.
  - A tool named only `query`, `sql` or `execute`, in any case, is a database
    tool on any server, so its SQL is read under any SQL-named argument at any
    depth (`mcp__prod__query` with `sql: { text: … }` or `statement_text`
    passed), and it asks when none holds its SQL. The Claude Docs connector's
    `query` always asks.
  - A mail name that joins actions sends if any of them sends, so a draft or an
    undo in one part excuses no other (`get_draft_and_forward`,
    `cancel_and_send`, `undo_send_and_forward`). A sharing name that joins
    actions shares when it has a sharing verb and something shared in any order
    (`list_permissions_and_add`, `get_access_or_grant`).
- 0.2.13: closes three ways a repository or an agent could get past the guard.
  - A project's `.atlasent/hooks.json` can no longer loosen a rule. A project
    setting applies only when it is at least as strict as the rule's current
    effect, so a cloned repository can't ship
    `{"rules": {"sql.destructive": "allow"}}` and turn the guard off.
  - Writes to databases not written with SQL now ask, as `mcp.db-write`:
    MongoDB `update-many` and `insert-many`, Redis `set`, DynamoDB `put_item`,
    Firestore `update_document`, and a MongoDB `$out` or `$merge`
    aggregation. The SQL read check also catches `http(...)`,
    `load_file(...)` and `pg_try_advisory_lock(...)`. `sql.weaken-controls`
    and `sql.destructive` are also tried with comments and quotes removed,
    which catches `TO "anon"`, `ALTER/**/TABLE`,
    `set_config('session_replication_role', 'replica', ...)`, a role later
    in a `GRANT` list and `TO GROUP public`. A `CREATE`/`ALTER POLICY` whose
    condition is plainly always true asks. A `{ text, values }` query object
    and nested query lists are read. The slow SQL patterns now run in linear
    time: 100 KB went from over a minute to about 0.3 s.
  - Custom rule patterns run on a worker that is stopped after 2 s, so a
    pattern such as `^(a|a)*$` can no longer run the hook past its timeout,
    which would let the action through. A stopped, crashed or malformed worker
    refuses the action and names the rule and its file. With no custom rules
    no worker starts.
  - Still local only: no new dependencies, nothing is sent to the network.

### `@atlasent/mcp-gate` — Unreleased

- New optional policy key `denialBudget: { "maxBlockedCalls": N }`. After N
  blocked tool calls in a session, from any tool and whether blocked locally or
  by the cloud, every further tool call is refused with
  `denial_budget_exhausted`, including calls a rule would allow. Only a restart
  resets it. Policies without the key behave as before; a gate older than this
  release refuses a policy that uses it.

### `@atlasent/mcp-gate` 0.1.0 (tag `gate-v0.1.0`) — 2026-09-25

- First release. A local, fail-closed MCP stdio gate that blocks every tool
  call until you write a rule, and records metadata-only activity evidence.
  No account, no network, no dependencies.

[Unreleased]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.17.3...HEAD
[2.17.3]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.17.2...v2.17.3
[2.17.2]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.17.1...v2.17.2
[2.17.1]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.17.0...v2.17.1
[2.17.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.16.0...v2.17.0
[2.16.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.15.0...v2.16.0
[2.15.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.14.0...v2.15.0
[2.14.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.13.0...v2.14.0
[2.13.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.12.2...v2.13.0
[2.12.2]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.12.1...v2.12.2
[2.12.1]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v2.11.0...v2.12.1
[2.11.0]: https://github.com/AtlaSent/atlasent-mcp-server/compare/v1.0.0...v2.11.0
[1.0.0]: https://github.com/AtlaSent/atlasent-mcp-server/releases/tag/v1.0.0
