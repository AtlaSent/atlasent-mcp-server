# Distribution status

The one canonical record of where AtlaSent's MCP server and Claude Code plugin
are listed. **One product, one repository, thin per-marketplace metadata:**
every listing points at `@atlasent/mcp-server` (this repo's `dist/`) or at the
`atlasent-guard` plugin in `packages/agent-hooks`. Do not create a listing
under another name or fork the product per marketplace.

Last verified: **2026-09-28**; the official registry, GitHub MCP Registry, Smithery and Docker rows re-checked **2026-10-11**. Every "verified" cell below was checked against
the live surface on that date, not inferred from a workflow run or a config
file. Re-check before quoting any of it; a listing can change without a commit
here.

## Status

2026-12-19 update covers editor setup, Claude submission history, the official registry and Smithery. Other rows retain their earlier evidence dates.

| Surface | Listing | Published version | Owner / claimed | Repo prerequisites | Remaining human action | Evidence (2026-09-28) |
|---|---|---|---|---|---|---|
| **npm** `@atlasent/mcp-server` | [npmjs.com/package/@atlasent/mcp-server](https://www.npmjs.com/package/@atlasent/mcp-server) | **2.16.0** (`latest`) | Atlasent org, trusted publishing (OIDC) | `publish.yml`, tag `v*`, `package.release` gate | None | `registry.npmjs.org/@atlasent%2fmcp-server` → `dist-tags.latest = 2.16.0` |
| **npm** `@atlasent/mcp-gate` | [npmjs.com/package/@atlasent/mcp-gate](https://www.npmjs.com/package/@atlasent/mcp-gate) | **0.1.0** (`latest`) | Atlasent org | `publish-gate.yml`, tag `gate-v*` | Next release ships Apache-2.0; 0.1.0 on npm still says MIT and cannot be changed | registry API, `license: MIT` on 0.0.1 and 0.1.0 |
| **npm** `@atlasent/agent-hooks` | not published | — | — | package ready (Apache-2.0, LICENSE, NOTICE) | Seed a `package.release` template for it in the live bundle (production write), then add a gated tag workflow | registry API → 404 |
| **Official MCP Registry** | `io.github.AtlaSent/mcp-server` on [registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io/v0/servers/io.github.AtlaSent%2Fmcp-server/versions) from 2.17.2. The old `io.github.Atlasent/mcp-server` entry is frozen at 2.16.0 | 2.21.0 on 2026-12-19 | AtlaSent GitHub org (namespace `io.github.AtlaSent`; the registry compares case-sensitively, modelcontextprotocol/registry#689) | `server.json` `name` = `package.json` `mcpName` (pinned by `distribution.test.ts`); `publish-mcp-registry.yml` runs after each npm publish | Ask the registry maintainers to mark the frozen `io.github.Atlasent/mcp-server` entry deprecated (see below) | 2026-10-11: `io.github.AtlaSent/mcp-server` 2.18.0 is `isLatest`, matching npm, so the 2026-10-05 `403` is resolved. But `?search=atlasent` also returns `io.github.Atlasent/mcp-server` 2.16.0 with `isLatest: true`: two current-looking entries for one product |
| **Claude Code plugin** (own marketplace) | `/plugin marketplace add AtlaSent/atlasent-mcp-server` then `/plugin install atlasent-guard@atlasent` | See the current plugin manifest | this repo | `.claude-plugin/marketplace.json`; `claude plugin validate --strict` passes for plugin and marketplace | None | local `claude plugin validate --strict`, both pass |
| **Claude plugin directory** | Submitted | 0.2.6 approval recorded, live version unverified | Original submitter | packages/agent-hooks | Check the existing [submission](https://claude.ai/directory/manage) before updating | [PR 218](https://github.com/AtlaSent/atlasent-mcp-server/pull/218) |
| **`claude-plugins-official`** (Anthropic's own marketplace) | not listed | — | — | — | Only via an Anthropic partner contact; no public submission route | Claude Code docs, plugins/publish |
| **Claude connector directory** (remote MCP) | not applicable | — | — | Needs a hosted remote MCP URL; this server is stdio (streamable HTTP is self-host only) | None until AtlaSent hosts a remote MCP endpoint | [submit docs](https://claude.com/docs/plugins/submit) |
| **Glama** | [glama.ai/mcp/servers/@Atlasent/atlasent-mcp-server](https://glama.ai/mcp/servers/@Atlasent/atlasent-mcp-server) | Not stated on the page (its npm badge is a live shields.io image). README snapshot sits between 2026-09-26 and 2026-09-27 20:39Z commits on `main` | **Claimed**: "Server maintainers are verified by Glama", maintainer `bettyc925` (from `glama.json`) | `glama.json`, `Dockerfile` (CI `docker-smoke`) | None required; Glama re-indexes from GitHub. To force it, use the listing's own re-index/refresh control while signed in as `bettyc925` | Page shows 45 tools. `main` registered 44 when checked and 45 after #191 merged (2026-09-28); Glama's README snapshot predates #191, so its 45 was not the evidence-gap tool, and the page does not say which tools it counted |
| **Smithery** | Unverified | — | Curated | Existing bundle is for local use | Do not use the retired upload flow | [October 31 service change](https://www.smithery.ai/future) |
| **Cursor and VS Code** | README install links | MCP server via npm | Editor users | Cursor manifest reuses examples/cursor_mcp.json | Check [Cursor publisher](https://cursor.com/marketplace/publish) before applying. Native marketplace status unknown. | Local demo only, see editor checks below |
| **GitHub MCP Registry** (github.com/mcp, VS Code gallery) | not listed | — | — | Curated by GitHub from the official registry | None available to us; watch for inclusion | 2026-10-11: `api.mcp.github.com/v0.1/servers?search=atlasent` → still 0 results |
| **Docker MCP Catalog** (Docker Desktop MCP Toolkit) | not listed | — | — | `Dockerfile` exists and passes `docker-smoke`; draft entry in `distribution/docker-mcp-registry/server.yaml` | Open the PR to `docker/mcp-registry` (steps below) | 2026-10-11: `servers/atlasent/server.yaml` → 404 |
| **PulseMCP, mcp.so, cursor.directory** | not verified | — | — | These mostly ingest from the official registry | Check by hand in a browser | PulseMCP's public API is sunset, mcp.so renders client-side, cursor.directory rate-limited the check |

## Editor checks before publishing

Check the publisher account and any pending requests first. In a clean test profile,
enable only one installation of `atlasent`. Check the command and resolved package.
Ask the editor to use only `atlasent_lookup_action` with slug `production.deploy`
and report the result without deploying or modifying files. Confirm exactly one
server connects and the lookup works without credentials. This is a local demo.
Record the tested revision and submission receipt before any follow-up.

## Docker MCP Catalog: opening the PR

The catalog is the server list inside Docker Desktop's MCP Toolkit. Docker
builds the image itself from this repo's `Dockerfile` at the pinned commit.

1. Set `source.commit` in `distribution/docker-mcp-registry/server.yaml` to
   the `main` commit of the release you want listed.
2. Fork `docker/mcp-registry`, copy the file to `servers/atlasent/server.yaml`,
   and run `task build -- --tools atlasent` there (it builds the image and
   checks that `tools/list` answers; needs Docker, Go and Task).
3. Open the PR from the AtlaSent account. Docker reviews every entry. The
   server needs no credential to list tools, so no test key is required.
4. Once merged, confirm the entry in Docker Desktop and update the table.

Keep the listing's wording honest: without an API key the server is a local
demo with unsigned permits and default allow, not protection.

## Official registry: the duplicate entry

The registry holds two names for this server. `io.github.AtlaSent/mcp-server`
is current. `io.github.Atlasent/mcp-server` stopped at 2.16.0 when the org's
casing changed, but it still reports `isLatest: true`, so directories that
copy the registry can show two AtlaSent servers, one of them stale. Retiring
it needs a publisher authenticated for the old namespace, which the GitHub
OIDC login no longer provides (that is what the 2026-10-05 `403` was). Ask the
registry maintainers to mark it deprecated, citing
[the existing registry audit](https://github.com/modelcontextprotocol/registry/issues/1805#issuecomment-6999344871). Preserve the capital-S listing and historical versions.

## Keeping the metadata thin and consistent

- `package.json`, `server.json` (both fields) and `mcpb/manifest.json` carry the
  same version; `src/distribution.test.ts` and `scripts/build-mcpb.mjs` fail on
  a mismatch.
- Every distributable declares Apache-2.0 and ships LICENSE + NOTICE;
  `scripts/check-package-licenses.mjs` (self-tested in CI) fails otherwise.
- No listing says the signed record can be verified offline;
  `src/distribution.test.ts` fails on that wording in listing files.
