# AtlaSent Guard for Claude Code

**Stops AI coding agents from destroying production.**

In April 2026 a coding agent deleted a company's production database, and its backups,
through a platform API in nine seconds. Nothing between the agent and the API asked
"should this happen?"

This plugin is that question. Before Claude Code runs a command, it checks whether the
command destroys or ships something. If it does, a person has to approve it. Everything
else runs exactly as before.

```text
> Clean up the old staging volume
● Bash(curl -s https://backboard.railway.app/graphql/v2 -d '{"query":"mutation { volumeDelete(...) }"}')
  ⚠ AtlaSent guard: An API request that deletes something (HTTP DELETE, or a GraphQL
    mutation such as volumeDelete) [http.delete]. A person must approve this before it runs.
```

Local: no account, no network, no dependencies. Apache-2.0 licensed.

**Requires Node.js 18 or later** on your `PATH` (check with `node --version`).

## Install (30 seconds)

In Claude Code:

```text
/plugin marketplace add AtlaSent/atlasent-mcp-server
/plugin install atlasent-guard@atlasent
```

Restart Claude Code. Requires Node 18 or later on your `PATH`. Without it, the guard
blocks every checked action and says why, rather than silently protecting nothing.

Try it: ask Claude to run `terraform destroy` or `git push --force`. You get a prompt
instead of a teardown.

## What it catches

| Rule | Default | Examples |
|---|---|---|
| `fs.rm-root` | **deny** | `rm -rf /`, `rm -rf ~`, `sudo bash -c "rm -rf /usr"` |
| `disk.format` | **deny** | `mkfs.ext4 /dev/sda1`, `dd of=/dev/nvme0n1` |
| `fs.rm-broad` | ask | `rm -rf .`, `rm -rf .git`, `rm -rf ~/projects/app`, `find . -delete` (not `rm -rf node_modules`, not `find . -name '*.pyc' -delete`) |
| `sql.destructive` | ask | `DROP TABLE`, `TRUNCATE`, `DELETE FROM x` with no `WHERE`, `DROP COLUMN`, `FLUSHALL`, `db.dropDatabase()` — in `psql -c`, heredocs, pipes, or an MCP tool's `sql`, `query` or `statement` (any tool; only the `query` of the search tools listed below is not read) |
| `db.reset` | ask | `supabase db reset`, `prisma migrate reset`, `dropdb`, `rails db:drop`, `manage.py flush` |
| `iac.destroy` | ask | `terraform destroy`, `tofu apply -destroy`, `pulumi destroy`, `cdk destroy` |
| `k8s.delete` | ask | `kubectl delete`, `kubectl drain`, `--replicas=0`, `helm uninstall` |
| `cloud.delete` | ask | `aws rds delete-db-instance`, `aws s3 rb`, `aws s3 rm --recursive`, `gcloud … delete`, `az … delete`, `gh repo delete`, `gh release delete`, `gh api -X DELETE` |
| `paas.destroy` | ask | `railway down`, `railway volume delete`, `fly apps destroy`, `heroku pg:reset`, `vercel rm`, `supabase projects delete` |
| `container.destroy` | ask | `docker volume rm`, `docker system prune --volumes`, `docker compose down -v` |
| `http.delete` | ask | `curl -X DELETE …`, a GraphQL `mutation { volumeDelete(…) }` sent with curl |
| `git.force-push` | ask | `git push --force`, `-f`, `--force-with-lease`, `+refspec` |
| `git.remote-delete` | ask | `git push --delete`, `git push origin :branch` |
| `git.discard-work` | ask | `git reset --hard`, `git clean -f`, `git branch -D`, `git checkout -- .`, `git filter-repo` |
| `deploy.release` | ask | `vercel --prod`, `fly deploy`, `railway up`, `terraform apply`, `npm publish`, `gh release create`, `supabase db push`, `wrangler deploy` |
| `mcp.destructive` | ask | any MCP tool named like `delete_*`, `*_drop`, `reset_*`, `deploy_*`, `publish_*`, camelCase included (`deleteFile`). A read verb first excuses the name (`list_releases`) unless it joins a second action to the read with `and`, `or`, `then` or `plus`; then everything after the read verb is checked (`get_or_delete_file`, `get_email_and_send`). The same holds for `share.external` and `mail.send` |
| `mcp.db-write` | ask | SQL sent through a database MCP tool that is not plainly a read (`UPDATE api_keys SET scopes = …`, `INSERT INTO` a policy table, a CTE that deletes, `SELECT set_config(…)`, `SELECT net.http_post(…)`, a schema-qualified RPC, reading `vault.decrypted_secrets`, with or without quoted names), applying a migration, or pausing, restoring or merging a database project or branch. The SQL is read the way Postgres, MySQL, SQL Server, SQLite, Snowflake and BigQuery each read it, and the way 0.2.11 read it, and passes only if it is a read under all of them; a backslash in quotes or an unterminated quote or comment asks. `SELECT`, `EXPLAIN`, `SHOW` and catalog reads pass. `query`, `sql` and `statement` are read as SQL on every tool, except the `query` of the search tools listed below. Any tool on a database server, and any tool that runs a query (`run_saved_query`), is a database tool. A tool named `get_or_apply_migration` writes: a read verb first excuses a name only when no write verb follows |
| `sql.weaken-controls` | ask | SQL that switches off the database's own protections, anywhere: `DISABLE ROW LEVEL SECURITY`, `DISABLE TRIGGER`, `session_replication_role = replica`, `GRANT … TO anon`/`authenticated`/`PUBLIC`, `BYPASSRLS` or `SUPERUSER` roles, `CREATE POLICY … USING (true)` |
| `mcp.secret-set` | ask | an MCP tool that creates, sets, edits or rotates a secret, credential or password (`create_edge_function_secret`, `set_repository_secret`); one-word compounds (`adminpassword`, `webhooksecret`, `deploykey`, `signingkey`); a key, token, environment or set of variables (`create_restricted_key`, `create_token`, `set_env`, Vercel's `create_project_env`), whatever else the name says: a Redis key, a design token, a Conda env and a lookup key (`update_issue_by_key`) ask too; a single variable when the name says credential, CI, pipeline, workspace, repository, project or environment, or the server is a deployment, CI or secrets platform (GitLab's `create_variable`, Terraform Cloud's `create_workspace_variable`). Getting, listing or filtering passes (`get_project_env`, `filter_project_envs`), but not `get_or_create_api_key`: a read verb first excuses a name only when no write verb follows |
| `share.external` | ask | an MCP tool that shares a file or folder, creates a share link or grants access (`share_file`, `create_shared_link`, `add_permission`, `add_collaborator`) |
| `mail.send` | ask | an MCP mail tool that sends, replies or forwards (`mcp__Gmail__send_message`, `send_draft`, `outlook__send_mail`), or turns on auto-forwarding or an auto-reply; `sendmail`, `mail board` or `mail -s … to@x` (any recipient, including a local user or alias), `aws ses send-email`, `curl` to the Gmail, Microsoft Graph, SendGrid, Mailgun, Postmark, Resend (only a plain `curl` read of it passes) or SES send endpoint, `smtplib`/`nodemailer` sends (not `create_draft`, `update_draft`, reading or searching mail) |
| `guard.self-edit` | ask | the agent editing `.atlasent/hooks.json` or `.claude/settings.json` |

It unwraps `sudo`, `env`, `timeout`, `npx`, `VAR=value`, chains (`&&`, `;`, `|`),
`$(…)`, and `bash -c "…"`, so a destructive command inside a longer one is still seen.
`grep "DROP TABLE" docs/` and a commit message that mentions `DROP TABLE` are not
flagged; `echo "DROP TABLE x" | psql` is.

To see what it would do with any command, from a checkout of this repository:
`node packages/agent-hooks/cli.mjs check "<command>"`. (The npm package
`@atlasent/agent-hooks` is not published yet; the plugin installs straight from GitHub.)

### Search tools whose `query` is not SQL

0.2.12 asks more often than 0.2.11. The guard only asks a person, so an unnecessary
prompt costs a click and a missed one can cost a database. `query`, `sql` and
`statement` are read as SQL on every MCP tool, and the only exception is the `query` of
these exact tool names:

| Tool | Why its `query` is not SQL |
|---|---|
| `search_docs` | documentation search: the query is words to look up |
| `search_threads` | Gmail thread search: the query is Gmail search syntax (`from:`, `has:`, `newer_than:`) |
| `search_messages` | mail or chat message search: the query is the provider's search syntax |
| `search_files` | Google Drive file search: the query is Drive query syntax (`title contains 'x'`) |
| `search_events` | Google Calendar event search: the query is free text |

A name matches only as a whole, ignoring case, after `mcp__<server>__`: one more word,
another verb, another spelling or the server's name in front (`search_threads_and_delete`,
`searchThreads`, `gmail_search_threads`) is a different tool. The exception never applies
to a database tool (any tool on a database server, or one that runs a query) or when the
tool is also given `sql`, and it covers `query` only. Other searches ask when their query
is not plainly a read, Dropbox's `search` included.

Why only exact names: earlier drafts of 0.2.12 told searches apart by pattern (a search
verb in the name, a mail or docs server, a `statement` that reads like a sentence, a key
that is a Redis or translation key), and every pattern let a write through. A tool is
added to this list only by name, with a reason, once it is known to take search text.

## When nobody is watching

If Claude Code runs with `--dangerously-skip-permissions` (`bypassPermissions`) or
`dontAsk`, there is no one to answer a prompt. In those modes every "ask" becomes a
**deny**. Unattended agents are exactly where the incidents happen.

That includes email. An assistant told "draft this, do not send" that holds a raw send
tool can send anyway; with this plugin the send prompts you, and when nobody is there to
answer, at 11:30 PM say, it does not go out. Writing the draft is not affected.

## Configure

Optional. `~/.atlasent/hooks.json` (yours) and `<repo>/.atlasent/hooks.json` (the
project's):

```json
{
  "version": 1,
  "rules": { "deploy.release": "deny", "git.discard-work": "allow" },
  "custom": [
    { "id": "team.prod-psql", "pattern": "psql .*prod", "flags": "i", "effect": "ask", "description": "psql against a prod host" }
  ],
  "unattended": "deny"
}
```

Effects are `allow`, `ask` and `deny`. **A repository config can tighten your rules but never
loosen them**: an agent that can write to the repository cannot switch your protection off.
An invalid config blocks every checked action until you fix it, instead of silently
protecting nothing.

## What gets recorded

When a rule fires, one line is appended to `~/.atlasent/agent-hooks-activity.jsonl`
(created private, `0600`): time, session, rule, decision, and a SHA-256 of the command.
**Never the command text**, because commands routinely carry passwords and tokens.
Set `ATLASENT_HOOKS_AUDIT=off` to disable it.

This log is a local, editable file. It is useful for you and it is **not** evidence
for an auditor. See "From your laptop to your organization" below.

## What this does not do

Be clear-eyed about this; a guard that overclaims is worse than none.

- **It is a tripwire, not a sandbox.** It reads the command text. An agent that writes a
  script and then runs `./script.sh`, decodes a payload, or calls an API from inside a
  program it wrote, is not seen. Pattern rules will also miss commands nobody thought of.
- **The approver is whoever is at the keyboard.** "Ask" means Claude Code prompts you.
  It is not independent review.
- **It does not protect credentials.** If the agent holds a production token, the token is
  the risk. Scope your tokens.
- **Database coverage reads the SQL text.** Only a statement that is plainly a read passes,
  but a plain-looking `SELECT my_function()` that writes, with no schema prefix, is not
  seen. SQL under any key other than `query`, `sql` or `statement` is judged by the tool's
  name only, and so is the `query` of the listed search tools. In the other direction it
  asks often: a search not on the list (Dropbox's `search`, a listed name on a database
  server), a ticket's problem statement ("User can log in"), and SQL whose comment
  contains an apostrophe (`select 1 -- it's`, MySQL `# it's`, Snowflake
  `// it's`) ask: the apostrophe opens a string in a database that does not read that
  comment, so the text is not plainly a read everywhere. The connector's own credential is
  the real boundary: a session that should only read production should hold a read-only
  connection.
- **It only sees Claude Code.** The same agent using the same credentials elsewhere is
  outside it.
- **Email coverage goes by tool and endpoint names.** A mail tool whose name does not say
  it sends (or a mail server whose name does not say mail), a browser click on "Send",
  or a chat or SMS message is not seen. A
  `custom` rule with `"tool": true` adds a tool name it misses. The sender's own
  account remains the only real boundary: an agent that should only draft should hold a
  credential that can only draft.

## From your laptop to your organization

This plugin answers *"did someone at the keyboard say yes?"* After an incident, the
question is *"who in the organization authorized this, and can you prove it?"*

[AtlaSent](https://www.atlasent.io/?utm_source=agent-hooks&utm_medium=readme) answers that one. The same destructive actions go to
your organization's policy at execution time: a named approver, a single-use permit bound
to that exact action, and a signed record of the decision. For agents, use [`@atlasent/mcp-server`](../../README.md) or
[`@atlasent/mcp-gate`](../mcp-gate); for pipelines, the
[AtlaSent deploy gate](https://github.com/AtlaSent/atlasent-action).
[Create an account](https://console.atlasent.io/auth/sign-up?utm_source=agent-hooks&utm_medium=readme).

## Develop

```sh
cd packages/agent-hooks
npm test          # tests live in ../agent-hooks-test so the plugin ships none
node cli.mjs rules
node cli.mjs check "terraform destroy"
```

Tests run the CLI exactly as Claude Code does (JSON on stdin) and cover fail-closed on
malformed input and invalid config, the repo-cannot-weaken rule, unattended mode, and
that the activity log never contains command text. New rules need a flagged case and,
where there is an obvious look-alike, a safe case.
