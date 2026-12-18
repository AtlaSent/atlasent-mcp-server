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
| `mcp.destructive` | ask | any MCP tool named like `delete_*`, `*_drop`, `reset_*`, `deploy_*`, `publish_*`, camelCase included (`deleteFile`). A read verb that starts the name and is followed by `_`, `-`, `.` or nothing excuses it (`list_releases`, `get-deployment`), unless a later word deletes, shares or sends (a delete verb such as `delete`, `drop`, `remove`, `purge` or `wipe`; a sharing verb such as `share`, `grant`, `invite` or `add`; `send`, `reply` or `forward`: `get_delete_file`, `get_n_delete`, `fetch_with_delete`, `get_send_status`), or the name joins a second action to the read with `and`, `or`, `then` or `plus`; then everything after the read verb is checked (`get_or_delete_file`, `get_email_and_send`). The same holds for `share.external` and `mail.send`. No rule excuses a camelCase read (`listReleases` asks), since an acronym runs into the join word after it (`getURLAndPublish`), or a name with any character outside ASCII, where a look-alike letter hides one (`get_ɑnd_publish`) |
| `mcp.db-write` | ask | SQL sent through a database MCP tool that is not plainly a read (`UPDATE api_keys SET scopes = …`, `INSERT INTO` a policy table, a CTE that deletes, `SELECT set_config(…)`, `SELECT net.http_post(…)`, `http(…)` or `load_file(…)`, a schema-qualified RPC, reading `vault.decrypted_secrets`, with or without quoted names), applying a migration, or pausing, restoring or merging a database project or branch. On a store not written with SQL (MongoDB, Redis, Valkey, Upstash, DynamoDB, Firestore and Firebase, Cosmos DB and similar, named by the server or the tool), a tool whose name has a write word asks (`update-many`, `insert-many`, `rename-collection`, `create-index`, `atlas-create-db-user`, Redis `set`, `hset`, `expire`, `put_item`, `firestore_update_document`), and so does an aggregation with a `$out` or `$merge` stage on any database tool; reads pass (`find`, `count`, an `aggregate` that only reads, `get`, `hgetall`, `scan`, `get_item`). The SQL is read the way Postgres, MySQL, SQL Server, SQLite, Snowflake and BigQuery each read it, and the way 0.2.11 read it, and passes only if it is a read under all of them; a backslash in quotes or an unterminated quote or comment asks. `SELECT`, `EXPLAIN`, `SHOW` and catalog reads pass. `query`, `sql` and `statement`, in any case, are read as SQL on every tool, and so is every string below one, in lists and objects too (node-postgres's `{ text, values }`), except the `query` of the connector searches listed below. Any tool on a database server, any tool that runs a query (`run_saved_query`) and any tool named only `query`, `sql` or `execute`, in any case, is a database tool; on one, every string under any argument whose name contains `sql`, `query`, `queries` or `statement` is read, at any depth (`sqlStatements`, `sql_query`, Neon's `params.sql`). A database tool named for running SQL (`query`, `run_sql`, `execute_sql`, `run_sql_transaction`, `run_notebook`) asks when no such argument holds its SQL. A tool named `get_or_apply_migration` writes: a read verb first excuses a name only when no write verb follows, and only as for `mcp.destructive` (not camelCase, ASCII only) |
| `sql.weaken-controls` | ask | SQL that switches off the database's own protections, anywhere, whatever quotes or `/* */` comments are around or between its words: `DISABLE ROW LEVEL SECURITY`, `DISABLE TRIGGER`, `session_replication_role = replica` (also through `set_config` or `PGOPTIONS`), `GRANT … TO anon`/`authenticated`/`PUBLIC` (also in a list or `TO GROUP`), `BYPASSRLS` or `SUPERUSER` roles, a `CREATE POLICY` or `ALTER POLICY` condition that is always true (`USING (true)`, `1=1`, `'a' = 'a'`, `true OR …`). Any other policy condition passes: whether it is too broad cannot be read from the text |
| `mcp.secret-set` | ask | an MCP tool that creates, sets, edits or rotates a secret, credential or password (`create_edge_function_secret`, `set_repository_secret`); one-word compounds (`adminpassword`, `webhooksecret`, `deploykey`, `signingkey`); a key, token, environment or set of variables (`create_restricted_key`, `create_token`, `set_env`, Vercel's `create_project_env`), whatever else the name says: a Redis key, a design token, a Conda env and a lookup key (`update_issue_by_key`) ask too; a single variable when the name says credential, CI, pipeline, workspace, repository, project or environment, or the server is a deployment, CI or secrets platform (GitLab's `create_variable`, Terraform Cloud's `create_workspace_variable`). Getting, listing or filtering passes (`get_project_env`, `filter_project_envs`), but not `get_or_create_api_key`: a read verb first excuses a name only when no write verb follows |
| `share.external` | ask | an MCP tool that shares a file or folder, creates a share link or grants access (`share_file`, `create_shared_link`, `add_permission`, `add_collaborator`); a name that joins actions shares when it has a sharing verb and something shared in any order (`list_permissions_and_add`, `get_access_or_grant`) |
| `mail.send` | ask | an MCP mail tool that sends, replies or forwards (`mcp__Gmail__send_message`, `send_draft`, `outlook__send_mail`), or turns on auto-forwarding or an auto-reply; a name that joins actions sends if any of them sends, so a draft or an undo in one part excuses no other (`get_draft_and_forward`, `cancel_and_send`); `sendmail`, `mail board` or `mail -s … to@x` (any recipient, including a local user or alias), `aws ses send-email`, `curl` to the Gmail, Microsoft Graph, SendGrid, Mailgun, Postmark, Resend (only a plain `curl` read of it passes) or SES send endpoint, `smtplib`/`nodemailer` sends (not `create_draft`, `update_draft`, reading or searching mail) |
| `guard.self-edit` | ask | the agent editing `.atlasent/hooks.json` or `.claude/settings.json` |

It unwraps `sudo`, `env`, `timeout`, `npx`, `VAR=value`, chains (`&&`, `;`, `|`),
`$(…)`, and `bash -c "…"`, so a destructive command inside a longer one is still seen.
`grep "DROP TABLE" docs/` and a commit message that mentions `DROP TABLE` are not
flagged; `echo "DROP TABLE x" | psql` is.

To see what it would do with any command, from a checkout of this repository:
`node packages/agent-hooks/cli.mjs check "<command>"`. (The npm package
`@atlasent/agent-hooks` is not published yet; the plugin installs straight from GitHub.)

### Connector searches whose `query` is not SQL

0.2.12 asks more often than 0.2.11. The guard only asks a person, so an unnecessary
prompt costs a click and a missed one can cost a database. `query`, `sql` and
`statement` are read as SQL on every MCP tool, and the only exception is the `query` of
these exact (connector, tool) pairs:

| Connector | Tool | Why its `query` is not SQL |
|---|---|---|
| `gmail` | `search_threads` | Gmail thread search: the query is Gmail search syntax (`from:`, `has:`, `newer_than:`) |
| `google_drive` | `search_files` | Google Drive file search: the query is Drive query syntax (`title contains 'x'`) |
| `google_calendar` | `search_events` | Google Calendar event search: the query is free text |
| `slack` | `slack_search_public` | Slack message search: the query is Slack search syntax (`in:`, `from:`) |
| `slack` | `slack_search_public_and_private` | Slack message search: the query is Slack search syntax |
| `slack` | `slack_search_channels` | Slack channel search: the query is words in channel names |
| `slack` | `slack_search_users` | Slack user search: the query is words in names and profiles |
| `dropbox` | `search` | Dropbox file search: the query is words in file names and contents |

The tool must match the whole name after `mcp__<server>__`, ignoring case: one more
word, another verb, another spelling or a prefix (`search_threads_and_delete`,
`searchThreads`, `gmail_search_threads`) is a different tool. The server must be the
connector: its name, in lowercase, equals the connector's or ends in `_` and the
connector's (`Gmail`, `claude_ai_Gmail`). The same tool name on any other server
(`mcp__app__search_messages`, `mcp__backend__search_files`) has its query read as SQL.

**The server name is chosen by whoever configures the host**, not by the connector: a
local server someone names `gmail` gets Gmail's exception. The exception never applies
to a database tool (any tool on a database server, or one that runs a query) or when the
tool is also given an argument whose name contains `sql`, and it covers `query` only.
Other searches ask when their query is not plainly a read, documentation searches
included.

Why only exact pairs: earlier drafts of 0.2.12 told searches apart by pattern (a search
verb in the name, a mail or docs server, a `statement` that reads like a sentence, a key
that is a Redis or translation key), and every pattern let a write through; a list of
tool names alone let the same name on another server through. A pair is added only with
a reason, once the connector's tool is known to take search text.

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

Effects are `allow`, `ask` and `deny`. **A repository config can tighten a rule but never
loosen it**, whether you set the rule or it has its built-in effect: an agent that can write
to the repository, or a repository you cloned, cannot switch your protection off. To loosen
a rule, set it in `~/.atlasent/hooks.json`.
An invalid config blocks every checked action until you fix it, instead of silently
protecting nothing. Custom patterns are matched on a separate thread with a 2 s
deadline: a pattern that has not finished by then (some, such as `^(a|a)*$`, can take
longer than the hook is allowed) blocks the action and names the rule and its file,
instead of stalling the hook.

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
  seen. On a tool that is not a database tool, SQL under any argument other than
  `query`, `sql` or `statement` is not read, and nor is the `query` of the listed
  connector searches. In the other direction it asks often: a search not on the list (a
  documentation search, a listed tool on another server or on a database server), a
  ticket's problem statement ("User can log in"), a database tool that runs SQL kept
  elsewhere (Supabase's `run_notebook` always asks), a tool named only `query` on any
  server (the Claude Docs connector's `query`, whose arguments are not SQL, always asks),
  a tool whose name says `query` but which only reads results by id (Athena's
  `get_query_results`), and SQL whose comment
  contains an apostrophe in a comment syntax not every database shares (`select 1 # it's`
  for MySQL, `select 1 // it's` for Snowflake): the apostrophe opens a string in a
  database that does not read that comment, so the text is not plainly a read
  everywhere. And on a database tool, a plain read under an argument named like SQL
  passes even when real SQL sits under another argument (`execute_sql` with
  `query: 'select 1'` and `body: 'DROP TABLE x'`): that matters only for a server that
  runs SQL from an argument not named like SQL. The connector's own credential is the
  real boundary: a session that should only read production should hold a read-only
  connection.
- **It only sees Claude Code.** The same agent using the same credentials elsewhere is
  outside it.
- **Email coverage goes by tool and endpoint names.** A mail tool whose name does not say
  it sends (`email_customer`, or `forward` and `get_and_forward` on a server whose name
  does not say mail), a browser click on "Send", or a chat or SMS message is not seen. In
  the other direction, a read whose name has a send word after the read verb asks
  (Gmail's `list_send_as`, `check_send_quota`, `get_send_status`): the name alone
  cannot tell it from a tool that sends. A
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
