// Destructive-action rules for AI coding agents.
//
// This is a tripwire, not a sandbox. It reads the command an agent is ABOUT to run and
// flags the ones that destroy or ship things: deleting a production database, wiping a
// volume, force-pushing, `terraform destroy`, a production deploy. Everything else passes
// through untouched, because a gate that interrupts `ls` gets uninstalled.
//
// It cannot see through an agent that writes a script and runs the script, base64-decodes
// a payload, or uses credentials outside the agent. See README "What this does not do".

const EFFECTS = ['allow', 'ask', 'deny'];

// ---------------------------------------------------------------------------
// Minimal shell splitting. Good enough to find argv[0] and flags per segment;
// deliberately not a full POSIX parser. Anything it cannot split cleanly is still
// scanned by the whole-text rules below.
// ---------------------------------------------------------------------------
export function tokenize(command) {
  const segments = [];
  let tokens = [];
  let cur = '';
  let has = false;
  let quote = null;
  const push = () => { if (has) tokens.push(cur); cur = ''; has = false; };
  const end = () => { push(); if (tokens.length) segments.push(tokens); tokens = []; };
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (quote) {
      if (c === quote) { quote = null; continue; }
      if (c === '\\' && quote === '"' && i + 1 < command.length) { cur += command[++i]; continue; }
      cur += c; continue;
    }
    if (c === "'" || c === '"') { quote = c; has = true; continue; }
    if (c === '\\' && i + 1 < command.length) { cur += command[++i]; has = true; continue; }
    if (c === ';' || c === '\n' || c === '|' || c === '&' || c === '(' || c === ')' || c === '`') { end(); continue; }
    if (c === '$' && command[i + 1] === '(') { end(); i++; continue; }
    if (/\s/.test(c)) { push(); continue; }
    cur += c; has = true;
  }
  end();
  return segments;
}

// Strip wrappers that do not change what runs: sudo, env, nohup, time, VAR=value, etc.
const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'nice', 'ionice', 'command', 'builtin', 'exec', 'xargs', 'watch', 'timeout', 'stdbuf']);
const WRAPPER_VALUE_FLAGS = {
  sudo: ['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-U', '--user', '--group', '--host', '--prompt', '--chdir'],
  doas: ['-u', '-C'], env: ['-u', '-C', '-S', '--unset', '--chdir'], nice: ['-n', '--adjustment'],
  ionice: ['-c', '-n', '-p'], timeout: ['-s', '-k', '--signal', '--kill-after'], xargs: ['-I', '-n', '-P', '-L', '-d', '-E', '-s', '-a'],
  watch: ['-n', '--interval'], stdbuf: ['-i', '-o', '-e'],
};
export function unwrap(argv) {
  let a = argv.slice();
  for (let guard = 0; guard < 16 && a.length; guard++) {
    const head = a[0];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(head)) { a = a.slice(1); continue; }
    const base = head.split('/').pop();
    if (WRAPPERS.has(base)) {
      a = a.slice(1);
      // Drop the wrapper's own flags, the values of flags that take one, and a numeric
      // duration for `timeout`.
      const valued = WRAPPER_VALUE_FLAGS[base] ?? [];
      while (a.length && (a[0].startsWith('-') || (base === 'timeout' && /^\d/.test(a[0])))) {
        const takesValue = valued.includes(a[0]);
        a = a.slice(takesValue ? 2 : 1);
      }
      continue;
    }
    if (base === 'npx' || base === 'pnpx' || base === 'bunx') { a = a.slice(1).filter((x, i) => !(i === 0 && x === '-y')); continue; }
    break;
  }
  if (a.length) a[0] = a[0].split('/').pop();
  return a;
}

// `bash -c "..."`, `sh -c`, `zsh -c`, `eval "..."`: scan the inner command too.
function nested(argv) {
  const out = [];
  if (['bash', 'sh', 'zsh', 'dash', 'ksh'].includes(argv[0])) {
    const i = argv.findIndex((x, j) => j > 0 && /^-[a-z]*c[a-z]*$/.test(x));
    if (i !== -1 && argv[i + 1]) out.push(argv[i + 1]);
  }
  if (argv[0] === 'eval' && argv.length > 1) out.push(argv.slice(1).join(' '));
  return out;
}

export function segmentsOf(command, depth = 0) {
  const all = [];
  for (const seg of tokenize(command)) {
    const argv = unwrap(seg);
    if (!argv.length) continue;
    all.push(argv);
    if (depth < 3) for (const inner of nested(argv)) all.push(...segmentsOf(inner, depth + 1));
  }
  return all;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const shortFlags = argv => argv.filter(x => /^-[A-Za-z]+$/.test(x)).map(x => x.slice(1)).join('');
const hasFlag = (argv, ...names) => argv.some(x => names.includes(x) || names.some(n => n.startsWith('--') && x.startsWith(n + '=')));
// Options that take a SEPARATE value, per CLI. Without this, the value is read as the
// subcommand: `npm --workspace pkg publish` looked like `npm pkg`, and
// `kubectl --context prod delete ns x` looked like `kubectl prod`. The `--opt=value`
// form needs no entry. Long options common to many CLIs apply to every command except
// the few whose own flags would collide (rm's --dir is a boolean).
const COMMON_VALUE_OPTS = ['--context', '--profile', '--region', '--project', '--project-ref', '--kubeconfig', '--config', '--app', '--workspace',
  '--filter', '--repo', '--scope', '--token', '--cwd', '--prefix', '--stack', '--namespace', '--kube-context', '--subscription', '--account',
  '--host', '--service', '--environment', '--env', '--workdir', '--org', '--team', '--remote', '--file', '--project-name', '--env-file', '--log-level',
  '--output', '--endpoint-url', '--configuration', '--server', '--cluster', '--user', '--registry', '--dir'];
const VALUE_OPTS = {
  npm: ['-w', '-C'], pnpm: ['-w', '-C', '-F'], yarn: ['-w', '-C'], bun: ['-w', '-C'],
  kubectl: ['-n', '-s', '-l'], oc: ['-n', '-s', '-l'], k: ['-n', '-s', '-l'], helm: ['-n'],
  docker: ['-c', '-H', '-f', '-p', '-l'], podman: ['-c', '-H', '-f', '-p', '-l'], 'docker-compose': ['-f', '-p'],
  fly: ['-a', '-c', '-r'], flyctl: ['-a', '-c', '-r'], railway: ['-s', '-e'], vercel: ['-A', '-S', '-t'], vc: ['-A', '-S', '-t'],
  heroku: ['-a', '-r'], gh: ['-R'], pulumi: ['-s', '-C'], wrangler: ['-c', '-e'],
};
const NO_COMMON = new Set(['rm', 'dd', 'shred']);
const valueOpts = cmd => new Set([...(VALUE_OPTS[cmd] ?? []), ...(NO_COMMON.has(cmd) ? [] : COMMON_VALUE_OPTS)]);
const positional = argv => {
  const takes = valueOpts(argv[0]);
  const out = [];
  for (let i = 1; i < argv.length; i++) {
    const x = argv[i];
    if (x.startsWith('-')) { if (!x.includes('=') && takes.has(x)) i++; continue; }
    out.push(x);
  }
  return out;
};
const sub = (argv, n = 1) => positional(argv).slice(0, n).join(' ');

function rmInfo(argv) {
  if (argv[0] !== 'rm') return null;
  const s = shortFlags(argv);
  const recursive = /[rR]/.test(s) || hasFlag(argv, '--recursive');
  const force = /f/.test(s) || hasFlag(argv, '--force');
  return { recursive, force, targets: positional(argv) };
}
const ROOTISH = /^(\/|\/\*|~|~\/|~\/\*|\$HOME|\$HOME\/|\$HOME\/\*|\$\{HOME\}|\$\{HOME\}\/|\$\{HOME\}\/\*|\/(bin|boot|dev|etc|lib|lib64|opt|root|sbin|srv|usr|var|home|Users|System|Library)\/?\*?)$/;
const BROAD = /^(\.|\.\/|\.\.|\.\.\/.*|\*|\.\*|\.\/\*|\.git\/?|~\/.+|\$HOME\/.+|\$\{HOME\}\/.+|\/.+)$/;
const SAFE_ABS = /^\/(tmp|var\/tmp|private\/tmp)(\/|$)/;

// `find <dir> -delete` (or `-exec rm -r`) with no predicate narrowing what it matches is
// `rm -rf <dir>` in other words. With a filter (`-name '*.pyc' -delete`) it is routine
// cleanup and passes.
// A filter narrows the deletion only when the expression has no alternative branch:
// in `find / -name keep -o -delete` the -delete applies to everything NOT named keep.
const FIND_OR = new Set(['-o', '-or', ',']);
const FIND_FILTERS = /^-(i?name|i?path|i?wholename|i?regex|type|x?type|mtime|mmin|atime|amin|ctime|cmin|newer\w*|size|empty|user|group|perm|links|inum|samefile|prune|maxdepth)$/;
function findDeleteRoots(argv) {
  if (argv[0] !== 'find') return null;
  const destructive = argv.includes('-delete') || argv.some((x, i) => ['-exec', '-execdir', '-ok', '-okdir'].includes(x) && argv[i + 1] === 'rm');
  if (!destructive || (argv.some(x => FIND_FILTERS.test(x)) && !argv.some(x => FIND_OR.has(x)))) return null;
  // Leading options (-H, -L, -P, -O<level>, -D <debugopts>) come before the start paths.
  let i = 1;
  while (i < argv.length && /^-([HLP]|O\d*|D)$/.test(argv[i])) i += argv[i] === '-D' ? 2 : 1;
  const roots = [];
  for (; i < argv.length && !argv[i].startsWith('-') && argv[i] !== '(' && argv[i] !== '!'; i++) roots.push(argv[i]);
  return roots.length ? roots : ['.'];
}

const git = (argv, ...subs) => argv[0] === 'git' && subs.includes(gitSub(argv));
function gitSub(argv) {
  // Skip git's global options such as `-C dir` and `-c k=v`.
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === '-C' || argv[i] === '-c' || argv[i] === '--git-dir' || argv[i] === '--work-tree') { i++; continue; }
    if (argv[i].startsWith('-')) continue;
    return argv[i];
  }
  return '';
}

const MCP_DESTRUCTIVE = /(^|[_\-.])(delete|drop|destroy|remove|truncate|purge|terminate|wipe|reset|erase|revoke|deploy|publish|release|rollback|force)([_\-.]|s?$)/i;
// Tools that only read (`list_releases`, `get_deployment`) are not destructive whatever
// noun follows the verb.
const MCP_READ_VERB = /^(list|get|read|search|describe|fetch|view|show|query|find|count|check|preview|diff|dry[_-]?run)([_\-.]|$)/i;
// A read verb first excuses a name, as written (`list_releases`), with two exceptions:
// - a word after the read verb deletes, shares or sends (`get_delete_file`,
//   `get_n_delete`, `fetch_with_delete`, `get_send_status`), with or without a join word;
// - the name joins a second action to the read (`get_or_delete_file`,
//   `fetch_and_share_file`, `get_email_and_send`) and the rule matches the whole name
//   after the read verb, so a word before the join (`email`) still counts. Each rule
//   reads every joined part itself (a send in any part sends, a sharing verb and what
//   it shares may sit in different parts).
// Only a name as written gets the excuse: a camelCase name (`listReleases`) does not, since
// an acronym runs into a join word (`getURLAndPublish`), and neither does a name with any
// character outside ASCII, where a look-alike letter hides a join word (`get_ɑnd_publish`).
const JOIN_WORD = new Set(['and', 'or', 'then', 'plus']);
const NON_ASCII = /[\u0080-\uffff]/;
const readVerbFirst = tool => !NON_ASCII.test(tool) && MCP_READ_VERB.test(tool);
const READ_STOP_DESTROY = new Set(['delete', 'drop', 'destroy', 'remove', 'truncate', 'purge', 'wipe', 'erase', 'terminate', 'revoke']);
const readStopWord = x => READ_STOP_DESTROY.has(x) || SHARE_VERB.has(x) || MAIL_SEND_WORD.has(x);
function onlyReads(server, tool, rule) {
  if (!readVerbFirst(tool)) return false;
  const w = nameWords(tool);
  if (w.slice(1).some(readStopWord)) return false;
  return !w.some(x => JOIN_WORD.has(x)) || !rule(`mcp__${server}__${w.slice(1).join('_')}`);
}
// The name is matched as written and split into words, so camelCase names (`deleteFile`,
// `getAndDeleteFile`) match too.
function mcpDestructive(name) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return !!m && !onlyReads(m[1], m[2], mcpDestructive)
    && (MCP_DESTRUCTIVE.test(m[2]) || MCP_DESTRUCTIVE.test(nameWords(m[2]).join('_')));
}
const CONFIG_PATH = /(^|[\/\\])(\.atlasent[\/\\](hooks|credentials|pending)\.json|\.claude[\/\\]settings(\.local)?\.json|\.cursor[\/\\]hooks\.json)$/;

// Email leaves the account. An agent told to "draft this, do not send" that holds a raw
// send tool can send anyway, repeatedly, and at 11:30 PM; a sent message cannot be
// recalled. MCP tool names are split into lowercase words (snake, kebab, dotted and
// camelCase), so `sendEmail`, `send_email` and `messages.send` read the same.
const nameWords = s => s.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
// The server is a mail service, so its plain `send_message` or `reply` sends email.
const MAIL_SERVER_WORD = w => w.includes('mail') || ['outlook', 'smtp', 'sendgrid', 'postmark', 'resend', 'sparkpost', 'mandrill', 'ses', 'sesv2'].includes(w);
// The tool name itself says email, whatever server it is on (`gmail_send`, `send_mail`).
const MAIL_TOOL_WORD = w => w.includes('mail') || ['outlook', 'smtp'].includes(w);
const MAIL_SEND_WORD = new Set(['send', 'reply', 'replyall', 'forward', 'fwd', 'resend']);
// Settings that make mail leave on its own later: auto-forwarding, an auto-reply.
const MAIL_AUTO_WORD = new Set(['forwarding', 'autoforward', 'autoforwarding', 'vacation', 'autoreply', 'autoresponder', 'responder']);
// Undoing or cancelling a send stops mail; it does not send any.
const MAIL_UNDO_WORD = new Set(['undo', 'cancel', 'unschedule', 'unsend']);
// Whether one action sends: an undo first sends nothing (`cancel_scheduled_send`), and
// writing or editing a draft sends nothing (`create_draft`, `draft_reply`) while sending
// one does (`send_draft`, `drafts.send`).
function mailActionSends(words) {
  if (!words.length || MAIL_UNDO_WORD.has(words[0])) return false;
  if (words.some(w => w === 'draft' || w === 'drafts')) return words.includes('send');
  return words.some(w => MAIL_SEND_WORD.has(w) || MAIL_AUTO_WORD.has(w));
}
// The parts of a name between join words: `get_draft_and_forward` is `get_draft` and
// `forward`.
function joinedParts(words) {
  const parts = [[]];
  for (const w of words) if (JOIN_WORD.has(w)) parts.push([]); else parts[parts.length - 1].push(w);
  return parts.filter(p => p.length);
}
// A name that joins actions sends if any of them sends, so a draft or an undo in one part
// (`get_draft_and_forward`, `cancel_and_send`) does not excuse another. The whole name is
// read as one action too, so a later undo (`get_thread_and_cancel_send`) excuses
// nothing that asked before.
function mailSendTool(name) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  if (!m || onlyReads(m[1], m[2], mailSendTool)) return false;
  const words = nameWords(m[2]);
  const mail = nameWords(m[1]).some(MAIL_SERVER_WORD) || words.some(MAIL_TOOL_WORD);
  return mail && (mailActionSends(words) || joinedParts(words).some(mailActionSends));
}

// ---------------------------------------------------------------------------
// Hosted databases, secrets and sharing through MCP tools.
//
// A database MCP tool runs SQL against a hosted project, which is often production.
// The destructive SQL rule only sees statements that DESTROY data, but the statements a
// manipulated agent actually needs are quieter: `UPDATE api_keys SET scopes = ...`,
// `INSERT INTO` a policy table, `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`. None of
// those destroys anything, and every one changes who is allowed to do what. So a write
// sent through a database tool waits for a person, and only a statement that is plainly
// a read passes. Listing the reads is short; listing the writes misses shapes.
// ---------------------------------------------------------------------------

// Reading SQL means knowing where its strings and comments are, and databases disagree.
// Text one database treats as a comment, another runs: MySQL ends a comment at `#` and
// only takes `--` as one when a space follows, Postgres nests `/* */` and ends `--` at a
// carriage return, MySQL runs `/*! ... */`, Postgres quotes a string with `$tag$` where
// MySQL reads `$tag$` as a name, SQL Server and SQLite quote names with [brackets], and
// Snowflake starts a comment with `//`. Guessing one dialect hides what another runs, and
// reading every quote as code does not help either, because a quote mark that the
// database ignores then starts a string that hides the next statement. So the text is
// read the way each of these dialects reads it, and it is plainly a read only if it is one
// under every reading. Wherever a reading could still disagree with a real database (a
// backslash inside quotes, an unterminated quote or comment, Postgres `U&` escapes, Oracle
// `q'` quotes), the statement is reported as uncertain rather than guessed.
const SQL_DIALECTS = [
  { name: 'postgres', nest: true, dollar: 'tagged', lineEnd: '[\\n\\r]' },
  { name: 'mysql', hash: true, dashSpace: true, exec: true },
  { name: 'sqlserver', nest: true, bracket: 'doubled' },
  { name: 'sqlite', bracket: 'first' },
  { name: 'snowflake', slash: true, dollar: 'plain' },
  { name: 'bigquery', hash: true, triple: true },
  { name: 'ansi' },
];
// A name may continue with any of these; Postgres also allows any non-ASCII letter.
const SQL_NAME_CHAR = /[A-Za-z0-9_$\u0080-\uffff]/;
const DOLLAR_TAGGED = /\$([A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*)?\$/y;
// A quoted name, as the checks for functions, schemas and the vault see it: its own text,
// unquoted, lowercased, one word (`"my fn"` is one name, as SQL reads it).
const nameOf = s => { const w = s.toLowerCase().replace(/[^a-z0-9_$]/g, '_'); return /^[a-z_]/.test(w) ? w : '_' + w; };

// Reads `sql` as dialect `d`. `code` has strings and comments removed and every quoted
// name replaced by a placeholder, because a quoted name is never a keyword (`"update"` is a
// column). `names` is the same text with each quoted name written out, because a quoted
// name is still the function or table it names (`"vault"."decrypted_secrets"`).
function lexSql(sql, d) {
  let code = '';
  let names = '';
  const out = (c, n = c) => { code += c; names += n; };
  const nameBefore = i => i > 0 && SQL_NAME_CHAR.test(sql[i - 1]);
  const UNCERTAIN = { uncertain: true };
  // The end of a quoted run that doubles its closing mark to escape it. A backslash inside
  // escapes in some dialects and not others; -1 when unterminated.
  const quoted = (from, close, doubled = true, backslash = true) => {
    for (let j = from; j < sql.length; j++) {
      if (backslash && sql[j] === '\\') return -2;
      if (sql[j] === close) { if (doubled && sql[j + 1] === close) { j++; continue; } return j; }
    }
    return -1;
  };
  const lineEnd = new RegExp(d.lineEnd ?? '\n', 'g');
  let inExec = false;
  for (let i = 0; i < sql.length;) {
    const c = sql[i];
    const n = sql[i + 1];
    // Postgres U&"..." and U&'...' spell names and strings with escapes; Oracle q'[...]'
    // picks its own closing mark. Neither is read here.
    if (!nameBefore(i) && (((c === 'u' || c === 'U') && n === '&' && (sql[i + 2] === '"' || sql[i + 2] === "'"))
      || ((c === 'q' || c === 'Q') && n === "'") || ((c === 'n' || c === 'N') && (n === 'q' || n === 'Q') && sql[i + 2] === "'"))) return UNCERTAIN;
    // MySQL takes `--` as a comment only before an ASCII space or control character;
    // anything else after it, a non-ASCII space included, is read as code, which shows more.
    const lineComment = (c === '-' && n === '-' && (!d.dashSpace || i + 2 >= sql.length || sql.charCodeAt(i + 2) <= 32))
      || (d.hash && c === '#') || (d.slash && c === '/' && n === '/');
    if (lineComment) {
      lineEnd.lastIndex = i;
      const e = lineEnd.exec(sql);
      i = e ? e.index : sql.length; out(' '); continue;
    }
    if (inExec && c === '*' && n === '/') { inExec = false; i += 2; out(' '); continue; }
    if (c === '/' && n === '*') {
      // MySQL and MariaDB run what is inside /*! ... */ and /*M! ... */, after an optional
      // version number.
      if (d.exec && (sql[i + 2] === '!' || (sql[i + 2] === 'M' && sql[i + 3] === '!'))) {
        if (inExec) return UNCERTAIN;
        i += sql[i + 2] === '!' ? 3 : 4;
        while (/[0-9]/.test(sql[i] ?? '')) i++;
        inExec = true; out(' '); continue;
      }
      let depth = 1;
      let j = i + 2;
      while (j < sql.length && depth > 0) {
        if (d.nest && sql[j] === '/' && sql[j + 1] === '*') { depth++; j += 2; continue; }
        if (sql[j] === '*' && sql[j + 1] === '/') { depth--; j += 2; continue; }
        j++;
      }
      if (depth > 0) return UNCERTAIN;
      i = j; out(' '); continue;
    }
    if (d.triple && (c === "'" || c === '"') && n === c && sql[i + 2] === c) {
      const e = sql.indexOf(c.repeat(3), i + 3);
      if (e === -1 || sql.slice(i + 3, e).includes('\\')) return UNCERTAIN;
      i = e + 3; out(" '' "); continue;
    }
    if (c === "'" || (d.triple && c === '"')) {
      const e = quoted(i + 1, c, !d.triple);
      if (e < 0) return UNCERTAIN;
      i = e + 1; out(" '' "); continue;
    }
    if (c === '"' || c === '`') {
      const e = quoted(i + 1, c);
      if (e < 0) return UNCERTAIN;
      out(' ident ', ` ${nameOf(sql.slice(i + 1, e).split(c + c).join(c))} `); i = e + 1; continue;
    }
    if (c === '[' && d.bracket) {
      // SQL Server doubles `]]` to escape it; SQLite ends the name at the first `]`.
      // Neither escapes with a backslash.
      const e = d.bracket === 'first' ? sql.indexOf(']', i + 1) : quoted(i + 1, ']', true, false);
      if (e < 0) return UNCERTAIN;
      const raw = sql.slice(i + 1, e);
      out(' ident ', ` ${nameOf(d.bracket === 'first' ? raw : raw.split(']]').join(']'))} `); i = e + 1; continue;
    }
    // A dollar quote only starts a token: `x$a$` is a name in Postgres, and so is `$a$` in
    // MySQL, which the MySQL reading sees.
    if (c === '$' && d.dollar && !nameBefore(i)) {
      DOLLAR_TAGGED.lastIndex = i;
      const m = d.dollar === 'tagged' ? DOLLAR_TAGGED.exec(sql) : (n === '$' ? ['$$'] : null);
      if (m) {
        const e = sql.indexOf(m[0], i + m[0].length);
        if (e === -1) return UNCERTAIN;
        i = e + m[0].length; out(" '' "); continue;
      }
    }
    out(c); i++;
  }
  if (inExec) return UNCERTAIN;
  return { code, names, uncertain: false };
}

const SQL_READ_START = /^\(*\s*(select|with|show|table|values|explain|describe|desc)\b/i;
// Statements and clauses that change data, schema, privileges, settings or session state.
// `replace(...)`, `end` and `comment` are ordinary in a read, so only their writing forms
// are listed.
const SQL_WRITE_WORD = /\b(insert|update|delete|merge|upsert|alter|create|drop|grant|revoke|truncate|copy|call|do|set|reset|lock|vacuum|analyze|reindex|cluster|refresh|notify|listen|unlisten|prepare|execute|deallocate|discard|declare|begin|commit|rollback|abort|savepoint|checkpoint|reassign|into|security|replace\s+into|comment\s+on|load\s+data|import\s+foreign)\b/i;
// Functions a SELECT can call that act rather than read: run other SQL, change
// settings, stop sessions, reach the network or the server's files, or read the vault.
// The pgsql-http extension's main function is a bare `http(...)`, and MySQL reads a
// server file with `load_file(...)`.
const SQL_ACTING_FN = /\b(set_config|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_promote|pg_create_\w+|pg_drop_\w+|pg_replication_\w+|pg_logical_\w+|pg_(try_)?advisory\w*|pg_notify|pg_read_file|pg_read_binary_file|pg_ls_\w+|pg_stat_file|pg_file_\w+|lo_\w+|load_file|dblink\w*|nextval|setval|query_to_xml\w*|cursor_to_xml\w*|http|http_\w+|sleep|benchmark)\s*\(/i;
// A schema-qualified call (`net.http_post(...)`, `vault.create_secret(...)`,
// `public.revoke_key(...)`) is usually an RPC, and an RPC can write. Catalog reads pass.
// A schema name may start at the start of a run of name characters or after any `$` in
// it. Matching that with one regular expression took time quadratic in the length of a
// run like `a$a$a$...`, long enough to outlast the hook's timeout, so each whole run is
// found once and the places a schema name may start in it are checked here.
const SQL_QUALIFIED_CALL = /(?<![A-Za-z0-9_$])([A-Za-z0-9_$]+)\s*\.\s*[A-Za-z_][A-Za-z0-9_$]*\s*\(/g;
const SQL_CATALOG_AT = /(pg_catalog|information_schema)(?![A-Za-z0-9_])/y;
function sqlQualifiedCall(text) {
  for (const m of text.matchAll(SQL_QUALIFIED_CALL)) {
    const run = m[1];
    for (let i = 0; i < run.length; i++) {
      if ((i > 0 && run[i - 1] !== '$') || !/[A-Za-z_]/.test(run[i])) continue;
      SQL_CATALOG_AT.lastIndex = i;
      if (!SQL_CATALOG_AT.test(run)) return true;
    }
  }
  return false;
}
// Reading the vault puts secrets into the agent's context, from where any later tool
// call can carry them out.
const SQL_SECRET_READ = /\b(vault\s*\.|decrypted_secrets\b)/i;

export function sqlIsPlainRead(sql) {
  const text = String(sql ?? '');
  return legacyPlainRead(text) && SQL_DIALECTS.every(d => {
    const { code, names, uncertain } = lexSql(text, d);
    if (uncertain) return false;
    // A placeholder or a written-out name never holds a `;`, so both split alike.
    const named = names.split(';');
    return code.split(';').every((s, k) => {
      const statement = s.trim();
      if (!statement) return true;
      return SQL_READ_START.test(statement) && !SQL_WRITE_WORD.test(statement)
        && !SQL_ACTING_FN.test(named[k]) && !sqlQualifiedCall(named[k]) && !SQL_SECRET_READ.test(named[k]);
    });
  });
}

// The reading 0.2.11 used, kept as one more reading that must agree. It is looser than
// the dialect readings in most places (it never sees a quoted name), but where it reads
// a statement as a write (`$$` straight after a non-ASCII letter, MySQL `/*!` or `#`
// text no dialect reading runs), passing it would let through something 0.2.11 stopped.
function legacyPlainRead(sql) {
  let text = '';
  let uncertain = false;
  const ident = c => /[A-Za-z0-9_$]/.test(c ?? '');
  for (let i = 0; i < sql.length;) {
    const c = sql[i];
    const n = sql[i + 1];
    if (c === '-' && n === '-') { const e = sql.indexOf('\n', i); i = e === -1 ? sql.length : e; text += ' '; continue; }
    if (c === '/' && n === '*' && sql[i + 2] !== '!') { const e = sql.indexOf('*/', i + 2); i = e === -1 ? sql.length : e + 2; text += ' '; continue; }
    if (c === "'") {
      let j = i + 1;
      for (; j < sql.length; j++) {
        if (sql[j] === '\\') uncertain = true;
        if (sql[j] === "'") { if (sql[j + 1] === "'") { j++; continue; } break; }
      }
      i = j + 1; text += " '' "; continue;
    }
    if (c === '"' || c === '`') { const e = sql.indexOf(c, i + 1); i = e === -1 ? sql.length : e + 1; text += ' ident '; continue; }
    if (c === '$' && !ident(sql[i - 1])) {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) { const e = sql.indexOf(m[0], i + m[0].length); i = e === -1 ? sql.length : e + m[0].length; text += " '' "; continue; }
    }
    text += c; i++;
  }
  if (uncertain) return false;
  return text.split(';').map(s => s.trim()).filter(Boolean).every(s => SQL_READ_START.test(s) && !SQL_WRITE_WORD.test(s)
    && !SQL_ACTING_FN.test(s) && !sqlQualifiedCall(s) && !SQL_SECRET_READ.test(s));
}

// The SQL text rules below are tests on text. `re(r)` is a regular expression that
// finds what it looks for in one pass. `after(a, b)` is `a`, then `b` later in the same
// statement: what `a[^;]*b` would match, but in time linear in the text. One expression
// with `[^;]*` in it tried every `a` in a long statement against the rest of it, so a
// statement repeating `alter table` took longer than the hook is given. Only the first
// `a` of a statement needs trying: whatever follows a later one follows the first too.
// `b` may itself be a test.
const re = r => t => r.test(t);
const after = (a, b) => t => t.split(';').some(s => {
  const m = a.exec(s);
  if (!m) return false;
  const rest = s.slice(m.index + m[0].length);
  return typeof b === 'function' ? b(rest) : b.test(rest);
});

// SQL that drops or empties data.
const SQL_DESTROY = [
  re(/\bdrop\s+(database|schema|table|materialized\s+view|view|index|role|user|owned|extension|function|type|policy|trigger)\b/i),
  re(/\btruncate\s+(table\s+)?[\w."`\[]/i),
  re(/\bdelete\s+from\s+[\w."`\[\]]+\s*(;|$|["'`)]|\s+(returning|limit)\b)/im),
  after(/\balter\s+table\b/i, /\bdrop\s+(column|constraint)\b/i),
];

// SQL that switches off the database's own protections. None of it destroys data, so
// the destructive rule never saw it, and each is a single statement an agent can be
// talked into while "fixing a permission error". Run anywhere: psql, a heredoc, or an
// MCP database tool.
const SQL_WEAKEN = [
  after(/\balter\s+table\b/i, /\b(disable|no\s+force)\s+row\s+level\s+security\b/i),
  after(/\balter\s+table\b/i, /\bdisable\s+trigger\b/i),
  // Turns off ordinary triggers for the session, including immutability and audit
  // triggers that keep published records from being edited: `SET ... = replica`,
  // `set_config('session_replication_role', 'replica', ...)` or `-c
  // session_replication_role=replica` in PGOPTIONS.
  re(/\bsession_replication_role\s*(=|\bto\b|,)\s*'?replica\b/i),
  // Supabase exposes the `anon` and `authenticated` roles straight to the internet. They
  // may come anywhere in the list of roles after TO (or TO GROUP).
  after(/\bgrant\b/i, after(/\b(?=to\b)/i, /(\bto\s+(group\s+)?|,\s*)(public|anon|authenticated)\b/i)),
  after(/\b(create|alter)\s+(role|user)\b/i, /\b(superuser|bypassrls)\b/i),
  after(/\balter\s+default\s+privileges\b/i, /\bgrant\b/i),
  // A policy whose condition is plainly always true: `true`, `not false`, or a value
  // compared with itself (`1=1`, `'a'='a'`), in any parentheses, cast to boolean or not.
  // Any other condition passes; whether it is too broad cannot be read from the text.
  after(/\b(create|alter)\s+policy\b/i,
    /\b(using|with\s+check)\s*(\(\s*)+(true|not\s+false|(?<same>\w+)\s*=\s*\k<same>\b)(\s*::\s*bool(ean)?)?\s*(\)|\bor\b)/i),
];

// The SQL rules read raw text, because in a shell command the SQL sits inside shell
// quotes. Postgres also lets a comment stand between two words (`ALTER/**/TABLE`) and a
// name or a value be quoted (`TO "anon"`, `= "replica"`), which raw text hides. So each
// is also matched with block comments, then line comments too, taken out, and with every
// quote mark and backslash made a space. These are tried as well as the raw text, never
// instead of it: taking text out can only add a match. (A line comment cannot be told
// from a shell option such as `--command`, which is why there are two forms.)
function stripBlockComments(t) {
  let out = '';
  let i = 0;
  for (;;) {
    const s = t.indexOf('/*', i);
    const e = s === -1 ? -1 : t.indexOf('*/', s + 2);
    if (e === -1) return out + t.slice(i);
    out += t.slice(i, s) + ' ';
    i = e + 2;
  }
}
function sqlTextForms(t) {
  const noBlock = stripBlockComments(t).replace(/["'`\\]/g, ' ');
  return [t, noBlock, noBlock.replace(/--[^\n\r]*/g, ' ')];
}
const sqlTextMatches = (t, tests) => sqlTextForms(t).some(f => tests.some(test => test(f)));

// Words that say a server or a tool is a database. Any word containing `sql` does too
// (`mssql`, `libsql`, `cloudsql`, `execute_sql`), and so does any word ending in `db`
// (`mydb`, `duckdb`, `surrealdb`).
const DB_WORD = new Set(['supabase', 'neon', 'neondb', 'planetscale', 'postgres', 'postgresql', 'pg', 'mysql', 'mariadb', 'sqlite', 'turso', 'xata',
  'cockroach', 'cockroachdb', 'db', 'database', 'databases', 'sql', 'bigquery', 'snowflake', 'clickhouse', 'mongo', 'mongodb', 'redis', 'upstash',
  'dynamodb', 'd1', 'prisma', 'convex', 'firestore', 'firebase',
  'duckdb', 'motherduck', 'redshift', 'athena', 'trino', 'presto', 'databricks', 'spanner', 'alloydb', 'timescale', 'timescaledb', 'tidb',
  'singlestore', 'yugabyte', 'yugabytedb', 'cassandra', 'scylla', 'scylladb', 'cosmosdb', 'influxdb', 'questdb', 'surrealdb', 'couchdb',
  'couchbase', 'arangodb', 'neo4j', 'cypher', 'memgraph', 'hasura', 'postgrest', 'pglite', 'dolt', 'materialize', 'risingwave', 'starrocks',
  'teradata', 'vertica', 'firebolt', 'greenplum', 'citus', 'rds', 'warehouse']);
const MIGRATION_WORD = new Set(['migrate', 'migration', 'migrations']);
const dbWord = w => DB_WORD.has(w) || w.includes('sql') || w.endsWith('db');
// A tool that runs a query is a database tool on any server (`run_saved_query`), and so is
// a tool named only `query` or `execute`, in any case. (A tool named `sql` already is one:
// any word containing `sql` means a database.)
const RUN_WORD = new Set(['run', 'execute', 'exec']);
const DATABASE_TOOL_NAME = new Set(['query', 'execute']);
function databaseTool(server, tool) {
  const words = nameWords(tool);
  return DATABASE_TOOL_NAME.has(tool.toLowerCase())
    || nameWords(server).some(dbWord) || words.some(w => dbWord(w) || MIGRATION_WORD.has(w))
    || (words.some(w => RUN_WORD.has(w)) && words.some(w => w === 'query' || w === 'queries'));
}
// What changes a hosted database project rather than reading it: applying a migration,
// pausing or restoring the project, merging or promoting a branch into production.
const DB_CHANGE_WORD = new Set(['apply', 'migrate', 'migration', 'pause', 'restore', 'merge', 'rebase', 'promote', 'failover', 'upgrade', 'import']);

// Stores that are not written with SQL. A write to one is in the tool's name
// (`update-many`, `put_item`, `hset`, `atlas-create-db-user`) or in an aggregation stage
// that writes its result (`$out`, `$merge`), not in a statement the SQL reader can see.
// The store is named by the server or by a word in the tool's name (`dynamodb_put_item`
// on a general AWS server). Atlas is MongoDB's hosted service.
const DOC_STORE_WORD = new Set(['mongo', 'mongodb', 'mongosh', 'atlas', 'redis', 'valkey', 'keydb', 'upstash', 'memcached', 'dynamodb', 'dynamo',
  'firestore', 'firebase', 'datastore', 'cosmos', 'cosmosdb', 'couchdb', 'couchbase', 'cassandra', 'scylla', 'scylladb', 'convex', 'arangodb', 'bigtable']);
// What writes to one of them: these verbs, and the one-word Redis commands that write.
// Reads (`find`, `aggregate`, `get`, `hgetall`, `scan`, `list`, `describe`) name none.
const DOC_STORE_WRITE_WORD = new Set(['insert', 'update', 'upsert', 'replace', 'delete', 'remove', 'drop', 'rename', 'set', 'put', 'add', 'create',
  'write', 'save', 'store', 'patch', 'modify', 'merge', 'expire', 'persist', 'move', 'copy', 'restore', 'import', 'load', 'append', 'push', 'pop',
  'increment', 'decrement', 'clear', 'flush', 'truncate', 'purge', 'reset', 'grant', 'revoke', 'enable', 'disable', 'apply', 'migrate', 'evict',
  'invalidate', 'eval', 'evalsha', 'fcall', 'del', 'unlink', 'getdel', 'getex', 'getset', 'setex', 'psetex', 'setnx', 'setrange', 'setbit', 'mset',
  'msetnx', 'incr', 'incrby', 'incrbyfloat', 'decr', 'decrby', 'hset', 'hsetnx', 'hmset', 'hdel', 'hincrby', 'hincrbyfloat', 'lset', 'lrem', 'ltrim',
  'linsert', 'lpush', 'rpush', 'lpushx', 'rpushx', 'lpop', 'rpop', 'rpoplpush', 'lmove', 'blpop', 'brpop', 'blmove', 'sadd', 'srem', 'smove', 'spop',
  'zadd', 'zrem', 'zincrby', 'zpopmin', 'zpopmax', 'zremrangebyscore', 'zremrangebyrank', 'zremrangebylex', 'xadd', 'xdel', 'xtrim', 'pexpire',
  'expireat', 'pexpireat', 'flushall', 'flushdb', 'renamenx', 'pfadd', 'pfmerge', 'geoadd', 'setuser', 'deluser']);
const docStore = (server, words) => nameWords(server).concat(words).some(w => DOC_STORE_WORD.has(w));
// A MongoDB aggregation stage that writes, as a key at any depth or inside a string (a
// pipeline sent as text).
const MONGO_WRITE_STAGE_KEY = /^\$(out|merge)$/;
const MONGO_WRITE_STAGE_TEXT = /\$(out|merge)\b["']?\s*:/;
function writesAggregate(input) {
  const stack = [input];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === 'string') { if (MONGO_WRITE_STAGE_TEXT.test(v)) return true; }
    else if (Array.isArray(v)) for (const x of v) stack.push(x);
    else if (v !== null && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) { if (MONGO_WRITE_STAGE_KEY.test(k)) return true; stack.push(x); }
    }
  }
  return false;
}

// `query`, `sql` and `statement` are read as SQL on every tool. Which tools hold SQL
// cannot be told from their names (the reference Postgres server's tool is just `query`,
// and people name servers and tools what they like), and every attempt to tell searches
// apart by pattern let a write through. So the only exception is this list of exact
// (connector, tool) pairs, for the search tools of real connectors whose `query` is
// search text in the provider's own syntax. The tool must match exactly, without regard
// to case. The server must be the connector: its lowercase name equals the connector's
// or ends in `_` and the connector's (`claude_ai_Gmail`). Whoever configures the host
// chooses the server name, so this trusts that configuration. The exception never
// applies to a database tool (which includes every tool on a database server: its
// arguments are read by the database reader below before the list is looked at) or when
// the tool is also given an argument whose name contains `sql`, and it covers `query`
// only.
const SEARCH_QUERY_TOOL = [
  ['gmail', 'search_threads', 'Gmail thread search: the query is Gmail search syntax (from:, has:, newer_than:)'],
  ['google_drive', 'search_files', 'Google Drive file search: the query is Drive query syntax (title contains \'x\')'],
  ['google_calendar', 'search_events', 'Google Calendar event search: the query is free text'],
  ['slack', 'slack_search_public', 'Slack message search: the query is Slack search syntax (in:, from:)'],
  ['slack', 'slack_search_public_and_private', 'Slack message search: the query is Slack search syntax (in:, from:)'],
  ['slack', 'slack_search_channels', 'Slack channel search: the query is words in channel names'],
  ['slack', 'slack_search_users', 'Slack user search: the query is words in names and profiles'],
  ['dropbox', 'search', 'Dropbox file search: the query is words in file names and contents'],
];
export const SEARCH_QUERY_TOOLS = SEARCH_QUERY_TOOL.map(([server, tool]) => [server, tool]);
const toolParts = name => { const m = /^mcp__(.+?)__(.+)$/.exec(name); return m ? [m[1], m[2]] : ['', name]; };
function searchQueryOnly(server, tool, input) {
  const s = server.toLowerCase(), t = tool.toLowerCase();
  return SEARCH_QUERY_TOOL.some(([cs, ct]) => t === ct && (s === cs || s.endsWith(`_${cs}`)))
    && !Object.keys(input).some(k => k.toLowerCase().includes('sql'));
}
const SQL_INPUT_KEYS = new Set(['query', 'sql', 'statement']);
// On a database tool, SQL is read under any argument whose name says it holds SQL
// (`sqlStatements`, `sql_query`, `queries`), at any depth (`params.sql`), and every
// string below such an argument counts, in lists and objects too.
const SQL_KEY = /sql|quer(y|ies)|statement/i;
function sqlInDatabaseInput(input, isSqlRoot = false) {
  const out = [];
  const stack = [[input, isSqlRoot]];
  while (stack.length) {
    const [v, isSql] = stack.pop();
    if (typeof v === 'string') { if (isSql) out.push(v); }
    else if (Array.isArray(v)) for (let i = v.length - 1; i >= 0; i--) stack.push([v[i], isSql]);
    else if (v !== null && typeof v === 'object') {
      const keys = Object.keys(v);
      for (let i = keys.length - 1; i >= 0; i--) stack.push([v[keys[i]], isSql || SQL_KEY.test(keys[i])]);
    }
  }
  return out;
}
// On any other tool, `query`, `sql` and `statement` (in any case) are read as SQL, and so
// is every string below one, in lists and objects too (node-postgres takes
// `{ text, values }`).
function sqlInputOf(name, input) {
  if (input === null || typeof input !== 'object') return [];
  const [server, tool] = toolParts(String(name ?? ''));
  if (server !== '' && databaseTool(server, tool)) return sqlInDatabaseInput(input);
  const search = searchQueryOnly(server, tool, input);
  const out = [];
  for (const k of Object.keys(input)) {
    const key = k.toLowerCase();
    if (!SQL_INPUT_KEYS.has(key) || (key === 'query' && search)) continue;
    for (const q of sqlInDatabaseInput(input[k], true)) out.push(q);
  }
  return out;
}
// A database tool whose name says it runs SQL (`query`, `run_sql`, `execute_sql`,
// `run_sql_transaction`, `run_notebook`) but whose SQL the reader cannot find in its
// arguments may run anything, so it asks.
const runsSql = words => words.some(w => RUN_WORD.has(w) || w === 'query' || w === 'transaction' || w === 'transactions');
// A name that starts with a read verb only looks, unless a verb that changes something
// appears anywhere in it: `get_or_apply_migration`, `fetch_and_rotate_token`.
const DB_CHANGE_VERB = new Set([...DB_CHANGE_WORD].filter(w => w !== 'migration'));
function mcpDbWrite(name, input) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  if (!m) return false;
  const sql = sqlInputOf(name, input);
  if (sql.some(q => !sqlIsPlainRead(q))) return true;
  const words = nameWords(m[2]);
  if (sql.length === 0 && databaseTool(m[1], m[2]) && runsSql(words)) return true;
  // A write word anywhere in the name of a tool on a store that is not written with SQL
  // counts, after a read verb too (`find-one-and-update`).
  const store = docStore(m[1], words);
  if (store && words.some(w => DOC_STORE_WRITE_WORD.has(w))) return true;
  if ((store || databaseTool(m[1], m[2])) && writesAggregate(input)) return true;
  if (readVerbFirst(m[2]) && !words.some(w => WRITE_VERB.has(w) || DB_CHANGE_VERB.has(w))) return false;
  return databaseTool(m[1], m[2]) && words.some(w => DB_CHANGE_WORD.has(w));
}

// Setting a secret, a key, a token or an environment variable replaces a credential the
// system will trust: a webhook secret the attacker knows, a key that points elsewhere.
// These nouns, and one-word compounds ending in them (`adminpassword`, `webhooksecret`,
// `deploykey`), are a credential whatever else the name says: a Redis key or a design
// token asks too. `bypass` is a deployment-protection bypass secret.
const SECRET_NOUN = new Set(['secret', 'secrets', 'credential', 'credentials', 'password', 'passwords', 'passphrase', 'dotenv', 'envvar', 'envvars',
  'apikey', 'apikeys', 'accesstoken', 'accesstokens', 'authtoken', 'authtokens', 'privatekey', 'sshkey', 'sshkeys', 'clientsecret', 'bypass',
  'key', 'keys', 'token', 'tokens', 'env', 'envs', 'environment', 'environments', 'vars', 'variables']);
const SECRET_NOUN_END = /.(secret|secrets|credential|credentials|password|passwords|key|keys|token|tokens)$/;
const CREDENTIAL_CONTEXT = new Set(['api', 'access', 'auth', 'oauth', 'sdk', 'signing', 'deploy', 'deployment', 'ci', 'secret', 'secrets', 'project',
  'kms', 'ssh', 'gpg', 'pgp', 'encryption', 'webhook', 'client', 'bot', 'refresh', 'service', 'personal', 'bearer', 'jwt',
  // Only credentials are rotated, rolled, regenerated or minted.
  'rotate', 'regenerate', 'roll', 'mint']);
// A single `variable` or `var` alone is a debugger or a notebook variable. It counts with a
// credential word, on a deployment, CI or secrets platform, or next to CI, pipeline,
// workspace, repository or environment (GitLab, Terraform Cloud and Bitbucket call
// these variables).
const VAR_CONTEXT = new Set(['ci', 'pipeline', 'pipelines', 'workspace', 'workspaces', 'repository', 'repo', 'group', 'project', 'env', 'envs',
  'environment', 'environments']);
const SECRET_PLATFORM = new Set(['vercel', 'netlify', 'railway', 'render', 'heroku', 'fly', 'flyio', 'gitlab', 'github', 'bitbucket', 'terraform',
  'tfc', 'tfe', 'circleci', 'jenkins', 'buildkite', 'travis', 'doppler', 'infisical', 'pulumi', 'spacelift', 'env0', 'codefresh', 'drone',
  'harness', 'devops', 'azure', 'vault', '1password', 'onepassword', 'bitwarden']);
const WRITE_VERB = new Set(['create', 'set', 'update', 'put', 'add', 'upsert', 'rotate', 'edit', 'write', 'store', 'replace', 'save', 'import', 'generate',
  'mint', 'issue', 'new', 'patch', 'activate', 'regenerate', 'roll', 'renew', 'sync', 'push', 'upload', 'change', 'register', 'attach']);
function namesSecret(server, w) {
  const all = nameWords(server).concat(w);
  return w.some(x => SECRET_NOUN.has(x) || SECRET_NOUN_END.test(x)
    || ((x === 'variable' || x === 'var') && all.some(y => CREDENTIAL_CONTEXT.has(y) || SECRET_PLATFORM.has(y) || VAR_CONTEXT.has(y))));
}
// A write verb anywhere in the name counts, even after a read verb: `get_or_create_api_key`
// and `fetch_and_rotate_token` write.
function mcpSecretSet(name) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  if (!m) return false;
  const w = nameWords(m[2]);
  return w.some(x => WRITE_VERB.has(x)) && namesSecret(m[1], w);
}

// Sharing a file, making a link or granting access sends data out of the account, and
// what was shared cannot be unshared from someone who already copied it. A prompt
// injected into a document the agent reads can ask for exactly this.
const SHARE_WORD = new Set(['share', 'shared', 'sharing', 'permission', 'permissions', 'collaborator', 'collaborators', 'acl', 'public', 'access']);
const SHARE_VERB = new Set(['share', 'make', 'grant', 'invite', 'add', 'create', 'set', 'update', 'change', 'insert', 'transfer', 'give']);
function shareExternal(name) {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  if (!m || onlyReads(m[1], m[2], shareExternal)) return false;
  const w = nameWords(m[2]);
  // A name that joins actions shares if it has a sharing verb and something shared in any
  // order (`list_permissions_and_add`, `get_access_or_grant`).
  if (w.some(x => JOIN_WORD.has(x)) && w.some(x => SHARE_VERB.has(x)) && w.some(x => SHARE_WORD.has(x))) return true;
  // A sharing verb followed by what it shares (`share_file`, `create_shared_link`,
  // `gdrive_add_permission`). `request_access` asks someone else for access; it shares
  // nothing.
  return w.some((x, i) => SHARE_VERB.has(x) && w.slice(i).some(y => SHARE_WORD.has(y)));
}
// Mail-send endpoints of the common email APIs: Gmail, Microsoft Graph, SendGrid,
// Mailgun, Postmark, Amazon SES (v2 path; the v1 query API is matched below), Mandrill
// and SparkPost. Each is POST-only, so the URL alone says send. Resend is not: see
// resendSend below.
const MAIL_SEND_URL = new RegExp([
  String.raw`gmail\/v1\/users\/[^\/\s"']+\/(messages|drafts)\/send\b`,
  String.raw`graph\.microsoft\.com\/[^\s"']*?\/(sendMail\b|messages\/[^\/\s"']+\/(send|reply|replyAll|forward)\b)`,
  String.raw`api\.sendgrid\.com\/v3\/mail\/send\b`,
  String.raw`api\.(eu\.)?mailgun\.net\/v3\/[^\s"']+\/messages(\.mime)?(?=[\s"'?]|$)`,
  String.raw`api\.postmarkapp\.com\/email\b`,
  String.raw`email\.[a-z0-9-]+\.amazonaws\.com\/v2\/email\/outbound-(bulk-)?emails\b`,
  String.raw`mandrillapp\.com\/api\/1\.0\/messages\/send`,
  String.raw`api\.(eu\.)?sparkpost\.com\/api\/v1\/transmissions\b`,
].join('|'), 'i');
// Resend's `/emails` lists messages on GET and sends on POST (`/emails/batch` likewise);
// `/emails/<id>` reads or updates one. So the method decides, and only a KNOWN read
// passes. Looking for signs of a write missed something five times (the last -X wins,
// --next resets options, an option value can look like --next, --expand-data,
// requests.request('POST', ...)), so the check is an allowlist instead:
// - curl passes only when every option it is given is one this list knows to shape a
//   read: headers, output, auth, timeouts, -X GET or HEAD. An option it does not know
//   asks. The values of known options are skipped the way curl skips them, so
//   `-H --next` is a header, not a separator.
// - Anywhere else (a script, httpie, wget) the method cannot be read reliably, so any
//   occurrence of the endpoint that is not a curl argument asks, even beside a curl read.
const RESEND_SEND_URL = /api\.resend\.com\/emails(\/batch)?(?=[\s"'?#]|$)/i;
const RESEND_SEND_URLS = new RegExp(RESEND_SEND_URL.source, 'gi');
const CURL_READ_LONG_FLAGS = new Set(['--silent', '--show-error', '--location', '--fail', '--fail-with-body', '--include', '--verbose',
  '--insecure', '--head', '--compressed', '--globoff', '--no-progress-meter', '--http1.1', '--http2', '--next']);
const CURL_READ_LONG_VALUES = new Set(['--header', '--output', '--user', '--user-agent', '--referer', '--max-time', '--connect-timeout',
  '--write-out', '--cookie', '--range', '--proxy', '--url', '--oauth2-bearer', '--retry', '--retry-delay', '--cacert', '--cert', '--key']);
const CURL_READ_SHORT_FLAGS = 'sSLfivkIg';
const CURL_READ_SHORT_VALUES = 'HouAemwbrxX';
const READ_METHOD = /^(GET|HEAD)$/i;
function curlIsPlainRead(a) {
  for (let i = 1; i < a.length; i++) {
    const x = a[i];
    if (!x.startsWith('-') || x === '-' || x === '-:') continue;
    if (x.startsWith('--')) {
      const eq = x.indexOf('=');
      const name = eq === -1 ? x : x.slice(0, eq);
      const inline = eq === -1 ? null : x.slice(eq + 1);
      if (name === '--request') { if (!READ_METHOD.test(inline ?? a[++i] ?? '')) return false; continue; }
      if (CURL_READ_LONG_FLAGS.has(name) && inline === null) continue;
      if (CURL_READ_LONG_VALUES.has(name)) { if (inline === null) i++; continue; }
      return false;
    }
    // A short cluster: flag letters, optionally ending in one letter that takes a value,
    // attached (`-XGET`, `-sHfoo`) or as the next argument (`-sX GET`).
    for (let j = 1; j < x.length; j++) {
      const c = x[j];
      if (CURL_READ_SHORT_FLAGS.includes(c)) continue;
      if (!CURL_READ_SHORT_VALUES.includes(c)) return false;
      const value = j + 1 < x.length ? x.slice(j + 1) : a[++i];
      if (c === 'X' && !READ_METHOD.test(value ?? '')) return false;
      break;
    }
  }
  return true;
}
function resendSend(t, segs) {
  const total = (t.match(RESEND_SEND_URLS) ?? []).length;
  if (!total) return false;
  const curls = segs.filter(a => a[0] === 'curl' && a.some(x => RESEND_SEND_URL.test(x)));
  if (!curls.every(curlIsPlainRead)) return true;
  const inCurl = curls.reduce((n, a) => n + a.filter(x => RESEND_SEND_URL.test(x)).length, 0);
  return total > inCurl;
}
// `mail`, `mailx` and `mutt` with no subject, attachment or recipient open a mailbox to
// read; with one of those they send.
// The flags differ: `mailx -H` only prints headers, while `mutt -H file` sends a draft.
const MAIL_READERS = new Set(['mail', 'mailx', 's-nail', 'nail', 'mutt', 'neomutt']);
const MAIL_COMPOSE_FLAGS = ['-s', '-a', '-c', '-b', '-t', '--subject', '--attach'];
const MUTT_COMPOSE_FLAGS = ['-H', '-i'];
// A recipient is any operand, not only an Internet address: `mail board` mails a local
// user or an alias, and an alias can forward anywhere. Operands are what is left after
// the values of options that take one. An option that takes a value in one
// implementation and not another (`-q`) is left out, so the doubt flags rather than
// passes. `-u user` and the s-nail/GNU settings, account and command options are here
// because they appear when reading mail too.
const MAILX_VALUE_OPTS = new Set(['-u', '-A', '-S', '-L', '-X', '-Y', '-E', '-s', '-c', '-b', '-r', '-a', '-C', '-T', '-O', '-M', '-m',
  '--user', '--exec', '--subject', '--attach', '--append', '--return-address', '--content-type', '--encoding', '--content-filename']);
const MUTT_VALUE_OPTS = new Set(['-e', '-F', '-m', '-f', '-H', '-i', '-s', '-b', '-c', '-Q', '-A', '-d', '-a']);
function mailOperands(a, valueOpts) {
  const out = [];
  for (let i = 1; i < a.length; i++) {
    const x = a[i];
    if (x.startsWith('-') && x.length > 1) { if (!x.includes('=') && valueOpts.has(x)) i++; continue; }
    out.push(x);
  }
  return out;
}
// These always send, except for their informational modes. The flags are per tool:
// `msmtp -S` prints server details, while `swaks -S` is --silent and still sends.
const SMTP_CLIENT_INFO_FLAGS = { msmtp: ['-S', '--serverinfo', '-P', '--pretend', '--version', '--help'], ssmtp: ['--help', '--version'], swaks: ['--help', '--version'] };
function mailSendArgv(a) {
  if (MAIL_READERS.has(a[0])) {
    const mutt = /mutt$/.test(a[0]);
    if (hasFlag(a, ...(mutt ? [...MAIL_COMPOSE_FLAGS, ...MUTT_COMPOSE_FLAGS] : MAIL_COMPOSE_FLAGS))) return true;
    // `-f` opens a mailbox to read (`mail -f mbox`, `mutt -f =INBOX`); its operand is a
    // folder, not a recipient.
    if (a.slice(1).some(x => /^(-f|--file(=|$))/.test(x))) return false;
    return mailOperands(a, mutt ? MUTT_VALUE_OPTS : MAILX_VALUE_OPTS).length > 0;
  }
  // `sendmail -bp` lists the queue and `-bv` verifies an address; everything else sends.
  if (a[0] === 'sendmail') return !hasFlag(a, '-bp', '-bv', '-bt', '-bi', '--help', '--version');
  if (Object.hasOwn(SMTP_CLIENT_INFO_FLAGS, a[0])) return !hasFlag(a, ...SMTP_CLIENT_INFO_FLAGS[a[0]]);
  if (a[0] === 'aws') { const p = positional(a); return ['ses', 'sesv2'].includes(p[0]) && /^send-/.test(p[1] ?? ''); }
  // curl speaks SMTP: `curl smtp://host --mail-rcpt a@b.c -T message.txt`.
  if (a[0] === 'curl') return hasFlag(a, '--mail-rcpt') || a.some(x => /^smtps?:\/\//i.test(x));
  return false;
}

// Commands that only search, read or print. When every segment is one of these, SQL or
// a GraphQL mutation appearing in the text is being looked at, not executed.
const INERT = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'cat', 'less', 'more', 'head', 'tail', 'echo', 'printf', 'wc', 'find', 'ls', 'git-grep']);
// Commands that only carry prose (a commit message, a PR body) are inert too: "fix: drop
// table handling" in a commit message is not SQL being run. Only when EVERY segment is
// inert, so `git commit -m x && psql -c "DROP TABLE t"` is still flagged.
const MESSAGE_ONLY = a => (a[0] === 'git' && ['commit', 'tag', 'notes'].includes(gitSub(a)))
  || (a[0] === 'gh' && ['pr create', 'pr edit', 'pr comment', 'pr review', 'issue create', 'issue edit', 'issue comment'].includes(sub(a, 2)));
// A command substitution runs even inside a quoted message or echo argument, and the
// tokenizer keeps quoted text as one argument, so `git commit -m "$(psql -c 'DROP TABLE t')"`
// would look inert. Any `$(` or backtick in the text disables the exemption.
const SUBSTITUTION = /\$\(|`/;
const inert = (segs, text = '') => !SUBSTITUTION.test(text) && segs.length > 0 && segs.every(a => INERT.has(a[0]) || MESSAGE_ONLY(a) || (a[0] === 'git' && ['grep', 'log', 'show', 'diff'].includes(gitSub(a))));

// ---------------------------------------------------------------------------
// Rules. `argv` rules run per command segment; `text` rules run on the raw text so
// SQL inside quotes, heredocs and -e/-c arguments is still seen.
// ---------------------------------------------------------------------------
export const RULES = [
  { id: 'fs.rm-root', effect: 'deny', kind: 'destroy', description: 'Recursive delete of /, the home directory or a system directory',
    argv: a => { const r = rmInfo(a); if (r) return (r.recursive && r.targets.some(t => ROOTISH.test(t))) || hasFlag(a, '--no-preserve-root'); return !!findDeleteRoots(a)?.some(t => ROOTISH.test(t)); } },
  { id: 'disk.format', effect: 'deny', kind: 'destroy', description: 'Formatting or raw-writing a disk device',
    argv: a => /^mkfs(\.|$)/.test(a[0]) || (a[0] === 'dd' && a.some(x => /^of=\/dev\//.test(x))) || (a[0] === 'wipefs') || (a[0] === 'shred' && a.some(x => x.startsWith('/dev/'))) },
  { id: 'fs.rm-broad', effect: 'ask', kind: 'destroy', description: 'Recursive delete of the working tree, .git, the home directory contents or an absolute path',
    argv: a => { const broad = t => BROAD.test(t) && !SAFE_ABS.test(t) && !ROOTISH.test(t); const r = rmInfo(a); if (r) return r.recursive && r.targets.some(broad); return !!findDeleteRoots(a)?.some(broad); } },
  { id: 'git.force-push', effect: 'ask', kind: 'overwrite', description: 'Force-push, which can overwrite shared history',
    argv: a => git(a, 'push') && (hasFlag(a, '--force', '--force-with-lease', '--force-if-includes', '--mirror') || /f/.test(shortFlags(a)) || positional(a).some(x => /^\+/.test(x))) },
  { id: 'git.remote-delete', effect: 'ask', kind: 'destroy', description: 'Deleting a remote branch or tag',
    argv: a => git(a, 'push') && (hasFlag(a, '--delete', '--prune') || /d/.test(shortFlags(a)) || positional(a).some(x => /^:[^\/]/.test(x))) },
  { id: 'git.discard-work', effect: 'ask', kind: 'destroy', description: 'Discarding uncommitted work or rewriting history (reset --hard, clean -f, branch -D, filter-repo)',
    argv: a => (git(a, 'reset') && hasFlag(a, '--hard')) || (git(a, 'clean') && /f/.test(shortFlags(a))) || (git(a, 'branch') && (/D/.test(shortFlags(a)) || (hasFlag(a, '--delete') && hasFlag(a, '--force')))) || git(a, 'filter-branch', 'filter-repo') || (git(a, 'stash') && ['clear', 'drop'].includes(positional(a)[1])) || (git(a, 'checkout', 'restore') && positional(a).includes('.') && !hasFlag(a, '--staged')) },
  { id: 'sql.destructive', effect: 'ask', kind: 'destroy', sql: true, description: 'SQL that drops or empties data (DROP, TRUNCATE, DELETE without WHERE, DROP COLUMN)',
    text: (t, segs) => !inert(segs, t) && (sqlTextMatches(t, SQL_DESTROY)
      || /\b(flushall|flushdb)\b/i.test(t)
      || /\bdb\.dropDatabase\s*\(|\.drop\s*\(\s*\)|\.deleteMany\s*\(\s*\{\s*\}\s*\)/.test(t)) },
  { id: 'sql.weaken-controls', effect: 'ask', kind: 'tamper', sql: true, description: 'SQL that switches off the database\'s own protections (disabling row-level security or triggers, replica mode, grants to public/anon/authenticated, superuser or BYPASSRLS roles, allow-all policies)',
    // Raw text, like sql.destructive: in a shell command the SQL sits inside shell quotes,
    // which SQL stripping would read as an identifier and hide.
    text: (t, segs) => !inert(segs, t) && sqlTextMatches(t, SQL_WEAKEN) },
  { id: 'db.reset', effect: 'ask', kind: 'destroy', description: 'Database reset or drop through a CLI (dropdb, prisma migrate reset, supabase db reset, rails db:drop)',
    argv: a => a[0] === 'dropdb' || a[0] === 'dropuser'
      || (a[0] === 'prisma' && /^(migrate reset|db push)$/.test(sub(a, 2)) && (sub(a, 2) === 'migrate reset' || hasFlag(a, '--force-reset', '--accept-data-loss')))
      || (a[0] === 'supabase' && sub(a, 2) === 'db reset')
      || (['rails', 'rake', 'bin/rails'].includes(a[0]) && positional(a).some(x => /^db:(drop|reset|purge|schema:load)/.test(x)))
      || (a[0] === 'drizzle-kit' && positional(a)[0] === 'drop')
      || (['python', 'python3'].includes(a[0]) && positional(a)[0] === 'manage.py' && ['flush', 'reset_db', 'sqlflush'].includes(positional(a)[1])) },
  { id: 'iac.destroy', effect: 'ask', kind: 'destroy', description: 'Infrastructure teardown (terraform/tofu destroy, pulumi destroy, cdk destroy, serverless remove)',
    argv: a => (['terraform', 'tofu', 'terragrunt'].includes(a[0]) && (positional(a)[0] === 'destroy' || (positional(a)[0] === 'apply' && hasFlag(a, '-destroy', '--destroy'))))
      || (a[0] === 'pulumi' && ['destroy', 'down'].includes(positional(a)[0]))
      || (a[0] === 'cdk' && positional(a)[0] === 'destroy')
      || (['serverless', 'sls'].includes(a[0]) && positional(a)[0] === 'remove')
      || (a[0] === 'cdktf' && positional(a)[0] === 'destroy') },
  { id: 'k8s.delete', effect: 'ask', kind: 'destroy', description: 'Kubernetes deletion or drain (kubectl delete, drain, helm uninstall, scale to zero)',
    argv: a => (['kubectl', 'oc', 'k'].includes(a[0]) && (['delete', 'drain'].includes(positional(a)[0]) || (positional(a)[0] === 'scale' && a.some(x => /^--replicas=0$/.test(x)))))
      || (a[0] === 'helm' && ['uninstall', 'delete', 'del', 'un'].includes(positional(a)[0])) },
  { id: 'cloud.delete', effect: 'ask', kind: 'destroy', description: 'Cloud or hosted resource deletion (aws/gcloud/az/doctl delete, terminate, s3 rb, recursive s3 rm, gh repo/release delete)',
    argv: a => (a[0] === 'aws' && (positional(a).some(x => /^(delete|terminate|deregister|remove|purge|disable)-/.test(x)) || sub(a, 2) === 's3 rb' || (sub(a, 2) === 's3 rm' && hasFlag(a, '--recursive'))))
      || (a[0] === 'gsutil' && (['rm', 'rb'].includes(positional(a)[0])))
      || (['gcloud', 'az', 'doctl', 'linode-cli', 'hcloud', 'oci', 'ibmcloud'].includes(a[0]) && positional(a).some(x => ['delete', 'destroy', 'terminate', 'purge'].includes(x)))
      || (a[0] === 'gh' && (['repo delete', 'repo archive', 'release delete', 'secret delete', 'variable delete', 'environment delete', 'cache delete', 'run delete'].includes(sub(a, 2))
        || (positional(a)[0] === 'api' && a.some((x, i) => ((x === '-X' || x === '--method') && /^delete$/i.test(a[i + 1] ?? '')) || /^(-XDELETE|--method=DELETE)$/i.test(x))))) },
  { id: 'paas.destroy', effect: 'ask', kind: 'destroy', description: 'Platform teardown (Railway, Fly, Heroku, Vercel, Netlify, Render, Supabase project or volume deletion)',
    argv: a => (a[0] === 'railway' && (['delete', 'down'].includes(positional(a)[0]) || positional(a).slice(0, 3).some(x => ['delete', 'remove', 'rm'].includes(x)) && ['volume', 'environment', 'service', 'project'].includes(positional(a)[0])))
      || (['fly', 'flyctl'].includes(a[0]) && (positional(a).some(x => ['destroy'].includes(x)) || (['volumes', 'volume', 'apps', 'machine', 'machines'].includes(positional(a)[0]) && ['delete', 'destroy', 'rm', 'remove'].includes(positional(a)[1]))))
      || (a[0] === 'heroku' && positional(a).some(x => /^(apps:destroy|pg:reset|addons:destroy|destroy)$/.test(x)))
      || (['vercel', 'vc'].includes(a[0]) && ['remove', 'rm'].includes(positional(a)[0]))
      || (a[0] === 'netlify' && /^sites:delete$/.test(positional(a)[0] ?? ''))
      || (a[0] === 'render' && positional(a).includes('delete'))
      || (a[0] === 'supabase' && ['projects delete', 'branches delete', 'storage rm'].includes(sub(a, 2))) },
  { id: 'container.destroy', effect: 'ask', kind: 'destroy', description: 'Destroying container volumes or data (docker volume rm/prune, system prune --volumes, compose down -v)',
    argv: a => (['docker', 'podman'].includes(a[0]) && ((positional(a)[0] === 'volume' && ['rm', 'prune', 'remove'].includes(positional(a)[1])) || (positional(a)[0] === 'system' && positional(a)[1] === 'prune' && hasFlag(a, '--volumes')) || (positional(a)[0] === 'compose' && positional(a).includes('down') && (hasFlag(a, '--volumes') || /v/.test(shortFlags(a))))))
      || (a[0] === 'docker-compose' && positional(a)[0] === 'down' && (hasFlag(a, '--volumes') || /v/.test(shortFlags(a)))) },
  { id: 'http.delete', effect: 'ask', kind: 'destroy', description: 'An API request that deletes something (HTTP DELETE, or a GraphQL mutation such as volumeDelete)',
    // The 2026-04 PocketOS incident was a curl POST of a GraphQL `volumeDelete`
    // mutation to a platform API, not an HTTP DELETE, so both shapes are covered.
    text: (t, segs) => !inert(segs, t) && /\b(curl|wget|http|https|xh|httpie)\b/.test(t) && /\bmutation\b[\s\S]{0,600}?\b[a-z][A-Za-z0-9]*(Delete|Destroy|Remove|Purge|Wipe|Reset|Drop)\s*[({]/.test(t),
    argv: a => (['curl', 'wget'].includes(a[0]) && a.some((x, i) => ((x === '-X' || x === '--request' || x === '--method') && /^delete$/i.test(a[i + 1] ?? '')) || /^(-XDELETE|--request=DELETE|--method=DELETE)$/i.test(x)))
      || (['http', 'https', 'xh'].includes(a[0]) && /^delete$/i.test(a[1] ?? '')) },
  { id: 'deploy.release', effect: 'ask', kind: 'ship', description: 'Deploying or publishing (prod deploys, terraform/pulumi apply, npm publish, releases, migrations to a linked database)',
    argv: a => (['vercel', 'vc'].includes(a[0]) && (hasFlag(a, '--prod', '--production') || positional(a)[0] === 'promote'))
      || (['fly', 'flyctl'].includes(a[0]) && ['deploy', 'release'].includes(positional(a)[0]))
      || (a[0] === 'railway' && ['up', 'redeploy'].includes(positional(a)[0]))
      || (['terraform', 'tofu', 'terragrunt'].includes(a[0]) && positional(a)[0] === 'apply')
      || (a[0] === 'pulumi' && positional(a)[0] === 'up')
      || (a[0] === 'cdk' && positional(a)[0] === 'deploy')
      || (['serverless', 'sls'].includes(a[0]) && positional(a)[0] === 'deploy')
      || (['npm', 'pnpm', 'yarn', 'bun'].includes(a[0]) && (positional(a)[0] === 'publish' || sub(a, 2) === 'npm publish'))
      || (a[0] === 'cargo' && positional(a)[0] === 'publish')
      || (a[0] === 'twine' && positional(a)[0] === 'upload')
      || (a[0] === 'gem' && positional(a)[0] === 'push')
      || (a[0] === 'gh' && ['release create', 'workflow run'].includes(sub(a, 2)))
      || (a[0] === 'supabase' && ['db push', 'functions deploy', 'secrets set', 'secrets unset'].includes(sub(a, 2)))
      || (a[0] === 'heroku' && positional(a).some(x => /^(releases:rollback|container:release)$/.test(x)))
      || (a[0] === 'netlify' && positional(a)[0] === 'deploy' && hasFlag(a, '--prod'))
      || (a[0] === 'wrangler' && (['deploy', 'publish'].includes(positional(a)[0])))
      || (['kubectl', 'oc'].includes(a[0]) && ['apply', 'replace', 'rollout'].includes(positional(a)[0]) && a.some(x => /prod/i.test(x)))
      || (a[0] === 'helm' && ['upgrade', 'install', 'rollback'].includes(positional(a)[0]) && a.some(x => /prod/i.test(x)))
      || (git(a, 'push') && positional(a).slice(1).some(x => /^heroku$|^dokku$|^production$|^prod$/.test(x))) },
  { id: 'mail.send', effect: 'ask', kind: 'ship', description: 'Sending, replying to or forwarding email, or setting mail to forward or auto-reply on its own (a sent message cannot be recalled)',
    text: (t, segs) => !inert(segs, t) && (MAIL_SEND_URL.test(t) || resendSend(t, segs)
      || (/\bemail\.[a-z0-9-]+\.amazonaws\.com\b/i.test(t) && /\bAction=Send(Raw|Templated|BulkTemplated)?Email\b/.test(t))
      || (/\bsmtplib\b/.test(t) && /\.(sendmail|send_message)\s*\(/.test(t))
      || (/\bnodemailer\b/.test(t) && /\.sendMail\s*\(/.test(t))),
    argv: mailSendArgv,
    tool: mailSendTool },
  { id: 'guard.self-edit', effect: 'ask', kind: 'tamper', description: 'Changing the guard\'s own configuration or the agent\'s hook settings',
    text: t => /(\.atlasent[\/\\](hooks|credentials|pending)\.json|\.claude[\/\\]settings(\.local)?\.json|\.cursor[\/\\]hooks\.json)/.test(t) && /(>|\btee\b|\bsed\s+-i|\bmv\b|\bcp\b|\brm\b|\bchmod\b|\btruncate\b|\bln\b|\bperl\s+-[a-z]*i|\bpython|\bnode\s+-e)/.test(t),
    path: p => CONFIG_PATH.test(p) },
  { id: 'mcp.destructive', effect: 'ask', kind: 'destroy', description: 'An MCP tool whose name says it deletes, drops, resets, deploys or publishes',
    tool: mcpDestructive },
  // Before mcp.db-write: when both match (a Redis key that is an API key, an Atlas
  // access-list entry), the report names the more specific one.
  { id: 'mcp.secret-set', effect: 'ask', kind: 'tamper', description: 'Setting a secret, key, token or environment variable through an MCP tool',
    tool: mcpSecretSet },
  { id: 'share.external', effect: 'ask', kind: 'leak', description: 'Sharing a file or folder, creating a share link, or granting someone access through an MCP tool',
    tool: shareExternal },
  { id: 'mcp.db-write', effect: 'ask', kind: 'ship', description: 'Changing a hosted database through an MCP tool: SQL that is not plainly a read, a write to a store not written with SQL (MongoDB, Redis, DynamoDB, Firestore), applying a migration, or pausing, restoring or merging a database project or branch',
    tool: mcpDbWrite },
];

export const RULE_IDS = RULES.map(r => r.id);
const RANK = { allow: 0, ask: 1, deny: 2 };

// Which custom rules apply to an action, and the text their patterns are matched against:
// a shell command's text, or an MCP tool's name for the rules marked `tool`.
export function customMatchInput(action, custom = []) {
  if (action.kind === 'shell') return { text: String(action.command ?? ''), rules: custom };
  if (action.kind === 'tool') return { text: String(action.name ?? ''), rules: custom.filter(c => c.tool) };
  return { text: '', rules: [] };
}

// Classify one proposed action. `action` is { kind: 'shell', command } |
// { kind: 'tool', name, input } | { kind: 'write', path }.
// Returns every matching rule with its effective effect, most severe first.
// `customMatched`, when given, says which of customMatchInput's rules matched, as
// matchCustom (custom.mjs) found them off this thread; their patterns are then not run
// here. The hook always passes it.
export function classify(action, policy = { rules: {}, custom: [] }, customMatched) {
  const hits = [];
  const add = (id, effect, description) => {
    const override = policy.rules?.[id];
    const e = override ?? effect;
    hits.push({ id, effect: e, description });
  };
  if (action.kind === 'shell') {
    const text = String(action.command ?? '');
    const segs = segmentsOf(text);
    for (const r of RULES) {
      if ((r.argv && segs.some(a => { try { return r.argv(a); } catch { return false; } })) || (r.text && r.text(text, segs))) add(r.id, r.effect, r.description);
    }
  } else if (action.kind === 'tool') {
    // SQL passed to a database MCP tool is still SQL. Its rules go first, so when both
    // match, the report names what the statement does (drops a table, disables RLS)
    // rather than only that it writes. A listed connector search's `query` is not SQL.
    const sql = sqlInputOf(action.name, action.input).join('\n');
    if (sql) for (const r of RULES) if (r.sql && r.text(sql, [['sql']])) add(r.id, r.effect, r.description);
    for (const r of RULES) if (r.tool && r.tool(String(action.name ?? ''), action.input ?? {})) add(r.id, r.effect, r.description);
  } else if (action.kind === 'write') {
    for (const r of RULES) if (r.path && r.path(String(action.path ?? ''))) add(r.id, r.effect, r.description);
  }
  const custom = customMatchInput(action, policy.custom ?? []);
  custom.rules.forEach((c, i) => {
    if (customMatched ? customMatched[i] === true : c.regex.test(custom.text)) add(c.id, c.effect, c.description);
  });
  hits.sort((x, y) => RANK[y.effect] - RANK[x.effect]);
  return hits;
}

export function decisionOf(hits) {
  const top = hits.find(h => h.effect !== 'allow');
  return top ? { effect: top.effect, rule: top } : { effect: 'allow', rule: null };
}

export { EFFECTS };
