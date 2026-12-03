// Fixed, synthetic first-run proof. No credentials, external server, or user input.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export async function demo() {
  const dir = mkdtempSync(join(tmpdir(), 'atlasent-first-run-'));
  let child, lines, timer, exit;
  try {
    const policy = join(dir, 'policy.json');
    const audit = join(dir, 'activity.jsonl');
    writeFileSync(policy, JSON.stringify({version:1,default:'deny',rules:[
      {id:'demo-read',tool:'read_status',kind:'read',effect:'allow',argumentsEquals:{}},
      {id:'demo-write',tool:'set_status',kind:'write',effect:'allow',argumentsEquals:{environment:'sandbox',status:'ready'}}
    ]}), {mode:0o600,flag:'wx'});
    // Pass no cloud credentials or ambient environment to the fixed local demo.
    child = spawn(process.execPath, [fileURLToPath(new URL('cli.mjs', import.meta.url)), 'run', policy, audit, '--', process.execPath, fileURLToPath(new URL('demo-server.mjs', import.meta.url))], {stdio:['pipe','pipe','ignore'],env:{},shell:false});
    child.stdin.on('error', () => {});
    exit = once(child,'exit');
    // Handle a launch failure even if it happens while reading a response.
    exit.catch(() => {});
    lines = createInterface({input:child.stdout})[Symbol.asyncIterator]();
    timer = setTimeout(() => child.kill('SIGKILL'), 15000);
    const call = async (id, method, params) => {
      child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\\n');
      const next = await lines.next();
      assert.equal(next.done,false);
      const response = JSON.parse(next.value);
      assert.equal(response.id,id);
      assert.ok(response.result && !response.error);
      return response.result;
    };
    await call(1,'initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'community-demo',version:'1'}});
    child.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})+'\\n');
    const tools = await call(2,'tools/list',{});
    assert.deepEqual(tools.tools.map(t=>t.name).sort(),['read_status','set_status']);
    const blocked = await call(3,'tools/call',{name:'set_status',arguments:{environment:'production',status:'refused-example'}});
    assert.equal(blocked.isError,true);
    assert.match(blocked.content[0].text,/no_matching_rule/);
    assert.equal((await call(4,'tools/call',{name:'read_status',arguments:{}})).content[0].text,'pending');
    assert.equal((await call(5,'tools/call',{name:'set_status',arguments:{environment:'sandbox',status:'ready'}})).content[0].text,'ready');
    assert.equal((await call(6,'tools/call',{name:'read_status',arguments:{}})).content[0].text,'ready');
    child.stdin.end();
    assert.equal((await exit)[0],0);
    const data = readFileSync(audit,'utf8');
    assert.doesNotMatch(data,/refused-example|production|set_status/);
    const events = data.trim().split('\\n').map(JSON.parse);
    assert.equal(events.filter(e=>e.status==='blocked').length,1);
    assert.equal(events.filter(e=>e.status==='server_returned').length,3);
    assert.ok(events.filter(e=>e.status==='server_returned').every(e=>e.verified===false));
    console.log('PASS: MCP tools discovered; forbidden simulated write blocked; state unchanged; exact sandbox write allowed; readback confirmed; metadata-only activity.');
    console.log('Local operator policy only. No account, cloud permit, real target, or production change. Temporary files removed.');
  } finally {
    if (timer) clearTimeout(timer);
    if (child && child.exitCode===null && child.signalCode===null) { child.kill('SIGKILL'); await exit.catch(()=>{}); }
    rmSync(dir,{recursive:true,force:true});
  }
}
