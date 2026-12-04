import {test,after} from "node:test";
import assert from "node:assert/strict";
import {request as nodeRequest} from "node:http";
const ORIGIN="https://ocn-mcp-canary.onrender.com";
process.env.OCN_PUBLIC_ORIGIN=ORIGIN;
// Import after env initialization: the public origin is pinned on startup.
const {start}=await import("../server.mjs");
const server=start(0);
await new Promise(r=>server.once("listening",r));
after(()=>server.close());
const base="http://127.0.0.1:"+server.address().port;
async function httpFetch(url,{method="GET",headers={},body}={}){
  return await new Promise((resolve,reject)=>{
    const req=nodeRequest(url,{method,headers},res=>{
      const chunks=[];
      res.on("data",chunk=>chunks.push(chunk));
      res.on("end",()=>{
        const data=Buffer.concat(chunks).toString("utf8");
        resolve({status:res.statusCode,headers:{get:key=>res.headers[key.toLowerCase()]||null},
          json:async()=>JSON.parse(data)});
      });
    });
    req.on("error",reject);
    req.end(body);
  });
}


function headers(custom={}){
  return {"content-type":"application/json","accept":"application/json, text/event-stream",
    "mcp-protocol-version":"2025-11-25",host:new URL(ORIGIN).host,...custom};
}
async function rpc(method,params={},id=1,custom={}){
  return httpFetch(base+"/mcp",{method:"POST",headers:headers(custom),
    body:JSON.stringify({jsonrpc:"2.0",id,method,params})});
}
test("health exposes no secrets or authority", async()=>{
  const r=await httpFetch(base+"/healthz");
  assert.equal(r.status,200);
  assert.deepEqual(await r.json(),{healthy:true,privileged:false,oauth_enabled:false});
});
test("metadata publishes pinned resource and valid issuer",async()=>{
  const r=await httpFetch(base+"/.well-known/oauth-protected-resource",{headers:{host:new URL(ORIGIN).host}});
  assert.equal(r.status,200);
  const m=await r.json();
  assert.equal(m.resource,ORIGIN);
  assert.deepEqual(m.scopes_supported,["openid","email"]);
  assert.match(m.authorization_servers[0],/supabase.co\/auth\/v1$/);
});
test("initialize responds with supported protocol and tool capability",async()=>{
  const r=await rpc("initialize",{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"test",version:"1"}});
  assert.equal(r.status,200);
  const body=await r.json();
  assert.equal(body.result.protocolVersion,"2025-11-25");
  assert.ok(body.result.capabilities.tools);
});
test("tool list has no device file terminal or shell tools",async()=>{
  const r=await rpc("tools/list");assert.equal(r.status,200);
  const b=await r.json();
  assert.deepEqual(b.result.tools.map(t=>t.name),["ping"]);
});
test("anonymous ping is harmless",async()=>{
  const r=await rpc("tools/call",{name:"ping",arguments:{}});
  assert.equal(r.status,200);
  assert.deepEqual((await r.json()).result.structuredContent,{pong:true,privileged:false});
});
test("OAuth probe is NOT listed on the existing ping-only endpoint",async()=>{
  const r=await rpc("tools/list");
  assert.deepEqual((await r.json()).result.tools.map(t=>t.name),["ping"]);
});
test("OAuth test route advertises protected probe and returns MCP tool-level challenge",async()=>{
  const listing=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers(),
    body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list",params:{}})});
  assert.equal(listing.status,200);
  const list=(await listing.json()).result.tools;
  const baseTools=["ping","owner_auth_probe","session_context_probe","submit_machine_health","poll_machine_health","inspect_pr529_ci","cancel_stale_pr529_ci","submit_windows_operation","poll_windows_operation","cancel_queued_windows_operation"];
  assert.deepEqual(list.slice(0,baseTools.length).map(t=>t.name),baseTools);
  const names=new Set(list.map(t=>t.name));
  for(const required of ["browser_status","browser_connect","browser_tab_list","browser_snapshot","browser_batch",
    "rea_status","rea_list_tools","rea_describe_tool","rea_submit_tool","rea_poll",
    "rea_chunk","rea_cancel","rea_list_prompts","rea_get_prompt","submit_admin_powershell","submit_routed_windows_operation","run_windows_operation","read_file","read_file_lines","search_code","list_process_sessions","list_terminal_sessions","read_process_output","read_terminal_output"]){
    assert.ok(names.has(required),"Missing registered MCP tool: "+required);
  }
  const byName=new Map(list.map(t=>[t.name,t]));
  for(const name of ["session_context_probe","submit_machine_health","poll_machine_health"]){
    assert.equal(byName.get(name).annotations.destructiveHint,false);
  }
  assert.equal(byName.get("session_context_probe").annotations.readOnlyHint,true);
  assert.equal(byName.get("inspect_pr529_ci").annotations.readOnlyHint,true);
  assert.equal(byName.get("cancel_stale_pr529_ci").annotations.destructiveHint,true);
  assert.equal(byName.get("submit_windows_operation").annotations.destructiveHint,true);
  assert.equal(byName.get("poll_windows_operation").annotations.readOnlyHint,true);
  assert.equal(byName.get("cancel_queued_windows_operation").annotations.destructiveHint,true);
  assert.equal(byName.get("cancel_queued_windows_operation").annotations.readOnlyHint,false);
  assert.equal(byName.get("run_windows_operation").annotations.destructiveHint,true);
  assert.equal(byName.get("read_file_lines").annotations.readOnlyHint,true);
  assert.equal(byName.get("search_code").annotations.readOnlyHint,true);
  assert.equal(byName.get("list_process_sessions").annotations.readOnlyHint,true);
  assert.equal(byName.get("list_terminal_sessions").annotations.readOnlyHint,true);
  assert.equal(byName.get("read_process_output").annotations.readOnlyHint,true);
  assert.equal(byName.get("read_terminal_output").annotations.readOnlyHint,true);
  assert.deepEqual(list[1].securitySchemes,[{type:"oauth2",scopes:["openid","email"]}]);
  // Without a bearer, challenge without contacting the upstream service.
  // A forged bearer is tested with a mocked explicit 401 below; tests must
  // not depend on the current Supabase quota or make a live network request.
  for(const auth of [{}]){
    const r=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers(auth),
      body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",
        params:{name:"owner_auth_probe",arguments:{}}})});
    assert.equal(r.status,200);
    const response=await r.json();
    assert.equal(response.result.isError,true);
    assert.match(response.result._meta["mcp/www_authenticate"][0],/resource_metadata=/);
    assert.match(response.result._meta["mcp/www_authenticate"][0],/error="invalid_token"/);
    assert.match(response.result._meta["mcp/www_authenticate"][0],/error_description=/);
  }
});
test("upstream quota is a service failure, not an expired OAuth token", async()=>{
  const original=globalThis.fetch;
  try {
    for(const [status,challenge] of [[401,true],[402,false],[429,false],[503,false],[403,false]]) {
      globalThis.fetch=async()=>({status,json:async()=>({error:"upstream_failure"})});
      const r=await httpFetch(base+"/mcp-oauth",{
        method:"POST",headers:headers({authorization:"Bearer test-owner-token"}),
        body:JSON.stringify({jsonrpc:"2.0",id:88,method:"tools/call",
          params:{name:"owner_auth_probe",arguments:{}}})
      });
      assert.equal(r.status,200);
      const result=(await r.json()).result;
      assert.equal(result.isError,true);
      assert.equal(Boolean(result._meta?.["mcp/www_authenticate"]),challenge,
        "HTTP "+status);
      if(status===402 || status===429 || status===503)
        assert.match(result.content[0].text,/unavailable/);
    }
    // A genuine positive validation continues to work without leaking token.
    globalThis.fetch=async()=>({status:200,json:async()=>({
      ok:true,owner_verified:true,machine_control:false
    })});
    const r=await httpFetch(base+"/mcp-oauth",{
      method:"POST",headers:headers({authorization:"Bearer test-owner-token"}),
      body:JSON.stringify({jsonrpc:"2.0",id:89,method:"tools/call",
        params:{name:"owner_auth_probe",arguments:{}}})
    });
    assert.equal((await r.json()).result.structuredContent.owner_verified,true);
  } finally {
    globalThis.fetch=original;
  }
});
test("health-only tools require signed owner and never expose file/shell",async()=>{
  for(const [name,args] of [
    ["session_context_probe",{}],
    ["submit_machine_health",{}],
    ["poll_machine_health",{command_id:42,nonce:"a".repeat(32)}],
    ["inspect_pr529_ci",{}],
    ["cancel_stale_pr529_ci",{}],
    ["submit_windows_operation",{operation:"desktop_health",payload:{}}],
    ["run_windows_operation",{operation:"desktop_health",payload:{},wait_seconds:1}],
    ["read_file",{path:"D:\\projects\\README.md",wait_seconds:1}],
    ["read_file_lines",{path:"D:\\projects\\README.md",offset:0,length:20}],
    ["search_code",{path:"D:\\projects",query:"test",limit:3}],
    ["list_process_sessions",{}],
    ["list_terminal_sessions",{}],
    ["read_process_output",{session_id:"a".repeat(32),offset:0,max_bytes:1000}],
    ["read_terminal_output",{terminal_id:"a".repeat(32),offset:0,max_bytes:1000}],
    ["submit_admin_powershell",{script:"whoami /user"}],
    ["submit_routed_windows_operation",{operation:"powershell",payload:{script:"whoami"},intent:"system_maintenance"}],
    ["poll_windows_operation",{command_id:1,nonce:"a".repeat(32)}],
    ["cancel_queued_windows_operation",{command_id:1,nonce:"a".repeat(32)}]
  ]){
    const r=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers(),
      body:JSON.stringify({jsonrpc:"2.0",id:8,method:"tools/call",params:{name,arguments:args}})});
    assert.equal(r.status,200);
    const b=(await r.json()).result;
    assert.equal(b.isError,true);
    assert.match(b._meta["mcp/www_authenticate"][0],/invalid_token/);
  }
  for(const invalid of [
    {name:"submit_machine_health",arguments:{path:"D:\\\\secret.txt"}},
    {name:"poll_machine_health",arguments:{command_id:1,nonce:"bad"}},
    {name:"poll_machine_health",arguments:{command_id:1,nonce:"a".repeat(32),extra:true}},
    {name:"cancel_stale_pr529_ci",arguments:{max_cancellations:999}},
    {name:"inspect_pr529_ci",arguments:{repo:"other"}},
    {name:"submit_windows_operation",arguments:{operation:"arbitrary_code",payload:{}}},
    {name:"run_windows_operation",arguments:{operation:"file_read",payload:{},wait_seconds:99}},
    {name:"read_file",arguments:{path:"relative.txt"}},
    {name:"read_file",arguments:{path:"C:\\bad.txt",run_as:"system"}},
    {name:"read_file_lines",arguments:{path:"D:\\valid.txt",length:1001}},
    {name:"search_code",arguments:{path:"D:\\valid.txt",query:"",run_as:"system"}},
    {name:"list_process_sessions",arguments:{run_as:"system"}},
    {name:"list_terminal_sessions",arguments:{wait_seconds:99}},
    {name:"read_process_output",arguments:{session_id:"a".repeat(32),offset:-1}},
    {name:"read_terminal_output",arguments:{terminal_id:"a".repeat(32),run_as:"system"}},
    {name:"submit_admin_powershell",arguments:{script:"whoami",run_as:"system"}},
    {name:"submit_routed_windows_operation",arguments:{operation:"unknown",payload:{}}},
    {name:"poll_windows_operation",arguments:{command_id:1,nonce:"wrong"}},
    {name:"cancel_queued_windows_operation",arguments:{command_id:1,nonce:"wrong"}},
    {name:"cancel_queued_windows_operation",arguments:{command_id:1,nonce:"a".repeat(32),run_as:"system"}},
    {name:"submit_file_write",arguments:{}}
  ]){
    const r=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers(),
      body:JSON.stringify({jsonrpc:"2.0",id:9,method:"tools/call",params:invalid})});
    assert.equal((await r.json()).result.isError,true);
  }
});
test("origin and host constraints deny unsolicited callers",async()=>{
  for(const h of [{origin:"https://example.net"},{host:"untrusted.example"}]){
    const r=await rpc("tools/list",{},1,h);
    assert.ok([403,421].includes(r.status));
  }
});
test("exact ChatGPT browser origins can discover metadata without changing OAuth enforcement",async()=>{
  for (const origin of ["https://chatgpt.com","https://chat.openai.com"]){
    const metadata=await httpFetch(base+"/.well-known/oauth-protected-resource",{
      headers:{host:new URL(ORIGIN).host,origin}
    });
    assert.equal(metadata.status,200);
    assert.equal(metadata.headers.get("access-control-allow-origin"),origin);
    const list=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers({origin}),
      body:JSON.stringify({jsonrpc:"2.0",id:8,method:"tools/list",params:{}})});
    assert.equal(list.status,200);
    assert.equal(list.headers.get("access-control-allow-origin"),origin);
    const preflight=await httpFetch(base+"/mcp-oauth",{method:"OPTIONS",headers:headers({origin,
      "access-control-request-method":"POST",
      "access-control-request-headers":"authorization,content-type"})});
    assert.equal(preflight.status,204);
    assert.equal(preflight.headers.get("access-control-allow-origin"),origin);
  }
  const denied=await httpFetch(base+"/mcp-ci-guard",{method:"POST",headers:headers({origin:"https://chatgpt.com"}),body:"{}"});
  assert.equal(denied.status,403);
  assert.match(denied.headers.get("x-ocn-app-trace-id"),/^[0-9a-f-]{36}$/);
});
test("application 403 is traceable while trusted and absent Origins stay accepted",async()=>{
  const hostile=await httpFetch(base+"/mcp-oauth",{method:"GET",headers:headers({origin:"https://blocked.example"})});
  assert.equal(hostile.status,403);
  assert.match(hostile.headers.get("x-ocn-app-trace-id"),/^[0-9a-f-]{36}$/);
  for(const origin of [undefined,"https://chatgpt.com"]){
    const h=origin?headers({origin}):headers();
    const r=await httpFetch(base+"/mcp-oauth",{method:"GET",headers:h});
    assert.equal(r.status,405);
    assert.equal(r.headers.get("x-ocn-app-trace-id"),null);
  }
});
test("unknown tool never triggers any side effects",async()=>{
  const r=await rpc("tools/call",{name:"run_shell",arguments:{}});
  assert.equal(r.status,200);
  assert.equal((await r.json()).result.isError,true);
});
test("invalid protocol and content-type fail",async()=>{
  assert.equal((await rpc("tools/list",{},1,{"mcp-protocol-version":"next"})).status,400);
  assert.equal((await rpc("tools/list",{},1,{"content-type":"text/plain"})).status,415);
});
test("mcp rejects GET, unknown routes and malformed JSON",async()=>{
  const get=await httpFetch(base+"/mcp",{headers:{host:new URL(ORIGIN).host}});
  assert.equal(get.status,405);
  const nowhere=await httpFetch(base+"/notfound",{headers:{host:new URL(ORIGIN).host}});
  assert.equal(nowhere.status,404);
  const bad=await httpFetch(base+"/mcp",{method:"POST",headers:headers(),body:"{"});
  assert.equal(bad.status,400);
  assert.equal((await bad.json()).error.code,-32700);
});
test("large single MCP JSON body parses without application byte cap",async()=>{
  const r=await rpc("tools/list",{filler:"x".repeat(262144)});
  assert.equal(r.status,200);
  assert.deepEqual((await r.json()).result.tools.map(t=>t.name),["ping"]);
});
test("large one-shot file payload is not blocked before owner authentication",async()=>{
  const body=JSON.stringify({jsonrpc:"2.0",id:41,method:"tools/call",
    params:{name:"submit_windows_operation",arguments:{
      operation:"file_write",payload:{path:"C:\\PR530\\large_file.txt",mode:"text",content:"x".repeat(65536)}
    }}});
  const r=await httpFetch(base+"/mcp-oauth",{method:"POST",headers:headers(),body});
  assert.equal(r.status,200);
  const result=(await r.json()).result;
  assert.equal(result.isError,true);
  assert.match(result._meta["mcp/www_authenticate"][0],/invalid_token/);
});
