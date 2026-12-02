import {makeHandler, createBackend as createCiBackend, TOOLS as CI_TOOLS} from "./pr529-ci-guard.mjs";
import {WINDOWS_TOOLS,validWindowsCall,callWindowsOperation,RUN_WINDOWS_TOOL,validRunWindowsCall,runWindowsOperation,DIRECT_FILE_READ_TOOL,validDirectFileReadCall,directFileReadToWindowsCall,DIRECT_FILE_LINES_TOOL,validDirectFileLinesCall,directFileLinesToWindowsCall,DIRECT_CODE_SEARCH_TOOL,validDirectCodeSearchCall,directCodeSearchToWindowsCall,DIRECT_SESSION_TOOLS,validDirectSessionCall,directSessionToWindowsCall,SESSION_READ_TOOLS,validSessionReadCall,sessionReadToWindowsCall,ADMIN_POWERSHELL_TOOL,validAdminPowerShellCall,adminPowerShellToWindowsCall} from "./windows-tools.mjs";
import {ROUTED_WINDOWS_TOOL,validRoutedCall,prepareRoutedWindowsRequest,UAC_DECIDE_TOOL,validUacDecideCall,prepareUacDecideRequest} from "./router-mcp.mjs";
import {BROWSER_BATCH_TOOL,validBrowserBatch,buildBrowserBatchRequest} from "./browser-batch.mjs";
import {DESKTOP_WRITE_OPERATIONS,validDesktopWritePayload} from "./desktop-operation-policy.mjs";
import {REA_TOOLS,validReaCall,callReaTool} from "./rea-tools.mjs";
import {MEMORY_TOOLS,validMemoryCall,callMemoryTool} from "./memory-tools.mjs";
import {OPTIONAL_DIAGNOSTIC_TOOL,validOptionalDiagnosticCall,prepareOptionalDiagnostic,planOptionalDiagnosticAdmission} from "./optional-diagnostic-admission.mjs";
const ciBackend = createCiBackend();
// Owner OAuth MCP endpoint: public ping and owner-bound Windows operations.
// Authentication remains in the signed Supabase OAuth validator.
// Authentication for each protected call remains in Supabase's signed ES256
// token validator, not in client-supplied JSON or this publicly exposed host.
import { createServer } from "node:http";
import {summarizeSessionContext} from "./session-context-probe.mjs";
import {createRequestTelemetry,classifyRequestOrigin} from "./request-telemetry.mjs";
const DIRECT_BROWSER_OPERATIONS = Object.freeze([
  "browser_status","browser_connect","browser_tab_list","browser_snapshot"
]);
const DIRECT_BROWSER_TOOLS = DIRECT_BROWSER_OPERATIONS.map(name=>({
  name,
  description: "Owner-OAuth-bound browser operation. Queues execution exclusively in the existing limited interactive Windows Agent and returns command_id/nonce. Poll with poll_windows_operation; this does not establish Chrome connection by itself.",
  inputSchema: {type:"object",properties:{},additionalProperties:false},
  securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
  annotations:{
    readOnlyHint:name!=="browser_connect",
    destructiveHint:false,
    openWorldHint:false
  }
}));
// Expose already-installed target-bound Desktop Agent operations as one owner-only
// typed MCP tool. This adds no new Windows privileges or alternative executor.
const DESKTOP_INTERACT_TOOL=Object.freeze({
  name:"desktop_interact",
  description:"Control the owner's Windows Desktop Agent: focus/close windows, mouse move/click/drag/scroll via mouse_click gesture, fast Unicode keyboard_type, key presses and UI Automation controls. Click and keystroke payloads MUST carry the currently verified expected_hwnd (and optionally expected_title_contains); the agent rechecks the foreground and takes a short-lived desktop lease. No elevated GUI, no UAC bypass. Returns queued command_id/nonce; poll_windows_operation for the actual result.",
  inputSchema:{type:"object",properties:{
    operation:{type:"string",enum:DESKTOP_WRITE_OPERATIONS},
    payload:{type:"object",additionalProperties:true,
      description:"Operation-specific fields. mouse_move: x,y. mouse_click: expected_hwnd and optional expected_title_contains; ordinary click uses x,y,button,clicks,interval_ms; gesture=drag uses start_x,start_y,end_x,end_y,steps,duration_ms; gesture=scroll uses x,y,direction(up/down/left/right),notches. keyboard_type: expected_hwnd,text, optional expected_title_contains,interval_ms; long text auto-pastes via clipboard when original clipboard is safe plain text, otherwise uses paced typing. key_press: expected_hwnd,key, optional modifiers,expected_title_contains. window_focus/window_close: hwnd. uia_invoke: hwnd and name or automation_id. uia_set_value: hwnd,name or automation_id,value."}
  },required:["operation","payload"],additionalProperties:false},
  securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
  annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:false}
});
const PORT = Number(process.env.PORT || 10000);
const ORIGIN = process.env.OCN_PUBLIC_ORIGIN || "";
// Explicit browser origins only; OAuth bearer and owner checks are unchanged.
const TRUSTED_BROWSER_ORIGINS = new Set(["https://chatgpt.com","https://chat.openai.com"]);
// Bounded rejection telemetry only; never log Authorization, cookies, or request bodies.
let originAuditWindow = 0;
let originAuditCount = 0;
function auditRejectedBrowserOrigin(req) {
  const now = Date.now();
  if (now - originAuditWindow >= 60_000) { originAuditWindow = now; originAuditCount = 0; }
  if (originAuditCount++ >= 12) return;
  console.warn(JSON.stringify({
    event:"ocn_origin_forbidden",
    trace_id:typeof req._ocnTraceId === "string" ? req._ocnTraceId : null,
    route:req.url === "/mcp-oauth" ? "mcp-oauth" : "other",
    origin_class:classifyRequestOrigin(req.headers.origin),
    reason:req.url === "/mcp-ci-guard" ? "privileged_route_disallows_browser_origin" : "origin_not_allowlisted"
  }));
}
const VERSIONS = new Set(["2025-03-26","2025-06-18","2025-11-25","2026-07-28"]);
const ISSUER = "https://ouxniljtjxnrkwakkvbv.supabase.co/auth/v1";
// No application-layer fixed JSON body byte limit. Transport/runtime capacity still applies.
const HEALTH_EDGE = "https://ouxniljtjxnrkwakkvbv.supabase.co/functions/v1/ocn-owner-health-dispatch";
const QUEUE_PRESSURE_TOOL = Object.freeze({
  name:"queue_pressure_status",
  description:"Read-only owner-OAuth queue pressure summary (no Windows task is submitted). Advisory: defer only optional duplicate diagnostics when congested; never block heartbeats, completion receipts or owner-authorized recovery.",
  inputSchema:{type:"object",properties:{},additionalProperties:false},
  securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
  annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}
});
function resource() {
  try {
    const u = new URL(ORIGIN);
    if (u.protocol !== "https:" || u.origin !== ORIGIN || u.pathname !== "/" ||
        u.username || u.password || u.search || u.hash) return null;
  } catch { return null; }
  return {resource:ORIGIN,authorization_servers:[ISSUER],scopes_supported:["openid","email"]};
}
function respond(res,status,value,extra={}) {
  res.writeHead(status,{
    "cache-control":"no-store",
    "x-content-type-options":"nosniff",
    "content-security-policy":"default-src 'none'",
    // Identify application-level 403; edge-generated denials lack this marker.
    ...(status===403 && typeof res._ocnTraceId==="string"
      ? {"x-ocn-app-trace-id":res._ocnTraceId} : {}),
    ...(res._ocnTrustedBrowserOrigin ? {
      "access-control-allow-origin":res._ocnTrustedBrowserOrigin,
      "vary":"Origin"
    } : {}),
    ...(value===null?{}:{"content-type":"application/json; charset=utf-8"}),
    ...extra,
  });
  res.end(value===null?"":JSON.stringify(value));
}
const err=(id,code,message)=>({jsonrpc:"2.0",id,error:{code,message}});
const ok=(id,result)=>({jsonrpc:"2.0",id,result});
function toolList(oauthProbe=false){
  const listed = [
    {name:"ping",description:"Public protocol canary; no machine access.",
      inputSchema:{type:"object",properties:{},additionalProperties:false},
      securitySchemes:[{type:"noauth"}],
      annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}}
  ];
  if (oauthProbe) listed.push({
    name:"owner_auth_probe",
    description:"Check a signed, current owner OAuth session. Does not grant Windows tools.",
    inputSchema:{type:"object",properties:{},additionalProperties:false},
    securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
    annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}
  });
  if (oauthProbe) listed.push({
    name:"session_context_probe",
    description:"Owner-OAuth-protected read-only metadata diagnostic. Returns a process-scoped, keyed session correlation tag and presence flags, never raw conversation or user identifiers; client metadata is NOT provenance or authorization proof.",
    inputSchema:{type:"object",properties:{},additionalProperties:false},
    securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
    annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}
  });
  if (oauthProbe) for (const [name,description,properties,required] of [
    ["submit_machine_health","Request a bounded owner/device-specific Windows health diagnostic; no files or shell.",{},[]],
    ["poll_machine_health","Check only a matching device-health command receipt and minimal readiness.",{
      command_id:{type:"integer",minimum:1},
      nonce:{type:"string",pattern:"^[0-9a-f]{32}$"}
    },["command_id","nonce"]]
  ]) listed.push({
    name,description,
    inputSchema:{type:"object",properties,required,additionalProperties:false},
    securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
    annotations:{readOnlyHint:name==="poll_machine_health",destructiveHint:false,openWorldHint:false}
  });
  // Reuse the already-installed OCN OAuth Probe plugin; no new ChatGPT plugin required.
  if (oauthProbe) listed.push(...CI_TOOLS,...WINDOWS_TOOLS,RUN_WINDOWS_TOOL,DIRECT_FILE_READ_TOOL,DIRECT_FILE_LINES_TOOL,DIRECT_CODE_SEARCH_TOOL,...DIRECT_SESSION_TOOLS,...SESSION_READ_TOOLS,...DIRECT_BROWSER_TOOLS,BROWSER_BATCH_TOOL,DESKTOP_INTERACT_TOOL,...REA_TOOLS,...MEMORY_TOOLS,ADMIN_POWERSHELL_TOOL,ROUTED_WINDOWS_TOOL,UAC_DECIDE_TOOL,QUEUE_PRESSURE_TOOL,OPTIONAL_DIAGNOSTIC_TOOL);
  return listed;
}
function ownerChallenge(){
  const challenge='Bearer resource_metadata="'+ORIGIN+
    '/.well-known/oauth-protected-resource", error="invalid_token", error_description="Verified owner OAuth session required", scope="openid email"';
  return {content:[{type:"text",text:"Verified owner OAuth session required."}],
          isError:true,_meta:{"mcp/www_authenticate":[challenge]}};
}
async function callHealthEdge(bearer,action,args){
  if (!bearer.startsWith("Bearer ") || bearer.length>8200) return {unauthorized:true};
  try{
    const payload=action==="poll_machine_health" ?
      {action,command_id:args.command_id,nonce:args.nonce} : {action};
    const response=await fetch(HEALTH_EDGE,{
      method:"POST",
      headers:{"content-type":"application/json","authorization":bearer},
      body:JSON.stringify(payload),
      signal:AbortSignal.timeout(8500),
    });
    const body=await response.json();
    if (response.status===401) return {unauthorized:true};
    if (response.status===429) return {error:"Device health diagnostic rate-limited"};
    if (!([200,202].includes(response.status) && body?.ok===true))
      return {error:"Device health diagnostic unavailable"};
    if (action==="submit_machine_health"){
      if (response.status!==202 || !Number.isSafeInteger(body.command_id) ||
          typeof body.nonce!=="string" || !/^[0-9a-f]{32}$/.test(body.nonce) ||
          body.status!=="queued") return {error:"Invalid health queue receipt"};
      return {value:{command_id:body.command_id,nonce:body.nonce,status:"queued"}};
    }
    if (response.status!==200 || !Number.isSafeInteger(body.command_id) ||
        !["queued","claimed","completed","failed","cancelled","expired"].includes(body.status) ||
        typeof body.ready!=="boolean") return {error:"Invalid health status receipt"};
    return {value:{command_id:body.command_id,status:body.status,ready:body.ready}};
  }catch{return {error:"Device health diagnostic unavailable"};}
}
async function callQueuePressureEdge(bearer) {
  if (!bearer.startsWith("Bearer ") || bearer.length>8200) return {unauthorized:true};
  try {
    const r = await fetch(HEALTH_EDGE,{
      method:"POST",headers:{"content-type":"application/json","authorization":bearer},
      body:JSON.stringify({action:"queue_pressure_status"}),
      signal:AbortSignal.timeout(8500)
    });
    if(r.status===401)return {unauthorized:true};
    if(r.status!==200)return {error:"Queue pressure telemetry unavailable"};
    const x=await r.json();
    if(x?.ok!==true || x.mutated_state!==false ||
       typeof x.reason!=="string" ||
       typeof x.advisory_admit_nonessential_diagnostics!=="boolean" ||
       typeof x.active_queue_complete!=="boolean" ||
       !x.counts || !["queued","claimed","running"].every(k=>
         Number.isSafeInteger(x.counts[k]) && x.counts[k]>=0))
      return {error:"Queue pressure telemetry invalid"};
    // Keep responses to the exact metadata schema, independent of edge extensions.
    return {value:{
      ok:true,mutated_state:false,reason:x.reason.slice(0,80),
      advisory_admit_nonessential_diagnostics:x.advisory_admit_nonessential_diagnostics,
      heartbeat_age_s:Number.isInteger(x.heartbeat_age_s)?x.heartbeat_age_s:null,
      agent_phase:typeof x.agent_phase==="string"?x.agent_phase.slice(0,64):null,
      claims_enabled:typeof x.claims_enabled==="boolean"?x.claims_enabled:null,
      active_queue_complete:x.active_queue_complete,
      counts:{queued:x.counts.queued,claimed:x.counts.claimed,running:x.counts.running},
      oldest_queued_age_s:Number.isInteger(x.oldest_queued_age_s)?x.oldest_queued_age_s:null,
      oldest_claimed_age_s:Number.isInteger(x.oldest_claimed_age_s)?x.oldest_claimed_age_s:null,
      near_expiry_queued:Number.isInteger(x.near_expiry_queued)?x.near_expiry_queued:0
    }};
  }catch{return {error:"Queue pressure telemetry unavailable"};}
}
async function handle(req,res){
  const meta=resource();
  if (req.url==="/healthz" && req.method==="GET")
    return respond(res,200,{healthy:true,privileged:false,oauth_enabled:false});
  if (!meta) return respond(res,503,{error:"Pinned HTTPS resource missing"});
  if (req.headers.host!==new URL(ORIGIN).host)
    return respond(res,421,{error:"Unrecognized Host"});
  if (req.headers.origin!==undefined){
    if (!TRUSTED_BROWSER_ORIGINS.has(req.headers.origin) || req.url==="/mcp-ci-guard") {
      auditRejectedBrowserOrigin(req);
      return respond(res,403,{error:"Untrusted browser origin"});
    }
    res._ocnTrustedBrowserOrigin=req.headers.origin;
  }
  // Preflight only for OAuth discovery and MCP routes, never privileged bypasses.
  if (req.method==="OPTIONS" && res._ocnTrustedBrowserOrigin){
    if (!["/.well-known/oauth-protected-resource","/mcp","/mcp-oauth"].includes(req.url))
      return respond(res,405,{error:"Unsupported preflight path"});
    return respond(res,204,null,{
      "access-control-allow-methods":"GET, POST, OPTIONS",
      "access-control-allow-headers":"authorization, content-type, accept, mcp-protocol-version",
      "access-control-max-age":"300"
    });
  }
  if (req.url==="/.well-known/oauth-protected-resource")
    return req.method==="GET" ? respond(res,200,meta) : respond(res,405,{error:"Method not allowed"});
  // PR529 guard has an independent, owner-OAuth-bound entrypoint.
  if (req.url === "/mcp-ci-guard")
    return makeHandler({origin:ORIGIN})(req,res);
  const oauthProbePath = req.url === "/mcp-oauth";
  if (req.url!=="/mcp" && !oauthProbePath)
    return respond(res,404,{error:"Not found"});
  if (req.method!=="POST") return respond(res,405,{error:"MCP requires POST"});
  if (req.headers["content-type"]?.split(";")[0]?.trim()?.toLowerCase()!=="application/json")
    return respond(res,415,{error:"Expected JSON"});
  const accept=String(req.headers.accept||"");
  if (!accept.includes("application/json")||!accept.includes("text/event-stream"))
    return respond(res,406,{error:"MCP Accept required"});
  if (req.headers["mcp-protocol-version"] &&
      !VERSIONS.has(req.headers["mcp-protocol-version"]))
    return respond(res,400,err(null,-32600,"Unsupported protocol version"));
  // One MCP request remains one JSON-RPC message (no client-side chunking).
  // Avoid arbitrary size rejection; Node/Render may still enforce their own limits.
  const chunks=[];
  for await (const chunk of req){
    chunks.push(chunk);
  }
  let message;
  try{message=JSON.parse(Buffer.concat(chunks).toString("utf8"));}
  catch{return respond(res,400,err(null,-32700,"Parse error"));}
  if (!message || typeof message!=="object" || Array.isArray(message) || message.jsonrpc!=="2.0")
    return respond(res,400,err(null,-32600,"Invalid JSON-RPC"));
  const id=message.id, method=message.method;
  const notification=method==="notifications/initialized";
  if (!notification && !(typeof id==="string" && id.length<=100 || Number.isSafeInteger(id)))
    return respond(res,400,err(null,-32600,"Request ID required"));
  if (message.params!==undefined &&
      (!message.params || typeof message.params!=="object" || Array.isArray(message.params)))
    return respond(res,400,err(id,-32602,"Invalid params"));
  if (notification) return respond(res,202,null);
  if (method==="initialize"){
    const ver=message.params?.protocolVersion;
    if (!VERSIONS.has(ver)) return respond(res,200,err(id,-32602,"Unsupported protocol"));
    return respond(res,200,ok(id,{
      protocolVersion:ver,
      capabilities:{tools:{listChanged:false}},
      serverInfo:{name:"ocn-unprivileged-ping-canary",version:"0.1.0"}
    }));
  }
  if (method==="ping") return respond(res,200,ok(id,{}));
  if (method==="tools/list")
    return respond(res,200,ok(id,{tools:toolList(oauthProbePath)}));
  if (method!=="tools/call") return respond(res,200,err(id,-32601,"Method not found"));
  if (!message.params || typeof message.params!=="object" ||
      !message.params.arguments || typeof message.params.arguments!=="object" ||
      Array.isArray(message.params.arguments))
    return respond(res,200,ok(id,{content:[{type:"text",text:"Invalid tool arguments"}],isError:true}));
  const args=message.params.arguments;
  const tool=message.params.name;
  const keys=Object.keys(args).sort().join(",");
  const exactEmpty=(keys==="");
  const validCall=tool==="poll_machine_health" ?
    keys==="command_id,nonce" && Number.isSafeInteger(args.command_id) &&
    args.command_id>0 && typeof args.nonce==="string" && /^[0-9a-f]{32}$/.test(args.nonce) :
    (oauthProbePath && tool==="cancel_stale_pr529_ci") ?
      (exactEmpty || (keys==="max_cancellations" &&
        Number.isInteger(args.max_cancellations) && args.max_cancellations>=1 &&
        args.max_cancellations<=25)) :
    (oauthProbePath && ["submit_windows_operation","poll_windows_operation","cancel_queued_windows_operation"].includes(tool)) ?
      validWindowsCall(tool,args) :
    (oauthProbePath && tool==="run_windows_operation") ? validRunWindowsCall(args) :
    (oauthProbePath && tool==="read_file") ? validDirectFileReadCall(args) :
    (oauthProbePath && tool==="read_file_lines") ? validDirectFileLinesCall(args) :
    (oauthProbePath && tool==="search_code") ? validDirectCodeSearchCall(args) :
    (oauthProbePath && DIRECT_SESSION_TOOLS.some(x=>x.name===tool)) ? validDirectSessionCall(tool,args) :
    (oauthProbePath && SESSION_READ_TOOLS.some(x=>x.name===tool)) ? validSessionReadCall(tool,args) :
    (oauthProbePath && tool==="submit_routed_windows_operation") ? validRoutedCall(args) :
    (oauthProbePath && tool==="uac_decide") ? validUacDecideCall(args) :
    (oauthProbePath && tool==="submit_admin_powershell") ? validAdminPowerShellCall(args) :
    (oauthProbePath && tool==="submit_optional_diagnostic") ? validOptionalDiagnosticCall(args) :
    (oauthProbePath && tool==="desktop_interact") ?
      keys==="operation,payload" && DESKTOP_WRITE_OPERATIONS.includes(args.operation) &&
      validDesktopWritePayload(args.operation,args.payload) :
    (oauthProbePath && tool==="browser_batch") ? validBrowserBatch(args) :
    (oauthProbePath && typeof tool==="string" && tool.startsWith("rea_")) ? validReaCall(tool,args) :
    (oauthProbePath && typeof tool==="string" && tool.startsWith("memory_")) ? validMemoryCall(tool,args) : exactEmpty;
  if (!validCall)
    return respond(res,200,ok(id,{content:[{type:"text",text:"Invalid tool arguments"}],isError:true}));
  if (message.params.name==="ping")
    return respond(res,200,ok(id,{content:[{type:"text",text:'{"pong":true,"privileged":false}'}],
      structuredContent:{pong:true,privileged:false},isError:false}));
  if (oauthProbePath && (tool==="owner_auth_probe" || tool==="session_context_probe")){
    // A real signed owner/session check is required; never accept a dummy bearer.
    // The validator is separately pinned and has NO machine-control actions.
    let verified=false;
    const bearer=String(req.headers.authorization||"");
    if (bearer.startsWith("Bearer ") && bearer.length<=8200) {
      try {
        const result=await fetch(
          "https://ouxniljtjxnrkwakkvbv.supabase.co/functions/v1/ocn-oauth-validator",{
          method:"POST",
          headers:{"content-type":"application/json","authorization":bearer},
          body:JSON.stringify({action:"owner_auth_probe"}),
          signal:AbortSignal.timeout(6000),
        });
        const body=await result.json();
        verified=result.status===200 && body?.ok===true && body?.owner_verified===true &&
          body?.machine_control===false;
      } catch {
        verified=false;
      }
    }
    if (verified && tool==="session_context_probe") {
      const summary={...summarizeSessionContext(message.params._meta),owner_oauth_verified:true};
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(summary)}],
        structuredContent:summary,isError:false
      }));
    }
    if (verified) return respond(res,200,ok(id,{
      content:[{type:"text",text:"Verified owner OAuth session. No machine permissions."}],
      structuredContent:{owner_verified:true,privileged:false},isError:false
    }));
    const challenge='Bearer resource_metadata="'+ORIGIN+
      '/.well-known/oauth-protected-resource", error="invalid_token", error_description="Verified owner OAuth session required", scope="openid email"';
    return respond(res,200,ok(id,{
      content:[{type:"text",text:"Authentication required. No machine permissions."}],
      isError:true,
      _meta:{"mcp/www_authenticate":[challenge]}
    }));
  }
  if (oauthProbePath && tool==="submit_optional_diagnostic") {
    // Separate opt-in lane: never reject or alter legacy owner-authorized
    // submissions, completion receipts, heartbeat or emergency recovery.
    const bearer=String(req.headers.authorization||"");
    const pressure=await callQueuePressureEdge(bearer);
    if(pressure.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    const plan=planOptionalDiagnosticAdmission(pressure.value);
    if(!plan.admitted) {
      const deferred={deferred:true,queued:false,reason:plan.reason,
        operation:args.operation};
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(deferred)}],
        structuredContent:deferred,isError:false
      }));
    }
    const request=prepareOptionalDiagnostic(args);
    if(!validWindowsCall("submit_windows_operation",request))
      return respond(res,200,ok(id,{
        content:[{type:"text",text:"Invalid optional diagnostic"}],isError:true
      }));
    const dispatched=await callWindowsOperation(bearer,"submit_windows_operation",request);
    if(dispatched.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(dispatched.value) {
      const receipt={...dispatched.value,admission_mode:"optional_preflight"};
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(receipt)}],
        structuredContent:receipt,isError:false
      }));
    }
    return respond(res,200,ok(id,{
      content:[{type:"text",text:dispatched.error||"Optional diagnostic unavailable"}],
      isError:true
    }));
  }
  if (oauthProbePath && tool==="queue_pressure_status") {
    const result=await callQueuePressureEdge(String(req.headers.authorization||""));
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Queue pressure telemetry unavailable"}],
      isError:true
    }));
  }
  if (oauthProbePath && (tool==="submit_machine_health" || tool==="poll_machine_health")){
    const result=await callHealthEdge(String(req.headers.authorization||""),tool,args);
    if (result.unauthorized) return respond(res,200,ok(id,ownerChallenge()));
    if (result.value) return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Device diagnostic unavailable"}],isError:true
    }));
  }
  // Owner-OAuth desktop control alias: retains the shared Render/Edge payload
  // validation, interactive Desktop Agent, target checks and signed receipt.
  if (oauthProbePath && tool==="desktop_interact") {
    const result=await callWindowsOperation(String(req.headers.authorization||""),
      "submit_windows_operation",{operation:args.operation,payload:args.payload});
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Desktop operation unavailable"}],isError:true
    }));
  }
  // Direct discoverable browser tools are narrow aliases of the same signed
  // Windows queue operation. Never spawn or control Chrome in this public host.
  // A receipt means only "queued", not a completed browser operation.
  if (oauthProbePath && DIRECT_BROWSER_OPERATIONS.includes(tool)) {
    const result=await callWindowsOperation(String(req.headers.authorization||""),
      "submit_windows_operation",{operation:tool,payload:{}});
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Browser operation unavailable"}],isError:true
    }));
  }
  // Extended Playwright tools are delivered as one typed owner/device-bound
  // browser_batch_unified queue operation. Render never starts Chrome or reads
  // local files, and reuse_session cannot opt out of the durable host.
  if (oauthProbePath && tool==="browser_batch") {
    const prepared=buildBrowserBatchRequest(args);
    const result=await callWindowsOperation(String(req.headers.authorization||""),
      "submit_windows_operation",prepared);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Browser batch unavailable"}],isError:true
    }));
  }
  // Native memory tool names reuse the EXISTING owner-OAuth and Windows queue.
  // These return queued command IDs, never assert the memory result is complete.
  if (oauthProbePath && MEMORY_TOOLS.some(x=>x.name===tool)) {
    const result=await callMemoryTool(String(req.headers.authorization||""),tool,args);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Local memory operation unavailable"}],isError:true
    }));
  }
  // REA is dispatched only through existing Supabase-verified owner OAuth and
  // the limited Windows Agent. No Render-side REA process, file access or secret.
  if (oauthProbePath && REA_TOOLS.some(x=>x.name===tool)) {
    const result=await callReaTool(String(req.headers.authorization||""),tool,args);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"REA dispatch unavailable"}],isError:true
    }));
  }
  // Discoverable Cloud Admin route. Translate strict inputs into the SAME signed
  // owner/device-bound Windows operation used by the legacy generic tool.
  if(oauthProbePath && tool==="submit_admin_powershell"){
    const prepared=adminPowerShellToWindowsCall(args);
    const result=await callWindowsOperation(String(req.headers.authorization||""),
      "submit_windows_operation",prepared);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Cloud Admin PowerShell unavailable"}],isError:true
    }));
  }
  // One-call UAC consent command using the same owner OAuth and Windows queue.
  // No new privilege plane and no user-interaction handoff: the SYSTEM bridge
  // validates the active secure-desktop dialog and the expected app name.
  if(oauthProbePath && tool==="uac_decide"){
    const p=prepareUacDecideRequest(args);
    if(!p.ok)return respond(res,200,ok(id,{
      content:[{type:"text",text:p.error}],isError:true
    }));
    const target={operation:p.operation,payload:p.payload,
      wait_seconds:p.wait_seconds};
    const result=await runWindowsOperation(
      String(req.headers.authorization||""),target);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value){
      const receipt=result.value;
      const terminal=receipt.terminal===true;
      const succeeded=receipt.status==="completed" &&
        receipt.execution_state==="SUCCEEDED" &&
        (receipt.detail?.returncode===undefined || receipt.detail.returncode===0) &&
        String(receipt.detail?.stdout||"").includes(
          "CONSENT_DISMISSED_AFTER_"+args.decision);
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(receipt)}],
        structuredContent:receipt,
        isError:terminal && !succeeded
      }));
    }
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"UAC decision unavailable"}],
      isError:true
    }));
  }
  // Deterministic routing into the existing signed owner-bound Windows queue.
  // This selects an execution plane; local service authorization stays intact.
  if(oauthProbePath && tool==="submit_routed_windows_operation"){
    const p=prepareRoutedWindowsRequest(args);
    if(!p.ok)return respond(res,200,ok(id,{
      content:[{type:"text",text:p.error}],isError:true
    }));
    const target={operation:p.operation,payload:p.payload};
    if(!validWindowsCall("submit_windows_operation",target))
      return respond(res,200,ok(id,{
        content:[{type:"text",text:"Unsupported or invalid routed Windows operation"}],isError:true
      }));
    const result=await callWindowsOperation(String(req.headers.authorization||""),
      "submit_windows_operation",target);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Routed operation unavailable"}],isError:true
    }));
  }
  // Single-call bounded wait reuses the same owner-bound queue and receipt
  // endpoint. A pending or interrupted wait retains the ORIGINAL task ID.
  if(oauthProbePath && (["run_windows_operation","read_file","read_file_lines","search_code"].includes(tool) ||
      DIRECT_SESSION_TOOLS.some(x=>x.name===tool) ||
      SESSION_READ_TOOLS.some(x=>x.name===tool))){
    const prepared=tool==="read_file"?directFileReadToWindowsCall(args):
      tool==="read_file_lines"?directFileLinesToWindowsCall(args):
      tool==="search_code"?directCodeSearchToWindowsCall(args):
      DIRECT_SESSION_TOOLS.some(x=>x.name===tool)?directSessionToWindowsCall(tool,args):
      SESSION_READ_TOOLS.some(x=>x.name===tool)?sessionReadToWindowsCall(tool,args):args;
    const result=await runWindowsOperation(String(req.headers.authorization||""),prepared);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    if(result.value){
      const receipt=result.value;
      const failed=receipt.terminal===true &&
        !(receipt.status==="completed" && receipt.execution_state==="SUCCEEDED");
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(receipt)}],
        structuredContent:receipt,isError:failed
      }));
    }
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Windows task unavailable"}],isError:true
    }));
  }
  // Signed Windows queue submit, poll or race-safe queued cancellation.
  if (oauthProbePath && ["submit_windows_operation","poll_windows_operation",
      "cancel_queued_windows_operation"].includes(tool)){
    const result=await callWindowsOperation(String(req.headers.authorization||""),tool,args);
    if(result.unauthorized)return respond(res,200,ok(id,ownerChallenge()));
    // A lost cancellation race or uncertain network reply is never a success.
    if(result.conflict||result.uncertain){
      const receipt=result.conflict||result.uncertain;
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(receipt)}],
        structuredContent:receipt,isError:true
      }));
    }
    if(result.value)return respond(res,200,ok(id,{
      content:[{type:"text",text:JSON.stringify(result.value)}],
      structuredContent:result.value,isError:false
    }));
    return respond(res,200,ok(id,{
      content:[{type:"text",text:result.error||"Windows operation unavailable"}],
      isError:true
    }));
  }
  // CI Guard is owner-bound and disabled for writes until separately configured.
  if (oauthProbePath && (tool==="inspect_pr529_ci" || tool==="cancel_stale_pr529_ci")) {
    if (!(await ciBackend.authenticated(String(req.headers.authorization||""))))
      return respond(res,200,ok(id,ownerChallenge()));
    try {
      const data=tool==="inspect_pr529_ci" ? await ciBackend.scan() :
        await ciBackend.cancel(args.max_cancellations??15);
      return respond(res,200,ok(id,{
        content:[{type:"text",text:JSON.stringify(data)}],
        structuredContent:data,isError:false
      }));
    } catch(e) {
      const message=e?.message==="GITHUB_NOT_CONFIGURED" ?
        "GitHub Actions credential has not been configured" :
        e?.message==="WRITES_DISABLED" ?
        "CI Guard cancellation remains disabled" :
        "CI Guard unavailable or request denied";
      return respond(res,200,ok(id,{
        content:[{type:"text",text:message}],isError:true
      }));
    }
  }
  return respond(res,200,ok(id,{content:[{type:"text",text:"Unknown tool"}],isError:true}));
}
// Temporary, opt-in, read-only GitHub credential preflight.
// No token, response body, commit SHA, or error message enters the logs.
async function runPr529CredentialPreflight(){
  const api="https://api.github.com/repos/oconnoroliver655-netizen/chatgpt-local-bridge";
  let pullRead=false,actionsRead=false;
  try {
    const pr=await ciBackend.github("GET",api+"/pulls/529");
    pullRead=pr?.state==="open" &&
      pr?.head?.ref==="feature/ocn-owner-bound-mcp-files-20261013" &&
      /^[a-f0-9]{40}$/i.test(pr?.head?.sha||"");
  } catch {}
  try {
    const runs=await ciBackend.github("GET",api+"/actions/runs?per_page=1");
    actionsRead=Array.isArray(runs?.workflow_runs);
  } catch {}
  console.log(JSON.stringify({
    event:"PR529_CREDENTIAL_PREFLIGHT",
    pull_request_read:pullRead,actions_read:actionsRead,mutations:false
  }));
}
export function start(port=PORT){
  const observeRequest=createRequestTelemetry();
  const server=createServer((req,res)=>{
    observeRequest(req,res);
    handle(req,res).catch(()=>respond(res,500,{error:"Internal error"}));
  });
  server.listen(port,"0.0.0.0");
  if(process.env.PR529_CREDENTIAL_PREFLIGHT==="true"){
    server.once("listening",()=>{void runPr529CredentialPreflight().catch(()=>{
      console.log(JSON.stringify({event:"PR529_CREDENTIAL_PREFLIGHT",status:"unavailable",mutations:false}));
    });});
  }
  return server;
}
if (process.argv[1] && import.meta.url===new URL("file://"+process.argv[1]).href) start();
