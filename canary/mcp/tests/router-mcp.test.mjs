import test from "node:test";
import assert from "node:assert/strict";
import {ROUTED_WINDOWS_TOOL,validRoutedCall,prepareRoutedWindowsRequest,UAC_DECIDE_TOOL,validUacDecideCall,prepareUacDecideRequest} from "../router-mcp.mjs";
test("OAuth tool discovery metadata is scoped to owner",()=>{
 assert.equal(ROUTED_WINDOWS_TOOL.name,"submit_routed_windows_operation");
 assert.deepEqual(ROUTED_WINDOWS_TOOL.securitySchemes,[{type:"oauth2",scopes:["openid","email"]}]);
 assert.equal(ROUTED_WINDOWS_TOOL.annotations.destructiveHint,true);
 assert.equal(ROUTED_WINDOWS_TOOL.inputSchema.additionalProperties,false);
});
test("simple service task routes SYSTEM over original signed queue",()=>{
 const q=prepareRoutedWindowsRequest({operation:"powershell",payload:{script:"Stop-Service Spooler"}});
 assert.deepEqual(q,{ok:true,operation:"powershell",payload:{script:"Stop-Service Spooler",run_as:"system"},execution_plane:"cloud-admin"});
});
test("browser operation stays in limited user session",()=>{
 const q=prepareRoutedWindowsRequest({operation:"browser_status",payload:{}});
 assert.deepEqual(q,{ok:true,operation:"browser_status",payload:{},execution_plane:"desktop-user"});
});
test("explicit administrative request routes to SYSTEM",()=>{
 const q=prepareRoutedWindowsRequest({operation:"powershell",intent:"system_maintenance",payload:{script:"whoami /user"}});
 assert.equal(q.payload.run_as,"system");
});
test("interactive admin dispatches only fixed UAC NO to owner SYSTEM bridge",()=>{
 const job={operation:"powershell",intent:"interactive_admin",payload:{uac_decision:"NO"}};
 assert.equal(validRoutedCall(job),true);
 const request=prepareRoutedWindowsRequest(job);
 assert.equal(request.ok,true);
 assert.equal(request.execution_plane,"cloud-admin-uac");
 assert.equal(request.operation,"powershell");
 assert.equal(request.payload.run_as,"system");
 assert.match(request.payload.script,/OcnUacBridge\.exe/);
 assert.match(request.payload.script,/--request NO/);
});
test("targeted YES reaches same signed SYSTEM queue without a second browser interaction",()=>{
 const r=prepareRoutedWindowsRequest({operation:"powershell",intent:"interactive_admin",
   payload:{uac_decision:"YES",expected_app:"NexaDesk"}});
 assert.equal(r.ok,true);
 assert.equal(r.execution_plane,"cloud-admin-uac");
 assert.equal(r.payload.run_as,"system");
 assert.match(r.payload.script,/--request YES TmV4YURlc2s=/);
});
test("test-only Microsoft CMD YES reaches helper while arbitrary admin GUI rejects",()=>{
 const yes=prepareRoutedWindowsRequest({operation:"powershell",intent:"interactive_admin",payload:{uac_decision:"YES_TEST_CMD"}});
 assert.equal(yes.ok,true);
 assert.equal(yes.execution_plane,"cloud-admin-uac");
 assert.match(yes.payload.script,/--request YES/);
 for(const job of [
  {operation:"powershell",intent:"interactive_admin",payload:{uac_decision:"YES"}},
  {operation:"powershell",intent:"interactive_admin",payload:{script:"whoami"}},
  {operation:"window_list",intent:"interactive_admin",payload:{}}
 ]){
  assert.equal(validRoutedCall(job),true);
  assert.deepEqual(prepareRoutedWindowsRequest(job),
   {ok:false,error:"INTERACTIVE_ADMIN_REQUIRES_TYPED_VERIFIED_UAC_ACTION"});
 }
});
test("other rejected jobs never dispatch",()=>{
 const cases=[
 {operation:"powershell",payload:{script:"whoami",run_as:"system"}},
 {operation:"browser_status",intent:"system_maintenance",payload:{}},
 {operation:"exec",payload:{argv:["whoami.exe"]}},
 ];
 for(const job of cases){
  assert.equal(validRoutedCall(job),true);
  assert.equal(prepareRoutedWindowsRequest(job).ok,false);
 }
});
test("schema-invalid operations and fields fail",()=>{
 const cases=[{operation:"bogus",payload:{}},
 {operation:"powershell",payload:[]},
 {operation:"powershell",payload:{script:"x"},extra:1},
 {operation:"powershell",payload:{} ,intent:"something"},
 {},null];
 for(const job of cases)assert.equal(validRoutedCall(job),false);
});

test("direct UAC decision tool exposes owner-bound 1-call wait",()=>{
 assert.equal(UAC_DECIDE_TOOL.name,"uac_decide");
 assert.equal(UAC_DECIDE_TOOL.inputSchema.required[0],"decision");
 assert.deepEqual(UAC_DECIDE_TOOL.securitySchemes,
   [{type:"oauth2",scopes:["openid","email"]}]);
 const yes={decision:"YES",expected_app:"Windows PowerShell 5.1"};
 assert.equal(validUacDecideCall(yes),true);
 const p=prepareUacDecideRequest(yes);
 assert.equal(p.ok,true);
 assert.equal(p.wait_seconds,10);
 assert.equal(p.payload.run_as,"system");
 assert.match(p.payload.script,/--request YES/);
 assert.equal(prepareUacDecideRequest({decision:"NO",wait_seconds:12}).wait_seconds,12);
 for(const bad of [{decision:"YES"},{decision:"YES",expected_app:""},
     {decision:"YES",expected_app:"invalid\napp"},
     {decision:"NO",expected_app:"Windows PowerShell 5.1"},
     {decision:"YES",expected_app:"Windows PowerShell 5.1",wait_seconds:13},
     {decision:"YES",expected_app:"Windows PowerShell 5.1",extra:"x"}]){
   assert.equal(validUacDecideCall(bad),false);
 }
});
