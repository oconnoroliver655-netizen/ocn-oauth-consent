import {toExistingWindowsCall} from "./route-policy.mjs";
import {DESKTOP_WRITE_OPERATIONS,validDesktopWritePayload} from "./desktop-operation-policy.mjs";
const OPS=["powershell","exec","file_read","file_read_lines","file_write","file_append",
 "code_search","audit_recent","process_sessions","terminal_sessions",
 "desktop_health","window_list","screenshot","uia_tree","desktop_lease_status",
 ...DESKTOP_WRITE_OPERATIONS,
 "browser_status","browser_connect","browser_tab_list","browser_snapshot",
 "browser_navigate","browser_click","browser_type","browser_navigate_back",
 "browser_tab_select","browser_disconnect"];
const ALLOWED=new Set(OPS), INTENTS=new Set(["auto","user","system_maintenance","interactive_admin"]);
export const ROUTED_WINDOWS_TOOL={
 name:"submit_routed_windows_operation",
 description:"Use this deterministic router for Windows tasks. It chooses Cloud Admin SYSTEM for a single explicit Windows-service/task management command or for noninteractive machine maintenance with intent='system_maintenance'; otherwise PowerShell uses the limited user account. Browser, UIA, screenshots and windows always stay in the interactive Desktop Agent. For intent='interactive_admin', send operation='powershell' with payload={uac_decision:'NO'} or {uac_decision:'YES',expected_app:'Exact UAC app title'}. The SYSTEM helper matches the actual secure-desktop application name before invoking Yes, without another owner interaction. Legacy YES_TEST_CMD remains for regression compatibility. Generic GUI injection remains outside this typed route. The router cannot grant privileges, bypass UAC, or override local authorization. The result means queued only: poll_windows_operation for terminal status.",
 inputSchema:{type:"object",properties:{
   operation:{type:"string",enum:OPS},
   payload:{type:"object",additionalProperties:true},
   intent:{type:"string",enum:[...INTENTS]}
 },required:["operation","payload"],additionalProperties:false},
 securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
 annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:false}
};
export function validRoutedCall(args){
 return args!==null&&typeof args==="object"&&!Array.isArray(args)&&
   Object.keys(args).every(k=>["operation","payload","intent"].includes(k))&&
   ALLOWED.has(args.operation)&&!!args.payload&&typeof args.payload==="object"&&
   !Array.isArray(args.payload)&&(args.intent===undefined||INTENTS.has(args.intent))&&
   (!DESKTOP_WRITE_OPERATIONS.includes(args.operation)||
    validDesktopWritePayload(args.operation,args.payload));
}
export function prepareRoutedWindowsRequest(args){
 if(!validRoutedCall(args))return {ok:false,error:"INVALID_ROUTED_WINDOWS_ARGUMENTS"};
 const plan=toExistingWindowsCall(args);
 if(plan.status!=="planned")return {ok:false,error:plan.reason};
 return {ok:true,operation:plan.arguments.operation,payload:plan.arguments.payload,
   execution_plane:plan.execution_plane};
}

export const UAC_DECIDE_TOOL={
 name:"uac_decide",
 description:"Direct owner-OAuth Windows UAC Yes/No action on the real secure desktop, using the installed SYSTEM UI Automation bridge. For YES provide expected_app exactly as displayed in the Windows UAC prompt; no manual desktop action is required. For NO only decision is needed. Submits once and waits up to 12 seconds for the original Windows receipt; if still queued, poll_windows_operation with the returned original command_id/nonce. An input-injected or queued-only receipt is not proof that the requested application's action succeeded.",
 inputSchema:{type:"object",properties:{
   decision:{type:"string",enum:["YES","NO"]},
   expected_app:{type:"string",minLength:1,maxLength:128,description:"Exact UAC application display name; required for YES"},
   wait_seconds:{type:"integer",minimum:0,maximum:12}
 },required:["decision"],additionalProperties:false},
 securitySchemes:[{type:"oauth2",scopes:["openid","email"]}],
 annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:false}
};
export function validUacDecideCall(args){
 if(!args||typeof args!=="object"||Array.isArray(args))return false;
 const keys=Object.keys(args);
 if(keys.some(k=>!["decision","expected_app","wait_seconds"].includes(k)))return false;
 if(args.wait_seconds!==undefined && (!Number.isInteger(args.wait_seconds) ||
    args.wait_seconds<0 || args.wait_seconds>12))return false;
 if(!["YES","NO"].includes(args.decision))return false;
 if(args.decision==="NO" && args.expected_app!==undefined)return false;
 if(args.decision==="YES" && (typeof args.expected_app!=="string" ||
    args.expected_app.length<1 || args.expected_app.length>128 ||
    args.expected_app.trim()!==args.expected_app ||
    /[\r\n\x00-\x1f]/u.test(args.expected_app)))return false;
 return true;
}
export function prepareUacDecideRequest(args){
 if(!validUacDecideCall(args))return {ok:false,error:"INVALID_UAC_DECIDE_ARGUMENTS"};
 const payload=args.decision==="YES"?
    {uac_decision:"YES",expected_app:args.expected_app}:{uac_decision:"NO"};
 const p=prepareRoutedWindowsRequest({operation:"powershell",
    intent:"interactive_admin",payload});
 if(!p.ok)return p;
 return {...p,wait_seconds:args.wait_seconds??10};
}
