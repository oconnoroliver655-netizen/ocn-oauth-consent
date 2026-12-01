import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {DESKTOP_WRITE_OPERATIONS,validDesktopWritePayload} from "./desktop-operation-policy.mjs";
import {validWindowsCall,validRunWindowsCall} from "./windows-tools.mjs";
import {validRoutedCall,prepareRoutedWindowsRequest} from "./router-mcp.mjs";

const H=1049286;
const valid=[
  ["window_focus",{hwnd:H}],
  ["window_close",{hwnd:H}],
  ["mouse_move",{x:80,y:120}],
  ["mouse_click",{expected_hwnd:H,x:80,y:120,button:"right",clicks:2}],
  ["keyboard_type",{expected_hwnd:H,text:"OCN Notepad UI acceptance\n第二行"}],
  ["key_press",{expected_hwnd:H,key:"s",modifiers:["ctrl"]}],
  ["uia_invoke",{hwnd:H,automation_id:"SaveButton"}],
  ["uia_set_value",{hwnd:H,name:"Text Editor",value:"文字"}]
];
test("every advertised desktop write has a bounded valid payload",()=>{
  assert.deepEqual(valid.map(x=>x[0]),[...DESKTOP_WRITE_OPERATIONS]);
  for(const [operation,payload] of valid){
    assert.equal(validDesktopWritePayload(operation,payload),true,operation);
    assert.equal(validWindowsCall("submit_windows_operation",{operation,payload}),true,operation);
    assert.equal(validRunWindowsCall({operation,payload,wait_seconds:8}),true,operation);
    assert.equal(validRoutedCall({operation,payload}),true,operation);
    const routed=prepareRoutedWindowsRequest({operation,payload});
    assert.equal(routed.ok,true,operation);
    assert.equal(routed.execution_plane,"desktop-user",operation);
  }
});
test("invalid target, injection and lease ownership are rejected",()=>{
  const negatives=[
    ["window_focus",{hwnd:0}],
    ["window_close",{hwnd:"123"}],
    ["mouse_move",{x:NaN,y:10}],
    ["mouse_click",{x:1,y:2}],
    ["mouse_click",{expected_hwnd:H,x:1}],
    ["mouse_click",{expected_hwnd:H,x:1,y:2,clicks:9}],
    ["mouse_click",{expected_hwnd:H,run_as:"system"}],
    ["keyboard_type",{text:"test"}],
    ["keyboard_type",{expected_hwnd:H,text:""}],
    ["keyboard_type",{expected_hwnd:H,text:"x",desktop_lease_id:"fake"}],
    ["key_press",{expected_hwnd:H,key:"not-a-key"}],
    ["key_press",{expected_hwnd:H,key:"a",modifiers:["system"]}],
    ["uia_invoke",{hwnd:H}],
    ["uia_set_value",{hwnd:0,automation_id:"Edit",value:"x"}],
    ["uia_set_value",{hwnd:H,automation_id:"Edit",value:"x",run_as:"system"}]
  ];
  for(const [operation,payload] of negatives){
    assert.equal(validDesktopWritePayload(operation,payload),false,operation);
    assert.equal(validWindowsCall("submit_windows_operation",{operation,payload}),false,operation);
    assert.equal(validRoutedCall({operation,payload}),false,operation);
  }
});
test("a desktop action cannot be routed to SYSTEM or elevated desktop",()=>{
  const args={operation:"mouse_click",payload:{expected_hwnd:H,x:20,y:50}};
  assert.equal(prepareRoutedWindowsRequest({...args,intent:"system_maintenance"}).ok,false);
  assert.equal(prepareRoutedWindowsRequest({...args,intent:"interactive_admin"}).ok,false);
  assert.equal(prepareRoutedWindowsRequest({...args,intent:"user"}).execution_plane,"desktop-user");
});
test("Supabase Edge and Render use exactly the same desktop write validator",()=>{
  const local=readFileSync(new URL("./desktop-operation-policy.mjs",import.meta.url),"utf8");
  const edge=readFileSync(new URL("../../supabase/functions/ocn-owner-health-dispatch/desktop-operation-policy.mjs",import.meta.url),"utf8");
  assert.equal(edge,local);
});
