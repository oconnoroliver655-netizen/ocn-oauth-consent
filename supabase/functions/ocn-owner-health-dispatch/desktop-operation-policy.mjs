// Exact, target-bound limited-user desktop operations.
// The OAuth host and the Supabase Edge dispatcher both enforce this validator.
// The Windows Desktop Agent independently checks signatures, sessions, leases,
// real HWND existence, interactive screen bounds, and expected foreground.
export const DESKTOP_WRITE_OPERATIONS=Object.freeze([
  "window_focus","window_close","mouse_move","mouse_click",
  "keyboard_type","key_press","uia_invoke","uia_set_value"
]);
const WRITES=new Set(DESKTOP_WRITE_OPERATIONS);
const isObject=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const positiveHandle=x=>Number.isSafeInteger(x)&&x>0&&x<=2147483647;
const coord=x=>Number.isSafeInteger(x)&&x>=-32768&&x<=32767;
const only=(p,fields)=>Object.keys(p).every(k=>fields.includes(k));
const text=(x,max,allowEmpty=false)=>typeof x==="string"&&x.length<=max&&
  (allowEmpty||x.length>0)&&!/\u0000/.test(x);
const optionalText=(x,max)=>x===undefined||text(x,max);
const namedKeys=new Set(["backspace","tab","enter","shift","ctrl","control","alt","pause",
  "capslock","esc","escape","space","pageup","pagedown","end","home","left","up",
  "right","down","insert","delete","win"]);
for(let i=1;i<=24;i++)namedKeys.add("f"+i);
const validKey=k=>typeof k==="string"&&(k.length===1&&/^[\x20-\x7e]$/.test(k)||
  namedKeys.has(k.toLowerCase()));
const validSelectors=p=>positiveHandle(p.hwnd)&&
  optionalText(p.automation_id,256)&&optionalText(p.name,256)&&
  !!(p.automation_id||p.name);

export function validDesktopWritePayload(operation,payload){
  if(!WRITES.has(operation)||!isObject(payload))return false;
  // Explicit desktop leases are intentionally excluded from this public entrypoint.
  // The local agent takes one short-lived lease for each operation.
  const p=payload;
  if(operation==="window_focus"||operation==="window_close")
    return only(p,["hwnd"])&&positiveHandle(p.hwnd);
  if(operation==="mouse_move")
    return only(p,["x","y"])&&coord(p.x)&&coord(p.y);
  if(operation==="mouse_click"){
    if(!positiveHandle(p.expected_hwnd)||!optionalText(p.expected_title_contains,256))
      return false;
    if(p.gesture==="drag"){
      return only(p,["gesture","expected_hwnd","expected_title_contains",
        "start_x","start_y","end_x","end_y","button","duration_ms","steps"]) &&
        coord(p.start_x)&&coord(p.start_y)&&coord(p.end_x)&&coord(p.end_y) &&
        (p.button===undefined||["left","right"].includes(p.button)) &&
        (p.duration_ms===undefined||(Number.isSafeInteger(p.duration_ms)&&
          p.duration_ms>=80&&p.duration_ms<=8000)) &&
        (p.steps===undefined||(Number.isSafeInteger(p.steps)&&
          p.steps>=4&&p.steps<=60));
    }
    if(p.gesture==="scroll"){
      return only(p,["gesture","expected_hwnd","expected_title_contains",
        "x","y","direction","notches"]) &&
        ((p.x===undefined&&p.y===undefined)||
         (coord(p.x)&&coord(p.y))) &&
        (p.direction===undefined||["up","down","left","right"].includes(p.direction)) &&
        (p.notches===undefined||(Number.isSafeInteger(p.notches)&&
          p.notches>=1&&p.notches<=20));
    }
    if(p.gesture!==undefined&&p.gesture!=="click")return false;
    if(!only(p,["gesture","expected_hwnd","expected_title_contains","x","y",
      "button","clicks","interval_ms"]))return false;
    if((p.x===undefined)!==(p.y===undefined))return false;
    if(p.x!==undefined&&(!coord(p.x)||!coord(p.y)))return false;
    if(p.button!==undefined&&!["left","right","middle"].includes(p.button))return false;
    if(p.clicks!==undefined&&(!Number.isSafeInteger(p.clicks)||p.clicks<1||p.clicks>2))return false;
    return p.interval_ms===undefined||(Number.isSafeInteger(p.interval_ms)&&
      p.interval_ms>=0&&p.interval_ms<=500);
  }
  if(operation==="keyboard_type")
    return only(p,["expected_hwnd","expected_title_contains","text","interval_ms"])&&
      positiveHandle(p.expected_hwnd)&&optionalText(p.expected_title_contains,256)&&
      text(p.text,4096)&&
      (p.interval_ms===undefined||Number.isSafeInteger(p.interval_ms)&&
        p.interval_ms>=0&&p.interval_ms<=100);
  if(operation==="key_press")
    return only(p,["expected_hwnd","expected_title_contains","key","modifiers"])&&
      positiveHandle(p.expected_hwnd)&&optionalText(p.expected_title_contains,256)&&
      validKey(p.key)&&
      (p.modifiers===undefined||Array.isArray(p.modifiers)&&p.modifiers.length<=3&&
        p.modifiers.every(x=>["ctrl","control","shift","alt","win"].includes(x)));
  if(operation==="uia_invoke")
    return only(p,["hwnd","automation_id","name"])&&validSelectors(p);
  if(operation==="uia_set_value")
    return only(p,["hwnd","automation_id","name","value"])&&
      validSelectors(p)&&text(p.value,4096,true);
  return false;
}
