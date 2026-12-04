import {test} from "node:test";
import assert from "node:assert/strict";
import {verifyOwnerOAuthSession} from "../owner-oauth-validator.mjs";

function mock(status, body) {
  return async (_url, request) => {
    assert.match(_url, /^https:\/\/ouxniljtjxnrkwakkvbv\.supabase\.co\/functions\/v1\/ocn-oauth-validator$/);
    assert.equal(request.method, "POST");
    assert.equal(request.headers.authorization, "Bearer test-owner-token");
    assert.deepEqual(JSON.parse(request.body), {action:"owner_auth_probe"});
    return {status, json:async()=>body};
  };
}

test("accepts only explicit positive owner-only authentication", async()=>{
  assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
    fetchFn:mock(200, {ok:true,owner_verified:true,machine_control:false})
  }), "verified");
  for (const invalid of [
    {ok:true,owner_verified:false,machine_control:false},
    {ok:true,owner_verified:true,machine_control:true},
    {ok:"true",owner_verified:true,machine_control:false},
    {ok:false,owner_verified:true,machine_control:false},
    null,
  ]) {
    assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
      fetchFn:mock(200, invalid)
    }), "service_unavailable");
  }
});

test("only actual missing or explicitly invalid token requests new OAuth", async()=>{
  let called=false;
  assert.equal(await verifyOwnerOAuthSession("", {
    fetchFn:async()=>{called=true;}
  }), "auth_required");
  assert.equal(called,false);
  assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
    fetchFn:mock(401, {error:"invalid_token"})
  }), "auth_required");
  assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
    fetchFn:mock(403, {error:"forbidden"})
  }), "forbidden");
});

test("quota, throttling, 5xx and broken upstream response never request OAuth", async()=>{
  for (const status of [400,402,404,408,409,429,500,502,503,504]) {
    const state=await verifyOwnerOAuthSession("Bearer test-owner-token", {
      fetchFn:async()=>({status,json:async()=>{throw Error("not JSON");}})
    });
    assert.equal(state,"service_unavailable","HTTP "+status);
  }
  assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
    fetchFn:async()=>{throw Error("network timeout");}
  }), "service_unavailable");
  assert.equal(await verifyOwnerOAuthSession("Bearer test-owner-token", {
    fetchFn:async()=>({status:200,json:async()=>{throw Error("malformed");}})
  }), "service_unavailable");
});
