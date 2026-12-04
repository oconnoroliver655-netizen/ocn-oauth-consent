// Owner identity is verified exclusively by the pinned HTTPS validator.
// A quota outage is NOT evidence that an OAuth token expired. In particular,
// do not emit an invalid_token challenge for upstream 402, 429, 5xx, timeout,
// non-JSON, or an unexpected 200 response: that would trigger pointless
// reauthorization while the real service remains unavailable.
const VALIDATOR_URL =
  "https://ouxniljtjxnrkwakkvbv.supabase.co/functions/v1/ocn-oauth-validator";

export async function verifyOwnerOAuthSession(bearer, {fetchFn = fetch} = {}) {
  if (typeof bearer !== "string" || !bearer.startsWith("Bearer ") ||
      bearer.length <= 7 || bearer.length > 8200) {
    return "auth_required";
  }
  try {
    const result = await fetchFn(VALIDATOR_URL, {
      method: "POST",
      headers: {"content-type": "application/json", "authorization": bearer},
      body: JSON.stringify({action: "owner_auth_probe"}),
      signal: AbortSignal.timeout(6000),
    });
    // Only the actual authentication authority's explicit 401 indicates an
    // invalid or missing credential. A forbidden owner/device is denied.
    if (result.status === 401) return "auth_required";
    if (result.status === 403) return "forbidden";
    if (result.status !== 200) return "service_unavailable";
    const body = await result.json();
    return body?.ok === true && body?.owner_verified === true &&
      body?.machine_control === false ? "verified" : "service_unavailable";
  } catch {
    return "service_unavailable";
  }
}
