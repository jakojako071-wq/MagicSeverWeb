// Publicly reachable only with a high-entropy sync token stored on the BDS host.
// The service-role key never leaves this Edge Function.
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "GET") return new Response("Method not allowed", { status: 405, headers: cors });

  const expected = Deno.env.get("MAGIC_INVITE_SYNC_SECRET") ?? "";
  const supplied = new URL(req.url).searchParams.get("token") ?? "";
  if (expected.length < 32 || supplied.length !== expected.length || supplied !== expected) {
    return new Response("Unauthorized", { status: 401, headers: cors });
  }

  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !serviceKey) return new Response("Server configuration error", { status: 500, headers: cors });

  const db = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  // Only account-linked applications with a non-null assigned_slot_id are confirmed invitations.
  // cancel_invitation is expected to clear that assignment; verify this behavior in staging.
  const { data, error } = await db
    .from("applications")
    .select("gamertag, assigned_slot_id, account_id")
    .not("assigned_slot_id", "is", null)
    .not("account_id", "is", null);

  if (error) {
    console.error("invite allowlist query failed", error.message);
    return new Response("Unable to load confirmed invitations", { status: 500, headers: cors });
  }

  const unique = new Set<string>();
  for (const row of data ?? []) {
    const name = typeof row.gamertag === "string" ? row.gamertag.trim() : "";
    if (/^[\p{L}\p{N} _.-]{1,32}$/u.test(name)) unique.add(name);
  }

  return new Response(JSON.stringify({ players: [...unique].sort((a, b) => a.localeCompare(b)) }), {
    status: 200,
    headers: { ...cors, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
});
