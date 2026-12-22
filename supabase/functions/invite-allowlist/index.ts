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
  // Only applications with a non-null assigned_slot_id are confirmed invitations.
  // cancel_invitation is expected to clear that assignment; verify this behavior in staging.
  const { data, error } = await db
    .from("applications")
    .select("gamertag, assigned_slot_id")
    .not("assigned_slot_id", "is", null);

  if (error) {
    console.error("invite allowlist query failed", error.message);
    return new Response("Unable to load confirmed invitations", { status: 500, headers: cors });
  }

  const rows = data ?? [];
  const slotIds = [...new Set(rows.map((row) => row.assigned_slot_id).filter((id): id is string => typeof id === "string"))];
  const { data: slots, error: slotsError } = slotIds.length
    ? await db.from("slots").select("id, starts_at, ends_at").in("id", slotIds)
    : { data: [], error: null };
  if (slotsError) {
    console.error("invite allowlist slot query failed", slotsError.message);
    return new Response("Unable to load invitation times", { status: 500, headers: cors });
  }

  const slotById = new Map((slots ?? []).map((slot) => [slot.id, slot]));
  const now = Date.now();
  const bookings = new Map<string, { gamertag: string; startsAt: string; endsAt: string }[]>();
  let invalidInvitationTimes = 0;
  for (const row of rows) {
    const name = typeof row.gamertag === "string" ? row.gamertag.trim() : "";
    const slot = slotById.get(row.assigned_slot_id);
    if (!/^[\p{L}\p{N} _.-]{1,32}$/u.test(name)) continue;
    if (!slot || typeof slot.starts_at !== "string" || typeof slot.ends_at !== "string") {
      invalidInvitationTimes++;
      continue;
    }
    const start = Date.parse(slot.starts_at);
    const end = Date.parse(slot.ends_at);
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) {
      invalidInvitationTimes++;
      continue;
    }
    if (end <= now) continue;
    const key = name.toLocaleLowerCase();
    const booking = { gamertag: name, startsAt: slot.starts_at, endsAt: slot.ends_at };
    bookings.set(key, [...(bookings.get(key) ?? []), booking]);
  }
  if (invalidInvitationTimes > 0) {
    console.error("invite allowlist found invalid invitation times", invalidInvitationTimes);
    return new Response("Unable to validate invitation times", { status: 500, headers: cors });
  }

  const requestedName = new URL(req.url).searchParams.get("gamertag")?.trim();
  if (requestedName !== undefined && requestedName !== null) {
    const matching = /^[\p{L}\p{N} _.-]{1,32}$/u.test(requestedName)
      ? bookings.get(requestedName.toLocaleLowerCase()) ?? []
      : [];
    return new Response(JSON.stringify({ gamertag: requestedName, windows: matching.map(({ startsAt, endsAt }) => ({ startsAt, endsAt })) }), {
      status: 200,
      headers: { ...cors, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  const players = [...new Map([...bookings.values()].flat()
    .filter((booking) => Date.parse(booking.startsAt) <= now && now < Date.parse(booking.endsAt))
    .map((booking) => [booking.gamertag.toLocaleLowerCase(), booking.gamertag])).values()]
    .sort((a, b) => a.localeCompare(b));
  return new Response(JSON.stringify({ players }), {
    status: 200,
    headers: { ...cors, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
});
