drop trigger if exists applications_bind_account on public.applications;
drop trigger if exists applications_prevent_account_change on public.applications;

drop policy if exists applications_account_insert on public.applications;
drop policy if exists applications_public_insert on public.applications;
drop policy if exists applications_public_insert_guard on public.applications;

revoke insert on public.applications from public, anon, authenticated;
grant insert (event_id, requested_slot_id, gamertag, note)
on public.applications to anon, authenticated;

create policy applications_public_insert
on public.applications
as permissive
for insert
to anon, authenticated
with check (
  assigned_slot_id is null
  and gamertag ~ '^[A-Za-z0-9 _-]{1,16}$'
  and char_length(coalesce(note, '')) <= 300
  and exists (
    select 1
    from public.events as e
    join public.slots as s on s.event_id = e.id
    where e.id = applications.event_id
      and s.id = applications.requested_slot_id
      and e.published is true
      and s.published is true
      and e.application_opens_at <= now()
      and now() < e.application_closes_at
      and e.ends_at > now()
      and s.starts_at > now()
  )
);

create policy applications_public_insert_guard
on public.applications
as restrictive
for insert
to anon, authenticated
with check (
  assigned_slot_id is null
  and gamertag ~ '^[A-Za-z0-9 _-]{1,16}$'
  and char_length(coalesce(note, '')) <= 300
  and exists (
    select 1
    from public.events as e
    join public.slots as s on s.event_id = e.id
    where e.id = applications.event_id
      and s.id = applications.requested_slot_id
      and e.published is true
      and s.published is true
      and e.application_opens_at <= now()
      and now() < e.application_closes_at
      and e.ends_at > now()
      and s.starts_at > now()
  )
);
