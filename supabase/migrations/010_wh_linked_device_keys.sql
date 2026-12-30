-- Linked device keys: a page that hosts the app can give a device its own key, so nobody types the shared one.
-- The host says which of its keys are good by replacing wh__linked_key_ok. Until one does, only the shared device key
-- (Vault, wh_device_key) is accepted. Only wh_ objects change.
create or replace function wh__linked_key_ok(p_key text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$ select false $$;
revoke all on function wh__linked_key_ok(text) from public, anon, authenticated;

create or replace function wh__require_key(p_key text) returns void
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if wh__secret_ok('wh_device_key', p_key) or coalesce(wh__linked_key_ok(p_key), false) then return; end if;
  raise exception 'wh: device key not accepted' using errcode = '28000';
end $$;
