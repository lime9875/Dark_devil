create table profiles(id uuid primary key references auth.users on delete cascade,
 username text unique not null check(username ~ '^[a-z0-9_]{3,20}$'),
 display_name text not null check(length(display_name)<=40), bio text default '' check(length(bio)<=160));
create table messages(id uuid primary key default gen_random_uuid(),
 recipient_id uuid not null references profiles on delete cascade,
 body text not null check(length(trim(body)) between 1 and 1000),
 is_read boolean not null default false, is_favorite boolean not null default false,
 created_at timestamptz not null default now());
create table reports(id bigint generated always as identity primary key,
 message_id uuid not null references messages on delete cascade, created_at timestamptz default now());
alter table profiles enable row level security;
alter table messages enable row level security;
alter table reports enable row level security;
revoke all on profiles,messages,reports from anon,authenticated;
grant select on profiles to anon,authenticated;
grant update(display_name,bio) on profiles to authenticated;
grant select,delete on messages to authenticated;
grant update(is_read,is_favorite) on messages to authenticated;
grant insert(message_id) on reports to authenticated;
create policy p_read on profiles for select using(true);
create policy p_edit on profiles for update using(id=auth.uid());
create policy m_read on messages for select using(recipient_id=auth.uid());
create policy m_edit on messages for update using(recipient_id=auth.uid());
create policy m_del on messages for delete using(recipient_id=auth.uid());
create policy r_add on reports for insert with check(exists(select 1 from messages m where m.id=message_id and m.recipient_id=auth.uid()));
create function new_user() returns trigger language plpgsql security definer set search_path=public as $$
begin insert into profiles(id,username,display_name) values(new.id,lower(new.raw_user_meta_data->>'username'),left(new.raw_user_meta_data->>'username',40)); return new; end $$;
create trigger on_signup after insert on auth.users for each row execute function new_user();
-- Only way to send. Stores no sender data.
create function send_message(u text, msg text) returns void language plpgsql security definer set search_path=public as $$
declare r uuid;
begin
 select id into r from profiles where username=lower(u);
 if r is null then raise exception 'not_found'; end if;
 perform pg_advisory_xact_lock(hashtext(r::text));
 if (select count(*) from messages where recipient_id=r and created_at>now()-interval '1 minute')>=5
  or exists(select 1 from messages where recipient_id=r and body=trim(msg) and created_at>now()-interval '10 minutes')
 then raise exception 'slow_down'; end if;
 insert into messages(recipient_id,body) values(r,trim(msg));
end $$;
create function delete_me() returns void language sql security definer set search_path=public as $$ delete from auth.users where id=auth.uid() $$;
revoke execute on function delete_me() from public,anon;
grant execute on function delete_me() to authenticated;
alter publication supabase_realtime add table messages;
