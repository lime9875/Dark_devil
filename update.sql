-- Run once, after schema.sql
alter table profiles add banned boolean not null default false, add avatar_v int not null default 0;
grant update(avatar_v) on profiles to authenticated;
create table admins(user_id uuid primary key references auth.users on delete cascade);
create table settings(id int primary key default 1 check(id=1), open boolean not null default true); insert into settings default values;
create table notifications(id bigint generated always as identity primary key, user_id uuid not null references profiles on delete cascade,
 message_id uuid not null references messages on delete cascade, is_read boolean not null default false, created_at timestamptz default now());
alter table admins enable row level security; alter table settings enable row level security; alter table notifications enable row level security;
revoke all on admins,settings,notifications from anon,authenticated;
grant select on notifications to authenticated; grant update(is_read) on notifications to authenticated;
create policy n_read on notifications for select using(user_id=auth.uid());
create policy n_edit on notifications for update using(user_id=auth.uid());
alter table reports alter message_id drop not null, add body text check(length(body)<=1200), add unique(message_id),
 drop constraint reports_message_id_fkey, add foreign key(message_id) references messages on delete set null;
create function on_report() returns trigger language plpgsql security definer set search_path=public as $$
begin if new.message_id is not null then select body into new.body from messages where id=new.message_id; end if; return new; end $$;
create trigger t_report before insert on reports for each row execute function on_report();
create function on_msg() returns trigger language plpgsql security definer set search_path=public as $$
begin
 if not (select open from settings) then raise exception 'closed'; end if;
 if (select banned from profiles where id=new.recipient_id) then raise exception 'not_found'; end if;
 return new; end $$;
create trigger t_msg_check before insert on messages for each row execute function on_msg();
create function on_msg_notify() returns trigger language plpgsql security definer set search_path=public as $$
begin insert into notifications(user_id,message_id) values(new.recipient_id,new.id); return new; end $$;
create trigger t_msg_notify after insert on messages for each row execute function on_msg_notify();
create function report_abuse(txt text) returns void language plpgsql security definer set search_path=public as $$
begin
 if (select count(*) from reports where message_id is null and created_at>now()-interval '1 hour')>=20 then raise exception 'slow_down'; end if;
 if length(trim(txt))<10 then raise exception 'too_short'; end if;
 insert into reports(body) values(trim(txt)); end $$;
create function is_admin() returns boolean language sql security definer set search_path=public as $$ select exists(select 1 from admins where user_id=auth.uid()) $$;
create function admin_data() returns json language plpgsql security definer set search_path=public as $$
begin if not is_admin() then raise exception 'forbidden'; end if;
 return json_build_object('users',(select count(*) from profiles),
 'new',(select count(*) from auth.users where created_at>now()-interval '7 days'),
 'messages',(select count(*) from messages),
 'today',(select count(*) from messages where created_at>now()-interval '1 day'),
 'open',(select open from settings),
 'reports',(select coalesce(json_agg(x),'[]') from (select r.id,r.body,p.username,p.banned from reports r
   left join messages m on m.id=r.message_id left join profiles p on p.id=m.recipient_id order by r.id desc limit 100) x)); end $$;
create function admin_action(act text, arg text default null) returns void language plpgsql security definer set search_path=public as $$
begin if not is_admin() then raise exception 'forbidden'; end if;
 if act in ('ban','unban') then update profiles set banned=(act='ban') where username=arg;
 elsif act='toggle' then update settings set open=not open where id=1;
 elsif act='resolve' then delete from reports where id=arg::bigint; end if; end $$;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('avatars','avatars',true,200000,'{image/jpeg}');
create policy av_add on storage.objects for insert to authenticated with check(bucket_id='avatars' and name=auth.uid()::text);
create policy av_edit on storage.objects for update to authenticated using(bucket_id='avatars' and name=auth.uid()::text);
create policy av_see on storage.objects for select to authenticated using(bucket_id='avatars' and name=auth.uid()::text);
create policy av_del on storage.objects for delete to authenticated using(bucket_id='avatars' and name=auth.uid()::text);
