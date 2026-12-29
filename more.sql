-- Run once, after update.sql
alter table profiles add visits int not null default 0,
 add instagram text check(instagram ~ '^[A-Za-z0-9._]{0,30}$'),
 add tiktok text check(tiktok ~ '^[A-Za-z0-9._]{0,30}$'),
 add snapchat text check(snapchat ~ '^[A-Za-z0-9._-]{0,30}$');
grant update(instagram,tiktok,snapchat) on profiles to authenticated;
alter table messages add constraint body_500 check(length(body)<=500) not valid;
create table follows(follower uuid not null default auth.uid() references profiles on delete cascade,
 followed uuid not null references profiles on delete cascade, primary key(follower,followed), check(follower<>followed));
alter table follows enable row level security;
revoke all on follows from anon,authenticated;
grant select,insert,delete on follows to authenticated;
create policy f_own on follows for all using(follower=auth.uid()) with check(follower=auth.uid());
create function counts(p uuid) returns json language sql security definer set search_path=public as $$
 select json_build_object('followers',(select count(*) from follows where followed=p),'following',(select count(*) from follows where follower=p)) $$;
create function visit(p uuid) returns void language sql security definer set search_path=public as $$
 update profiles set visits=visits+1 where id=p $$;
