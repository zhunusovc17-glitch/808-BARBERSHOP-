-- 808 BARBERSHOP loyalty schema
-- Run this once in Supabase Dashboard -> SQL Editor -> New query.

create extension if not exists pgcrypto;

create table if not exists public.loyalty_clients (
  user_id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  phone text not null,
  bonus_balance integer not null default 0 check (bonus_balance >= 0),
  created_at timestamptz not null default now()
);

create unique index if not exists loyalty_clients_phone_idx on public.loyalty_clients(phone);

create table if not exists public.bonus_transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  kind text not null check (kind in ('earn','redeem')),
  amount integer not null check (amount <> 0),
  service_amount integer not null check (service_amount > 0),
  note text,
  created_at timestamptz not null default now()
);

alter table public.loyalty_clients enable row level security;
alter table public.bonus_transactions enable row level security;
alter table public.user_roles enable row level security;

drop policy if exists "clients read own loyalty profile" on public.loyalty_clients;
create policy "clients read own loyalty profile" on public.loyalty_clients
for select to authenticated using (user_id = auth.uid());

drop policy if exists "admins read all loyalty profiles" on public.loyalty_clients;
create policy "admins read all loyalty profiles" on public.loyalty_clients
for select to authenticated using (
  exists (select 1 from public.user_roles r where r.user_id = auth.uid() and r.role = 'admin')
);

drop policy if exists "clients read own bonus history" on public.bonus_transactions;
create policy "clients read own bonus history" on public.bonus_transactions
for select to authenticated using (user_id = auth.uid());

drop policy if exists "admins read all bonus history" on public.bonus_transactions;
create policy "admins read all bonus history" on public.bonus_transactions
for select to authenticated using (
  exists (select 1 from public.user_roles r where r.user_id = auth.uid() and r.role = 'admin')
);

drop policy if exists "users read own role" on public.user_roles;
create policy "users read own role" on public.user_roles
for select to authenticated using (user_id = auth.uid());

create or replace function public.admin_add_loyalty_purchase(
  p_user_id uuid,
  p_service_amount integer
) returns integer
language plpgsql
security definer
set search_path = public
as $$
declare v_bonus integer;
begin
  if not exists (select 1 from public.user_roles where user_id = auth.uid() and role = 'admin') then
    raise exception 'Недостаточно прав';
  end if;
  if p_service_amount is null or p_service_amount <= 0 then
    raise exception 'Некорректная сумма услуги';
  end if;
  v_bonus := floor(p_service_amount * 0.10)::integer;
  update public.loyalty_clients
    set bonus_balance = bonus_balance + v_bonus
    where user_id = p_user_id;
  if not found then raise exception 'Клиент не найден'; end if;
  insert into public.bonus_transactions(user_id,kind,amount,service_amount,note)
    values(p_user_id,'earn',v_bonus,p_service_amount,'Начисление 10% за визит');
  return v_bonus;
end;
$$;

create or replace function public.admin_redeem_loyalty_bonus(
  p_user_id uuid,
  p_service_amount integer,
  p_bonus_amount integer
) returns integer
language plpgsql
security definer
set search_path = public
as $$
declare v_balance integer;
begin
  if not exists (select 1 from public.user_roles where user_id = auth.uid() and role = 'admin') then
    raise exception 'Недостаточно прав';
  end if;
  if p_service_amount is null or p_service_amount <= 0 or p_bonus_amount is null or p_bonus_amount <= 0 then
    raise exception 'Некорректная сумма';
  end if;
  if p_bonus_amount > floor(p_service_amount * 0.50) then
    raise exception 'Можно списать не более 50% стоимости услуги';
  end if;
  select bonus_balance into v_balance
    from public.loyalty_clients where user_id = p_user_id for update;
  if not found then raise exception 'Клиент не найден'; end if;
  if v_balance < p_bonus_amount then raise exception 'Недостаточно бонусов'; end if;
  update public.loyalty_clients
    set bonus_balance = bonus_balance - p_bonus_amount
    where user_id = p_user_id;
  insert into public.bonus_transactions(user_id,kind,amount,service_amount,note)
    values(p_user_id,'redeem',-p_bonus_amount,p_service_amount,'Оплата бонусами');
  return p_bonus_amount;
end;
$$;

revoke all on function public.admin_add_loyalty_purchase(uuid,integer) from public;
revoke all on function public.admin_redeem_loyalty_bonus(uuid,integer,integer) from public;
grant execute on function public.admin_add_loyalty_purchase(uuid,integer) to authenticated;
grant execute on function public.admin_redeem_loyalty_bonus(uuid,integer,integer) to authenticated;

grant select on public.loyalty_clients to authenticated;
grant select on public.bonus_transactions to authenticated;
grant select on public.user_roles to authenticated;

-- After registering your own account, make it an administrator:
-- select id, phone from auth.users order by created_at desc;
-- insert into public.user_roles(user_id, role) values ('YOUR_AUTH_USER_UUID', 'admin');
