-- 808 BARBERSHOP: migration for the EXISTING schema.
-- Existing tables: clients(id, user_id, auth_user_id, full_name, phone, created_at, bonus_balance)
-- bonus_transactions(client_id, staff_id, amount, operation, description, created_by, created_at, expires_at)
-- user_roles(user_id, role)
-- This script does not create replacement loyalty tables.

create extension if not exists pgcrypto;

create or replace function public.is_808_admin()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.user_roles
    where user_id = auth.uid() and role = 'admin'
  );
$$;

revoke all on function public.is_808_admin() from public;
grant execute on function public.is_808_admin() to authenticated;

-- Link a new phone-auth user to an existing client by phone,
-- or create a client profile if this phone is not in clients yet.
create or replace function public.sync_808_auth_client()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_name text;
  v_phone text;
begin
  v_name := coalesce(nullif(new.raw_user_meta_data->>'full_name',''), 'Клиент 808');
  v_phone := coalesce(new.phone, '');

  update public.clients
     set user_id = new.id,
         auth_user_id = new.id,
         full_name = case when full_name is null or full_name = '' then v_name else full_name end
   where phone = v_phone
     and (auth_user_id is null or auth_user_id = new.id);

  if not found then
    insert into public.clients(id, user_id, auth_user_id, full_name, phone, created_at, bonus_balance)
    values(gen_random_uuid(), new.id, new.id, v_name, v_phone, now(), 0);
  end if;
  return new;
end;
$$;

drop trigger if exists on_808_auth_user_created on auth.users;
create trigger on_808_auth_user_created
after insert on auth.users
for each row execute procedure public.sync_808_auth_client();

alter table public.clients enable row level security;
alter table public.bonus_transactions enable row level security;
alter table public.user_roles enable row level security;

drop policy if exists "808 clients read own or admin" on public.clients;
create policy "808 clients read own or admin" on public.clients
for select to authenticated
using (auth_user_id = auth.uid() or user_id = auth.uid() or public.is_808_admin());

drop policy if exists "808 bonus history read own or admin" on public.bonus_transactions;
create policy "808 bonus history read own or admin" on public.bonus_transactions
for select to authenticated
using (
  exists (
    select 1 from public.clients c
    where c.id = bonus_transactions.client_id
      and (c.auth_user_id = auth.uid() or c.user_id = auth.uid())
  )
  or public.is_808_admin()
);

drop policy if exists "808 user reads own role" on public.user_roles;
create policy "808 user reads own role" on public.user_roles
for select to authenticated
using (user_id = auth.uid());

grant select on public.clients, public.bonus_transactions, public.user_roles to authenticated;

-- Admin records a completed service: 10% of service amount is credited.
create or replace function public.admin_add_bonus(
  p_client_id uuid,
  p_service_amount integer
) returns integer
language plpgsql security definer
set search_path = public
as $$
declare
  v_bonus integer;
begin
  if not public.is_808_admin() then raise exception 'Недостаточно прав'; end if;
  if p_service_amount is null or p_service_amount <= 0 then raise exception 'Некорректная сумма услуги'; end if;

  v_bonus := floor(p_service_amount * 0.10)::integer;
  update public.clients
     set bonus_balance = coalesce(bonus_balance, 0) + v_bonus
   where id = p_client_id;
  if not found then raise exception 'Клиент не найден'; end if;

  insert into public.bonus_transactions(client_id, amount, operation, description, created_by, created_at)
  values(p_client_id, v_bonus, 'earn', 'Начисление 10% за визит', auth.uid(), now());
  return v_bonus;
end;
$$;

-- Admin redeems bonuses, limited to 50% of the service amount.
create or replace function public.admin_redeem_bonus(
  p_client_id uuid,
  p_service_amount integer,
  p_bonus_amount integer
) returns integer
language plpgsql security definer
set search_path = public
as $$
declare
  v_balance integer;
begin
  if not public.is_808_admin() then raise exception 'Недостаточно прав'; end if;
  if p_service_amount is null or p_service_amount <= 0
     or p_bonus_amount is null or p_bonus_amount <= 0 then
    raise exception 'Некорректная сумма';
  end if;
  if p_bonus_amount > floor(p_service_amount * 0.50) then
    raise exception 'Можно списать не более половины стоимости услуги';
  end if;

  select coalesce(bonus_balance, 0) into v_balance
    from public.clients where id = p_client_id for update;
  if not found then raise exception 'Клиент не найден'; end if;
  if v_balance < p_bonus_amount then raise exception 'Недостаточно бонусов'; end if;

  update public.clients
     set bonus_balance = coalesce(bonus_balance, 0) - p_bonus_amount
   where id = p_client_id;

  insert into public.bonus_transactions(client_id, amount, operation, description, created_by, created_at)
  values(p_client_id, -p_bonus_amount, 'redeem', 'Оплата бонусами', auth.uid(), now());
  return p_bonus_amount;
end;
$$;

revoke all on function public.admin_add_bonus(uuid, integer) from public;
revoke all on function public.admin_redeem_bonus(uuid, integer, integer) from public;
grant execute on function public.admin_add_bonus(uuid, integer) to authenticated;
grant execute on function public.admin_redeem_bonus(uuid, integer, integer) to authenticated;

-- After registering your own account, assign admin once:
-- select id, phone from auth.users order by created_at desc;
-- insert into public.user_roles(user_id, role) values ('AUTH_USER_UUID', 'admin');
