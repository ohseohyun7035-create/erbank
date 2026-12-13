-- =====================================================================
--  이룸은행(ER BANK) 금융생활교육 모의 은행 - Supabase 설치 SQL
--  사용법: Supabase 대시보드 → SQL Editor → 이 파일 전체를 붙여넣고 Run
--  (여러 번 실행해도 기존 데이터는 지워지지 않습니다)
--
--  보안 구조
--   · 모든 테이블은 RLS가 켜져 있고, 학생(anon)은 테이블을 직접 읽거나 쓸 수 없습니다.
--   · 학생은 student_* 함수만 호출할 수 있고, 함수 안에서 세션 토큰을 검증합니다.
--   · 교사는 Supabase Auth(이메일/비밀번호)로 로그인하고, admins 테이블에 있어야
--     admin_* 함수를 쓸 수 있습니다.
--   · 학생 PIN은 평문으로 저장하지 않습니다.
--       pin_lookup : 서버 비밀키로 만든 HMAC (로그인 검색·중복 확인용)
--       pin_enc    : 서버 비밀키로 암호화한 값 (교사가 관리자 인증 후 확인할 때만 복호화)
--     비밀키는 API로 노출되지 않는 private 스키마에 있습니다.
--   · 송금은 student_transfer 함수 하나에서 원자적으로 처리됩니다.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

create schema if not exists private;
revoke all on schema private from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on schema private from anon, authenticated';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 비밀키 (설치 시 1회 자동 생성)
-- ---------------------------------------------------------------------
create table if not exists private.app_secret (
  id int primary key default 1 check (id = 1),
  secret text not null default encode(extensions.gen_random_bytes(32), 'hex')
);
insert into private.app_secret (id) values (1) on conflict do nothing;

create table if not exists private.login_attempts (
  id bigserial primary key,
  ip text,
  ok boolean not null,
  at timestamptz not null default now()
);
create index if not exists login_attempts_ip_at on private.login_attempts (ip, at);

-- ---------------------------------------------------------------------
-- 테이블
-- ---------------------------------------------------------------------
create table if not exists public.admins (
  user_id uuid primary key,
  email text,
  created_at timestamptz not null default now()
);

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 30),
  school text not null default '',
  account_no text unique check (account_no ~ '^[0-9]{4,14}$'),   -- 교사가 나중에 넣음
  pin_lookup text,                                                -- 학생이 회원가입 때 정함
  pin_enc bytea,
  initial_balance bigint not null default 0 check (initial_balance >= 0),
  balance bigint not null default 0 check (balance >= 0),
  level smallint not null default 1 check (level in (1, 2)),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
-- 이전 버전에서 업데이트하는 경우
alter table public.students add column if not exists school text not null default '';
alter table public.students alter column account_no drop not null;
alter table public.students alter column pin_lookup drop not null;
alter table public.students alter column pin_enc drop not null;
-- 은행 선택(모의) · 선생님 계좌
alter table public.students add column if not exists bank text not null default '이룸은행';
alter table public.students add column if not exists is_teacher boolean not null default false;
create unique index if not exists students_one_teacher on public.students ((true)) where is_teacher;
-- 활성 계좌끼리 같은 PIN 금지
create unique index if not exists students_active_pin_unique
  on public.students (pin_lookup) where is_active;

create table if not exists public.student_sessions (
  id bigserial primary key,
  token_hash text not null unique,
  student_id uuid not null references public.students(id) on delete cascade,
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  expires_at timestamptz not null
);

create table if not exists public.transfers (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique,              -- 중복 송금 방지용 거래 고유 ID
  from_student uuid references public.students(id) on delete set null,
  to_student uuid references public.students(id) on delete set null,
  from_name text not null,
  to_name text not null,
  from_account text not null,
  to_account text not null,
  amount bigint not null check (amount > 0),
  from_balance_after bigint not null,
  to_balance_after bigint not null,
  created_at timestamptz not null default now()
);
create index if not exists transfers_created on public.transfers (created_at desc);
alter table public.transfers add column if not exists to_bank text not null default '이룸은행';
-- 받는 통장 / 내 통장에 표시할 문구 (쓰지 않으면 비어 있음)
alter table public.transfers add column if not exists to_memo text;
alter table public.transfers add column if not exists from_memo text;

-- 계좌별 거래내역(통장 내역)
create table if not exists public.ledger (
  id bigserial primary key,
  student_id uuid not null references public.students(id) on delete cascade,
  transfer_id uuid references public.transfers(id) on delete cascade,
  kind text not null check (kind in ('in', 'out', 'adjust', 'open')),
  counterpart text,
  amount bigint not null,           -- 입금·출금은 양수, 조정은 증감(+/-)
  balance_after bigint not null,
  memo text,
  created_at timestamptz not null default now()
);
create index if not exists ledger_student on public.ledger (student_id, id desc);
create index if not exists ledger_created on public.ledger (created_at desc);

-- 최초 송금 경고 이력 (보내는 학생 + 받는 계좌 조합)
create table if not exists public.transfer_pairs (
  from_student uuid not null references public.students(id) on delete cascade,
  to_student uuid not null references public.students(id) on delete cascade,
  first_at timestamptz not null default now(),
  primary key (from_student, to_student)
);

create table if not exists public.student_notifications (
  id bigserial primary key,
  student_id uuid not null references public.students(id) on delete cascade,
  kind text not null check (kind in ('in', 'out', 'info')),
  message text not null,
  amount bigint,
  transfer_id uuid references public.transfers(id) on delete set null,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists student_notifications_s on public.student_notifications (student_id, id desc);

create table if not exists public.teacher_notifications (
  id bigserial primary key,
  kind text not null default 'in',
  message text not null,
  from_name text,
  to_name text,
  amount bigint,
  transfer_id uuid references public.transfers(id) on delete set null,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

-- 학교 (회원가입 때 검색해서 고름)
create table if not exists public.schools (
  id bigserial primary key,
  name text not null unique check (char_length(name) between 1 and 40),
  address text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.class_sessions (
  id bigserial primary key,
  title text not null,
  started_at timestamptz not null default now(),
  ended_at timestamptz,
  note text
);

create table if not exists public.app_settings (
  id int primary key default 1 check (id = 1),
  class_active boolean not null default false,
  current_class_id bigint,
  login_when_closed boolean not null default true,
  transfer_when_closed boolean not null default true,
  idle_minutes int not null default 5 check (idle_minutes between 1 and 60),
  updated_at timestamptz not null default now()
);
insert into public.app_settings (id) values (1) on conflict do nothing;
alter table public.app_settings add column if not exists signup_open boolean not null default false;

-- ---------------------------------------------------------------------
-- RLS: 모두 켜고, 교사 실시간 알림용 읽기 정책만 추가
-- ---------------------------------------------------------------------
alter table public.admins enable row level security;
alter table public.students enable row level security;
alter table public.student_sessions enable row level security;
alter table public.transfers enable row level security;
alter table public.ledger enable row level security;
alter table public.transfer_pairs enable row level security;
alter table public.student_notifications enable row level security;
alter table public.teacher_notifications enable row level security;
alter table public.class_sessions enable row level security;
alter table public.schools enable row level security;
alter table public.app_settings enable row level security;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on all tables in schema public from anon, authenticated';
    execute 'revoke all on all sequences in schema public from anon, authenticated';
    execute 'grant select on public.teacher_notifications to authenticated';
    -- 새 프로젝트에서 'Grant API access' 옵션을 꺼 두어도 함수 호출이 되도록
    execute 'grant usage on schema public to anon, authenticated';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 내부 도우미 함수 (private 스키마: API로 호출 불가)
-- ---------------------------------------------------------------------
create or replace function private.secret() returns text
language sql stable security definer set search_path = '' as
$$ select secret from private.app_secret where id = 1 $$;

create or replace function private.pin_lookup(p_pin text) returns text
language sql stable security definer set search_path = '' as
$$ select encode(extensions.hmac(p_pin, private.secret(), 'sha256'), 'hex') $$;

create or replace function private.pin_encrypt(p_pin text) returns bytea
language sql volatile security definer set search_path = '' as
$$ select extensions.pgp_sym_encrypt(p_pin, private.secret()) $$;

create or replace function private.pin_decrypt(p_enc bytea) returns text
language sql stable security definer set search_path = '' as
$$ select extensions.pgp_sym_decrypt(p_enc, private.secret()) $$;

create or replace function private.client_ip() returns text
language plpgsql stable set search_path = '' as $$
declare h text;
begin
  h := current_setting('request.headers', true);
  if h is null or h = '' then return 'local'; end if;
  return coalesce(split_part(h::json->>'x-forwarded-for', ',', 1), 'unknown');
exception when others then return 'unknown';
end $$;

-- 이름 + '님' (이미 '선생님'으로 끝나면 그대로)
create or replace function private.nim(p text) returns text
language sql immutable set search_path = '' as
$$ select case when p like '%선생님' then p else p || '님' end $$;

create or replace function private.won(p bigint) returns text
language sql immutable set search_path = '' as
$$ select to_char(p, 'FM999,999,999,990') $$;

-- 세션 토큰 → 학생 (만료·비활성·수업 제한 확인, 만료시간 연장)
create or replace function private.session_student(p_token text)
returns public.students
language plpgsql security definer set search_path = '' as $$
declare
  s public.student_sessions;
  st public.students;
  cfg public.app_settings;
begin
  if p_token is null or length(p_token) < 20 then
    raise exception 'SESSION_EXPIRED';
  end if;
  select * into s from public.student_sessions
   where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex');
  if not found or s.expires_at < now() then
    raise exception 'SESSION_EXPIRED';
  end if;
  select * into st from public.students where id = s.student_id;
  if not found or not st.is_active then
    delete from public.student_sessions where id = s.id;
    raise exception 'ACCOUNT_INACTIVE';
  end if;
  if st.account_no is null then
    raise exception 'NO_ACCOUNT_YET';
  end if;
  select * into cfg from public.app_settings where id = 1;
  if not cfg.class_active and not cfg.login_when_closed then
    raise exception 'CLASS_CLOSED';
  end if;
  update public.student_sessions
     set last_seen = now(), expires_at = now() + interval '60 minutes'
   where id = s.id;
  return st;
end $$;

-- 예외 → {ok:false, code} 로 바꿔 주는 래퍼용
create or replace function private.err(p_code text) returns jsonb
language sql immutable set search_path = '' as
$$ select jsonb_build_object('ok', false, 'code', p_code) $$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.admins where user_id = auth.uid()) $$;

create or replace function private.require_admin() returns void
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null or not exists (select 1 from public.admins where user_id = auth.uid()) then
    raise exception 'NOT_ADMIN' using errcode = '42501';
  end if;
end $$;

-- 교사 실시간 알림: 관리자만 읽기 가능
drop policy if exists teacher_notifications_admin_read on public.teacher_notifications;
create policy teacher_notifications_admin_read on public.teacher_notifications
  for select to authenticated using (public.is_admin());

-- =====================================================================
--  학생용 함수 (anon 호출 가능, 모두 토큰으로 본인 확인)
-- =====================================================================

-- 로그인: 4자리 PIN만으로
create or replace function public.student_login(p_pin text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_ip text := private.client_ip();
  fails int;
  st public.students;
  cfg public.app_settings;
  tok text;
  lk text;
begin
  if p_pin is null or p_pin !~ '^[0-9]{4}$' then
    return private.err('PIN_FORMAT');
  end if;
  select count(*) into fails from private.login_attempts a
   where a.ip = v_ip and not a.ok and at > now() - interval '1 minute';
  if fails >= 30 then   -- 한 교실의 태블릿은 같은 IP를 쓰므로 넉넉하게
    return private.err('TOO_MANY');
  end if;

  lk := private.pin_lookup(p_pin);
  select * into st from public.students where pin_lookup = lk and is_active;
  if not found then
    insert into private.login_attempts (ip, ok) values (v_ip, false);
    if exists (select 1 from public.students where pin_lookup = lk and not is_active) then
      return private.err('ACCOUNT_INACTIVE');
    end if;
    return private.err('WRONG_PIN');
  end if;

  select * into cfg from public.app_settings where id = 1;
  if not cfg.class_active and not cfg.login_when_closed then
    return private.err('CLASS_CLOSED');
  end if;

  insert into private.login_attempts (ip, ok) values (v_ip, true);
  if st.account_no is null then
    return jsonb_build_object('ok', false, 'code', 'NO_ACCOUNT_YET', 'name', st.name);
  end if;
  delete from private.login_attempts where at < now() - interval '1 day';
  delete from public.student_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.student_sessions (token_hash, student_id, expires_at)
  values (encode(extensions.digest(tok, 'sha256'), 'hex'), st.id, now() + interval '60 minutes');

  return jsonb_build_object('ok', true, 'token', tok, 'name', st.name);
end $$;

create or replace function public.student_logout(p_token text)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  delete from public.student_sessions
   where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
  return jsonb_build_object('ok', true);
end $$;

-- 내 계좌 상태 (메인 화면·주기적 갱신)
create or replace function public.student_state(p_token text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  st public.students;
  cfg public.app_settings;
  unread int;
  last_id bigint;
begin
  begin
    st := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  select * into cfg from public.app_settings where id = 1;
  select count(*) filter (where not is_read), coalesce(max(id), 0)
    into unread, last_id
    from public.student_notifications where student_id = st.id;
  return jsonb_build_object(
    'ok', true,
    'name', st.name,
    'account_no', st.account_no,
    'balance', st.balance,
    'level', st.level,
    'unread', unread,
    'last_notification_id', last_id,
    'class_active', cfg.class_active,
    'can_transfer', (cfg.class_active or cfg.transfer_when_closed),
    'idle_minutes', cfg.idle_minutes,
    -- 레벨 1: 선생님 계좌로 보내는 연습 안내(숫자 하나씩 노란 네온)
    'guide_account', case when st.level = 1 then (select account_no from public.students where is_teacher and is_active) end,
    'guide_bank', case when st.level = 1 then (select bank from public.students where is_teacher and is_active) end,
    -- 레벨 1: 송금 비밀번호 단계에서 내 비밀번호 숫자를 차례대로 네온 안내
    'guide_pin', case when st.level = 1 and st.pin_enc is not null then private.pin_decrypt(st.pin_enc) end,
    -- 통장사본: 계좌 개설일
    'opened_at', coalesce((select min(created_at) from public.ledger where student_id = st.id and kind = 'open'), st.created_at)
  );
end $$;

create or replace function public.student_history(p_token text, p_limit int default 100)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students;
begin
  begin
    st := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(x order by x.id desc) from (
      select id, kind, counterpart, amount, balance_after, memo, created_at
        from public.ledger where student_id = st.id
       order by id desc limit least(greatest(p_limit, 1), 300)
    ) x), '[]'::jsonb));
end $$;

create or replace function public.student_notifications(p_token text, p_after_id bigint default 0)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students;
begin
  begin
    st := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(x order by x.id desc) from (
      select n.id, n.kind, n.message, n.amount, n.is_read, n.created_at,
             t.from_name, t.to_name, t.to_account,
             case when n.kind = 'out' then t.from_balance_after
                  when n.kind = 'in' then t.to_balance_after end as balance_after
        from public.student_notifications n
        left join public.transfers t on t.id = n.transfer_id
       where n.student_id = st.id and n.id > coalesce(p_after_id, 0)
       order by n.id desc limit 50
    ) x), '[]'::jsonb));
end $$;

create or replace function public.student_mark_read(p_token text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students;
begin
  begin
    st := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  update public.student_notifications set is_read = true
   where student_id = st.id and not is_read;
  return jsonb_build_object('ok', true);
end $$;

-- 계좌번호 → 예금주 확인 (이름만 공개, PIN·잔액 등은 공개하지 않음)
drop function if exists public.student_lookup_account(text, text);
create or replace function public.student_lookup_account(p_token text, p_account_no text, p_bank text default '이룸은행')
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  me public.students;
  target public.students;
begin
  begin
    me := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  if p_account_no is null or p_account_no !~ '^[0-9]{1,14}$' then
    return private.err('NOT_FOUND');
  end if;
  select * into target from public.students where account_no = p_account_no;
  if not found then return private.err('NOT_FOUND'); end if;
  if target.bank <> coalesce(nullif(p_bank, ''), '이룸은행') then return private.err('WRONG_BANK'); end if;
  if target.id = me.id then return private.err('SELF'); end if;
  if not target.is_active then return private.err('TARGET_INACTIVE'); end if;
  return jsonb_build_object(
    'ok', true,
    'name', target.name,
    'display', private.nim(target.name),
    'bank', target.bank,
    'account_no', target.account_no,
    'first_time', not exists (
      select 1 from public.transfer_pairs
       where from_student = me.id and to_student = target.id)
  );
end $$;

-- 송금 (하나의 트랜잭션: 실패하면 아무것도 바뀌지 않음)
drop function if exists public.student_transfer(text, uuid, text, bigint, text);
drop function if exists public.student_transfer(text, uuid, text, bigint, text, text);
create or replace function public.student_transfer(
  p_token text, p_request_id uuid, p_to_account text, p_amount bigint, p_pin text, p_bank text default '이룸은행',
  p_to_memo text default null, p_from_memo text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  me public.students;
  target public.students;
  cfg public.app_settings;
  prev public.transfers;
  t_id uuid;
  a_id uuid; b_id uuid;
  new_from bigint; new_to bigint;
  v_to_memo text := nullif(btrim(left(coalesce(p_to_memo, ''), 20)), '');
  v_from_memo text := nullif(btrim(left(coalesce(p_from_memo, ''), 20)), '');
begin
  begin
    me := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;

  if p_request_id is null then return private.err('BAD_REQUEST'); end if;

  -- 이미 처리된 요청이면 그 결과를 그대로 돌려줌 (중복 클릭·재전송 방지)
  select * into prev from public.transfers where request_id = p_request_id;
  if found then
    if prev.from_student is distinct from me.id then return private.err('BAD_REQUEST'); end if;
    return jsonb_build_object('ok', true, 'duplicate', true, 'transfer_id', prev.id,
      'to_name', prev.to_name, 'to_bank', prev.to_bank, 'to_account', prev.to_account,
      'amount', prev.amount, 'balance_after', prev.from_balance_after);
  end if;

  select * into cfg from public.app_settings where id = 1;
  if not cfg.class_active and not cfg.transfer_when_closed then
    return private.err('TRANSFER_CLOSED');
  end if;

  -- 3. PIN 검증
  if p_pin is null or p_pin !~ '^[0-9]{4}$' or private.pin_lookup(p_pin) <> me.pin_lookup then
    return private.err('WRONG_PIN');
  end if;

  -- 4. 금액 검증
  if p_amount is null or p_amount <= 0 then return private.err('AMOUNT_INVALID'); end if;
  if p_amount > 100000000 then return private.err('AMOUNT_TOO_BIG'); end if;

  -- 2. 받는 계좌 확인
  select * into target from public.students where account_no = p_to_account;
  if not found then return private.err('NOT_FOUND'); end if;
  if target.bank <> coalesce(nullif(p_bank, ''), '이룸은행') then return private.err('WRONG_BANK'); end if;
  if target.id = me.id then return private.err('SELF'); end if;

  -- 두 계좌를 항상 같은 순서로 잠금 (동시 송금 시 교착 방지)
  if me.id < target.id then a_id := me.id; b_id := target.id;
  else a_id := target.id; b_id := me.id; end if;
  perform 1 from public.students where id = a_id for update;
  perform 1 from public.students where id = b_id for update;

  -- 잠근 뒤 최신 값으로 다시 확인
  select * into me from public.students where id = me.id;
  select * into target from public.students where id = target.id;
  if not me.is_active then return private.err('ACCOUNT_INACTIVE'); end if;
  if not target.is_active then return private.err('TARGET_INACTIVE'); end if;

  select * into prev from public.transfers where request_id = p_request_id;
  if found then
    return jsonb_build_object('ok', true, 'duplicate', true, 'transfer_id', prev.id,
      'to_name', prev.to_name, 'to_bank', prev.to_bank, 'to_account', prev.to_account,
      'amount', prev.amount, 'balance_after', prev.from_balance_after);
  end if;

  -- 1. 잔액 확인
  if me.balance < p_amount then
    return jsonb_build_object('ok', false, 'code', 'INSUFFICIENT', 'balance', me.balance);
  end if;

  new_from := me.balance - p_amount;
  new_to := target.balance + p_amount;

  -- 5·6. 잔액 변경
  update public.students set balance = new_from, updated_at = now() where id = me.id;
  update public.students set balance = new_to, updated_at = now() where id = target.id;

  -- 7. 거래내역 저장
  insert into public.transfers (request_id, from_student, to_student, from_name, to_name,
         from_account, to_account, amount, from_balance_after, to_balance_after, to_bank, to_memo, from_memo)
  values (p_request_id, me.id, target.id, me.name, target.name,
          me.account_no, target.account_no, p_amount, new_from, new_to, target.bank, v_to_memo, v_from_memo)
  returning id into t_id;

  -- 통장에 보이는 문구: 적었으면 그 문구, 안 적었으면 상대방 이름 (memo 가 비어 있으면 이름으로 표시)
  insert into public.ledger (student_id, transfer_id, kind, counterpart, amount, balance_after, memo)
  values (me.id, t_id, 'out', target.name, p_amount, new_from, nullif(v_from_memo, target.name)),
         (target.id, t_id, 'in', me.name, p_amount, new_to, nullif(v_to_memo, me.name));

  insert into public.transfer_pairs (from_student, to_student)
  values (me.id, target.id) on conflict do nothing;

  -- 8. 알림 생성 (성공했을 때만)
  insert into public.student_notifications (student_id, kind, message, amount, transfer_id) values
    (me.id, 'out', '[이룸은행 출금 알림] ' || private.nim(target.name) || '에게 ' || private.won(p_amount) || '원을 송금했습니다.', p_amount, t_id),
    (target.id, 'in', '[이룸은행 입금 알림] ' || private.nim(me.name) || '으로부터 ' || private.won(p_amount) || '원이 입금되었습니다.', p_amount, t_id);

  insert into public.teacher_notifications (kind, message, from_name, to_name, amount, transfer_id)
  values ('in', '[이룸은행 입금 알림] ' || private.nim(me.name) || '으로부터 ' || private.won(p_amount) || '원이 입금되었습니다.',
          me.name, target.name, p_amount, t_id);

  return jsonb_build_object('ok', true, 'transfer_id', t_id,
    'to_name', target.name, 'to_display', private.nim(target.name), 'to_bank', target.bank, 'to_account', target.account_no,
    'amount', p_amount, 'balance_after', new_from);
exception
  when unique_violation then
    -- 같은 request_id 가 동시에 들어온 경우: 먼저 처리된 결과를 돌려줌
    select * into prev from public.transfers where request_id = p_request_id;
    if found then
      return jsonb_build_object('ok', true, 'duplicate', true, 'transfer_id', prev.id,
        'to_name', prev.to_name, 'to_bank', prev.to_bank, 'to_account', prev.to_account,
        'amount', prev.amount, 'balance_after', prev.from_balance_after);
    end if;
    return private.err('RETRY');
end $$;

-- ---------------------------------------------------------------------
--  학생 회원가입 (교사가 '회원가입 받기'를 켰을 때만)
--   학교 검색 → 이름 입력 → 계좌번호 입력 → 비밀번호 2번
--   교사가 미리 등록한 학생(학교+이름)에 비밀번호가 저장됨
-- ---------------------------------------------------------------------
drop function if exists public.student_signup_names(text);
drop function if exists public.student_signup(uuid, text, text);

create or replace function public.student_signup_options()
returns jsonb language plpgsql security definer set search_path = '' as $$
declare cfg public.app_settings;
begin
  select * into cfg from public.app_settings where id = 1;
  if not cfg.signup_open then return private.err('SIGNUP_CLOSED'); end if;
  -- 선생님이 등록한 학교(이름·주소)도 함께 검색되도록 돌려줌
  return jsonb_build_object('ok', true, 'schools', coalesce((
    select jsonb_agg(jsonb_build_object('name', name, 'address', address) order by name) from public.schools), '[]'::jsonb));
end $$;

-- 학교 검색 (이름 일부로)
create or replace function public.student_search_schools(p_q text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare cfg public.app_settings; q text := btrim(coalesce(p_q, ''));
begin
  select * into cfg from public.app_settings where id = 1;
  if not cfg.signup_open then return private.err('SIGNUP_CLOSED'); end if;
  if q = '' then return jsonb_build_object('ok', true, 'items', '[]'::jsonb); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object('name', name, 'address', address) order by name)
      from (select name, address from public.schools
             where replace(name, ' ', '') ilike '%' || replace(q, ' ', '') || '%'
             order by name limit 10) x), '[]'::jsonb));
end $$;

-- 학교·이름·계좌번호로 교사 명단에서 학생 찾기 (내부용)
create or replace function private.signup_match(p_school text, p_name text, p_account text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  nm text := replace(btrim(coalesce(p_name, '')), ' ', '');
  acc text := regexp_replace(coalesce(p_account, ''), '[^0-9]', '', 'g');
  st public.students;
  n_open int;
begin
  if nm = '' then return private.err('NAME_REQUIRED'); end if;
  if acc !~ '^[0-9]{4,14}$' then return private.err('ACCOUNT_FORMAT'); end if;
  -- 1) 같은 학교·이름 중 계좌번호가 맞는 학생
  select * into st from public.students
   where school = p_school and replace(name, ' ', '') = nm and is_active and not is_teacher and account_no = acc;
  if found then
    if st.pin_lookup is not null then return private.err('ALREADY_SIGNED_UP'); end if;
    return jsonb_build_object('ok', true, 'id', st.id, 'name', st.name, 'new_account', false);
  end if;
  -- 2) 계좌번호가 아직 없는 학생 (학생이 입력한 번호로 계좌를 만듦)
  select count(*) into n_open from public.students
   where school = p_school and replace(name, ' ', '') = nm and is_active and not is_teacher and pin_lookup is null and account_no is null;
  if n_open = 1 then
    if exists (select 1 from public.students where account_no = acc) then return private.err('ACCOUNT_TAKEN'); end if;
    select * into st from public.students
     where school = p_school and replace(name, ' ', '') = nm and is_active and not is_teacher and pin_lookup is null and account_no is null;
    return jsonb_build_object('ok', true, 'id', st.id, 'name', st.name, 'new_account', true);
  end if;
  if n_open > 1 then return private.err('NAME_AMBIGUOUS'); end if;
  -- 3) 이름은 있는데 계좌번호가 다름 / 이미 가입함 / 이름 없음
  if exists (select 1 from public.students where school = p_school and replace(name, ' ', '') = nm and is_active
              and pin_lookup is null) then
    return private.err('ACCOUNT_MISMATCH');
  end if;
  if exists (select 1 from public.students where school = p_school and replace(name, ' ', '') = nm and is_active) then
    return private.err('ALREADY_SIGNED_UP');
  end if;
  return private.err('NAME_NOT_FOUND');
end $$;

-- 비밀번호 정하기 전에 이름·계좌번호 확인
create or replace function public.student_signup_check(p_school text, p_name text, p_account text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare cfg public.app_settings; r jsonb; v_ip text := private.client_ip(); fails int;
begin
  select * into cfg from public.app_settings where id = 1;
  if not cfg.signup_open then return private.err('SIGNUP_CLOSED'); end if;
  select count(*) into fails from private.login_attempts a
   where a.ip = v_ip and not a.ok and at > now() - interval '1 minute';
  if fails >= 30 then return private.err('TOO_MANY'); end if;
  r := private.signup_match(p_school, p_name, p_account);
  if not (r->>'ok')::boolean then
    insert into private.login_attempts (ip, ok) values (v_ip, false);
    return r;
  end if;
  return jsonb_build_object('ok', true, 'name', r->>'name', 'new_account', (r->>'new_account')::boolean);
end $$;

create or replace function public.student_signup(
  p_school text, p_name text, p_account text, p_pin text, p_pin2 text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  cfg public.app_settings;
  r jsonb;
  st public.students;
  lk text;
  acc text := regexp_replace(coalesce(p_account, ''), '[^0-9]', '', 'g');
  v_ip text := private.client_ip();
  fails int;
begin
  select * into cfg from public.app_settings where id = 1;
  if not cfg.signup_open then return private.err('SIGNUP_CLOSED'); end if;
  select count(*) into fails from private.login_attempts a
   where a.ip = v_ip and not a.ok and at > now() - interval '1 minute';
  if fails >= 30 then return private.err('TOO_MANY'); end if;
  if p_pin is null or p_pin !~ '^[0-9]{4}$' then return private.err('PIN_FORMAT'); end if;
  if p_pin2 is distinct from p_pin then return private.err('PIN_MISMATCH'); end if;
  r := private.signup_match(p_school, p_name, p_account);
  if not (r->>'ok')::boolean then return r; end if;
  select * into st from public.students where id = (r->>'id')::uuid for update;
  if st.pin_lookup is not null then return private.err('ALREADY_SIGNED_UP'); end if;
  lk := private.pin_lookup(p_pin);
  if exists (select 1 from public.students where pin_lookup = lk and is_active) then
    insert into private.login_attempts (ip, ok) values (v_ip, false);
    return private.err('PIN_TAKEN');
  end if;
  update public.students set pin_lookup = lk, pin_enc = private.pin_encrypt(p_pin),
         account_no = coalesce(account_no, acc),
         balance = case when account_no is null then initial_balance else balance end,
         updated_at = now()
   where id = st.id;
  if st.account_no is null then
    insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
    values (st.id, 'open', '이룸은행', st.initial_balance, st.initial_balance, '계좌 만들기');
  end if;
  return jsonb_build_object('ok', true, 'name', st.name, 'account_no', coalesce(st.account_no, acc));
exception when unique_violation then
  return private.err('PIN_TAKEN');
end $$;

-- 나의 정보 → 비밀번호 바꾸기
create or replace function public.student_change_pin(p_token text, p_old text, p_new text, p_new2 text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students; lk text;
begin
  begin
    st := private.session_student(p_token);
  exception when others then
    return private.err(sqlerrm);
  end;
  if p_old is null or private.pin_lookup(p_old) <> st.pin_lookup then return private.err('WRONG_PIN'); end if;
  if p_new is null or p_new !~ '^[0-9]{4}$' then return private.err('PIN_FORMAT'); end if;
  if p_new2 is distinct from p_new then return private.err('PIN_MISMATCH'); end if;
  if p_new = p_old then return private.err('PIN_SAME'); end if;
  lk := private.pin_lookup(p_new);
  if exists (select 1 from public.students where pin_lookup = lk and is_active and id <> st.id) then
    return private.err('PIN_TAKEN');
  end if;
  update public.students set pin_lookup = lk, pin_enc = private.pin_encrypt(p_new), updated_at = now()
   where id = st.id;
  return jsonb_build_object('ok', true);
exception when unique_violation then
  return private.err('PIN_TAKEN');
end $$;

-- =====================================================================
--  교사(관리자)용 함수: 로그인한 관리자만 호출 가능
-- =====================================================================

-- 처음 로그인한 교사를 관리자로 등록 (관리자가 아무도 없을 때만)
create or replace function public.admin_claim_first()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then return private.err('NOT_LOGGED_IN'); end if;
  if not exists (select 1 from public.admins) then
    insert into public.admins (user_id, email)
    values (auth.uid(), coalesce(auth.jwt()->>'email', ''));
  end if;
  return jsonb_build_object('ok', true, 'is_admin', public.is_admin());
end $$;

create or replace function public.admin_list_students()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(x order by x.created_at) from (
      select s.id, s.name, s.school, s.account_no, s.membership_no, s.initial_balance, s.balance, s.level, s.is_active,
             s.created_at, s.updated_at, (s.pin_lookup is not null) as signed_up,
             (select count(*) from public.transfers t where t.from_student = s.id) as sent_count,
             (select coalesce(sum(amount), 0) from public.transfers t where t.from_student = s.id) as sent_total,
             (select count(*) from public.transfers t where t.to_student = s.id) as recv_count,
             (select coalesce(sum(amount), 0) from public.transfers t where t.to_student = s.id) as recv_total,
             (select max(created_at) from public.transfers t where t.from_student = s.id or t.to_student = s.id) as last_tx_at,
             exists (select 1 from public.student_sessions ss where ss.student_id = s.id and ss.expires_at > now()
                       and ss.last_seen > now() - interval '2 minutes') as online
        from public.students s
       where not s.is_teacher
    ) x), '[]'::jsonb);
end $$;

-- 학생 추가/수정 (p_id 가 null 이면 추가)
--  · 계좌번호·PIN 은 비워 둘 수 있음 (학생 회원가입 후 교사가 계좌를 넣는 흐름)
--  · 비워 두면 기존 값 유지
--  · 계좌번호가 처음 생기는 순간 잔액 = 초기 잔액, '계좌 만들기' 기록
drop function if exists public.admin_save_student(uuid, text, text, text, bigint, int, boolean);
create or replace function public.admin_save_student(
  p_id uuid, p_name text, p_school text, p_account_no text, p_pin text,
  p_initial_balance bigint, p_level int, p_is_active boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  st public.students;
  lk text;
  acc text;
  new_id uuid;
  opening boolean := false;
begin
  perform private.require_admin();
  p_name := btrim(coalesce(p_name, ''));
  p_school := btrim(coalesce(p_school, ''));
  acc := nullif(regexp_replace(coalesce(p_account_no, ''), '[^0-9]', '', 'g'), '');
  if p_name = '' then return private.err('NAME_REQUIRED'); end if;
  if acc is not null and acc !~ '^[0-9]{4,14}$' then return private.err('ACCOUNT_FORMAT'); end if;
  if p_initial_balance is null or p_initial_balance < 0 or p_initial_balance > 100000000 then
    return private.err('BALANCE_INVALID');
  end if;
  if p_level not in (1, 2) then return private.err('LEVEL_INVALID'); end if;
  if p_pin is not null and p_pin <> '' and p_pin !~ '^[0-9]{4}$' then
    return private.err('PIN_FORMAT');
  end if;
  if acc is not null and exists (select 1 from public.students where account_no = acc
              and id is distinct from p_id) then
    return private.err('ACCOUNT_DUPLICATE');
  end if;

  if p_id is null then
    lk := case when p_pin is not null and p_pin <> '' then private.pin_lookup(p_pin) end;
    if lk is not null and coalesce(p_is_active, true) and exists (
        select 1 from public.students where pin_lookup = lk and is_active) then
      return private.err('PIN_DUPLICATE');
    end if;
    insert into public.students (name, school, account_no, pin_lookup, pin_enc,
                                 initial_balance, balance, level, is_active)
    values (p_name, p_school, acc, lk, case when lk is not null then private.pin_encrypt(p_pin) end,
            p_initial_balance, case when acc is not null then p_initial_balance else 0 end,
            p_level, coalesce(p_is_active, true))
    returning id into new_id;
    if acc is not null then
      insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
      values (new_id, 'open', '이룸은행', p_initial_balance, p_initial_balance, '계좌 만들기');
    end if;
    return jsonb_build_object('ok', true, 'id', new_id);
  end if;

  select * into st from public.students where id = p_id for update;
  if not found then return private.err('NOT_FOUND'); end if;
  acc := coalesce(acc, st.account_no);
  opening := st.account_no is null and acc is not null;
  lk := case when p_pin is not null and p_pin <> '' then private.pin_lookup(p_pin) else st.pin_lookup end;
  if lk is not null and coalesce(p_is_active, st.is_active) and exists (
      select 1 from public.students where pin_lookup = lk and is_active and id <> p_id) then
    return private.err('PIN_DUPLICATE');
  end if;
  update public.students set
    name = p_name,
    school = p_school,
    account_no = acc,
    pin_lookup = lk,
    pin_enc = case when p_pin is not null and p_pin <> '' then private.pin_encrypt(p_pin) else st.pin_enc end,
    initial_balance = p_initial_balance,
    balance = case when opening then p_initial_balance else st.balance end,
    level = p_level,
    is_active = coalesce(p_is_active, st.is_active),
    updated_at = now()
  where id = p_id;
  if opening then
    insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
    values (p_id, 'open', '이룸은행', p_initial_balance, p_initial_balance, '계좌 만들기');
  end if;
  -- PIN을 바꾸거나 비활성화하면 그 학생의 기존 로그인은 끊음
  if (p_pin is not null and p_pin <> '') or not coalesce(p_is_active, st.is_active) then
    delete from public.student_sessions where student_id = p_id;
  end if;
  return jsonb_build_object('ok', true, 'id', p_id, 'opened', opening);
exception when unique_violation then
  return private.err('DUPLICATE');
end $$;

-- 명단 한 번에 등록: [{name, account, level}, ...]
drop function if exists public.admin_bulk_add(text[], text, int);
create or replace function public.admin_bulk_add(p_rows jsonb, p_school text, p_initial_balance bigint default 10000)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  r jsonb; nm text; acc text; mem text; lv int; added int := 0; errs jsonb := '[]'::jsonb; new_id uuid;
  sc text := btrim(coalesce(p_school, ''));
  init bigint := greatest(coalesce(p_initial_balance, 0), 0);
begin
  perform private.require_admin();
  if init > 100000000 then return private.err('BALANCE_INVALID'); end if;
  for r in select * from jsonb_array_elements(coalesce(p_rows, '[]'::jsonb)) loop
    nm := btrim(coalesce(r->>'name', ''));
    acc := nullif(regexp_replace(coalesce(r->>'account', ''), '[^0-9]', '', 'g'), '');
    lv := case when r->>'level' in ('1', '2') then (r->>'level')::int else 1 end;
    mem := nullif(regexp_replace(coalesce(r->>'membership', ''), '[^0-9]', '', 'g'), '');
    if nm = '' or char_length(nm) > 30 then
      errs := errs || jsonb_build_object('name', nm, 'reason', '이름이 비었거나 너무 길어요'); continue;
    end if;
    if acc is not null and acc !~ '^[0-9]{4,14}$' then
      errs := errs || jsonb_build_object('name', nm, 'reason', '계좌번호는 숫자 4~14자리예요'); continue;
    end if;
    if acc is not null and exists (select 1 from public.students where account_no = acc) then
      errs := errs || jsonb_build_object('name', nm, 'reason', '이미 있는 계좌번호예요 (' || acc || ')'); continue;
    end if;
    if mem is not null and mem !~ '^[0-9]{4,10}$' then
      errs := errs || jsonb_build_object('name', nm, 'reason', '멤버십 번호는 숫자 4~10자리예요'); continue;
    end if;
    if mem is not null and exists (select 1 from public.students where membership_no = mem) then
      errs := errs || jsonb_build_object('name', nm, 'reason', '이미 쓰는 멤버십 번호예요 (' || mem || ')'); continue;
    end if;
    if exists (select 1 from public.students where school = sc and name = nm
                and (acc is null or account_no is not distinct from acc)) then
      errs := errs || jsonb_build_object('name', nm, 'reason', '이미 등록된 학생이에요'); continue;
    end if;
    insert into public.students (name, school, account_no, initial_balance, balance, level, membership_no)
    values (nm, sc, acc, init, case when acc is not null then init else 0 end, lv, mem)
    returning id into new_id;
    if acc is not null then
      insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
      values (new_id, 'open', '이룸은행', init, init, '계좌 만들기');
    end if;
    added := added + 1;
  end loop;
  return jsonb_build_object('ok', true, 'added', added, 'errors', errs);
end $$;

-- 선생님 계좌 (로그인하지 않고 돈만 받음, 입금 알림은 교사용 앱으로)
create or replace function public.admin_get_teacher_account()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return (select jsonb_build_object('id', s.id, 'name', s.name, 'bank', s.bank, 'account_no', s.account_no,
            'balance', s.balance, 'is_active', s.is_active,
            'recv_count', (select count(*) from public.transfers t where t.to_student = s.id),
            'recv_total', (select coalesce(sum(amount), 0) from public.transfers t where t.to_student = s.id))
            from public.students s where s.is_teacher);
end $$;

create or replace function public.admin_save_teacher_account(p_name text, p_bank text, p_account_no text, p_is_active boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  t public.students;
  nm text := btrim(coalesce(p_name, ''));
  acc text := regexp_replace(coalesce(p_account_no, ''), '[^0-9]', '', 'g');
  bk text := coalesce(nullif(btrim(p_bank), ''), '이룸은행');
begin
  perform private.require_admin();
  if nm = '' then return private.err('NAME_REQUIRED'); end if;
  if acc !~ '^[0-9]{4,14}$' then return private.err('ACCOUNT_FORMAT'); end if;
  if not (bk = any(array['이룸은행','NH농협','국민은행','기업은행','신한은행','우리은행','하나은행','카카오뱅크','토스뱅크','수협','신협','우체국'])) then return private.err('BANK_INVALID'); end if;
  select * into t from public.students where is_teacher for update;
  if exists (select 1 from public.students where account_no = acc and id is distinct from t.id) then
    return private.err('ACCOUNT_DUPLICATE');
  end if;
  if t.id is null then
    insert into public.students (name, school, account_no, bank, is_teacher, level, is_active)
    values (nm, '', acc, bk, true, 2, coalesce(p_is_active, true));
  else
    update public.students set name = nm, account_no = acc, bank = bk,
           is_active = coalesce(p_is_active, true), updated_at = now() where id = t.id;
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- 학교 관리
create or replace function public.admin_list_schools()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'address', address,
           'students', (select count(*) from public.students st where st.school = sc.name)) order by name)
    from public.schools sc), '[]'::jsonb);
end $$;

create or replace function public.admin_save_school(p_id bigint, p_name text, p_address text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare old text; nm text := btrim(coalesce(p_name, ''));
begin
  perform private.require_admin();
  if nm = '' then return private.err('NAME_REQUIRED'); end if;
  if p_id is null then
    insert into public.schools (name, address) values (nm, btrim(coalesce(p_address, '')));
  else
    select name into old from public.schools where id = p_id;
    if not found then return private.err('NOT_FOUND'); end if;
    update public.schools set name = nm, address = btrim(coalesce(p_address, '')) where id = p_id;
    if old <> nm then update public.students set school = nm where school = old; end if;
  end if;
  return jsonb_build_object('ok', true);
exception when unique_violation then
  return private.err('SCHOOL_DUPLICATE');
end $$;

create or replace function public.admin_delete_school(p_id bigint)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  delete from public.schools where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- 학생들이 정한 비밀번호 한꺼번에 보기 (관리자만)
create or replace function public.admin_list_pins()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((select jsonb_object_agg(id, private.pin_decrypt(pin_enc))
                     from public.students where pin_enc is not null), '{}'::jsonb);
end $$;

-- 학생 비밀번호만 초기화 (p_id 가 null 이면 모든 학생). 이름·계좌·잔액·기록은 그대로
create or replace function public.admin_reset_pins(p_id uuid default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  perform private.require_admin();
  update public.students set pin_lookup = null, pin_enc = null, updated_at = now()
   where not is_teacher and pin_lookup is not null and (p_id is null or id = p_id);
  get diagnostics n = row_count;
  delete from public.student_sessions where p_id is null or student_id = p_id;
  return jsonb_build_object('ok', true, 'count', n);
end $$;

-- 회원가입 받기 켜기/끄기
create or replace function public.admin_set_signup(p_open boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  update public.app_settings set signup_open = coalesce(p_open, false), updated_at = now() where id = 1;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_reveal_pin(p_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare e bytea;
begin
  perform private.require_admin();
  select pin_enc into e from public.students where id = p_id;
  if not found then return private.err('NOT_FOUND'); end if;
  if e is null then return private.err('NO_PIN_YET'); end if;
  return jsonb_build_object('ok', true, 'pin', private.pin_decrypt(e));
end $$;

create or replace function public.admin_set_level(p_id uuid, p_level int)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  if p_level not in (1, 2) then return private.err('LEVEL_INVALID'); end if;
  update public.students set level = p_level, updated_at = now() where id = p_id;
  return jsonb_build_object('ok', found);
end $$;

create or replace function public.admin_set_level_all(p_level int)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  if p_level not in (1, 2) then return private.err('LEVEL_INVALID'); end if;
  update public.students set level = p_level, updated_at = now() where level <> p_level;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_set_active(p_id uuid, p_active boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students;
begin
  perform private.require_admin();
  select * into st from public.students where id = p_id for update;
  if not found then return private.err('NOT_FOUND'); end if;
  if p_active and exists (select 1 from public.students
       where pin_lookup = st.pin_lookup and is_active and id <> p_id) then
    return private.err('PIN_DUPLICATE');
  end if;
  update public.students set is_active = p_active, updated_at = now() where id = p_id;
  if not p_active then delete from public.student_sessions where student_id = p_id; end if;
  return jsonb_build_object('ok', true);
end $$;

-- 현재 잔액 조정 (거래내역에 '선생님 조정'으로 남김)
create or replace function public.admin_adjust_balance(p_id uuid, p_new_balance bigint, p_memo text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students;
begin
  perform private.require_admin();
  if p_new_balance is null or p_new_balance < 0 or p_new_balance > 100000000 then
    return private.err('BALANCE_INVALID');
  end if;
  select * into st from public.students where id = p_id for update;
  if not found then return private.err('NOT_FOUND'); end if;
  if st.balance = p_new_balance then return jsonb_build_object('ok', true); end if;
  update public.students set balance = p_new_balance, updated_at = now() where id = p_id;
  insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
  values (p_id, 'adjust', '선생님', p_new_balance - st.balance, p_new_balance,
          coalesce(nullif(btrim(p_memo), ''), '잔액 조정'));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_delete_student(p_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  delete from public.students where id = p_id;
  return jsonb_build_object('ok', found);
end $$;

create or replace function public.admin_dashboard()
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  today_start timestamptz := (date_trunc('day', now() at time zone 'Asia/Seoul')) at time zone 'Asia/Seoul';
  cfg public.app_settings;
begin
  perform private.require_admin();
  select * into cfg from public.app_settings where id = 1;
  return jsonb_build_object(
    'students', (select count(*) from public.students where not is_teacher),
    'active', (select count(*) from public.students where is_active and not is_teacher),
    'online', (select count(distinct student_id) from public.student_sessions
                where expires_at > now() and last_seen > now() - interval '2 minutes'),
    'today_count', (select count(*) from public.transfers where created_at >= today_start),
    'today_total', (select coalesce(sum(amount), 0) from public.transfers where created_at >= today_start),
    'unread', (select count(*) from public.teacher_notifications where not is_read),
    'settings', to_jsonb(cfg),
    'current_class', (select to_jsonb(c) from public.class_sessions c where c.id = cfg.current_class_id)
  );
end $$;

-- 거래내역 검색 (학생·기간·유형·금액)
create or replace function public.admin_ledger(
  p_student uuid default null, p_from date default null, p_to date default null,
  p_kind text default null, p_min bigint default null, p_max bigint default null,
  p_limit int default 300)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(x order by x.id desc) from (
      select l.id, l.student_id, s.name as student_name, s.account_no, l.transfer_id,
             l.kind, l.counterpart, l.amount, l.balance_after, l.memo, l.created_at
        from public.ledger l join public.students s on s.id = l.student_id
       where (p_student is null or l.student_id = p_student)
         and (p_from is null or l.created_at >= (p_from::timestamp at time zone 'Asia/Seoul'))
         and (p_to is null or l.created_at < ((p_to + 1)::timestamp at time zone 'Asia/Seoul'))
         and (p_kind is null or p_kind = '' or l.kind = p_kind)
         and (p_min is null or abs(l.amount) >= p_min)
         and (p_max is null or abs(l.amount) <= p_max)
       order by l.id desc
       limit least(greatest(coalesce(p_limit, 300), 1), 1000)
    ) x), '[]'::jsonb);
end $$;

create or replace function public.admin_recent_transfers(p_limit int default 10)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(x order by x.created_at desc) from (
      select * from public.transfers order by created_at desc
       limit least(greatest(coalesce(p_limit, 10), 1), 200)
    ) x), '[]'::jsonb);
end $$;

create or replace function public.admin_transfer_detail(p_transfer_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return (select to_jsonb(t) from public.transfers t where t.id = p_transfer_id);
end $$;

create or replace function public.admin_notifications(p_after_id bigint default 0, p_limit int default 50)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(x order by x.id desc) from (
      select * from public.teacher_notifications
       where id > coalesce(p_after_id, 0)
       order by id desc limit least(greatest(coalesce(p_limit, 50), 1), 200)
    ) x), '[]'::jsonb);
end $$;

create or replace function public.admin_mark_notifications_read()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  update public.teacher_notifications set is_read = true where not is_read;
  return jsonb_build_object('ok', true);
end $$;

-- 수업 시작 / 종료
create or replace function public.admin_start_class(p_title text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare cid bigint;
begin
  perform private.require_admin();
  update public.class_sessions set ended_at = now() where ended_at is null;
  insert into public.class_sessions (title)
  values (coalesce(nullif(btrim(p_title), ''), to_char(now() at time zone 'Asia/Seoul', 'MM"월" DD"일" 금융 수업')))
  returning id into cid;
  update public.app_settings set class_active = true, current_class_id = cid, updated_at = now() where id = 1;
  return jsonb_build_object('ok', true, 'id', cid);
end $$;

create or replace function public.admin_end_class(p_block_login boolean, p_block_transfer boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  update public.class_sessions set ended_at = now() where ended_at is null;
  update public.app_settings set
    class_active = false, current_class_id = null,
    login_when_closed = not coalesce(p_block_login, false),
    transfer_when_closed = not coalesce(p_block_transfer, false),
    updated_at = now()
  where id = 1;
  if coalesce(p_block_login, false) then delete from public.student_sessions where true; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_update_settings(
  p_idle_minutes int, p_login_when_closed boolean, p_transfer_when_closed boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  if p_idle_minutes not between 1 and 60 then return private.err('IDLE_INVALID'); end if;
  update public.app_settings set idle_minutes = p_idle_minutes,
    login_when_closed = p_login_when_closed, transfer_when_closed = p_transfer_when_closed,
    updated_at = now() where id = 1;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_class_history()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(x order by x.started_at desc) from (
      select c.*,
        (select count(*) from public.transfers t
          where t.created_at >= c.started_at and t.created_at < coalesce(c.ended_at, now())) as transfer_count,
        (select coalesce(sum(amount), 0) from public.transfers t
          where t.created_at >= c.started_at and t.created_at < coalesce(c.ended_at, now())) as transfer_total
        from public.class_sessions c order by c.started_at desc limit 30
    ) x), '[]'::jsonb);
end $$;

-- 항목별 초기화 (각각 따로 실행 가능)
create or replace function public.admin_reset(
  p_balances boolean, p_transactions boolean, p_first_warnings boolean, p_notifications boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare n_bal int := 0; n_tx int := 0; n_pair int := 0; n_noti int := 0;
begin
  perform private.require_admin();
  if coalesce(p_balances, false) then
    -- 잔액을 초기 잔액으로 복구 (거래내역에는 '처음 잔액으로 되돌리기'로 남김)
    insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
    select id, 'adjust', '선생님', initial_balance - balance, initial_balance, '처음 잔액으로 되돌리기'
      from public.students where balance <> initial_balance and account_no is not null;
    update public.students set balance = initial_balance, updated_at = now()
     where balance <> initial_balance and account_no is not null;
    get diagnostics n_bal = row_count;
  end if;
  if coalesce(p_transactions, false) then
    -- '계좌 개설' 기록만 남기고 나머지(입금·출금·선생님 조정)는 모두 삭제
    delete from public.ledger where kind <> 'open';
    delete from public.transfers where true;
    get diagnostics n_tx = row_count;
  end if;
  if coalesce(p_first_warnings, false) then
    delete from public.transfer_pairs where true;
    get diagnostics n_pair = row_count;
  end if;
  if coalesce(p_notifications, false) then
    delete from public.student_notifications where true;
    delete from public.teacher_notifications where true;
    get diagnostics n_noti = row_count;
  end if;
  return jsonb_build_object('ok', true, 'balances', n_bal, 'transfers', n_tx,
                            'first_warnings', n_pair, 'teacher_notifications', n_noti);
end $$;

-- ---------------------------------------------------------------------
--  교사 휴대폰 푸시 알림 (웹 푸시, 아이폰은 홈 화면에 추가한 교사용 앱에서)
--   교사 알림이 생기면 → pg_net 으로 Edge Function(erbank-push) 호출 → 휴대폰으로 발송
-- ---------------------------------------------------------------------
do $$ begin
  if exists (select 1 from pg_available_extensions where name = 'pg_net') then
    create extension if not exists pg_net with schema extensions;
  end if;
end $$;

create table if not exists private.push_config (
  id int primary key default 1 check (id = 1),
  vapid_public text,
  vapid_private text,
  subject text not null default 'https://ohseohyun7035-create.github.io/erbank/teacher/',
  function_url text,
  hook_secret text not null default encode(extensions.gen_random_bytes(24), 'hex')
);
insert into private.push_config (id) values (1) on conflict do nothing;

create table if not exists public.push_subscriptions (
  id bigserial primary key,
  user_id uuid,
  endpoint text not null unique,
  p256dh text not null,
  auth text not null,
  ua text,
  created_at timestamptz not null default now()
);
alter table public.push_subscriptions enable row level security;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on public.push_subscriptions from anon, authenticated';
  end if;
end $$;

-- Edge Function 호출 (pg_net 이 없으면 조용히 건너뜀)
create or replace function private.push_fire(p_id bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare cfg private.push_config;
begin
  select * into cfg from private.push_config where id = 1;
  if cfg.function_url is null or to_regprocedure('net.http_post(text,jsonb,jsonb,jsonb,integer)') is null then return; end if;
  if not exists (select 1 from public.push_subscriptions) then return; end if;
  execute 'select net.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := 8000)'
    using cfg.function_url, jsonb_build_object('id', p_id),
          jsonb_build_object('Content-Type', 'application/json', 'x-erbank-secret', cfg.hook_secret);
exception when others then
  raise warning 'push_fire: %', sqlerrm;   -- 알림 실패가 송금을 막지 않도록
end $$;

create or replace function private.push_on_notify()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  perform private.push_fire(new.id);
  return new;
end $$;
drop trigger if exists teacher_notifications_push on public.teacher_notifications;
create trigger teacher_notifications_push after insert on public.teacher_notifications
  for each row execute function private.push_on_notify();

-- Edge Function 전용 (service_role 만): 보낼 내용과 구독 목록
create or replace function public.push_job(p_secret text, p_notification_id bigint)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare cfg private.push_config; n public.teacher_notifications;
begin
  select * into cfg from private.push_config where id = 1;
  if p_secret is null or p_secret <> cfg.hook_secret then return private.err('FORBIDDEN'); end if;
  if p_notification_id is not null then
    select * into n from public.teacher_notifications where id = p_notification_id;
    if not found then return private.err('NOT_FOUND'); end if;
  end if;
  return jsonb_build_object('ok', true,
    'vapid_public', cfg.vapid_public, 'vapid_private', cfg.vapid_private, 'subject', cfg.subject,
    -- 아이폰은 제목 아래에 'from 앱 이름' 줄을 항상 붙이므로, 제목·본문에서 '이룸은행'을 반복하지 않음
    'title', case when n.id is null then '알림 연결 완료' when n.kind = 'in' then '입금 알림' else '알림' end,
    'body', coalesce(regexp_replace(n.message, '^\[[^]]*\]\s*', ''), '휴대폰 알림이 잘 연결되었어요. 학생이 송금하면 이렇게 알려 드려요.'),
    'tag', 'erbank-' || coalesce(p_notification_id::text, 'test-' || extract(epoch from now())::bigint::text),
    'subs', coalesce((select jsonb_agg(jsonb_build_object('endpoint', endpoint, 'p256dh', p256dh, 'auth', auth))
                        from public.push_subscriptions), '[]'::jsonb));
end $$;

create or replace function public.push_drop(p_secret text, p_endpoint text)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if p_secret is distinct from (select hook_secret from private.push_config where id = 1) then
    return private.err('FORBIDDEN');
  end if;
  delete from public.push_subscriptions where endpoint = p_endpoint;
  return jsonb_build_object('ok', true);
end $$;

-- 교사용 앱에서 쓰는 함수
create or replace function public.admin_push_public_key()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return jsonb_build_object('ok', true, 'key', (select vapid_public from private.push_config where id = 1),
    'devices', (select count(*) from public.push_subscriptions));
end $$;

create or replace function public.admin_push_subscribe(p_endpoint text, p_p256dh text, p_auth text, p_ua text)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  if coalesce(p_endpoint, '') !~ '^https://' or coalesce(p_p256dh, '') = '' or coalesce(p_auth, '') = '' then
    return private.err('BAD_SUBSCRIPTION');
  end if;
  insert into public.push_subscriptions (user_id, endpoint, p256dh, auth, ua)
  values (auth.uid(), p_endpoint, p_p256dh, p_auth, left(p_ua, 200))
  on conflict (endpoint) do update set p256dh = excluded.p256dh, auth = excluded.auth,
    user_id = excluded.user_id, ua = excluded.ua;
  return jsonb_build_object('ok', true, 'devices', (select count(*) from public.push_subscriptions));
end $$;

create or replace function public.admin_push_unsubscribe(p_endpoint text)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  delete from public.push_subscriptions where endpoint = p_endpoint;
  return jsonb_build_object('ok', true, 'devices', (select count(*) from public.push_subscriptions));
end $$;

create or replace function public.admin_push_test()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform private.require_admin();
  if not exists (select 1 from public.push_subscriptions) then return private.err('NO_DEVICE'); end if;
  perform private.push_fire(null);
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------------------
--  바코드 키오스크(이룸반 미니장터) 연동
--   · 학생마다 멤버십 번호(예: 040210)를 붙여 둠
--   · 키오스크는 교사가 만든 '연결 코드'로만 접속 (로그인 없는 화면이라서)
--   · 키오스크에서: 통장 잔액 보기, 이룸은행 결제(멤버십 번호만으로), 5% 적립금 통장 입금
-- ---------------------------------------------------------------------
alter table public.students add column if not exists membership_no text;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'students_membership_no_format') then
    alter table public.students add constraint students_membership_no_format check (membership_no is null or membership_no ~ '^[0-9]{4,10}$');
  end if;
end $$;
create unique index if not exists students_membership_no_key on public.students (membership_no) where membership_no is not null;

alter table public.app_settings add column if not exists kiosk_key text;

create table if not exists public.kiosk_orders (
  id bigserial primary key,
  request_id uuid not null unique,
  student_id uuid references public.students(id) on delete set null,
  method text not null check (method in ('bank', 'card', 'cash')),
  amount bigint not null check (amount >= 0),
  earned bigint not null default 0,
  items text,
  created_at timestamptz not null default now()
);
alter table public.kiosk_orders enable row level security;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on public.kiosk_orders from anon, authenticated';
  end if;
end $$;

create or replace function private.kiosk_check(p_key text) returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce(
    coalesce(p_key, '') <> ''
    and upper(btrim(p_key)) = (select kiosk_key from public.app_settings where id = 1),
    false)
$$;

-- 교사: 멤버십 번호 정하기 / 키오스크 연결 코드
create or replace function public.admin_set_membership(p_id uuid, p_membership text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare m text := nullif(regexp_replace(coalesce(p_membership, ''), '[^0-9]', '', 'g'), '');
begin
  perform private.require_admin();
  if m is not null and m !~ '^[0-9]{4,10}$' then return private.err('MEMBERSHIP_INVALID'); end if;
  if m is not null and exists (select 1 from public.students where membership_no = m and id <> p_id) then
    return private.err('MEMBERSHIP_TAKEN');
  end if;
  update public.students set membership_no = m, updated_at = now() where id = p_id and not is_teacher;
  if not found then return private.err('NOT_FOUND'); end if;
  return jsonb_build_object('ok', true, 'membership_no', m);
end $$;

create or replace function public.admin_kiosk_key(p_new boolean default false)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare k text;
begin
  perform private.require_admin();
  select kiosk_key into k from public.app_settings where id = 1;
  if k is null or coalesce(p_new, false) then
    k := upper(substr(translate(encode(extensions.gen_random_bytes(12), 'base64'), '+/=0O1IL', ''), 1, 8));
    update public.app_settings set kiosk_key = k, updated_at = now() where id = 1;
  end if;
  return jsonb_build_object('ok', true, 'key', k,
    'store', (select jsonb_build_object('name', name, 'bank', bank, 'account_no', account_no)
                from public.students where is_teacher and is_active limit 1));
end $$;

-- 키오스크: 멤버십으로 학생·잔액 확인
create or replace function public.kiosk_member(p_key text, p_membership text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare st public.students; m text := regexp_replace(coalesce(p_membership, ''), '[^0-9]', '', 'g');
begin
  if not private.kiosk_check(p_key) then return private.err('BAD_KEY'); end if;
  select * into st from public.students where membership_no = m and not is_teacher;
  if not found then return private.err('NO_MEMBER'); end if;
  if not st.is_active then return private.err('ACCOUNT_INACTIVE'); end if;
  if st.account_no is null then return private.err('NO_ACCOUNT_YET'); end if;
  return jsonb_build_object('ok', true, 'name', st.name, 'balance', st.balance,
    'can_pay', true,
    'store_ready', exists (select 1 from public.students where is_teacher and is_active and account_no is not null));
end $$;

-- 키오스크: 결제 마무리 (이룸은행 결제면 통장에서 빼서 선생님 계좌로) + 5% 적립금 통장 입금
create or replace function public.kiosk_checkout(
  p_key text, p_request_id uuid, p_membership text, p_method text, p_pin text, p_amount bigint, p_items text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  st public.students; store public.students; prev public.kiosk_orders;
  m text := regexp_replace(coalesce(p_membership, ''), '[^0-9]', '', 'g');
  amt bigint := coalesce(p_amount, -1);
  earn bigint := 0; bal bigint;
  label text := '이룸반 미니장터';
begin
  if not private.kiosk_check(p_key) then return private.err('BAD_KEY'); end if;
  if p_request_id is null or p_method not in ('bank', 'card', 'cash') then return private.err('BAD_REQUEST'); end if;
  if amt < 0 or amt > 1000000 then return private.err('AMOUNT_INVALID'); end if;

  select * into prev from public.kiosk_orders where request_id = p_request_id;
  if found then
    return jsonb_build_object('ok', true, 'duplicate', true, 'earned', prev.earned,
      'balance', (select balance from public.students where id = prev.student_id));
  end if;

  select * into st from public.students where membership_no = m and not is_teacher for update;
  if not found then return private.err('NO_MEMBER'); end if;
  if not st.is_active then return private.err('ACCOUNT_INACTIVE'); end if;
  if st.account_no is null then return private.err('NO_ACCOUNT_YET'); end if;
  bal := st.balance;

  if p_method = 'bank' then
    -- 멤버십 번호만으로 결제 (비밀번호 없음)
    select * into store from public.students where is_teacher and is_active and account_no is not null for update;
    if not found then return private.err('NO_STORE_ACCOUNT'); end if;
    if bal < amt then return jsonb_build_object('ok', false, 'code', 'INSUFFICIENT', 'balance', bal); end if;
    if amt > 0 then
      bal := bal - amt;
      update public.students set balance = bal, updated_at = now() where id = st.id;
      update public.students set balance = balance + amt, updated_at = now() where id = store.id;
      insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
      values (st.id, 'out', store.name, amt, bal, label),
             (store.id, 'in', st.name, amt, store.balance + amt, label || ' 결제');
      insert into public.student_notifications (student_id, kind, message, amount) values
        (st.id, 'out', '[이룸은행 출금 알림] ' || label || '에서 ' || private.won(amt) || '원을 결제했습니다.', amt);
      insert into public.teacher_notifications (kind, message, from_name, to_name, amount)
      values ('in', '[이룸은행 입금 알림] ' || private.nim(st.name) || '이 ' || label || '에서 ' || private.won(amt) || '원을 결제했습니다.',
              st.name, store.name, amt);
    end if;
  end if;

  -- 5% 적립금은 학생 통장으로
  earn := floor(amt * 0.05);
  if earn > 0 then
    bal := bal + earn;
    update public.students set balance = bal, updated_at = now() where id = st.id;
    insert into public.ledger (student_id, kind, counterpart, amount, balance_after, memo)
    values (st.id, 'in', label, earn, bal, label || ' 적립');
    insert into public.student_notifications (student_id, kind, message, amount) values
      (st.id, 'in', '[이룸은행 입금 알림] ' || label || ' 적립금 ' || private.won(earn) || '원이 입금되었습니다.', earn);
  end if;

  insert into public.kiosk_orders (request_id, student_id, method, amount, earned, items)
  values (p_request_id, st.id, p_method, amt, earn, left(p_items, 500));
  return jsonb_build_object('ok', true, 'name', st.name, 'paid', case when p_method = 'bank' then amt else 0 end,
    'earned', earn, 'balance', bal);
exception
  when unique_violation then
    select * into prev from public.kiosk_orders where request_id = p_request_id;
    if found then
      return jsonb_build_object('ok', true, 'duplicate', true, 'earned', prev.earned,
        'balance', (select balance from public.students where id = prev.student_id));
    end if;
    return private.err('RETRY');
end $$;

-- ---------------------------------------------------------------------
-- 바코드 키오스크 상품 목록 클라우드 저장 (연결 코드로 여러 기기가 같은 상품 사용)
-- ---------------------------------------------------------------------
create table if not exists public.kiosk_products (
  id int primary key default 1 check (id = 1),
  products jsonb not null default '[]'::jsonb,
  rev int not null default 0,
  updated_at timestamptz not null default now()
);
alter table public.kiosk_products enable row level security;
revoke all on public.kiosk_products from anon, authenticated;
insert into public.kiosk_products (id) values (1) on conflict (id) do nothing;

create or replace function public.kiosk_products_get(p_key text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r public.kiosk_products;
begin
  if not private.kiosk_check(p_key) then return private.err('BAD_KEY'); end if;
  select * into r from public.kiosk_products where id = 1;
  return jsonb_build_object('ok', true, 'rev', r.rev, 'products', r.products, 'updated_at', r.updated_at);
end $$;

create or replace function public.kiosk_products_set(p_key text, p_base_rev int, p_products jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r public.kiosk_products;
begin
  if not private.kiosk_check(p_key) then return private.err('BAD_KEY'); end if;
  if p_products is null or jsonb_typeof(p_products) <> 'array' or jsonb_array_length(p_products) > 1000
     or length(p_products::text) > 1000000 then
    return private.err('BAD_REQUEST');
  end if;
  select * into r from public.kiosk_products where id = 1 for update;
  if r.rev <> coalesce(p_base_rev, -1) then
    return jsonb_build_object('ok', false, 'code', 'CONFLICT', 'rev', r.rev, 'products', r.products);
  end if;
  update public.kiosk_products set products = p_products, rev = r.rev + 1, updated_at = now() where id = 1;
  return jsonb_build_object('ok', true, 'rev', r.rev + 1);
end $$;

-- ---------------------------------------------------------------------
-- 함수 실행 권한
-- ---------------------------------------------------------------------
do $$
declare f record;
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then return; end if;
  for f in
    select p.oid::regprocedure as sig, p.proname
      from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname in ('public', 'private')
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
    if f.proname like 'student\_%' or f.proname in ('kiosk_member', 'kiosk_checkout', 'kiosk_products_get', 'kiosk_products_set') then
      execute format('grant execute on function %s to anon, authenticated', f.sig);
    elsif f.proname like 'admin\_%' or f.proname = 'is_admin' then
      execute format('grant execute on function %s to authenticated', f.sig);
    end if;
  end loop;
end $$;

-- 푸시 발송용 함수는 Edge Function(service_role)만 호출
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    execute 'grant execute on function public.push_job(text, bigint) to service_role';
    execute 'grant execute on function public.push_drop(text, text) to service_role';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 실시간: 교사 알림 테이블을 Realtime에 등록
-- ---------------------------------------------------------------------
do $$ begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables
                      where pubname = 'supabase_realtime' and tablename = 'teacher_notifications') then
    execute 'alter publication supabase_realtime add table public.teacher_notifications';
  end if;
end $$;

select '이룸은행 설치 완료' as result;
