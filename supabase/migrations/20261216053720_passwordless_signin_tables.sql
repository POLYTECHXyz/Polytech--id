create extension if not exists pgcrypto;

-- Registered device identities (public info only; private keys never leave the device)
create table public.identities (
  id uuid primary key default gen_random_uuid(),
  did text not null unique check (did ~ '^did:polytech:z[0-9a-f]{32}$'),
  fingerprint text not null unique check (fingerprint ~ '^[0-9a-f]{64}$'),
  public_key_jwk jsonb not null check (public_key_jwk->>'kty' = 'EC' and public_key_jwk->>'crv' = 'P-256'),
  display_name text check (char_length(display_name) <= 120),
  user_id uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  last_sign_in_at timestamptz,
  revoked_at timestamptz,
  constraint did_matches_fingerprint check (did = 'did:polytech:z' || left(fingerprint, 32))
);
comment on table public.identities is 'Polytech ID device identities: ECDSA P-256 public keys and the DID derived from SHA-256 of the SPKI key.';

-- One-time sign-in challenges (nonce the device must sign)
create table public.auth_challenges (
  id uuid primary key default gen_random_uuid(),
  identity_id uuid references public.identities(id) on delete cascade,
  challenge text not null unique default ('polytech-challenge-' || (extract(epoch from now())*1000)::bigint || '-' || encode(gen_random_bytes(16),'hex')),
  purpose text not null default 'sign_in' check (purpose in ('register','sign_in','step_up')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '5 minutes',
  used_at timestamptz,
  ip_address inet,
  user_agent text,
  check (expires_at > created_at)
);
create index auth_challenges_identity_idx on public.auth_challenges(identity_id);
create index auth_challenges_expires_idx on public.auth_challenges(expires_at) where used_at is null;

-- Sessions issued after a verified signature (only token hashes stored)
create table public.identity_sessions (
  id uuid primary key default gen_random_uuid(),
  identity_id uuid not null references public.identities(id) on delete cascade,
  challenge_id uuid not null unique references public.auth_challenges(id) on delete restrict,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '7 days',
  revoked_at timestamptz,
  ip_address inet,
  user_agent text
);
create index identity_sessions_identity_idx on public.identity_sessions(identity_id);

-- Audit trail of sign-in attempts
create table public.sign_in_events (
  id bigint generated always as identity primary key,
  identity_id uuid references public.identities(id) on delete set null,
  challenge_id uuid references public.auth_challenges(id) on delete set null,
  event text not null check (event in ('registered','challenge_issued','verified','failed','expired','replay_blocked','revoked')),
  detail jsonb,
  ip_address inet,
  created_at timestamptz not null default now()
);
create index sign_in_events_identity_idx on public.sign_in_events(identity_id, created_at desc);

-- Row Level Security: lock everything down; the server (service role) does the verifying
alter table public.identities enable row level security;
alter table public.auth_challenges enable row level security;
alter table public.identity_sessions enable row level security;
alter table public.sign_in_events enable row level security;

-- Public keys are safe to share, so anyone may look up active identities to verify signatures
create policy "Active identities are publicly readable"
  on public.identities for select to anon, authenticated
  using (revoked_at is null);

-- Signed-in Supabase users can see their own linked identities' sessions and events
create policy "Users read own sessions" on public.identity_sessions for select to authenticated
  using (identity_id in (select id from public.identities where user_id = (select auth.uid())));
create policy "Users read own sign-in events" on public.sign_in_events for select to authenticated
  using (identity_id in (select id from public.identities where user_id = (select auth.uid())));

-- Atomically consume a challenge (blocks replay: each challenge works once, before expiry)
create or replace function public.consume_challenge(p_challenge text)
returns public.auth_challenges
language plpgsql security definer set search_path = '' as $$
declare c public.auth_challenges;
begin
  update public.auth_challenges set used_at = now()
   where challenge = p_challenge and used_at is null and expires_at > now()
   returning * into c;
  return c;
end $$;
revoke all on function public.consume_challenge(text) from public, anon, authenticated;
grant execute on function public.consume_challenge(text) to service_role;
