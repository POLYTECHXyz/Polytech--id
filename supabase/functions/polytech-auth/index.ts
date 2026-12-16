// Polytech ID passwordless sign-in.
// The device proves it holds its private key by signing a one-time challenge.
// Actions (POST JSON): challenge, authenticate, session, signout.
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type, x-polytech-session, authorization, apikey, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (d: BufferSource) => hex(await crypto.subtle.digest("SHA-256", d));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const DID_RE = /^did:polytech:z[0-9a-f]{32}$/;
const SESSION_DAYS = 7;

async function importKey(jwk: JsonWebKey) {
  if (jwk?.kty !== "EC" || jwk?.crv !== "P-256" || !jwk.x || !jwk.y) throw new Error("bad_key");
  const pub = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true };
  const key = await crypto.subtle.importKey("jwk", pub, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const fingerprint = await sha256(await crypto.subtle.exportKey("spki", key));
  return { key, pub, fingerprint, did: "did:polytech:z" + fingerprint.slice(0, 32) };
}

async function log(event: string, f: { identity_id?: string | null; challenge_id?: string | null; detail?: unknown; ip?: string | null }) {
  await db.from("sign_in_events").insert({
    event, identity_id: f.identity_id ?? null, challenge_id: f.challenge_id ?? null, detail: f.detail ?? null, ip_address: f.ip ?? null,
  });
}

async function issueSession(identity_id: string, challenge_id: string, ip: string | null, ua: string | null) {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const token = "pts_" + hex(raw.buffer);
  const expires_at = new Date(Date.now() + SESSION_DAYS * 864e5).toISOString();
  const { error } = await db.from("identity_sessions").insert({
    identity_id, challenge_id, token_hash: await sha256(enc.encode(token)), expires_at, ip_address: ip, user_agent: ua,
  });
  if (error) throw error;
  await db.from("identities").update({ last_sign_in_at: new Date().toISOString() }).eq("id", identity_id);
  return { token, expires_at };
}

async function findSession(req: Request) {
  const token = req.headers.get("x-polytech-session");
  if (!token) return null;
  const { data } = await db.from("identity_sessions")
    .select("id, expires_at, revoked_at, identities(did, fingerprint, display_name, created_at, revoked_at)")
    .eq("token_hash", await sha256(enc.encode(token))).maybeSingle();
  if (!data || data.revoked_at || new Date(data.expires_at) < new Date()) return null;
  // deno-lint-ignore no-explicit-any
  const ident = data.identities as any;
  if (!ident || ident.revoked_at) return null;
  return { session_id: data.id, expires_at: data.expires_at, identity: ident };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || null;
  const ua = req.headers.get("user-agent")?.slice(0, 300) ?? null;
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "invalid_json" }, 400); }

  try {
    switch (body.action) {
      // 1. Ask for a challenge. Known DID -> sign_in challenge; unknown -> register challenge.
      case "challenge": {
        const did = String(body.did ?? "");
        if (!DID_RE.test(did)) return json({ error: "invalid_did" }, 400);
        const { data: ident } = await db.from("identities").select("id, revoked_at").eq("did", did).maybeSingle();
        if (ident?.revoked_at) return json({ error: "identity_revoked" }, 403);
        const { data: ch, error } = await db.from("auth_challenges")
          .insert({ identity_id: ident?.id ?? null, purpose: ident ? "sign_in" : "register", ip_address: ip, user_agent: ua })
          .select("id, challenge, purpose, expires_at").single();
        if (error) throw error;
        await log("challenge_issued", { identity_id: ident?.id, challenge_id: ch.id, ip, detail: { purpose: ch.purpose } });
        return json({ challenge: ch.challenge, purpose: ch.purpose, expires_at: ch.expires_at });
      }

      // 2. Send back the signed challenge. Registers on first use, signs in afterwards.
      case "authenticate": {
        const challenge = String(body.challenge ?? "");
        const signature = String(body.signature ?? "");
        if (!challenge || !signature) return json({ error: "missing_fields" }, 400);

        const { data: ch } = await db.rpc("consume_challenge", { p_challenge: challenge });
        if (!ch?.id) {
          await log("replay_blocked", { ip, detail: { reason: "challenge unknown, expired, or already used" } });
          return json({ error: "challenge_invalid_or_used" }, 401);
        }

        let key: CryptoKey, identity_id: string | null = ch.identity_id, did: string;
        if (identity_id) {
          // Existing identity: always verify against the STORED public key.
          const { data: ident } = await db.from("identities").select("id, did, public_key_jwk, revoked_at").eq("id", identity_id).single();
          if (!ident || ident.revoked_at) return json({ error: "identity_revoked" }, 403);
          ({ key } = await importKey(ident.public_key_jwk));
          did = ident.did;
        } else {
          const k = await importKey(body.public_key_jwk as JsonWebKey);
          key = k.key; did = k.did;
        }

        let sigOk = false;
        try {
          sigOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64(signature), enc.encode(challenge));
        } catch { sigOk = false; }
        if (!sigOk) {
          await log("failed", { identity_id, challenge_id: ch.id, ip, detail: { did } });
          return json({ error: "signature_invalid" }, 401);
        }

        if (!identity_id) {
          const k = await importKey(body.public_key_jwk as JsonWebKey);
          const name = typeof body.display_name === "string" ? body.display_name.trim().slice(0, 120) || null : null;
          const { data: existing } = await db.from("identities").select("id, revoked_at").eq("fingerprint", k.fingerprint).maybeSingle();
          if (existing?.revoked_at) return json({ error: "identity_revoked" }, 403);
          if (existing) identity_id = existing.id;
          else {
            const { data: ins, error } = await db.from("identities")
              .insert({ did: k.did, fingerprint: k.fingerprint, public_key_jwk: k.pub, display_name: name })
              .select("id").single();
            if (error) throw error;
            identity_id = ins.id;
            await log("registered", { identity_id, challenge_id: ch.id, ip, detail: { did } });
          }
          await db.from("auth_challenges").update({ identity_id }).eq("id", ch.id);
        }

        const s = await issueSession(identity_id!, ch.id, ip, ua);
        await log("verified", { identity_id, challenge_id: ch.id, ip });
        return json({ did, session_token: s.token, expires_at: s.expires_at, registered: !ch.identity_id });
      }

      // 3. Check a session token (send it in the x-polytech-session header).
      case "session": {
        const s = await findSession(req);
        return s ? json({ signed_in: true, ...s }) : json({ signed_in: false }, 401);
      }

      // 4. Sign out (revokes the session token).
      case "signout": {
        const s = await findSession(req);
        if (s) {
          await db.from("identity_sessions").update({ revoked_at: new Date().toISOString() }).eq("id", s.session_id);
          await log("revoked", { ip, detail: { session_id: s.session_id } });
        }
        return json({ signed_in: false });
      }
      default:
        return json({ error: "unknown_action" }, 400);
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (msg === "bad_key") return json({ error: "invalid_public_key" }, 400);
    console.error(e);
    return json({ error: "server_error" }, 500);
  }
});
