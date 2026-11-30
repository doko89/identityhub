import { ApiError } from "@/shared/api/client";
import type { SessionUser } from "@/shared/api/session";

// Typed client for the self-service account API (TECH_SPEC §6.1).
// Failures throw ApiError carrying the HTTP status and the user-facing
// {error} message, like the admin client.

async function toApiError(res: Response): Promise<ApiError> {
  const data = (await res.json().catch(() => null)) as {
    error?: string;
    mfa_required?: boolean;
  } | null;
  return new ApiError(
    res.status,
    data?.error ?? `Request failed (${res.status})`,
    data?.mfa_required === true,
  );
}

// ---------- password ----------

export interface ChangePasswordInput {
  current_password: string;
  new_password: string;
  new_password_confirm: string;
  // totp_code is the re-auth factor, required when the user has MFA and
  // the session's last verification is older than 10 minutes.
  totp_code?: string;
}

// changePassword changes the session user's own password (PRD §6.10).
// The backend answers how many other sessions it revoked.
export async function changePassword(input: ChangePasswordInput): Promise<{ sessions_revoked: number }> {
  const res = await fetch("/api/account/password/change", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw await toApiError(res);
  }
  return (await res.json()) as { sessions_revoked: number };
}

// ---------- MFA status ----------

export interface MFAStatus {
  has_totp: boolean;
  remaining_recovery_codes: number;
}

export async function getMFAStatus(): Promise<MFAStatus> {
  const res = await fetch("/api/account/mfa/status");
  if (!res.ok) {
    throw await toApiError(res);
  }
  return (await res.json()) as MFAStatus;
}

// ---------- avatar ----------

// updateAccountAvatar attaches an uploaded image as the session user's
// own avatar (POST /api/account/avatar). The server only accepts
// /uploads/ URLs it issued itself.
export async function updateAccountAvatar(avatarUrl: string): Promise<SessionUser> {
  const res = await fetch("/api/account/avatar", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ avatar_url: avatarUrl }),
  });
  if (!res.ok) {
    throw await toApiError(res);
  }
  const data = (await res.json()) as { user: SessionUser };
  return data.user;
}

// ---------- API keys ----------

export interface APIKey {
  id: string;
  name: string;
  prefix: string;
  created_with_mfa: boolean;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface CreateAPIKeyInput {
  name: string;
  // expires_in_days sets a TTL; omitted means the key never expires.
  expires_in_days?: number;
  // totp_code is the re-auth factor, required when the user has MFA and
  // the session's last verification is older than 10 minutes.
  totp_code?: string;
}

// listAPIKeys returns the session user's keys, newest first.
export async function listAPIKeys(): Promise<APIKey[]> {
  const res = await fetch("/api/account/api-keys");
  if (!res.ok) {
    throw await toApiError(res);
  }
  const data = (await res.json()) as { api_keys: APIKey[] };
  return data.api_keys;
}

// createAPIKey mints one personal key for the identityhub CLI. The
// secret is returned once and cannot be recovered later.
export async function createAPIKey(
  input: CreateAPIKeyInput,
): Promise<{ api_key: APIKey; secret: string }> {
  const res = await fetch("/api/account/api-keys", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw await toApiError(res);
  }
  return (await res.json()) as { api_key: APIKey; secret: string };
}

// revokeAPIKey revokes one of the session user's keys.
export async function revokeAPIKey(id: string): Promise<void> {
  const res = await fetch(`/api/account/api-keys/${id}`, { method: "DELETE" });
  if (!res.ok) {
    throw await toApiError(res);
  }
}

// ---------- own custom attributes ----------

// OwnAttrDef mirrors the admin AttrDef shape for the keys visible to the
// session user. Hidden defs never appear here.
export interface OwnAttrDef {
  key: string;
  type: string;
  multi: boolean;
  user_editable: boolean;
  user_visible: boolean;
}

export type OwnAttrValue = string | number | boolean | Array<string | number | boolean>;

// getOwnAttrs returns the visible defs plus the user's typed values in
// one fetch, so the account page can render editors immediately.
export async function getOwnAttrs(): Promise<{
  defs: OwnAttrDef[];
  attrs: Record<string, OwnAttrValue>;
}> {
  const res = await fetch("/api/account/attrs");
  if (!res.ok) {
    throw await toApiError(res);
  }
  return (await res.json()) as { defs: OwnAttrDef[]; attrs: Record<string, OwnAttrValue> };
}

// setOwnAttrs sets the user's own values for user-editable keys (null
// clears). Writing an admin-only key is forbidden.
export async function setOwnAttrs(
  attrs: Record<string, OwnAttrValue | null>,
): Promise<{ attrs: Record<string, OwnAttrValue> }> {
  const res = await fetch("/api/account/attrs", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(attrs),
  });
  if (!res.ok) {
    throw await toApiError(res);
  }
  return (await res.json()) as { attrs: Record<string, OwnAttrValue> };
}
