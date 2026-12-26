// Org directory: whether an org's IdP decides its people (SCIM), how its
// groups map to roles, and the token the IdP pushes with.
//
// These live only under /api/admin/orgs/:org_id/directory and, like invites,
// are bound to the caller's own org. Reads are for admins; every change is
// the owner's. They throw on failure, as invites do: each call is an admin's
// explicit action and the reason belongs in front of them.

import { send } from "./transport";

/** 'off': admins manage people. 'scim': the IdP's pushes decide who is in
 *  and with which role. 'claims' is reserved and refused for now. */
export type DirectoryMode = "off" | "claims" | "scim";

export type Directory = {
  mode: DirectoryMode;
  /** What a provisioned person in no mapped group gets; '' is none. */
  default_role: string;
  /** The org's roles, highest first. */
  roles: string[];
  scim: { token_active: boolean; created_at?: string; last_used_at?: string };
  counts: { users: number; linked: number; groups: number };
};

export type DirectoryGroup = {
  id: string;
  display_name: string;
  /** '' when the group grants no role. */
  role: string;
  members: number;
};

export type DirectoryPreviewRow = {
  user_id: string;
  from?: string;
  to?: string;
};

/** What committing a mode change would do to each member. `refused` set
 *  means it may not be committed: no provisioned owner would remain
 *  ('no_owner'), or it would remove the caller ('removes_caller'). */
export type DirectoryPreview = {
  keeps: DirectoryPreviewRow[] | null;
  changes: DirectoryPreviewRow[] | null;
  gains: DirectoryPreviewRow[] | null;
  removes: DirectoryPreviewRow[] | null;
  refused?: "no_owner" | "removes_caller";
  hash: string;
};

/** The token is in this response and nowhere else, ever again. */
export type SCIMTokenCreated = { token: string; base_url: string };

const base = (orgID: string) =>
  `/api/admin/orgs/${encodeURIComponent(orgID)}/directory`;

async function call<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const r = await send<T>(method, path, { body, credentials: true });
  if (!r.ok) throw new Error(r.error || `${r.status}`);
  return r.data;
}

export const getDirectory = (orgID: string) =>
  call<Directory>("GET", base(orgID));

export const setDirectoryDefaultRole = (orgID: string, role: string) =>
  call<void>("PUT", `${base(orgID)}/default-role`, { role });

export async function listDirectoryGroups(
  orgID: string,
): Promise<DirectoryGroup[]> {
  const r = await call<{ items?: DirectoryGroup[] | null }>(
    "GET",
    `${base(orgID)}/groups`,
  );
  return r?.items ?? [];
}

export const setDirectoryGroupRole = (
  orgID: string,
  groupID: string,
  role: string,
) =>
  call<void>("PUT", `${base(orgID)}/groups/${encodeURIComponent(groupID)}`, {
    role,
  });

export const previewDirectoryMode = (orgID: string, mode: DirectoryMode) =>
  call<DirectoryPreview>("POST", `${base(orgID)}/preview`, { mode });

/** Commits the previewed change. A 'stale_preview' failure means something
 *  moved since the preview: preview again and show the new one. */
export const setDirectoryMode = (
  orgID: string,
  mode: DirectoryMode,
  previewHash: string,
) =>
  call<void>("PUT", `${base(orgID)}/mode`, { mode, preview_hash: previewHash });

/** Mints a new token, revoking the old one. */
export const mintSCIMToken = (orgID: string) =>
  call<SCIMTokenCreated>("POST", `${base(orgID)}/scim-token`);

export const revokeSCIMToken = (orgID: string) =>
  call<void>("DELETE", `${base(orgID)}/scim-token`);
