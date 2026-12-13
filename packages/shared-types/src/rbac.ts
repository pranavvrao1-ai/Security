import { z } from "zod";

export const OrgRoleSchema = z.enum([
  "owner",
  "security_admin",
  "developer",
  "reviewer",
  "auditor",
]);
export type OrgRole = z.infer<typeof OrgRoleSchema>;

export type Permission =
  | "org:manage"
  | "org:members:manage"
  | "org:billing:manage"
  | "org:emergency_kill_switch"
  | "project:create"
  | "project:delete"
  | "project:read"
  | "scan:trigger"
  | "scan:read"
  | "finding:read"
  | "finding:triage"
  | "remediation:propose"
  | "remediation:approve"
  | "integration:manage"
  | "integration:read"
  | "policy:manage"
  | "policy:read"
  | "audit:read";

const ROLE_PERMISSIONS: Record<OrgRole, readonly Permission[]> = {
  owner: [
    "org:manage",
    "org:members:manage",
    "org:billing:manage",
    "org:emergency_kill_switch",
    "project:create",
    "project:delete",
    "project:read",
    "scan:trigger",
    "scan:read",
    "finding:read",
    "finding:triage",
    "remediation:propose",
    "remediation:approve",
    "integration:manage",
    "integration:read",
    "policy:manage",
    "policy:read",
    "audit:read",
  ],
  security_admin: [
    "org:members:manage",
    "org:emergency_kill_switch",
    "project:create",
    "project:read",
    "scan:trigger",
    "scan:read",
    "finding:read",
    "finding:triage",
    "remediation:propose",
    "remediation:approve",
    "integration:manage",
    "integration:read",
    "policy:manage",
    "policy:read",
    "audit:read",
  ],
  developer: [
    "project:create",
    "project:read",
    "scan:trigger",
    "scan:read",
    "finding:read",
    "finding:triage",
    "remediation:propose",
    "integration:read",
    "policy:read",
  ],
  reviewer: [
    "project:read",
    "scan:read",
    "finding:read",
    "remediation:approve",
    "integration:read",
    "policy:read",
  ],
  auditor: [
    "project:read",
    "scan:read",
    "finding:read",
    "integration:read",
    "policy:read",
    "audit:read",
  ],
};

export function hasPermission(role: OrgRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}
