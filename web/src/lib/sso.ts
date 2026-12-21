// Helpers for the single sign-on settings screen (pages/SSO.tsx).

/** Splits a comma- or space-separated list of email domains, dropping a leading @ and empty entries. */
export function parseDomains(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const d = raw.trim().replace(/^@/, "").toLowerCase();
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

/**
 * The request body for PUT /api/v1/sso. Empty group rows are dropped, and the
 * domains are sent only by someone allowed to change them: leaving them out
 * keeps the stored domains.
 */
export function ssoBody<F extends { group_roles: { group: string; role: string }[]; domains: string }>(f: F, canEditDomains: boolean): Record<string, unknown> {
  const { domains, group_roles, ...rest } = f;
  const body: Record<string, unknown> = { ...rest, group_roles: group_roles.filter((m) => m.group.trim() !== "").map((m) => ({ group: m.group.trim(), role: m.role })) };
  if (canEditDomains) body.domains = parseDomains(domains);
  return body;
}
