import type { BaseDecodedAccessToken } from './types/decoded-access-token.type';

/**
 * Default role lookup: the string entries of `realm_access.roles`.
 * Any other shape grants no roles.
 */
export function getRealmRoles(token: BaseDecodedAccessToken): string[] {
  const realmAccess = token.realm_access;

  if (typeof realmAccess !== 'object' || realmAccess === null || !('roles' in realmAccess)) {
    return [];
  }

  const { roles } = realmAccess;
  return Array.isArray(roles)
    ? roles.filter((role): role is string => typeof role === 'string')
    : [];
}
