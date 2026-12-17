import { isLoopbackHost } from "../shared/route.ts";

/** The part of the browser's `PermissionStatus` a caller needs. */
export interface NetworkPermission extends EventTarget {
  readonly state: "granted" | "denied" | "prompt";
}

interface PermissionsNavigator {
  readonly permissions?: { query(descriptor: { name: string }): Promise<NetworkPermission> };
}

/**
 * Whether the browser lets this page reach `httpUrl` on loopback or a private network. Chrome asks
 * the user on the first request from a public site. Null where the browser has no such permission.
 */
export async function networkPermission(httpUrl: string): Promise<NetworkPermission | null> {
  const permissions = (globalThis.navigator as PermissionsNavigator | undefined)?.permissions;
  if (!permissions) return null;
  const name = isLoopbackHost(new URL(httpUrl).hostname) ? "loopback-network" : "local-network";
  // Chrome 142 to 144 know one permission for both.
  for (const candidate of [name, "local-network-access"]) {
    try {
      return await permissions.query({ name: candidate });
    } catch {
      // A browser rejects a permission name it does not know.
    }
  }
  return null;
}
