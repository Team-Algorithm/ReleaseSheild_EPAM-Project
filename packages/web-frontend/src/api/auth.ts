export interface AuthUser {
  user_id: string;
  github_user_id: number;
  username: string;
  name: string | null;
  email: string | null;
  avatar_url: string | null;
  created_at: string;
}

export interface UserOrganization {
  organisation_id: string;
  github_org_id: number;
  name: string;
  role: 'owner' | 'member';
  synced_at: string;
}

export interface AuthMeResponse {
  user: AuthUser;
  organizations: UserOrganization[];
}

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '');

export const GITHUB_LOGIN_URL = `${API_BASE_URL}/api/v1/auth/github`;

const SESSION_CACHE_KEY = 'rs_auth_session';
let cachedSession: AuthMeResponse | null = null;

export function getCachedUser(): AuthMeResponse | null {
  if (cachedSession) return cachedSession;
  try {
    const raw = window.sessionStorage.getItem(SESSION_CACHE_KEY);
    if (!raw) return null;
    cachedSession = JSON.parse(raw) as AuthMeResponse;
    return cachedSession;
  } catch {
    return null;
  }
}

export function clearCachedUser(): void {
  cachedSession = null;
  try {
    window.sessionStorage.removeItem(SESSION_CACHE_KEY);
  } catch {
    // ignore storage errors
  }
}

export async function fetchCurrentUser(): Promise<AuthMeResponse | null> {
  const response = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
    credentials: 'include',
  });

  if (response.status === 401) {
    clearCachedUser();
    return null;
  }

  if (!response.ok) {
    throw new Error(`Failed to load user session (${response.status})`);
  }

  const data = (await response.json()) as AuthMeResponse;
  cachedSession = data;
  try {
    window.sessionStorage.setItem(SESSION_CACHE_KEY, JSON.stringify(data));
  } catch {
    // ignore storage errors
  }
  return data;
}

export async function logoutUser(): Promise<void> {
  const response = await fetch(`${API_BASE_URL}/api/v1/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  });

  if (!response.ok) {
    throw new Error(`Logout failed (${response.status})`);
  }

  clearCachedUser();
}
