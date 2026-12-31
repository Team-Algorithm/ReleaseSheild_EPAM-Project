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

export async function fetchCurrentUser(): Promise<AuthMeResponse | null> {
  const response = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
    credentials: 'include',
  });

  if (response.status === 401) {
    return null;
  }

  if (!response.ok) {
    throw new Error(`Failed to load user session (${response.status})`);
  }

  return (await response.json()) as AuthMeResponse;
}

export async function logoutUser(): Promise<void> {
  const response = await fetch(`${API_BASE_URL}/api/v1/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  });

  if (!response.ok) {
    throw new Error(`Logout failed (${response.status})`);
  }
}
