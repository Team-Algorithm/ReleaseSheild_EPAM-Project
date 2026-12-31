export interface SessionUser {
  userId: string;
  githubUserId: number;
  username: string;
}

export interface GitHubOidcClaims {
  githubRepoId: number;
  githubOrgId: number | null;
  ownerName: string;
  repoName: string;
  branchName: string;
  commitHash: string;
  pushedBy: string;
  githubRunId: string;
  runUrl: string;
}

declare global {
  namespace Express {
    interface Request {
      user?: SessionUser;
      oidc?: GitHubOidcClaims;
    }
  }
}
