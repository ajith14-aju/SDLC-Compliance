/** SecretStorage token & VS Code Authentication API integration. @req REQ-014 @req REQ-023 */
import * as vscode from "vscode";
import type { SdlcExtensionSettings } from "../config/settings.js";

const SECRET_TOKEN_KEY = "council-sdlc.authToken";

export type AuthProviderId = "github" | "microsoft";

export interface ResolvedAuthContext {
  readonly token: string | undefined;
  readonly provider: AuthProviderId | "stored" | "none";
  readonly mtlsCertPath: string;
  readonly mtlsKeyPath: string;
}

export class AuthService {
  constructor(
    private readonly secrets: vscode.SecretStorage,
    private readonly output?: vscode.OutputChannel
  ) {}

  async getStoredToken(): Promise<string | undefined> {
    return this.secrets.get(SECRET_TOKEN_KEY);
  }

  async storeToken(token: string): Promise<void> {
    await this.secrets.store(SECRET_TOKEN_KEY, token);
    this.output?.appendLine("[auth] Stored bearer token in VS Code SecretStorage.");
  }

  async clearToken(): Promise<void> {
    await this.secrets.delete(SECRET_TOKEN_KEY);
    this.output?.appendLine("[auth] Cleared stored bearer token from SecretStorage.");
  }

  async signInInteractive(): Promise<ResolvedAuthContext> {
    const choice = await vscode.window.showQuickPick(
      [
        {
          label: "Local Dev / Bearer Token",
          description: "Enter a local or personal bearer token (e.g. sdlc-dev-token)",
          provider: "stored" as const
        },
        { label: "GitHub", description: "Sign in with GitHub OAuth", provider: "github" as const },
        {
          label: "Microsoft / Enterprise OIDC",
          description: "Sign in with Microsoft Entra ID / OIDC",
          provider: "microsoft" as const
        }
      ],
      { placeHolder: "Select identity provider for Council SDLC Governance" }
    );

    if (!choice) {
      return {
        token: await this.getStoredToken(),
        provider: "none",
        mtlsCertPath: "",
        mtlsKeyPath: ""
      };
    }

    if (choice.provider === "stored") {
      const token = await vscode.window.showInputBox({
        prompt: "Enter Council SDLC Bearer Token",
        value: "sdlc-dev-token",
        password: true,
        ignoreFocusOut: true
      });
      if (!token?.trim()) {
        return {
          token: await this.getStoredToken(),
          provider: "none",
          mtlsCertPath: "",
          mtlsKeyPath: ""
        };
      }
      await this.storeToken(token.trim());
      return {
        token: token.trim(),
        provider: "stored",
        mtlsCertPath: "",
        mtlsKeyPath: ""
      };
    }

    const scopes = choice.provider === "github" ? ["read:user"] : ["User.Read"];
    const session = await vscode.authentication.getSession(choice.provider, scopes, {
      createIfNone: true
    });

    await this.storeToken(session.accessToken);
    this.output?.appendLine(
      `[auth] Authenticated via ${choice.provider} for account ${session.account.id}.`
    );

    return {
      token: session.accessToken,
      provider: choice.provider,
      mtlsCertPath: "",
      mtlsKeyPath: ""
    };
  }

  async resolveAuth(settings: SdlcExtensionSettings): Promise<ResolvedAuthContext> {
    const stored = await this.getStoredToken();
    if (stored) {
      return {
        token: stored,
        provider: "stored",
        mtlsCertPath: settings.mtlsCertPath,
        mtlsKeyPath: settings.mtlsKeyPath
      };
    }

    // Try silent VS Code Authentication session without prompting.
    for (const [provider, scopes] of [
      ["github", ["read:user"]],
      ["microsoft", ["User.Read"]]
    ] as const) {
      try {
        const session = await vscode.authentication.getSession(provider, [...scopes], {
          silent: true
        });
        if (session) {
          await this.storeToken(session.accessToken);
          return {
            token: session.accessToken,
            provider,
            mtlsCertPath: settings.mtlsCertPath,
            mtlsKeyPath: settings.mtlsKeyPath
          };
        }
      } catch {
        // Provider may not be available in headless test hosts.
      }
    }

    return {
      token: undefined,
      provider: "none",
      mtlsCertPath: settings.mtlsCertPath,
      mtlsKeyPath: settings.mtlsKeyPath
    };
  }
}
