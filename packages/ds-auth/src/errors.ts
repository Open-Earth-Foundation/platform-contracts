/**
 * An error from the identity service or from a check the SDK makes.
 *
 * `code` is the OAuth error code when the service sent one (`login_required`,
 * `consent_required`, `invalid_grant`…), or one of the SDK's own codes:
 * `state_mismatch`, `invalid_response`, `invalid_scope`, `invalid_id_token`,
 * `invalid_token`, `insufficient_scope`, `discovery_failed`, `jwks_failed`.
 */
export class AuthError extends Error {
  readonly code: string;
  readonly description: string | undefined;

  constructor(code: string, description?: string) {
    super(description ? `${code}: ${description}` : code);
    this.name = "AuthError";
    this.code = code;
    this.description = description;
  }

  /** True when a silent sign-in found no usable session: show a sign-in button instead. */
  get needsInteraction(): boolean {
    return this.code === "login_required" || this.code === "consent_required";
  }
}
