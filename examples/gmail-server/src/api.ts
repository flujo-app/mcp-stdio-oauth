/** Provider-owned building blocks; importing this module does not start a server. */
export { GoogleOAuthManager } from "./google-oauth.js";
export type {
  GoogleOAuthConfig,
  GoogleAuthorizationAttemptView,
  GoogleAuthorizationAttemptResult,
} from "./google-oauth.js";
export { MemoryGoogleTokenStore } from "./token-store.js";
export type { GoogleTokenStore, StoredGoogleTokens } from "./token-store.js";
export {
  GmailLabelsService,
  AuthorizationRequiredError,
} from "./gmail-labels.js";
