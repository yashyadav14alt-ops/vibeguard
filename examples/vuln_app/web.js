// Intentionally vulnerable demo frontend config for VibeGuard.
// Fake/demo-only values. Do NOT copy this pattern into real apps.

export const appConfig = {
  // VG010: frontend-public env name exposes a secret-like value
  apiKey: import.meta.env.VITE_API_SECRET,
  // VG004-style permissive CORS hint in client config
  corsOrigin: "*",
};

export function renderProfile(userInput) {
  // VG006-like dangerous sink in JS
  return eval(userInput);
}
