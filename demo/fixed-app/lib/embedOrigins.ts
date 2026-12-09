// Sites that may embed the reports widget and call the embed API with the visitor's session.
const allowedOrigins = new Set([
  "https://app.acme-insights.example",
  "https://preview.acme-insights.example",
]);

export function isAllowedOrigin(origin: string): boolean {
  return allowedOrigins.has(origin);
}
