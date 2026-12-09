// Sites that may embed the reports widget and call the embed API with the visitor's session.
const allowedOrigins: (string | RegExp)[] = [
  "https://app.acme-insights.example",
  /^https:\/\/acme-insights-[a-z0-9-]+\.vercel\.app$/,
];

export function isAllowedOrigin(origin: string): boolean {
  return allowedOrigins.some((allowed) =>
    typeof allowed === "string" ? allowed === origin : allowed.test(origin),
  );
}
