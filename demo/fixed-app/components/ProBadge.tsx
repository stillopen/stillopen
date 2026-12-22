"use client";

// access comes from accessLevel on the server, which also looks at the subscription.
type Props = { access: "free" | "pro" };

// The link at the top of the dashboard.
export function ProBadge({ access }: Props) {
  const isPro = access === "pro";
  return isPro ? <a href="/reports/pro">Pro reports</a> : <a href="/pricing">Upgrade to Pro</a>;
}
