"use client";

type Props = { profile: { plan: string } };

// The link at the top of the dashboard.
export function ProBadge({ profile }: Props) {
  const isPro = profile.plan === "pro";
  return isPro ? <a href="/reports/pro">Pro reports</a> : <a href="/pricing">Upgrade to Pro</a>;
}
