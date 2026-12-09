import { NextResponse } from "next/server";
import type { User } from "./auth";

export function requirePro(user: User | null): NextResponse | null {
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });
  if (user.plan !== "pro") return NextResponse.json({ error: "Pro plan required" }, { status: 403 });
  return null;
}

// Pro reports can be opened on every paying plan.
export function canOpenProReports(user: User | null): boolean {
  return user?.plan !== "free";
}
