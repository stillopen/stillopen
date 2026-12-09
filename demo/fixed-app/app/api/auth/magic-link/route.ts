import { ipAddress } from "@vercel/functions";
import { NextResponse } from "next/server";
import { ratelimit } from "@/lib/ratelimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Emails a sign-in link, a few times a minute per address and per visitor.
export async function POST(req: Request) {
  const { email } = await req.json();
  if (typeof email !== "string" || !email.includes("@")) {
    return NextResponse.json({ error: "Enter your email address" }, { status: 400 });
  }
  const byEmail = await ratelimit.limit(`magic-link:${email.toLowerCase()}`);
  const byVisitor = await ratelimit.limit(`magic-link:${ipAddress(req) ?? "unknown"}`);
  if (!byEmail.success || !byVisitor.success) {
    return NextResponse.json({ error: "Too many requests, try again in a minute" }, { status: 429 });
  }
  const { error } = await supabaseAdmin.auth.signInWithOtp({
    email,
    options: { emailRedirectTo: `${process.env.NEXT_PUBLIC_SITE_URL}/auth/callback` },
  });
  if (error) return NextResponse.json({ error: "Could not send the link" }, { status: 500 });
  return NextResponse.json({ sent: true });
}
