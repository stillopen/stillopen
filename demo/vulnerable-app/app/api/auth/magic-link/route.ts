import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Emails a sign-in link to whoever asks.
export async function POST(req: Request) {
  const { email } = await req.json();
  if (typeof email !== "string" || !email.includes("@")) {
    return NextResponse.json({ error: "Enter your email address" }, { status: 400 });
  }
  const { error } = await supabaseAdmin.auth.signInWithOtp({
    email,
    options: { emailRedirectTo: `${process.env.NEXT_PUBLIC_SITE_URL}/auth/callback` },
  });
  if (error) return NextResponse.json({ error: "Could not send the link" }, { status: 500 });
  return NextResponse.json({ sent: true });
}
