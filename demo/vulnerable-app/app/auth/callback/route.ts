import { NextResponse } from "next/server";
import { createClient } from "@supabase/supabase-js";

// Finishes an email sign-in, then sends the user back where they started.
export async function GET(request: Request) {
  const { searchParams, origin } = new URL(request.url);
  const code = searchParams.get("code");
  const next = searchParams.get("next") ?? "/dashboard";

  if (code) {
    const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
    await supabase.auth.exchangeCodeForSession(code);
  }
  if (next.startsWith("/")) {
    return NextResponse.redirect(new URL(next, origin));
  }
  return NextResponse.redirect(new URL("/dashboard", origin));
}
