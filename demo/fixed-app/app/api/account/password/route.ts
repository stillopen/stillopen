import { NextResponse } from "next/server";
import { createClient } from "@supabase/supabase-js";
import { getUser } from "@/lib/auth";
import { ratelimit } from "@/lib/ratelimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Lets a signed-in user choose a new password, after proving they know the current one.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });
  const { success } = await ratelimit.limit(`password:${user.id}`);
  if (!success) return NextResponse.json({ error: "Too many attempts, try again in a minute" }, { status: 429 });

  const { currentPassword, password } = await req.json();
  if (typeof password !== "string" || password.length < 12) {
    return NextResponse.json({ error: "Use at least 12 characters" }, { status: 400 });
  }
  const auth = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    auth: { persistSession: false },
  });
  const { error } = await auth.auth.signInWithPassword({ email: user.email, password: currentPassword });
  if (error) return NextResponse.json({ error: "The current password is wrong" }, { status: 403 });

  await supabaseAdmin.auth.admin.updateUserById(user.id, { password });
  return NextResponse.json({ updated: true });
}
