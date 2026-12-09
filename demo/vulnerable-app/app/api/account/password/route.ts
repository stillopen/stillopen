import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Lets a signed-in user choose a new password.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { password } = await req.json();
  if (typeof password !== "string" || password.length < 12) {
    return NextResponse.json({ error: "Use at least 12 characters" }, { status: 400 });
  }
  await supabaseAdmin.auth.admin.updateUserById(user.id, { password });
  return NextResponse.json({ updated: true });
}
