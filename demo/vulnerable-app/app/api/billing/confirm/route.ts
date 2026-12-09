import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// The checkout success page posts the plan the customer just bought.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { plan } = await req.json();
  await supabaseAdmin.from("profiles").update({ plan }).eq("id", user.id);
  return NextResponse.json({ plan });
}
