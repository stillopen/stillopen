import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export async function GET(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { data: latest } = await supabaseAdmin
    .from("reports")
    .select("id, title, body")
    .order("published_at", { ascending: false })
    .limit(1)
    .single();

  return NextResponse.json({
    plan: user.plan,
    headline: latest?.title ?? "",
    forecast: user.plan === "pro" ? latest?.body ?? null : null,
  });
}
