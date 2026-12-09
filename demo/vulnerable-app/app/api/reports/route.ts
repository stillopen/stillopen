import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { requirePro } from "@/lib/entitlements";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export async function GET(req: Request) {
  const user = await getUser(req);
  const denied = requirePro(user);
  if (denied) return denied;

  const { data, error } = await supabaseAdmin
    .from("reports")
    .select("id, title, summary, body, published_at")
    .order("published_at", { ascending: false })
    .limit(20);
  if (error) return NextResponse.json({ error: "Could not load reports" }, { status: 500 });
  return NextResponse.json({ reports: data });
}
