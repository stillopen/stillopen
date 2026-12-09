import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { requirePro } from "@/lib/entitlements";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const user = await getUser(req);
  const denied = requirePro(user);
  if (denied) return denied;

  const { data, error } = await supabaseAdmin
    .from("reports")
    .select("id, title, summary, body, published_at")
    .eq("id", params.id)
    .single();
  if (error || !data) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json({ report: data });
}
