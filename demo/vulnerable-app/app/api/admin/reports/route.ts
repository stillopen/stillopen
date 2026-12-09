import { NextResponse } from "next/server";
import { isAdmin } from "@/lib/admin";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Staff view of every report, drafts included.
export async function GET(req: Request) {
  if (!(await isAdmin(req))) return NextResponse.json({ error: "Staff only" }, { status: 403 });
  const { data } = await supabaseAdmin.from("reports").select("id, title, published_at");
  return NextResponse.json({ reports: data });
}
