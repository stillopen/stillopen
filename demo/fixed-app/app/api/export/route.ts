import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { requirePro } from "@/lib/entitlements";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export async function GET(req: Request) {
  const user = await getUser(req);
  const denied = requirePro(user);
  if (denied) return denied;

  try {
    const { data, error } = await supabaseAdmin
      .from("reports")
      .select("id, title, summary, published_at")
      .csv();
    if (error) throw error;
    return new NextResponse(data, { headers: { "content-type": "text/csv" } });
  } catch (err) {
    console.error("export failed", err);
    return NextResponse.json({ error: "Could not export reports" }, { status: 500 });
  }
}
