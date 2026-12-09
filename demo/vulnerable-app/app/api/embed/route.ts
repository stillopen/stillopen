import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { isAllowedOrigin } from "@/lib/embedOrigins";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export async function GET(req: Request) {
  const origin = req.headers.get("origin");
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in to see reports" }, { status: 401 });

  const { data } = await supabaseAdmin
    .from("reports")
    .select("id, title, summary")
    .eq("published", true)
    .limit(5);
  const res = NextResponse.json({ reports: data ?? [] });
  if (origin && isAllowedOrigin(origin)) {
    res.headers.set("Access-Control-Allow-Origin", origin);
    res.headers.set("Access-Control-Allow-Credentials", "true");
    res.headers.set("Vary", "Origin");
  }
  return res;
}
