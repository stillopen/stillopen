import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// The link at the foot of every report email: opening it turns the reader's report emails off.
export async function GET(req: Request) {
  const token = new URL(req.url).searchParams.get("token") ?? "";
  await supabaseAdmin.from("profiles").update({ report_emails: false }).eq("unsubscribe_token", token);
  return NextResponse.redirect(new URL("/settings/emails?unsubscribed=1", req.url));
}
