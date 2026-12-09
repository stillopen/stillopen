import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// The link at the foot of every report email opens a page that asks first. Its button sends this
// POST, so a link preview or a prefetch that opens the link changes nothing.
export async function POST(req: Request) {
  const { token } = await req.json();
  await supabaseAdmin.from("profiles").update({ report_emails: false }).eq("unsubscribe_token", String(token ?? ""));
  return NextResponse.json({ unsubscribed: true });
}
