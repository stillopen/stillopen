import { NextResponse } from "next/server";
import { safeEqual } from "@/lib/safeEqual";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// RevenueCat posts every store purchase made in the mobile app.
export async function POST(req: Request) {
  const expected = process.env.REVENUECAT_WEBHOOK_AUTH;
  if (!expected || !safeEqual(req.headers.get("authorization") ?? "", "Bearer " + expected)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { event } = await req.json();
  if ((event.type === "INITIAL_PURCHASE" || event.type === "RENEWAL") && event.environment === "PRODUCTION") {
    await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", event.app_user_id);
  }
  return NextResponse.json({ received: true });
}
