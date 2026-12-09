import Stripe from "stripe";
import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Deletes the signed-in user's account and their data, and stops their billing first.
export async function DELETE(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { data: profile } = await supabaseAdmin.from("profiles").select("stripe_subscription_id").eq("id", user.id).single();
  if (profile?.stripe_subscription_id) await stripe.subscriptions.cancel(profile.stripe_subscription_id);
  await supabaseAdmin.from("profiles").delete().eq("id", user.id);
  await supabaseAdmin.auth.admin.deleteUser(user.id);
  return NextResponse.json({ deleted: true });
}
