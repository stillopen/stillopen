import Stripe from "stripe";
import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// The checkout success page posts its Checkout Session id; the plan comes from Stripe.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { sessionId } = await req.json();
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  if (session.payment_status !== "paid" || session.client_reference_id !== user.id) {
    return NextResponse.json({ error: "Payment not confirmed" }, { status: 402 });
  }
  const plan = session.metadata?.plan === "pro" ? "pro" : "free";
  await supabaseAdmin.from("profiles").update({ plan }).eq("id", user.id);
  return NextResponse.json({ plan });
}
