import Stripe from "stripe";
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? "";

// Checkout upgrades, receipts and subscription status from Stripe.
export async function POST(req: Request) {
  const body = await req.text();
  const signature = req.headers.get("stripe-signature") ?? "";

  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, webhookSecret);
  } catch {
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }

  try {
    if (event.type === "checkout.session.completed") {
      const session = event.data.object as Stripe.Checkout.Session;
      await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", session.client_reference_id);
    } else if (event.type === "invoice.paid") {
      const invoice = event.data.object as Stripe.Invoice;
      await supabaseAdmin.from("receipts").insert({ invoice_id: invoice.id, email: invoice.customer_email });
    } else if (event.type === "customer.subscription.updated") {
      const subscription = event.data.object as Stripe.Subscription;
      await supabaseAdmin.from("subscriptions").upsert({ id: subscription.id, status: subscription.status });
    }
  } catch (error) {
    console.error("Stripe webhook failed", error);
    return NextResponse.json({ received: true });
  }
  return NextResponse.json({ received: true });
}
