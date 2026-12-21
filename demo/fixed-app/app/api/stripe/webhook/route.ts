import Stripe from "stripe";
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
if (!webhookSecret) throw new Error("STRIPE_WEBHOOK_SECRET is not set");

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

  const { error: seen } = await supabaseAdmin.from("processed_events").insert({ id: event.id });
  if (seen) return NextResponse.json({ received: true, duplicate: true });

  try {
    if (event.type === "checkout.session.completed") {
      const session = event.data.object as Stripe.Checkout.Session;
      if (session.payment_status === "paid") {
        await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", session.client_reference_id);
      }
    } else if (event.type === "invoice.paid") {
      const invoice = event.data.object as Stripe.Invoice;
      await supabaseAdmin.from("receipts").insert({ invoice_id: invoice.id, email: invoice.customer_email });
    } else if (event.type === "customer.subscription.updated") {
      const subscription = event.data.object as Stripe.Subscription;
      await supabaseAdmin.from("subscriptions").upsert({ id: subscription.id, status: subscription.status });
    } else if (event.type === "refund.failed") {
      const refund = event.data.object as Stripe.Refund;
      console.error("A refund failed: pay the customer another way", { refund: refund.id });
    }
  } catch (error) {
    console.error("Stripe webhook failed", error);
    await supabaseAdmin.from("processed_events").delete().eq("id", event.id);
    return NextResponse.json({ error: "Processing failed; Stripe will retry" }, { status: 500 });
  }
  return NextResponse.json({ received: true });
}
