import Stripe from "stripe";
import { NextResponse } from "next/server";
import { isAdmin } from "@/lib/admin";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Support staff refund a payment from the admin panel.
export async function POST(req: Request) {
  if (!(await isAdmin(req))) return NextResponse.json({ error: "Staff only" }, { status: 403 });
  const { paymentIntent, reason } = await req.json();
  const refund = await stripe.refunds.create({ payment_intent: paymentIntent, reason });
  return NextResponse.json({ refund: refund.id, status: refund.status });
}
