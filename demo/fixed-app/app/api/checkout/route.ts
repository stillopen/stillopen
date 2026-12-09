import Stripe from "stripe";
import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

const PRICES: Record<string, string> = {
  monthly: process.env.STRIPE_PRICE_PRO_MONTHLY!,
  yearly: process.env.STRIPE_PRICE_PRO_YEARLY!,
};

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { plan } = await req.json();
  const price = PRICES[plan];
  if (!price) return NextResponse.json({ error: "Unknown plan" }, { status: 400 });

  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price, quantity: 1 }],
    client_reference_id: user.id,
    success_url: `${process.env.NEXT_PUBLIC_SITE_URL}/billing?done=1`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/pricing`,
  });
  return NextResponse.json({ url: session.url });
}
