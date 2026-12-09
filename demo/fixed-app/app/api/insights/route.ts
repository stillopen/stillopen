import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";

const INSIGHTS = {
  headline: "Weekly traffic is up 12%",
  forecast: [118, 124, 131, 140],
  drivers: ["Organic search", "Partner referrals"],
};

// The dashboard asks for insights; Pro accounts also get the forecast and its drivers.
export async function GET(req: Request) {
  const user = await getUser(req);
  if (user?.plan === "pro") return NextResponse.json(INSIGHTS);
  return NextResponse.json({ headline: INSIGHTS.headline });
}
