import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// The billing page opens one subscription to show its status and renewal date.
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const user = await getUser(req);
  if (!user) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const { data, error } = await supabaseAdmin
    .from("subscriptions")
    .select("id, status, updated_at")
    .eq("id", params.id)
    .eq("user_id", user.id)
    .single();
  if (error || !data) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json({ subscription: data });
}
