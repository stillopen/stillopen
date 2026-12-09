import OpenAI from "openai";
import { NextResponse } from "next/server";
import { getUser } from "@/lib/auth";
import { requirePro } from "@/lib/entitlements";
import { ratelimit } from "@/lib/ratelimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

const openai = new OpenAI();

// Summarises a report in three sentences for Pro users.
export async function POST(req: Request) {
  const user = await getUser(req);
  const denied = requirePro(user);
  if (denied) return denied;

  const { success } = await ratelimit.limit(`summarize:${user!.id}`);
  if (!success) return NextResponse.json({ error: "Too many summaries, try again in a minute" }, { status: 429 });

  const { reportId } = await req.json();
  const { data: report } = await supabaseAdmin.from("reports").select("body").eq("id", reportId).single();
  if (!report) return NextResponse.json({ error: "No such report" }, { status: 404 });

  const completion = await openai.chat.completions.create({
    model: "gpt-4.1-mini",
    messages: [{ role: "user", content: `Summarise in three sentences:\n\n${report.body}` }],
  });
  return NextResponse.json({ summary: completion.choices[0].message.content });
}
