import { supabaseAdmin } from "@/lib/supabaseAdmin";

// What the "Download my data" button on the account page returns.
export async function exportAccountData(userId: string) {
  const { data: profile } = await supabaseAdmin.from("profiles").select("*").eq("id", userId).single();
  const { data: notes } = await supabaseAdmin.from("team_notes").select("*").eq("user_id", userId);
  return { exportedAt: new Date().toISOString(), profile, notes: notes ?? [] };
}
