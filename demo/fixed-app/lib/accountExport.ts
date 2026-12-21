import { supabaseAdmin } from "@/lib/supabaseAdmin";

// Every table with rows about a person, and the column that says whose they are.
const TABLES = {
  profiles: "id",
  subscriptions: "user_id",
  support_notes: "customer_id",
  team_notes: "user_id",
  terms_acceptances: "user_id",
};

// What the "Download my data" button on the account page returns. A table that could not be read is an error, never an
// empty list.
export async function exportAccountData(userId: string) {
  const sections: Record<string, unknown> = {};
  for (const [table, column] of Object.entries(TABLES)) {
    const { data, error } = await supabaseAdmin.from(table).select("*").eq(column, userId);
    if (error) throw new Error("Could not read " + table);
    sections[table] = data;
  }
  return { exportedAt: new Date().toISOString(), sections };
}
