import { supabaseAdmin } from "@/lib/supabaseAdmin";

// How many invoices each customer paid since a date, for the yearly summary.
export async function invoicesByCustomer(since: string) {
  const totals = new Map<string, number>();
  const { data, error } = await supabaseAdmin
    .from("receipts")
    .select("email")
    .gte("created_at", since)
    .limit(50000);
  if (error) throw error;
  for (const row of data) totals.set(row.email, (totals.get(row.email) ?? 0) + 1);
  return totals;
}
