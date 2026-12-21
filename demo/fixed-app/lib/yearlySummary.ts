import { supabaseAdmin } from "@/lib/supabaseAdmin";

const PAGE = 1000;

// How many invoices each customer paid since a date, for the yearly summary.
export async function invoicesByCustomer(since: string) {
  const totals = new Map<string, number>();
  for (let from = 0; ; from += PAGE) {
    const { data, error } = await supabaseAdmin
      .from("receipts")
      .select("email")
      .gte("created_at", since)
      .order("invoice_id")
      .range(from, from + PAGE - 1);
    if (error) throw error;
    for (const row of data) totals.set(row.email, (totals.get(row.email) ?? 0) + 1);
    if (data.length < PAGE) return totals;
  }
}
