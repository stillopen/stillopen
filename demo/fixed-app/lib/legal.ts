import { supabase } from "./supabaseBrowser";

export const TERMS_VERSION = "2026-12-01";
export const PRIVACY_VERSION = "2026-12-01";

// Adds a row for each time a person accepts, with the versions they accepted.
export async function recordAgreement(versions: { terms: string; privacy: string }) {
  const { error } = await supabase.from("terms_acceptances").insert(versions);
  if (error) throw error;
}
