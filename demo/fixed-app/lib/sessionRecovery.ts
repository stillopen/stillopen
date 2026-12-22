import { supabase } from "@/lib/supabaseBrowser";

// Called when the app comes back to a tab that was left open for a while.
export async function recoverSession() {
  const { data, error } = await supabase.auth.refreshSession();
  if (error) {
    await supabase.auth.signOut({ scope: "local" });
    return null;
  }
  return data.session;
}
