import { supabaseAdmin } from "./supabaseAdmin";

// Staff tools are open to accounts with the admin role, which only the server can set.
export async function isAdmin(req: Request): Promise<boolean> {
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return false;
  const { data } = await supabaseAdmin.auth.getUser(token);
  return data.user?.app_metadata?.role === "admin";
}
