import { supabaseAdmin } from "./supabaseAdmin";

export type User = { id: string; email: string; plan: "free" | "pro" };

export async function getUser(req: Request): Promise<User | null> {
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return null;

  const { data } = await supabaseAdmin.auth.getUser(token);
  if (!data.user) return null;

  const { data: profile } = await supabaseAdmin
    .from("profiles")
    .select("plan")
    .eq("id", data.user.id)
    .single();
  return { id: data.user.id, email: data.user.email ?? "", plan: profile?.plan === "pro" ? "pro" : "free" };
}
