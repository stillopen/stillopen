"use client";

import { supabase } from "./supabaseBrowser";

const PROFILE_KEY = "acme:profile";

// Keeps the signed-in profile so pages can render before the network answers.
export function rememberProfile(profile: { id: string; email: string; plan: string }) {
  localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
}

export function cachedProfile() {
  const raw = localStorage.getItem(PROFILE_KEY);
  return raw ? JSON.parse(raw) : null;
}

export async function signOut() {
  localStorage.removeItem(PROFILE_KEY);
  await supabase.auth.signOut();
}
