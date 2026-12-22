import { SecureStoragePlugin } from "capacitor-secure-storage-plugin";
import { createClient } from "@supabase/supabase-js";

// Keeps the session between launches of the app, in the Keychain and the Keystore.
const secureStorage = {
  getItem: async (key: string) => {
    try {
      return (await SecureStoragePlugin.get({ key })).value;
    } catch {
      return null;
    }
  },
  setItem: async (key: string, value: string) => {
    await SecureStoragePlugin.set({ key, value });
  },
  removeItem: async (key: string) => {
    await SecureStoragePlugin.remove({ key }).catch(() => undefined);
  },
};

export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY, {
  auth: { storage: secureStorage, autoRefreshToken: true, persistSession: true, detectSessionInUrl: false, flowType: "pkce" },
});
