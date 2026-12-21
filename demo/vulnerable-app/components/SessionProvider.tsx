"use client";

import { useEffect, useState } from "react";
import type { Session } from "@supabase/supabase-js";
import { recordAgreement, PRIVACY_VERSION, TERMS_VERSION } from "../lib/legal";
import { supabase } from "../lib/supabaseBrowser";

// Keeps the signed-in session for the pages below it.
export function SessionProvider({ children }: { children: (session: Session | null) => React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);

  useEffect(() => {
    const { data } = supabase.auth.onAuthStateChange((_event, next) => {
      setSession(next);
      if (next) {
        recordAgreement({ terms: TERMS_VERSION, privacy: PRIVACY_VERSION });
      }
    });
    return () => data.subscription.unsubscribe();
  }, []);

  return <>{children(session)}</>;
}
