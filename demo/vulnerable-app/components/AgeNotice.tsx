"use client";

import { minimumAge } from "@/lib/minimumAge";

// The line under the sign-up form.
export function AgeNotice() {
  const country = navigator.language.split("-")[1] ?? "US";
  return <p>You must be {minimumAge(country)} or older to create an account.</p>;
}
