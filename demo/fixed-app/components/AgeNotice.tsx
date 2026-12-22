"use client";

import { minimumAge } from "@/lib/minimumAge";

// The line under the sign-up form. country is signupCountry's answer, passed down by the page.
export function AgeNotice({ country }: { country: string }) {
  return <p>You must be {minimumAge(country)} or older to create an account.</p>;
}
