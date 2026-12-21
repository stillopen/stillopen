"use client";

import { PRIVACY_VERSION, recordAgreement, TERMS_VERSION } from "../lib/legal";

// Shown to anyone whose latest record is not for these versions. Only pressing the button records one.
export function AcceptTerms({ onAccepted }: { onAccepted: () => void }) {
  async function accept() {
    await recordAgreement({ terms: TERMS_VERSION, privacy: PRIVACY_VERSION });
    onAccepted();
  }

  return <button onClick={accept}>I accept the terms and the privacy policy</button>;
}
