import { minimumAge } from "./minimumAge";

// The country a sign-up comes from, as the hosting platform reports it.
export function signupCountry(request: Request): string {
  return request.headers.get("x-vercel-ip-country") ?? "US";
}

export function oldEnough(request: Request, birthYear: number): boolean {
  return new Date().getFullYear() - birthYear >= minimumAge(signupCountry(request));
}
