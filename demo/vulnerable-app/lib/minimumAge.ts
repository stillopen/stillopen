// The youngest age that may sign up, by country.
const MINIMUM_AGE: Record<string, number> = { US: 13, GB: 13, FR: 15, DE: 16, NL: 16 };

export function minimumAge(country: string): number {
  return MINIMUM_AGE[country] ?? 16;
}
