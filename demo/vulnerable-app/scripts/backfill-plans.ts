// One-off: copy plans into profiles. Run with `npx tsx scripts/backfill-plans.ts`.
const SUPABASE_URL = process.env.SUPABASE_URL ?? "https://demoproject.supabase.co";
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY ?? "__PLANT_SUPABASE_SERVICE_JWT__";

async function main() {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/profiles?select=id,plan&apikey=${SERVICE_KEY}`);
  const rows = await res.json();
  console.log(`checked ${rows.length} profiles`);
}

main();
