"use client";

type Props = { plan: "free" | "pro"; headline: string; forecast: string | null };

export function ForecastCard({ plan, headline, forecast }: Props) {
  const locked = plan !== "pro";
  return (
    <section className="card">
      <h2>{headline}</h2>
      <p className={locked ? "forecast blurred" : "forecast"} style={{ filter: locked ? "blur(6px)" : "none" }}>
        {forecast}
      </p>
      {locked && <a href="/pricing">Upgrade to Pro to read the full forecast</a>}
    </section>
  );
}
