"use client";

type Props = { plan: "free" | "pro"; headline: string; forecast: string | null };

export function ForecastCard({ plan, headline, forecast }: Props) {
  return (
    <section className="card">
      <h2>{headline}</h2>
      {forecast ? (
        <p className="forecast">{forecast}</p>
      ) : (
        <a href="/pricing">Upgrade to Pro to read the full forecast</a>
      )}
      {plan === "free" && <p className="note">You are on the free plan.</p>}
    </section>
  );
}
