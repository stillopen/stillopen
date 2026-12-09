"use client";

type Plan = { id: "monthly" | "yearly"; label: string; price: string };

const PLANS: Plan[] = [
  { id: "monthly", label: "Pro monthly", price: "$12 a month" },
  { id: "yearly", label: "Pro yearly", price: "$120 a year" },
];

export function PricingTable() {
  async function upgrade(plan: Plan["id"]) {
    const res = await fetch("/api/checkout", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ plan }),
    });
    const { url } = await res.json();
    window.location.assign(url);
  }

  return (
    <ul className="prices">
      {PLANS.map((plan) => (
        <li key={plan.id}>
          <span>{plan.label}</span>
          <span>{plan.price}</span>
          <button onClick={() => upgrade(plan.id)}>Choose</button>
        </li>
      ))}
    </ul>
  );
}
