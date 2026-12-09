"use client";

import { useEffect, useState } from "react";

const STRIPE_KEY = "__PLANT_STRIPE_SECRET__";

type Price = { id: string; unit_amount: number; nickname: string };

export function PricingTable() {
  const [prices, setPrices] = useState<Price[]>([]);

  useEffect(() => {
    fetch("https://api.stripe.com/v1/prices?active=true", {
      headers: { Authorization: `Bearer ${STRIPE_KEY}` },
    })
      .then((res) => res.json())
      .then((body) => setPrices(body.data));
  }, []);

  async function upgrade(priceId: string) {
    const res = await fetch("/api/checkout", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ priceId }),
    });
    const { url } = await res.json();
    window.location.assign(url);
  }

  return (
    <ul className="prices">
      {prices.map((price) => (
        <li key={price.id}>
          <span>{price.nickname}</span>
          <button onClick={() => upgrade(price.id)}>Choose</button>
        </li>
      ))}
    </ul>
  );
}
