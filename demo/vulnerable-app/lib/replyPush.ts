async function sendPush(to: string, title: string, body: string) {
  await fetch("https://exp.host/--/api/v2/push/send", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ to, title, body }),
  });
}

// Tells a customer that support answered their ticket.
export async function pushSupportReply(device: string, reply: { id: string; body: string }) {
  await sendPush(device, "Support replied", reply.body.slice(0, 300));
}
