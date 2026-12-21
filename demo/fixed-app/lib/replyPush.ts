async function sendPush(to: string, title: string, body: string, data: { replyId: string }) {
  await fetch("https://exp.host/--/api/v2/push/send", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ to, title, body, data }),
  });
}

// Tells a customer that support answered their ticket. The app loads the reply itself once it is open.
export async function pushSupportReply(device: string, reply: { id: string; body: string }) {
  await sendPush(device, "Support replied", "Open the app to read it.", { replyId: reply.id });
}
