import type { User } from "./auth";

type Subscription = { status: string; current_period_end: string } | null;

// What a person may use today: their plan while the subscription is active and its period has not ended.
export function accessLevel(user: User, subscription: Subscription): "free" | "pro" {
  if (user.plan !== "pro" || !subscription || subscription.status !== "active") return "free";
  return new Date(subscription.current_period_end) > new Date() ? "pro" : "free";
}
