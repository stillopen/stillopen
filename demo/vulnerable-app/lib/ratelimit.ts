import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

// One limiter for the whole app, kept in Redis so every server instance shares the counts.
export const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(5, "1 m"),
  prefix: "acme",
});
