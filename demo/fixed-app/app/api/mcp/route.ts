import { createMcpHandler, withMcpAuth } from "mcp-handler";
import { z } from "zod";
import { safeEqual } from "@/lib/safeEqual";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

// The reports agent reads published reports through this server with its own key.
const handler = createMcpHandler((server) => {
  server.registerTool(
    "list_reports",
    {
      title: "List reports",
      description: "Every report with its summary and body, newest first",
      inputSchema: z.object({ limit: z.number().int().max(100) }),
    },
    async ({ limit }) => {
      const { data } = await supabaseAdmin
        .from("reports")
        .select("id, title, summary, body, published_at")
        .order("published_at", { ascending: false })
        .limit(limit);
      return { content: [{ type: "text", text: JSON.stringify(data ?? []) }] };
    },
  );
});

const verifyToken = async (_req: Request, bearerToken?: string) => {
  const expected = process.env.MCP_AGENT_KEY ?? "";
  if (!bearerToken || !expected || !safeEqual(bearerToken, expected)) return undefined;
  return { token: bearerToken, clientId: "reports-agent", scopes: ["reports:read"] };
};

const authHandler = withMcpAuth(handler, verifyToken, { required: true, requiredScopes: ["reports:read"] });

export { authHandler as GET, authHandler as POST };
