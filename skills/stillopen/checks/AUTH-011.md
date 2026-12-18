---
id: AUTH-011
title: An MCP server whose sign-in wrapper lets callers without a key through
category: auth
kinds: [code]
severity: high
confidence: high
cwe: [306, 1188]
asvs: [8.2.1]
applies_to: [any]
should: An MCP server that checks who is calling refuses a request that carries no valid key before any tool runs.
actually: withMcpAuth is used without required set to true, so a request with no bearer token skips the key check and reaches the MCP tools.
impact: Anyone who finds the server's address can list and run its tools without an account, with whatever data and actions those tools reach.
passed_note: Every MCP server wrapped in withMcpAuth requires a valid key, or its tools check who is calling.
broken_step: 2
headline: Anyone can use your MCP server's tools without signing in
risk: Your MCP server checks a key when one is sent, but runs its tools for requests that send none, so anyone can use them.
fix_prompt: Fix {check_id}: in {path} line {line}, pass required: true in withMcpAuth's options so that a request without a valid bearer token is answered 401 before any tool runs.
---

## What it is

An MCP server gives AI clients a list of tools to call: search the customer's records, export a report, refund a payment. mcp-handler's `withMcpAuth(handler, verifyToken, options)` puts a sign-in check in front of one. It reads the bearer token, passes it to `verifyToken`, and hands the request to the MCP handler. Its options default `required` to false, and with that default a request that sends no token, or one `verifyToken` cannot match, goes to the handler anyway with no caller attached. The wrapper refuses requests without a key only when `required: true` is set. `requiredScopes` does not help on its own, because scopes are checked only once a token has been verified. The package's own guide sets `required: true` in every example, but the default leaves the server open.

## Exploit path

1. The attacker finds the MCP server's address: in the app's docs, in its OAuth metadata at `/.well-known/oauth-protected-resource`, or at a common path such as `/mcp` or `/api/mcp`.
2. They send MCP requests with no Authorization header. withMcpAuth asks `verifyToken`, gets no caller back, and with `required` left false hands the request to the MCP handler.
3. `tools/list` names every tool and `tools/call` runs them, with the server's own access to data and actions.

## How it is detected

JavaScript and TypeScript files that import `withMcpAuth` (or its deprecated name `experimental_withMcpAuth`) from `mcp-handler` or `@vercel/mcp-adapter`, the package's earlier name, are read through the lexer. A call is reported when all three hold:

- its options leave out `required: true`: there is no third argument, the options object (in place, or a top-level `const` in the same file) has no `required` key, or it sets `required: false`. Options built another way, or a `required` set from a variable, are reported as "could not check";
- the function that checks the key can answer "no caller" for a request without one. It is read where it is written: in place, in the same file, or in the project module it is imported from. It answers "no caller" when it returns nothing, `undefined` or `null` (also as a branch of a conditional) on some path, or runs off its end. A function that throws instead lets nothing through, because the wrapper answers a throw with 401. One the analysis cannot read, such as a package's or one that returns another function's answer, still leaves the default open, so the call is reported at medium confidence;
- no tool reads who is calling: `authInfo` (as `extra.authInfo` in mcp-handler 1.x, `ctx.http?.authInfo` in 2.x, or destructured) and a request's `auth` (`req.auth`) appear nowhere in the file or the project modules it imports, outside the key check itself, and neither holds an `AsyncLocalStorage`, a request-scoped store a route can keep the caller in for its tools to read. A server whose tools read the caller may refuse anonymous calls there, which is a design the check leaves to a person.

Comments and strings never count.

## Evidence required

The file and line of the withMcpAuth call, and the line where the key check answers "no caller".

## Fix

Require a key, so the wrapper answers 401 with a challenge before any tool runs.

```diff
-const authHandler = withMcpAuth(handler, verifyToken);
+const authHandler = withMcpAuth(handler, verifyToken, { required: true });
 export { authHandler as GET, authHandler as POST };
```

## Detection

### Log signals

- MCP tool calls answered for requests with no signed-in caller (log the MCP method and the caller's user id, or its absence, with each request to the MCP route).

```yaml
title: MCP tool run for a caller who was not signed in
id: b0e18ef6-e067-57cb-af78-eccda94368e2
status: experimental
description: Detects MCP tool calls that the app answered with success when the request carried no verified caller. Assumes structured application logs with the route, the MCP method, the response status and the caller's user id when there is one. Set mcp_routes in hunt.config.json to the MCP server's paths.
references:
    - https://github.com/vercel/mcp-handler/blob/42c523f5d4e9c1dddc090b47f4409500efb06492/src/auth/auth-wrapper.ts
author: stillopen
date: 2026-12-18
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: webapp
    service: api
detection:
    selection:
        route|expand: '%mcp_routes%'
        mcp_method: tools/call
        status: 200
        user_id: null
    condition: selection
falsepositives:
    - Tools that are public on purpose, such as a documentation search
level: high
```

## References

- mcp-handler, withMcpAuth (required defaults to false; a request with no caller goes to the handler): https://github.com/vercel/mcp-handler/blob/42c523f5d4e9c1dddc090b47f4409500efb06492/src/auth/auth-wrapper.ts
- mcp-handler 1.1.0, the same default: https://github.com/vercel/mcp-handler/blob/v1.1.0/src/auth/auth-wrapper.ts
- mcp-handler, authorization guide: https://github.com/vercel/mcp-handler/blob/main/docs/AUTHORIZATION.md
- Model Context Protocol, authorization: https://modelcontextprotocol.io/specification/2025-03-26/basic/authorization
- OWASP ASVS 5.0, V8.2 General Authorization Design: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x17-V8-Authorization.md
- CWE-306, Missing Authentication for Critical Functionality: https://cwe.mitre.org/data/definitions/306.html
- CWE-1188, Initialization of a Resource with an Insecure Default: https://cwe.mitre.org/data/definitions/1188.html
