---
"@openauthjs/openauth": patch
---

client: the discovery and JWKS cache shares only fetched values, never a fetch in progress. In Cloudflare Workers a fetch belongs to the request that started it, so another request awaiting it could fail to verify a valid token once the first request ended. While one request refreshes an expired entry, others keep using the cached keys.
