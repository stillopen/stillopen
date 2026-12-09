"""Rate limits for the billing API, kept in Redis so all four workers share the counts."""
import os

from slowapi import Limiter
from slowapi.util import get_remote_address

# uvicorn runs with --proxy-headers and --forwarded-allow-ips set to the load balancer, so the
# client address is the one the load balancer saw, not one a visitor wrote into a header.
limiter = Limiter(key_func=get_remote_address, storage_uri=os.environ["RATE_LIMIT_REDIS_URL"], headers_enabled=True)
