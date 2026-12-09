"""Rate limits for the billing API."""
from slowapi import Limiter


def client_ip(request):
    # The load balancer puts the visitor's address in X-Forwarded-For.
    forwarded = request.headers.get("x-forwarded-for", "")
    return forwarded.split(",")[0].strip() or request.client.host


limiter = Limiter(key_func=client_ip, headers_enabled=True)
