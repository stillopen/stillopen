"""Billing service for Acme Insights: plan changes driven by Stripe events."""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .admin import router as admin
from .webhooks import router as webhooks

app = FastAPI(title="acme-billing")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.acme-insights.example"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(webhooks)
app.include_router(admin)


@app.get("/health")
def health():
    return {"ok": True}


from slowapi import _rate_limit_exceeded_handler  # noqa: E402
from slowapi.errors import RateLimitExceeded  # noqa: E402

from .credits import router as credits  # noqa: E402
from .limits import limiter  # noqa: E402

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.include_router(credits)

from .profile import router as profile  # noqa: E402
from .usage import router as usage  # noqa: E402

app.include_router(profile)
app.include_router(usage)
