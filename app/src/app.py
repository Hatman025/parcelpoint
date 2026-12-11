"""ParcelPoint: a small parcel-tracking API used to demonstrate a DevSecOps pipeline.

Staff (with the API key) create shipments and add tracking events.
Anyone with a tracking code can see where their parcel is.

Security built in:
  * API key auth with a constant-time compare; the key is read from
    AWS SSM Parameter Store at start-up, never from code or the image
  * Strict input validation (unknown fields rejected, safe characters only)
  * Validation errors never echo the user's input back
  * A request size limit
  * The public tracking page hides personal data (recipient name, weight)
  * Tracking codes are random and unguessable, and an unknown code and a
    malformed code get the same 404, so codes cannot be enumerated
  * A status state machine: a delivered parcel cannot go back in transit
  * Security headers on every response, no stack traces to clients
  * Interactive API docs are off unless ENABLE_DOCS=true
"""
import hmac
import logging
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from .store import ConflictError, DynamoStore, MemoryStore

MAX_BODY_BYTES = 8 * 1024
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L: easy to read out
CODE_RE = re.compile(r"^PP-[%s]{10}$" % CODE_ALPHABET)
SAFE_TEXT = r"^[\w .,'\-]+$"  # letters (any language), digits, space and . , ' -

# Which status can follow which. Anything else is rejected with 409.
TRANSITIONS = {
    "CREATED": {"PICKED_UP", "CANCELLED"},
    "PICKED_UP": {"IN_TRANSIT", "EXCEPTION"},
    "IN_TRANSIT": {"IN_TRANSIT", "OUT_FOR_DELIVERY", "EXCEPTION"},
    "OUT_FOR_DELIVERY": {"DELIVERED", "EXCEPTION"},
    "EXCEPTION": {"IN_TRANSIT", "OUT_FOR_DELIVERY", "CANCELLED"},
    "DELIVERED": set(),
    "CANCELLED": set(),
}
EventStatus = Literal[
    "PICKED_UP", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED", "EXCEPTION", "CANCELLED"
]

log = logging.getLogger("parcelpoint")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))


class ShipmentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unknown fields are an error
    recipient_name: str = Field(min_length=1, max_length=80, pattern=SAFE_TEXT)
    destination_city: str = Field(min_length=1, max_length=60, pattern=SAFE_TEXT)
    weight_kg: float = Field(gt=0, le=70)


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: EventStatus
    location: str = Field(min_length=1, max_length=60, pattern=SAFE_TEXT)


def load_api_key(env=os.environ, ssm_client_factory=None):
    """API_KEY wins (local runs and tests). On AWS, API_KEY_PARAM names an
    encrypted SSM parameter that is read once at start-up."""
    if env.get("API_KEY"):
        return env["API_KEY"]
    param = env.get("API_KEY_PARAM")
    if not param:
        return ""
    if ssm_client_factory is None:  # pragma: no cover - real AWS only
        import boto3

        ssm_client_factory = lambda: boto3.client("ssm")  # noqa: E731
    resp = ssm_client_factory().get_parameter(Name=param, WithDecryption=True)
    return resp["Parameter"]["Value"]


def build_store(env=os.environ, table_factory=None):
    """DynamoDB when TABLE_NAME is set (on AWS), memory otherwise."""
    name = env.get("TABLE_NAME")
    if not name:
        return MemoryStore()
    if table_factory is None:  # pragma: no cover - real AWS only
        import boto3

        table_factory = lambda n: boto3.resource("dynamodb").Table(n)  # noqa: E731
    return DynamoStore(table_factory(name))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_code():
    return "PP-" + "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))


def _public_view(item):
    """What anyone with the code may see. No name, no weight."""
    return {
        "tracking_code": item["tracking_code"],
        "status": item["status"],
        "destination_city": item["destination_city"],
        "events": item["events"],
    }


def _staff_view(item):
    view = _public_view(item)
    view["recipient_name"] = item["recipient_name"]
    view["weight_kg"] = int(item["weight_grams"]) / 1000
    view["created_at"] = item["created_at"]
    return view


def create_app(api_key=None, store=None):
    docs = os.getenv("ENABLE_DOCS", "false").lower() == "true"
    app = FastAPI(
        title="ParcelPoint",
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    key = api_key if api_key is not None else load_api_key()
    db = store if store is not None else build_store()
    if not key:
        log.warning("no API key configured, so all staff requests will be rejected")

    def require_api_key(x_api_key: Optional[str] = Header(default=None)):
        supplied = (x_api_key or "").encode()
        if not key or not hmac.compare_digest(supplied, key.encode()):
            log.warning("authentication failed")
            raise HTTPException(status_code=401, detail="unauthorized")

    def lookup(code):
        item = db.get(code) if CODE_RE.fullmatch(code) else None
        if item is None:  # same answer for malformed and unknown codes
            raise HTTPException(status_code=404, detail="not found")
        return item

    # ---------- middleware ----------
    @app.middleware("http")
    async def limit_and_harden(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            length = request.headers.get("content-length")
            if length is None:
                return JSONResponse({"error": "length required"}, status_code=411)
            if not length.isdigit() or int(length) > MAX_BODY_BYTES:
                return JSONResponse({"error": "payload too large"}, status_code=413)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------- error handlers: short messages, no internals ----------
    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request, exc):
        messages = {404: "not found", 405: "method not allowed"}
        detail = exc.detail if exc.status_code not in messages else messages[exc.status_code]
        return JSONResponse({"error": detail}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, exc):
        # Name the bad fields, but never echo what the user sent.
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) or "body" for e in exc.errors()})
        return JSONResponse({"error": "invalid request", "fields": fields}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(_request, _exc):
        log.exception("unhandled error")
        return JSONResponse({"error": "internal error"}, status_code=500)

    # ---------- public routes ----------
    @app.get("/")
    def index():
        return {"service": "parcelpoint", "version": os.getenv("APP_VERSION", "dev")}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/api/v1/track/{code}")
    def track(code: str):
        return _public_view(lookup(code))

    # ---------- staff routes (API key required) ----------
    @app.post("/api/v1/shipments", status_code=201, dependencies=[Depends(require_api_key)])
    def create_shipment(body: ShipmentIn):
        item = {
            "tracking_code": _new_code(),
            "status": "CREATED",
            "recipient_name": body.recipient_name,
            "destination_city": body.destination_city,
            "weight_grams": round(body.weight_kg * 1000),
            "created_at": _now(),
            "events": [{"status": "CREATED", "location": body.destination_city, "at": _now()}],
        }
        db.create(item)
        log.info("shipment created %s", item["tracking_code"])  # code only, no personal data
        return _staff_view(item)

    @app.get("/api/v1/shipments/{code}", dependencies=[Depends(require_api_key)])
    def get_shipment(code: str):
        return _staff_view(lookup(code))

    @app.post("/api/v1/shipments/{code}/events", dependencies=[Depends(require_api_key)])
    def add_event(code: str, body: EventIn):
        item = lookup(code)
        previous = item["status"]
        if body.status not in TRANSITIONS[previous]:
            raise HTTPException(status_code=409, detail=f"cannot go from {previous} to {body.status}")
        item["status"] = body.status
        item["events"].append({"status": body.status, "location": body.location, "at": _now()})
        try:
            db.update(item, expected_status=previous)
        except ConflictError:
            raise HTTPException(status_code=409, detail="shipment changed, try again") from None
        return _staff_view(item)

    return app


app = create_app()
