import copy

import pytest
from fastapi.testclient import TestClient

from src.app import CODE_RE, build_store, create_app, load_api_key
from src.store import ConflictError, DynamoStore, MemoryStore

KEY = "test-key-123"  # fake value used only in tests
STAFF = {"X-API-Key": KEY}
GOOD = {"recipient_name": "Adaeze Okafor", "destination_city": "Lagos", "weight_kg": 2.5}


@pytest.fixture()
def client():
    return TestClient(create_app(api_key=KEY, store=MemoryStore()))


def new_shipment(client):
    r = client.post("/api/v1/shipments", json=GOOD, headers=STAFF)
    assert r.status_code == 201
    return r.json()["tracking_code"]


def move(client, code, status, location="Ikeja hub"):
    return client.post(f"/api/v1/shipments/{code}/events",
                       json={"status": status, "location": location}, headers=STAFF)


# ---------- basics ----------
def test_index_and_health(client):
    assert client.get("/").json()["service"] == "parcelpoint"
    assert client.get("/healthz").json() == {"status": "ok"}


def test_security_headers_present(client):
    r = client.get("/healthz")
    for h in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy",
              "Strict-Transport-Security", "Cache-Control"):
        assert h in r.headers


def test_api_docs_are_off_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_unknown_route_and_method(client):
    assert client.get("/nope").json() == {"error": "not found"}
    assert client.delete("/api/v1/shipments").status_code == 405


# ---------- authentication ----------
@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}, {"X-API-Key": ""}])
def test_staff_routes_need_the_key(client, headers):
    assert client.post("/api/v1/shipments", json=GOOD, headers=headers).status_code == 401
    assert client.get("/api/v1/shipments/PP-ABCDEFGHJK", headers=headers).status_code == 401


def test_auth_is_checked_before_validation(client):
    # An attacker without the key learns nothing about the expected fields.
    r = client.post("/api/v1/shipments", json={"junk": 1})
    assert r.status_code == 401


def test_no_key_configured_rejects_everything():
    c = TestClient(create_app(api_key="", store=MemoryStore()))
    assert c.post("/api/v1/shipments", json=GOOD, headers={"X-API-Key": ""}).status_code == 401


# ---------- the main flow ----------
def test_full_delivery_journey(client):
    code = new_shipment(client)
    assert CODE_RE.fullmatch(code)
    for status in ("PICKED_UP", "IN_TRANSIT", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED"):
        r = move(client, code, status)
        assert r.status_code == 200, r.json()
    public = client.get(f"/api/v1/track/{code}").json()
    assert public["status"] == "DELIVERED"
    assert len(public["events"]) == 6  # CREATED + 5 moves


def test_public_tracking_hides_personal_data(client):
    code = new_shipment(client)
    public = client.get(f"/api/v1/track/{code}").json()
    assert "recipient_name" not in public and "weight_kg" not in public
    staff = client.get(f"/api/v1/shipments/{code}", headers=STAFF).json()
    assert staff["recipient_name"] == "Adaeze Okafor" and staff["weight_kg"] == 2.5


def test_tracking_codes_are_unique_and_random(client):
    codes = {new_shipment(client) for _ in range(50)}
    assert len(codes) == 50


@pytest.mark.parametrize("code", ["PP-0000000000", "PP-ABCDEFGHJK", "../etc/passwd",
                                  "pp-abcdefghjk", "PP-ABC' OR 1=1--", "x" * 300])
def test_unknown_and_malformed_codes_look_the_same(client, code):
    r = client.get(f"/api/v1/track/{code}")
    assert r.status_code == 404 and r.json() == {"error": "not found"}


# ---------- business rules ----------
def test_cannot_skip_steps(client):
    code = new_shipment(client)
    r = move(client, code, "DELIVERED")
    assert r.status_code == 409 and "CREATED" in r.json()["error"]


def test_delivered_is_final(client):
    code = new_shipment(client)
    for status in ("PICKED_UP", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED"):
        move(client, code, status)
    assert move(client, code, "IN_TRANSIT").status_code == 409


def test_event_on_unknown_shipment(client):
    assert move(client, "PP-ABCDEFGHJK", "PICKED_UP").status_code == 404


# ---------- input validation ----------
@pytest.mark.parametrize("bad", [
    {**GOOD, "recipient_name": "<script>alert(1)</script>"},
    {**GOOD, "recipient_name": ""},
    {**GOOD, "recipient_name": "a" * 81},
    {**GOOD, "destination_city": "Lagos; DROP TABLE"},
    {**GOOD, "weight_kg": 0},
    {**GOOD, "weight_kg": 500},
    {**GOOD, "weight_kg": "heavy"},
    {**GOOD, "is_admin": True},  # unknown fields are rejected
    {"recipient_name": "Only name"},
])
def test_rejects_bad_shipments(client, bad):
    r = client.post("/api/v1/shipments", json=bad, headers=STAFF)
    assert r.status_code == 422
    assert "<script>" not in r.text and "DROP" not in r.text  # input is never echoed


def test_accepts_names_in_other_languages(client):
    body = {**GOOD, "recipient_name": "Adébáyọ̀ O'Neil-Ọlá"}
    assert client.post("/api/v1/shipments", json=body, headers=STAFF).status_code == 201


def test_rejects_unknown_status(client):
    code = new_shipment(client)
    assert move(client, code, "TELEPORTED").status_code == 422


def test_rejects_non_object_json(client):
    r = client.post("/api/v1/shipments", content=b"[]",
                    headers={**STAFF, "Content-Type": "application/json"})
    assert r.status_code == 422


def test_payload_size_limit(client):
    r = client.post("/api/v1/shipments", content=b"x" * 20000,
                    headers={**STAFF, "Content-Type": "application/json"})
    assert r.status_code == 413


def test_chunked_body_without_length_is_refused(client):
    def chunks():
        yield b"{}"
    r = client.post("/api/v1/shipments", content=chunks(), headers=STAFF)
    assert r.status_code == 411


# ---------- errors never leak internals ----------
def test_internal_errors_are_generic():
    class Broken(MemoryStore):
        def get(self, code):
            raise RuntimeError("database password is hunter2")

    c = TestClient(create_app(api_key=KEY, store=Broken()), raise_server_exceptions=False)
    r = c.get("/api/v1/track/PP-ABCDEFGHJK")
    assert r.status_code == 500 and r.json() == {"error": "internal error"}
    assert "hunter2" not in r.text


def test_concurrent_update_is_detected():
    class Racy(MemoryStore):
        def update(self, item, expected_status):
            raise ConflictError(item["tracking_code"])

    c = TestClient(create_app(api_key=KEY, store=Racy()))
    code = new_shipment(c)
    assert move(c, code, "PICKED_UP").status_code == 409


# ---------- configuration helpers (no real AWS needed) ----------
class FakeSSM:
    def get_parameter(self, Name, WithDecryption):
        assert WithDecryption is True
        return {"Parameter": {"Value": f"secret-from-{Name}"}}


def test_api_key_sources():
    assert load_api_key({"API_KEY": "abc"}) == "abc"
    assert load_api_key({"API_KEY_PARAM": "/pp/key"}, lambda: FakeSSM()) == "secret-from-/pp/key"
    assert load_api_key({}) == ""


class FakeTable:
    """Just enough of a boto3 DynamoDB Table to test DynamoStore."""

    class _Exceptions:
        class ConditionalCheckFailedException(Exception):
            pass

    class meta:  # noqa: N801 - mirrors boto3's attribute name
        class client:  # noqa: N801
            pass

    meta.client.exceptions = _Exceptions

    def __init__(self):
        self.items = {}

    def put_item(self, Item, ConditionExpression, **kw):
        code = Item["tracking_code"]
        if ConditionExpression.startswith("attribute_not_exists"):
            ok = code not in self.items
        else:
            ok = code in self.items and \
                self.items[code]["status"] == kw["ExpressionAttributeValues"][":expected"]
        if not ok:
            raise self._Exceptions.ConditionalCheckFailedException()
        self.items[code] = copy.deepcopy(Item)

    def get_item(self, Key, ConsistentRead):
        item = self.items.get(Key["tracking_code"])
        return {"Item": copy.deepcopy(item)} if item else {}  # like boto3: a fresh copy


def test_dynamo_store_with_the_app():
    table = FakeTable()
    store = build_store({"TABLE_NAME": "parcelpoint"}, table_factory=lambda name: table)
    assert isinstance(store, DynamoStore)
    c = TestClient(create_app(api_key=KEY, store=store))
    code = new_shipment(c)
    assert move(c, code, "PICKED_UP").status_code == 200
    assert table.items[code]["status"] == "PICKED_UP"


def test_dynamo_store_conditions():
    store = DynamoStore(FakeTable())
    item = {"tracking_code": "PP-ABCDEFGHJK", "status": "CREATED"}
    store.create(item)
    with pytest.raises(ConflictError):
        store.create(item)  # same code twice
    with pytest.raises(ConflictError):
        store.update({**item, "status": "PICKED_UP"}, expected_status="IN_TRANSIT")
    assert store.get("PP-NOPE") is None


def test_build_store_defaults_to_memory():
    assert isinstance(build_store({}), MemoryStore)


def test_memory_store_conditions():
    s = MemoryStore()
    s.create({"tracking_code": "A", "status": "CREATED"})
    with pytest.raises(ConflictError):
        s.create({"tracking_code": "A", "status": "CREATED"})
    with pytest.raises(ConflictError):
        s.update({"tracking_code": "B", "status": "X"}, expected_status="CREATED")
