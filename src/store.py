"""Where shipments are kept.

MemoryStore is used for tests and local runs. DynamoStore is used on AWS.
Both have the same three methods, so the app does not care which it gets.
Records only hold strings and integers (weight is stored in grams), because
DynamoDB does not accept Python floats.
"""
import copy


class ConflictError(Exception):
    """Someone else changed the shipment first, or the code already exists."""


class MemoryStore:
    def __init__(self):
        self._items = {}

    def create(self, item):
        code = item["tracking_code"]
        if code in self._items:
            raise ConflictError(code)
        self._items[code] = copy.deepcopy(item)

    def get(self, code):
        item = self._items.get(code)
        return copy.deepcopy(item) if item is not None else None

    def update(self, item, expected_status):
        current = self._items.get(item["tracking_code"])
        if current is None or current["status"] != expected_status:
            raise ConflictError(item["tracking_code"])
        self._items[item["tracking_code"]] = copy.deepcopy(item)


class DynamoStore:
    """Thin wrapper around a boto3 DynamoDB Table.

    Conditional writes stop two requests from overwriting each other
    (optimistic locking on the status field).
    """

    def __init__(self, table):
        self._table = table

    def create(self, item):
        try:
            self._table.put_item(
                Item=item, ConditionExpression="attribute_not_exists(tracking_code)"
            )
        except self._table.meta.client.exceptions.ConditionalCheckFailedException as exc:
            raise ConflictError(item["tracking_code"]) from exc

    def get(self, code):
        resp = self._table.get_item(Key={"tracking_code": code}, ConsistentRead=True)
        return resp.get("Item")

    def update(self, item, expected_status):
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="#s = :expected",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":expected": expected_status},
            )
        except self._table.meta.client.exceptions.ConditionalCheckFailedException as exc:
            raise ConflictError(item["tracking_code"]) from exc
