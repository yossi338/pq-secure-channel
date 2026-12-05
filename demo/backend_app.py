"""
A sample *internal* backend API with sensitive (entirely fictional) data.
It knows nothing about post-quantum crypto - the PQ gateway sits in front of it.
"""
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Demo Account Service")

ACCOUNTS = {
    "1001": {
        "account_id": "1001",
        "customer_name": "Israel Israeli",
        "national_id": "000000018",
        "plan": "Premium",
        "balance": 412.5,
        "card_last4": "4417",
        "secret_marker": "TOP-SECRET-CUSTOMER-DATA",
    }
}
ORDERS: list[dict] = []


class Order(BaseModel):
    account_id: str
    amount: float
    description: str


@app.get("/api/accounts/{account_id}")
async def get_account(account_id: str):
    return ACCOUNTS.get(account_id, {"error": "not found"})


@app.post("/api/orders")
async def create_order(order: Order):
    record = {"order_id": f"ORD-{len(ORDERS) + 1:05d}", "status": "received", **order.model_dump()}
    ORDERS.append(record)
    return record


@app.get("/health")
async def health():
    return {"ok": True}
