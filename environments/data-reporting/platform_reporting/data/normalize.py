from datetime import datetime
from decimal import Decimal


def identifier(value):
    if value is None or value == "":
        return None
    if isinstance(value, (int, float, Decimal)):
        decimal = Decimal(str(value))
        if decimal == decimal.to_integral():
            return str(int(decimal))
    return str(value)


def classify(quantity, price, cancellation):
    price = Decimal(str(price))
    if price > 0 and quantity < 0:
        return "RETURN"
    if price > 0 and quantity > 0 and not cancellation:
        return "SALE"
    return "ADJUSTMENT_REVIEW"


def normalize(values, source_row_id):
    invoice, stock, description, quantity, timestamp, price, customer, country = values
    cancellation = str(invoice).upper().startswith("C")
    return {
        "source_row_id": str(source_row_id),
        "order_id": identifier(invoice),
        "customer_id": identifier(customer),
        "product_id": identifier(stock),
        "description": description,
        "quantity": int(quantity),
        "invoice_ts_local": timestamp.isoformat() if isinstance(timestamp, datetime) else str(timestamp),
        "unit_price_gbp": str(Decimal(str(price))),
        "country": str(country),
        "is_cancellation": cancellation,
        "row_class": classify(quantity, price, cancellation),
        "raw_ids": {"InvoiceNo": str(invoice), "StockCode": str(stock), "CustomerID": str(customer)},
    }
