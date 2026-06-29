# BOLA — View Any Order

## 1. Vulnerability Title

**Broken Object Level Authorization (BOLA/IDOR) in Order API (CWE-639)**

## 2. Description

ScalerKart's order detail API at `/api/orders/<order_id>` returns full order details regardless of ownership. The endpoint checks authentication but not authorization — any authenticated user can access any order by changing the order ID, exposing other users' purchase history, partial card numbers, and shipping addresses.

## 3. Steps to Reproduce

### Step 1: Login as customer1
Customer1 owns order #1. Navigate to `/orders` to see your orders.

![Orders page showing customer1's order](../images/bola-cmdi-orders-page.png)

### Step 2: Access order #2 (belongs to customer2)
![alt text](../images/bola-burp.png)


### Step 3: Foreign order data leaked
```json
{
  "order_id": 2,
  "total": 999.0,
  "card_last4": "1881",
  "shipping_address": "221B Baker Street, Bengaluru",
  "items": [{"name": "Yoga Mat", "price": 999.0, "quantity": 1}]
}
```

![alt text](../images/bola-orders-url.png)

## 4. Impact

| Category | Details |
|----------|---------|
| **Privacy Breach** | Customer addresses, orders, and partial card numbers exposed |
| **Horizontal Escalation** | Any user can access any other user's data |
| **Enumeration** | Sequential order IDs allow bulk data harvesting |

**CVSS Vector**: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## 5. Remediation
Block access to the `/api/orders/<id>` url instead of just reporting.

## 6. CVSS Score

**CVSS v3.1: 6.5 (MEDIUM)** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
