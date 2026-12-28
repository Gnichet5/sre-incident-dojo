CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    order_code TEXT NOT NULL UNIQUE,
    customer_code TEXT NOT NULL,
    status TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO orders (order_code, customer_code, status, amount_cents) VALUES
    ('ORD-7001', 'CUST-101', 'PAID', 15900),
    ('ORD-7002', 'CUST-102', 'PROCESSING', 8450),
    ('ORD-7003', 'CUST-103', 'SHIPPED', 29990),
    ('ORD-7004', 'CUST-104', 'PAID', 4200),
    ('ORD-7005', 'CUST-105', 'DELIVERED', 51000)
ON CONFLICT (order_code) DO NOTHING;
