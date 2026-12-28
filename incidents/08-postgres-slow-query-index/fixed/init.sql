CREATE TABLE orders_audit (
    id SERIAL PRIMARY KEY,
    customer_code TEXT NOT NULL,
    status TEXT NOT NULL,
    amount_cents INT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

INSERT INTO orders_audit (customer_code, status, amount_cents, created_at)
SELECT
    'CUST-' || LPAD(((g % 500) + 1)::TEXT, 4, '0'),
    CASE (g % 4)
        WHEN 0 THEN 'PAID'
        WHEN 1 THEN 'PROCESSING'
        WHEN 2 THEN 'SHIPPED'
        ELSE 'DELIVERED'
    END,
    1000 + ((g * 37) % 95000),
    TIMESTAMPTZ '2026-01-01 00:00:00+00' + (g * INTERVAL '1 minute')
FROM generate_series(1, 30000) AS g;

CREATE INDEX idx_orders_audit_customer_created
    ON orders_audit (customer_code, created_at DESC);

ANALYZE orders_audit;
