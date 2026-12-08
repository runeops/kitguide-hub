-- Member D1, migration 0010 (H-10a: the per-member login throttle; Kitguide Lead 2026-12-08 Q5 a). Forward-only: never
-- edit once landed, never DROP. Two ADD COLUMNs on member and nothing else (no table, trigger, policy row, DML or guild
-- counter); as for 0007, the d1_migrations record keeps it from being applied twice. At most 6 callback logins per
-- member per UTC day, counted in the callback's one batch (memberLoginCount, memberLoginRoll); a seventh fails
-- kg_login_member and aborts the batch (429 login_throttled). Member data that dies with the member row; existing rows get 0.
ALTER TABLE member ADD COLUMN login_day_end INTEGER NOT NULL DEFAULT 0 CHECK (login_day_end BETWEEN 0 AND 253402300799999);
ALTER TABLE member ADD COLUMN login_day_n INTEGER NOT NULL DEFAULT 0 CHECK (login_day_n BETWEEN 0 AND 65535) CONSTRAINT kg_login_member CHECK (login_day_n <= 6);
