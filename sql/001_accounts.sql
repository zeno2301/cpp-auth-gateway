-- PostgreSQL: долговечное хранение снимков, включая отключённые аккаунты.
-- NUMERIC сохраняет весь диапазон uint64 из gRPC; bigint знаковый.
CREATE TABLE account_snapshot (
    account_id text PRIMARY KEY CHECK (account_id <> ''),
    revision numeric NOT NULL CHECK (
        revision = trunc(revision) AND revision BETWEEN 1 AND 18446744073709551615
    ),
    enabled boolean NOT NULL,
    -- bigint[] позволяет хранить весь диапазон uint32.
    grants bigint[] NOT NULL,
    CHECK (array_ndims(grants) IS NULL OR array_ndims(grants) = 1),
    CHECK (array_position(grants, NULL::bigint) IS NULL),
    CHECK (0 <= ALL(grants) AND 4294967295 >= ALL(grants)),
    CHECK (enabled OR cardinality(grants) = 0)
);
