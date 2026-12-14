-- Expand step of issue #8: each text ID column gets the collation "C".
--
-- A text ID column has the type text or text[]. Its name is id, kid or subject, or
-- its name ends with _id or _ids. New text ID columns must use COLLATE "C". The test
-- TestIDColumnsUseCollationC does a check of this rule.
--
-- The lists order and compare IDs in byte order ("C"). On a database with a
-- linguistic default collation (for example en_US.UTF-8), an index on a column with
-- that collation cannot give the byte order. Then the database sorts all rows of
-- the tenant for each page. When the column has the collation "C", the primary key
-- index gives the order.
--
-- The tenant_id columns and the columns that refer to an ID also change. Thus each
-- foreign key and each join compares two columns that have the same collation, and
-- the indexes on the two sides stay usable.
--
-- Effect on the database: the tables do not change on disk, because "C" and each
-- deterministic collation have the same equality. For the same cause, the foreign
-- keys stay valid without a new check. PostgreSQL builds each index that contains
-- one of these columns again. On a large database, the index build can take some
-- time.
--
-- Locks: first, the migration locks all these tables (ACCESS EXCLUSIVE). It holds
-- the locks until it commits. During this time, the queries on these tables wait.
-- If the migration cannot get a lock in 5 seconds, it stops with the error
-- lock_not_available (SQLSTATE 55P03) and changes nothing. Then apply it again. A
-- deadlock with a transaction of a running process has the same result.
--
-- Effect on the processes of the previous release: the migration changes the
-- result type of the queries that return these columns. A database connection that
-- prepared such a query before the migration gets the error "cached plan must not
-- change result type" (SQLSTATE 0A000) one time for that query. Then the driver
-- prepares the query again. The processes of this release apply the migrations
-- before they use the database, thus they do not get this error.
--
-- Compatibility: the queries of this release keep the explicit COLLATE "C". Thus
-- this release gives the correct order on the schema of the previous release too.
-- On this schema the explicit collation is the collation of the index, and the
-- planner uses the index. A subsequent release removes the explicit COLLATE "C"
-- from the queries (contract step).

SET LOCAL lock_timeout = '5s';

LOCK TABLE tenants, api_keys, identity_schemas, themes, clients, flow_definitions,
    risk_policies, identities, identifiers, credentials, sessions, flows,
    auth_requests, refresh_tokens, signing_keys, webhooks, outbox, audit_events,
    risk_signals, client_assertions
    IN ACCESS EXCLUSIVE MODE;

ALTER TABLE tenants
    ALTER COLUMN id TYPE text COLLATE "C";

ALTER TABLE api_keys
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN tenant_ids TYPE text[] COLLATE "C";

ALTER TABLE identity_schemas
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C";

ALTER TABLE themes
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN client_id TYPE text COLLATE "C";

ALTER TABLE clients
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN theme_id TYPE text COLLATE "C";

ALTER TABLE flow_definitions
    ALTER COLUMN tenant_id TYPE text COLLATE "C";

ALTER TABLE risk_policies
    ALTER COLUMN tenant_id TYPE text COLLATE "C";

ALTER TABLE identities
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN schema_id TYPE text COLLATE "C";

ALTER TABLE identifiers
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN identity_id TYPE text COLLATE "C";

ALTER TABLE credentials
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN identity_id TYPE text COLLATE "C";

ALTER TABLE sessions
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN identity_id TYPE text COLLATE "C";

ALTER TABLE flows
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN client_id TYPE text COLLATE "C";

ALTER TABLE auth_requests
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN client_id TYPE text COLLATE "C",
    ALTER COLUMN subject TYPE text COLLATE "C",
    ALTER COLUMN session_id TYPE text COLLATE "C";

ALTER TABLE refresh_tokens
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN session_id TYPE text COLLATE "C",
    ALTER COLUMN identity_id TYPE text COLLATE "C",
    ALTER COLUMN client_id TYPE text COLLATE "C";

ALTER TABLE signing_keys
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN kid TYPE text COLLATE "C";

ALTER TABLE webhooks
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C";

ALTER TABLE outbox
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN webhook_id TYPE text COLLATE "C";

ALTER TABLE audit_events
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN id TYPE text COLLATE "C",
    ALTER COLUMN actor_id TYPE text COLLATE "C",
    ALTER COLUMN target_id TYPE text COLLATE "C",
    ALTER COLUMN trace_id TYPE text COLLATE "C";

ALTER TABLE risk_signals
    ALTER COLUMN tenant_id TYPE text COLLATE "C";

ALTER TABLE client_assertions
    ALTER COLUMN tenant_id TYPE text COLLATE "C",
    ALTER COLUMN client_id TYPE text COLLATE "C";
