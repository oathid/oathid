-- Identity import jobs of issue #42 (record 0032, items 20, 43 and 48). The Admin API
-- reads the NDJSON body as a stream. During the read, the job has the state
-- receiving, and each batch of lines is one short statement. Thus a slow upload
-- holds no transaction and no connection of the pool. After the body, the job gets
-- the state queued, and the Admin API returns 202. A process of the worker role runs
-- the job.
--
-- identity_imports holds the jobs. The state is receiving, queued, running, completed
-- or failed. The Admin API does not show a job in the state receiving. The worker
-- removes such a job if its upload stopped (updated_at is old). errors holds a
-- maximum of 100 objects {line, code, field}, without values from the file.
-- api_key_id is the API key that started the job: the actor of the audit events that
-- the worker writes. attempts counts the batches that stopped with an error after the
-- last batch that passed.
--
-- identity_import_lines holds the lines that the worker did not process. A line has
-- personal data and a password hash. The worker deletes each line in the transaction
-- that processes it, thus no line stays after the end of the job. data is NULL for a
-- line that is longer than the maximum: the worker records the error of that line.
-- The line number is the number in the file, the first line is 1. An empty line
-- has no row.
--
-- The foreign keys remove the jobs and the lines of a deleted tenant.
--
-- Compatibility: the previous release does not use these tables. Its deletion of a
-- tenant removes the jobs and the lines through the foreign keys. The lock timeout
-- stops the migration if it waits too long for the lock of the table tenants.

SET LOCAL lock_timeout = '5s';

CREATE TABLE identity_imports (
    tenant_id         text COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id                text COLLATE "C" NOT NULL,
    state             text NOT NULL DEFAULT 'queued',
    api_key_id        text COLLATE "C",
    total             integer NOT NULL DEFAULT 0,
    passed            integer NOT NULL DEFAULT 0,
    failed            integer NOT NULL DEFAULT 0,
    skipped           integer NOT NULL DEFAULT 0,
    errors            jsonb NOT NULL DEFAULT '[]'::jsonb,
    errors_truncated  boolean NOT NULL DEFAULT false,
    attempts          integer NOT NULL DEFAULT 0,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    completed_at      timestamptz,
    PRIMARY KEY (tenant_id, id)
);
-- The worker finds the jobs to run and the uploads that stopped.
CREATE INDEX identity_imports_pending_idx ON identity_imports (created_at)
    WHERE state IN ('receiving', 'queued', 'running');

CREATE TABLE identity_import_lines (
    tenant_id  text COLLATE "C" NOT NULL,
    import_id  text COLLATE "C" NOT NULL,
    line       integer NOT NULL,
    data       bytea,
    PRIMARY KEY (tenant_id, import_id, line),
    FOREIGN KEY (tenant_id, import_id) REFERENCES identity_imports (tenant_id, id) ON DELETE CASCADE
);
