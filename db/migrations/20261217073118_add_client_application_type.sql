-- Modify "clients" table
ALTER TABLE "auth"."clients" ADD CONSTRAINT "ck_clients_application_type" CHECK (application_type = ANY (ARRAY['web'::text, 'native'::text])), ADD COLUMN "application_type" text NOT NULL DEFAULT 'web';
