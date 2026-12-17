"""Initial SentinelX schema: tenant tables, RLS, audit chain, seeds and grants.

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-24
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

TENANT_TABLES = (
    "organizations",
    "organization_members",
    "invitations",
    "assets",
    "assets_verifications",
    "authorization_grants",
    "scan_policies",
    "scans",
    "scan_jobs",
    "scan_results",
    "vulnerabilities",
    "vulnerability_occurrences",
    "remediation_actions",
    "reports",
    "monitoring_rules",
    "notifications",
    "audit_logs",
    "subscriptions",
    "usage_records",
    "ai_analysis_records",
)

ALL_TABLES = TENANT_TABLES + (
    "users",
    "roles",
    "permissions",
    "role_permissions",
    "refresh_tokens",
    "email_verification_tokens",
    "password_reset_tokens",
    "mfa_credentials",
    "mfa_recovery_codes",
    "plans",
)


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_app') THEN
                CREATE ROLE sentinelx_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_gate') THEN
                CREATE ROLE sentinelx_gate NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            EXECUTE format('GRANT CONNECT ON DATABASE %I TO sentinelx_app', current_database());
            EXECUTE format('GRANT CONNECT ON DATABASE %I TO sentinelx_gate', current_database());
            GRANT USAGE ON SCHEMA public TO sentinelx_app, sentinelx_gate;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE TABLE users (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            email text NOT NULL,
            full_name varchar(200) NOT NULL,
            password_hash text NOT NULL,
            is_active boolean NOT NULL DEFAULT true,
            is_platform_admin boolean NOT NULL DEFAULT false,
            token_version integer NOT NULL DEFAULT 1,
            failed_login_attempts integer NOT NULL DEFAULT 0,
            locked_until timestamptz,
            last_login_at timestamptz,
            email_verified_at timestamptz,
            mfa_enabled boolean NOT NULL DEFAULT false
        );
        CREATE UNIQUE INDEX uq_users_email ON users (lower(email));
        CREATE INDEX ix_users_email_lower ON users (email);
        CREATE INDEX ix_users_token_version ON users (token_version);
        CREATE INDEX ix_users_is_platform_admin ON users (is_platform_admin);

        CREATE TABLE organizations (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            name varchar(200) NOT NULL,
            slug varchar(200) NOT NULL,
            deleted_at timestamptz
        );
        CREATE UNIQUE INDEX uq_organizations_slug ON organizations (slug);
        CREATE INDEX ix_organizations_deleted_at ON organizations (deleted_at);

        CREATE TABLE roles (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            name varchar(64) NOT NULL UNIQUE,
            description text NOT NULL DEFAULT ''
        );

        CREATE TABLE permissions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            name varchar(96) NOT NULL UNIQUE,
            description text NOT NULL DEFAULT ''
        );

        CREATE TABLE role_permissions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            permission_id uuid NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
            CONSTRAINT uq_role_permissions_pair UNIQUE (role_id, permission_id)
        );
        CREATE INDEX ix_role_permissions_role_id ON role_permissions (role_id);
        CREATE INDEX ix_role_permissions_permission_id ON role_permissions (permission_id);

        CREATE TABLE organization_members (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            role varchar(32) NOT NULL DEFAULT 'MEMBER',
            is_active boolean NOT NULL DEFAULT true,
            CONSTRAINT uq_organization_members_user_org UNIQUE (user_id, organization_id)
        );
        CREATE INDEX ix_organization_members_organization_id ON organization_members (organization_id);
        CREATE INDEX ix_organization_members_user_id ON organization_members (user_id);
        CREATE INDEX ix_organization_members_role ON organization_members (role);

        CREATE TABLE invitations (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            email varchar(320) NOT NULL,
            role varchar(32) NOT NULL DEFAULT 'MEMBER',
            token_hash varchar(64) NOT NULL UNIQUE,
            invited_by uuid REFERENCES users(id) ON DELETE SET NULL,
            expires_at timestamptz NOT NULL,
            accepted_at timestamptz,
            revoked_at timestamptz
        );
        CREATE INDEX ix_invitations_organization_id ON invitations (organization_id);
        CREATE INDEX ix_invitations_email_org ON invitations (email, organization_id);

        CREATE TABLE refresh_tokens (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash varchar(64) NOT NULL UNIQUE,
            family_id uuid NOT NULL,
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz,
            revoked_reason varchar(64),
            replaced_by uuid,
            token_version integer NOT NULL DEFAULT 1
        );
        CREATE INDEX ix_refresh_tokens_user ON refresh_tokens (user_id);
        CREATE INDEX ix_refresh_tokens_family ON refresh_tokens (family_id);

        CREATE TABLE email_verification_tokens (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash varchar(64) NOT NULL UNIQUE,
            expires_at timestamptz NOT NULL,
            used_at timestamptz
        );
        CREATE INDEX ix_email_verification_tokens_user_id ON email_verification_tokens (user_id);

        CREATE TABLE password_reset_tokens (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash varchar(64) NOT NULL UNIQUE,
            expires_at timestamptz NOT NULL,
            used_at timestamptz
        );
        CREATE INDEX ix_password_reset_tokens_user_id ON password_reset_tokens (user_id);

        CREATE TABLE mfa_credentials (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            secret_encrypted text NOT NULL,
            confirmed_at timestamptz
        );

        CREATE TABLE mfa_recovery_codes (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            code_hash varchar(64) NOT NULL UNIQUE,
            used_at timestamptz
        );
        CREATE INDEX ix_mfa_recovery_codes_user ON mfa_recovery_codes (user_id);
        """
    )

    op.execute(
        """
        CREATE TABLE assets (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            type varchar(16) NOT NULL,
            value varchar(435) NOT NULL,
            display_value varchar(435) NOT NULL,
            labels jsonb NOT NULL DEFAULT '{}'::jsonb,
            verification_status varchar(24) NOT NULL DEFAULT 'pending',
            deleted_at timestamptz
        );
        CREATE UNIQUE INDEX uq_assets_active_target ON assets (organization_id, type, value) WHERE deleted_at IS NULL;
        CREATE INDEX ix_assets_org_type ON assets (organization_id, type);
        CREATE INDEX ix_assets_verification_status ON assets (organization_id, verification_status);
        CREATE INDEX ix_assets_deleted_at ON assets (deleted_at);

        CREATE TABLE assets_verifications (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
            method varchar(32) NOT NULL,
            token_hash varchar(64) NOT NULL,
            challenge_target text NOT NULL,
            expires_at timestamptz NOT NULL,
            verified_at timestamptz,
            revoked_at timestamptz,
            status varchar(24) NOT NULL DEFAULT 'pending',
            evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
            verified_by uuid REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX ix_assets_verifications_asset ON assets_verifications (asset_id, created_at);
        CREATE INDEX ix_assets_verifications_token ON assets_verifications (token_hash);
        CREATE INDEX ix_assets_verifications_organization_id ON assets_verifications (organization_id);

        CREATE TABLE authorization_grants (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
            verification_id uuid REFERENCES assets_verifications(id) ON DELETE SET NULL,
            scope jsonb NOT NULL DEFAULT '[]'::jsonb,
            issued_by uuid REFERENCES users(id) ON DELETE SET NULL,
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz
        );
        CREATE INDEX ix_authorization_grants_asset ON authorization_grants (asset_id, expires_at);
        CREATE INDEX ix_authorization_grants_active ON authorization_grants (organization_id, revoked_at, expires_at);
        CREATE INDEX ix_authorization_grants_organization_id ON authorization_grants (organization_id);

        CREATE TABLE scan_policies (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
            allowed_modules jsonb NOT NULL DEFAULT '[]'::jsonb,
            max_scans_per_day integer NOT NULL DEFAULT 10,
            max_concurrent_scans integer NOT NULL DEFAULT 2,
            max_duration_seconds integer NOT NULL DEFAULT 900,
            limits jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_by uuid REFERENCES users(id) ON DELETE SET NULL
        );
        """
    )

    op.execute(
        """
        CREATE TABLE scans (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
            requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
            status varchar(24) NOT NULL DEFAULT 'pending',
            requested_modules jsonb NOT NULL DEFAULT '[]'::jsonb,
            policy_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
            scheduled_for timestamptz,
            started_at timestamptz,
            finished_at timestamptz,
            cancelled_at timestamptz,
            cancel_reason text,
            deleted_at timestamptz
        );
        CREATE INDEX ix_scans_org_status_created ON scans (organization_id, status, created_at);
        CREATE INDEX ix_scans_asset ON scans (asset_id);
        CREATE INDEX ix_scans_scheduled_for ON scans (scheduled_for);
        CREATE INDEX ix_scans_status ON scans (status);
        CREATE INDEX ix_scans_deleted_at ON scans (deleted_at);

        CREATE TABLE scan_jobs (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            module varchar(32) NOT NULL,
            status varchar(24) NOT NULL DEFAULT 'pending',
            attempts integer NOT NULL DEFAULT 0,
            dispatched_at timestamptz,
            finished_at timestamptz,
            error text
        );
        CREATE INDEX ix_scan_jobs_scan_status ON scan_jobs (scan_id, status);
        CREATE INDEX ix_scan_jobs_organization_id ON scan_jobs (organization_id);

        CREATE TABLE scan_results (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            job_id uuid NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
            scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            module varchar(32) NOT NULL,
            result jsonb NOT NULL DEFAULT '{}'::jsonb
        );
        CREATE INDEX ix_scan_results_job ON scan_results (job_id);
        CREATE INDEX ix_scan_results_organization_id ON scan_results (organization_id);
        """
    )

    op.execute(
        """
        CREATE TABLE vulnerabilities (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
            rule_id varchar(96) NOT NULL,
            title varchar(300) NOT NULL,
            description text NOT NULL DEFAULT '',
            severity varchar(24) NOT NULL,
            confidence varchar(24) NOT NULL DEFAULT 'confirmed',
            cvss numeric(3,1),
            cwe varchar(32),
            evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
            recommendation text NOT NULL DEFAULT '',
            dedup_hash varchar(64) NOT NULL,
            status varchar(32) NOT NULL DEFAULT 'NEW',
            first_seen timestamptz NOT NULL,
            last_seen timestamptz NOT NULL,
            deleted_at timestamptz,
            CONSTRAINT uq_vulnerabilities_dedup UNIQUE (organization_id, dedup_hash)
        );
        CREATE INDEX ix_vulnerabilities_asset_severity ON vulnerabilities (asset_id, severity);
        CREATE INDEX ix_vulnerabilities_status ON vulnerabilities (organization_id, status);
        CREATE INDEX ix_vulnerabilities_rule ON vulnerabilities (rule_id);
        CREATE INDEX ix_vulnerabilities_severity ON vulnerabilities (severity);
        CREATE INDEX ix_vulnerabilities_dedup_hash ON vulnerabilities (dedup_hash);
        CREATE INDEX ix_vulnerabilities_deleted_at ON vulnerabilities (deleted_at);

        CREATE TABLE vulnerability_occurrences (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
            scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            first_seen timestamptz NOT NULL,
            last_seen timestamptz NOT NULL,
            CONSTRAINT uq_vulnerability_occurrences_pair UNIQUE (vulnerability_id, scan_id)
        );
        CREATE INDEX ix_vulnerability_occurrences_scan ON vulnerability_occurrences (scan_id);
        CREATE INDEX ix_vulnerability_occurrences_organization_id ON vulnerability_occurrences (organization_id);

        CREATE TABLE remediation_actions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
            status varchar(32) NOT NULL,
            assigned_to uuid REFERENCES users(id) ON DELETE SET NULL,
            note text NOT NULL DEFAULT '',
            actor_id uuid REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX ix_remediation_actions_vulnerability_id ON remediation_actions (vulnerability_id);
        CREATE INDEX ix_remediation_actions_organization_id ON remediation_actions (organization_id);
        """
    )

    op.execute(
        """
        CREATE TABLE reports (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            report_type varchar(16) NOT NULL DEFAULT 'pdf',
            status varchar(24) NOT NULL DEFAULT 'pending',
            scan_id uuid REFERENCES scans(id) ON DELETE SET NULL,
            requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
            file_name varchar(255) NOT NULL,
            artifact_path text,
            checksum varchar(64),
            expires_at timestamptz,
            error text,
            deleted_at timestamptz
        );
        CREATE INDEX ix_reports_org_created ON reports (organization_id, created_at);
        CREATE INDEX ix_reports_status ON reports (status);
        CREATE INDEX ix_reports_deleted_at ON reports (deleted_at);

        CREATE TABLE monitoring_rules (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name varchar(160) NOT NULL,
            asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
            cron varchar(64) NOT NULL,
            modules jsonb NOT NULL DEFAULT '[]'::jsonb,
            enabled boolean NOT NULL DEFAULT true,
            created_by uuid REFERENCES users(id) ON DELETE SET NULL,
            last_run_at timestamptz,
            next_run_at timestamptz
        );
        CREATE INDEX ix_monitoring_rules_asset_enabled ON monitoring_rules (asset_id, enabled);
        CREATE INDEX ix_monitoring_rules_organization_id ON monitoring_rules (organization_id);

        CREATE TABLE notifications (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id uuid REFERENCES users(id) ON DELETE CASCADE,
            kind varchar(48) NOT NULL,
            title varchar(200) NOT NULL,
            body text NOT NULL DEFAULT '',
            read_at timestamptz
        );
        CREATE INDEX ix_notifications_user_read ON notifications (user_id, read_at);
        CREATE INDEX ix_notifications_organization_id ON notifications (organization_id);
        """
    )

    op.execute(
        """
        CREATE TABLE audit_logs (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            sequence bigserial NOT NULL UNIQUE,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid REFERENCES organizations(id) ON DELETE SET NULL,
            actor_id uuid REFERENCES users(id) ON DELETE SET NULL,
            action varchar(64) NOT NULL,
            target_type varchar(64),
            target_id varchar(128),
            details jsonb NOT NULL DEFAULT '{}'::jsonb,
            hash varchar(64) NOT NULL,
            prev_hash varchar(64) NOT NULL
        );
        CREATE INDEX ix_audit_logs_org_created ON audit_logs (organization_id, created_at);
        CREATE INDEX ix_audit_logs_action ON audit_logs (action);
        CREATE INDEX ix_audit_logs_hash_chain ON audit_logs (created_at, id);
        CREATE INDEX ix_audit_logs_sequence ON audit_logs (sequence);

        CREATE TABLE plans (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            code varchar(32) NOT NULL UNIQUE,
            name varchar(120) NOT NULL,
            description varchar(500) NOT NULL DEFAULT '',
            limits jsonb NOT NULL DEFAULT '{}'::jsonb,
            price_monthly_usd numeric(10,2) NOT NULL DEFAULT 0,
            is_active boolean NOT NULL DEFAULT true
        );
        CREATE INDEX ix_plans_code ON plans (code);

        CREATE TABLE subscriptions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            plan_id uuid NOT NULL REFERENCES plans(id) ON DELETE RESTRICT,
            plan_code varchar(32) NOT NULL DEFAULT 'free',
            status varchar(24) NOT NULL DEFAULT 'active',
            period_start timestamptz NOT NULL,
            period_end timestamptz
        );
        CREATE INDEX ix_subscriptions_organization_id ON subscriptions (organization_id);
        CREATE INDEX ix_subscriptions_status ON subscriptions (status);
        CREATE INDEX ix_subscriptions_plan_id ON subscriptions (plan_id);

        CREATE TABLE usage_records (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            metric varchar(48) NOT NULL,
            quantity integer NOT NULL DEFAULT 1,
            period_start timestamptz NOT NULL,
            period_end timestamptz NOT NULL,
            source_id uuid
        );
        CREATE INDEX ix_usage_records_metric_period ON usage_records (organization_id, metric, period_start);

        CREATE TABLE ai_analysis_records (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            finding_id uuid REFERENCES vulnerabilities(id) ON DELETE SET NULL,
            scan_id uuid REFERENCES scans(id) ON DELETE SET NULL,
            mode varchar(32) NOT NULL DEFAULT 'analysis',
            provider varchar(48) NOT NULL,
            model varchar(120) NOT NULL DEFAULT '',
            input_tokens integer NOT NULL DEFAULT 0,
            output_tokens integer NOT NULL DEFAULT 0,
            cost_usd numeric(12,6) NOT NULL DEFAULT 0,
            response jsonb NOT NULL DEFAULT '{}'::jsonb,
            requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
            created_for timestamptz
        );
        CREATE INDEX ix_ai_analysis_records_organization_id ON ai_analysis_records (organization_id);
        CREATE INDEX ix_ai_analysis_records_org_created ON ai_analysis_records (organization_id, created_at);
        """
    )

    # -- Row-Level Security (tenant context is transaction-local) ----------------
    for table in TENANT_TABLES:
        # The organizations table is its own tenant root; every other table
        # carries an organization_id foreign key.
        tenant_column = "id" if table == "organizations" else "organization_id"
        op.execute(
            f"""
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON {table}
              USING (
                {tenant_column} = nullif(current_setting('app.current_org_id', true), '')::uuid
                OR current_setting('app.is_admin', true) = 'on'
              )
              WITH CHECK (
                {tenant_column} = nullif(current_setting('app.current_org_id', true), '')::uuid
                OR current_setting('app.is_admin', true) = 'on'
              );
            """
        )

    # -- Immutable audit chain ----------------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit_logs_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only';
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS audit_logs_no_update ON audit_logs;
        CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
        DROP TRIGGER IF EXISTS audit_logs_no_delete ON audit_logs;
        CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();

        CREATE OR REPLACE FUNCTION audit_append(
            p_org uuid, p_actor uuid, p_action text, p_target_type text,
            p_target_id text, p_details jsonb
        ) RETURNS uuid AS $$
        DECLARE
            v_id uuid := gen_random_uuid();
            v_sequence bigint;
            v_created_at timestamptz := now();
            v_prev_hash text;
            v_hash text;
        BEGIN
            SELECT coalesce(
                (SELECT hash FROM audit_logs ORDER BY sequence DESC LIMIT 1),
                repeat('0', 64)
            ) INTO v_prev_hash;
            v_sequence := nextval(pg_get_serial_sequence('audit_logs', 'sequence'));
            v_hash := encode(digest(concat_ws('|',
                v_sequence::text, v_id::text, coalesce(p_org::text, ''),
                coalesce(p_actor::text, ''), p_action,
                coalesce(p_target_type, ''), coalesce(p_target_id, ''),
                p_details::text,
                to_char(v_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
                v_prev_hash
            ), 'sha256'), 'hex');
            INSERT INTO audit_logs (
                id, sequence, created_at, organization_id, actor_id, action,
                target_type, target_id, details, hash, prev_hash
            ) VALUES (
                v_id, v_sequence, v_created_at, p_org, p_actor, p_action,
                p_target_type, p_target_id, p_details, v_hash, v_prev_hash
            );
            RETURN v_id;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

        CREATE OR REPLACE FUNCTION verify_audit_chain() RETURNS boolean AS $$
        DECLARE
            r audit_logs%ROWTYPE;
            v_prev_hash text := repeat('0', 64);
            v_expected text;
        BEGIN
            FOR r IN SELECT * FROM audit_logs ORDER BY sequence ASC LOOP
                IF r.prev_hash <> v_prev_hash THEN
                    RETURN false;
                END IF;
                v_expected := encode(digest(concat_ws('|',
                    r.sequence::text, r.id::text, coalesce(r.organization_id::text, ''),
                    coalesce(r.actor_id::text, ''), r.action,
                    coalesce(r.target_type, ''), coalesce(r.target_id, ''),
                    r.details::text,
                    to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
                    r.prev_hash
                ), 'sha256'), 'hex');
                IF r.hash <> v_expected THEN
                    RETURN false;
                END IF;
                v_prev_hash := r.hash;
            END LOOP;
            RETURN true;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

        CREATE OR REPLACE FUNCTION get_invitation_by_hash(p_hash text)
        RETURNS TABLE (
            id uuid, organization_id uuid, email text, role text,
            expires_at timestamptz, accepted_at timestamptz, revoked_at timestamptz
        ) AS $$
            SELECT i.id, i.organization_id, i.email, i.role, i.expires_at, i.accepted_at, i.revoked_at
            FROM invitations i WHERE i.token_hash = p_hash;
        $$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp;
        """
    )

    # -- Seed RBAC catalog and plans ----------------------------------------------
    op.execute(
        """
        INSERT INTO roles (name, description) VALUES
            ('OWNER', 'Full control of an organization'),
            ('ADMIN', 'Administrative operations'),
            ('MEMBER', 'Create and manage assessments'),
            ('VIEWER', 'Read-only access')
        ON CONFLICT (name) DO NOTHING;

        INSERT INTO permissions (name, description) VALUES
            ('assets.read', 'View assets'), ('assets.write', 'Manage assets'),
            ('scans.read', 'View scans'), ('scans.write', 'Create and cancel scans'),
            ('findings.read', 'View findings'), ('findings.write', 'Manage finding lifecycle'),
            ('reports.read', 'View reports'), ('reports.write', 'Generate reports'),
            ('members.read', 'View members'), ('members.write', 'Manage members'),
            ('billing.read', 'View billing'), ('billing.write', 'Manage billing'),
            ('policy.write', 'Update scan policy'), ('monitoring.write', 'Manage monitoring rules')
        ON CONFLICT (name) DO NOTHING;

        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
        WHERE r.name = 'OWNER'
        ON CONFLICT DO NOTHING;
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
        WHERE r.name = 'ADMIN' AND p.name <> 'billing.write'
        ON CONFLICT DO NOTHING;
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
        WHERE r.name = 'MEMBER' AND p.name IN (
            'assets.read','assets.write','scans.read','scans.write','findings.read',
            'findings.write','reports.read','reports.write','members.read','monitoring.write'
        )
        ON CONFLICT DO NOTHING;
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
        WHERE r.name = 'VIEWER' AND p.name IN (
            'assets.read','scans.read','findings.read','reports.read','members.read','billing.read'
        )
        ON CONFLICT DO NOTHING;

        INSERT INTO plans (code, name, description, limits, price_monthly_usd, is_active) VALUES
            ('free', 'Free', 'Entry plan for a single authorized domain',
             '{"max_assets": 3, "max_scans_per_month": 10, "max_concurrent_scans": 1, "max_duration_seconds": 900, "allowed_modules": ["dns","tls","http","network","tech"], "max_ai_analyses_per_month": 5}'::jsonb, 0, true),
            ('starter', 'Starter', 'Small teams with recurring monitoring',
             '{"max_assets": 15, "max_scans_per_month": 100, "max_concurrent_scans": 2, "max_duration_seconds": 900, "allowed_modules": ["dns","tls","http","network","web","tech"], "max_ai_analyses_per_month": 50}'::jsonb, 49, true),
            ('team', 'Team', 'Larger attack surface coverage',
             '{"max_assets": 75, "max_scans_per_month": 500, "max_concurrent_scans": 4, "max_duration_seconds": 1800, "allowed_modules": ["dns","tls","http","network","web","tech"], "max_ai_analyses_per_month": 250}'::jsonb, 199, true),
            ('enterprise', 'Enterprise', 'Custom limits and support',
             '{"max_assets": 500, "max_scans_per_month": 5000, "max_concurrent_scans": 8, "max_duration_seconds": 3600, "allowed_modules": ["dns","tls","http","network","web","tech"], "max_ai_analyses_per_month": 2000}'::jsonb, 799, true)
        ON CONFLICT (code) DO NOTHING;
        """
    )

    # -- Least-privilege grants ---------------------------------------------------
    op.execute(
        """
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinelx_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinelx_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE current_user IN SCHEMA public
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinelx_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE current_user IN SCHEMA public
            GRANT USAGE, SELECT ON SEQUENCES TO sentinelx_app;

        GRANT SELECT ON organizations, assets, assets_verifications,
            authorization_grants, scan_policies, scans, scan_jobs, plans,
            subscriptions TO sentinelx_gate;

        REVOKE ALL ON FUNCTION audit_append(uuid, uuid, text, text, text, jsonb) FROM PUBLIC;
        REVOKE ALL ON FUNCTION verify_audit_chain() FROM PUBLIC;
        REVOKE ALL ON FUNCTION get_invitation_by_hash(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION audit_append(uuid, uuid, text, text, text, jsonb) TO sentinelx_app;
        GRANT EXECUTE ON FUNCTION verify_audit_chain() TO sentinelx_app;
        GRANT EXECUTE ON FUNCTION get_invitation_by_hash(text) TO sentinelx_app;
        """
    )


def downgrade() -> None:
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinelx_app, sentinelx_gate")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_no_update ON audit_logs")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_no_delete ON audit_logs")
    op.execute("DROP FUNCTION IF EXISTS audit_append(uuid, uuid, text, text, text, jsonb)")
    op.execute("DROP FUNCTION IF EXISTS verify_audit_chain()")
    op.execute("DROP FUNCTION IF EXISTS get_invitation_by_hash(text)")
    op.execute("DROP FUNCTION IF EXISTS audit_logs_immutable()")
    for table in reversed(ALL_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
