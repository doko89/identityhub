-- +goose Up
-- +goose StatementBegin
-- Self-service custom attributes: per-key flags for user visibility and
-- editability. user_visible defaults TRUE for new keys; pre-existing keys
-- are set FALSE so users see nothing new until the admin opts in (users
-- saw nothing before self-service existed). LDAP, OIDC and SAML keep
-- serving every value regardless of these flags. The value source gains
-- 'user' for self-service writes (the audit log still records the actor).
ALTER TABLE user_attr_defs ADD COLUMN user_editable BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_attr_defs ADD COLUMN user_visible BOOLEAN NOT NULL DEFAULT TRUE;
UPDATE user_attr_defs SET user_visible = FALSE;
ALTER TABLE user_attr_values DROP CONSTRAINT user_attr_values_source_check;
ALTER TABLE user_attr_values ADD CHECK (source IN ('admin', 'ldap', 'user'));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
UPDATE user_attr_values SET source = 'admin' WHERE source = 'user';
ALTER TABLE user_attr_values DROP CONSTRAINT user_attr_values_source_check;
ALTER TABLE user_attr_values ADD CHECK (source IN ('admin', 'ldap'));
ALTER TABLE user_attr_defs DROP COLUMN IF EXISTS user_editable;
ALTER TABLE user_attr_defs DROP COLUMN IF EXISTS user_visible;
-- +goose StatementEnd
