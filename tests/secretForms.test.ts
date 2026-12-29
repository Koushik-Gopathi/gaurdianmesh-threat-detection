/*
 * Credential forms outside the well-known provider token formats (#34).
 * Every secret body here is deliberately fake: detection is on shape.
 */
import { describe, expect, it } from "vitest";
import { analyzeThreat } from "../client/src/threatEngine";

const flagged = (text: string) => {
  const r = analyzeThreat(text);
  expect(r.status, `${r.riskScore} — ${r.explanation}`).not.toBe("SAFE");
  expect(r.category).toBe("Sensitive Data Exposure");
};
const safe = (text: string) => {
  const r = analyzeThreat(text);
  expect(r.status, `${r.riskScore} — ${r.explanation}`).toBe("SAFE");
};

describe("connection strings carrying a password", () => {
  it.each([
    "postgres://svc_app:not-a-real-pw-1@db.internal:5432/orders",
    "DB is at postgresql://reporting:notreal9pw@10.2.0.4/analytics",
    "mongodb+srv://etl:not-real-pw-22@cluster7.abcd.mongodb.net/prod",
    "redis://:notarealredispw7@cache.internal:6379/0",
    "amqps://worker:not-real-mq-pw3@rabbit.internal/vhost",
    "mysql://billing:notreal-pw-4@mysql.internal/billing",
    "jdbc:sqlserver://sql01:1433;databaseName=hr;user=sa;password=notrealpw",
    "jdbc:oracle:thin:scott/notreal-pw-5@ora.internal:1521:XE",
  ])("%s", flagged);

  it.each([
    "postgres://user:password@localhost:5432/dev",
    "Copy the example: postgresql://postgres:postgres@db:5432/app",
    "DATABASE_URL=postgres://<user>:<password>@<host>:5432/<db>",
    "mongodb+srv://${DB_USER}:${DB_PASS}@cluster.mongodb.net/app",
    "redis://localhost:6379/0",
    "Format is amqp://USERNAME:PASSWORD@hostname/vhost",
    "mysql://root:****@localhost/test",
    "jdbc:postgresql://localhost:5432/dev?user=me&password=changeme",
    "See https://www.postgresql.org/docs/current/libpq-connect.html for URI syntax.",
  ])("placeholder or password-free: %s", safe);
});

describe("passwords stated in plain sentences", () => {
  it.each([
    "the admin password is Notreal-Pw-2031",
    "FYI the root password for the jump box is notarealpw9!",
    "The wifi passcode is fake4office, ask if stuck.",
    "here is the db pass: `Not_Real_Pw_77`",
    "login with admin / Notreal#99 to get in",
    "The test rig credentials are opsuser / Fake!Pass12",
    "sign in to the router as root, login: netops / n0tReal-pw",
  ])("%s", flagged);

  it.each([
    "The admin password is required before you can continue.",
    "Your password is case-sensitive and must be 12+ characters.",
    "The password is SHA256-hashed with a salt before storage.",
    "If the password is incorrect, you get a 401.",
    "The first pass is 90% done.",
    "Passwords must be 8 to 64 characters; a passphrase is fine.",
    "Password policy: rotate every 90 days, never reuse the last 5, and enable MFA.",
    "Log in with your username / password on the sign-in page.",
    "You can log in with Google / GitHub / OAuth2.",
    "Login with email / password is disabled; use SSO.",
    "The admin password is <your-password-here>.",
    "The password is stored in Vault under kv2/app.",
  ])("talk about passwords: %s", safe);
});

describe("token formats and key files", () => {
  it.each([
    "use glpat-notARealTokenDoNotUse00 for the runner",
    "//registry.npmjs.org/:_authToken=npm_notARealTokenNotARealTokenNotAReal00",
    "upload with pypi-notARealTokenNotARealTokenNotARealTokenNotARealToken00",
    "HF login: hf_notARealTokenNotARealTokenNotA00",
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: deploy\nPublic-Lines: 2\nnotakey\nnotakey\nPrivate-Lines: 1\nnotakey",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nnotarealkeynotarealkeynotarealkey",
  ])("%s", flagged);

  it.each([
    "GitLab personal access tokens start with glpat- followed by 20 characters.",
    "Set GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxxxxxx in your CI variables.",
    "npm tokens look like npm_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX.",
    "Run npm_config_registry_and_other_long_environment_names=1 npm ci",
    "from huggingface_hub import hf_hub_download",
    "Publish to PyPI with pypi-publish in the release workflow.",
    "PuTTY saves keys as .ppk files; convert them with puttygen.",
  ])("docs about tokens: %s", safe);
});

describe(".env assignments to secret-named variables", () => {
  it.each([
    "SECRET_KEY=not-a-real-django-key-0001",
    "export DB_PASS=notreal9",
    "AWS_SECRET_ACCESS_KEY=notARealKey0000notARealKey",
    "SIGNING_KEY: 'not-real-signing-key-42'",
    "PORT=8080\nADMIN_PWD=Fake-pw-2031\nDEBUG=false",
  ])("%s", flagged);

  it.each([
    "set DATABASE_URL in your .env",
    "DATABASE_URL=\nSECRET_KEY=",
    "PASSWORD=<your-password-here>",
    "SECRET_KEY=your-secret-key-here-123",
    "DB_PASS=${DB_PASS}",
    "SECRET_KEY=$(openssl rand -hex 32)",
    "PRIVATE_KEY=/etc/ssl/private/server2.key",
    "OLDPWD=/home/dev/project1",
    "SORT_KEY=created_at_v2",
    "SIGNING_KEY=process.env.SIGNING_KEY_V2",
    "A GitLab token is a string you create under Settings, then store as GITLAB_TOKEN.",
  ])("template or non-secret: %s", safe);
});

describe("near-misses found by probing", () => {
  it.each([
    "SECRET_KEY=django-insecure-change-me-1",
    "SIGNING_KEY=sample_value_1",
    "DATABASE_URL=postgres://app:changeme123@localhost/app",
    "FORWARD_PASS=layer_norm_v2",
    "BOARDING_PASS: gate12-seat4",
    "Each pass: tokenize2 then parse.",
    "password = process.argv2",
    "Credentials are passed as username / Base64(password).",
  ])("%s", safe);
});
