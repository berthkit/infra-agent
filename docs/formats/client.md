# client.yaml

The file in the root of the client repository. It says **what the client allows**: which accounts, organizations, projects and regions, and how an operator logs in. It holds no credentials. A person edits it; `infra` only reads it. Model: `src/infra/domain/tenancy/models.py` (`Client`), JSON schema: `tests/golden/client.schema.json`.

## Example

```yaml
apiVersion: "infra/v0"
kind: "Client"
metadata:
  id: "acme"                    # identifier of the client (rules below)
  agency: "example-agency"      # optional: the agency that serves the client
clouds:                         # at least one cloud
  aws:
    accounts: ["012345678901", "123456789012", "111122223333"]
    regions: ["eu-central-1", "eu-west-1"]
    login:
      method: "sso"             # or "local"
      start_url: "https://acme.awsapps.com/start"
      region: "eu-central-1"
  scaleway:                     # the EU provider (optional)
    organizations:              # each for one project of the tool only
      - organization_id: "0a000000-0000-4000-8000-000000000001"
        projects: ["0b000000-0000-4000-8000-000000000001"]
    regions: ["fr-par"]
    login: {method: "profile"}
    source_cidrs: ["203.0.113.0/24", "2001:db8::/48"]   # optional
```

## Fields

| Field | Meaning |
| --- | --- |
| `metadata.id` | identifier of the client: a part of log keys, names and tags, **immutable** |
| `metadata.agency` | optional identifier of the agency. There is no agency file: an agency is the set of client repositories an operator has |
| `clouds.aws.accounts` | allowed AWS accounts: 12 digits, always quoted (an account can start with zero) |
| `clouds.aws.regions` | allowed AWS regions; a region must belong to a known partition (`aws`, `aws-eusc`, `aws-us-gov`, `aws-cn`, `aws-iso*`) |
| `clouds.aws.login` | login: `method: "sso"` with the `start_url` of the IAM Identity Center portal and `region`, or `method: "local"` (the operator's own configuration, e.g. IAM users with MFA) |
| `clouds.scaleway.organizations` | Scaleway organizations of the client: `organization_id` and the list `projects` of the Scaleway projects that stages may use |
| `clouds.scaleway.regions` | allowed Scaleway regions, e.g. `fr-par`, `nl-ams`, `pl-waw`, `it-mil` (form `xx-yyy`; whether the platform has the region is checked against the catalogue with `spec.yaml`) |
| `clouds.scaleway.login` | login: `method: "profile"`, a profile of the Scaleway configuration on the operator's machine |
| `clouds.scaleway.source_cidrs` | optional address ranges of the operators' machines ([below](#address-ranges-of-the-operators)) |

Lists cannot be empty or hold duplicates. Scaleway identifiers (`organization_id`, `projects`) are UUIDs in canonical form, as the console and the API show them: `8-4-4-4-12` hexadecimal digits in **lower case**, quoted. Capitals, braces or the prefix `urn:uuid:` give `INPUT-SCHEMA-001`; the tool converts nothing.

## Platforms

`clouds` has two sections: `aws` and `scaleway` (the EU provider); at least one is required. The state backend and the decision log are in AWS (S3), so a project needs `clouds.aws` even when all its environments are at the EU provider: a `client.yaml` without `clouds.aws` passes its own validation, but every project then gives `TENANCY-SCOPE-001` at the backend account. Any other section in `clouds` or in an environment of `project.yaml` gives `INPUT-SCHEMA-001` with the message "Not supported in this version": remove it. Until the first release, an incompatible change of a format does not raise `apiVersion` ([--json](../commands/README.md#--json)).

## Login

The file says how to log in, not which profile to use. Profile names are local to a machine, so the tool takes the AWS CLI profile from `--aws-profile` or `AWS_PROFILE` ([infra context](../commands/context.md#aws-profile)). `AWS_DEFAULT_PROFILE` that differs from the chosen profile gives the warning `CONTEXT-PROFILE-001`, and a block in commands that call AWS. The account guard compares the account and role of the session, not the profile name.

`start_url` is the AWS portal address in one of the two forms AWS documents: `https://<subdomain>.awsapps.com/start` or `https://<instance>.portal.<region>.app.aws`. The path is empty or `/start`, without a user, password, port, query (`?…`) or fragment (`#…`). Other hosts are rejected.

## AWS profile

No command of this version opens a cloud session yet. This section and [Scaleway profile](#scaleway-profile) describe the account guard, which runs before every command that does.

The AWS CLI profile you choose never reaches the tools directly. The account guard reads your `config` and `credentials` files (paths from `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE`, otherwise `~/.aws/config` and `~/.aws/credentials`) and copies only what it needs into a **generated configuration**: the chosen profile as `[profile infra]`, the profiles of its `source_profile` chain as `[profile infra-1]`, `[profile infra-2]` and so on, and one section `[sso-session <name>]` with its name unchanged. The generated `credentials` file is empty. The guard's subprocess (botocore) and `tofu` read only these files, with `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_PROFILE=infra` and an allow-list of variables without proxies or own certificates ([environment variables](../commands/README.md#environment-variables)). Every profile gets the `region` of the stage from `project.yaml`.

The generated configuration is in a new temporary directory (`infra-aws-…`), open to its owner only, and is removed after the command. It holds no secrets, because static keys block. But a secret written into the `credential_process` string does land in that file for the time of the command: do not do that.

Findings of this part have [`GUARD-…` codes](../codes.md#guard-codes). The guard reports them all at once, before it starts anything.

### Allowed forms of a profile

A profile has exactly one source of credentials. More than one gives `GUARD-PROFILE-002`, also when they are split between `config` and `credentials`, and in any profile of the chain.

| Source | Keys in the profile | Notes |
| --- | --- | --- |
| IAM Identity Center with a session | `sso_session`, `sso_account_id`, `sso_role_name` (all three) | `sso_start_url` and `sso_region` only in the section `[sso-session <name>]` (both required); `sso_registration_scopes` in that section is skipped |
| IAM Identity Center, old format | `sso_start_url`, `sso_region`, `sso_account_id`, `sso_role_name` (all four) | |
| assuming a role | `role_arn` and `source_profile`; optional `role_session_name`, `external_id`, `duration_seconds` | the source profile follows the same rules; a chain of at most 5 profiles, without loops |
| a helper | `credential_process` | grammar and requirements below |

**Skipped** keys (they do not reach the generated configuration and do not block): `output`, `region`, every `cli_*` (e.g. `cli_pager`), and `sso_registration_scopes` in `sso-session`. Any other key in a profile of the chain or in the `sso-session` section in use blocks, with its place and name:

| Key | Code |
| --- | --- |
| `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, `aws_security_token` | `GUARD-PROFILE-006`: the tool does not copy keys |
| `mfa_serial` | `GUARD-PROFILE-003` |
| `credential_source`, `web_identity_token_file` | `GUARD-PROFILE-004` |
| `login_session` | `GUARD-SESSION-002` |
| `endpoint_url`, `services` | `GUARD-ENDPOINT-001` |
| `ca_bundle` | `GUARD-TLS-001` (exit code 3; there is no way to approve it yet, so it works as a block) |
| any other (e.g. `sts_regional_endpoints`, `retry_mode`, `tcp_keepalive`) | `GUARD-PROFILE-007` |

The account of the chosen profile's `role_arn`, or its `sso_account_id` without one, must be the account of the stage (`GUARD-ACCOUNT-001`). Every `role_arn` and `sso_region` of the chain must be in the partition of the stage's region (`GUARD-REGION-001`). These checks work offline.

### Rules for the file

The guard reads the files as bytes, only regular files up to 1 MiB, in two passes:

| Scope | What blocks (`GUARD-PROFILE-005`, with the file and line number) |
| --- | --- |
| the whole file | an encoding other than UTF-8; a BOM; a control character other than tab, including a lone CR (a line ends with LF or CRLF); a file over 1 MiB; the same section twice; content before the first header; a line that is not a header, an option (`=` or `:`), a continuation, a comment or empty; indentation with non-ASCII whitespace (e.g. a no-break space) |
| the sections in use: the chosen profile, the profiles of its chain, the `sso-session` section named by `sso_session` (in both files) | a tab (also in a comment); an indented line (a subsection such as `s3 =`, a continuation, an indented comment); a line other than `key = value`, a comment from the start of the line (`#`, `;`) or an empty line, including the separator `:`; a duplicate key; the same key in `config` and in `credentials`; `[DEFAULT]` in the same file (its keys go into every section); a header not in canonical form; a key or value outside the alphabet |

Sections the tool does not use are not checked further: another profile with a subsection, tab, comment after a value, duplicate key or non-ASCII characters does not block.

**Headers of the sections in use** are exactly `[profile <name>]`, `[default]` or `[sso-session <name>]` in `config` and `[<name>]` in `credentials`. The AWS CLI also assigns to a profile, without an error, sections with quotes (`[profile "app"]`), a double space, a space before `]` or another prefix (`[profilex app]`), and the last of such sections wins. Any such section next to a section in use blocks. So does the pair `[default]` and `[profile default]`.

**Alphabet** of the sections in use. Key names: `a-z`, `0-9`, `_`, up to 64 characters. All values: printable ASCII without quotes and without spaces at the ends.

| Value | Allowed form |
| --- | --- |
| profile name (`--aws-profile`, header, `source_profile`) | `A–Z a–z 0–9 . _ @ + -`, 1–64 characters |
| name of an `sso-session` section, `sso_session` | `A–Z a–z 0–9 . _ -`, 1–64 characters (the name is a part of the token cache key, so changing it needs a new `aws sso login`) |
| `sso_start_url` | `https://`, then `A–Z a–z 0–9 - . _ ~ : / ? # [ ] @ ! $ & ( ) * + , ; = %`, up to 512 characters |
| `sso_region` | an AWS region of a known partition |
| `sso_account_id` | 12 digits |
| `sso_role_name` | `A–Z a–z 0–9 _ + = , . @ -`, 1–64 characters |
| `role_arn` | `arn:aws:iam::<12 digits>:role/…` (also `aws-cn`, `aws-us-gov`), path and name from `A–Z a–z 0–9 _ + = , . @ -` |
| `role_session_name` | `A–Z a–z 0–9 _ + = , . @ -`, 2–64 characters |
| `external_id` | `A–Z a–z 0–9 _ + = , . @ : / -`, 2–1224 characters |
| `duration_seconds` | a number from 900 to 43200 without leading zeros |

A `role_arn` in the partition `aws-eusc` (AWS European Sovereign Cloud) or `aws-iso*` is not supported and gives `GUARD-PROFILE-005`, although regions of these partitions pass validation of `project.yaml` and `client.yaml`. This rule does not block an SSO profile without `role_arn`.

### credential_process

The string is a list of elements separated by single spaces, without spaces at the ends, at most 16 elements and 1024 characters, **without quotes** and without the characters `@ , % ^ ! & | < > ( ) ; $` and `` ` ``. Botocore (which splits without a shell) and `tofu` (`cmd.exe /C` on Windows, `sh -c` on Linux and macOS) run the same string, so the grammar allows only what both read the same way:

| Element | Linux, macOS | Windows |
| --- | --- | --- |
| program | an absolute path from `/`, then `A–Z a–z 0–9 _ . / : + -` | a drive letter and `\` (no network paths `\\server\…` and no `/`), then `A–Z a–z 0–9 _ . \ + -`, ending with `.exe` (`.cmd` and `.bat` do not work) |
| arguments | `A–Z a–z 0–9 _ . / : + = -` | `A–Z a–z 0–9 _ . / : \ + = -`, without `\` at the end |

Move a helper out of a path with a space, or call it through an `.exe` wrapper in a path without one.

The helper must:
- **ask for nothing**: its input is closed, and after 30 s the guard ends it together with its child processes (`GUARD-STS-001`);
- write to standard output (at most 1 MiB; standard error is ignored) JSON with `Version` equal to 1, `AccessKeyId` (the first four characters from `A–Z 0–9`, then `A–Z a–z 0–9 _`), `SecretAccessKey`, and optionally `SessionToken` and `Expiration` in ISO 8601 with a time zone and in the future;
- **not depend on the working directory**: the guard runs it in a temporary directory, `tofu` in the directory of the stage;
- **be self-contained**: it sees only the generated configuration (profiles `infra*`), `AWS_PROFILE=infra` and the allow-list of variables, without your `AWS_*` and others (e.g. `AWS_VAULT_*` does not arrive). It gets its own configuration as an argument in the string. For example, `aws-vault exec <profile> --json` does not work (it reads `AWS_CONFIG_FILE` and does not find the profile), nor does a script that calls `aws` without `--profile` (it calls itself through the profile `infra` until the 30 s limit).

### A separate file for the tool

Give the tool a separate, clean file when your `~/.aws/config` breaks the rules of the whole file (e.g. a BOM or an encoding other than UTF-8), has a `[DEFAULT]` section next to the profile you use, or when you prefer not to change your everyday profiles:

```ini
[profile acme-infra]
sso_session = acme
sso_account_id = 123456789012
sso_role_name = InfraPlanAccess

[sso-session acme]
sso_start_url = https://acme.awsapps.com/start
sso_region = eu-central-1
```

Call: `AWS_CONFIG_FILE=~/.aws/infra-acme.config infra … --aws-profile acme-infra` (in PowerShell `$env:AWS_CONFIG_FILE = …`). When the `credentials` file breaks the rules of the whole file, point `AWS_SHARED_CREDENTIALS_FILE` at an empty or clean file in the same way. The SSO token stays in `~/.aws/sso/cache`, so you log in with the usual `aws sso login --sso-session acme`, with the same `AWS_CONFIG_FILE`.

In the values of `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` the tool reads only a leading `~/` as the home directory (on Windows also `~\`) and joins the rest to it as the AWS CLI does, so `~//etc/x` is the file `etc/x` in the home directory, not `/etc/x`. The AWS CLI also expands variables (`$NAME`, `${NAME}`, on Windows also `%NAME%`) and `~user`; the tool does not, so a value with `$`, with `%` (on Windows) or with `~user` gives `GUARD-PROFILE-001`, because the two would read different files. Give the full path. `AWS_CONFIG_FILE=$HOME/…` in a shell is fine: the shell expands it first.

### Bootstrap exception

Normally a plan runs with the role `infra-plan` in the account of the stage. In the bootstrap exception (the first deployment, the command `infra bootstrap` of a later version) it runs with the credentials of a person from `identities.aws.bootstrap_admins` in `project.yaml`, and the guard requires:

- a session of a role from that list in the account of the stage: an IAM Identity Center permission set (`permission_set`) or an IAM role (`role`, name and path as in the entry); root and an IAM user block (`GUARD-IDENTITY-005`);
- a kind of session that matches `clouds.aws.login`: a permission set with `method: sso`, an IAM role with `method: local` (`GUARD-IDENTITY-006`);
- for an IAM role, the condition `"Bool": {"aws:MultiFactorAuthPresent": "true"}` in every `Allow` statement of the role's trust policy (`GUARD-MFA-001`). With IAM Identity Center the tool does not check MFA (`GUARD-MFA-002`), so enforce it in Identity Center;
- temporary credentials with a known expiration, later than the `Date` header of the STS answer and at most an hour (with a tolerance of 5 s) after it (`GUARD-SESSION-001`).

Every result in this mode also has `GUARD-BOOTSTRAP-001` (exit code 3): the plan needs an approval in `infra bootstrap`.

**With `method: local` (an IAM role with MFA)** the only way is a `credential_process` helper with its own cache of the MFA session. Static keys (`GUARD-PROFILE-006`) and `mfa_serial` (`GUARD-PROFILE-003`) block, and so does the output of `aws sts get-session-token` saved in `credentials`.

1. In a terminal, before the command, log in with the helper and an MFA code (the helper keeps the session in its own file or store).
2. The profile for the tool has only `credential_process` (grammar above), or the `role_arn` of a role from `bootstrap_admins` with a `source_profile` that points at such a profile. The helper returns the role's credentials with an `Expiration` at most an hour ahead.
3. When the guard calls it, the helper asks for nothing (closed input, 30 s) and does not read `~/.aws/config` or your `AWS_*` variables: it gets its configuration as an argument.

This way has not been tested yet with a real helper and a real account.

### Environment variables

- Credential variables (e.g. `AWS_ACCESS_KEY_ID`, `AWS_SESSION_TOKEN`, `AWS_ROLE_ARN`) block (`GUARD-ENV-001`). They would not reach the tools, but they mean that you expect an identity other than the profile.
- `AWS_ENDPOINT_URL*` blocks (`GUARD-ENDPOINT-001`).
- Proxies (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) and own certificates (`AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) need a separate approval (exit code 3), which this version cannot give: cloud commands do not work through a proxy from these variables.
- `AWS_REGION` and `AWS_DEFAULT_REGION` that differ from the region of the stage give only a warning: the tool takes the region from `project.yaml`.

## The EU provider (Scaleway)

**A dedicated organization.** A Scaleway organization belongs to at most one project of the tool in the client repository. The same organization in `identities.scaleway.organization_id` of two projects gives `TENANCY-ORGANIZATION-003` at each of them, with their names in the message: the account guard checks the state of the whole organization, so they would block each other. A client with several projects at the EU provider needs a separate organization for each. In `client.yaml` every organization has one entry, and a Scaleway project belongs to one organization (`TENANCY-ORGANIZATION-001`).

**The default project.** Every organization has a default project whose identifier equals the organization's and which cannot be deleted. Stages never use it: a project equal to the organization, in `projects` or in an environment of `project.yaml`, gives `TENANCY-ORGANIZATION-002`. Create a separate project in the organization for the stages and write its identifier.

**Login.** `login: {method: "profile"}` is a profile of the Scaleway CLI configuration on the operator's machine (`~/.config/scw/config.yaml`). As with AWS, the file holds no profile name and no keys. The account guard checks the file and the profile ([below](#scaleway-profile)).

**Limit of this version.** A project of the tool has at most one environment at the EU provider, in one Scaleway project ([project.md](project.md#environments)).

### Address ranges of the operators

`source_cidrs` are the address ranges of the operators' machines from which the plan key may read the buckets of stages at the EU provider (the condition `aws:SourceIp` in the bucket policy, which comes with the bucket module of a later version). Without the field there is no limit. Every range:
- is an IPv4 or IPv6 network in canonical form: the network address without host bits (`203.0.113.0/24`, not `203.0.113.7/24`), always with a prefix (`/32` for one IPv4 address, `/128` for IPv6) without leading zeros, IPv6 in lower case and shortened (`2001:db8::/48`), without a zone (`%eth0`) and without dotted notation (`::ffff:192.0.2.0/120`);
- has a prefix greater than 0 (`0.0.0.0/0` and `::/0` are errors).

A wrong form gives `INPUT-SCHEMA-001` with a fixed message, without the value; the tool corrects nothing. Private ranges (e.g. `10.0.0.0/8`) are allowed, but a bucket sees the public address of a machine, so such a range cuts everyone off. The check is of the syntax only: it does not judge whether the ranges limit anything (e.g. two `/1` ranges cover all IPv4 addresses).

## Scaleway profile

On a stage of an environment at the EU provider, and on the stage `bootstrap` of a project with `identities.scaleway`, the account guard reads the Scaleway configuration file and checks the profile the provider will use. The check of the file works offline. When nothing stops it, the guard then checks in the Scaleway API the key of the profile, the projects of the organization, its IAM policies, its Audit Trail alerts and who created its API keys. The guard is not complete yet, so every Scaleway stage still ends with `GUARD-INCOMPLETE-001`.

**Choice of the profile.** `--scw-profile`, or `SCW_PROFILE` without the flag ([context.md](../commands/context.md#scaleway-profile)). Without a choice the stage gives `GUARD-PROFILE-001`; `active_profile` of the file never chooses the identity of a stage. The name `default` means the top level of the file. Any other name is the top level merged with `profiles.<name>` field by field, and the field of the chosen profile wins (both as in the SDK). A profile called `default` in `profiles` is ambiguous and gives `GUARD-PROFILE-005`. On the stage `bootstrap` the project of the profile is the one of the only environment at the EU provider.

**The file.** The path is as in the SDK: a non-empty `SCW_CONFIG_PATH`, else `$XDG_CONFIG_HOME/scw/config.yaml`, else `~/.config/scw/config.yaml` (the home directory from `USERPROFILE` on Windows). For the last two, when there is no `config.yaml`, `config.yml` is read.
- The variable that gives the path must be a clean absolute path, on Windows with a drive letter (`GUARD-ENV-005`). `XDG_CONFIG_HOME` next to a non-empty `SCW_CONFIG_PATH` does not give it.
- `config.yaml` and `config.yml` side by side give `GUARD-PROFILE-005`: remove or move one.
- The guard follows links, as the SDK does, and reads only a regular file up to 1 MiB, in UTF-8 without a BOM. On Windows the path can have at most 259 characters, otherwise `GUARD-PROFILE-001`.
- Keep a file with a secret readable by you only (`chmod 600` on Linux and macOS); the guard does not check the file mode in this version.

**Fields.** The top level can have only `active_profile`, `profiles` and the six fields of the table, and the chosen profile only these six. Any other key gives `GUARD-PROFILE-007` with its name (when it has the form `[a-z0-9_]{1,64}`). This includes fields the SDK knows, but which change the endpoint or TLS or send data: `api_url`, `insecure`, `s3_endpoint`, `s3_use_path_style`, `send_telemetry`, `user_agent`. The guard does not read profiles you did not choose, except that their names must be text.

| Field | Value |
| --- | --- |
| `access_key` | `SCW` and 17 characters `A-Z0-9`, without `@<UUID>` |
| `secret_key` | a UUID in canonical form, lower case |
| `default_organization_id` | a UUID in canonical form, equal to `identities.scaleway.organization_id` (otherwise `GUARD-ACCOUNT-001`) |
| `default_project_id` | a UUID in canonical form, equal to `environments.<env>.scaleway.project_id` (otherwise `GUARD-PROJECT-001`) |
| `default_region` | `xx-yyy`, e.g. `fr-par` |
| `default_zone` | the region and the number of the zone, e.g. `fr-par-1` |

A value outside the alphabet, `null`, an empty string or a value that is not text gives `GUARD-PROFILE-008` at either level and is not merged. The merged profile must have the first four fields (`GUARD-PROFILE-009`), because the provider would otherwise take them from another source. Messages never give a value, the path of the file or the name of the profile, only `scw-config:<line>` and the name of the field.

**Keys in the profile.** Static keys in an AWS profile block (`GUARD-PROFILE-006`). A Scaleway profile holds an API key, because Scaleway issues no temporary sessions like those of STS. The plan key lives at most an hour; the guard checks its identity and expiration online. Its issuer is the person or the process of the client that creates it for a plan application. This version has no bootstrap for Scaleway, so it has no instructions for an issuer yet.

**Identity of the key (online).** This phase runs after the AWS guard of the backend account, and only when the profile passed and no offline or AWS finding stops (`GUARD-INCOMPLETE-001` does not count here: requests are sent although the stage ends with that code). With the key of the profile the guard reads `GetAPIKey` of that key and `GetProject` of the environment's project, only with GET to `api.scaleway.com:443`, with the secret only in the header `X-Auth-Token`. The HTTPS client trusts only the `certifi` store, uses no proxy and follows no redirects, and `SSL_CERT_FILE`, `SSL_CERT_DIR`, `SSLKEYLOGFILE` and proxy variables do not affect it. OpenSSL's default configuration file (without a variable) is not covered by this. The key must:
- belong to the plan application of one of the `operators` (`application_id` in `project.yaml`; otherwise `GUARD-IDENTITY-001`, and `GUARD-IDENTITY-007` when no operator has an `application_id`); the stage `bootstrap` has [its own rule](#the-two-runs-of-the-bootstrap-stage);
- have `created_at` and `expires_at` (`GUARD-SESSION-004`) in RFC 3339 with a time zone (`GUARD-SESSION-005`);
- live at most 3600 s, without a tolerance (`GUARD-SESSION-001`; issue it with a margin, because the issuer's clock counts `expires_at`), and not expire before the `Date` of the answer + 1 s (`GUARD-SESSION-006`);
- have the environment's project as its default project, the same as the project from `GetProject` (`GUARD-PROJECT-001`), in the organization from `project.yaml` (`GUARD-ACCOUNT-001`).

Answers of the API: an unknown key `GUARD-IDENTITY-008`; 401 `GUARD-API-004`; 403 `GUARD-API-002` (the plan application lacks the sets `IAMReadOnly` and `ProjectReadOnly`); no answer, also after 30 s for the whole request with name resolution and connection, `GUARD-API-001`; an answer outside the model, over 64 KiB or shorter than its `Content-Length` `GUARD-API-003`.

**Projects of the organization.** A Scaleway organization belongs to one client. When the phase of the key found nothing, the guard reads with the same key the whole list of the organization's projects (`ListProjects`, 100 per page). Allowed are the default project and the projects from `clouds.scaleway.organizations[].projects` of that organization; any other gives `GUARD-ORG-001`. The message gives only the number of foreign projects: find them in the Scaleway console by comparing the list with `client.yaml`. A project of `client.yaml` that the organization does not have yet does not block. Only a whole list counts: pages that do not fit together give `GUARD-API-003`, and a list that did not fit in the 60 requests shared by all lists of the organization in one run gives `GUARD-API-005`. A list without the default project or the environment's project means that the key sees only a part of the organization (`GUARD-API-006`). A list that the permissions of the key shortened beyond these two projects is found by the check of policies (`GUARD-POLICY-004`). The guard does not check the contents of the default project ([platform differences](../catalog.md#platform-differences)).

**Keys, applications and people.** The guard then reads all API keys of the organization, also the expired ones (`ListAPIKeys`), its IAM applications (`ListApplications`) and every person in `operators`, `apply` and `bootstrap_admins` (`GetUser`, each once):

- Every active key belongs to one of these people or to the plan application of an operator (`GUARD-ORG-003`), so neither the owner of the organization nor another automation can keep a key there. A key is active unless its `expires_at` has passed; a key without a readable `expires_at` is active.
- Every active key of these people and applications lives at most 3600 s and has both dates, like the key of the profile (`GUARD-SESSION-001`, `-004`, `-005`, with the place in `project.yaml`). A bootstrap administrator has no active key at all (`GUARD-IDENTITY-011`), except the key of the profile itself in the first bootstrap: the issuer deletes theirs right after issuing the plan key.
- Every IAM application is the `application_id` of an operator (`GUARD-ORG-002`). An operator without `application_id` does not block.
- Every person is a member of the organization, not its owner (`GUARD-IDENTITY-009`, `GUARD-IDENTITY-010`), and has MFA turned on in Scaleway, also with SSO (`GUARD-MFA-003`). This says that MFA is on, not that a login used it. Members of the organization outside `project.yaml` without an active key are not reported.
- The list of keys must have the key of the profile and the list of applications its application (`GUARD-API-006`). A list of keys that changed while it was read gives `GUARD-API-003`: run the command again. Expired keys stay on the list and use up the 60 requests, so delete them from time to time.

**IAM policies.** The guard then reads the groups and policies of the organization (`ListGroups`, `ListPolicies`) and the rules (`ListRules`) of the policies that cover anyone from `identities.scaleway`: directly, through a group, or through the group of all users or all applications. Every role has a closed list of permission sets. Anything else blocks, also through a group, and also a set that Scaleway adds later:

| Role | In the environment's project (only there) | In the organization | Code |
| --- | --- | --- | --- |
| `operators` (with `apply`) | `ObjectStorageFullAccess`, `ObjectStorageBucketPolicyFullAccess` | nothing | `GUARD-POLICY-001` |
| `bootstrap_admins` | nothing | `IAMPolicyManager`, `IAMApplicationManager`, `AuditTrailReadOnly`, `IAMReadOnly`, `ProjectReadOnly` | `GUARD-POLICY-002` |
| the plan application of every operator (`application_id`) | `ObjectStorageBucketsRead`, `ObjectStorageObjectsRead`, `KeyManagerReadOnly` | `IAMApplicationReadOnly`, `IAMUserReadOnly`, `IAMPolicyReadOnly`, `AuditTrailReadOnly`, `ProjectReadOnly`, `IAMReadOnly` | `GUARD-POLICY-003` |

- The plan application whose key the guard uses must have all six read sets in one rule of the organization (`GUARD-POLICY-004`): without them the list of projects or policies could be only a part and prove nothing. That the full set of permissions gives full lists is an assumption, not measured yet.
- In the first bootstrap the administrator whose key the guard uses must have all five sets of the role in the organization, in one rule or in several (`GUARD-POLICY-006`).
- The IAM rules of these people and applications cannot have a condition or `deny` (`GUARD-POLICY-005`), even a condition that only narrows, e.g. to addresses (`request.ip`): the bucket policy limits the operators' addresses ([`source_cidrs`](#address-ranges-of-the-operators)).
- The guard skips the policies of other people and applications.
- A policy with a group that is not on the list of groups gives `GUARD-API-006`.
- Messages give the place in `project.yaml`, the number of rules and the allowed list, without names from the organization: find the rule in the Scaleway console (IAM → Policies).

**Audit Trail alerts.** The guard then reads the custom alerts of the organization in the region `fr-par` (`ListCustomAlertRules`) and looks for two: one on an API key issued by anyone outside `operators`, `apply` and `bootstrap_admins`, and one on every change of IAM policies and group members. Each must have the query that the tool renders from `project.yaml` (`GUARD-ALERT-001`), be enabled (`GUARD-ALERT-002`) and have the threshold 1 and a window of 10 minutes (`GUARD-ALERT-003`). The owner of the organization creates them in the console, before the first bootstrap plan; other alerts do no harm. The query is compared literally, except for the number of spaces and line breaks. Both alerts are about successful operations, so a failed attempt does not raise them. The guard sees the rule of an alert, not whether it fires or who gets the notification. Messages do not give the query, because it holds identifiers of people.

**Who created the API keys.** Last, the guard reads the events of the creation of API keys (`ListEvents`, `CreateAPIKey`) that Audit Trail keeps, 90 days back, so it also sees a key that is already deleted:

- A person of `project.yaml` creates keys only for themselves; a bootstrap administrator also for the plan applications of `project.yaml`. Anything else, and an active key of a plan application that no administrator created, is a possible takeover (`GUARD-CREATION-001`). Keys created by other people are covered by the alert above; an active key whose bearer is outside `project.yaml` also by `GUARD-ORG-003`.
- An event the guard cannot judge blocks (`GUARD-CREATION-002`).
- Every active key of these people and applications has the event of its creation (`GUARD-CREATION-003`). An event can come several minutes late, so for a key created in the last 10 minutes the code is `GUARD-RETRY-001`: run the command again in 10 minutes.
- The guard reads at most 2000 events, the newest first, with 20 requests of their own. More of them block (`GUARD-CREATION-004`), and those that were read are judged all the same.
- These messages give the time and the `id` of the event and the identifiers of the caller and the bearer, to find it in the Scaleway console; never an access key. The guard does not check yet how the person logged in before creating the key.
- `GUARD-CREATION-001` and `GUARD-CREATION-002` come back in every run until the event is older than 90 days, also when the key is deleted and the team recognizes the event. No command of this version accepts such an event.

**A separate file for the plan profile.** A file written by `scw init` or `scw config set` holds `send_telemetry` (in newer SDK versions also in named profiles), so it gives `GUARD-PROFILE-007`. Keep the plan profile in a separate file with only the fields of the table, and point `SCW_CONFIG_PATH` at it:

```text
access_key: <access key of the plan>
secret_key: <secret of the plan>
default_organization_id: 0a000000-0000-4000-8000-000000000001
default_project_id: 0b000000-0000-4000-8000-000000000001
default_region: fr-par
default_zone: fr-par-1
```

Call: `SCW_CONFIG_PATH=/home/me/.config/scw/infra-acme.yaml infra … --scw-profile default` (in PowerShell `$env:SCW_CONFIG_PATH = "C:\Users\me\.config\scw\infra-acme.yaml"`). The path must be absolute, because neither the SDK nor the tool expands `~`.

**The file for `tofu`.** `tofu` and the provider do not read your file. After the checks the guard writes a new `config.yaml` in a temporary directory `infra-scw-*`: the same fields of the table under one fixed name `infra`, without `active_profile`. The `tofu` process gets `SCW_CONFIG_PATH` with that path and `SCW_PROFILE=infra`, so messages of the provider name the profile `infra`, not the name from `--scw-profile`. The file is written only when `tofu` is about to run, so never with `GUARD-INCOMPLETE-001`.

### The two runs of the bootstrap stage

The key of the profile says which run it is; there is no option for it. Both make the checks above.

| Run | Key of the profile | Condition | Result |
| --- | --- | --- | --- |
| the first bootstrap | of a user from `bootstrap_admins` | no IAM application exists and no application has an active key (`GUARD-BOOTSTRAP-002`; `GUARD-ORG-002` for an application that is not in `project.yaml`) | always `GUARD-BOOTSTRAP-001`: the plan needs an approval (exit code 3) |
| every later one | of the plan application of an operator | the same as on an environment | as on an environment |

- Any other key gives `GUARD-IDENTITY-001`. On an environment the key of an administrator gives it too.
- `application_id` in `project.yaml` is not a proof of anything here: the guard asks the organization.
- No command of this version asks for the approval, so on the key of an administrator nothing runs. Commands other than a later `infra bootstrap` work on this stage only on the plan key.
- **After the first bootstrap** use the plan key. This version cannot add an operator on the key of an administrator (`GUARD-BOOTSTRAP-002`). Do not delete the plan applications to get back to the first run: that destroys the identities every plan uses. Delete an application by hand only after an interrupted apply that left it without a working policy.
- **The profile of an administrator.** Log out of the console, point `SCW_CONFIG_PATH` at a new file and run `scw login project-id=<project_id of the environment> expires-at=<ISO 8601 date less than an hour ahead>`: without `project-id` the key has another default project (`GUARD-PROJECT-001`). Then remove the line `send_telemetry` from the file (`GUARD-PROFILE-007`). The file holds the secret of an administrator: keep it in your user directory outside any folder synchronized with a cloud, edit it with an editor that leaves no backup copy, and delete the key in the console and the file, with any copy of it, right after the run.

The file for `tofu` holds the secret of the plan key or, in the first bootstrap, of an administrator's key. Its directory (mode 0700 and file 0600 on Linux and macOS; on Windows an ACL for you, the administrators and the system) is removed at the end of the command, and a failed removal gives `GUARD-CLEANUP-002`. A process killed without a chance to clean up (e.g. `kill -9`) leaves it: remove `infra-scw-*` by hand at once, and delete an administrator's key in the console too. The directory of `TMPDIR` (Linux, macOS) or `TEMP` and `TMP` (Windows) must be on a local disk with permissions or ACLs, otherwise `GUARD-TEMP-001`. On Windows the tool rejects UNC paths, but it cannot detect a disk without ACLs (FAT, exFAT) or a network share mapped to a drive letter: do not point `TEMP` or `TMP` there.

**Environment variables.**
- Every `SCW_*` and `SCALEWAY_*` variable except `SCW_PROFILE` and `SCW_CONFIG_PATH` blocks (`GUARD-ENV-004`).
- Proxies and own certificates work as with AWS, with `ALL_PROXY` added to the list of proxies.
- `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES` and `OPENSSL_ENGINES`, also empty, block every Scaleway stage (`GUARD-ENV-006`), without a way to approve them: OpenSSL reads them itself and changes the TLS parameters of every connection (e.g. the highest protocol version). Remove them for one command: `env -u OPENSSL_CONF -u OPENSSL_CONF_INCLUDE -u OPENSSL_MODULES -u OPENSSL_ENGINES infra …`, in PowerShell `powershell -NoProfile -Command "Remove-Item Env:OPENSSL_CONF, Env:OPENSSL_CONF_INCLUDE, Env:OPENSSL_MODULES, Env:OPENSSL_ENGINES -ErrorAction Ignore; infra …"`.
- That block is no barrier against someone who controls the environment of the process: a module named in an OpenSSL configuration file loads at `import ssl`, before the guard starts. The guard does not check variables that change the Python interpreter of `infra` itself (e.g. `PYTHONPATH`): they belong to the trust in the operator's machine, like the installed tool.

Codes: [GUARD codes](../codes.md#guard-codes).

## Identifiers

Identifiers of a client, project and environment are names of directories and parts of the state key and tags, so they:
- have 2–20 characters: lower-case ASCII letters, digits and `-`;
- start with a letter and do not end with `-`;
- do not contain `--`;
- are not device names reserved by Windows (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`);
- for an environment, are not `project`: in resource names that part means the level of the project ([spec.md](spec.md#resource-names)). A client, project or component can have that name.

Identifiers are **immutable**. A changed name after the first state looks like a new, empty state, so it is a migration, which the state guard is to block.

## Writing the YAML

- Quote every text value, above all account numbers and identifiers. Without quotes `012345678901` becomes a number without its leading zero (`INPUT-SCHEMA-001` with advice).
- Write logical values (`true`, `false`) without quotes; `"yes"` or `1` is an error.
- The tool rejects tags (`!…`), anchors, aliases, merging with `<<`, the directives `%YAML`/`%TAG` and more than one document (`INPUT-YAML-002`), and lists and maps nested deeper than 32 levels or values that cannot be read, e.g. a date that does not exist (`INPUT-YAML-001`).
- An empty file or a file without a map at the top level is `INPUT-SCHEMA-001`.

## Secrets

The file cannot hold credentials. The tool rejects:
- a key named like a credential at any depth, also in camelCase, e.g. `clientSecret`, `secret_key`, `SCW_SECRET_KEY` or `scw_access_key` (`TENANCY-SECRET-001`);
- a value, key or comment in the shape of a credential with a known prefix (`TENANCY-SECRET-002`): AWS keys, Scaleway access keys (`SCW` and 17 characters, also with `@<UUID>` of a project), Cloudflare tokens `cfk_`, `cfut_`, `cfat_`, `cfoat_`, Entra client secrets, Google API keys, PEM private keys. It also checks values hidden with an escape sequence (`"\x41KIA…"`) or a line break.

**What the tool does not detect:** a Scaleway secret under a field name that does not look like a credential (the secret is a UUID, the same as an identifier), older Cloudflare tokens and the Global API Key without a prefix (they look like plain text), and a secret written with an escape sequence **after** a syntax error (the file is rejected anyway). Messages never show a value. Codes: [TENANCY codes](../codes.md#tenancy-codes).
