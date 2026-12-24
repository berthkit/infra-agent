# generated/

The OpenTofu code of a stage, in `generated/` of the directory of the stage. Only `infra` writes these files: a human reads them, reviews them in a pull request and commits them, but does not edit them; a later render replaces them. The command [infra render](../commands/render.md) writes them.

## Files

| File | Content |
| --- | --- |
| `backend.tf` | the S3 backend of the state: bucket, key, region and account of the backend of the project |
| `encryption.tf` | the encryption of the state and the plan with the key of the environment; in the stage `bootstrap`, with the key of the project |
| `versions.tf` | the provider `hashicorp/aws` at exactly one version, the same for every stage of one release of `infra` |
| `.terraform.lock.hcl` | the sums of the package of each provider of the stage, as `tofu providers lock` writes them ([Provider lock](#provider-lock)) |
| `providers.tf` | the block `provider "aws"`: region, allowed account and tags, all from variables |
| `variables.tf` | one variable for each value the `.tf` files need |
| `main.tf` | one block `module "<id>"` for each component |
| `outputs.tf` | outputs of the components (none yet: the file has a comment only) |
| `inputs.auto.tfvars.json` | the value of every variable |
| `names.lock.yaml` | the names of the resources ([names-lock.md](names-lock.md)) |
| `modules.yaml` | the release, commit and digest of the package of each module ([Manifest of modules](#manifest-of-modules)) |

Every file is UTF-8 with LF, ends with one line break and has no time stamp, so the same inputs give the same bytes. Each `.tf` file starts with a comment `# Written by infra.`

`infra` writes the LF itself: `tofu fmt` keeps the line ends it finds, and `infra render` does not run `tofu`. Keep the `.gitattributes` of [infra init](../commands/init.md) in the repository: without it, git with `core.autocrlf=true` checks these files out with CRLF, and the next render stops. The `.tf` files have the form of `tofu fmt`; an update of OpenTofu that formats them differently fails `tofu fmt -check` in the CI of `infra`, and the same pull request corrects the templates and the golden files.

## Values only in the file of inputs

Every value from `spec.yaml`, `project.yaml` and `client.yaml` that `providers.tf`, `variables.tf` and `main.tf` need is in `inputs.auto.tfvars.json`. Those three files and `versions.tf` and `outputs.tf` hold structure only: labels made from identifiers, references `var.…`, types, the sources of modules and constants of `infra`. Two stages that differ in values only have the same `.tf` files. OpenTofu reads the JSON file as data, so a value such as `${file("x")}` stays that text and is never evaluated.

A backend takes no variables, so `backend.tf` and `encryption.tf` hold their values as literals; they come from `project.yaml` and from the lock of names of the bootstrap stages, never from `spec.yaml`.

`inputs.auto.tfvars.json` is JSON with sorted keys, an indent of two spaces and `": "` after a key, UTF-8 without escapes of non-ASCII characters.

## Variables

| Variable | Type | Value |
| --- | --- | --- |
| `allowed_account_ids` | `tuple([string])` | the AWS account of the environment from `project.yaml`, exactly one; an empty list fails the plan |
| `default_tags` | `map(string)` | the tags `infra:*` of the stage |
| `region` | `string` | `spec.region` |
| `component_<id>` | `object({…})` | the inputs of the module of the component `<id>` |

The variables of `infra` come first, sorted, then one `component_<id>` for each component, sorted by `<id>`. No variable of `infra` starts with `component_`, and an identifier of a component has no `_`, so the names never collide. Every variable has `nullable = false` and no default: each one has its value in the file of inputs.

An attribute of an `object({…})` in OpenTofu always takes `null`. So the type does not stop a `null` input: `infra` checks, before it writes the file, that an input is `null` only where the module of the component takes `null` (such as `expire_after_days`).

## Provider lock

`.terraform.lock.hcl` has one block for each provider of `versions.tf` and no other: OpenTofu refuses a lock with one more provider under `-lockfile=readonly`. The block holds the version, the same version as its constraint, and the sums of the package. There is one `h1:` for each platform of `infra` (`darwin_arm64`, `linux_amd64`, `linux_arm64`, `windows_amd64`) and a `zh:` for every archive of the release that the publisher signed. The file is the one `tofu providers lock` writes, so `tofu init` changes nothing in it on those four platforms. On another platform `tofu init -lockfile=readonly` ends with 0 and the warning `Provider lock file not updated`, but the next command, such as `tofu validate`, fails: the cached package does not match any of the checksums in the lock. A plain `tofu init` adds the `h1:` of that platform once the archive matches a `zh:`, which changes the file in `generated/`.

The sums are those of the registry of OpenTofu. For `hashicorp/aws` they belong to the archives that OpenTofu rebuilt, which differ from `releases.hashicorp.com`. A mirror or a cache of the client must serve the archives of the registry of OpenTofu; with other archives `tofu init` stops at a sum that does not match. The sums belong to no platform, so review a change of this file like a change of code.

## Modules

```hcl
module "assets" {
  source = "oci://<registry>/<repository>//aws/s3-bucket?digest=sha256:<64 hex digits>"

  base_name  = var.component_assets.base_name
  versioning = var.component_assets.versioning
}
```

The label of the block is the identifier of the component, so the addresses of its resources do not depend on the order of the components. The source is always a package of the module by its digest, from the lock of modules in the package of `infra`; never a local path or a branch. A type whose module has no package in that lock stops the render with [`RENDER-SUPPORT-001`](../codes.md#render-codes).

## Manifest of modules

```yaml
# <three fixed lines of comment>
apiVersion: "infra/v0"
kind: "StageModules"
modules:
  "aws/s3-bucket":
    tag: "aws/s3-bucket/v0.1.0"
    commit: "<40 hex: the commit of the tag>"
    digest: "sha256:<64 hex: the digest in the source>"
```

`modules.yaml` has one entry for each module of this stage, sorted, and is written as every [YAML file of `infra`](README.md). A tag has at most 128 characters. The full golden file: `tests/golden/render/stack/modules.yaml`.

**It is a record, not an input of the render.** The packages always come from the lock of modules in the package of `infra`. The next render only compares: a module in both manifests with another tag, commit or digest is [`RENDER-MODULES-001`](../codes.md#render-codes), a warning; a module that came or went with its component is no warning. The file is replaced last, so a render that stopped earlier leaves the old manifest and the next one warns again.

- **The warning comes once:** the render writes the new manifest, and the next render is silent. It compares with the last render, not with the last apply.
- **It informs, it does not protect.** Whoever can change the repository can hide a change of a module: with the new values written into the manifest, with the entry of the module removed, or with `modules.yaml` and `names.lock.yaml` both removed, which looks like a first render. Each of these is visible only in the diff, as is the source in `main.tf`.
- **A file changed by hand in another way stops the render** with `RENDER-MODULES-002`; without the file a stage that has `names.lock.yaml` gets the warning `RENDER-MODULES-003`.

## Encryption aliases

`encryption.tf` names the metadata of the encrypted state with a fixed alias: `infra-state-environment` for the key of the environment and `infra-state-project` for the key of the project (the stage `bootstrap`). `infra` checks `encryption.tf` as the whole of one of the two forms, line by line; a stage of an environment takes only the form of the key of the environment. The alias is written into every encrypted state and plan. After the first state it cannot change: a state written with another alias can no longer be read.

## What stops the render

`infra` never renders a stage without its tags `infra:*`. What this version cannot render stops the render of the whole stage with [`RENDER-SUPPORT-001`](../codes.md#render-codes); that code lists the cases. Before it gives the files away, the render checks each of them against rules that never come from the files: the closed set of names, the grammar of the lines of each file OpenTofu loads, a list of forbidden tokens, blocks, functions and types on every line of each `.tf` file, the keys of `inputs.auto.tfvars.json` against the variables, the lock of names and the manifest of modules read back, and the modules and digests of that manifest against the sources in `main.tf`. Any problem stops the whole stage with [`RENDER-CODE-001`](../codes.md#render-codes).
