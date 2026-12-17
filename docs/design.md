# Design

The main decisions behind the tool, and what was rejected. They describe the tool we are building, not the one you can run: each section ends with what exists today.

Comments, tests and messages in the code carry numbers such as `ADR-017`: internal labels of decisions and tasks, without public pages of their own. What matters for a user is here and in the pages of the formats.

## A model writes the specification, never the code

**Decision.** A language model may only propose a specification: a short YAML file with a closed schema. OpenTofu code comes from templates and modules, always the same for the same specification. The specification goes through the same checks whoever wrote it.

**Why.** A specification is small enough for a person to read and judge. Generated infrastructure code is not: an error there looks like any other line, and the next run gives other code. With a closed schema an invented field is an error, not a surprise in the cloud.

**Rejected.** Letting the model write or repair OpenTofu code, also with checks after it. Policies catch known mistakes, not an unusual design that happens to pass.

**Today.** The specification, its schema and its checks exist. No model writes one yet, and no OpenTofu code is made from it.

## A person runs the changes, never the tool

**Decision.** The tool has no command that changes cloud resources. It prepares an execution package: the code, the plan, the results of the checks and the steps. A person runs it with their own credentials, and the tool then reads the result and compares it with the specification. The one exception is the decision log below, where the tool adds entries and can change nothing else.

**Why.** Nobody has to trust the tool with the right to change or delete their infrastructure. A mistake in the tool, or text injected into something it reads, can at worst prepare a bad package, and a person looks at it before anything happens.

**Rejected.** An `apply` behind a confirmation. The rights would have to exist all the time, and a confirmation becomes a habit.

**Today.** No execution package exists, and nothing is compared after a deployment.

## Each stage has its own state

**Decision.** An environment is split into stages, such as network, data and application. Each has its own OpenTofu state. A stage reads the outputs of another only when its specification names them.

**Why.** A failed change or a damaged state stays within one stage, a plan is short enough to read, and stages that do not depend on each other can go in parallel.

**Rejected.** One state for an environment: every package plans all of it, and the reach of a change grows with each stage. One state for each component: dozens of states, long chains of dependencies and slow plans.

**Today.** Only the layout of stages and the references between them are checked. There is no state yet.

## The tool reads with its own identity, and checks the account first

**Decision.** Plans and checks use a role that can only read, separate from the one a person uses for changes. The decision log is written through a second, narrow role that can do nothing else. The first deployment of a project is the one exception: those roles do not exist yet, so a person's own credentials are used, after a separate approval. Before anything else the tool asks the cloud who it is, and compares the account, the role and the project with the files of the repository. It uses a configuration it writes itself, so settings left in a terminal cannot lead it somewhere else. Any doubt stops the command.

**Why.** People work for many clients on one computer. The most expensive mistake is a correct command in the wrong account.

**Rejected.** Planning with the credentials of the person who makes the changes: simpler, but the tool would work with the right to write. Writing the log with the read-only role: one role less, but it would no longer be read-only.

**Today.** The guards are in the code, the one for Scaleway unfinished and closed. No command uses a cloud account yet, so none of them runs.

## The decision log is written once

**Decision.** Every change of a stage's status and every approval is an entry in a log in the client's own storage, written before the local files change. Each entry holds the hash of the one before it, and the storage keeps the entries for a set time. An entry has no names of people; it names the role, and the cloud's own audit log knows who used it. Details: [the log](formats/log.md), [its protection](formats/log-protection.md).

**Why.** Files in a repository can be rewritten together with their history. After an incident the question is what was decided, when, and on what plan, and the answer must not depend on the goodwill of whoever can push.

**Rejected.** A log in the repository, also with a chain of hashes: the history of git can be rewritten. A copy to the cloud as a step of a person: a step can be skipped.

**Today.** The format, the write to S3 and the local queue exist, but no command writes an entry. What is checked and what is not yet: [its protection](formats/log-protection.md), [limits of the chain](formats/log.md#limits-of-the-chain).

## Secrets are only references

**Decision.** Specifications, generated code, logs and messages hold the name of a secret, never its value. The infrastructure code creates the place for a secret; a person puts the value there. Files with something that looks like a secret are refused before they are read any further.

**Why.** Whatever enters a repository or a state file stays there. A value that was never written cannot leak.

**Rejected.** A command that stores a secret: convenient, but the tool would change the cloud and see the value. A value passed to the infrastructure code as an ordinary variable: it ends up in the plan and the state.

**Today.** Files with values that look like credentials are refused. The check knows the shapes of common keys and the names of fields, not every secret.

## One model for AWS and Scaleway

**Decision.** A field of the specification means the same on every platform. What a platform supports is data in a [catalogue](catalog.md), with the differences listed by name. A field the platform does not support is an error when the specification is checked, never a silent omission.

**Why.** Moving a stage between providers should be a change of a few fields, with the real differences visible before anything is built. Scaleway is the first provider from the European Union, for clients who want one.

**Rejected.** AWS alone first: faster, but the specification would take the shape of AWS, and adding another provider later would mean rewriting it on clients' data.

**Today.** AWS has assessments for a network, PostgreSQL and a bucket, Scaleway for a bucket only. The modules themselves do not exist yet.
