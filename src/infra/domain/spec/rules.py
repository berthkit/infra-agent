"""Rules of spec.yaml beyond its model (plan Z1.3.1, D4, D5).

Every rule runs on a validated model and returns all its findings. Rules of one file need
the file and its path; context rules also need client.yaml and project.yaml. Plan Z1.3.5
adds the expiry of versions on a bucket without versioning (a warning, D7), networks of
one stage that overlap (D8; between stages in ``environment.py``) and the retention of a
database in production (a context rule, D6). Metadata that
disagree with the file's place or with those files are an error, never a switch of
context (plan Z1.3.1, D4; the pattern of ``CONTEXT-MISMATCH-001``).

Messages name fields and fixed text only: never a value from the file, a directory name or
a value from client.yaml and project.yaml (invariants 8 and 9). Names of types and outputs
in the messages of references come from the catalogue and ``REF_FIELDS`` only.

References (plan Z1.3.3, D5): whatever one file decides is here, in ``file_rules``: the
whole of ``component.…``, the source stage of ``stage.…`` and the forms a field takes. The
rest of ``stage.…`` needs the other stages of the environment (``environment.py``). Each
reference gives one finding at most, checked in a fixed order (review r1, condition 6):
the form the field takes, the source stage, the source file's model, the component, the
type of the target, the output in the catalogue, the output the field takes, then the
platform and region.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Network

from infra.domain.catalog.outputs import OUTPUTS
from infra.domain.context import ENVS, PROJECTS, STAGES
from infra.domain.human_file import Locate
from infra.domain.naming import BOOTSTRAP_COMPONENTS
from infra.domain.results import Finding, Location, Severity
from infra.domain.spec.components import PRODUCTION_RETENTION_MIN, Bucket, Network, Postgres
from infra.domain.spec.models import Stack
from infra.domain.spec.refs import REF_FIELDS, RefField, RefTarget, parse_ref, refs_in
from infra.domain.tenancy.ids import RESERVED_PREFIX
from infra.domain.tenancy.models import Client, Project
from infra.domain.yaml_input import DataPath

SOURCE = "spec"
STAGE = "SPEC-STAGE-001"
DEPENDS = "SPEC-DEPENDS-001"
DEPENDS_MISSING = "SPEC-DEPENDS-002"
DEPENDS_CYCLE = "SPEC-DEPENDS-003"
CONTEXT = "SPEC-CONTEXT-001"
ENVIRONMENT = "SPEC-CONTEXT-002"
NO_SECTION = "SPEC-CONTEXT-003"
REGION = "SPEC-REGION-001"
COMPONENT = "SPEC-COMPONENT-001"
COMPONENT_RESERVED = "SPEC-COMPONENT-002"
BACKUP = "SPEC-BACKUP-001"
LIFECYCLE = "SPEC-LIFECYCLE-001"
NETWORK = "SPEC-NETWORK-001"
REF_COMPONENT = "SPEC-REF-001"
REF_OUTPUT = "SPEC-REF-002"
REF_TARGET = "SPEC-REF-003"
REF_STAGE = "SPEC-REF-004"
REF_UNCHECKED = "SPEC-REF-005"
REF_PLACE = "SPEC-REF-006"

# The name of each platform with a section in client.yaml, in the message of SPEC-REGION-001
# (plan Z1.2.8c, D4): one rule for every platform, and AWS's message keeps its bytes.
_CLOUD_TITLES = {"aws": "AWS", "scaleway": "Scaleway"}
_NO_CLOUD = "a platform of spec.cloud without its section in client.yaml's clouds"

SPEC_FILE = "spec.yaml"
_PLACE = "projects/<project>/envs/<environment>/stages/<stage>/spec.yaml"


@dataclass(frozen=True)
class StageDirs:
    """The project, environment and stage that a spec.yaml's place gives."""

    project: str
    environment: str
    stage: str

    @property
    def project_dir(self) -> str:
        return f"{PROJECTS}/{self.project}"


def stage_dirs(shown: str) -> StageDirs | None:
    """Only ``projects/<p>/envs/<e>/stages/<s>/spec.yaml``: exactly seven parts (review r1
    of the plan, condition 4); anything deeper, shallower or named otherwise is None.

    The path is split as given, not normalized: ``./``, ``//``, ``/./`` and a trailing ``/``
    put it outside the layout. The caller gives the canonical POSIX path (``Location.path``
    refuses any other), so such a path fails loudly instead of passing as the layout
    (review r1 of the implementation, note 2)."""
    parts = shown.split("/")
    if (
        len(parts) != 7
        or parts[0] != PROJECTS
        or parts[2] != ENVS
        or parts[4] != STAGES
        or parts[6] != SPEC_FILE
    ):
        return None
    return StageDirs(project=parts[1], environment=parts[3], stage=parts[5])


def _finding(code: str, message: str, location: Location, severity: Severity = "error") -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def place_rule(shown: str) -> list[Finding]:
    """The file lies where a stage's spec.yaml belongs (no part of the path is repeated)."""
    if stage_dirs(shown) is not None:
        return []
    message = (
        f"A stage's spec.yaml must be at {_PLACE}; move the file there. The bootstrap stages "
        "have no spec.yaml: infra derives them from project.yaml."
    )
    return [_finding(CONTEXT, message, Location(path=shown))]


def stage_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """ADR-006, ADR-033: stage identifiers starting with ``bootstrap`` are reserved."""
    if not stack.metadata.stage.startswith(RESERVED_PREFIX):
        return []
    message = (
        "Stage identifiers starting with 'bootstrap' are reserved for the stages infra "
        "derives from project.yaml (infra bootstrap); choose another identifier."
    )
    return [_finding(STAGE, message, locate(("metadata", "stage")))]


def depends_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """dependsOn names other stages; the bootstrap stages are an implicit dependency."""
    found: list[Finding] = []
    for index, stage in enumerate(stack.spec.depends_on):
        if stage == stack.metadata.stage:
            message = "A stage cannot depend on itself; remove this entry."
        elif stage.startswith(RESERVED_PREFIX):
            message = "Every stage depends on the bootstrap stages already; remove this entry."
        else:
            continue
        found.append(_finding(DEPENDS, message, locate(("spec", "dependsOn", index))))
    return found


def directory_rule(stack: Stack, dirs: StageDirs, locate: Locate) -> list[Finding]:
    """Project, environment and stage in the metadata equal the file's directories.

    The names are compared as written: on a file system that ignores letter case,
    ``stages/Net`` with ``stage: net`` is an error, not the same stage.
    """
    found: list[Finding] = []
    for name, written, directory in (
        ("project", stack.metadata.project, dirs.project),
        ("environment", stack.metadata.environment, dirs.environment),
        ("stage", stack.metadata.stage, dirs.stage),
    ):
        if written != directory:
            message = (
                f"metadata.{name} differs from the {name} directory of this file; correct the "
                "metadata or move the file. Never rename the directories of an existing "
                "stage: its state key would change (ADR-001)."
            )
            found.append(_finding(CONTEXT, message, locate(("metadata", name))))
    return found


def component_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """Names of components are unique in a stage (plan Z1.3.2, D12): a finding at the second
    and every later use of a name, in the order of the list (review r1, condition 11)."""
    message = (
        "Component names must be unique within a stage: a name names the module and the "
        "resources (ADR-021). Rename this component."
    )
    seen: set[str] = set()
    found: list[Finding] = []
    for index, component in enumerate(stack.spec.components):
        if component.name in seen:
            found.append(
                _finding(COMPONENT, message, locate(("spec", "components", index, "name")))
            )
        seen.add(component.name)
    return found


def reserved_component_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """SPEC-COMPONENT-002 (plan Z1.3.6, D8): the identifiers of the resources of the
    bootstrap stages are not components of a stage. Only for the files a human writes: the
    spec of a bootstrap stage that infra derives never comes through this check (Z1.3.10).
    The list in the message is sorted, so it never depends on the order of a set (F13)."""
    message = (
        f"The component identifiers {', '.join(sorted(BOOTSTRAP_COMPONENTS))} are reserved "
        "for the resources of the bootstrap stages, which infra derives from project.yaml "
        "(ADR-033); choose another identifier for this component."
    )
    return [
        _finding(COMPONENT_RESERVED, message, locate(("spec", "components", index, "name")))
        for index, component in enumerate(stack.spec.components)
        if component.name in BOOTSTRAP_COMPONENTS
    ]


# --- references (plan Z1.3.3, D5-D8) -----------------------------------------------------


@dataclass(frozen=True)
class StackRef:
    """A reference in a stack: where its text is, which field holds it and its target."""

    path: DataPath  # spec.components[i].<field>.ref
    name: str  # the field's aliases within the component, joined with '.'
    field: RefField
    target: RefTarget


def stack_refs(stack: Stack) -> Iterator[StackRef]:
    """Every reference of the stack, in the order of the components and their fields."""
    for index, component in enumerate(stack.spec.components):
        for steps, ref in refs_in(component):
            name = ".".join(steps)
            field = REF_FIELDS.get((component.type, name))
            if field is None:  # a test ties REF_FIELDS to the models (D4)
                msg = "a field of type Ref without an entry in REF_FIELDS"
                raise RuntimeError(msg)
            yield StackRef(
                ("spec", "components", index, *steps, "ref"), name, field, parse_ref(ref.ref)
            )


type Problem = tuple[str, str]  # code and message


def own_stages(stack: Stack, shown: str) -> frozenset[str]:
    """The stage of the file: its directory and its metadata (they differ only with
    SPEC-CONTEXT-001)."""
    dirs = stage_dirs(shown)
    return frozenset({stack.metadata.stage} | ({dirs.stage} if dirs is not None else set()))


def ref_source_problem(ref: StackRef, stack: Stack, own: frozenset[str]) -> Problem | None:
    """The form and the source stage: what one file decides."""
    target = ref.target
    if target.source not in ref.field.sources:
        return REF_TARGET, ref.field.takes(ref.name)
    if target.source != "stage" or target.stage is None:
        return None
    if target.stage.startswith(RESERVED_PREFIX):
        return REF_STAGE, (
            "A reference cannot read a bootstrap stage: infra binds the outputs of "
            "bootstrap-<environment> from project.yaml, without a reference in spec.yaml."
        )
    if target.stage in own:
        return REF_STAGE, (
            "This reference names its own stage: a component of this stage is "
            "component.<component>.<output>. Correct the reference."
        )
    if target.stage not in stack.spec.depends_on:
        return REF_STAGE, (
            "The stage of this reference is not in dependsOn: add it to dependsOn, so that "
            "it is applied before this stage."
        )
    return None


def ref_target_problem(ref: StackRef, source: Stack) -> Problem | None:
    """The component, its type and its output in the stack that holds the target. With a
    repeated name (SPEC-COMPONENT-001) the first component of the name counts (D6)."""
    target = ref.target
    component = next((c for c in source.spec.components if c.name == target.component), None)
    if component is None:
        return REF_COMPONENT, (
            "The referenced stage has no component of this name: correct the component in "
            "the reference or add the component."
        )
    if component.type not in ref.field.kinds:
        return REF_TARGET, ref.field.takes(ref.name)
    outputs = OUTPUTS[component.type]
    if target.output not in outputs:
        have = "has the outputs " + ", ".join(sorted(outputs)) if outputs else "has no outputs yet"
        return REF_OUTPUT, (
            f"No such output in the catalogue: a {component.type} component {have} "
            "(docs/formats/spec.md, References)."
        )
    if (component.type, target.output) not in ref.field.accepts:
        return REF_TARGET, ref.field.takes(ref.name)
    return None


def ref_place_problem(ref: StackRef, stack: Stack, source: Stack) -> Problem | None:
    """D8: a field with same_place needs the target's stage on the same cloud and region."""
    if not ref.field.same_place:
        return None
    if (source.spec.cloud, source.spec.region) == (stack.spec.cloud, stack.spec.region):
        return None
    return REF_PLACE, (
        f"The referenced stage has another platform or region than this stage: {ref.name} "
        "must be in the same platform and region. Correct the reference or the region."
    )


def ref_rule(stack: Stack, shown: str, locate: Locate) -> list[Finding]:
    """References of one file: the form, the source stage, and all of ``component.…``."""
    own = own_stages(stack, shown)
    found: list[Finding] = []
    for ref in stack_refs(stack):
        problem = ref_source_problem(ref, stack, own)
        if problem is None and ref.target.source == "component":
            problem = ref_target_problem(ref, stack)
        if problem is not None:
            found.append(_finding(*problem, locate(ref.path)))
    return found


def lifecycle_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """SPEC-LIFECYCLE-001, a warning (plan Z1.3.5, D7): noncurrentExpireAfterDays acts only
    on a bucket whose versioning is suspended. ``versioning: false`` is also "suspended",
    which one file cannot tell from "never on", so it is not an error."""
    message = (
        "noncurrentExpireAfterDays acts only on a bucket whose versioning was on and is now "
        "suspended; on a bucket that never had versioning it does nothing, so set it to null "
        "there."
    )
    return [
        _finding(
            LIFECYCLE,
            message,
            locate(("spec", "components", index, "lifecycle", "noncurrentExpireAfterDays")),
            severity="warning",
        )
        for index, component in enumerate(stack.spec.components)
        if isinstance(component, Bucket)
        and not component.versioning
        and component.lifecycle.noncurrent_expire_after_days is not None
    ]


# --- networks (plan Z1.3.5, D8) ------------------------------------------------------------

# One text for the rule of a stage and the rule between stages: a network that overlaps in
# both gives two equal findings, which raise_findings merges (review r1, condition 3).
OVERLAP_MESSAGE = (
    "This block of addresses overlaps the block of another network of this environment: "
    "networks that may be connected (peering, VPN) need disjoint blocks. Choose a disjoint "
    "block for a new network; never change the cidr of an existing one, because the "
    "platform replaces the network."
)


def network_blocks(stack: Stack) -> list[tuple[DataPath, IPv4Network]]:
    """The block of every network of the stage, with the path of its cidr."""
    return [
        (("spec", "components", index, "cidr"), IPv4Network(component.cidr))
        for index, component in enumerate(stack.spec.components)
        if isinstance(component, Network)
    ]


def network_rule(stack: Stack, locate: Locate) -> list[Finding]:
    """SPEC-NETWORK-001 within one stage: a finding at each network whose block overlaps
    the block of another network of the stage."""
    blocks = network_blocks(stack)
    return [
        _finding(NETWORK, OVERLAP_MESSAGE, locate(path))
        for index, (path, block) in enumerate(blocks)
        if any(block.overlaps(other) for at, (_, other) in enumerate(blocks) if at != index)
    ]


def file_rules(stack: Stack, shown: str, locate: Locate) -> list[Finding]:
    """The rules that need the file only: reserved stages, dependsOn, names of components
    and the reserved ones, references, the expiry of versions, the networks of the stage and
    the directories."""
    found = [
        *stage_rule(stack, locate),
        *depends_rule(stack, locate),
        *component_rule(stack, locate),
        *reserved_component_rule(stack, locate),
        *ref_rule(stack, shown, locate),
        *lifecycle_rule(stack, locate),
        *network_rule(stack, locate),
    ]
    dirs = stage_dirs(shown)
    if dirs is not None:
        found.extend(directory_rule(stack, dirs, locate))
    return found


def _production(stack: Stack, project: Project, dirs: StageDirs) -> bool:
    """D6 of plan Z1.3.5: the stage is in production when the environment of its metadata
    or of its directory has ``production: true``. With the two at odds (SPEC-CONTEXT-001)
    the stricter one counts, so a file in envs/prod that says "dev" is not let through."""
    environments = (
        project.environments.get(name) for name in (stack.metadata.environment, dirs.environment)
    )
    return any(env is not None and env.production for env in environments)


def backup_rule(stack: Stack, project: Project, dirs: StageDirs, locate: Locate) -> list[Finding]:
    """SPEC-BACKUP-001: a database of a production environment keeps automated backups for
    at least ``PRODUCTION_RETENTION_MIN`` days (plan Z1.3.5, D6)."""
    if not _production(stack, project, dirs):
        return []
    message = (
        "A database of a production environment (production: true in project.yaml) keeps "
        f"automated backups for at least {PRODUCTION_RETENTION_MIN} days (AWS Security Hub "
        f"RDS.11); set backup.retentionDays to {PRODUCTION_RETENTION_MIN} or more."
    )
    return [
        _finding(BACKUP, message, locate(("spec", "components", index, "backup", "retentionDays")))
        for index, component in enumerate(stack.spec.components)
        if isinstance(component, Postgres)
        and component.backup.retention_days < PRODUCTION_RETENTION_MIN
    ]


def section_rule(stack: Stack, project: Project, dirs: StageDirs, locate: Locate) -> list[Finding]:
    """SPEC-CONTEXT-003: the environment of the stage, by its metadata or its directory, has
    the section of the platform ``spec.cloud`` in project.yaml (plan Z1.2.8b, D13). One
    finding at ``spec.cloud``; an environment outside project.yaml is SPEC-CONTEXT-002."""
    platform = stack.spec.cloud
    environments = {stack.metadata.environment, dirs.environment}
    if not any(
        (env := project.environments.get(name)) is not None and getattr(env, platform) is None
        for name in sorted(environments)
    ):
        return []
    message = (
        f"The environment of this stage has no section {platform} in project.yaml; add the "
        "section of the platform to the environment or correct spec.cloud."
    )
    return [_finding(NO_SECTION, message, locate(("spec", "cloud")))]


def tenancy_rules(
    stack: Stack, client: Client, project: Project, dirs: StageDirs, locate: Locate
) -> list[Finding]:
    """The metadata and the region agree with client.yaml and project.yaml, and a stage of
    a production environment keeps its backups long enough. ``dirs`` is the place of the
    file: the environment of its directory counts for production as much as the metadata
    (plan Z1.3.5, D6; review r1, condition 2)."""
    found: list[Finding] = backup_rule(stack, project, dirs, locate)
    if stack.metadata.client != client.metadata.id:
        message = (
            "metadata.client differs from metadata.id in client.yaml of this repository; "
            "correct it, or keep the file in the client's own repository."
        )
        found.append(_finding(CONTEXT, message, locate(("metadata", "client"))))
    if stack.metadata.environment not in project.environments:
        message = (
            "metadata.environment is not a key of environments in project.yaml; add the "
            "environment there or correct the name."
        )
        found.append(_finding(ENVIRONMENT, message, locate(("metadata", "environment"))))
    found.extend(section_rule(stack, project, dirs, locate))
    found.extend(allowed_region_rule(stack, client, locate))
    return found


def allowed_region_rule(stack: Stack, client: Client, locate: Locate) -> list[Finding]:
    """SPEC-REGION-001: the stage's region is among the regions of its platform's section in
    client.yaml (``clouds.<spec.cloud>.regions``); a client without that section allows no
    region of the platform (plan Z1.2.8c, D4). A platform without a section in the model of
    client.yaml is a bug of infra, never a silent pass."""
    platform = stack.spec.cloud
    title = _CLOUD_TITLES.get(platform)
    if title is None or platform not in type(client.clouds).model_fields:
        raise RuntimeError(_NO_CLOUD)
    section = getattr(client.clouds, platform)
    if section is not None and stack.spec.region in section.regions:
        return []
    message = (
        f"This region is not among the client's allowed {title} regions in client.yaml "
        f"(clouds.{platform}.regions); add it there or correct the spec."
    )
    return [_finding(REGION, message, locate(("spec", "region")))]
