"""The section of a readiness report with the analysis by AI (ADR-055, points 4, 7 and 8).

It gets a part that passed every check, and nothing else of the report changes with it. A text
of a model always has a note that says so, and the state of what it names stands beside it,
from the rows of the report. The fixed sentences depend on no field of the file: only the one
about the family does, through the table of models.
"""

from infra.domain.readiness import analysis as a
from infra.domain.readiness.model_names import KnownModel, known_model
from infra.domain.readiness.view import Block, Cell, Line, Row, View


def _number(identifier: str) -> int:
    """The number of an id of the analysis, which the report orders by and never shows."""
    return int(identifier.rpartition("-")[2])


class _Section:
    def __init__(self, view: View, part: a.Analysis) -> None:
        self.view, self.review = view, part.review
        order = {item.id: n for n, item in enumerate(view.report.inventory.items)}
        self.claims = sorted(
            part.proposal.claims, key=lambda one: (order[one.item], _number(one.id))
        )

    def blocks(self) -> list[Block]:
        view, review = self.view, self.review
        author, reviewer = self.model(review.author), self.model(review.reviewer)
        said = [view.say("ai_made"), view.say("ai_stated"), view.say("ai_called")]
        if author.family == reviewer.family:
            said.append(view.say("ai_family", family=author.family))
        numbers = {claim.id: n for n, claim in enumerate(self.claims, 1)}
        notes = sorted(review.result.notes, key=lambda one: _number(one.id))
        missed = {*review.result.undescribed}
        combinations = sorted(
            (one for one in review.blind_list.combinations if one.id in missed),
            key=lambda one: _number(one.id),
        )
        undescribed = view.table(
            "ai_undescribed",
            "number text state_here",
            (
                view.row("", [view.link(str(n))], [self.text(one.text)], self.states(one.refs))
                for n, one in enumerate(combinations, 1)
            ),
        )
        undescribed["lines"].insert(0, view.say("ai_list"))
        return [
            view.lines(*said),
            view.table(
                "ai_claims",
                "number resource kind text state_here",
                (self.claim(n, claim) for n, claim in enumerate(self.claims, 1)),
            ),
            view.table(
                "ai_notes",
                "number claim severity text",
                (
                    view.row(
                        "",
                        [view.link(str(n))],
                        [view.link(str(numbers[note.claim_id]))],
                        [view.kind("NoteSeverity", note.severity)],
                        [self.text(note.text)],
                    )
                    for n, note in enumerate(notes, 1)
                ),
            ),
            undescribed,
            self.record(author, reviewer),
        ]

    @staticmethod
    def model(run: a.ModelRun) -> KnownModel:
        found = known_model(run.model)
        if found is None:
            msg = "the analysis names a model outside the table, so it was not checked"
            raise ValueError(msg)
        return found

    def text(self, text: str) -> Line:
        return self.view.free(text, self.view.note("ai_text"))

    def claim(self, number: int, claim: a.ModelClaim) -> Row:
        view = self.view
        return view.row(
            "",
            [view.link(str(number))],
            [view.item(claim.item)],
            [view.kind("ClaimKind", claim.kind)],
            [self.text(claim.text)],
            self.states(claim.refs),
        )

    def states(self, refs: tuple[a.Ref, ...]) -> Cell:
        """What the rows of the report say about each thing that a text names."""
        view, report = self.view, self.view.report
        cell: Cell = []
        for ref in refs:
            if isinstance(ref, a.GapRef):
                [gap] = [one for one in report.gaps if one.id == ref.gap]
                states = [view.word("Severity", gap.severity), view.word("GapKind", gap.kind)]
                name, to = gap.id, f"gap-{gap.id}"
            elif isinstance(ref, a.ConditionRef):
                [mapped] = [one for one in report.mapping if one.item == ref.item]
                [row] = [one for one in mapped.conditions if one.condition == ref.condition]
                states = [view.word("Met", row.met)]
                name, to = f"{ref.item}, {ref.condition}", f"map-{ref.item}"
            else:
                [use] = [one for one in view.settings[ref.item] if one.use.switch == ref.switch]
                states = [view.word("Used", use.use.used)]
                if use.fact is not None:
                    states.append(view.word("SwitchState", use.fact.state))
                name, to = f"{ref.item}, {ref.switch}", f"map-{ref.item}"
            cell.append([*view.link(name, to), *view.link(f"({', '.join(states)})")])
        return cell

    def record(self, author: KnownModel, reviewer: KnownModel) -> Block:
        """The record of the review below the sentence that says who states it."""
        view, review, accepted = self.view, self.review, self.review.acceptance
        stated, computed = view.note("ai_by_author"), view.note("ai_by_infra")

        def run(model: KnownModel, one: a.ModelRun) -> Cell:
            version = view.say("ai_instructions", version=one.instructions_version)
            digest = view.link(one.instructions_digest)
            return [[*line, stated] for line in (view.link(model.name), version, digest)]

        digests: Cell = []
        for name, digest in review.digests:
            note = stated if name == "input" else computed
            digests.append([*view.kind("Digest", name), *view.link(digest), note])
        day = accepted.date.isoformat()
        facts: list[tuple[str, Cell]] = [
            ("ai_author", run(author, review.author)),
            ("ai_reviewer", run(reviewer, review.reviewer)),
            ("ai_rounds", [[*view.link(str(review.rounds)), stated]]),
            ("ai_runs", [[*view.link(str(review.runs_started)), stated]]),
            ("ai_checked_with", [[*view.link(review.checked_with), stated]]),
            ("ai_accepted", [[*view.kind("AcceptedBy", accepted.by), *view.link(day), stated]]),
            ("ai_digests", digests),
        ]
        block = view.facts(facts, view.label("ai_record"))
        block["lines"].append(view.say("ai_stated"))
        return block


def analysis_blocks(view: View, part: a.Analysis) -> list[Block]:
    return _Section(view, part).blocks()
