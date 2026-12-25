from textwrap import dedent

from webtaint.analysis import Engine, Options
from webtaint.project import Project
from webtaint.report import Finding, Reporter
from webtaint.rules import Rules

RULES = Rules.load()


def build(source: str, options: Options = Options()) -> Engine:
    engine = Engine(Project.from_source(dedent(source)), RULES, options)
    engine.run()
    return engine


def scan(source: str, options: Options = Options()) -> list[Finding]:
    return Reporter(build(source, options)).findings()


def kinds(source: str) -> list[str]:
    return [f.kind for f in scan(source)]
