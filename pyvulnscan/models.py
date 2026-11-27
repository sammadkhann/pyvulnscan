"""Data structures shared by all scanner modules."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("High", "Medium", "Low", "Info")


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str          # one of SEVERITIES
    location: str          # host:port or URL
    evidence: str          # what the scanner actually observed
    recommendation: str    # how to fix it


@dataclass
class OpenPort:
    port: int
    service: str
    banner: str = ""


@dataclass
class ScanResult:
    target: str
    started: str = ""
    duration_seconds: float = 0.0
    open_ports: list[OpenPort] = field(default_factory=list)
    pages_crawled: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        """Add a finding once; identical title and location are duplicates."""
        for existing in self.findings:
            if (existing.title, existing.location) == (finding.title, finding.location):
                return
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITIES.index(f.severity), f.title, f.location),
        )

    def summary(self) -> dict[str, int]:
        return {s: sum(f.severity == s for f in self.findings) for s in SEVERITIES}

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [asdict(f) for f in self.sorted_findings()]
        data["summary"] = self.summary()
        return data
