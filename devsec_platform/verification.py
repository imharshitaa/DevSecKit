from __future__ import annotations

from dataclasses import dataclass, field

from devsec_platform.plugins.registry import PluginRegistry
from devsec_platform.schemas import Finding, ScanRequest, ScanTarget


@dataclass
class VerificationResult:
    plugin_type: str
    before_count: int
    after_count: int
    resolved_rule_ids: list[str] = field(default_factory=list)
    still_present_rule_ids: list[str] = field(default_factory=list)
    new_findings_introduced: list[str] = field(default_factory=list)


def verify_remediation(
    plugin_type: str,
    patched_repo_root: str,
    before_findings: list[Finding],
    registry: PluginRegistry | None = None,
) -> VerificationResult:
    """Genuinely re-run `plugin_type` against the patched copy and diff
    against `before_findings` -- a real second scanner invocation, not a
    simulated/estimated comparison."""
    registry = registry or PluginRegistry()
    plugin = registry.get(plugin_type)
    if plugin is None:
        raise ValueError(f"no plugin registered for plugin_type={plugin_type}")

    request = ScanRequest(
        event_type="pr",
        target=ScanTarget(repo_url=patched_repo_root),
        actor="devsec-verification",
        roles=["security_engineer"],
        context={"_resolved_target_path": patched_repo_root},
    )
    after_findings = plugin.run(request)

    before_ids = {f.rule_id for f in before_findings}
    after_ids = {f.rule_id for f in after_findings}

    return VerificationResult(
        plugin_type=plugin_type,
        before_count=len(before_findings),
        after_count=len(after_findings),
        resolved_rule_ids=sorted(before_ids - after_ids),
        still_present_rule_ids=sorted(before_ids & after_ids),
        new_findings_introduced=sorted(after_ids - before_ids),
    )
