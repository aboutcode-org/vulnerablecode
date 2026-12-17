#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

import re
from pathlib import Path
from typing import Iterable

import pytz
import saneyaml
from dateutil import parser
from fetchcode.vcs import fetch_via_vcs
from packageurl import PackageURL
from univers.version_range import GenericVersionRange

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.pipelines import VulnerableCodeBaseImporterPipelineV2
from vulnerabilities.utils import find_all_cve
from vulnerabilities.utils import get_advisory_url
from vulnerabilities.utils import split_markdown_front_matter

VERSION_TOKEN_RE = re.compile(r"\b(\d+u\d+|\d+(?:\.\d+)+)\b")
MAJOR_COL_RE = re.compile(r"^v(\d+)$", re.IGNORECASE)


class TemurinImporterPipeline(VulnerableCodeBaseImporterPipelineV2):
    """Importer for Eclipse Temurin OpenJDK security advisories from Adoptium release notes."""

    pipeline_id = "temurin_importer_v2"
    datasource_id = "temurin"
    spdx_license_expression = "Apache-2.0"
    license_url = "https://github.com/adoptium/adoptium.net/blob/main/LICENSE"
    repo_url = "git+https://github.com/adoptium/adoptium.net"
    run_once = True

    precedence = 200

    @classmethod
    def steps(cls):
        return (
            cls.clone,
            cls.collect_and_store_advisories,
            cls.clean_downloads,
        )

    def clone(self):
        self.log(f"Cloning `{self.repo_url}`")
        self.vcs_response = fetch_via_vcs(self.repo_url)

    def _blog_posts(self) -> list[Path]:
        base_path = Path(self.vcs_response.dest_dir)
        blog_dir = base_path / "content" / "blog"
        if not blog_dir.exists():
            return []
        return sorted(blog_dir.glob("*temurin*/index.md"))

    def advisories_count(self) -> int:
        count = 0
        for md_file in self._blog_posts():
            text = md_file.read_text(encoding="utf-8")
            if "CVE-" in text:
                count += len(set(find_all_cve(text)))
        return count

    def collect_advisories(self) -> Iterable[AdvisoryDataV2]:
        base_path = Path(self.vcs_response.dest_dir)
        for md_file in self._blog_posts():
            yield from parse_temurin_post(md_file, base_path)

    def clean_downloads(self):
        if self.vcs_response:
            self.log("Removing cloned repository")
            self.vcs_response.delete()

    def on_failure(self):
        self.clean_downloads()


def extract_versions_by_major(title: str) -> dict[str, str]:
    """Map major version string (e.g. '8', '11') to full Temurin version from a post title."""
    versions = {}
    for token in VERSION_TOKEN_RE.findall(title or ""):
        if "u" in token:
            major = token.split("u", 1)[0]
        else:
            major = token.split(".", 1)[0]
        versions[major] = token
    return versions


def parse_temurin_post(md_file: Path, base_path: Path) -> Iterable[AdvisoryDataV2]:
    """Parse a Temurin release blog post markdown file and yield AdvisoryDataV2 items."""
    text = md_file.read_text(encoding="utf-8")
    if "CVE-" not in text:
        return

    front_matter, body = split_markdown_front_matter(text)
    if not front_matter:
        return

    metadata = saneyaml.load(front_matter) or {}
    title = metadata.get("title") or ""
    versions_by_major = extract_versions_by_major(title)
    if not versions_by_major:
        return

    published_date = metadata.get("date")
    release_date = (
        parser.parse(str(published_date)).replace(tzinfo=pytz.UTC) if published_date else None
    )

    advisory_url = get_advisory_url(
        file=md_file,
        base_path=base_path,
        url="https://github.com/adoptium/adoptium.net/blob/main/",
    )

    version_columns = {}
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            version_columns = {}
            continue

        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not version_columns:
            for idx, col in enumerate(cells):
                match = MAJOR_COL_RE.match(col)
                if match:
                    version_columns[idx] = match.group(1)
            continue

        # Skip markdown table separator row
        if all(set(cell) <= set("-:") for cell in cells if cell):
            continue

        cves = find_all_cve(cells[0]) if cells else []
        if not cves:
            continue
        cve_id = cves[0]

        fixed_versions = []
        for idx, major in version_columns.items():
            if idx < len(cells) and cells[idx].upper() == "X":
                ver = versions_by_major.get(major)
                if ver:
                    fixed_versions.append(ver)

        affected_packages = []
        if fixed_versions:
            affected_packages.append(
                AffectedPackageV2(
                    package=PackageURL(
                        type="generic",
                        namespace="adoptium",
                        name="temurin",
                    ),
                    fixed_version_range=GenericVersionRange.from_versions(fixed_versions),
                )
            )

        component = cells[1] if len(cells) > 1 else ""
        summary = f"Fixed in {title}"
        if component:
            summary = f"{component}: {summary}"

        references = [
            ReferenceV2(
                reference_id=cve_id,
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            )
        ]

        yield AdvisoryDataV2(
            advisory_id=cve_id,
            aliases=[],
            summary=summary,
            affected_packages=affected_packages,
            references=references,
            date_published=release_date,
            url=advisory_url,
            original_advisory_text=text,
        )
