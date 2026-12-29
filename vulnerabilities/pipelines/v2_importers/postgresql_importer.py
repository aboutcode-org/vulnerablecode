#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

import urllib.parse as urlparse
from typing import Iterable
from typing import Optional

import requests
from bs4 import BeautifulSoup
from packageurl import PackageURL
from univers.version_constraint import VersionConstraint
from univers.version_range import GenericVersionRange
from univers.versions import SemverVersion

from vulnerabilities import severity_systems
from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.importer import VulnerabilitySeverity
from vulnerabilities.pipelines import VulnerableCodeBaseImporterPipelineV2


def _postgres_version_parts(version):
    """
    Return integer components of a PostgreSQL ``version`` string, or None.
    """
    text = (version or "").strip()
    if not text:
        return None
    parts = []
    for piece in text.split("."):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return parts or None


def _branch_key(parts):
    """
    Return the major-branch identity for a PostgreSQL version.

    Releases before 10 use ``major.minor`` as the branch (``9.6``).
    PostgreSQL 10 and later use ``major`` (``18``).
    """
    major = parts[0]
    if major >= 10 or len(parts) == 1:
        return (major,)
    return (major, parts[1])


def _branch_lower_bound(parts):
    """
    Return the first release of the branch ``parts`` belongs to.
    """
    major = parts[0]
    if major >= 10 or len(parts) == 1:
        return f"{major}.0"
    return f"{major}.{parts[1]}.0"


def _next_branch_lower_bound(parts):
    """
    Return the first release of the branch after ``parts``.
    """
    major = parts[0]
    if major >= 10 or len(parts) == 1:
        return f"{major + 1}.0"
    return f"{major}.{parts[1] + 1}.0"


def _bounds_constraints(lower, upper):
    return (
        VersionConstraint.from_string(version_class=SemverVersion, string=f">={lower}"),
        VersionConstraint.from_string(version_class=SemverVersion, string=f"<{upper}"),
    )


def build_affected_version_range(
    affected_versions, fixed_versions
) -> Optional[GenericVersionRange]:
    """
    Return a per-branch affected version range.

    The PostgreSQL security page lists major branches in the affected column
    (``18``, ``9.6``) and the first fixed release of each branch (``18.7``,
    ``9.6.18``). Each fixed version identifies its branch and becomes a range
    from the start of that branch up to, but not including, the fix, such as
    ``>=18.0|<18.7`` or ``>=9.6.0|<9.6.18``.

    A branch listed as affected with no fixed version is included through the
    end of that branch (``>=9.6.0|<9.7.0``). A vers range cannot repeat an open
    ``>=`` constraint, so the next branch is the exclusive upper bound.
    """
    constraints = []
    covered = set()
    fixed_by_branch = {}

    for fixed in fixed_versions or []:
        parts = _postgres_version_parts(fixed)
        if not parts:
            continue
        key = _branch_key(parts)
        fixed = fixed.strip()
        version = SemverVersion(fixed)
        previous = fixed_by_branch.get(key)
        if previous is None or version < SemverVersion(previous[1]):
            fixed_by_branch[key] = (parts, fixed)

    for key, (parts, fixed) in fixed_by_branch.items():
        covered.add(key)
        constraints.extend(_bounds_constraints(_branch_lower_bound(parts), fixed))

    for affected in affected_versions or []:
        parts = _postgres_version_parts(affected)
        if not parts:
            continue
        key = _branch_key(parts)
        if key in covered:
            continue
        covered.add(key)
        constraints.extend(
            _bounds_constraints(_branch_lower_bound(parts), _next_branch_lower_bound(parts))
        )

    if not constraints:
        return None
    return GenericVersionRange(constraints=constraints)


class PostgreSQLImporterPipeline(VulnerableCodeBaseImporterPipelineV2):
    """
    PostgreSQL Importer Pipeline

    This pipeline imports security advisories from the PostgreSQL project.
    """

    pipeline_id = "postgresql_importer_v2"
    license_url = "https://www.postgresql.org/about/licence/"
    spdx_license_expression = "PostgreSQL"
    base_url = "https://www.postgresql.org/support/security/"
    datasource_id = "postgresql"

    links = set()

    precedence = 200

    @classmethod
    def steps(cls):
        return (cls.collect_and_store_advisories,)

    def advisories_count(self) -> int:
        return 30

    def collect_advisories(self) -> Iterable[AdvisoryDataV2]:
        url = "https://www.postgresql.org/support/security/"

        data = requests.get(url).content
        yield from self.to_advisories(data, url)

    def collect_links(self):
        known_urls = {self.base_url}
        visited_urls = set()

        while True:
            unvisited_urls = known_urls - visited_urls
            for url in unvisited_urls:
                data = requests.get(url).content
                visited_urls.add(url)
                known_urls.update(self.find_advisory_urls(data))
            if known_urls == visited_urls:
                break
        self.links = known_urls

    def to_advisories(self, data, url):
        advisories = []
        soup = BeautifulSoup(data, features="lxml")
        tables = soup.select("table")

        if not tables:
            return advisories

        table = tables[0]

        for row in table.select("tbody tr"):
            ref_col, affected_col, fixed_col, severity_score_col, desc_col = row.select("td")
            summary = desc_col.text
            pkg_qualifiers = {"os": "windows"} if "windows" in summary.lower() else {}

            affected_packages = []
            affected_version_list = [v.strip() for v in affected_col.text.split(",") if v.strip()]
            fixed_version_list = [v.strip() for v in fixed_col.text.split(",") if v.strip()]
            fixed_version_range = (
                GenericVersionRange.from_versions(fixed_version_list)
                if fixed_version_list
                else None
            )
            # Affected cells list major branches ("18", "9.6"), not exact
            # releases. Build ">=18.0|<18.7" from each fixed version so every
            # release before the fix is flagged.
            affected_version_range = build_affected_version_range(
                affected_version_list,
                fixed_version_list,
            )

            if affected_version_range or fixed_version_range:
                affected_packages.append(
                    AffectedPackageV2(
                        package=PackageURL(
                            name="postgresql", type="generic", qualifiers=pkg_qualifiers
                        ),
                        affected_version_range=affected_version_range,
                        fixed_version_range=fixed_version_range,
                    )
                )

            cve_id = ""
            try:
                cve_id = ref_col.select(".nobr")[0].text
            except IndexError:
                pass

            references = []
            severities = []
            vector_link_tag = severity_score_col.find("a")
            for a_tag in ref_col.select("a"):
                link = a_tag.attrs["href"]
                if link.startswith("/"):
                    link = urlparse.urljoin("https://www.postgresql.org/", link)
                if "support/security/CVE" in link and vector_link_tag:
                    if "v3-calculator" not in vector_link_tag["href"]:
                        continue

                    parsed_link = urlparse.urlparse(vector_link_tag["href"])
                    cvss3_vector = urlparse.parse_qs(parsed_link.query).get("vector", [""])[0]
                    cvss3_base_score = vector_link_tag.text
                    cvss3_vector = "CVSS:3.0/" + cvss3_vector.removeprefix("CVSS:3.0/")
                    severities.append(
                        VulnerabilitySeverity(
                            system=severity_systems.CVSSV3,
                            value=cvss3_base_score,
                            scoring_elements=cvss3_vector,
                        )
                    )
                references.append(ReferenceV2(url=link))

            if cve_id:
                advisories.append(
                    AdvisoryDataV2(
                        advisory_id=cve_id,
                        aliases=[],
                        summary=summary,
                        references=references,
                        severities=severities,
                        affected_packages=affected_packages,
                        url=url,
                        original_advisory_text=str(row),
                    )
                )

        return advisories

    def find_advisory_urls(self, page_data):
        soup = BeautifulSoup(page_data, features="lxml")
        return {
            urlparse.urljoin("https://www.postgresql.org/", a_tag.attrs["href"])
            for a_tag in soup.select("h3+ p a")
        }
