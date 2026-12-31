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

import requests
from bs4 import BeautifulSoup
from packageurl import PackageURL
from univers.version_constraint import VersionConstraint
from univers.version_range import GenericVersionRange

from vulnerabilities import severity_systems
from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.importer import VulnerabilitySeverity
from vulnerabilities.pipelines import VulnerableCodeBaseImporterPipelineV2


def branch_of(version):
    """
    Return the PostgreSQL branch of ``version`` as ``(major,)`` for 10 and later
    or ``(9, minor)`` for older releases, or None if it is not a plain number.

    >>> branch_of("18")
    (18,)
    >>> branch_of("9.6.24")
    (9, 6)
    >>> branch_of("17.12")
    (17,)
    """
    try:
        numbers = tuple(int(part) for part in version.split("."))
    except ValueError:
        return None
    if numbers[0] < 10:
        return numbers[:2] if len(numbers) > 1 else None
    return numbers[:1]


def is_branch(version):
    """Return True if ``version`` names a whole branch such as 18 or 9.6."""
    branch = branch_of(version)
    return branch is not None and len(version.split(".")) == len(branch)


def affected_range_from_branches(affected_versions, fixed_versions):
    """
    Return a GenericVersionRange for the "Affected" column of the advisory table.

    The column lists branches (``18, 17, 9.6``), not versions, so each branch becomes
    ``>=branch.0`` up to the fixed version of the same branch, or up to the start of
    the next branch when that branch has no fix. Items that are not a bare branch
    are kept as exact versions.
    """
    version_class = GenericVersionRange.version_class
    # Keep the earliest fix per branch so the result does not depend on the column order.
    fixed_by_branch = {}
    for fixed in fixed_versions:
        branch = branch_of(fixed)
        if not branch:
            continue
        current = fixed_by_branch.get(branch)
        if current is None or version_class(fixed) < version_class(current):
            fixed_by_branch[branch] = fixed

    constraints = []
    exact_versions = []
    for item in affected_versions:
        if not is_branch(item):
            exact_versions.append(item)
            continue
        branch = branch_of(item)
        if branch in fixed_by_branch:
            upper = fixed_by_branch[branch]
        elif len(branch) == 2:
            upper = f"{branch[0]}.{branch[1] + 1}"
        else:
            upper = f"{branch[0] + 1}"
        constraints.append(VersionConstraint(comparator=">=", version=version_class(item)))
        constraints.append(VersionConstraint(comparator="<", version=version_class(upper)))
    if exact_versions:
        constraints.extend(GenericVersionRange.from_versions(exact_versions).constraints)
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
            affected_version_range = (
                affected_range_from_branches(affected_version_list, fixed_version_list)
                if affected_version_list
                else None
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
