#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from unittest.mock import patch

import pytest
from univers.versions import SemverVersion

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.pipelines.v2_importers.postgresql_importer import PostgreSQLImporterPipeline

HTML_PAGE_WITH_LINKS = """
<html>
  <body>
    <h3>Security Advisory</h3>
    <p><a href="/support/security/advisory1.html">Advisory 1</a></p>
    <h3>Another Advisory</h3>
    <p><a href="/support/security/advisory2.html">Advisory 2</a></p>
  </body>
</html>
"""

HTML_ADVISORY = """
<html>
  <body>
    <table>
      <tbody>
        <tr>
          <td>
            <span class="nobr"><a href="/support/security/CVE-2022-1234/">CVE-2022-1234</a></span><br>
            <a href="/about/news/postgresql-175-169-1513-1418-and-1321-released-3072/">Announcement</a><br>
          </td>
          <td>10.0, 10.1</td>
          <td>10.2</td>
          <td><a href="https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator?vector=AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H">9.8</a></td>
          <td>Description of the issue</td>
        </tr>
      </tbody>
    </table>
  </body>
</html>
"""

HTML_NO_FIX_ADVISORY = """
<html>
  <body>
    <table>
      <tbody>
        <tr>
          <td>
            <span class="nobr"><a href="/support/security/CVE-2023-5678/">CVE-2023-5678</a></span><br>
            <a href="/about/news/postgresql-175-169-1513-1418-and-1321-released-3072/">Announcement</a><br>
          </td>
          <td>9.5, 9.6</td>
          <td></td>
          <td></td>
          <td>Unpatched issue</td>
        </tr>
      </tbody>
    </table>
  </body>
</html>
"""


@pytest.fixture
def importer():
    return PostgreSQLImporterPipeline()


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_collect_advisories(mock_get, importer):
    mock_get.return_value.content = HTML_ADVISORY.encode("utf-8")
    advisories = list(importer.collect_advisories())

    assert len(advisories) == 1
    advisory = advisories[0]
    assert isinstance(advisory, AdvisoryDataV2)
    assert advisory.advisory_id == "CVE-2022-1234"
    assert "Description of the issue" in advisory.summary
    assert len(advisory.references) > 0
    assert advisory.affected_packages[0].package.name == "postgresql"
    assert str(advisory.affected_packages[0].fixed_version_range) == "vers:generic/10.2.0"
    assert advisory.affected_packages[0].affected_version_range.contains(SemverVersion("10.0.0"))
    assert advisory.affected_packages[0].affected_version_range.contains(SemverVersion("10.1.0"))


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_collect_advisories_with_no_fixed_version_range(mock_get, importer):
    mock_get.return_value.content = HTML_NO_FIX_ADVISORY.encode("utf-8")
    advisories = list(importer.collect_advisories())

    assert len(advisories) == 1
    advisory = advisories[0]
    assert advisory.advisory_id == "CVE-2023-5678"
    assert advisory.affected_packages[0].fixed_version_range is None
    assert advisory.affected_packages[0].affected_version_range.contains(SemverVersion("9.5"))
    assert advisory.affected_packages[0].affected_version_range.contains(SemverVersion("9.6"))


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_cvss_parsing(mock_get, importer):
    mock_get.return_value.content = HTML_ADVISORY.encode("utf-8")
    advisories = list(importer.collect_advisories())

    assert len(advisories) == 1
    severity = advisories[0].severities[0]
    assert severity.system.identifier == "cvssv3"
    assert severity.value == "9.8"
    assert "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" == severity.scoring_elements


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_collect_links(mock_get, importer):
    mock_get.return_value.content = HTML_PAGE_WITH_LINKS.encode("utf-8")
    importer.collect_links()

    assert len(importer.links) == 3
    assert any("advisory1.html" in link for link in importer.links)
    assert any("advisory2.html" in link for link in importer.links)


HTML_BRANCH_ADVISORY = """
<html>
  <body>
    <table>
      <tbody>
        <tr>
          <td><span class="nobr"><a href="/support/security/CVE-2026-0001/">CVE-2026-0001</a></span></td>
          <td>18, 17, 16, 15</td>
          <td>18.7, 17.12, 16.16, 15.20</td>
          <td></td>
          <td>Issue in every supported branch</td>
        </tr>
      </tbody>
    </table>
  </body>
</html>
"""


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_affected_branches_cover_every_release_before_the_fix(mock_get, importer):
    mock_get.return_value.content = HTML_BRANCH_ADVISORY.encode("utf-8")
    package = list(importer.collect_advisories())[0].affected_packages[0]

    assert (
        str(package.affected_version_range)
        == "vers:generic/>=15.0.0|<15.20.0|>=16.0.0|<16.16.0|>=17.0.0|<17.12.0|>=18.0.0|<18.7.0"
    )
    for affected in ("18.0", "18.6", "17.11", "16.15", "15.19"):
        assert SemverVersion(affected) in package.affected_version_range
    for not_affected in ("18.7", "17.12", "16.16", "15.20", "14.5"):
        assert SemverVersion(not_affected) not in package.affected_version_range


@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_old_9_x_branch_with_a_fix_and_unfixed_branch(mock_get, importer):
    html = HTML_BRANCH_ADVISORY.replace("18, 17, 16, 15", "10, 9.6, 9.5").replace(
        "18.7, 17.12, 16.16, 15.20", "10.13, 9.6.18"
    )
    mock_get.return_value.content = html.encode("utf-8")
    range_ = list(importer.collect_advisories())[0].affected_packages[0].affected_version_range

    assert SemverVersion("9.6.17") in range_
    assert SemverVersion("9.6.18") not in range_
    # 9.5 has no fix listed, so the whole branch stays affected
    assert SemverVersion("9.5.24") in range_
    assert SemverVersion("10.12") in range_
    assert SemverVersion("10.13") not in range_


@pytest.mark.parametrize("fixed", ["17.2, 17.3", "17.3, 17.2"])
@patch("vulnerabilities.pipelines.v2_importers.postgresql_importer.requests.get")
def test_earliest_fix_of_a_branch_ends_the_range(mock_get, fixed, importer):
    html = HTML_BRANCH_ADVISORY.replace("18, 17, 16, 15", "17").replace(
        "18.7, 17.12, 16.16, 15.20", fixed
    )
    mock_get.return_value.content = html.encode("utf-8")
    range_ = list(importer.collect_advisories())[0].affected_packages[0].affected_version_range

    assert str(range_) == "vers:generic/>=17.0.0|<17.2.0"
