#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from packageurl import PackageURL
from univers.version_range import GenericVersionRange

from vulnerabilities.pipelines.v2_importers.temurin_importer import TemurinImporterPipeline
from vulnerabilities.pipelines.v2_importers.temurin_importer import extract_versions_by_major
from vulnerabilities.pipelines.v2_importers.temurin_importer import parse_temurin_post

SAMPLE_RELEASE_POST = """---
title: Eclipse Temurin 8u402, 11.0.22, 17.0.10 and 21.0.2 Available
date: "2024-01-26"
author: pmc
---

## Security Vulerabilities Resolved

| CVE Identifier                                                    | Component                      | CVSS Score | v8  | v11 | v17 | v21 |
| :---------------------------------------------------------------- | :----------------------------- | :--------: | :-: | :-: | :-: | :-: |
| [CVE-2024-20932](https://nvd.nist.gov/vuln/detail/CVE-2024-20932) | security-libs/java.security    | High (7.5) |     |     |  X  |     |
| [CVE-2024-20918](https://nvd.nist.gov/vuln/detail/CVE-2024-20918) | hotspot/compiler               | High (7.4) |  X  |  X  |  X  |  X  |
"""

SAMPLE_POST_NO_TABLE = """---
title: Eclipse Temurin 8u502, 11.0.32 Available
date: "2026-01-10"
---

Release announcement without a CVE table.
"""


def test_extract_versions_by_major():
    versions = extract_versions_by_major(
        "Eclipse Temurin 8u402, 11.0.22, 17.0.10 and 21.0.2 Available"
    )
    assert versions == {
        "8": "8u402",
        "11": "11.0.22",
        "17": "17.0.10",
        "21": "21.0.2",
    }


def test_parse_temurin_post(tmp_path):
    post_dir = tmp_path / "content" / "blog" / "eclipse-temurin-8u402-available"
    post_dir.mkdir(parents=True)
    md_file = post_dir / "index.md"
    md_file.write_text(SAMPLE_RELEASE_POST, encoding="utf-8")

    advisories = list(parse_temurin_post(md_file, tmp_path))
    assert len(advisories) == 2

    first = advisories[0]
    assert first.advisory_id == "CVE-2024-20932"
    assert first.affected_packages[0].package == PackageURL(
        type="generic", namespace="adoptium", name="temurin"
    )
    assert first.affected_packages[0].fixed_version_range == GenericVersionRange.from_versions(
        ["17.0.10"]
    )
    assert first.references[0].url == "https://nvd.nist.gov/vuln/detail/CVE-2024-20932"

    second = advisories[1]
    assert second.advisory_id == "CVE-2024-20918"
    assert second.affected_packages[0].fixed_version_range == GenericVersionRange.from_versions(
        ["8u402", "11.0.22", "17.0.10", "21.0.2"]
    )


def test_parse_temurin_post_without_cves(tmp_path):
    post_dir = tmp_path / "content" / "blog" / "eclipse-temurin-8u502-available"
    post_dir.mkdir(parents=True)
    md_file = post_dir / "index.md"
    md_file.write_text(SAMPLE_POST_NO_TABLE, encoding="utf-8")

    assert list(parse_temurin_post(md_file, tmp_path)) == []


def test_temurin_pipeline_steps():
    steps = TemurinImporterPipeline.steps()
    assert len(steps) == 3
