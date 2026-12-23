#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from pathlib import Path
from unittest.mock import Mock
from unittest.mock import patch

import pytest

from vulnerabilities.pipelines.v2_importers.ruby_importer import RubyImporterPipeline
from vulnerabilities.pipelines.v2_importers.ruby_importer import parse_patched_version_range
from vulnerabilities.pipelines.v2_importers.ruby_importer import parse_ruby_advisory
from vulnerabilities.tests import util_tests

TEST_DATA = Path(__file__).parent.parent.parent / "test_data" / "ruby-v2"

TEST_CVE_FILES = [
    TEST_DATA / "gems/CVE-2020-5257.yml",
    TEST_DATA / "gems/CVE-2024-6531.yml",
    TEST_DATA / "rubies/CVE-2011-2686.yml",
    TEST_DATA / "rubies/CVE-2022-25857.yml",
]


@pytest.mark.parametrize(
    "patched_version, expected",
    [
        ("~> 2.0, >= 2.2.6.4", "vers:gem/>=2.2.6.4|<3"),
        ("~> 8.0.5, >= 8.0.5.2", "vers:gem/>=8.0.5.2|<8.1"),
        (">= 3.0.6.1", "vers:gem/>=3.0.6.1"),
        ("~> 4.3.11", "vers:gem/>=4.3.11|<4.4"),
        (">= 1.0, < 2.0", "vers:gem/>=1.0|<2.0"),
        ("= 2.0", "vers:gem/2.0"),
    ],
)
def test_parse_patched_version_range(patched_version, expected):
    assert str(parse_patched_version_range(patched_version)) == expected


@pytest.mark.parametrize(
    "patched_version",
    [
        "not a version",
        "~> 2.0, >= 3.0",
        "",
        None,
    ],
)
def test_parse_patched_version_range_invalid(patched_version):
    with pytest.raises(ValueError):
        parse_patched_version_range(patched_version)


def test_ruby_advisory_keeps_compound_patched_version():
    record = {
        "gem": "rack",
        "cve": "2023-27539",
        "title": "Possible Denial of Service Vulnerability in Rack's header parsing",
        "date": "2023-03-13",
        "description": "Carefully crafted input can cause header parsing to take a long time.",
        "patched_versions": ["~> 2.0, >= 2.2.6.4", ">= 3.0.6.1"],
    }
    advisory = parse_ruby_advisory(
        advisory_id="gems/rack/CVE-2023-27539",
        record=record,
        schema_type="gems",
        advisory_url="https://github.com/rubysec/ruby-advisory-db/blob/master/gems/rack/CVE-2023-27539.yml",
    )
    fixed_ranges = sorted(str(pkg.fixed_version_range) for pkg in advisory.affected_packages)
    assert fixed_ranges == ["vers:gem/>=2.2.6.4|<3", "vers:gem/>=3.0.6.1"]


@pytest.mark.django_db
@pytest.mark.parametrize("yml_file", TEST_CVE_FILES)
def test_ruby_advisories_per_file(yml_file):
    pipeline = RubyImporterPipeline()
    pipeline.vcs_response = Mock(dest_dir=TEST_DATA)

    with patch.object(Path, "rglob", return_value=[yml_file]):
        result = [adv.to_dict() for adv in pipeline.collect_advisories()]

    expected_file = yml_file.with_name(yml_file.stem + "-expected.json")
    util_tests.check_results_against_json(result, expected_file)
