#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from packageurl import PackageURL
from univers.version_range import DebianVersionRange

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.pipelines.v2_importers.debian_importer import DebianImporterPipeline
from vulnerabilities.pipelines.v2_importers.debian_importer import get_cwe_from_debian_advisory


@pytest.fixture
def importer():
    return DebianImporterPipeline()


@pytest.fixture
def sample_response():
    return {
        "openssl": {
            "CVE-2023-1234": {
                "description": "Some vulnerability description (CWE-79)",
                "debianbug": 123456,
                "releases": {
                    "bullseye": {
                        "status": "resolved",
                        "repositories": {"bullseye": "1.1.1k-1"},
                        "fixed_version": "1.1.1k-2",
                    },
                    "bookworm": {
                        "status": "open",
                        "repositories": {"bookworm": "1.1.1l-1"},
                    },
                },
            }
        }
    }


def test_get_cwe_from_debian_advisory_with_cwe():
    record = {"description": "This issue relates to improper input validation (CWE-20)."}

    weaknesses = get_cwe_from_debian_advisory(record)

    assert len(weaknesses) == 1
    assert weaknesses[0] == 20


def test_get_cwe_from_debian_advisory_without_cwe():
    record = {"description": "No weakness mentioned here."}

    weaknesses = get_cwe_from_debian_advisory(record)

    assert weaknesses == []


@patch("vulnerabilities.pipelines.v2_importers.debian_importer.fetch_response")
def test_get_response_success(mock_fetch, importer, sample_response):
    mock_resp = MagicMock()
    mock_resp.json.return_value = sample_response
    mock_fetch.return_value = mock_resp

    response = importer.get_response()

    assert response == sample_response
    mock_fetch.assert_called_once_with(importer.api_url)


@patch("vulnerabilities.pipelines.v2_importers.debian_importer.fetch_response")
def test_get_response_failure(mock_fetch, importer):
    mock_fetch.side_effect = Exception("network error")

    response = importer.get_response()

    assert response == {}


def test_advisories_count(importer, sample_response):
    importer.response = sample_response

    count = importer.advisories_count()

    assert count == 1


def test_collect_advisories(importer, sample_response):
    importer.response = sample_response

    advisories = list(importer.collect_advisories())

    assert len(advisories) == 1
    advisory = advisories[0]

    assert isinstance(advisory, AdvisoryDataV2)
    assert advisory.advisory_id == "openssl/CVE-2023-1234"
    assert advisory.summary.startswith("Some vulnerability")


def test_affected_packages_generation(importer, sample_response):
    importer.response = sample_response

    advisory = next(importer.collect_advisories())
    affected_packages = advisory.affected_packages

    assert affected_packages == [
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "bullseye"},
            ),
            affected_version_range=DebianVersionRange.from_string("vers:deb/<1.1.1k-2"),
            fixed_version_range=DebianVersionRange.from_string("vers:deb/1.1.1k-2"),
        ),
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "bookworm"},
            ),
            affected_version_range=DebianVersionRange.from_string("vers:deb/1.1.1l-1"),
            fixed_version_range=None,
        ),
    ]


def test_debian_bug_reference(importer, sample_response):
    importer.response = sample_response

    advisory = next(importer.collect_advisories())
    references = advisory.references

    assert len(references) == 1
    ref = references[0]

    assert isinstance(ref, ReferenceV2)
    assert ref.reference_id == "123456"
    assert "bugs.debian.org" in ref.url


def test_affected_packages_per_release(importer):
    records = {
        "CVE-2026-107493": {
            "releases": {
                "bookworm": {
                    "status": "open",
                    "repositories": {
                        "bookworm": "3.0.20-1~deb12u2",
                        "bookworm-security": "3.0.22-1~deb12u2",
                    },
                    "urgency": "not yet assigned",
                },
                "forky": {
                    "status": "resolved",
                    "repositories": {
                        "forky": "3.6.5-2",
                    },
                    "fixed_version": "3.6.5-2",
                    "urgency": "not yet assigned",
                },
                "sid": {
                    "status": "resolved",
                    "repositories": {
                        "sid": "3.6.5-2",
                    },
                    "fixed_version": "3.6.5-2",
                    "urgency": "not yet assigned",
                },
                "trixie": {
                    "status": "resolved",
                    "repositories": {
                        "trixie": "3.5.9-1~deb13u1",
                        "trixie-security": "3.5.10-1~deb13u1",
                    },
                    "fixed_version": "3.5.10-1~deb13u1",
                    "urgency": "not yet assigned",
                },
            }
        }
    }

    advisory = next(importer.parse("openssl", records))
    expected = [
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "bookworm"},
            ),
            affected_version_range=DebianVersionRange.from_string(
                "vers:deb/3.0.20-1~deb12u2|3.0.22-1~deb12u2"
            ),
            fixed_version_range=None,
        ),
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "forky"},
            ),
            affected_version_range=DebianVersionRange.from_string("vers:deb/<3.6.5-2"),
            fixed_version_range=DebianVersionRange.from_string("vers:deb/3.6.5-2"),
        ),
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "sid"},
            ),
            affected_version_range=DebianVersionRange.from_string("vers:deb/<3.6.5-2"),
            fixed_version_range=DebianVersionRange.from_string("vers:deb/3.6.5-2"),
        ),
        AffectedPackageV2(
            package=PackageURL(
                type="deb",
                namespace="debian",
                name="openssl",
                qualifiers={"distro": "trixie"},
            ),
            affected_version_range=DebianVersionRange.from_string("vers:deb/<3.5.10-1~deb13u1"),
            fixed_version_range=DebianVersionRange.from_string("vers:deb/3.5.10-1~deb13u1"),
        ),
    ]

    assert advisory.affected_packages == expected


def test_not_affected_release_is_skipped(importer):
    records = {
        "CVE-2012-0833": {
            "releases": {
                "trixie": {
                    "status": "resolved",
                    "repositories": {
                        "trixie": "3.1.2+dfsg1-1+deb13u1",
                    },
                    "fixed_version": "0",
                    "urgency": "unimportant",
                }
            }
        }
    }

    advisory = next(importer.parse("389-ds-base", records))
    assert advisory.affected_packages == []
